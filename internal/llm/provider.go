package llm

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"unicode/utf16"

	"github.com/curu-labs/vcoder-cloud/internal/session"
)

type ToolSpec struct {
	Name        string          `json:"name"`
	Description string          `json:"description"`
	InputSchema json.RawMessage `json:"input_schema"`
}

type ToolCall struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type Usage struct {
	InputTokens  int `json:"input_tokens"`
	OutputTokens int `json:"output_tokens"`
}

type StreamRequest struct {
	Model        string          `json:"model"`
	SystemPrompt string          `json:"system_prompt"`
	Messages     []session.Entry `json:"messages"`
	Tools        []ToolSpec      `json:"tools"`
	MaxTokens    int             `json:"max_tokens"`
}

type StreamCallbacks struct {
	OnTextDelta     func(delta string)
	OnThinkingDelta func(delta string)
	OnToolUse       func(call ToolCall)
}

type StreamResult struct {
	Text             string
	Thinking         string
	StreamedThinking []session.StreamedThinkingPart
	ToolCalls        []ToolCall
	StopReason       string
	IncompleteStream bool
	Usage            Usage
}

func utf16Len(s string) int {
	return len(utf16.Encode([]rune(s)))
}

func appendStreamedThinking(parts *[]session.StreamedThinkingPart, blockIdx, textOffset int, delta string) {
	if delta == "" {
		return
	}
	n := len(*parts)
	if n > 0 && (*parts)[n-1].BlockIndex == blockIdx && (*parts)[n-1].TextOffset == textOffset {
		(*parts)[n-1].Text += delta
		return
	}
	*parts = append(*parts, session.StreamedThinkingPart{
		BlockIndex: blockIdx,
		TextOffset: textOffset,
		Text:       delta,
	})
}

type Provider interface {
	StreamTurn(ctx context.Context, req StreamRequest, cb StreamCallbacks) (StreamResult, error)
}

// ── Anthropic Messages SSE Streaming Provider ────────────────────────────────

type AnthropicProvider struct {
	BaseURL       string
	APIKey        string
	UseBearerAuth bool
	Client        *http.Client
}

func resolveGatewayModel(_ string, model string) string {
	if strings.TrimSpace(model) == "" {
		return "claude-sonnet-4-6"
	}
	return model
}

func NewAnthropicProvider(baseURL, apiKey string) *AnthropicProvider {
	if baseURL == "" {
		baseURL = "https://api.anthropic.com"
	}
	return &AnthropicProvider{
		BaseURL: strings.TrimRight(baseURL, "/"),
		APIKey:  apiKey,
		Client:  http.DefaultClient,
	}
}

// SanitizeEntriesForModel repairs any dangling `tool_use` blocks left behind by a mid-turn crash,
// user cancellation during pending approval, or expired checkpoint so neither Anthropic Messages API
// nor OpenAI Chat Completions API ever rejects subsequent turns with HTTP 400.
func SanitizeEntriesForModel(entries []session.Entry) []session.Entry {
	if len(entries) == 0 {
		return nil
	}
	out := make([]session.Entry, 0, len(entries)+2)
	for i := 0; i < len(entries); i++ {
		cur := entries[i]
		if cur.IsDisplayOnlyThinking() {
			continue
		}
		out = append(out, cur)
		if cur.Role != session.RoleAssistant {
			continue
		}
		var callIDs []string
		for _, b := range cur.Blocks {
			if b.Type == "tool_use" && b.ToolCallID != "" {
				callIDs = append(callIDs, b.ToolCallID)
			}
		}
		if len(callIDs) == 0 {
			continue
		}
		answered := make(map[string]bool, len(callIDs))
		nextIdx := i + 1
		for nextIdx < len(entries) && entries[nextIdx].IsDisplayOnlyThinking() {
			nextIdx++
		}
		if nextIdx < len(entries) && entries[nextIdx].Role != session.RoleAssistant {
			for _, b := range entries[nextIdx].Blocks {
				if b.Type == "tool_result" && b.ToolCallID != "" {
					answered[b.ToolCallID] = true
				}
			}
		}
		var missing []session.ContentBlock
		for _, id := range callIDs {
			if !answered[id] {
				missing = append(missing, session.ContentBlock{
					Type:       "tool_result",
					ToolCallID: id,
					Content:    "[Tool execution interrupted before completion]",
					IsError:    true,
				})
			}
		}
		if len(missing) > 0 {
			if nextIdx < len(entries) && entries[nextIdx].Role != session.RoleAssistant {
				merged := entries[nextIdx]
				merged.Blocks = append(missing, merged.Blocks...)
				out = append(out, merged)
				i = nextIdx
			} else {
				out = append(out, session.Entry{
					SessionID: cur.SessionID,
					TurnID:    cur.TurnID,
					Role:      session.RoleUser,
					Blocks:    missing,
				})
			}
		}
	}
	return out
}

func (p *AnthropicProvider) StreamTurn(ctx context.Context, req StreamRequest, cb StreamCallbacks) (StreamResult, error) {
	maxTok := req.MaxTokens
	if maxTok <= 0 {
		maxTok = 8192
	}

	sanitized := SanitizeEntriesForModel(req.Messages)
	var wireMsgs []map[string]any
	for _, entry := range sanitized {
		role := "user"
		if entry.Role == session.RoleAssistant {
			role = "assistant"
		}
		var content []map[string]any
		for _, b := range entry.Blocks {
			switch b.Type {
			case "text":
				content = append(content, map[string]any{"type": "text", "text": b.Text})
			case "tool_use":
				var inputObj any = map[string]any{}
				if len(b.Input) > 0 {
					_ = json.Unmarshal(b.Input, &inputObj)
				}
				content = append(content, map[string]any{
					"type":  "tool_use",
					"id":    b.ToolCallID,
					"name":  b.ToolName,
					"input": inputObj,
				})
			case "tool_result":
				content = append(content, map[string]any{
					"type":        "tool_result",
					"tool_use_id": b.ToolCallID,
					"content":     b.Content,
					"is_error":    b.IsError,
				})
			}
		}
		if len(content) == 0 {
			continue
		}
		// Coalesce adjacent messages of the same role (e.g. after an interrupted user prompt)
		// while keeping `tool_result` blocks at the front of any merged `user` turn per Anthropic spec.
		if n := len(wireMsgs); n > 0 && wireMsgs[n-1]["role"] == role {
			prev := wireMsgs[n-1]["content"].([]map[string]any)
			if role == "user" {
				var toolResults, others []map[string]any
				for _, item := range prev {
					if item["type"] == "tool_result" {
						toolResults = append(toolResults, item)
					} else {
						others = append(others, item)
					}
				}
				for _, item := range content {
					if item["type"] == "tool_result" {
						toolResults = append(toolResults, item)
					} else {
						others = append(others, item)
					}
				}
				wireMsgs[n-1]["content"] = append(toolResults, others...)
			} else {
				wireMsgs[n-1]["content"] = append(prev, content...)
			}
			continue
		}
		wireMsgs = append(wireMsgs, map[string]any{"role": role, "content": content})
	}

	var tools []map[string]any
	for _, t := range req.Tools {
		var schema any
		_ = json.Unmarshal(t.InputSchema, &schema)
		tools = append(tools, map[string]any{
			"name":         t.Name,
			"description":  t.Description,
			"input_schema": schema,
		})
	}

	bodyMap := map[string]any{
		"model":      resolveGatewayModel(p.BaseURL, req.Model),
		"max_tokens": maxTok,
		"stream":     true,
		"messages":   wireMsgs,
	}
	if req.SystemPrompt != "" {
		bodyMap["system"] = req.SystemPrompt
	}
	if len(tools) > 0 {
		bodyMap["tools"] = tools
	}

	payload, err := json.Marshal(bodyMap)
	if err != nil {
		return StreamResult{}, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.BaseURL+"/v1/messages", bytes.NewReader(payload))
	if err != nil {
		return StreamResult{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("anthropic-version", "2023-06-01")
	if p.UseBearerAuth {
		httpReq.Header.Set("Authorization", "Bearer "+p.APIKey)
	} else {
		httpReq.Header.Set("x-api-key", p.APIKey)
	}

	resp, err := p.Client.Do(httpReq)
	if err != nil {
		return StreamResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		errBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return StreamResult{}, fmt.Errorf("anthropic status %d: %s", resp.StatusCode, string(errBytes))
	}

	type partialTool struct {
		id      string
		name    string
		jsonBuf strings.Builder
	}
	activeTools := map[int]*partialTool{}
	var out StreamResult
	var textBuf strings.Builder
	var thinkingBuf strings.Builder
	sawStop := false

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" {
			continue
		}
		if data == "[DONE]" {
			sawStop = true
			continue
		}
		var evt struct {
			Type         string `json:"type"`
			Index        int    `json:"index"`
			ContentBlock struct {
				Type     string `json:"type"`
				ID       string `json:"id"`
				Name     string `json:"name"`
				Thinking string `json:"thinking"`
			} `json:"content_block"`
			Delta struct {
				Type        string `json:"type"`
				Text        string `json:"text"`
				Thinking    string `json:"thinking"`
				PartialJSON string `json:"partial_json"`
				StopReason  string `json:"stop_reason"`
			} `json:"delta"`
			Message struct {
				Usage Usage `json:"usage"`
			} `json:"message"`
			Usage Usage `json:"usage"`
		}
		if err := json.Unmarshal([]byte(data), &evt); err != nil {
			continue
		}
		switch evt.Type {
		case "message_start":
			out.Usage.InputTokens += evt.Message.Usage.InputTokens
		case "content_block_start":
			if evt.ContentBlock.Type == "tool_use" {
				activeTools[evt.Index] = &partialTool{
					id:   evt.ContentBlock.ID,
					name: evt.ContentBlock.Name,
				}
			} else if evt.ContentBlock.Type == "thinking" && evt.ContentBlock.Thinking != "" {
				thinkingBuf.WriteString(evt.ContentBlock.Thinking)
				appendStreamedThinking(&out.StreamedThinking, 0, utf16Len(textBuf.String()), evt.ContentBlock.Thinking)
				if cb.OnThinkingDelta != nil {
					cb.OnThinkingDelta(evt.ContentBlock.Thinking)
				}
			}
		case "content_block_delta":
			if evt.Delta.Type == "text_delta" && evt.Delta.Text != "" {
				textBuf.WriteString(evt.Delta.Text)
				if cb.OnTextDelta != nil {
					cb.OnTextDelta(evt.Delta.Text)
				}
			} else if evt.Delta.Type == "thinking_delta" {
				chunk := evt.Delta.Thinking
				if chunk == "" {
					chunk = evt.Delta.Text
				}
				if chunk != "" {
					thinkingBuf.WriteString(chunk)
					appendStreamedThinking(&out.StreamedThinking, 0, utf16Len(textBuf.String()), chunk)
					if cb.OnThinkingDelta != nil {
						cb.OnThinkingDelta(chunk)
					}
				}
			} else if evt.Delta.Type == "input_json_delta" {
				if pt := activeTools[evt.Index]; pt != nil {
					pt.jsonBuf.WriteString(evt.Delta.PartialJSON)
				}
			}
		case "content_block_stop":
			if pt, ok := activeTools[evt.Index]; ok {
				rawArgs := strings.TrimSpace(pt.jsonBuf.String())
				if rawArgs == "" {
					rawArgs = "{}"
				}
				call := ToolCall{
					ID:        pt.id,
					Name:      pt.name,
					Arguments: json.RawMessage(rawArgs),
				}
				out.ToolCalls = append(out.ToolCalls, call)
				if cb.OnToolUse != nil {
					cb.OnToolUse(call)
				}
				delete(activeTools, evt.Index)
			}
		case "message_delta":
			out.Usage.OutputTokens += evt.Usage.OutputTokens
			if evt.Delta.StopReason != "" {
				out.StopReason = evt.Delta.StopReason
				sawStop = true
			}
		case "message_stop":
			sawStop = true
		}
	}
	out.Text = textBuf.String()
	out.Thinking = thinkingBuf.String()
	if !sawStop && out.Text == "" && len(out.ToolCalls) == 0 {
		out.IncompleteStream = true
	}
	return out, scanner.Err()
}

// ── OpenAI-Compatible Chat Completions SSE Provider ──────────────────────────

type OpenAICompatibleProvider struct {
	BaseURL string
	APIKey  string
	Client  *http.Client
}

func NewOpenAICompatibleProvider(baseURL, apiKey string) *OpenAICompatibleProvider {
	return &OpenAICompatibleProvider{
		BaseURL: strings.TrimRight(baseURL, "/"),
		APIKey:  apiKey,
		Client:  http.DefaultClient,
	}
}

func (p *OpenAICompatibleProvider) StreamTurn(ctx context.Context, req StreamRequest, cb StreamCallbacks) (StreamResult, error) {
	var msgs []map[string]any
	if req.SystemPrompt != "" {
		msgs = append(msgs, map[string]any{"role": "system", "content": req.SystemPrompt})
	}
	for _, entry := range SanitizeEntriesForModel(req.Messages) {
		switch entry.Role {
		case session.RoleUser, session.RoleSystem:
			var texts []string
			for _, b := range entry.Blocks {
				if b.Type == "text" {
					texts = append(texts, b.Text)
				} else if b.Type == "tool_result" {
					msgs = append(msgs, map[string]any{
						"role":         "tool",
						"tool_call_id": b.ToolCallID,
						"content":      b.Content,
					})
				}
			}
			if len(texts) > 0 {
				msgs = append(msgs, map[string]any{"role": "user", "content": strings.Join(texts, "\n")})
			}
		case session.RoleAssistant:
			m := map[string]any{"role": "assistant"}
			var texts []string
			var calls []map[string]any
			for _, b := range entry.Blocks {
				if b.Type == "text" {
					texts = append(texts, b.Text)
				} else if b.Type == "tool_use" {
					calls = append(calls, map[string]any{
						"id":   b.ToolCallID,
						"type": "function",
						"function": map[string]any{
							"name":      b.ToolName,
							"arguments": string(b.Input),
						},
					})
				}
			}
			if len(texts) > 0 {
				m["content"] = strings.Join(texts, "\n")
			}
			if len(calls) > 0 {
				m["tool_calls"] = calls
			}
			if len(texts) > 0 || len(calls) > 0 {
				msgs = append(msgs, m)
			}
		}
	}

	var tools []map[string]any
	for _, t := range req.Tools {
		var schema any
		_ = json.Unmarshal(t.InputSchema, &schema)
		tools = append(tools, map[string]any{
			"type": "function",
			"function": map[string]any{
				"name":        t.Name,
				"description": t.Description,
				"parameters":  schema,
			},
		})
	}

	bodyMap := map[string]any{
		"model":          resolveGatewayModel(p.BaseURL, req.Model),
		"stream":         true,
		"stream_options": map[string]any{"include_usage": true},
		"messages":       msgs,
	}
	if len(tools) > 0 {
		bodyMap["tools"] = tools
	}
	payload, err := json.Marshal(bodyMap)
	if err != nil {
		return StreamResult{}, err
	}

	httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, p.BaseURL+"/v1/chat/completions", bytes.NewReader(payload))
	if err != nil {
		return StreamResult{}, err
	}
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("Authorization", "Bearer "+p.APIKey)

	resp, err := p.Client.Do(httpReq)
	if err != nil {
		return StreamResult{}, err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		errBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 8192))
		return StreamResult{}, fmt.Errorf("openai-compat status %d: %s", resp.StatusCode, string(errBytes))
	}

	type accCall struct {
		id   string
		name string
		args strings.Builder
	}
	callsByIdx := map[int]*accCall{}
	var idxOrder []int
	var textBuf strings.Builder
	var thinkingBuf strings.Builder
	var out StreamResult
	sawStop := false

	scanner := bufio.NewScanner(resp.Body)
	scanner.Buffer(make([]byte, 0, 64*1024), 2*1024*1024)
	for scanner.Scan() {
		line := scanner.Text()
		if !strings.HasPrefix(line, "data:") {
			continue
		}
		data := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
		if data == "" {
			continue
		}
		if data == "[DONE]" {
			sawStop = true
			continue
		}
		var chunk struct {
			Choices []struct {
				FinishReason string `json:"finish_reason"`
				Delta        struct {
					Content          string `json:"content"`
					ReasoningContent string `json:"reasoning_content"`
					ToolCalls        []struct {
						Index    int    `json:"index"`
						ID       string `json:"id"`
						Function struct {
							Name      string `json:"name"`
							Arguments string `json:"arguments"`
						} `json:"function"`
					} `json:"tool_calls"`
				} `json:"delta"`
			} `json:"choices"`
			Usage Usage `json:"usage"`
		}
		if err := json.Unmarshal([]byte(data), &chunk); err != nil {
			continue
		}
		if chunk.Usage.InputTokens > 0 || chunk.Usage.OutputTokens > 0 {
			out.Usage = chunk.Usage
		}
		for _, ch := range chunk.Choices {
			if ch.Delta.ReasoningContent != "" {
				thinkingBuf.WriteString(ch.Delta.ReasoningContent)
				appendStreamedThinking(&out.StreamedThinking, 0, utf16Len(textBuf.String()), ch.Delta.ReasoningContent)
				if cb.OnThinkingDelta != nil {
					cb.OnThinkingDelta(ch.Delta.ReasoningContent)
				}
			}
			if ch.Delta.Content != "" {
				textBuf.WriteString(ch.Delta.Content)
				if cb.OnTextDelta != nil {
					cb.OnTextDelta(ch.Delta.Content)
				}
			}
			for _, tc := range ch.Delta.ToolCalls {
				ac, exists := callsByIdx[tc.Index]
				if !exists {
					ac = &accCall{}
					callsByIdx[tc.Index] = ac
					idxOrder = append(idxOrder, tc.Index)
				}
				if tc.ID != "" {
					ac.id = tc.ID
				}
				if tc.Function.Name != "" {
					ac.name += tc.Function.Name
				}
				ac.args.WriteString(tc.Function.Arguments)
			}
			if ch.FinishReason != "" {
				out.StopReason = ch.FinishReason
				sawStop = true
			}
		}
	}

	for _, idx := range idxOrder {
		ac := callsByIdx[idx]
		rawArgs := strings.TrimSpace(ac.args.String())
		if rawArgs == "" {
			rawArgs = "{}"
		}
		call := ToolCall{
			ID:        ac.id,
			Name:      ac.name,
			Arguments: json.RawMessage(rawArgs),
		}
		out.ToolCalls = append(out.ToolCalls, call)
		if cb.OnToolUse != nil {
			cb.OnToolUse(call)
		}
	}
	out.Text = textBuf.String()
	out.Thinking = thinkingBuf.String()
	if !sawStop && out.Text == "" && len(out.ToolCalls) == 0 {
		out.IncompleteStream = true
	}
	return out, scanner.Err()
}

// ── Scripted Provider (Deterministic Testing & E2E Harness) ──────────────────

type ScriptedStep func(req StreamRequest) (StreamResult, error)

type ScriptedProvider struct {
	mu    sync.Mutex
	steps []ScriptedStep
	idx   int
	Reqs  []StreamRequest
}

func NewScriptedProvider(steps ...ScriptedStep) *ScriptedProvider {
	return &ScriptedProvider{steps: steps}
}

func (s *ScriptedProvider) StreamTurn(ctx context.Context, req StreamRequest, cb StreamCallbacks) (StreamResult, error) {
	s.mu.Lock()
	s.Reqs = append(s.Reqs, req)
	if s.idx >= len(s.steps) {
		s.mu.Unlock()
		return StreamResult{Text: "Done."}, nil
	}
	step := s.steps[s.idx]
	s.idx++
	s.mu.Unlock()

	res, err := step(req)
	if err != nil {
		return StreamResult{}, err
	}
	if res.Thinking != "" && len(res.StreamedThinking) == 0 {
		res.StreamedThinking = []session.StreamedThinkingPart{
			{BlockIndex: 0, TextOffset: 0, Text: res.Thinking},
		}
	}
	if cb.OnThinkingDelta != nil {
		for _, part := range res.StreamedThinking {
			if part.Text != "" {
				cb.OnThinkingDelta(part.Text)
			}
		}
	}
	if res.Text != "" && cb.OnTextDelta != nil {
		cb.OnTextDelta(res.Text)
	}
	for _, tc := range res.ToolCalls {
		if cb.OnToolUse != nil {
			cb.OnToolUse(tc)
		}
	}
	return res, nil
}
