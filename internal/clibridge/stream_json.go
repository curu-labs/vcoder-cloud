package clibridge

import (
	"encoding/json"
	"fmt"
	"strings"
)

// CLIControlRequest represents a `{"type":"control_request",...}` frame emitted
// by `vcoder -p --permission-prompt-tool stdio --output-format stream-json`.
type CLIControlRequest struct {
	RequestID string          `json:"request_id"`
	Subtype   string          `json:"subtype"`
	ToolName  string          `json:"tool_name,omitempty"`
	ToolUseID string          `json:"tool_use_id,omitempty"`
	Input     json.RawMessage `json:"input,omitempty"`
	Raw       map[string]any  `json:"-"`
}

// ParsedCLILine represents one normalized NDJSON line from `vcoder` stdout.
type ParsedCLILine struct {
	Type           string
	Subtype        string
	SessionID      string
	ControlRequest *CLIControlRequest
	Events         []TaskEventNotification
	IsResult       bool
	IsError        bool
	ResultText     string
	InputTokens    int
	OutputTokens   int
	NumTurns       int
}

// ParseCLIStreamLine decodes one stdout NDJSON line from headless `vcoder` CLI.
func ParseCLIStreamLine(taskID, sessionID string, line []byte) (ParsedCLILine, bool) {
	trimmed := strings.TrimSpace(string(line))
	if trimmed == "" || !strings.HasPrefix(trimmed, "{") {
		return ParsedCLILine{}, false
	}
	var env struct {
		Type      string          `json:"type"`
		Subtype   string          `json:"subtype"`
		SessionID string          `json:"session_id"`
		RequestID string          `json:"request_id"`
		Request   json.RawMessage `json:"request"`
		Message   json.RawMessage `json:"message"`
		Event     json.RawMessage `json:"event"`
		IsError   bool            `json:"is_error"`
		Result    string          `json:"result"`
		NumTurns  int             `json:"num_turns"`
		Usage     *struct {
			InputTokens  int `json:"input_tokens"`
			OutputTokens int `json:"output_tokens"`
		} `json:"usage"`
	}
	if err := json.Unmarshal([]byte(trimmed), &env); err != nil || env.Type == "" {
		return ParsedCLILine{}, false
	}

	out := ParsedCLILine{
		Type:      env.Type,
		Subtype:   env.Subtype,
		SessionID: env.SessionID,
	}
	if out.SessionID == "" {
		out.SessionID = sessionID
	}

	switch env.Type {
	case "system":
		if env.Subtype == "init" {
			out.Events = append(out.Events, TaskEventNotification{
				TaskID:    taskID,
				SessionID: sessionID,
				Kind:      "cli_init",
				Payload:   json.RawMessage(trimmed),
			})
		}

	case "control_request":
		var req struct {
			Subtype   string          `json:"subtype"`
			ToolName  string          `json:"tool_name"`
			ToolUseID string          `json:"tool_use_id"`
			Input     json.RawMessage `json:"input"`
		}
		if json.Unmarshal(env.Request, &req) == nil {
			out.ControlRequest = &CLIControlRequest{
				RequestID: env.RequestID,
				Subtype:   req.Subtype,
				ToolName:  req.ToolName,
				ToolUseID: req.ToolUseID,
				Input:     req.Input,
			}
		}

	case "stream_event":
		var se struct {
			Type  string `json:"type"`
			Delta *struct {
				Type     string `json:"type"`
				Text     string `json:"text"`
				Thinking string `json:"thinking"`
			} `json:"delta"`
		}
		if json.Unmarshal(env.Event, &se) == nil && se.Type == "content_block_delta" && se.Delta != nil {
			switch se.Delta.Type {
			case "text_delta":
				if se.Delta.Text != "" {
					p, _ := json.Marshal(map[string]any{"text": se.Delta.Text})
					out.Events = append(out.Events, TaskEventNotification{
						TaskID:    taskID,
						SessionID: sessionID,
						Kind:      "text_delta",
						Payload:   p,
					})
				}
			case "thinking_delta":
				if se.Delta.Thinking != "" {
					p, _ := json.Marshal(map[string]any{"text": se.Delta.Thinking})
					out.Events = append(out.Events, TaskEventNotification{
						TaskID:    taskID,
						SessionID: sessionID,
						Kind:      "thinking_delta",
						Payload:   p,
					})
				}
			}
		}

	case "assistant":
		var msg struct {
			Content []struct {
				Type     string          `json:"type"`
				Text     string          `json:"text"`
				Thinking string          `json:"thinking"`
				ID       string          `json:"id"`
				Name     string          `json:"name"`
				Input    json.RawMessage `json:"input"`
			} `json:"content"`
		}
		if json.Unmarshal(env.Message, &msg) == nil {
			for _, blk := range msg.Content {
				switch blk.Type {
				case "text":
					if strings.TrimSpace(blk.Text) != "" {
						p, _ := json.Marshal(map[string]any{"text": blk.Text})
						out.Events = append(out.Events, TaskEventNotification{
							TaskID:    taskID,
							SessionID: sessionID,
							Kind:      "assistant_text",
							Payload:   p,
						})
					}
				case "tool_use":
					p, _ := json.Marshal(map[string]any{
						"tool_use_id": blk.ID,
						"tool_name":   blk.Name,
						"input":       blk.Input,
					})
					out.Events = append(out.Events, TaskEventNotification{
						TaskID:    taskID,
						SessionID: sessionID,
						Kind:      "tool_use",
						Payload:   p,
					})
				}
			}
		}

	case "user":
		var msg struct {
			Content []struct {
				Type      string `json:"type"`
				ToolUseID string `json:"tool_use_id"`
				IsError   bool   `json:"is_error"`
				Content   any    `json:"content"`
			} `json:"content"`
		}
		if json.Unmarshal(env.Message, &msg) == nil {
			for _, blk := range msg.Content {
				if blk.Type == "tool_result" {
					p, _ := json.Marshal(map[string]any{
						"tool_use_id": blk.ToolUseID,
						"is_error":    blk.IsError,
						"output":      truncateToolOutput(blk.Content, 4096),
					})
					out.Events = append(out.Events, TaskEventNotification{
						TaskID:    taskID,
						SessionID: sessionID,
						Kind:      "tool_result",
						Payload:   p,
					})
				}
			}
		}

	case "result":
		out.IsResult = true
		out.IsError = env.IsError || env.Subtype == "error_during_execution" || env.Subtype == "error_max_turns"
		out.ResultText = strings.TrimSpace(env.Result)
		out.NumTurns = env.NumTurns
		if env.Usage != nil {
			out.InputTokens = env.Usage.InputTokens
			out.OutputTokens = env.Usage.OutputTokens
		}
		kind := "turn_completed"
		if out.IsError {
			kind = "turn_failed"
		}
		p, _ := json.Marshal(map[string]any{
			"result":        out.ResultText,
			"is_error":      out.IsError,
			"num_turns":     out.NumTurns,
			"input_tokens":  out.InputTokens,
			"output_tokens": out.OutputTokens,
		})
		out.Events = append(out.Events, TaskEventNotification{
			TaskID:    taskID,
			SessionID: sessionID,
			Kind:      kind,
			Payload:   p,
		})
	}

	return out, true
}

func truncateToolOutput(v any, maxLen int) string {
	var s string
	switch x := v.(type) {
	case string:
		s = x
	default:
		b, err := json.Marshal(x)
		if err != nil {
			s = fmt.Sprint(x)
		} else {
			s = string(b)
		}
	}
	if len(s) > maxLen {
		return s[:maxLen] + "... [truncated]"
	}
	return s
}

// BuildCLIUserMessage builds a stream-json user message line for `vcoder` stdin.
func BuildCLIUserMessage(prompt string) ([]byte, error) {
	return json.Marshal(map[string]any{
		"type": "user",
		"message": map[string]any{
			"role":    "user",
			"content": prompt,
		},
	})
}

// BuildCLIInterruptControl builds a `control_request(interrupt)` frame for `vcoder` stdin.
func BuildCLIInterruptControl(reqID string) ([]byte, error) {
	return json.Marshal(map[string]any{
		"type":       "control_request",
		"request_id": reqID,
		"request": map[string]any{
			"subtype": "interrupt",
		},
	})
}

// BuildCLIGateResponse builds a `control_response` frame answering `can_use_tool`
// (including `AskUserQuestion` answers passed via `updatedInput.answers`).
func BuildCLIGateResponse(requestID string, origInput json.RawMessage, req TaskResolveGateParams) ([]byte, error) {
	decision := strings.ToLower(strings.TrimSpace(req.Decision))
	if decision == "deny" {
		msg := strings.TrimSpace(req.Feedback)
		if msg == "" {
			msg = "Action denied by user"
		}
		return json.Marshal(map[string]any{
			"type": "control_response",
			"response": map[string]any{
				"subtype":    "success",
				"request_id": requestID,
				"response": map[string]any{
					"behavior": "deny",
					"message":  msg,
				},
			},
		})
	}

	updated := map[string]any{}
	if len(origInput) > 0 {
		_ = json.Unmarshal(origInput, &updated)
	}
	if len(req.ModifiedArguments) > 0 {
		var mod map[string]any
		if json.Unmarshal(req.ModifiedArguments, &mod) == nil && mod != nil {
			updated = mod
		}
	}
	if len(req.Answers) > 0 {
		updated["answers"] = req.Answers
	}
	return json.Marshal(map[string]any{
		"type": "control_response",
		"response": map[string]any{
			"subtype":    "success",
			"request_id": requestID,
			"response": map[string]any{
				"behavior":     "allow",
				"updatedInput": updated,
			},
		},
	})
}
