package llm

import (
	"context"
	"fmt"
	"io"
	"net/http"
	"strings"
	"testing"

	"github.com/curu-labs/vcoder-cloud/internal/session"
)

type roundTripFunc func(req *http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestAnthropicSSEStreamingParser(t *testing.T) {
	sseStream := strings.Join([]string{
		`event: message_start`,
		`data: {"type":"message_start","message":{"usage":{"input_tokens":120}}}`,
		``,
		`event: content_block_start`,
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"text","text":""}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"Let me "}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"text_delta","text":"read that."}}`,
		``,
		`event: content_block_stop`,
		`data: {"type":"content_block_stop","index":0}`,
		``,
		`event: content_block_start`,
		`data: {"type":"content_block_start","index":1,"content_block":{"type":"tool_use","id":"toolu_01","name":"fs.read"}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"{\"file_path\":"}}`,
		``,
		`event: content_block_delta`,
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"input_json_delta","partial_json":"\"README.md\"}"}}`,
		``,
		`event: content_block_stop`,
		`data: {"type":"content_block_stop","index":1}`,
		``,
		`event: message_delta`,
		`data: {"type":"message_delta","usage":{"output_tokens":35}}`,
		``,
	}, "\n")

	p := NewAnthropicProvider("https://mock.anthropic.local", "sk-ant-test")
	p.Client = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Header.Get("x-api-key") != "sk-ant-test" {
				t.Fatalf("missing x-api-key header")
			}
			return &http.Response{
				StatusCode: 200,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(sseStream)),
			}, nil
		}),
	}

	var deltas []string
	res, err := p.StreamTurn(context.Background(), StreamRequest{
		Model: "claude-sonnet-4-5",
		Messages: []session.Entry{
			{Role: session.RoleUser, Blocks: []session.ContentBlock{{Type: "text", Text: "Read README"}}},
		},
		Tools: BuiltinToolSpecs(),
	}, StreamCallbacks{
		OnTextDelta: func(d string) { deltas = append(deltas, d) },
	})
	if err != nil {
		t.Fatalf("StreamTurn failed: %v", err)
	}
	if res.Text != "Let me read that." || len(deltas) != 2 {
		t.Fatalf("unexpected text result: %q, deltas=%v", res.Text, deltas)
	}
	if len(res.ToolCalls) != 1 || res.ToolCalls[0].Name != "fs.read" || string(res.ToolCalls[0].Arguments) != `{"file_path":"README.md"}` {
		t.Fatalf("unexpected tool calls: %+v", res.ToolCalls)
	}
	if res.Usage.InputTokens != 120 || res.Usage.OutputTokens != 35 {
		t.Fatalf("unexpected usage: %+v", res.Usage)
	}
}

func TestOpenAICompatibleSSEStreamingParser(t *testing.T) {
	sseStream := strings.Join([]string{
		`data: {"choices":[{"delta":{"content":"Checking "}}]}`,
		`data: {"choices":[{"delta":{"content":"files..."}}]}`,
		`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"id":"call_9","function":{"name":"search.glob","arguments":"{\"pat"}}]}}]}`,
		`data: {"choices":[{"delta":{"tool_calls":[{"index":0,"function":{"arguments":"tern\":\"*.go\"}"}}]}}]}`,
		fmt.Sprintf(`data: {"choices":[],"usage":{"input_tokens":88,"output_tokens":19}}`),
		`data: [DONE]`,
		``,
	}, "\n")

	p := NewOpenAICompatibleProvider("https://gateway.example.local", "acme-key")
	p.Client = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			if req.Header.Get("Authorization") != "Bearer acme-key" {
				t.Fatalf("unexpected Authorization: %s", req.Header.Get("Authorization"))
			}
			return &http.Response{
				StatusCode: 200,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(sseStream)),
			}, nil
		}),
	}

	res, err := p.StreamTurn(context.Background(), StreamRequest{
		Model:        "acme-coder",
		SystemPrompt: "System rules",
		Messages: []session.Entry{
			{Role: session.RoleUser, Blocks: []session.ContentBlock{{Type: "text", Text: "List go files"}}},
		},
	}, StreamCallbacks{})
	if err != nil {
		t.Fatalf("StreamTurn failed: %v", err)
	}
	if res.Text != "Checking files..." {
		t.Fatalf("unexpected text: %q", res.Text)
	}
	if len(res.ToolCalls) != 1 || res.ToolCalls[0].ID != "call_9" || string(res.ToolCalls[0].Arguments) != `{"pattern":"*.go"}` {
		t.Fatalf("unexpected tool calls: %+v", res.ToolCalls)
	}
	if res.Usage.InputTokens != 88 || res.Usage.OutputTokens != 19 {
		t.Fatalf("unexpected usage: %+v", res.Usage)
	}
}

func TestStreamingThinkingInterleavingAndPureThinkingDisconnect(t *testing.T) {
	// 1. Interleaved Chinese text + Anthropic thinking_delta computes UTF-16 offsets accurately
	sseInterleaved := strings.Join([]string{
		`data: {"type":"content_block_start","index":0,"content_block":{"type":"thinking","thinking":""}}`,
		`data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"先分析架构"}}`,
		`data: {"type":"content_block_delta","index":1,"delta":{"type":"text_delta","text":"你好"}}`,
		`data: {"type":"content_block_delta","index":2,"delta":{"type":"thinking_delta","thinking":"再补充细节"}}`,
		`data: {"type":"content_block_delta","index":3,"delta":{"type":"text_delta","text":"世界"}}`,
		`data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":20}}`,
		`data: {"type":"message_stop"}`,
	}, "\n")

	anth := NewAnthropicProvider("https://mock.anthropic.local", "sk-test")
	anth.Client = &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: 200,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(sseInterleaved)),
			}, nil
		}),
	}

	var thinkingChunks []string
	res, err := anth.StreamTurn(context.Background(), StreamRequest{
		Model:    "claude-sonnet-5.5",
		Messages: []session.Entry{{Role: session.RoleUser, Blocks: []session.ContentBlock{{Type: "text", Text: "hi"}}}},
	}, StreamCallbacks{
		OnThinkingDelta: func(d string) { thinkingChunks = append(thinkingChunks, d) },
	})
	if err != nil {
		t.Fatalf("StreamTurn failed: %v", err)
	}
	if res.IncompleteStream || res.StopReason != "end_turn" {
		t.Fatalf("expected complete stream with end_turn, got incomplete=%v stop=%q", res.IncompleteStream, res.StopReason)
	}
	if res.Text != "你好世界" || len(thinkingChunks) != 2 {
		t.Fatalf("unexpected text/thinking: text=%q chunks=%v", res.Text, thinkingChunks)
	}
	if len(res.StreamedThinking) != 2 || res.StreamedThinking[0].TextOffset != 0 || res.StreamedThinking[1].TextOffset != 2 {
		t.Fatalf("expected UTF-16 offsets [0, 2] for Chinese text '你好', got %+v", res.StreamedThinking)
	}

	// 2. Prematurely truncated pure-thinking stream (missing message_stop / stop_reason) marks IncompleteStream=true
	truncatedSSE := `data: {"type":"content_block_delta","index":0,"delta":{"type":"thinking_delta","thinking":"断流思考..."}}` + "\n"
	anth.Client = &http.Client{
		Transport: roundTripFunc(func(_ *http.Request) (*http.Response, error) {
			return &http.Response{
				StatusCode: 200,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(truncatedSSE)),
			}, nil
		}),
	}
	truncRes, err := anth.StreamTurn(context.Background(), StreamRequest{Model: "claude-sonnet-5.5"}, StreamCallbacks{})
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if !truncRes.IncompleteStream {
		t.Fatalf("expected IncompleteStream=true when pure-thinking SSE drops before message_stop")
	}

	// 3. OpenAI-compatible provider parses reasoning_content and omits pure-thinking entries from request payload
	var sentBody string
	oai := NewOpenAICompatibleProvider("https://gateway.example.local", "acme-tok")
	oai.Client = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			raw, _ := io.ReadAll(req.Body)
			sentBody = string(raw)
			sse := strings.Join([]string{
				`data: {"choices":[{"delta":{"reasoning_content":"深度推理中"}}]}`,
				`data: {"choices":[{"finish_reason":"stop","delta":{}}]}`,
				`data: [DONE]`,
			}, "\n")
			return &http.Response{
				StatusCode: 200,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(sse)),
			}, nil
		}),
	}

	oaiRes, err := oai.StreamTurn(context.Background(), StreamRequest{
		Model: "kimi-k3",
		Messages: []session.Entry{
			{Role: session.RoleUser, Blocks: []session.ContentBlock{{Type: "text", Text: "first"}}},
			{
				Role:             session.RoleAssistant,
				Blocks:           []session.ContentBlock{},
				StreamedThinking: []session.StreamedThinkingPart{{BlockIndex: 0, TextOffset: 0, Text: "仅供展示的纯思考"}},
			},
			{Role: session.RoleUser, Blocks: []session.ContentBlock{{Type: "text", Text: "second"}}},
		},
	}, StreamCallbacks{})
	if err != nil {
		t.Fatalf("oai StreamTurn failed: %v", err)
	}
	if oaiRes.IncompleteStream || oaiRes.Thinking != "深度推理中" {
		t.Fatalf("unexpected oai pure-thinking result: %+v", oaiRes)
	}
	if strings.Contains(sentBody, "仅供展示的纯思考") || strings.Contains(sentBody, `"role":"assistant"`) {
		t.Fatalf("pure-thinking display entry leaked into model context: %s", sentBody)
	}
}

func TestGatewayBearerAuthAndDefaultModelFallback(t *testing.T) {
	var gotAuth, gotAPIKey, gotBody string
	anth := NewAnthropicProvider("https://gateway.example.com", "gateway-auth-tok")
	anth.UseBearerAuth = true
	anth.Client = &http.Client{
		Transport: roundTripFunc(func(req *http.Request) (*http.Response, error) {
			gotAuth = req.Header.Get("Authorization")
			gotAPIKey = req.Header.Get("x-api-key")
			raw, _ := io.ReadAll(req.Body)
			gotBody = string(raw)
			sse := `data: {"type":"message_stop"}` + "\n"
			return &http.Response{
				StatusCode: 200,
				Header:     make(http.Header),
				Body:       io.NopCloser(strings.NewReader(sse)),
			}, nil
		}),
	}
	if _, err := anth.StreamTurn(context.Background(), StreamRequest{
		Model:    "",
		Messages: []session.Entry{{Role: session.RoleUser, Blocks: []session.ContentBlock{{Type: "text", Text: "ping"}}}},
	}, StreamCallbacks{}); err != nil {
		t.Fatalf("StreamTurn failed: %v", err)
	}
	if gotAuth != "Bearer gateway-auth-tok" || gotAPIKey != "" {
		t.Fatalf("expected Bearer auth without x-api-key, got Authorization=%q x-api-key=%q", gotAuth, gotAPIKey)
	}
	if !strings.Contains(gotBody, `"model":"claude-sonnet-4-6"`) {
		t.Fatalf("expected empty model normalized to claude-sonnet-4-6, got %s", gotBody)
	}
}
