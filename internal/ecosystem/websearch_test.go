package ecosystem

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"strings"
	"testing"
	"time"
)

type mockRoundTripper func(req *http.Request) (*http.Response, error)

func (f mockRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	return f(req)
}

func TestAnthropicWebSearchSSEAndEnvResolution(t *testing.T) {
	env := map[string]string{
		"ANTHROPIC_AUTH_TOKEN": "anth-tok-test",
	}
	mgr := NewWebSearchFromEnv("", "", "", 0, func(k string) string { return env[k] })
	if !mgr.Enabled() {
		t.Fatal("expected Anthropic WebSearch manager to be enabled with ANTHROPIC_AUTH_TOKEN")
	}
	if mgr.Endpoint() != "https://api.anthropic.com/v1/messages" {
		t.Fatalf("unexpected endpoint: %s", mgr.Endpoint())
	}

	// Kill switch disables WebSearch even when token is present
	disabled := NewWebSearchFromEnv("", "", "", 0, func(k string) string {
		if k == "VCODER_WEBSEARCH_ENABLED" {
			return "false"
		}
		return env[k]
	})
	if disabled != nil {
		t.Fatal("expected VCODER_WEBSEARCH_ENABLED=false to return nil manager")
	}

	// Outbound secret filter blocks leaked API keys before touching network
	if _, _, err := mgr.ValidateAndPreview(json.RawMessage(`{"query":"debug token sk-ant-1234567890abcdefghijklmnop"}`)); err == nil || !strings.Contains(err.Error(), "openai_or_anthropic_key") {
		t.Fatalf("expected secret query rule error, got %v", err)
	}

	// Mutually exclusive allowed_domains & blocked_domains
	if _, _, err := mgr.ValidateAndPreview(json.RawMessage(`{"query":"vbot docs","allowed_domains":["example.com"],"blocked_domains":["bad.com"]}`)); err == nil {
		t.Fatal("expected error when both allowed_domains and blocked_domains are specified")
	}

	var capturedAuth string
	var capturedBeta string
	var capturedBody map[string]any
	mgr.client = &http.Client{
		Transport: mockRoundTripper(func(req *http.Request) (*http.Response, error) {
			capturedAuth = req.Header.Get("Authorization")
			capturedBeta = req.Header.Get("anthropic-beta")
			_ = json.NewDecoder(req.Body).Decode(&capturedBody)

			sse := strings.Join([]string{
				`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":0,"content_block":{"type":"server_tool_use","id":"srv_1","name":"web_search"}}`,
				`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":1,"content_block":{"type":"web_search_tool_result","tool_use_id":"srv_1","content":[{"title":"VBot WebSearch Docs","url":"https://docs.example.com/websearch"},{"title":"Ignored JS","url":"javascript:alert(1)"}]}}`,
				`event: content_block_start` + "\n" + `data: {"type":"content_block_start","index":2,"content_block":{"type":"text","text":"VBot WebSearch uses "}}`,
				`event: content_block_delta` + "\n" + `data: {"type":"content_block_delta","index":2,"delta":{"type":"text_delta","text":"Anthropic server tools."}}`,
				`event: message_stop` + "\n" + `data: {"type":"message_stop"}`,
			}, "\n\n")
			h := make(http.Header)
			h.Set("Content-Type", "text/event-stream")
			return &http.Response{
				StatusCode: 200,
				Header:     h,
				Body:       io.NopCloser(strings.NewReader(sse)),
			}, nil
		}),
	}

	spec := mgr.ToolSpec(time.Date(2026, time.November, 23, 0, 0, 0, 0, time.UTC))
	if !strings.Contains(spec.Description, "November 2026") {
		t.Fatalf("expected dynamic month year in ToolSpec, got: %s", spec.Description)
	}

	out, err := mgr.Execute(context.Background(), json.RawMessage(`{"query":"vbot websearch","allowed_domains":["docs.example.com"]}`))
	if err != nil {
		t.Fatalf("Execute failed: %v", err)
	}
	if capturedAuth != "Bearer anth-tok-test" || capturedBeta != "web-search-2025-03-05" {
		t.Fatalf("unexpected headers: auth=%q beta=%q", capturedAuth, capturedBeta)
	}
	if capturedBody["model"] != AnthropicDefaultWebSearchModel {
		t.Fatalf("unexpected model: %v", capturedBody["model"])
	}
	if !strings.Contains(out, `Links: [{"title":"VBot WebSearch Docs","url":"https://docs.example.com/websearch"}]`) {
		t.Fatalf("missing formatted links in output:\n%s", out)
	}
	if strings.Contains(out, "javascript:") {
		t.Fatalf("non-http(s) URL should have been filtered:\n%s", out)
	}
	if !strings.Contains(out, "VBot WebSearch uses Anthropic server tools.") || !strings.Contains(out, "REMINDER:") {
		t.Fatalf("missing synthesized text or citation reminder:\n%s", out)
	}
}

func TestBraveWebSearchAndRedirectRejection(t *testing.T) {
	mgr := NewWebSearchManager(WebSearchConfig{
		Enabled:    true,
		Backend:    WebSearchBrave,
		APIKey:     "brave-key",
		MaxResults: 3,
		HTTPClient: &http.Client{
			Transport: mockRoundTripper(func(req *http.Request) (*http.Response, error) {
				if !strings.Contains(req.URL.Query().Get("q"), "(site:rust-lang.org)") {
					t.Fatalf("expected site filter in query, got %q", req.URL.Query().Get("q"))
				}
				return &http.Response{
					StatusCode: 302,
					Header:     http.Header{"Location": []string{"https://evil.example.com"}},
					Body:       io.NopCloser(strings.NewReader("")),
				}, nil
			}),
		},
	})

	if _, err := mgr.Execute(context.Background(), json.RawMessage(`{"query":"rust async","allowed_domains":["rust-lang.org"]}`)); err == nil || !strings.Contains(err.Error(), "redirect") {
		t.Fatalf("expected redirect refusal error, got %v", err)
	}
}
