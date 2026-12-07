package ecosystem

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/curu-labs/vcoder-cloud/internal/llm"
)

const (
	AnthropicDefaultWebSearchBaseURL = "https://api.anthropic.com"
	AnthropicDefaultWebSearchModel   = "claude-sonnet-4-6"
	BraveWebSearchEndpoint           = "https://api.search.brave.com/res/v1/web/search"

	anthropicWebSearchTimeout  = 90 * time.Second
	braveWebSearchTimeout      = 10 * time.Second
	maxWebSearchRespBytes      = 1_000_000
	defaultAnthropicMaxResults = 8
	defaultBraveMaxResults     = 5
)

type WebSearchBackend string

const (
	WebSearchAnthropic WebSearchBackend = "anthropic"
	WebSearchBrave     WebSearchBackend = "brave"
)

type WebSearchConfig struct {
	Enabled        bool
	Backend        WebSearchBackend
	BaseURL        string
	Model          string
	APIKey         string
	CredentialKind string // "authToken" (Authorization: Bearer) | "apiKey" (x-api-key)
	MaxResults     int
	HTTPClient     *http.Client
}

type WebSearchInput struct {
	Query          string   `json:"query"`
	AllowedDomains []string `json:"allowed_domains,omitempty"`
	BlockedDomains []string `json:"blocked_domains,omitempty"`
}

type OutboundSearchPreview struct {
	Destination    string   `json:"destination"`
	Query          string   `json:"query"`
	AllowedDomains []string `json:"allowed_domains,omitempty"`
	BlockedDomains []string `json:"blocked_domains,omitempty"`
	MaxResults     int      `json:"max_results"`
}

type WebSearchManager struct {
	cfg    WebSearchConfig
	client *http.Client
}

var secretQueryRules = []struct {
	id      string
	pattern *regexp.Regexp
}{
	{id: "openai_or_anthropic_key", pattern: regexp.MustCompile(`\bsk-[A-Za-z0-9_-]{16,}\b`)},
	{id: "aws_access_key", pattern: regexp.MustCompile(`\bAKIA[0-9A-Z]{16}\b`)},
	{id: "github_token", pattern: regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9_]{20,}\b`)},
	{id: "bearer_token", pattern: regexp.MustCompile(`(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}`)},
	{id: "private_key", pattern: regexp.MustCompile(`-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----`)},
	{id: "jwt_token", pattern: regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b`)},
}

var domainSyntaxRE = regexp.MustCompile(`^(?:[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}$`)

func IsWebSearchEnvEnabled(getenv func(string) string) bool {
	if getenv == nil {
		getenv = os.Getenv
	}
	raw := strings.ToLower(strings.TrimSpace(getenv("VCODER_WEBSEARCH_ENABLED")))
	switch raw {
	case "false", "0", "no", "off":
		return false
	default:
		return true
	}
}

// NewWebSearchFromEnv resolves trusted Anthropic Messages WebSearch or Brave Search settings from flags/env.
// Mirrors `packages/agent-core/src/settings/resolvedSettings.ts`: fail-closed when no trusted credential exists.
func NewWebSearchFromEnv(backendFlag, baseURLFlag, modelFlag string, maxResults int, getenv func(string) string) *WebSearchManager {
	if getenv == nil {
		getenv = os.Getenv
	}
	if !IsWebSearchEnvEnabled(getenv) {
		return nil
	}

	backend := WebSearchBackend(strings.ToLower(strings.TrimSpace(backendFlag)))
	baseURL := strings.TrimSpace(baseURLFlag)
	if baseURL == "" {
		baseURL = strings.TrimSpace(getenv("VBOT_WEBSEARCH_BASE_URL"))
	}
	if baseURL == "" {
		baseURL = strings.TrimSpace(getenv("VCODER_WEBSEARCH_BASE_URL"))
	}
	if baseURL == "" {
		baseURL = AnthropicDefaultWebSearchBaseURL
	}
	model := strings.TrimSpace(modelFlag)
	if model == "" {
		model = strings.TrimSpace(getenv("VBOT_WEBSEARCH_MODEL"))
	}
	if model == "" {
		model = strings.TrimSpace(getenv("VCODER_WEBSEARCH_MODEL"))
	}
	if model == "" {
		model = AnthropicDefaultWebSearchModel
	}

	wsAuthTok := strings.TrimSpace(getenv("VBOT_WEBSEARCH_AUTH_TOKEN"))
	if wsAuthTok == "" {
		wsAuthTok = strings.TrimSpace(getenv("VCODER_WEBSEARCH_AUTH_TOKEN"))
	}
	if wsAuthTok == "" {
		wsAuthTok = strings.TrimSpace(getenv("ANTHROPIC_AUTH_TOKEN"))
	}
	wsAPIKey := strings.TrimSpace(getenv("VBOT_WEBSEARCH_API_KEY"))
	if wsAPIKey == "" {
		wsAPIKey = strings.TrimSpace(getenv("VCODER_WEBSEARCH_API_KEY"))
	}
	if wsAPIKey == "" {
		wsAPIKey = strings.TrimSpace(getenv("ANTHROPIC_API_KEY"))
	}
	braveKey := strings.TrimSpace(getenv("BRAVE_SEARCH_API_KEY"))

	switch backend {
	case WebSearchBrave:
		if braveKey == "" {
			return nil
		}
		if maxResults <= 0 {
			maxResults = defaultBraveMaxResults
		}
		return NewWebSearchManager(WebSearchConfig{
			Enabled:    true,
			Backend:    WebSearchBrave,
			APIKey:     braveKey,
			MaxResults: maxResults,
		})
	case WebSearchAnthropic, "":
		if wsAuthTok != "" || wsAPIKey != "" {
			credKind := "apiKey"
			secret := wsAPIKey
			if wsAuthTok != "" {
				credKind = "authToken"
				secret = wsAuthTok
			}
			if maxResults <= 0 {
				maxResults = defaultAnthropicMaxResults
			}
			return NewWebSearchManager(WebSearchConfig{
				Enabled:        true,
				Backend:        WebSearchAnthropic,
				BaseURL:        strings.TrimRight(baseURL, "/"),
				Model:          model,
				APIKey:         secret,
				CredentialKind: credKind,
				MaxResults:     maxResults,
			})
		}
		if backend == "" && braveKey != "" {
			if maxResults <= 0 {
				maxResults = defaultBraveMaxResults
			}
			return NewWebSearchManager(WebSearchConfig{
				Enabled:    true,
				Backend:    WebSearchBrave,
				APIKey:     braveKey,
				MaxResults: maxResults,
			})
		}
	}
	return nil
}

func NewWebSearchManager(cfg WebSearchConfig) *WebSearchManager {
	if cfg.Backend == WebSearchAnthropic {
		if cfg.BaseURL == "" {
			cfg.BaseURL = AnthropicDefaultWebSearchBaseURL
		}
		cfg.BaseURL = strings.TrimRight(cfg.BaseURL, "/")
		if cfg.Model == "" {
			cfg.Model = AnthropicDefaultWebSearchModel
		}
		if cfg.MaxResults <= 0 {
			cfg.MaxResults = defaultAnthropicMaxResults
		}
	} else if cfg.Backend == WebSearchBrave && cfg.MaxResults <= 0 {
		cfg.MaxResults = defaultBraveMaxResults
	}

	var hc http.Client
	if cfg.HTTPClient != nil {
		hc = *cfg.HTTPClient
	}
	hc.CheckRedirect = func(_ *http.Request, _ []*http.Request) error {
		return errors.New("WebSearch refuses HTTP redirects")
	}
	return &WebSearchManager{
		cfg:    cfg,
		client: &hc,
	}
}

func (m *WebSearchManager) Enabled() bool {
	return m != nil && m.cfg.Enabled && strings.TrimSpace(m.cfg.APIKey) != ""
}

func (m *WebSearchManager) Endpoint() string {
	if m.cfg.Backend == WebSearchBrave {
		return BraveWebSearchEndpoint
	}
	return strings.TrimRight(m.cfg.BaseURL, "/") + "/v1/messages"
}

func (m *WebSearchManager) ToolSpec(now time.Time) llm.ToolSpec {
	if now.IsZero() {
		now = time.Now()
	}
	monthYear := now.Format("January 2006")
	return llm.ToolSpec{
		Name: "WebSearch",
		Description: fmt.Sprintf(`- Allows VCoder to search the web and use the results to inform responses
- Provides up-to-date information for current events and recent data
- Returns search result information formatted as search result blocks, including links as markdown hyperlinks
- Use this tool for accessing information beyond the model's knowledge cutoff
- Searches are performed automatically within a single API call

CRITICAL REQUIREMENT - You MUST follow this:
  - After answering the user's question, you MUST include a "Sources:" section at the end of your response
  - In the Sources section, list all relevant URLs from the search results as markdown hyperlinks: [Title](URL)
  - This is MANDATORY - never skip including sources in your response

Usage notes:
  - Domain filtering is supported to include or block specific websites

IMPORTANT - Use the correct year in search queries:
  - The current month is %s. You MUST use this year when searching for recent information, documentation, or current events.`, monthYear),
		InputSchema: json.RawMessage(`{"type":"object","properties":{"query":{"type":"string","minLength":2,"description":"The search query to use"},"allowed_domains":{"type":"array","items":{"type":"string"},"description":"Only include search results from these domains"},"blocked_domains":{"type":"array","items":{"type":"string"},"description":"Never include search results from these domains"}},"required":["query"],"additionalProperties":false}`),
	}
}

func ValidateWebSearchQuery(query string) (string, error) {
	norm := strings.TrimSpace(query)
	runeCount := len([]rune(norm))
	if runeCount < 2 || runeCount > 500 || strings.ContainsAny(norm, "\r\n\x00") {
		return "", errors.New("WebSearch query must be a single line between 2 and 500 characters.")
	}
	for _, rule := range secretQueryRules {
		if rule.pattern.MatchString(norm) {
			return "", fmt.Errorf("WebSearch query blocked by local outbound-data rule: %s.", rule.id)
		}
	}
	symbols := 0
	totalRunes := 0
	for _, r := range norm {
		totalRunes++
		if !unicode.IsLetter(r) && !unicode.IsNumber(r) && !unicode.IsSpace(r) && !strings.ContainsRune(".,!?'-", r) {
			symbols++
		}
	}
	if totalRunes >= 80 && float64(symbols)/float64(totalRunes) > 0.3 {
		return "", errors.New("WebSearch query blocked by local outbound-data rule: high_symbol_density.")
	}
	return norm, nil
}

func normalizeDomains(domains []string) ([]string, error) {
	if len(domains) == 0 {
		return nil, nil
	}
	out := make([]string, 0, len(domains))
	seen := make(map[string]bool, len(domains))
	for _, raw := range domains {
		d := strings.ToLower(strings.TrimSpace(raw))
		if d == "" {
			continue
		}
		if !domainSyntaxRE.MatchString(d) {
			return nil, fmt.Errorf("invalid WebSearch domain filter: %q", raw)
		}
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out, nil
}

func (m *WebSearchManager) ValidateAndPreview(rawArgs json.RawMessage) (OutboundSearchPreview, WebSearchInput, error) {
	if !m.Enabled() {
		return OutboundSearchPreview{}, WebSearchInput{}, errors.New("WebSearch is unavailable: no trusted search backend is configured.")
	}
	var in WebSearchInput
	if err := json.Unmarshal(rawArgs, &in); err != nil {
		return OutboundSearchPreview{}, WebSearchInput{}, fmt.Errorf("invalid WebSearch input: %w", err)
	}
	q, err := ValidateWebSearchQuery(in.Query)
	if err != nil {
		return OutboundSearchPreview{}, WebSearchInput{}, err
	}
	allowed, err := normalizeDomains(in.AllowedDomains)
	if err != nil {
		return OutboundSearchPreview{}, WebSearchInput{}, err
	}
	blocked, err := normalizeDomains(in.BlockedDomains)
	if err != nil {
		return OutboundSearchPreview{}, WebSearchInput{}, err
	}
	if len(allowed) > 0 && len(blocked) > 0 {
		return OutboundSearchPreview{}, WebSearchInput{}, errors.New("WebSearch cannot specify both allowed_domains and blocked_domains.")
	}
	normalized := WebSearchInput{
		Query:          q,
		AllowedDomains: allowed,
		BlockedDomains: blocked,
	}
	preview := OutboundSearchPreview{
		Destination:    m.Endpoint(),
		Query:          q,
		AllowedDomains: allowed,
		BlockedDomains: blocked,
		MaxResults:     m.cfg.MaxResults,
	}
	return preview, normalized, nil
}

func (m *WebSearchManager) Execute(ctx context.Context, rawArgs json.RawMessage) (string, error) {
	_, input, err := m.ValidateAndPreview(rawArgs)
	if err != nil {
		return "", err
	}
	if m.cfg.Backend == WebSearchBrave {
		return m.executeBrave(ctx, input)
	}
	return m.executeAnthropicSearch(ctx, input)
}

func (m *WebSearchManager) executeAnthropicSearch(ctx context.Context, input WebSearchInput) (string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, anthropicWebSearchTimeout)
	defer cancel()

	toolSpec := map[string]any{
		"type":     "web_search_20250305",
		"name":     "web_search",
		"max_uses": m.cfg.MaxResults,
	}
	if len(input.AllowedDomains) > 0 {
		toolSpec["allowed_domains"] = input.AllowedDomains
	}
	if len(input.BlockedDomains) > 0 {
		toolSpec["blocked_domains"] = input.BlockedDomains
	}

	payload, err := json.Marshal(map[string]any{
		"model":      m.cfg.Model,
		"max_tokens": 4096,
		"stream":     true,
		"system":     "You are an assistant for performing a web search tool use",
		"messages": []map[string]any{
			{
				"role":    "user",
				"content": "Perform a web search for the query: " + input.Query,
			},
		},
		"tools": []map[string]any{toolSpec},
	})
	if err != nil {
		return "", err
	}

	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodPost, m.Endpoint(), bytes.NewReader(payload))
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Accept", "text/event-stream, application/json")
	httpReq.Header.Set("Content-Type", "application/json")
	httpReq.Header.Set("anthropic-version", "2023-06-01")
	httpReq.Header.Set("anthropic-beta", "web-search-2025-03-05")
	if m.cfg.CredentialKind == "authToken" {
		httpReq.Header.Set("Authorization", "Bearer "+m.cfg.APIKey)
	} else {
		httpReq.Header.Set("x-api-key", m.cfg.APIKey)
	}

	resp, err := m.client.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return "", errors.New("WebSearch refuses HTTP redirects")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("WebSearch backend returned HTTP %d.", resp.StatusCode)
	}

	rawBody, err := readBoundedBody(resp.Body, resp.ContentLength, maxWebSearchRespBytes)
	if err != nil {
		return "", err
	}
	blocks, err := parseAnthropicSearchBlocks(rawBody, resp.Header.Get("Content-Type"))
	if err != nil {
		return "", err
	}
	return formatAnthropicSearchOutput(blocks, input.Query), nil
}

func (m *WebSearchManager) executeBrave(ctx context.Context, input WebSearchInput) (string, error) {
	reqCtx, cancel := context.WithTimeout(ctx, braveWebSearchTimeout)
	defer cancel()

	q := input.Query
	if len(input.AllowedDomains) > 0 {
		parts := make([]string, len(input.AllowedDomains))
		for i, d := range input.AllowedDomains {
			parts[i] = "site:" + d
		}
		q += " (" + strings.Join(parts, " OR ") + ")"
	} else if len(input.BlockedDomains) > 0 {
		for _, d := range input.BlockedDomains {
			q += " -site:" + d
		}
	}

	u, err := url.Parse(BraveWebSearchEndpoint)
	if err != nil {
		return "", err
	}
	qv := u.Query()
	qv.Set("q", q)
	qv.Set("count", fmt.Sprintf("%d", m.cfg.MaxResults))
	u.RawQuery = qv.Encode()

	httpReq, err := http.NewRequestWithContext(reqCtx, http.MethodGet, u.String(), nil)
	if err != nil {
		return "", err
	}
	httpReq.Header.Set("Accept", "application/json")
	httpReq.Header.Set("x-subscription-token", m.cfg.APIKey)

	resp, err := m.client.Do(httpReq)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 300 && resp.StatusCode < 400 {
		return "", errors.New("WebSearch refuses HTTP redirects")
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return "", fmt.Errorf("WebSearch backend returned HTTP %d.", resp.StatusCode)
	}

	rawBody, err := readBoundedBody(resp.Body, resp.ContentLength, maxWebSearchRespBytes)
	if err != nil {
		return "", err
	}
	var parsed struct {
		Web struct {
			Results []struct {
				Title       string `json:"title"`
				URL         string `json:"url"`
				Description string `json:"description"`
			} `json:"results"`
		} `json:"web"`
	}
	if err := json.Unmarshal([]byte(rawBody), &parsed); err != nil {
		return "", errors.New("WebSearch backend returned an invalid JSON response.")
	}

	type braveHit struct {
		Title   string `json:"title"`
		URL     string `json:"url"`
		Snippet string `json:"snippet"`
	}
	hits := make([]braveHit, 0, m.cfg.MaxResults)
	for _, item := range parsed.Web.Results {
		if len(hits) >= m.cfg.MaxResults {
			break
		}
		if strings.TrimSpace(item.Title) == "" || strings.TrimSpace(item.URL) == "" {
			continue
		}
		pu, err := url.Parse(item.URL)
		if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") {
			continue
		}
		hits = append(hits, braveHit{
			Title:   clipRunes(item.Title, 500),
			URL:     pu.String(),
			Snippet: clipRunes(item.Description, 2000),
		})
	}
	outBytes, _ := json.Marshal(map[string]any{
		"backend": "brave",
		"results": hits,
	})
	return string(outBytes), nil
}

type anthropicSearchBlock struct {
	Type      string          `json:"type"`
	Text      string          `json:"text"`
	ToolUseID string          `json:"tool_use_id"`
	Content   json.RawMessage `json:"content"`
}

func parseAnthropicSearchBlocks(rawText, contentType string) ([]anthropicSearchBlock, error) {
	trimmed := strings.TrimSpace(rawText)
	isSSE := strings.Contains(strings.ToLower(contentType), "text/event-stream") ||
		strings.HasPrefix(trimmed, "event:") ||
		strings.HasPrefix(trimmed, "data:")

	if !isSSE {
		var parsed struct {
			Content []anthropicSearchBlock `json:"content"`
		}
		if err := json.Unmarshal([]byte(rawText), &parsed); err != nil {
			return nil, errors.New("WebSearch backend returned an invalid JSON response.")
		}
		return parsed.Content, nil
	}

	normalized := strings.ReplaceAll(rawText, "\r\n", "\n")
	frames := strings.Split(normalized, "\n\n")
	byIndex := make(map[int]*anthropicSearchBlock)
	maxIdx := -1

	for _, frame := range frames {
		var dataLines []string
		for _, line := range strings.Split(frame, "\n") {
			if strings.HasPrefix(line, "data:") {
				dataLines = append(dataLines, strings.TrimLeft(line[5:], " \t"))
			}
		}
		if len(dataLines) == 0 {
			continue
		}
		payload := strings.TrimSpace(strings.Join(dataLines, "\n"))
		if payload == "" || payload == "[DONE]" {
			continue
		}
		var evt struct {
			Type         string               `json:"type"`
			Index        *int                 `json:"index"`
			ContentBlock anthropicSearchBlock `json:"content_block"`
			Delta        struct {
				Type string `json:"type"`
				Text string `json:"text"`
			} `json:"delta"`
		}
		if err := json.Unmarshal([]byte(payload), &evt); err != nil {
			return nil, errors.New("WebSearch backend returned an invalid SSE payload.")
		}
		if evt.Index == nil {
			continue
		}
		idx := *evt.Index
		if idx > maxIdx {
			maxIdx = idx
		}
		switch evt.Type {
		case "content_block_start":
			cp := evt.ContentBlock
			byIndex[idx] = &cp
		case "content_block_delta":
			if evt.Delta.Type == "text_delta" {
				cur, ok := byIndex[idx]
				if !ok {
					cur = &anthropicSearchBlock{Type: "text"}
					byIndex[idx] = cur
				}
				cur.Text += evt.Delta.Text
			}
		}
	}

	var out []anthropicSearchBlock
	for i := 0; i <= maxIdx; i++ {
		if b, ok := byIndex[i]; ok {
			out = append(out, *b)
		}
	}
	return out, nil
}

func formatAnthropicSearchOutput(blocks []anthropicSearchBlock, query string) string {
	type linkHit struct {
		Title string `json:"title"`
		URL   string `json:"url"`
	}
	type entryItem struct {
		isLinks bool
		text    string
		links   []linkHit
	}

	var entries []entryItem
	var textAcc strings.Builder
	inText := true

	for _, block := range blocks {
		switch block.Type {
		case "server_tool_use":
			if inText {
				inText = false
				if t := strings.TrimSpace(textAcc.String()); t != "" {
					entries = append(entries, entryItem{text: t})
				}
				textAcc.Reset()
			}
		case "web_search_tool_result":
			var rawList []struct {
				Title string `json:"title"`
				URL   string `json:"url"`
			}
			if err := json.Unmarshal(block.Content, &rawList); err != nil {
				var errObj struct {
					ErrorCode string `json:"error_code"`
				}
				_ = json.Unmarshal(block.Content, &errObj)
				code := errObj.ErrorCode
				if code == "" {
					code = "unavailable"
				}
				entries = append(entries, entryItem{text: "Web search error: " + code})
				continue
			}
			hits := make([]linkHit, 0, len(rawList))
			for _, raw := range rawList {
				if strings.TrimSpace(raw.Title) == "" || strings.TrimSpace(raw.URL) == "" {
					continue
				}
				pu, err := url.Parse(raw.URL)
				if err != nil || (pu.Scheme != "http" && pu.Scheme != "https") {
					continue
				}
				hits = append(hits, linkHit{
					Title: clipRunes(raw.Title, 500),
					URL:   pu.String(),
				})
			}
			entries = append(entries, entryItem{isLinks: true, links: hits})
		case "text":
			if !inText {
				inText = true
				textAcc.Reset()
			}
			textAcc.WriteString(block.Text)
		}
	}
	if t := strings.TrimSpace(textAcc.String()); t != "" {
		entries = append(entries, entryItem{text: t})
	}

	var b strings.Builder
	fmt.Fprintf(&b, "Web search results for query: %q\n\n", query)
	for _, e := range entries {
		if !e.isLinks {
			b.WriteString(e.text)
			b.WriteString("\n\n")
		} else if len(e.links) > 0 {
			rawLinks, _ := json.Marshal(e.links)
			b.WriteString("Links: ")
			b.Write(rawLinks)
			b.WriteString("\n\n")
		} else {
			b.WriteString("No links found.\n\n")
		}
	}
	b.WriteString("\nREMINDER: You MUST include the sources above in your response to the user using markdown hyperlinks.")
	return strings.TrimSpace(b.String())
}

func readBoundedBody(r io.Reader, contentLength int64, maxBytes int64) (string, error) {
	if contentLength > maxBytes {
		return "", errors.New("WebSearch backend response exceeded the size limit.")
	}
	data, err := io.ReadAll(io.LimitReader(r, maxBytes+1))
	if err != nil {
		return "", err
	}
	if int64(len(data)) > maxBytes {
		return "", errors.New("WebSearch backend response exceeded the size limit.")
	}
	return string(data), nil
}

func clipRunes(s string, limit int) string {
	r := []rune(s)
	if len(r) <= limit {
		return s
	}
	return string(r[:limit])
}
