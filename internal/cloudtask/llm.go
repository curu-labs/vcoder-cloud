package cloudtask

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/agent-core/llm"
	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
)

// NewLLMProvider builds a model provider: OpenAI-compatible when kind is
// "openai", Anthropic otherwise. An empty Anthropic base URL means the public API.
func NewLLMProvider(kind, baseURL, apiKey string) llm.Provider {
	return NewLLMProviderWithOptions(kind, baseURL, apiKey, false, nil)
}

// NewSafeUserLLMProvider validates a user-supplied BYOK gateway URL against SSRF
// rules (unless allowPrivate is true) and attaches an SSRF-safe HTTP client.
func NewSafeUserLLMProvider(kind, baseURL, apiKey string, allowPrivate bool) (llm.Provider, error) {
	baseURL = strings.TrimSpace(baseURL)
	if baseURL != "" {
		if _, err := ecosystem.ValidateExternalEndpoint(baseURL, allowPrivate); err != nil {
			return nil, fmt.Errorf("invalid BYOK llm_base_url: %w", err)
		}
	}
	hc := ecosystem.NewSafeHTTPClient(120*time.Second, allowPrivate)
	return NewLLMProviderWithOptions(kind, baseURL, apiKey, false, hc), nil
}

// NewLLMProviderWithOptions constructs an Anthropic or OpenAI-compatible provider
// with optional Bearer header mode and custom HTTP client.
func NewLLMProviderWithOptions(kind, baseURL, apiKey string, useBearer bool, httpClient *http.Client) llm.Provider {
	baseURL, apiKey = strings.TrimSpace(baseURL), strings.TrimSpace(apiKey)
	if strings.EqualFold(strings.TrimSpace(kind), "openai") {
		p := llm.NewOpenAICompatibleProvider(baseURL, apiKey)
		if httpClient != nil {
			p.Client = httpClient
		}
		return p
	}
	p := llm.NewAnthropicProvider(baseURL, apiKey)
	p.UseBearerAuth = useBearer
	if httpClient != nil {
		p.Client = httpClient
	}
	return p
}

func firstNonEmptyEnv(getenv func(string) string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

// DefaultModelFromEnv reads the configured default SWE model ID from VCoder or
// standard deployment environment variables.
func DefaultModelFromEnv(getenv func(string) string) string {
	if getenv == nil {
		return ""
	}
	return firstNonEmptyEnv(getenv, "VCODER_DEFAULT_MODEL", "VCODER_MODEL", "VBOT_DEFAULT_MODEL")
}

// LLMProviderFromEnv resolves vcoder-cloudd's platform LLM provider, prioritizing
// standalone VCODER_* settings while remaining compatible with shared gateway envs:
//
//   - VCODER_LLM_PROVIDER / VBOT_LLM_PROVIDER (anthropic | openai) selects protocol;
//     when unset, auto-detects from VCODER_API_KEY / ANTHROPIC_* / OPENAI_*.
//   - VCODER_LLM_BASE_URL / VBOT_LLM_BASE_URL overrides the gateway URL, falling
//     back to ANTHROPIC_BASE_URL or OPENAI_BASE_URL.
func LLMProviderFromEnv(getenv func(string) string) (llm.Provider, string, error) {
	env := func(k string) string { return strings.TrimSpace(getenv(k)) }
	kind := strings.ToLower(firstNonEmptyEnv(getenv, "VCODER_LLM_PROVIDER", "VBOT_LLM_PROVIDER"))
	anthToken := firstNonEmptyEnv(getenv, "VCODER_AUTH_TOKEN", "ANTHROPIC_AUTH_TOKEN", "VBOT_AUTH_TOKEN")
	anthKey := firstNonEmptyEnv(getenv, "VCODER_API_KEY", "ANTHROPIC_API_KEY", "VBOT_API_KEY")
	oaiKey := firstNonEmptyEnv(getenv, "OPENAI_API_KEY", "VCODER_API_KEY", "VBOT_API_KEY")

	switch kind {
	case "":
		switch {
		case anthToken != "" || env("ANTHROPIC_API_KEY") != "" || env("VCODER_API_KEY") != "":
			kind = "anthropic"
		case env("OPENAI_API_KEY") != "":
			kind = "openai"
		default:
			return nil, "", nil
		}
	case "anthropic", "openai":
	default:
		return nil, "", fmt.Errorf("unknown LLM provider %q: want anthropic or openai", kind)
	}

	if kind == "openai" {
		baseURL := firstNonEmptyEnv(getenv, "VCODER_LLM_BASE_URL", "VBOT_LLM_BASE_URL", "OPENAI_BASE_URL")
		if oaiKey == "" {
			oaiKey = anthToken
		}
		return NewLLMProviderWithOptions("openai", baseURL, oaiKey, false, nil), "openai", nil
	}

	baseURL := firstNonEmptyEnv(getenv, "VCODER_LLM_BASE_URL", "VBOT_LLM_BASE_URL", "ANTHROPIC_BASE_URL")
	secret := anthKey
	useBearer := false
	if anthToken != "" {
		secret = anthToken
		useBearer = true
	}
	return NewLLMProviderWithOptions("anthropic", baseURL, secret, useBearer, nil), "anthropic", nil
}
