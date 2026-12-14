package cloudtask

import (
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/agent-core/llm"
	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
)

// PlatformLLMConfig captures vcoder-cloudd's resolved platform-level LLM
// credentials so both the internal engine and /v1/llm-proxy share one source of truth.
type PlatformLLMConfig struct {
	ProviderKind  string
	BaseURL       string
	APIKey        string
	UseBearerAuth bool
	DefaultModel  string
}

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

// DefaultModelFromEnv reads the configured default SWE model ID strictly from
// VCoder Cloud environment variables (never VBOT_*).
func DefaultModelFromEnv(getenv func(string) string) string {
	if getenv == nil {
		return ""
	}
	return firstNonEmptyEnv(getenv, "VCODER_CLOUD_DEFAULT_MODEL", "VCODER_DEFAULT_MODEL", "VCODER_MODEL")
}

// ResolvePlatformLLMConfig resolves vcoder-cloudd's platform LLM configuration
// strictly from VCODER_CLOUD_* / VCODER_* and standard ANTHROPIC_* / OPENAI_*
// variables, without cross-service VBOT_* fallbacks.
func ResolvePlatformLLMConfig(getenv func(string) string) (PlatformLLMConfig, error) {
	if getenv == nil {
		return PlatformLLMConfig{}, nil
	}
	env := func(k string) string { return strings.TrimSpace(getenv(k)) }
	kind := strings.ToLower(firstNonEmptyEnv(getenv, "VCODER_CLOUD_LLM_PROVIDER", "VCODER_LLM_PROVIDER"))
	anthToken := firstNonEmptyEnv(getenv, "VCODER_CLOUD_AUTH_TOKEN", "VCODER_AUTH_TOKEN", "ANTHROPIC_AUTH_TOKEN")
	anthKey := firstNonEmptyEnv(getenv, "VCODER_CLOUD_API_KEY", "VCODER_API_KEY", "ANTHROPIC_API_KEY")
	oaiKey := firstNonEmptyEnv(getenv, "OPENAI_API_KEY", "VCODER_CLOUD_API_KEY", "VCODER_API_KEY")

	switch kind {
	case "":
		switch {
		case anthToken != "" || env("VCODER_CLOUD_API_KEY") != "" || env("VCODER_API_KEY") != "" || env("ANTHROPIC_API_KEY") != "":
			kind = "anthropic"
		case env("OPENAI_API_KEY") != "":
			kind = "openai"
		default:
			return PlatformLLMConfig{DefaultModel: DefaultModelFromEnv(getenv)}, nil
		}
	case "anthropic", "openai":
	default:
		return PlatformLLMConfig{}, fmt.Errorf("unknown LLM provider %q: want anthropic or openai", kind)
	}

	if kind == "openai" {
		baseURL := firstNonEmptyEnv(getenv, "VCODER_CLOUD_LLM_BASE_URL", "VCODER_LLM_BASE_URL", "OPENAI_BASE_URL")
		if oaiKey == "" {
			oaiKey = anthToken
		}
		return PlatformLLMConfig{
			ProviderKind: "openai",
			BaseURL:      baseURL,
			APIKey:       oaiKey,
			DefaultModel: DefaultModelFromEnv(getenv),
		}, nil
	}

	baseURL := firstNonEmptyEnv(getenv, "VCODER_CLOUD_LLM_BASE_URL", "VCODER_LLM_BASE_URL", "ANTHROPIC_BASE_URL")
	secret := anthKey
	useBearer := false
	if anthToken != "" {
		secret = anthToken
		useBearer = true
	}
	return PlatformLLMConfig{
		ProviderKind:  "anthropic",
		BaseURL:       baseURL,
		APIKey:        secret,
		UseBearerAuth: useBearer,
		DefaultModel:  DefaultModelFromEnv(getenv),
	}, nil
}

// LLMProviderFromEnv builds vcoder-cloudd's platform LLM provider strictly from
// VCODER_CLOUD_* / VCODER_* / ANTHROPIC_* / OPENAI_* environment variables.
func LLMProviderFromEnv(getenv func(string) string) (llm.Provider, string, error) {
	cfg, err := ResolvePlatformLLMConfig(getenv)
	if err != nil || cfg.ProviderKind == "" {
		return nil, "", err
	}
	return NewLLMProviderWithOptions(cfg.ProviderKind, cfg.BaseURL, cfg.APIKey, cfg.UseBearerAuth, nil), cfg.ProviderKind, nil
}
