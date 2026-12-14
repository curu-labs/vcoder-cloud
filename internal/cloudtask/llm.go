package cloudtask

import (
	"fmt"
	"strings"
)

// PlatformLLMConfig captures vcoder-cloudd's resolved platform-level LLM
// credentials used by `/v1/llm-proxy` when a task does not supply BYOK keys.
type PlatformLLMConfig struct {
	ProviderKind  string
	BaseURL       string
	APIKey        string
	UseBearerAuth bool
	DefaultModel  string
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
// strictly from VCODER_CLOUD_* / VCODER_* and standard OPENAI_* / ANTHROPIC_* /
// VOYAH_* variables, without cross-service VBOT_* fallbacks.
func ResolvePlatformLLMConfig(getenv func(string) string) (PlatformLLMConfig, error) {
	if getenv == nil {
		return PlatformLLMConfig{}, nil
	}
	env := func(k string) string { return strings.TrimSpace(getenv(k)) }
	kind := strings.ToLower(firstNonEmptyEnv(getenv, "VCODER_CLOUD_LLM_PROVIDER", "VCODER_LLM_PROVIDER"))
	anthToken := firstNonEmptyEnv(getenv, "VCODER_CLOUD_AUTH_TOKEN", "VCODER_AUTH_TOKEN", "ANTHROPIC_AUTH_TOKEN")
	anthKey := firstNonEmptyEnv(getenv, "VCODER_CLOUD_API_KEY", "VCODER_API_KEY", "ANTHROPIC_API_KEY")
	oaiKey := firstNonEmptyEnv(getenv, "OPENAI_API_KEY", "VOYAH_API_KEY", "VCODER_CLOUD_API_KEY", "VCODER_API_KEY")

	switch kind {
	case "":
		switch {
		case env("OPENAI_API_KEY") != "" || env("VOYAH_API_KEY") != "":
			kind = "openai"
		case anthToken != "" || env("VCODER_CLOUD_API_KEY") != "" || env("VCODER_API_KEY") != "" || env("ANTHROPIC_API_KEY") != "":
			kind = "anthropic"
		default:
			return PlatformLLMConfig{DefaultModel: DefaultModelFromEnv(getenv)}, nil
		}
	case "anthropic", "openai":
	default:
		return PlatformLLMConfig{}, fmt.Errorf("unknown LLM provider %q: want anthropic or openai", kind)
	}

	if kind == "openai" {
		baseURL := firstNonEmptyEnv(getenv, "VCODER_CLOUD_LLM_BASE_URL", "VCODER_LLM_BASE_URL", "OPENAI_BASE_URL", "VOYAH_BASE_URL")
		if oaiKey == "" {
			oaiKey = anthToken
		}
		return PlatformLLMConfig{
			ProviderKind:  "openai",
			BaseURL:       baseURL,
			APIKey:        oaiKey,
			UseBearerAuth: true,
			DefaultModel:  DefaultModelFromEnv(getenv),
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
