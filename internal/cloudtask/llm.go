package cloudtask

import (
	"fmt"
	"strings"

	"github.com/curu-labs/agent-core/llm"
)

// NewLLMProvider builds a model provider: OpenAI-compatible when kind is
// "openai", Anthropic otherwise. An empty Anthropic base URL means the public
// API.
func NewLLMProvider(kind, baseURL, apiKey string) llm.Provider {
	baseURL, apiKey = strings.TrimSpace(baseURL), strings.TrimSpace(apiKey)
	if strings.EqualFold(strings.TrimSpace(kind), "openai") {
		return llm.NewOpenAICompatibleProvider(baseURL, apiKey)
	}
	return llm.NewAnthropicProvider(baseURL, apiKey)
}

// LLMProviderFromEnv picks the model provider the way bot-controld does:
//
//   - VBOT_LLM_PROVIDER (anthropic | openai) chooses the protocol; without it,
//     anthropic when ANTHROPIC_API_KEY is set, else openai when OPENAI_API_KEY is.
//   - VBOT_LLM_BASE_URL is the gateway for either protocol, falling back to
//     ANTHROPIC_BASE_URL or OPENAI_BASE_URL.
//
// It returns a nil provider and empty kind when no key is configured.
func LLMProviderFromEnv(getenv func(string) string) (llm.Provider, string, error) {
	env := func(k string) string { return strings.TrimSpace(getenv(k)) }
	kind := strings.ToLower(env("VBOT_LLM_PROVIDER"))
	switch kind {
	case "":
		switch {
		case env("ANTHROPIC_API_KEY") != "":
			kind = "anthropic"
		case env("OPENAI_API_KEY") != "":
			kind = "openai"
		default:
			return nil, "", nil
		}
	case "anthropic", "openai":
	default:
		return nil, "", fmt.Errorf("unknown VBOT_LLM_PROVIDER %q: want anthropic or openai", kind)
	}
	keyVar, baseVar := "ANTHROPIC_API_KEY", "ANTHROPIC_BASE_URL"
	if kind == "openai" {
		keyVar, baseVar = "OPENAI_API_KEY", "OPENAI_BASE_URL"
	}
	baseURL := env("VBOT_LLM_BASE_URL")
	if baseURL == "" {
		baseURL = env(baseVar)
	}
	return NewLLMProvider(kind, baseURL, env(keyVar)), kind, nil
}
