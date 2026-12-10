package cloudtask

import (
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
