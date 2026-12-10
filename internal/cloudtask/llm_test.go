package cloudtask

import (
	"testing"

	"github.com/curu-labs/agent-core/llm"
)

// The key and the base URL used to be passed to agent-core in the wrong order,
// so every configured provider called the key as its URL.
func TestNewLLMProviderPassesBaseURLThenKey(t *testing.T) {
	oai, ok := NewLLMProvider(" OpenAI ", "https://gw.example/ ", " sk-oai ").(*llm.OpenAICompatibleProvider)
	if !ok || oai.BaseURL != "https://gw.example" || oai.APIKey != "sk-oai" {
		t.Fatalf("openai provider = %+v", oai)
	}
	anth, ok := NewLLMProvider("anthropic", "https://gw.example", "sk-ant").(*llm.AnthropicProvider)
	if !ok || anth.BaseURL != "https://gw.example" || anth.APIKey != "sk-ant" {
		t.Fatalf("anthropic provider = %+v", anth)
	}
	if def := NewLLMProvider("", "", "sk-ant").(*llm.AnthropicProvider); def.BaseURL != "https://api.anthropic.com" || def.APIKey != "sk-ant" {
		t.Fatalf("default provider = %+v", def)
	}
}
