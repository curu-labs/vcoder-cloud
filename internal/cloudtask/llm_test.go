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

func TestLLMProviderFromEnvIgnoresVBotVars(t *testing.T) {
	from := func(env map[string]string) (llm.Provider, string, error) {
		return LLMProviderFromEnv(func(k string) string { return env[k] })
	}
	if p, kind, err := from(nil); p != nil || kind != "" || err != nil {
		t.Fatalf("no keys: %v %q %v", p, kind, err)
	}
	// VBOT_* environment variables belong strictly to vbot-controld and must be ignored.
	if p, kind, err := from(map[string]string{
		"VBOT_LLM_PROVIDER":  "openai",
		"VBOT_LLM_BASE_URL":  "https://vbot-only.example",
		"VBOT_API_KEY":       "sk-vbot",
		"VBOT_DEFAULT_MODEL": "vbot-model",
	}); p != nil || kind != "" || err != nil {
		t.Fatalf("VBOT_* vars must be ignored by vcoder-cloud, got %v %q %v", p, kind, err)
	}
	if got := DefaultModelFromEnv(func(k string) string {
		return map[string]string{"VBOT_DEFAULT_MODEL": "vbot-model"}[k]
	}); got != "" {
		t.Fatalf("DefaultModelFromEnv must ignore VBOT_DEFAULT_MODEL, got %q", got)
	}

	if _, _, err := from(map[string]string{"VCODER_LLM_PROVIDER": "gemini"}); err == nil {
		t.Fatal("an unknown provider was accepted")
	}

	p, kind, err := from(map[string]string{
		"VCODER_LLM_PROVIDER": " OpenAI ",
		"VCODER_LLM_BASE_URL": "https://aihub.example",
		"ANTHROPIC_API_KEY":   "sk-ant",
		"OPENAI_API_KEY":      "sk-oai",
	})
	if oai, ok := p.(*llm.OpenAICompatibleProvider); err != nil || kind != "openai" || !ok || oai.BaseURL != "https://aihub.example" || oai.APIKey != "sk-oai" {
		t.Fatalf("openai = %+v %q %v", p, kind, err)
	}

	p, kind, _ = from(map[string]string{"ANTHROPIC_API_KEY": "sk-ant", "ANTHROPIC_BASE_URL": "https://a.example", "OPENAI_API_KEY": "sk-oai"})
	if anth, ok := p.(*llm.AnthropicProvider); kind != "anthropic" || !ok || anth.BaseURL != "https://a.example" || anth.APIKey != "sk-ant" {
		t.Fatalf("anthropic by key = %+v %q", p, kind)
	}
	p, kind, _ = from(map[string]string{"OPENAI_API_KEY": "sk-oai", "OPENAI_BASE_URL": "https://o.example"})
	if oai, ok := p.(*llm.OpenAICompatibleProvider); kind != "openai" || !ok || oai.BaseURL != "https://o.example" {
		t.Fatalf("openai by key = %+v %q", p, kind)
	}

	// VCODER_CLOUD_* takes precedence over VCODER_* and standard variables.
	p, kind, err = from(map[string]string{
		"VCODER_CLOUD_LLM_PROVIDER": "anthropic",
		"VCODER_CLOUD_LLM_BASE_URL": "https://vcoder-cloud-gw.example",
		"VCODER_CLOUD_AUTH_TOKEN":   "vc-cloud-bearer",
		"VCODER_LLM_PROVIDER":       "openai",
		"VCODER_LLM_BASE_URL":       "https://vcoder-gw.example",
	})
	if anth, ok := p.(*llm.AnthropicProvider); err != nil || kind != "anthropic" || !ok || anth.BaseURL != "https://vcoder-cloud-gw.example" || anth.APIKey != "vc-cloud-bearer" || !anth.UseBearerAuth {
		t.Fatalf("vcoder-cloud standalone provider = %+v %q %v", p, kind, err)
	}
	if got := DefaultModelFromEnv(func(k string) string {
		return map[string]string{
			"VCODER_CLOUD_DEFAULT_MODEL": "claude-sonnet-4",
			"VCODER_DEFAULT_MODEL":       "legacy-model",
		}[k]
	}); got != "claude-sonnet-4" {
		t.Fatalf("DefaultModelFromEnv = %q, want claude-sonnet-4", got)
	}

	if _, err := NewSafeUserLLMProvider("openai", "http://169.254.169.254/latest/meta-data", "sk-x", false); err == nil {
		t.Fatal("expected SSRF check to block metadata IP on user BYOK llm_base_url")
	}
}
