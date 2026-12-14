package cloudtask

import "testing"

func TestResolvePlatformLLMConfigIgnoresVBotVarsAndAppliesPrecedence(t *testing.T) {
	resolve := func(env map[string]string) (PlatformLLMConfig, error) {
		return ResolvePlatformLLMConfig(func(k string) string { return env[k] })
	}

	if cfg, err := resolve(nil); err != nil || cfg.ProviderKind != "" || cfg.APIKey != "" {
		t.Fatalf("empty env = %+v %v", cfg, err)
	}

	// VBOT_* environment variables belong strictly to vbot-controld and must be ignored.
	if cfg, err := resolve(map[string]string{
		"VBOT_LLM_PROVIDER":  "openai",
		"VBOT_LLM_BASE_URL":  "https://vbot-only.example",
		"VBOT_API_KEY":       "sk-vbot",
		"VBOT_DEFAULT_MODEL": "vbot-model",
	}); err != nil || cfg.ProviderKind != "" || cfg.APIKey != "" || cfg.DefaultModel != "" {
		t.Fatalf("VBOT_* vars must be ignored by vcoder-cloud, got %+v %v", cfg, err)
	}
	if got := DefaultModelFromEnv(func(k string) string {
		return map[string]string{"VBOT_DEFAULT_MODEL": "vbot-model"}[k]
	}); got != "" {
		t.Fatalf("DefaultModelFromEnv must ignore VBOT_DEFAULT_MODEL, got %q", got)
	}

	if _, err := resolve(map[string]string{"VCODER_LLM_PROVIDER": "gemini"}); err == nil {
		t.Fatal("unknown provider must fail")
	}

	cfg, err := resolve(map[string]string{
		"VCODER_LLM_PROVIDER": " OpenAI ",
		"VCODER_LLM_BASE_URL": "https://aihub.example",
		"ANTHROPIC_API_KEY":   "sk-ant",
		"OPENAI_API_KEY":      "sk-oai",
	})
	if err != nil || cfg.ProviderKind != "openai" || cfg.BaseURL != "https://aihub.example" || cfg.APIKey != "sk-oai" || !cfg.UseBearerAuth {
		t.Fatalf("openai config = %+v %v", cfg, err)
	}

	cfg, err = resolve(map[string]string{
		"VCODER_CLOUD_LLM_PROVIDER":  "anthropic",
		"VCODER_CLOUD_LLM_BASE_URL":  "https://vcoder-cloud-gw.example",
		"VCODER_CLOUD_AUTH_TOKEN":    "vc-cloud-bearer",
		"VCODER_CLOUD_DEFAULT_MODEL": "claude-sonnet-5.5",
		"VCODER_LLM_PROVIDER":        "openai",
		"VCODER_LLM_BASE_URL":        "https://vcoder-gw.example",
		"VCODER_DEFAULT_MODEL":       "legacy-model",
	})
	if err != nil || cfg.ProviderKind != "anthropic" || cfg.BaseURL != "https://vcoder-cloud-gw.example" || cfg.APIKey != "vc-cloud-bearer" || !cfg.UseBearerAuth || cfg.DefaultModel != "claude-sonnet-5.5" {
		t.Fatalf("vcoder-cloud standalone config = %+v %v", cfg, err)
	}
}
