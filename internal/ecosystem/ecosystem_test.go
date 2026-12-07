package ecosystem

import "testing"

func TestEnterpriseMcpServerPolicyEvaluation(t *testing.T) {
	allowed := []McpPolicyEntry{
		{ServerName: "jira"},
		{ServerURL: "https://*.corp.example/mcp"},
	}
	policy := McpServerPolicy{
		Allowed:     &allowed,
		Denied:      []McpPolicyEntry{{ServerName: "blocked-mcp"}, {ServerURL: "https://evil.corp.example/mcp"}},
		ManagedOnly: true,
	}

	// 1. Fail closed when ManagedOnly=true and no managed settings layer exists
	if ok, _ := EvaluateMcpPolicy(McpServerDescriptor{Name: "jira"}, policy, false); ok {
		t.Fatalf("expected fail-closed when hasManagedLayer=false")
	}

	// 2. Denylist strictly overrides allowlist wildcard!
	if ok, _ := EvaluateMcpPolicy(McpServerDescriptor{Name: "evil", URL: "https://evil.corp.example/mcp"}, policy, true); ok {
		t.Fatalf("expected denylist to override wildcard allowlist")
	}

	// 3. Allowed wildcard passes when managed layer is active
	if ok, reason := EvaluateMcpPolicy(McpServerDescriptor{Name: "docs", URL: "https://kb.corp.example/mcp"}, policy, true); !ok {
		t.Fatalf("expected wildcard URL to pass, got: %s", reason)
	}

	srv, tool, ok := ParseMcpToolName("mcp__jira__get_issue")
	if !ok || srv != "jira" || tool != "get_issue" {
		t.Fatalf("unexpected ParseMcpToolName: srv=%q tool=%q ok=%v", srv, tool, ok)
	}
}
