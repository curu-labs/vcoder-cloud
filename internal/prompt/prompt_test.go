package prompt

import (
	"strings"
	"testing"

	"github.com/curu-labs/vcoder-cloud/internal/protocol"
)

func TestBuildCliParitySystemPromptAndCompactFormatting(t *testing.T) {
	sp := BuildCliParitySystemPrompt(SystemPromptOptions{
		EnabledTools: map[string]bool{
			"Read": true, "Edit": true, "Write": true, "Glob": true, "Grep": true,
			"Bash": true, "Agent": true, "TodoWrite": true, "AskUserQuestion": true,
		},
		Snapshot: &protocol.WorkspaceSnapshotResult{
			WorkspaceRoot: "/repo",
			GitBranch:     "main",
			VcoderMd:      "Always run unit tests.",
		},
		Language:       "Chinese",
		PermissionMode: protocol.PermissionModePlan,
	})

	for _, mustContain := range []string{
		CLISyspromptPrefix,
		"# Doing tasks",
		"# Executing actions with care",
		"# Using your tools",
		"subagent_type=Explore",
		"# Plan Mode Active",
		"Always run unit tests.",
		"Always respond in Chinese.",
	} {
		if !strings.Contains(sp, mustContain) {
			t.Fatalf("expected system prompt to contain %q", mustContain)
		}
	}

	rawSummary := "<analysis>\nDrafting thoughts that should be stripped...\n</analysis>\n\n<summary>\n1. Primary Request: Fix GerritTopic fallback.\n</summary>"
	formatted := GetCompactUserSummaryMessage(rawSummary, true, true)
	if strings.Contains(formatted, "Drafting thoughts") {
		t.Fatalf("expected <analysis> scratchpad to be stripped, got:\n%s", formatted)
	}
	if !strings.Contains(formatted, "Summary:\n1. Primary Request: Fix GerritTopic fallback.") {
		t.Fatalf("expected formatted Summary block, got:\n%s", formatted)
	}
	if !strings.Contains(formatted, "Recent messages are preserved verbatim.") {
		t.Fatalf("expected preserved verbatim note")
	}
}
