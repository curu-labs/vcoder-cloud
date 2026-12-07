package llm

import "encoding/json"

// CLIParityToolSpecs returns the full 1:1 CLI-parity tool definitions transplanted from
// `packages/agent-core/src/tools/parity/definitions.ts`, optionally filtered by `disallowed`.
func CLIParityToolSpecs(disallowed map[string]bool) []ToolSpec {
	all := []ToolSpec{
		{
			Name: "Read",
			Description: `Reads a file from the workspace filesystem.
Usage:
- By default, reads up to 2000 lines starting from line 1, formatted in cat -n style (line_number + tab + content).
- You can optionally specify offset (1-indexed line number) and limit (number of lines) for long files, though reading the full file is preferred when practical.
- Always read a file with Read BEFORE attempting to modify it with Edit or Write.
- Only reads files, not directories.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string","description":"Path to the file to read"},"offset":{"type":"integer","description":"1-indexed starting line number"},"limit":{"type":"integer","description":"Maximum number of lines to read"}},"required":["file_path"],"additionalProperties":false}`),
		},
		{
			Name: "Edit",
			Description: `Performs exact string replacements in files.
Usage:
- You MUST use your Read tool at least once in the conversation before editing a file. This tool will error if you attempt an edit without reading the file first, or if the file was modified externally since read.
- Preserve exact indentation (tabs/spaces) as it appears AFTER the line number + tab prefix from Read output. NEVER include the line number prefix in old_string or new_string.
- ALWAYS prefer editing existing files in the codebase. NEVER write new files unless explicitly required.
- The edit will FAIL if old_string is not unique in the file. Provide more surrounding context to make it unique or set replace_all=true to replace all occurrences.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string","description":"Path to the file to modify"},"old_string":{"type":"string","description":"Exact string to replace"},"new_string":{"type":"string","description":"Replacement string (must differ from old_string)"},"replace_all":{"type":"boolean","description":"Replace all occurrences (default false)"}},"required":["file_path","old_string","new_string"],"additionalProperties":false}`),
		},
		{
			Name: "Write",
			Description: `Writes a file to the workspace filesystem.
Usage:
- Overwrites the existing file if one exists at file_path.
- If this is an existing file, you MUST use Read first to read its contents. This tool will fail if you did not read an existing file first.
- Prefer Edit for modifying existing files — only use Write to create new files or for complete rewrites.
- NEVER proactively create documentation (*.md) or README files unless explicitly requested.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"file_path":{"type":"string","description":"Path to the file to write"},"content":{"type":"string","description":"Complete file content"}},"required":["file_path","content"],"additionalProperties":false}`),
		},
		{
			Name: "Glob",
			Description: `- Fast file pattern matching tool that works with any codebase size
- Supports glob patterns like "**/*.js" or "src/**/*.ts"
- Returns matching file paths sorted by modification time
- Use this tool when you need to find files by name patterns
- When doing an open-ended search requiring multiple rounds of globbing and grepping, use the Agent tool (subagent_type="Explore") instead`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"pattern":{"type":"string","description":"Glob pattern to match files"},"path":{"type":"string","description":"Optional subdirectory to search in"}},"required":["pattern"],"additionalProperties":false}`),
		},
		{
			Name: "Grep",
			Description: `A powerful content search tool built on ripgrep semantics.
Usage:
- ALWAYS use Grep for content search tasks. NEVER invoke grep or rg as a Bash command.
- Supports full regex syntax (e.g., "log.*Error", "func\\s+\\w+").
- Filter files with glob parameter (e.g., "*.go", "**/*.tsx").
- Output modes: "content" shows matching lines with line numbers, "files_with_matches" shows file paths only, "count" shows match counts.
- Use Agent tool (subagent_type="Explore") for broad multi-round investigations.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"pattern":{"type":"string","description":"Regular expression pattern"},"path":{"type":"string","description":"Optional file or subdirectory"},"glob":{"type":"string","description":"Optional file glob filter (e.g. *.ts)"},"output_mode":{"type":"string","enum":["content","files_with_matches","count"]},"case_insensitive":{"type":"boolean"},"context":{"type":"integer","description":"Context lines around each match"},"head_limit":{"type":"integer","description":"Maximum output rows"}},"required":["pattern"],"additionalProperties":false}`),
		},
		{
			Name: "Bash",
			Description: `Executes a given bash command in the workspace and returns its output.
IMPORTANT: Avoid using Bash to run find, grep, cat, head, tail, sed, awk, or echo when Read, Edit, Write, Glob, or Grep can accomplish the task.
Instructions:
- Quote file paths containing spaces with double quotes.
- Issue independent commands as parallel Bash tool calls; chain dependent commands with '&&'.
- Git Safety Protocol: NEVER update git config, NEVER run destructive git commands (push --force, reset --hard, checkout ., clean -f) or skip hooks (--no-verify) unless explicitly requested by the user. NEVER commit unless explicitly asked.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"command":{"type":"string","description":"Shell command to execute"},"cwd":{"type":"string","description":"Optional working directory within workspace"},"description":{"type":"string","description":"Short 5-10 word description of command"},"run_in_background":{"type":"boolean","description":"Run asynchronously in background and inspect later with TaskOutput"}},"required":["command"],"additionalProperties":false}`),
		},
		{
			Name:        "TaskOutput",
			Description: `Get output and completion status from a background shell task started via Bash(run_in_background=true).`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"task_id":{"type":"string"},"offset":{"type":"integer"},"block":{"type":"boolean"},"timeout":{"type":"integer"}},"required":["task_id"],"additionalProperties":false}`),
		},
		{
			Name:        "TaskStop",
			Description: `Terminate a running background task by its task_id.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"task_id":{"type":"string"}},"required":["task_id"],"additionalProperties":false}`),
		},
		{
			Name:        "EnterWorktree",
			Description: `Create an isolated git worktree under .vcoder/worktrees/<name> and switch the current session into it (only when explicitly requested by the user).`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string"}},"additionalProperties":false}`),
		},
		{
			Name:        "ExitWorktree",
			Description: `Exit the active session worktree and return to the primary workspace root.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
		},
		{
			Name: "Agent",
			Description: `Launch a specialized autonomous subagent to handle complex, multi-step research or planning tasks in an isolated context window.
Available subagent_type values:
- "Explore": Fast strictly READ-ONLY codebase exploration specialist. Use when broader research requires >3 search/read queries so raw search output does not bloat the main conversation.
- "Plan": Read-only software architect agent for designing step-by-step implementation plans.
- "general-purpose": Multi-step research and execution subagent.
Usage notes:
- Launch multiple independent Agent calls in parallel in a single message when investigating distinct areas.
- Brief the subagent thoroughly with goal, context, and what to report back — it does not see the parent conversation.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"subagent_type":{"type":"string","enum":["Explore","Plan","general-purpose"],"description":"Specialized agent type"},"description":{"type":"string","description":"Short 3-5 word task label"},"prompt":{"type":"string","description":"Complete self-contained briefing for the subagent"}},"required":["description","prompt"],"additionalProperties":false}`),
		},
		{
			Name: "TodoWrite",
			Description: `Create and manage a structured task list for the current coding session on non-trivial multi-step tasks (3+ steps).
Task states: "pending", "in_progress" (keep at most ONE task in_progress at a time), "completed" (mark immediately when fully done).
Always provide both imperative content ("Run tests") and present-continuous activeForm ("Running tests").`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"todos":{"type":"array","items":{"type":"object","properties":{"content":{"type":"string"},"activeForm":{"type":"string"},"status":{"type":"string","enum":["pending","in_progress","completed"]}},"required":["content","status"]}}},"required":["todos"],"additionalProperties":false}`),
		},
		{
			Name:        "AskUserQuestion",
			Description: `Ask the user structured multiple-choice questions to clarify ambiguous requirements or choose between architectural approaches. Put your recommended choice first with "(Recommended)" in its label.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"questions":{"type":"array","items":{"type":"object","properties":{"question":{"type":"string"},"options":{"type":"array","items":{"type":"string"}},"multiSelect":{"type":"boolean"}},"required":["question","options"]}}},"required":["questions"],"additionalProperties":false}`),
		},
		{
			Name:        "EnterPlanMode",
			Description: `Transition the session into read-only Plan Mode before starting a non-trivial multi-file implementation so you can explore and align on an approach first.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{},"additionalProperties":false}`),
		},
		{
			Name:        "ExitPlanMode",
			Description: `Signal that your implementation plan in Plan Mode is complete and ready for user review and approval to begin execution.`,
			InputSchema: json.RawMessage(`{"type":"object","properties":{"plan":{"type":"string","description":"Complete markdown implementation plan for user sign-off"}},"additionalProperties":false}`),
		},
	}

	if len(disallowed) == 0 {
		return all
	}
	out := make([]ToolSpec, 0, len(all))
	for _, spec := range all {
		if !disallowed[spec.Name] {
			out = append(out, spec)
		}
	}
	return out
}

func BuiltinToolSpecs() []ToolSpec {
	return CLIParityToolSpecs(nil)
}
