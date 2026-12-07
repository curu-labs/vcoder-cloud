package policy

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"

	"github.com/google/uuid"
	"github.com/curu-labs/vcoder-cloud/internal/protocol"
)

var ErrApprovalNotFound = errors.New("pending approval not found")

type Verdict string

const (
	VerdictAllow Verdict = "allow"
	VerdictAsk   Verdict = "ask"
	VerdictDeny  Verdict = "deny"
)

type Evaluation struct {
	Verdict Verdict
	Reason  string
	RuleKey string
}

var safeReadOnlyBashPrefixes = []string{
	"pwd",
	"ls",
	"git status",
	"git diff",
	"git log",
	"git branch",
	"git rev-parse",
	"cat ",
	"head ",
	"tail ",
	"wc ",
	"which ",
}

var hardBlockedBashSubstrings = []string{
	"rm -rf /",
	"rm -rf ~",
	"mkfs.",
	":(){:|:&};:",
	"/proc/1/environ",
}

func IsReadOnlyTool(toolName string) bool {
	switch toolName {
	case "fs.read", "fs.read_raw", "Read", "search.glob", "Glob", "search.grep", "Grep", "workspace.snapshot", "TodoWrite", "TaskOutput", "pr_fetch":
		return true
	default:
		return false
	}
}

type PendingApproval struct {
	ApprovalID string          `json:"approval_id"`
	SessionID  string          `json:"session_id"`
	TurnID     string          `json:"turn_id"`
	ToolCallID string          `json:"tool_call_id"`
	ToolName   string          `json:"tool_name"`
	Reason     string          `json:"reason"`
	Arguments  json.RawMessage `json:"arguments"`
	RuleKey    string          `json:"-"`
	ch         chan ApprovalOutcome
}

type ApprovalOutcome struct {
	Decision protocol.ApprovalDecision
	Feedback string
}

// Broker evaluates tool permissions and coordinates asynchronous human-in-the-loop approvals.
type Broker struct {
	mu           sync.Mutex
	pending      map[string]*PendingApproval
	sessionAllow map[string]map[string]bool // sessionID -> ruleKey -> true
}

func NewBroker() *Broker {
	return &Broker{
		pending:      make(map[string]*PendingApproval),
		sessionAllow: make(map[string]map[string]bool),
	}
}

func (b *Broker) Evaluate(sessionID string, mode protocol.PermissionMode, toolName string, args json.RawMessage) Evaluation {
	if IsReadOnlyTool(toolName) {
		return Evaluation{Verdict: VerdictAllow}
	}

	// WebSearch always prompts with the exact outbound destination/query preview before network egress.
	if toolName == "WebSearch" {
		return Evaluation{
			Verdict: VerdictAsk,
			Reason:  "outbound web search requires user confirmation",
		}
	}

	if mode == protocol.PermissionModePlan {
		// In Plan Mode, read-only Agent(Explore/Plan), AskUserQuestion, and ExitPlanMode are permitted.
		if toolName == "AskUserQuestion" || toolName == "ExitPlanMode" || toolName == "EnterPlanMode" {
			return Evaluation{Verdict: VerdictAllow}
		}
		if toolName == "Agent" {
			var ap struct {
				SubagentType string `json:"subagent_type"`
			}
			_ = json.Unmarshal(args, &ap)
			st := strings.ToLower(strings.TrimSpace(ap.SubagentType))
			if st == "explore" || st == "plan" {
				return Evaluation{Verdict: VerdictAllow}
			}
		}
		return Evaluation{
			Verdict: VerdictDeny,
			Reason:  "plan mode forbids mutating or shell tool execution",
		}
	}

	// Cloud meta-tools handled directly by TurnEngine
	if toolName == "Agent" || toolName == "TodoWrite" || toolName == "AskUserQuestion" || toolName == "EnterPlanMode" {
		return Evaluation{Verdict: VerdictAllow}
	}
	if toolName == "ExitPlanMode" {
		return Evaluation{
			Verdict: VerdictAsk,
			Reason:  "implementation plan ready for user sign-off",
			RuleKey: "plan:exit",
		}
	}

	// Hard safety checks always run BEFORE bypass/session-allow!
	if toolName == "bash.exec" || toolName == "Bash" {
		var payload struct {
			Command string `json:"command"`
		}
		_ = json.Unmarshal(args, &payload)
		cmd := strings.TrimSpace(payload.Command)
		for _, bad := range hardBlockedBashSubstrings {
			if strings.Contains(cmd, bad) {
				return Evaluation{
					Verdict: VerdictDeny,
					Reason:  "destructive command blocked by central security policy",
				}
			}
		}
		if isProtectedGitPush(cmd) {
			return Evaluation{
				Verdict: VerdictDeny,
				Reason:  "direct git push to protected branch or force-push is forbidden; use swe_propose_pr for controlled branch PR publishing",
			}
		}
		ruleKey := "bash:" + extractCommandFamily(cmd)
		if b.isSessionAllowed(sessionID, ruleKey) || mode == protocol.PermissionModeBypass {
			return Evaluation{Verdict: VerdictAllow, RuleKey: ruleKey}
		}
		if isSimpleReadOnlyShell(cmd) {
			return Evaluation{Verdict: VerdictAllow, RuleKey: ruleKey}
		}
		return Evaluation{
			Verdict: VerdictAsk,
			Reason:  "shell command requires user confirmation: " + truncateStr(cmd, 80),
			RuleKey: ruleKey,
		}
	}

	// File write / edit checks
	if toolName == "fs.write" || toolName == "Write" || toolName == "fs.edit" || toolName == "Edit" {
		var payload struct {
			FilePath string `json:"file_path"`
			Path     string `json:"path"`
		}
		_ = json.Unmarshal(args, &payload)
		p := payload.FilePath
		if p == "" {
			p = payload.Path
		}
		norm := strings.ReplaceAll(strings.TrimSpace(p), "\\", "/")
		if strings.Contains(norm, ".git/hooks") || norm == ".git/config" || strings.HasPrefix(norm, ".ssh/") || strings.HasSuffix(norm, ".env") {
			ruleKey := "sensitive_file:" + norm
			if b.isSessionAllowed(sessionID, ruleKey) {
				return Evaluation{Verdict: VerdictAllow, RuleKey: ruleKey}
			}
			return Evaluation{
				Verdict: VerdictAsk,
				Reason:  "modifying sensitive configuration file requires confirmation: " + norm,
				RuleKey: ruleKey,
			}
		}

		if mode == protocol.PermissionModeAutoEdit || mode == protocol.PermissionModeBypass {
			return Evaluation{Verdict: VerdictAllow}
		}
		ruleKey := "tool:" + toolName
		if b.isSessionAllowed(sessionID, ruleKey) {
			return Evaluation{Verdict: VerdictAllow, RuleKey: ruleKey}
		}
		return Evaluation{
			Verdict: VerdictAsk,
			Reason:  "file modification requires approval in default permission mode",
			RuleKey: ruleKey,
		}
	}

	if mode == protocol.PermissionModeBypass {
		return Evaluation{Verdict: VerdictAllow}
	}
	return Evaluation{
		Verdict: VerdictAsk,
		Reason:  "tool execution requires confirmation: " + toolName,
		RuleKey: "tool:" + toolName,
	}
}

func (b *Broker) isSessionAllowed(sessionID, ruleKey string) bool {
	if ruleKey == "" {
		return false
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.sessionAllow[sessionID] != nil && b.sessionAllow[sessionID][ruleKey]
}

// RequestApproval registers a pending approval and returns a struct + channel.
func (b *Broker) CreateApproval(sessionID, turnID, toolCallID, toolName, reason, ruleKey string, args json.RawMessage) *PendingApproval {
	req := &PendingApproval{
		ApprovalID: "appr_" + uuid.NewString(),
		SessionID:  sessionID,
		TurnID:     turnID,
		ToolCallID: toolCallID,
		ToolName:   toolName,
		Reason:     reason,
		Arguments:  args,
		RuleKey:    ruleKey,
		ch:         make(chan ApprovalOutcome, 1),
	}
	b.mu.Lock()
	b.pending[req.ApprovalID] = req
	b.mu.Unlock()
	return req
}

func (b *Broker) WaitApproval(ctx context.Context, approvalID string) (ApprovalOutcome, error) {
	b.mu.Lock()
	req, ok := b.pending[approvalID]
	b.mu.Unlock()
	if !ok {
		return ApprovalOutcome{}, ErrApprovalNotFound
	}
	defer func() {
		b.mu.Lock()
		delete(b.pending, approvalID)
		b.mu.Unlock()
	}()

	select {
	case <-ctx.Done():
		return ApprovalOutcome{}, ctx.Err()
	case out := <-req.ch:
		return out, nil
	}
}

func (b *Broker) Resolve(sessionID, approvalID string, decision protocol.ApprovalDecision, feedback string) error {
	b.mu.Lock()
	req, ok := b.pending[approvalID]
	if !ok || (sessionID != "" && req.SessionID != sessionID) {
		b.mu.Unlock()
		return ErrApprovalNotFound
	}
	if decision == protocol.ApprovalAllowSession && req.RuleKey != "" {
		if b.sessionAllow[req.SessionID] == nil {
			b.sessionAllow[req.SessionID] = make(map[string]bool)
		}
		b.sessionAllow[req.SessionID][req.RuleKey] = true
	}
	delete(b.pending, approvalID)
	b.mu.Unlock()

	req.ch <- ApprovalOutcome{Decision: decision, Feedback: feedback}
	return nil
}

func isSimpleReadOnlyShell(cmd string) bool {
	if cmd == "" {
		return false
	}
	if strings.ContainsAny(cmd, ";|&><`$\n\r") {
		return false
	}
	for _, prefix := range safeReadOnlyBashPrefixes {
		if cmd == prefix || strings.HasPrefix(cmd, prefix+" ") {
			return true
		}
	}
	return false
}

func extractCommandFamily(cmd string) string {
	fields := strings.Fields(cmd)
	if len(fields) == 0 {
		return "empty"
	}
	if fields[0] == "git" && len(fields) >= 2 {
		return "git " + fields[1]
	}
	if (fields[0] == "cargo" || fields[0] == "go" || fields[0] == "pnpm" || fields[0] == "npm") && len(fields) >= 2 {
		return fields[0] + " " + fields[1]
	}
	return fields[0]
}

func isProtectedGitPush(cmd string) bool {
	fields := strings.Fields(cmd)
	if len(fields) < 2 || fields[0] != "git" || fields[1] != "push" {
		return false
	}
	for _, tok := range fields[2:] {
		clean := strings.TrimSpace(tok)
		if clean == "--force" || clean == "-f" || strings.HasPrefix(clean, "--force-with-lease") {
			return true
		}
		ref := clean
		if idx := strings.LastIndex(ref, ":"); idx >= 0 {
			ref = ref[idx+1:]
		}
		ref = strings.TrimPrefix(ref, "refs/heads/")
		if ref == "main" || ref == "master" || ref == "production" || ref == "prod" {
			return true
		}
	}
	return false
}

func truncateStr(s string, max int) string {
	r := []rune(s)
	if len(r) <= max {
		return s
	}
	return string(r[:max]) + "..."
}
