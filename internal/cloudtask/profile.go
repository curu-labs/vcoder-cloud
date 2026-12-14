package cloudtask

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/agent-core/llm"
	"github.com/curu-labs/agent-core/profiles/coding"
	"github.com/curu-labs/agent-core/protocol"
	"github.com/curu-labs/agent-core/scenario"
	"github.com/curu-labs/agent-core/session"
	"github.com/curu-labs/vcoder-cloud/internal/gitforge"
)

// --- `scenario.ProfileResolver` implementation for VCoder Cloud SWE tasks ---

func (s *Service) Resolve(ctx context.Context, ref scenario.SessionRef) (*scenario.Profile, error) {
	task, secrets, ok, err := s.loadTaskAndSecrets(ctx, ref)
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("vcoder-cloud: session %q is not bound to an authorized coding task", ref.SessionID)
	}

	var extra []scenario.Tool
	rules := scenario.Rules{}
	if strings.TrimSpace(secrets.ForgeToken) != "" {
		extra = append(extra, s.sweProposePRTool(task))
		rules.ProtectedPushReason = "direct git push to protected branch or force-push is forbidden; use swe_propose_pr for controlled branch PR publishing"
	}

	var wsTool *scenario.Tool
	if s.WebSearch != nil {
		wsTool = s.WebSearch.Tool(time.Now())
	}

	prof := coding.Profile(coding.Options{
		Identity:   VCoderSWEIdentity,
		HasPrimary: ref.PrimaryRunnerID != "",
		WebSearch:  wsTool,
		Extra:      extra,
		Rules:      rules,
	})
	prof.Name = "swe"
	prof.Models = &sweModelResolver{svc: s}
	prof.Lifecycle = &sweLifecycle{svc: s}
	return prof, nil
}

type sweModelResolver struct {
	svc *Service
}

func (m *sweModelResolver) resolve(ctx context.Context, ref scenario.SessionRef) (llm.Provider, string, error) {
	_, secrets, ok, err := m.svc.loadTaskAndSecrets(ctx, ref)
	if err != nil {
		return nil, "", err
	}
	if !ok || strings.TrimSpace(secrets.LLMAPIKey) == "" {
		return nil, ref.Model, nil
	}
	prov, err := NewSafeUserLLMProvider(secrets.LLMProvider, secrets.LLMBaseURL, secrets.LLMAPIKey, m.svc.AllowPrivateEndpoints)
	if err != nil {
		return nil, "", err
	}
	mdl := strings.TrimSpace(ref.Model)
	if mdl == "" {
		mdl = strings.TrimSpace(secrets.DefaultMdl)
	}
	return prov, mdl, nil
}

func (m *sweModelResolver) Main(ctx context.Context, ref scenario.SessionRef) (llm.Provider, string, error) {
	return m.resolve(ctx, ref)
}

func (m *sweModelResolver) Compact(ctx context.Context, ref scenario.SessionRef) (llm.Provider, string, error) {
	return m.resolve(ctx, ref)
}

type sweLifecycle struct {
	scenario.NopLifecycle
	svc *Service
}

func (l *sweLifecycle) OnUsage(ctx context.Context, u scenario.UsageInfo) {
	if l.svc.Tasks == nil {
		return
	}
	_ = l.svc.Tasks.AddUsage(ctx, u.Session.SessionID, u.Usage.InputTokens, u.Usage.OutputTokens)
}

func (l *sweLifecycle) OnGate(ctx context.Context, g scenario.GateInfo) {
	if l.svc.Tasks == nil {
		return
	}
	t, _, webhookSecEnc, ok, err := l.svc.Tasks.GetBySession(ctx, g.Session.SessionID, g.Session.OrgID, g.Session.UserID)
	if err != nil || !ok || t.Status.IsTerminal() {
		return
	}
	if g.Kind == "question" {
		t.Status = TaskAwaitingQuestion
	} else {
		t.Status = TaskAwaitingApproval
	}
	if updated, ok, err := l.svc.Tasks.CompareAndSave(ctx, t.Version, t); err == nil && ok {
		l.svc.notifyTaskWebhookAsync(updated, webhookSecEnc, "task.gate")
	}
}

func (l *sweLifecycle) OnTurnEnd(ctx context.Context, e scenario.TurnEnd) {
	st := TaskCompleted
	var lastErr string
	switch e.Status {
	case session.TurnCancelled:
		st = TaskCancelled
		lastErr = string(e.Status)
	case session.TurnFailed:
		st = TaskFailed
		lastErr = l.svc.extractTurnFailureError(ctx, e.Session.SessionID, e.TurnID)
	case session.TurnCompleted, session.TurnIdle:
		st = TaskCompleted
	default:
		// Suspended on a gate/wait — OnGate already recorded awaiting_* status.
		return
	}
	l.svc.syncTaskFromSession(ctx, e.Session, st, lastErr)
}

func (s *Service) extractTurnFailureError(ctx context.Context, sessionID, turnID string) string {
	if s.Store == nil {
		return "turn failed"
	}
	evts, err := s.Store.ListEventsSince(ctx, sessionID, 0)
	if err == nil {
		for i := len(evts) - 1; i >= 0; i-- {
			if evts[i].Kind == "turn_failed" && (turnID == "" || evts[i].TurnID == turnID) {
				var p struct {
					Error string `json:"error"`
				}
				if json.Unmarshal(evts[i].Payload, &p) == nil && strings.TrimSpace(p.Error) != "" {
					return strings.TrimSpace(p.Error)
				}
			}
		}
	}
	return "turn failed"
}

func (s *Service) sweProposePRTool(task Task) scenario.Tool {
	return scenario.Tool{
		Spec: llm.ToolSpec{
			Name:        ToolSWEProposePR,
			Description: "Collect changes in the isolated Coder Git Worktree and submit a single-card PR Diff approval to the user; once approved, vcoder-cloud creates a swe/* branch and opens the Pull Request without exposing Git tokens inside the Coder container.",
			InputSchema: json.RawMessage(`{"type":"object","required":["title"],"properties":{"repo":{"type":"string","description":"owner/repo"},"base_branch":{"type":"string"},"branch_name":{"type":"string"},"commit_message":{"type":"string"},"title":{"type":"string"},"body":{"type":"string"}},"additionalProperties":false}`),
		},
		Effect: protocol.EffectExternal,
		Handler: scenario.HandlerFuncs{
			PrepareFunc: func(ctx context.Context, call scenario.ToolCall) (scenario.Preflight, error) {
				runnerID := call.Session.PrimaryRunnerID
				if runnerID == "" {
					runnerID = task.RunnerID
				}
				summary, err := gitforge.CollectWorkspaceChanges(ctx, s.Runners, runnerID, call.Session.SessionID, false)
				if err != nil {
					return scenario.Preflight{}, err
				}
				if len(summary.ChangedFiles) == 0 && len(summary.DeletedFiles) == 0 {
					return scenario.Preflight{}, errors.New("no uncommitted file changes detected in isolated worktree")
				}
				var in struct {
					Repo          string `json:"repo"`
					BaseBranch    string `json:"base_branch"`
					BranchName    string `json:"branch_name"`
					CommitMessage string `json:"commit_message"`
					Title         string `json:"title"`
					Body          string `json:"body"`
				}
				if err := json.Unmarshal(call.Arguments, &in); err != nil {
					return scenario.Preflight{}, err
				}
				rawBranch := strings.TrimSpace(in.BranchName)
				if rawBranch == "" {
					rawBranch = task.BranchName
				}
				normBranch, err := gitforge.NormalizeSWEBranch(rawBranch, task.TaskID)
				if err != nil {
					return scenario.Preflight{}, err
				}
				base := strings.TrimSpace(in.BaseBranch)
				if base == "" {
					base = task.BaseBranch
				}
				reason := fmt.Sprintf("Approve creating PR %q on %s -> %s (%d changed files)", in.Title, normBranch, base, len(summary.ChangedFiles))
				if len(summary.SensitiveFiles) > 0 {
					reason += fmt.Sprintf(" [sensitive paths: %s]", strings.Join(summary.SensitiveFiles, ", "))
				}
				preview := map[string]any{
					"kind":            ToolSWEProposePR,
					"repo":            in.Repo,
					"base_branch":     base,
					"branch_name":     normBranch,
					"commit_message":  in.CommitMessage,
					"title":           in.Title,
					"body":            in.Body,
					"changed_files":   summary.ChangedFiles,
					"deleted_files":   summary.DeletedFiles,
					"sensitive_files": summary.SensitiveFiles,
					"diff_preview":    summary.DiffPreview,
				}
				return scenario.Preflight{
					Effect:        protocol.EffectExternal,
					AlwaysConfirm: true,
					Reason:        reason,
					Preview:       preview,
				}, nil
			},
			ExecuteFunc: func(ctx context.Context, call scenario.ToolCall) (scenario.ToolResult, error) {
				curTask, secrets, ok, err := s.loadTaskAndSecrets(ctx, call.Session)
				if err != nil {
					return scenario.ToolResult{Output: err.Error(), IsError: true}, nil
				}
				if !ok || strings.TrimSpace(secrets.ForgeToken) == "" {
					return scenario.ToolResult{Output: "forge token is not configured for this coding task", IsError: true}, nil
				}
				runnerID := call.Session.PrimaryRunnerID
				if runnerID == "" {
					runnerID = curTask.RunnerID
				}
				changes, err := gitforge.CollectWorkspaceChanges(ctx, s.Runners, runnerID, call.Session.SessionID, true)
				if err != nil {
					return scenario.ToolResult{Output: err.Error(), IsError: true}, nil
				}
				var in struct {
					Repo          string `json:"repo"`
					BaseBranch    string `json:"base_branch"`
					BranchName    string `json:"branch_name"`
					CommitMessage string `json:"commit_message"`
					Title         string `json:"title"`
					Body          string `json:"body"`
				}
				_ = json.Unmarshal(call.Arguments, &in)
				repo := strings.TrimSpace(in.Repo)
				if repo == "" {
					repo = secrets.ForgeRepo
				}
				base := strings.TrimSpace(in.BaseBranch)
				if base == "" {
					base = curTask.BaseBranch
				}
				branchName := strings.TrimSpace(in.BranchName)
				if branchName == "" {
					branchName = curTask.BranchName
				}
				commitMsg := strings.TrimSpace(in.CommitMessage)
				if commitMsg == "" {
					commitMsg = in.Title
				}
				fk := strings.ToLower(strings.TrimSpace(secrets.ForgeKind))
				if fk == "" {
					fk = gitforge.ForgeKindGitHub
				}
				conn := gitforge.ForgeConfig{
					Kind:        fk,
					EndpointURL: strings.TrimSpace(secrets.ForgeURL),
				}
				res, err := s.Forge.PublishBranchAndCreatePR(ctx, conn, secrets.ForgeToken, gitforge.PublishPRInput{
					Repo:          repo,
					BaseBranch:    base,
					BranchName:    branchName,
					CommitMessage: commitMsg,
					Title:         in.Title,
					Body:          in.Body,
					Files:         changes.Mutations,
				})
				if err != nil {
					return scenario.ToolResult{Output: "failed to publish PR: " + err.Error(), IsError: true}, nil
				}
				if s.Tasks != nil {
					curTask.PRURL = res.HTMLURL
					curTask.BranchName = res.BranchName
					_ = s.Tasks.Save(ctx, curTask)
				}
				out, _ := json.Marshal(res)
				return scenario.ToolResult{Output: string(out)}, nil
			},
		},
	}
}

func (s *Service) syncTaskFromSession(ctx context.Context, ref scenario.SessionRef, status TaskStatus, lastErr string) {
	if s.Tasks == nil {
		return
	}
	t, _, webhookSecEnc, ok, err := s.Tasks.GetBySession(ctx, ref.SessionID, ref.OrgID, ref.UserID)
	if err != nil || !ok || t.Status.IsTerminal() {
		return
	}
	t.Status = status
	if lastErr != "" && status != TaskCompleted {
		t.LastError = lastErr
	}
	if s.Store != nil {
		if chain, cerr := s.Store.ProjectActiveChain(ctx, ref.SessionID); cerr == nil {
			for i := len(chain) - 1; i >= 0; i-- {
				if chain[i].Role == session.RoleAssistant {
					for _, blk := range chain[i].Blocks {
						if blk.Type == "text" && strings.TrimSpace(blk.Text) != "" {
							t.Summary = strings.TrimSpace(blk.Text)
							break
						}
					}
					if t.Summary != "" {
						break
					}
				}
			}
		}
	}
	updated, transitioned, cerr := s.Tasks.CompareAndSave(ctx, t.Version, t)
	if cerr != nil || !transitioned {
		return
	}
	if status.IsTerminal() {
		_ = s.Tasks.ClearSecrets(ctx, updated.SessionID)
		_ = s.Tasks.ClearWebhookSecret(ctx, updated.SessionID)
	}
	s.notifyTaskWebhookAsync(updated, webhookSecEnc, "task.updated")
}
