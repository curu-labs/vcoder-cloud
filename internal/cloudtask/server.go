package cloudtask

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	coreeco "github.com/curu-labs/agent-core/ecosystem"
	"github.com/curu-labs/agent-core/llm"
	"github.com/curu-labs/agent-core/loop"
	"github.com/curu-labs/agent-core/profiles/coding"
	"github.com/curu-labs/agent-core/protocol"
	"github.com/curu-labs/agent-core/runner"
	"github.com/curu-labs/agent-core/scenario"
	"github.com/curu-labs/agent-core/session"
	"github.com/curu-labs/agent-core/tenant"
	"github.com/curu-labs/vcoder-cloud/internal/coder"
	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
	"github.com/curu-labs/vcoder-cloud/internal/gitforge"
	"github.com/google/uuid"
)

const (
	// ToolSWEProposePR is VCoder Cloud's zero-secret PR publishing service tool.
	ToolSWEProposePR = "swe_propose_pr"

	// VCoderSWEIdentity defines VCoder Cloud's standalone software-engineering persona.
	VCoderSWEIdentity = "You are VCoder Cloud, an autonomous software engineering agent operating inside an isolated Git worktree."
)

var safeRepoPathRe = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)

type CreateTaskRequest struct {
	WorkspaceOwner string `json:"workspace_owner,omitempty"`
	WorkspaceName  string `json:"workspace_name"`
	CoderURL       string `json:"coder_url,omitempty"`
	CoderToken     string `json:"coder_token,omitempty"`
	RepoPath       string `json:"repo_path"`
	BaseBranch     string `json:"base_branch,omitempty"`
	Title          string `json:"title,omitempty"`
	Prompt         string `json:"prompt"`
	Model          string `json:"model,omitempty"`

	// Optional task-scoped BYOK LLM & GitForge credentials encrypted at rest via Vault
	// inside vcoder-cloudd (NEVER sent to the Coder workspace container).
	LLMProvider string `json:"llm_provider,omitempty"`
	LLMBaseURL  string `json:"llm_base_url,omitempty"`
	LLMAPIKey   string `json:"llm_api_key,omitempty"`
	ForgeKind   string `json:"forge_kind,omitempty"`
	ForgeURL    string `json:"forge_url,omitempty"`
	ForgeToken  string `json:"forge_token,omitempty"`
	ForgeRepo   string `json:"forge_repo,omitempty"`

	// Optional callback webhook notified when a task reaches a gate or terminal state.
	WebhookURL    string `json:"webhook_url,omitempty"`
	WebhookSecret string `json:"webhook_secret,omitempty"`
}

type PendingGateView struct {
	GateID          string          `json:"gate_id"`
	GateKind        string          `json:"gate_kind"`
	ToolName        string          `json:"tool_name"`
	Reason          string          `json:"reason,omitempty"`
	Tainted         bool            `json:"tainted,omitempty"`
	Arguments       json.RawMessage `json:"arguments,omitempty"`
	OutboundPreview json.RawMessage `json:"outbound_preview,omitempty"`
	CreatedAtMs     int64           `json:"created_at_ms"`
}

type TaskDetailResponse struct {
	Task        Task             `json:"task"`
	PendingGate *PendingGateView `json:"pending_gate,omitempty"`
}

type persistedTaskSecrets struct {
	LLMProvider string `json:"llm_provider,omitempty"`
	LLMBaseURL  string `json:"llm_base_url,omitempty"`
	LLMAPIKey   string `json:"llm_api_key,omitempty"`
	DefaultMdl  string `json:"default_model,omitempty"`
	ForgeKind   string `json:"forge_kind,omitempty"`
	ForgeURL    string `json:"forge_url,omitempty"`
	ForgeToken  string `json:"forge_token,omitempty"`
	ForgeRepo   string `json:"forge_repo,omitempty"`
}

type Service struct {
	Store                 session.Store
	Tasks                 *TaskStore
	Runners               *runner.Hub
	Engine                *loop.Engine
	Authn                 *tenant.Authenticator
	Vault                 *ecosystem.Vault
	Coder                 *coder.Client
	Forge                 *gitforge.Client
	WebSearch             *coreeco.WebSearchManager
	ServiceToken          string
	PublicWSURL           string
	TrustedCoderURL       string
	AllowPrivateEndpoints bool
	RunnerReadyTimeout    time.Duration
}

func NewService(
	store session.Store,
	tasks *TaskStore,
	runners *runner.Hub,
	engine *loop.Engine,
	authn *tenant.Authenticator,
	coderCli *coder.Client,
	allowPrivate bool,
) (*Service, error) {
	if authn == nil {
		authn = tenant.NewAuthenticator("")
	}
	if coderCli == nil {
		coderCli = coder.NewClient(coder.ClientConfig{AllowPrivate: allowPrivate})
	}
	svc := &Service{
		Store:                 store,
		Tasks:                 tasks,
		Runners:               runners,
		Engine:                engine,
		Authn:                 authn,
		Vault:                 ecosystem.NewVault(""),
		Coder:                 coderCli,
		Forge:                 gitforge.NewClient(allowPrivate),
		AllowPrivateEndpoints: allowPrivate,
		RunnerReadyTimeout:    30 * time.Second,
	}
	if engine != nil {
		if err := engine.SetProfiles(svc); err != nil {
			return nil, err
		}
	}
	return svc, nil
}

func (s *Service) vault() *ecosystem.Vault {
	if s.Vault != nil {
		return s.Vault
	}
	return ecosystem.NewVault("")
}

func (s *Service) loadTaskAndSecrets(ctx context.Context, ref scenario.SessionRef) (Task, persistedTaskSecrets, bool, error) {
	if s.Tasks == nil {
		return Task{}, persistedTaskSecrets{}, false, nil
	}
	t, encSecrets, _, ok, err := s.Tasks.GetBySession(ctx, ref.SessionID, ref.OrgID, ref.UserID)
	if err != nil || !ok {
		return Task{}, persistedTaskSecrets{}, false, err
	}
	var sec persistedTaskSecrets
	if encSecrets != "" {
		plain, derr := s.vault().Decrypt(encSecrets)
		if derr != nil {
			return Task{}, persistedTaskSecrets{}, false, derr
		}
		_ = json.Unmarshal([]byte(plain), &sec)
	}
	return t, sec, true, nil
}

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
	if err != nil || !ok {
		return
	}
	if g.Kind == "question" {
		t.Status = TaskAwaitingQuestion
	} else {
		t.Status = TaskAwaitingApproval
	}
	_ = l.svc.Tasks.Save(ctx, t)
	l.svc.notifyTaskWebhookAsync(t, webhookSecEnc, "task.gate")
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
				normBranch, err := gitforge.NormalizeSWEBranch(in.BranchName, task.TaskID)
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
				commitMsg := strings.TrimSpace(in.CommitMessage)
				if commitMsg == "" {
					commitMsg = in.Title
				}
				fk := strings.ToLower(strings.TrimSpace(secrets.ForgeKind))
				if fk == "" {
					fk = ecosystem.ConnKindGitHub
				}
				conn := ecosystem.AppConnection{
					Kind:        fk,
					EndpointURL: strings.TrimSpace(secrets.ForgeURL),
				}
				res, err := s.Forge.PublishBranchAndCreatePR(ctx, conn, secrets.ForgeToken, gitforge.PublishPRInput{
					Repo:          repo,
					BaseBranch:    base,
					BranchName:    in.BranchName,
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
	if s.Tasks == nil || s.Store == nil {
		return
	}
	t, _, webhookSecEnc, ok, err := s.Tasks.GetBySession(ctx, ref.SessionID, ref.OrgID, ref.UserID)
	if err != nil || !ok {
		return
	}
	t.Status = status
	if lastErr != "" && status != TaskCompleted {
		t.LastError = lastErr
	}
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
	_ = s.Tasks.Save(ctx, t)
	if status.IsTerminal() {
		_ = s.Tasks.ClearSecrets(ctx, t.SessionID)
	}
	s.notifyTaskWebhookAsync(t, webhookSecEnc, "task.updated")
	if status.IsTerminal() {
		_ = s.Tasks.ClearWebhookSecret(ctx, t.SessionID)
	}
}

func (s *Service) notifyTaskWebhookAsync(t Task, webhookSecretEnc, eventKind string) {
	u := strings.TrimSpace(t.WebhookURL)
	if u == "" {
		return
	}
	if _, err := ecosystem.ValidateExternalEndpoint(u, s.AllowPrivateEndpoints); err != nil {
		return
	}
	var secret string
	if webhookSecretEnc != "" {
		secret, _ = s.vault().Decrypt(webhookSecretEnc)
	}
	body, err := json.Marshal(map[string]any{
		"event":        eventKind,
		"timestamp_ms": time.Now().UnixMilli(),
		"task":         t,
	})
	if err != nil {
		return
	}
	hc := ecosystem.NewSafeHTTPClient(10*time.Second, s.AllowPrivateEndpoints)
	go func() {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, u, bytes.NewReader(body))
		if err != nil {
			return
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-VCoder-Event", eventKind)
		if secret != "" {
			mac := hmac.New(sha256.New, []byte(secret))
			mac.Write(body)
			req.Header.Set("X-VCoder-Signature", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		}
		resp, err := hc.Do(req)
		if err == nil && resp != nil {
			_ = resp.Body.Close()
		}
	}()
}

// --- HTTP API Handlers ---

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("/healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"vcoder-cloudd"}`))
	})
	if s.Runners != nil {
		mux.HandleFunc("/ws/runner", s.Runners.ServeWS)
		mux.HandleFunc("/internal/runner-rpc", s.Runners.ServeInternalForward)
	}
	mux.HandleFunc("/v1/coder/workspaces", s.requireCaller(s.handleCoderListWorkspaces))
	mux.HandleFunc("/v1/coder/workspaces/wake", s.requireCaller(s.handleCoderWakeWorkspace))
	mux.HandleFunc("/v1/tasks", s.requireCaller(s.handleTasksRoot))
	mux.HandleFunc("/v1/tasks/", s.requireCaller(s.handleTaskSubroute))
	return mux
}

func (s *Service) requireCaller(next func(http.ResponseWriter, *http.Request, tenant.Principal)) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		svcTok := strings.TrimSpace(s.ServiceToken)
		gotSvc := strings.TrimSpace(r.Header.Get("X-VCoder-Service-Token"))
		if gotSvc != "" {
			if svcTok == "" || len(gotSvc) != len(svcTok) || subtle.ConstantTimeCompare([]byte(gotSvc), []byte(svcTok)) != 1 {
				writeJSONError(w, http.StatusUnauthorized, "unauthorized")
				return
			}
			org := strings.TrimSpace(r.Header.Get("X-VCoder-Org-Id"))
			usr := strings.TrimSpace(r.Header.Get("X-VCoder-User-Id"))
			if org == "" || usr == "" {
				writeJSONError(w, http.StatusBadRequest, "missing X-VCoder-Org-Id or X-VCoder-User-Id on service call")
				return
			}
			next(w, r, tenant.Principal{OrgID: org, UserID: usr})
			return
		}

		if s.Authn == nil || !s.Authn.Enabled() {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		prin, err := s.Authn.VerifyBearer(r.Header.Get("Authorization"))
		if err != nil || prin.RunnerID != "" {
			writeJSONError(w, http.StatusUnauthorized, "unauthorized")
			return
		}
		next(w, r, prin)
	}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeJSONError(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

func (s *Service) mintCoderRunnerBootstrap(caller tenant.Principal, owner, wsName string) (runnerID, token, pairingCmd string) {
	runnerID = coder.CoderRunnerID(owner, wsName)
	if s.Authn != nil && s.Authn.Enabled() {
		tok, err := s.Authn.SignToken(tenant.Principal{
			OrgID:    caller.OrgID,
			UserID:   caller.UserID,
			RunnerID: runnerID,
			ExpUnix:  time.Now().Add(30 * 24 * time.Hour).Unix(),
		})
		if err == nil {
			token = tok
		}
	}
	wsURL := strings.TrimSpace(s.PublicWSURL)
	if wsURL == "" {
		wsURL = "ws://vcoder-cloudd.vcoder-system.svc.cluster.local:8788/ws/runner"
	}
	pairingCmd = fmt.Sprintf(
		"mkdir -p ~/.vcoder && umask 077 && cat > ~/.vcoder/cloud-runner.env <<'EOF'\nVCODER_CLOUD_WS_URL=%s\nVCODER_RUNNER_TOKEN=%s\nEOF",
		wsURL, token,
	)
	return runnerID, token, pairingCmd
}

func (s *Service) isRunnerOnline(ctx context.Context, caller tenant.Principal, runnerID string) bool {
	if s.Runners == nil {
		return false
	}
	for _, rn := range s.Runners.ListRunners(ctx, caller) {
		if rn.RunnerID == runnerID {
			return true
		}
	}
	return false
}

func (s *Service) handleCoderListWorkspaces(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		CoderURL   string `json:"coder_url"`
		CoderToken string `json:"coder_token"`
	}
	_ = json.NewDecoder(r.Body).Decode(&req)
	list, err := s.Coder.ListWorkspaces(r.Context(), req.CoderURL, req.CoderToken)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	for i := range list {
		list[i].RunnerOnline = s.isRunnerOnline(r.Context(), caller, list[i].RunnerID)
	}
	writeJSON(w, http.StatusOK, map[string]any{"workspaces": list})
}

func (s *Service) handleCoderWakeWorkspace(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	if r.Method != http.MethodPost {
		writeJSONError(w, http.StatusMethodNotAllowed, "POST required")
		return
	}
	var req struct {
		CoderURL       string `json:"coder_url"`
		CoderToken     string `json:"coder_token"`
		WorkspaceOwner string `json:"workspace_owner"`
		WorkspaceName  string `json:"workspace_name"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	ws, didWake, err := s.Coder.EnsureWorkspaceRunning(r.Context(), req.CoderURL, req.CoderToken, req.WorkspaceOwner, req.WorkspaceName)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	ws.RunnerOnline = s.isRunnerOnline(r.Context(), caller, ws.RunnerID)
	_, _, pairCmd := s.mintCoderRunnerBootstrap(caller, ws.OwnerName, ws.Name)
	writeJSON(w, http.StatusOK, map[string]any{
		"workspace":       ws,
		"woke_from_sleep": didWake,
		"pairing_command": pairCmd,
	})
}

func (s *Service) handleTasksRoot(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	switch r.Method {
	case http.MethodGet:
		list, err := s.Tasks.List(r.Context(), caller, 30)
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, err.Error())
			return
		}
		writeJSON(w, http.StatusOK, map[string]any{"tasks": list})
	case http.MethodPost:
		s.handleCreateTask(w, r, caller)
	default:
		writeJSONError(w, http.StatusMethodNotAllowed, "GET or POST required")
	}
}

func sanitizeRepoPath(raw string) (string, string, error) {
	clean := strings.TrimSpace(strings.TrimPrefix(raw, "~/"))
	clean = strings.TrimPrefix(clean, "./")
	clean = strings.Trim(clean, "/")
	if clean == "" {
		return "", "repo", nil
	}
	if strings.Contains(clean, "..") || !safeRepoPathRe.MatchString(clean) {
		return "", "", fmt.Errorf("invalid repo_path %q (must be a clean relative path under Coder $HOME)", raw)
	}
	slug := path.Base(clean)
	slug = strings.TrimSuffix(slug, ".git")
	if slug == "" || slug == "." {
		slug = "repo"
	}
	return clean, slug, nil
}

func (s *Service) handleCreateTask(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	var req CreateTaskRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Prompt) == "" {
		writeJSONError(w, http.StatusBadRequest, "prompt is required")
		return
	}
	repoRel, repoSlug, err := sanitizeRepoPath(req.RepoPath)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	baseBranch := strings.TrimSpace(req.BaseBranch)
	if baseBranch == "" {
		baseBranch = "main"
	}
	if strings.HasPrefix(baseBranch, "-") || strings.ContainsAny(baseBranch, " \t\n;&|`$") {
		writeJSONError(w, http.StatusBadRequest, "invalid base_branch")
		return
	}
	if strings.TrimSpace(req.LLMBaseURL) != "" {
		if _, err := ecosystem.ValidateExternalEndpoint(req.LLMBaseURL, s.AllowPrivateEndpoints); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid llm_base_url: "+err.Error())
			return
		}
	}
	webhookURL := strings.TrimSpace(req.WebhookURL)
	if webhookURL != "" {
		if _, err := ecosystem.ValidateExternalEndpoint(webhookURL, s.AllowPrivateEndpoints); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid webhook_url: "+err.Error())
			return
		}
	}

	shortID := strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	taskID := "vct_" + shortID
	wtSlug := fmt.Sprintf("%s-%s", repoSlug, shortID)
	title := strings.TrimSpace(req.Title)
	if title == "" {
		rns := []rune(strings.TrimSpace(req.Prompt))
		if len(rns) > 48 {
			title = string(rns[:48]) + "..."
		} else {
			title = string(rns)
		}
	}

	owner := strings.TrimSpace(req.WorkspaceOwner)
	wsName := strings.TrimSpace(req.WorkspaceName)
	coderBase := strings.TrimSpace(req.CoderURL)
	if coderBase == "" {
		coderBase = s.TrustedCoderURL
	}

	if strings.TrimSpace(req.CoderToken) != "" {
		ws, _, werr := s.Coder.EnsureWorkspaceRunning(r.Context(), coderBase, req.CoderToken, owner, wsName)
		if werr != nil {
			writeJSONError(w, http.StatusBadGateway, "coder workspace wake failed: "+werr.Error())
			return
		}
		owner = ws.OwnerName
		wsName = ws.Name
	}
	if owner == "" {
		owner = caller.UserID
	}
	if wsName == "" {
		writeJSONError(w, http.StatusBadRequest, "workspace_name is required")
		return
	}

	runnerID := coder.CoderRunnerID(owner, wsName)
	wtFolderHint := fmt.Sprintf(".vcoder/worktrees/%s", wtSlug)
	webIDE, vscodeURI := coder.BuildIDELinks(coderBase, owner, wsName, wtFolderHint)

	sess, err := s.Store.CreateSession(r.Context(), session.SessionMeta{
		OrgID:          caller.OrgID,
		UserID:         caller.UserID,
		RunnerID:       runnerID,
		Model:          strings.TrimSpace(req.Model),
		PermissionMode: protocol.PermissionModeDefault,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "create session: "+err.Error())
		return
	}

	task := Task{
		TaskID:          taskID,
		OrgID:           caller.OrgID,
		UserID:          caller.UserID,
		SessionID:       sess.SessionID,
		WorkspaceOwner:  owner,
		WorkspaceName:   wsName,
		RunnerID:        runnerID,
		RepoPath:        repoRel,
		BaseBranch:      baseBranch,
		WorktreeSlug:    wtSlug,
		WorktreePath:    wtFolderHint,
		BranchName:      "vcoder/" + wtSlug,
		Title:           title,
		Prompt:          req.Prompt,
		Status:          TaskPreparingWorktree,
		CoderWebIDEURL:  webIDE,
		VSCodeRemoteURI: vscodeURI,
		WebhookURL:      webhookURL,
	}
	if err := s.Tasks.Save(r.Context(), task); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "save task: "+err.Error())
		return
	}

	// Persist encrypted task-scoped credentials in SQL so any replica can execute/resume turns safely.
	var encSecrets, encWebhookSec string
	if strings.TrimSpace(req.LLMAPIKey) != "" || strings.TrimSpace(req.ForgeToken) != "" {
		secPayload := persistedTaskSecrets{
			LLMProvider: strings.TrimSpace(req.LLMProvider),
			LLMBaseURL:  strings.TrimSpace(req.LLMBaseURL),
			LLMAPIKey:   strings.TrimSpace(req.LLMAPIKey),
			DefaultMdl:  strings.TrimSpace(req.Model),
			ForgeKind:   strings.TrimSpace(req.ForgeKind),
			ForgeURL:    strings.TrimSpace(req.ForgeURL),
			ForgeToken:  strings.TrimSpace(req.ForgeToken),
			ForgeRepo:   strings.TrimSpace(req.ForgeRepo),
		}
		rawSec, _ := json.Marshal(secPayload)
		encSecrets, err = s.vault().Encrypt(string(rawSec))
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "encrypt task credentials: "+err.Error())
			return
		}
	}
	if strings.TrimSpace(req.WebhookSecret) != "" {
		encWebhookSec, _ = s.vault().Encrypt(strings.TrimSpace(req.WebhookSecret))
	}
	if encSecrets != "" || webhookURL != "" || encWebhookSec != "" {
		if err := s.Tasks.SaveSecretsAndWebhook(r.Context(), caller, taskID, encSecrets, webhookURL, encWebhookSec); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "persist task credentials: "+err.Error())
			return
		}
	}

	waitCtx, cancel := context.WithTimeout(r.Context(), s.RunnerReadyTimeout)
	defer cancel()
	runnerCtx := tenant.WithPrincipal(waitCtx, caller)
	if err := s.Runners.WaitForRunner(runnerCtx, runnerID); err != nil {
		task.Status = TaskFailed
		task.LastError = fmt.Sprintf("coder workspace runner %q is not connected (ensure vcoder-runner is paired in ~/.vcoder/cloud-runner.env): %v", runnerID, err)
		_ = s.Tasks.Save(r.Context(), task)
		_ = s.Tasks.ClearSecrets(r.Context(), task.SessionID)
		_ = s.Tasks.ClearWebhookSecret(r.Context(), task.SessionID)
		writeJSONError(w, http.StatusGatewayTimeout, task.LastError)
		return
	}

	if repoRel != "" {
		fetchArgs, _ := json.Marshal(map[string]any{
			"command": fmt.Sprintf("git -C %q fetch --quiet origin %q || true", repoRel, baseBranch),
		})
		_, _ = s.Runners.ExecuteTool(runnerCtx, runnerID, protocol.ToolExecuteParams{
			ExecutionID: "fetch_" + shortID,
			SessionID:   sess.SessionID,
			ToolName:    "bash.exec",
			Arguments:   fetchArgs,
			TimeoutMs:   20_000,
		}, nil)
	}

	wtArgs, _ := json.Marshal(map[string]any{
		"name":      wtSlug,
		"repo_path": repoRel,
		"base_ref":  "HEAD",
		"lock":      true,
	})
	wtRes, err := s.Runners.ExecuteTool(runnerCtx, runnerID, protocol.ToolExecuteParams{
		ExecutionID: "wt_" + shortID,
		SessionID:   sess.SessionID,
		ToolName:    "worktree.enter",
		Arguments:   wtArgs,
		TimeoutMs:   15_000,
	}, nil)
	if err != nil || wtRes.Status != protocol.ToolStatusOk {
		errMsg := wtRes.Output
		if err != nil {
			errMsg = err.Error()
		}
		task.Status = TaskFailed
		task.LastError = "isolated git worktree setup failed: " + strings.TrimSpace(errMsg)
		_ = s.Tasks.Save(r.Context(), task)
		_ = s.Tasks.ClearSecrets(r.Context(), task.SessionID)
		_ = s.Tasks.ClearWebhookSecret(r.Context(), task.SessionID)
		writeJSONError(w, http.StatusBadRequest, task.LastError)
		return
	}

	if idx := strings.Index(wtRes.Output, "/"); idx >= 0 {
		rest := wtRes.Output[idx:]
		if sp := strings.Index(rest, " (branch "); sp > 0 {
			absWT := strings.TrimSpace(rest[:sp])
			task.WorktreePath = absWT
			task.CoderWebIDEURL, task.VSCodeRemoteURI = coder.BuildIDELinks(coderBase, owner, wsName, absWT)
		}
	}

	task.Status = TaskRunning
	_ = s.Tasks.Save(r.Context(), task)

	submitCtx := tenant.WithPrincipal(r.Context(), caller)
	if _, err := s.Engine.Submit(submitCtx, protocol.TurnSubmitParams{
		SessionID: sess.SessionID,
		Prompt:    req.Prompt,
		Priority:  protocol.PriorityNext,
	}); err != nil {
		task.Status = TaskFailed
		task.LastError = err.Error()
		_ = s.Tasks.Save(r.Context(), task)
		_ = s.Tasks.ClearSecrets(r.Context(), task.SessionID)
		_ = s.Tasks.ClearWebhookSecret(r.Context(), task.SessionID)
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	writeJSON(w, http.StatusAccepted, TaskDetailResponse{Task: task})
}

func (s *Service) handleTaskSubroute(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	trimmed := strings.TrimPrefix(r.URL.Path, "/v1/tasks/")
	parts := strings.Split(strings.Trim(trimmed, "/"), "/")
	if len(parts) == 0 || parts[0] == "" {
		writeJSONError(w, http.StatusNotFound, "missing task_id")
		return
	}
	taskID := parts[0]
	t, err := s.Tasks.Get(r.Context(), caller, taskID)
	if errors.Is(err, ErrTaskNotFound) {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}

	if len(parts) == 1 && r.Method == http.MethodGet {
		detail := TaskDetailResponse{Task: t}
		if cp, cerr := s.Store.ActiveCheckpoint(r.Context(), t.SessionID); cerr == nil && cp != nil {
			detail.PendingGate = &PendingGateView{
				GateID:          cp.GateID,
				GateKind:        cp.GateKind,
				ToolName:        cp.GatedCall.Name,
				Reason:          cp.Reason,
				Tainted:         cp.Tainted,
				Arguments:       cp.GatedCall.Arguments,
				OutboundPreview: cp.OutboundRequest,
				CreatedAtMs:     cp.CreatedAtMs,
			}
			if cp.GateKind == "question" {
				detail.Task.Status = TaskAwaitingQuestion
			} else {
				detail.Task.Status = TaskAwaitingApproval
			}
		}
		writeJSON(w, http.StatusOK, detail)
		return
	}

	if len(parts) == 2 && parts[1] == "events" && r.Method == http.MethodGet {
		s.handleTaskEventsSSE(w, r, t)
		return
	}

	if len(parts) == 2 && r.Method == http.MethodPost {
		callerCtx := tenant.WithPrincipal(r.Context(), caller)
		switch parts[1] {
		case "steer":
			if t.Status.IsTerminal() {
				writeJSONError(w, http.StatusConflict, "cannot steer a finished task")
				return
			}
			var req struct {
				Prompt   string                `json:"prompt"`
				Priority protocol.TurnPriority `json:"priority"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Prompt) == "" {
				writeJSONError(w, http.StatusBadRequest, "non-empty prompt is required")
				return
			}
			prio := req.Priority
			if prio == "" {
				prio = protocol.PriorityNow
			}
			res, err := s.Engine.Submit(callerCtx, protocol.TurnSubmitParams{
				SessionID: t.SessionID,
				Prompt:    req.Prompt,
				Priority:  prio,
			})
			if err != nil {
				writeJSONError(w, http.StatusInternalServerError, err.Error())
				return
			}
			t.Status = TaskRunning
			_ = s.Tasks.Save(r.Context(), t)
			writeJSON(w, http.StatusOK, res)
			return

		case "approve":
			var req struct {
				GateID            string                    `json:"gate_id"`
				Decision          protocol.ApprovalDecision `json:"decision"`
				Feedback          string                    `json:"feedback,omitempty"`
				ModifiedArguments json.RawMessage           `json:"modified_arguments,omitempty"`
				Answers           map[string]string         `json:"answers,omitempty"`
			}
			if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
				writeJSONError(w, http.StatusBadRequest, err.Error())
				return
			}
			cp, err := s.Store.ActiveCheckpoint(r.Context(), t.SessionID)
			if err != nil || cp == nil {
				writeJSONError(w, http.StatusConflict, "no active pending gate on task")
				return
			}
			gateID := strings.TrimSpace(req.GateID)
			if gateID == "" {
				gateID = cp.GateID
			}
			if cp.GateKind == "question" {
				if err := s.Engine.RespondQuestion(callerCtx, protocol.QuestionRespondParams{
					SessionID:  t.SessionID,
					QuestionID: gateID,
					Answers:    req.Answers,
				}); err != nil {
					writeJSONError(w, http.StatusBadRequest, err.Error())
					return
				}
			} else {
				dec := req.Decision
				if dec == "" {
					dec = protocol.ApprovalAllowOnce
				}
				if err := s.Engine.RespondApproval(callerCtx, protocol.ApprovalRespondParams{
					SessionID:         t.SessionID,
					ApprovalID:        gateID,
					Decision:          dec,
					Feedback:          req.Feedback,
					ModifiedArguments: req.ModifiedArguments,
				}); err != nil {
					writeJSONError(w, http.StatusBadRequest, err.Error())
					return
				}
			}
			t.Status = TaskRunning
			_ = s.Tasks.Save(r.Context(), t)
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": t.Status})
			return

		case "cancel":
			ok := s.Engine.Cancel(callerCtx, t.SessionID)
			t.Status = TaskCancelled
			_ = s.Tasks.Save(r.Context(), t)
			_ = s.Tasks.ClearSecrets(r.Context(), t.SessionID)
			if !ok {
				_ = s.Tasks.ClearWebhookSecret(r.Context(), t.SessionID)
			}
			writeJSON(w, http.StatusOK, map[string]any{"cancelled": ok})
			return
		}
	}

	writeJSONError(w, http.StatusNotFound, "unknown task route")
}

// handleTaskEventsSSE streams live session events (activity, text_delta, thinking_delta,
// approval_requested, turn_completed, etc.) over standard Server-Sent Events so standalone
// VCoder Cloud clients never need direct access to the internal database.
func (s *Service) handleTaskEventsSSE(w http.ResponseWriter, r *http.Request, t Task) {
	flusher, ok := w.(http.Flusher)
	if !ok {
		writeJSONError(w, http.StatusInternalServerError, "streaming unsupported")
		return
	}
	var afterSeq uint64
	if raw := strings.TrimSpace(r.URL.Query().Get("after_seq")); raw != "" {
		afterSeq, _ = strconv.ParseUint(raw, 10, 64)
	} else if lastID := strings.TrimSpace(r.Header.Get("Last-Event-ID")); lastID != "" {
		afterSeq, _ = strconv.ParseUint(lastID, 10, 64)
	}

	w.Header().Set("Content-Type", "text/event-stream")
	w.Header().Set("Cache-Control", "no-cache")
	w.Header().Set("Connection", "keep-alive")
	w.WriteHeader(http.StatusOK)

	ch, unsub := s.Store.SubscribeEvents(t.SessionID)
	defer unsub()

	lastSent := afterSeq
	if replay, err := s.Store.ListEventsSince(r.Context(), t.SessionID, afterSeq); err == nil {
		for _, evt := range replay {
			if evt.Seq <= lastSent {
				continue
			}
			raw, _ := json.Marshal(evt)
			_, _ = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", evt.Seq, evt.Kind, raw)
			lastSent = evt.Seq
		}
	}
	flusher.Flush()

	if r.URL.Query().Get("replay_only") == "1" {
		return
	}

	keepalive := time.NewTicker(15 * time.Second)
	defer keepalive.Stop()
	for {
		select {
		case <-r.Context().Done():
			return
		case <-keepalive.C:
			_, _ = fmt.Fprint(w, ": keepalive\n\n")
			flusher.Flush()
		case evt, open := <-ch:
			if !open {
				return
			}
			if evt.Seq <= lastSent {
				continue
			}
			raw, _ := json.Marshal(evt)
			_, _ = fmt.Fprintf(w, "id: %d\nevent: %s\ndata: %s\n\n", evt.Seq, evt.Kind, raw)
			flusher.Flush()
			lastSent = evt.Seq
		}
	}
}
