package cloudtask

import (
	"context"
	"crypto/subtle"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"path"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/agent-core/llm"
	"github.com/curu-labs/agent-core/loop"
	"github.com/curu-labs/agent-core/policy"
	"github.com/curu-labs/agent-core/protocol"
	"github.com/curu-labs/agent-core/runner"
	"github.com/curu-labs/agent-core/session"
	"github.com/curu-labs/agent-core/tenant"
	"github.com/curu-labs/vcoder-cloud/internal/coder"
	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
	"github.com/curu-labs/vcoder-cloud/internal/gitforge"
	"github.com/google/uuid"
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

	// Optional task-scoped BYOK LLM & GitForge credentials delegated securely from VBot Vault
	// (held strictly inside vcoder-cloudd control plane memory/Vault; NEVER sent to Coder Pod).
	LLMProvider string `json:"llm_provider,omitempty"`
	LLMBaseURL  string `json:"llm_base_url,omitempty"`
	LLMAPIKey   string `json:"llm_api_key,omitempty"`
	ForgeKind   string `json:"forge_kind,omitempty"`
	ForgeURL    string `json:"forge_url,omitempty"`
	ForgeToken  string `json:"forge_token,omitempty"`
	ForgeRepo   string `json:"forge_repo,omitempty"`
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

type taskSecretContext struct {
	llmProvider llm.Provider
	defaultMdl  string
	forgeConn   ecosystem.AppConnection
	forgeToken  string
	forgeRepo   string
}

type Service struct {
	Store                 session.Store
	Tasks                 *TaskStore
	Runners               *runner.Hub
	Engine                *loop.Engine
	Authn                 *tenant.Authenticator
	Coder                 *coder.Client
	Forge                 *gitforge.Client
	ServiceToken          string
	PublicWSURL           string
	TrustedCoderURL       string
	AllowPrivateEndpoints bool
	RunnerReadyTimeout    time.Duration

	mu          sync.RWMutex
	taskBySess  map[string]string
	sessionCred map[string]taskSecretContext
}

func NewService(
	store session.Store,
	runners *runner.Hub,
	engine *loop.Engine,
	authn *tenant.Authenticator,
	coderCli *coder.Client,
	allowPrivate bool,
) (*Service, error) {
	var tasks *TaskStore
	if dbProv, ok := store.(interface{ Database() (*sql.DB, bool) }); ok {
		db, pg := dbProv.Database()
		ts, err := NewTaskStore(db, pg)
		if err != nil {
			return nil, err
		}
		tasks = ts
	}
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
		Coder:                 coderCli,
		Forge:                 gitforge.NewClient(allowPrivate),
		AllowPrivateEndpoints: allowPrivate,
		RunnerReadyTimeout:    30 * time.Second,
		taskBySess:            make(map[string]string),
		sessionCred:           make(map[string]taskSecretContext),
	}
	if engine != nil {
		engine.SetBotHooks(svc)
	}
	return svc, nil
}

// --- `loop.BotHooks` & `loop.UserProviderResolver` implementation for SWE tasks ---

func (s *Service) ResolveUserProvider(_ context.Context, caller tenant.Principal) (llm.Provider, string) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, cred := range s.sessionCred {
		if cred.llmProvider != nil {
			return cred.llmProvider, cred.defaultMdl
		}
	}
	_ = caller
	return nil, ""
}

func (s *Service) ResolveSessionBot(_ context.Context, sessionID string) (loop.BotRuntimeProfile, bool) {
	s.mu.RLock()
	taskID, ok := s.taskBySess[sessionID]
	_, hasForge := s.sessionCred[sessionID]
	s.mu.RUnlock()
	if !ok {
		return loop.BotRuntimeProfile{}, false
	}
	var allow []string
	if hasForge {
		allow = nil // full CLIParity SWE toolset + forge PR tools
	}
	return loop.BotRuntimeProfile{
		BotID:          taskID,
		Name:           "VCoder Cloud SWE Agent",
		Role:           "swe",
		ToolsAllowlist: allow,
		// Coding tasks keep the CLI-parity prompt, tool catalogue and compaction.
		Scenario: loop.ScenarioSWE,
	}, true
}

func (s *Service) SaveMemory(context.Context, tenant.Principal, string, string) (string, error) {
	return "", errors.New("not supported in vcoder-cloud task session")
}
func (s *Service) ForgetMemory(context.Context, tenant.Principal, string, string) error {
	return errors.New("not supported in vcoder-cloud task session")
}
func (s *Service) RegisterWakeup(context.Context, string, string, string, int, string, string) (string, error) {
	return "", errors.New("not supported in vcoder-cloud task session")
}
func (s *Service) CheckBotDailyBudget(context.Context, string) error         { return nil }
func (s *Service) RecordBotUsage(context.Context, string, string, llm.Usage) {}
func (s *Service) DispatchCheckpointedDelegation(context.Context, tenant.Principal, string, string, string, loop.BotRuntimeProfile, json.RawMessage) error {
	return errors.New("delegation is managed by VBot control plane")
}
func (s *Service) EnsureRunnerAwake(context.Context, string, string, string) error { return nil }

func (s *Service) MarkBotTurnFinished(ctx context.Context, sessionID string, _ uint64, _ bool) {
	s.syncTaskFromSession(ctx, sessionID, TaskCompleted, "")
}

func (s *Service) OnBotTurnTerminated(ctx context.Context, sessionID, _ string, status session.TurnStatus) {
	st := TaskFailed
	if status == session.TurnCancelled {
		st = TaskCancelled
	}
	s.syncTaskFromSession(ctx, sessionID, st, string(status))
}

func (s *Service) OnGateCreated(
	ctx context.Context,
	caller tenant.Principal,
	sessionID, _, gateKind, _, _, _ string,
	_ json.RawMessage,
) {
	if s.Tasks == nil {
		return
	}
	s.mu.RLock()
	taskID := s.taskBySess[sessionID]
	s.mu.RUnlock()
	if taskID == "" {
		return
	}
	t, err := s.Tasks.Get(ctx, caller, taskID)
	if err != nil {
		return
	}
	if gateKind == "question" {
		t.Status = TaskAwaitingQuestion
	} else {
		t.Status = TaskAwaitingApproval
	}
	_ = s.Tasks.Save(ctx, t)
}

func (s *Service) ResolveBotCloudTools(_ context.Context, _ tenant.Principal, _ string, prof loop.BotRuntimeProfile) []llm.ToolSpec {
	s.mu.RLock()
	var hasForge bool
	for sessID, tid := range s.taskBySess {
		if tid == prof.BotID {
			hasForge = s.sessionCred[sessID].forgeToken != ""
			break
		}
	}
	s.mu.RUnlock()
	if hasForge {
		return []llm.ToolSpec{
			{
				Name:        loop.ToolSWEProposePR,
				Description: "Collect changes in the isolated Coder Git Worktree and submit a single-card PR Diff approval to the user; once approved, vcoder-cloud creates a swe/* branch and opens the Pull Request without exposing Git tokens inside the Coder container.",
				InputSchema: json.RawMessage(`{"type":"object","required":["title"],"properties":{"repo":{"type":"string","description":"owner/repo"},"base_branch":{"type":"string"},"branch_name":{"type":"string"},"title":{"type":"string"},"body":{"type":"string"}}}`),
			},
		}
	}
	return nil
}

func (s *Service) PrepareBotCloudTool(
	ctx context.Context,
	_ tenant.Principal,
	sessionID, _, runnerID string,
	_ loop.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (bool, policy.Verdict, string, any, error) {
	if toolName != loop.ToolSWEProposePR {
		return false, "", "", nil, nil
	}
	summary, err := gitforge.CollectWorkspaceChanges(ctx, s.Runners, runnerID, sessionID, false)
	if err != nil {
		return true, "", "", nil, err
	}
	if len(summary.ChangedFiles) == 0 && len(summary.DeletedFiles) == 0 {
		return true, "", "", nil, errors.New("no uncommitted file changes detected in isolated worktree")
	}
	var in struct {
		Repo       string `json:"repo"`
		BaseBranch string `json:"base_branch"`
		BranchName string `json:"branch_name"`
		Title      string `json:"title"`
		Body       string `json:"body"`
	}
	_ = json.Unmarshal(rawArgs, &in)
	preview := map[string]any{
		"kind":            "swe_propose_pr",
		"repo":            in.Repo,
		"base_branch":     in.BaseBranch,
		"branch_name":     in.BranchName,
		"title":           in.Title,
		"body":            in.Body,
		"changed_files":   summary.ChangedFiles,
		"deleted_files":   summary.DeletedFiles,
		"sensitive_files": summary.SensitiveFiles,
		"diff_preview":    summary.DiffPreview,
	}
	return true, policy.VerdictAsk, fmt.Sprintf("Approve creating PR %q (%d changed files)", in.Title, len(summary.ChangedFiles)), preview, nil
}

func (s *Service) ExecuteBotCloudTool(
	ctx context.Context,
	caller tenant.Principal,
	sessionID, _, runnerID string,
	prof loop.BotRuntimeProfile,
	toolName string,
	rawArgs json.RawMessage,
) (string, bool, bool, bool, error) {
	if toolName != loop.ToolSWEProposePR {
		return "", true, false, false, fmt.Errorf("unsupported cloud tool %s", toolName)
	}
	s.mu.RLock()
	cred := s.sessionCred[sessionID]
	s.mu.RUnlock()
	if cred.forgeToken == "" {
		return "forge token is not configured for this coding task", true, false, false, nil
	}
	changes, err := gitforge.CollectWorkspaceChanges(ctx, s.Runners, runnerID, sessionID, true)
	if err != nil {
		return err.Error(), true, false, false, nil
	}
	var in struct {
		Repo       string `json:"repo"`
		BaseBranch string `json:"base_branch"`
		BranchName string `json:"branch_name"`
		Title      string `json:"title"`
		Body       string `json:"body"`
	}
	_ = json.Unmarshal(rawArgs, &in)
	repo := strings.TrimSpace(in.Repo)
	if repo == "" {
		repo = cred.forgeRepo
	}
	res, err := s.Forge.PublishBranchAndCreatePR(ctx, cred.forgeConn, cred.forgeToken, gitforge.PublishPRInput{
		Repo:          repo,
		BaseBranch:    in.BaseBranch,
		BranchName:    in.BranchName,
		CommitMessage: in.Title,
		Title:         in.Title,
		Body:          in.Body,
		Files:         changes.Mutations,
	})
	if err != nil {
		return "failed to publish PR: " + err.Error(), true, false, false, nil
	}
	if s.Tasks != nil {
		if t, gerr := s.Tasks.Get(ctx, caller, prof.BotID); gerr == nil {
			t.PRURL = res.HTMLURL
			t.BranchName = res.BranchName
			_ = s.Tasks.Save(ctx, t)
		}
	}
	out, _ := json.Marshal(res)
	return string(out), false, false, false, nil
}

func (s *Service) syncTaskFromSession(ctx context.Context, sessionID string, status TaskStatus, lastErr string) {
	if s.Tasks == nil || s.Store == nil {
		return
	}
	meta, err := s.Store.GetSession(ctx, sessionID)
	if err != nil {
		return
	}
	caller := tenant.Principal{OrgID: meta.OrgID, UserID: meta.UserID}
	s.mu.RLock()
	taskID := s.taskBySess[sessionID]
	s.mu.RUnlock()
	if taskID == "" {
		return
	}
	t, err := s.Tasks.Get(ctx, caller, taskID)
	if err != nil {
		return
	}
	t.Status = status
	if lastErr != "" && status != TaskCompleted {
		t.LastError = lastErr
	}
	if chain, cerr := s.Store.ProjectActiveChain(ctx, sessionID); cerr == nil {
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
		if svcTok != "" && len(gotSvc) == len(svcTok) && subtle.ConstantTimeCompare([]byte(gotSvc), []byte(svcTok)) == 1 {
			org := strings.TrimSpace(r.Header.Get("X-VCoder-Org-Id"))
			usr := strings.TrimSpace(r.Header.Get("X-VCoder-User-Id"))
			if org == "" || usr == "" {
				writeJSONError(w, http.StatusBadRequest, "missing X-VCoder-Org-Id or X-VCoder-User-Id on service call")
				return
			}
			next(w, r, tenant.Principal{OrgID: org, UserID: usr})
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

	// If personal Coder token is supplied, verify / auto-wake the user's persistent Coder Workspace first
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
		PermissionMode: protocol.PermissionModeAutoEdit,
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
	}
	if err := s.Tasks.Save(r.Context(), task); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "save task: "+err.Error())
		return
	}

	// Register in-memory session -> task & optional delegated credentials
	var cred taskSecretContext
	if strings.TrimSpace(req.LLMAPIKey) != "" {
		if strings.EqualFold(strings.TrimSpace(req.LLMProvider), "openai") {
			cred.llmProvider = llm.NewOpenAICompatibleProvider(strings.TrimSpace(req.LLMAPIKey), strings.TrimSpace(req.LLMBaseURL))
		} else {
			cred.llmProvider = llm.NewAnthropicProvider(strings.TrimSpace(req.LLMAPIKey), strings.TrimSpace(req.LLMBaseURL))
		}
		cred.defaultMdl = strings.TrimSpace(req.Model)
	}
	if strings.TrimSpace(req.ForgeToken) != "" {
		fk := strings.ToLower(strings.TrimSpace(req.ForgeKind))
		if fk == "" {
			fk = ecosystem.ConnKindGitHub
		}
		cred.forgeConn = ecosystem.AppConnection{
			Kind:        fk,
			EndpointURL: strings.TrimSpace(req.ForgeURL),
		}
		cred.forgeToken = strings.TrimSpace(req.ForgeToken)
		cred.forgeRepo = strings.TrimSpace(req.ForgeRepo)
	}
	s.mu.Lock()
	s.taskBySess[sess.SessionID] = taskID
	if cred.forgeToken != "" || cred.llmProvider != nil {
		s.sessionCred[sess.SessionID] = cred
	}
	s.mu.Unlock()

	// Wait for `vcoder-runner` in Coder Pod (`coder_script` autostart) and lock isolated Git Worktree
	waitCtx, cancel := context.WithTimeout(r.Context(), s.RunnerReadyTimeout)
	defer cancel()
	runnerCtx := tenant.WithPrincipal(waitCtx, caller)
	if err := s.Runners.WaitForRunner(runnerCtx, runnerID); err != nil {
		task.Status = TaskFailed
		task.LastError = fmt.Sprintf("coder workspace runner %q is not connected (ensure vcoder-runner is paired in ~/.vcoder/cloud-runner.env): %v", runnerID, err)
		_ = s.Tasks.Save(r.Context(), task)
		writeJSONError(w, http.StatusGatewayTimeout, task.LastError)
		return
	}

	// Best-effort read-only `git fetch origin` on primary repo directory before branching isolated worktree
	if repoRel != "" {
		fetchArgs, _ := json.Marshal(map[string]any{
			"command": fmt.Sprintf("git -C %q fetch --quiet origin %q || true", repoRel, baseBranch),
		})
		_, _ = s.Runners.ExecuteTool(runnerCtx, runnerID, protocol.ToolExecuteParams{
			ExecutionID: "fetch_" + shortID,
			SessionID:   sess.SessionID,
			ToolName:    "Bash",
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
		ToolName:    "EnterWorktree",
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
		writeJSONError(w, http.StatusBadRequest, task.LastError)
		return
	}

	// Extract actual canonical worktree path for exact Coder Web IDE / VS Code deep link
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

	if _, err := s.Engine.Submit(r.Context(), protocol.TurnSubmitParams{
		SessionID: sess.SessionID,
		Prompt:    req.Prompt,
		Priority:  protocol.PriorityNext,
	}); err != nil {
		task.Status = TaskFailed
		task.LastError = err.Error()
		_ = s.Tasks.Save(r.Context(), task)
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

	if len(parts) == 2 && r.Method == http.MethodPost {
		switch parts[1] {
		case "steer":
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
			res, err := s.Engine.Submit(r.Context(), protocol.TurnSubmitParams{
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
				if err := s.Engine.RespondQuestion(r.Context(), protocol.QuestionRespondParams{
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
				if err := s.Engine.RespondApproval(r.Context(), protocol.ApprovalRespondParams{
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
			ok := s.Engine.Cancel(r.Context(), t.SessionID)
			t.Status = TaskCancelled
			_ = s.Tasks.Save(r.Context(), t)
			writeJSON(w, http.StatusOK, map[string]any{"cancelled": ok})
			return
		}
	}

	writeJSONError(w, http.StatusNotFound, "unknown task route")
}
