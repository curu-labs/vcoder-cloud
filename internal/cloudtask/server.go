package cloudtask

import (
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"log"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/auth"
	"github.com/curu-labs/vcoder-cloud/internal/clibridge"
	"github.com/curu-labs/vcoder-cloud/internal/coder"
	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
	"github.com/curu-labs/vcoder-cloud/internal/gitforge"
)

const (
	// ToolSWEProposePR is VCoder Cloud's zero-secret PR publishing MCP tool name.
	ToolSWEProposePR = "swe_propose_pr"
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
	CoderURL    string `json:"coder_url,omitempty"`
	CoderToken  string `json:"coder_token,omitempty"`
}

type Service struct {
	Tasks                 *TaskStore
	Hub                   *clibridge.Hub
	Bus                   clibridge.EventBus
	Authn                 *auth.Authenticator
	Vault                 *ecosystem.Vault
	Coder                 *coder.Client
	Forge                 *gitforge.Client
	PlatformLLM           PlatformLLMConfig
	ProxySigningKey       string
	ProxyHTTPClient       *http.Client
	WebhookHTTPClient     *http.Client
	WebhookBackoffs       []time.Duration
	ServiceToken          string
	PublicWSURL           string
	PublicHTTPURL         string
	TrustedCoderURL       string
	AllowPrivateEndpoints bool
	RunnerReadyTimeout    time.Duration
	ProvisionTimeout      time.Duration
	GateTTL               time.Duration
	MaxLLMCallsPerTask    int64

	bgMu        sync.Mutex
	bgCtx       context.Context
	bgCancel    context.CancelFunc
	bgWG        sync.WaitGroup
	provMu      sync.Mutex
	provCancels map[string]context.CancelFunc
}

func NewService(
	tasks *TaskStore,
	hub *clibridge.Hub,
	bus clibridge.EventBus,
	authn *auth.Authenticator,
	coderCli *coder.Client,
	allowPrivate bool,
) (*Service, error) {
	if authn == nil {
		authn = auth.NewAuthenticator("")
	}
	if coderCli == nil {
		coderCli = coder.NewClient(coder.ClientConfig{AllowPrivate: allowPrivate})
	}
	if bus == nil {
		bus = clibridge.NewMemoryEventBus(512)
	}
	bgCtx, bgCancel := context.WithCancel(context.Background())
	svc := &Service{
		Tasks:                 tasks,
		Hub:                   hub,
		Bus:                   bus,
		Authn:                 authn,
		Vault:                 ecosystem.NewVault(""),
		Coder:                 coderCli,
		Forge:                 gitforge.NewClient(allowPrivate),
		AllowPrivateEndpoints: allowPrivate,
		RunnerReadyTimeout:    30 * time.Second,
		ProvisionTimeout:      defaultProvisioningTTL,
		GateTTL:               defaultGateTTL,
		MaxLLMCallsPerTask:    200,
		bgCtx:                 bgCtx,
		bgCancel:              bgCancel,
		provCancels:           make(map[string]context.CancelFunc),
	}
	if hub != nil {
		hub.SetCallbacks(clibridge.HubCallbacks{
			OnEvent:     svc.onAgentEvent,
			OnGate:      svc.onAgentGate,
			OnCompleted: svc.onAgentCompleted,
			OnFailed:    svc.onAgentFailed,
			OnPublishPR: svc.onAgentPublishPR,
		})
	}
	return svc, nil
}

func (s *Service) bgContext() context.Context {
	s.bgMu.Lock()
	defer s.bgMu.Unlock()
	if s.bgCtx == nil {
		s.bgCtx, s.bgCancel = context.WithCancel(context.Background())
	}
	return s.bgCtx
}

func (s *Service) registerProvisionCancel(taskID string, cancel context.CancelFunc) {
	s.provMu.Lock()
	defer s.provMu.Unlock()
	if s.provCancels == nil {
		s.provCancels = make(map[string]context.CancelFunc)
	}
	s.provCancels[taskID] = cancel
}

func (s *Service) unregisterProvisionCancel(taskID string) {
	s.provMu.Lock()
	defer s.provMu.Unlock()
	delete(s.provCancels, taskID)
}

func (s *Service) cancelProvision(taskID string) bool {
	s.provMu.Lock()
	cancel, ok := s.provCancels[taskID]
	s.provMu.Unlock()
	if ok && cancel != nil {
		cancel()
	}
	return ok
}

// WaitBackground blocks until all in-flight background provisioning, webhook,
// and reaper goroutines finish (primarily useful in tests).
func (s *Service) WaitBackground() {
	s.bgWG.Wait()
}

// Shutdown cancels background loops and waits for in-flight goroutines to exit.
func (s *Service) Shutdown(ctx context.Context) error {
	s.bgMu.Lock()
	cancel := s.bgCancel
	s.bgMu.Unlock()
	if cancel != nil {
		cancel()
	}
	if s.Hub != nil {
		s.Hub.CloseAll()
	}
	done := make(chan struct{})
	go func() {
		s.bgWG.Wait()
		close(done)
	}()
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Service) vault() *ecosystem.Vault {
	if s.Vault != nil {
		return s.Vault
	}
	return ecosystem.NewVault("")
}

func (s *Service) llmProxyBaseURL() string {
	if base := strings.TrimRight(strings.TrimSpace(s.PublicHTTPURL), "/"); base != "" {
		return base + "/v1/llm-proxy"
	}
	ws := strings.TrimSpace(s.PublicWSURL)
	if ws != "" {
		derived := ws
		switch {
		case strings.HasPrefix(derived, "wss://"):
			derived = "https://" + strings.TrimPrefix(derived, "wss://")
		case strings.HasPrefix(derived, "ws://"):
			derived = "http://" + strings.TrimPrefix(derived, "ws://")
		}
		for _, suffix := range []string{"/ws/runner", "/ws/agent"} {
			derived = strings.TrimSuffix(derived, suffix)
		}
		return strings.TrimRight(derived, "/") + "/v1/llm-proxy"
	}
	return "http://vcoder-cloudd.vbot-system.svc.cluster.local:8788/v1/llm-proxy"
}

func (s *Service) decryptSecrets(enc string) (persistedTaskSecrets, error) {
	var sec persistedTaskSecrets
	if strings.TrimSpace(enc) == "" {
		return sec, nil
	}
	plain, err := s.vault().Decrypt(enc)
	if err != nil {
		return sec, err
	}
	_ = json.Unmarshal([]byte(plain), &sec)
	return sec, nil
}

func (s *Service) publishEvent(ctx context.Context, taskID, sessionID, kind string, payload json.RawMessage) {
	if s.Tasks == nil {
		return
	}
	evt, err := s.Tasks.AppendEvent(ctx, taskID, sessionID, kind, payload)
	if err != nil {
		log.Printf("[vcoder-cloudd] append event error (task=%s kind=%s): %v", taskID, kind, err)
		return
	}
	if s.Bus != nil {
		_ = s.Bus.Publish(ctx, evt)
	}
}

// --- Agent Bridge Callbacks ---

func (s *Service) onAgentEvent(ctx context.Context, caller auth.Principal, evt clibridge.TaskEventNotification) {
	if s.Tasks == nil {
		return
	}
	t, _, _, ok, err := s.Tasks.GetBySession(ctx, evt.SessionID, caller.OrgID, caller.UserID)
	if err != nil || !ok {
		return
	}
	s.publishEvent(ctx, t.TaskID, t.SessionID, evt.Kind, evt.Payload)
}

func (s *Service) onAgentGate(ctx context.Context, caller auth.Principal, gate clibridge.TaskGateNotification) {
	if s.Tasks == nil {
		return
	}
	t, _, whSec, ok, err := s.Tasks.GetBySession(ctx, gate.SessionID, caller.OrgID, caller.UserID)
	if err != nil || !ok || t.Status.IsTerminal() {
		return
	}
	gate.TaskID = t.TaskID
	savedGate, err := s.Tasks.SavePendingGate(ctx, caller.OrgID, caller.UserID, gate)
	if err != nil {
		log.Printf("[vcoder-cloudd] save pending gate error: %v", err)
		return
	}
	rawGate, _ := json.Marshal(savedGate)
	s.publishEvent(ctx, t.TaskID, t.SessionID, "gate_requested", rawGate)

	nextStatus := TaskAwaitingApproval
	if savedGate.GateKind == "question" {
		nextStatus = TaskAwaitingQuestion
	}
	if transitioned, cerr := s.Tasks.TransitionNonTerminal(ctx, t.OrgID, t.UserID, t.TaskID, nextStatus, "", ""); cerr == nil && transitioned {
		updated, gerr := s.Tasks.Get(ctx, caller, t.TaskID)
		if gerr != nil {
			t.Status = nextStatus
			updated = t
		}
		s.notifyTaskWebhookAsync(updated, whSec, "task.gate")
	}
}

func (s *Service) onAgentCompleted(ctx context.Context, caller auth.Principal, done clibridge.TaskCompletedNotification) {
	if s.Tasks == nil {
		return
	}
	t, _, whSec, ok, err := s.Tasks.GetBySession(ctx, done.SessionID, caller.OrgID, caller.UserID)
	if err != nil || !ok || t.Status.IsTerminal() {
		return
	}
	if t.LLMCalls == 0 && (done.InputTokens > 0 || done.OutputTokens > 0) {
		_ = s.Tasks.AddUsage(ctx, t.SessionID, done.InputTokens, done.OutputTokens)
	}
	summary := strings.TrimSpace(done.Summary)
	transitioned, cerr := s.Tasks.TransitionNonTerminal(ctx, t.OrgID, t.UserID, t.TaskID, TaskCompleted, summary, "")
	if cerr != nil || !transitioned {
		return
	}
	_, _ = s.Tasks.ResolvePendingGate(ctx, t.SessionID, "")
	_ = s.Tasks.ClearSecrets(ctx, t.SessionID)
	_ = s.Tasks.ClearWebhookSecret(ctx, t.SessionID)
	updated, gerr := s.Tasks.Get(ctx, caller, t.TaskID)
	if gerr != nil {
		t.Status = TaskCompleted
		if summary != "" {
			t.Summary = summary
		}
		updated = t
	}
	s.notifyTaskWebhookAsync(updated, whSec, "task.updated")
}

func (s *Service) onAgentFailed(ctx context.Context, caller auth.Principal, fail clibridge.TaskFailedNotification) {
	if s.Tasks == nil {
		return
	}
	t, _, whSec, ok, err := s.Tasks.GetBySession(ctx, fail.SessionID, caller.OrgID, caller.UserID)
	if err != nil || !ok || t.Status.IsTerminal() {
		return
	}
	errMsg := strings.TrimSpace(fail.Error)
	if errMsg == "" {
		errMsg = "headless vcoder failed"
	}
	transitioned, cerr := s.Tasks.TransitionNonTerminal(ctx, t.OrgID, t.UserID, t.TaskID, TaskFailed, "", errMsg)
	if cerr != nil || !transitioned {
		return
	}
	_, _ = s.Tasks.ResolvePendingGate(ctx, t.SessionID, "")
	_ = s.Tasks.ClearSecrets(ctx, t.SessionID)
	_ = s.Tasks.ClearWebhookSecret(ctx, t.SessionID)
	updated, gerr := s.Tasks.Get(ctx, caller, t.TaskID)
	if gerr != nil {
		t.Status = TaskFailed
		t.LastError = errMsg
		updated = t
	}
	s.notifyTaskWebhookAsync(updated, whSec, "task.updated")
}

func (s *Service) onAgentPublishPR(ctx context.Context, caller auth.Principal, req clibridge.PublishPRRequest) (clibridge.PublishPRResponse, error) {
	if s.Tasks == nil {
		return clibridge.PublishPRResponse{}, errors.New("task store unavailable")
	}
	t, encSec, _, ok, err := s.Tasks.GetBySession(ctx, req.SessionID, caller.OrgID, caller.UserID)
	if err != nil {
		return clibridge.PublishPRResponse{}, err
	}
	if !ok {
		return clibridge.PublishPRResponse{}, errors.New("task not found for session")
	}
	if t.Status.IsTerminal() {
		return clibridge.PublishPRResponse{}, errors.New("cannot publish PR for a finished task")
	}
	sec, err := s.decryptSecrets(encSec)
	if err != nil {
		return clibridge.PublishPRResponse{}, fmt.Errorf("decrypt forge credentials: %w", err)
	}
	if strings.TrimSpace(sec.ForgeToken) == "" {
		return clibridge.PublishPRResponse{}, errors.New("forge token is not configured for this task")
	}
	return s.publishPRForTask(ctx, t, sec, req)
}

func (s *Service) publishPRForTask(ctx context.Context, t Task, sec persistedTaskSecrets, req clibridge.PublishPRRequest) (clibridge.PublishPRResponse, error) {
	if len(req.Files) == 0 {
		return clibridge.PublishPRResponse{}, errors.New("no changed files supplied for PR publishing")
	}
	repo := strings.TrimSpace(req.Repo)
	if repo == "" {
		repo = strings.TrimSpace(sec.ForgeRepo)
	}
	base := strings.TrimSpace(req.BaseBranch)
	if base == "" {
		base = t.BaseBranch
	}
	branchName := strings.TrimSpace(req.BranchName)
	if branchName == "" {
		branchName = t.BranchName
	}
	title := strings.TrimSpace(req.Title)
	if title == "" {
		title = t.Title
	}
	commitMsg := strings.TrimSpace(req.CommitMessage)
	if commitMsg == "" {
		commitMsg = title
	}
	fk := strings.ToLower(strings.TrimSpace(sec.ForgeKind))
	if fk == "" {
		fk = gitforge.ForgeKindGitHub
	}
	muts := make([]gitforge.FileMutation, 0, len(req.Files))
	for _, f := range req.Files {
		muts = append(muts, gitforge.FileMutation{
			Path:      f.Path,
			Deleted:   f.Deleted,
			RawBase64: f.RawBase64,
		})
	}
	res, err := s.Forge.PublishBranchAndCreatePR(ctx, gitforge.ForgeConfig{
		Kind:        fk,
		EndpointURL: strings.TrimSpace(sec.ForgeURL),
	}, sec.ForgeToken, gitforge.PublishPRInput{
		Repo:          repo,
		BaseBranch:    base,
		BranchName:    branchName,
		CommitMessage: commitMsg,
		Title:         title,
		Body:          req.Body,
		Files:         muts,
	})
	if err != nil {
		return clibridge.PublishPRResponse{}, fmt.Errorf("failed to publish PR: %w", err)
	}

	_ = s.Tasks.UpdatePR(ctx, t.OrgID, t.UserID, t.TaskID, res.HTMLURL, res.BranchName)

	out := clibridge.PublishPRResponse{
		Number:     res.PRNumber,
		HTMLURL:    res.HTMLURL,
		BranchName: res.BranchName,
		CommitSHA:  res.CommitSHA,
	}
	raw, _ := json.Marshal(out)
	s.publishEvent(ctx, t.TaskID, t.SessionID, "pr_created", raw)
	return out, nil
}

// --- HTTP API Handlers (Go 1.26 ServeMux method + path parameter routing) ---

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"vcoder-cloudd"}`))
	})
	if s.Hub != nil {
		mux.HandleFunc("/ws/runner", rejectBrowserOrigin(s.Hub.ServeWS))
		mux.HandleFunc("/ws/agent", rejectBrowserOrigin(s.Hub.ServeWS))
		mux.HandleFunc("/internal/runner-rpc", s.Hub.ServeInternalForward)
	}
	mux.HandleFunc("POST /v1/coder/workspaces", s.requireCaller(s.handleCoderListWorkspaces))
	mux.HandleFunc("POST /v1/coder/workspaces/wake", s.requireCaller(s.handleCoderWakeWorkspace))
	mux.HandleFunc("GET /v1/tasks", s.requireCaller(s.handleListTasks))
	mux.HandleFunc("POST /v1/tasks", s.requireCaller(s.handleCreateTask))
	mux.HandleFunc("GET /v1/tasks/{taskID}", s.requireCaller(s.handleGetTask))
	mux.HandleFunc("GET /v1/tasks/{taskID}/events", s.requireCaller(s.handleTaskEventsRoute))
	mux.HandleFunc("POST /v1/tasks/{taskID}/steer", s.requireCaller(s.handleSteerTask))
	mux.HandleFunc("POST /v1/tasks/{taskID}/approve", s.requireCaller(s.handleApproveTask))
	mux.HandleFunc("POST /v1/tasks/{taskID}/propose-pr", s.requireCaller(s.handleProposePRTask))
	mux.HandleFunc("POST /v1/tasks/{taskID}/cancel", s.requireCaller(s.handleCancelTask))

	// Zero-secret streaming LLM proxy for headless `vcoder` CLI (Gate #3).
	// `vcoder` sends an unauthenticated HEAD probe to VOYAH_BASE_URL on startup.
	headOK := func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusOK)
	}
	mux.HandleFunc("HEAD /v1/llm-proxy", headOK)
	mux.HandleFunc("HEAD /v1/llm-proxy/", headOK)
	mux.HandleFunc("POST /v1/llm-proxy/v1/messages", func(w http.ResponseWriter, r *http.Request) {
		s.handleLLMProxy(w, r, "anthropic")
	})
	mux.HandleFunc("POST /v1/llm-proxy/v1/chat/completions", func(w http.ResponseWriter, r *http.Request) {
		s.handleLLMProxy(w, r, "openai")
	})
	return withRecover(mux)
}

func withRecover(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		defer func() {
			if rec := recover(); rec != nil {
				log.Printf("[vcoder-cloudd] panic recovered on %s %s: %v", r.Method, r.URL.Path, rec)
				writeJSONError(w, http.StatusInternalServerError, "internal server error")
			}
		}()
		next.ServeHTTP(w, r)
	})
}

// rejectBrowserOrigin rejects WebSocket upgrade attempts carrying a non-empty
// browser Origin header so non-browser agent endpoints cannot be targeted by
// cross-site browser CSRF probes.
func rejectBrowserOrigin(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if strings.TrimSpace(r.Header.Get("Origin")) != "" {
			writeJSONError(w, http.StatusForbidden, "browser origin is not allowed on runner websocket")
			return
		}
		next(w, r)
	}
}

func (s *Service) requireCaller(next func(http.ResponseWriter, *http.Request, auth.Principal)) http.HandlerFunc {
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
			next(w, r, auth.Principal{OrgID: org, UserID: usr})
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

func (s *Service) mintCoderRunnerBootstrap(caller auth.Principal, owner, wsName string) (runnerID, token, pairingCmd string) {
	runnerID = coder.CoderRunnerID(owner, wsName)
	if s.Authn != nil && s.Authn.Enabled() {
		tok, err := s.Authn.SignToken(auth.Principal{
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
		wsURL = "ws://vcoder-cloudd.vbot-system.svc.cluster.local:8788/ws/runner"
	}
	pairingCmd = fmt.Sprintf(
		"mkdir -p ~/.vcoder && umask 077 && cat > ~/.vcoder/cloud-runner.env <<'EOF'\nVCODER_CLOUD_WS_URL=%s\nVCODER_RUNNER_TOKEN=%s\nEOF",
		wsURL, token,
	)
	return runnerID, token, pairingCmd
}

func (s *Service) isRunnerOnline(ctx context.Context, caller auth.Principal, runnerID string) bool {
	if s.Hub == nil {
		return false
	}
	return s.Hub.IsAgentOnline(ctx, caller, runnerID)
}

func (s *Service) ensureAgentReady(ctx context.Context, caller auth.Principal, t Task, sec persistedTaskSecrets) error {
	if s.Hub == nil {
		return errors.New("cli bridge hub is not initialized")
	}
	if s.Hub.IsAgentOnline(ctx, caller, t.RunnerID) {
		return nil
	}
	if strings.TrimSpace(sec.CoderToken) != "" {
		coderBase := strings.TrimSpace(sec.CoderURL)
		if coderBase == "" {
			coderBase = s.TrustedCoderURL
		}
		if _, _, err := s.Coder.EnsureWorkspaceRunning(ctx, coderBase, sec.CoderToken, t.WorkspaceOwner, t.WorkspaceName); err != nil {
			return fmt.Errorf("wake hibernated coder workspace: %w", err)
		}
	}
	timeout := s.RunnerReadyTimeout
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	waitCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	return s.Hub.WaitForAgent(auth.WithPrincipal(waitCtx, caller), t.RunnerID)
}

func (s *Service) handleCoderListWorkspaces(w http.ResponseWriter, r *http.Request, caller auth.Principal) {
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

func (s *Service) handleCoderWakeWorkspace(w http.ResponseWriter, r *http.Request, caller auth.Principal) {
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

func (s *Service) handleListTasks(w http.ResponseWriter, r *http.Request, caller auth.Principal) {
	list, err := s.Tasks.List(r.Context(), caller, 30)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": list})
}

func (s *Service) loadOwnedTask(w http.ResponseWriter, r *http.Request, caller auth.Principal) (Task, bool) {
	taskID := strings.TrimSpace(r.PathValue("taskID"))
	if taskID == "" {
		writeJSONError(w, http.StatusNotFound, "missing task_id")
		return Task{}, false
	}
	t, err := s.Tasks.Get(r.Context(), caller, taskID)
	if errors.Is(err, ErrTaskNotFound) {
		writeJSONError(w, http.StatusNotFound, err.Error())
		return Task{}, false
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return Task{}, false
	}
	return t, true
}

func (s *Service) handleGetTask(w http.ResponseWriter, r *http.Request, caller auth.Principal) {
	t, ok := s.loadOwnedTask(w, r, caller)
	if !ok {
		return
	}
	detail := TaskDetailResponse{Task: t}
	if !t.Status.IsTerminal() && s.Tasks != nil {
		if g, err := s.Tasks.ActivePendingGate(r.Context(), t.SessionID); err == nil && g != nil {
			detail.PendingGate = g
			if g.GateKind == "question" {
				detail.Task.Status = TaskAwaitingQuestion
			} else {
				detail.Task.Status = TaskAwaitingApproval
			}
		}
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Service) handleTaskEventsRoute(w http.ResponseWriter, r *http.Request, caller auth.Principal) {
	t, ok := s.loadOwnedTask(w, r, caller)
	if !ok {
		return
	}
	s.handleTaskEventsSSE(w, r, t)
}

func (s *Service) handleSteerTask(w http.ResponseWriter, r *http.Request, caller auth.Principal) {
	t, ok := s.loadOwnedTask(w, r, caller)
	if !ok {
		return
	}
	if t.Status.IsTerminal() {
		writeJSONError(w, http.StatusConflict, "cannot steer a finished task")
		return
	}
	var req struct {
		Prompt   string `json:"prompt"`
		Priority string `json:"priority"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || strings.TrimSpace(req.Prompt) == "" {
		writeJSONError(w, http.StatusBadRequest, "non-empty prompt is required")
		return
	}
	_, encSec, _, err := s.Tasks.GetWithSecrets(r.Context(), caller, t.TaskID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sec, _ := s.decryptSecrets(encSec)
	if err := s.ensureAgentReady(r.Context(), caller, t, sec); err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	agentCtx := auth.WithPrincipal(r.Context(), caller)
	var steerRes clibridge.TaskSteerResult
	err = s.Hub.Call(agentCtx, t.RunnerID, "task.steer", clibridge.TaskSteerParams{
		TaskID:    t.TaskID,
		SessionID: t.SessionID,
		Prompt:    req.Prompt,
		Interrupt: strings.EqualFold(strings.TrimSpace(req.Priority), "now"),
	}, &steerRes)

	resumed := false
	if err != nil || !steerRes.Delivered {
		proxyTok, merr := s.MintTaskProxyToken(t, defaultProxyTokenTTL, s.MaxLLMCallsPerTask)
		if merr != nil {
			writeJSONError(w, http.StatusInternalServerError, merr.Error())
			return
		}
		_, _ = s.Tasks.TransitionToRunningIfNoPendingGate(r.Context(), caller.OrgID, caller.UserID, t.TaskID, t.SessionID)
		var startRes clibridge.TaskStartResult
		if serr := s.Hub.Call(agentCtx, t.RunnerID, "task.start", clibridge.TaskStartParams{
			TaskID:          t.TaskID,
			SessionID:       t.SessionID,
			WorktreePath:    t.WorktreePath,
			Prompt:          req.Prompt,
			Model:           t.Model,
			LLMProxyURL:     s.llmProxyBaseURL(),
			LLMProxyToken:   proxyTok,
			EnableProposePR: strings.TrimSpace(sec.ForgeToken) != "",
			Resume:          true,
		}, &startRes); serr != nil {
			writeJSONError(w, http.StatusBadGateway, "resume headless vcoder failed: "+serr.Error())
			return
		}
		resumed = true
	} else {
		_, _ = s.Tasks.TransitionToRunningIfNoPendingGate(r.Context(), caller.OrgID, caller.UserID, t.TaskID, t.SessionID)
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"delivered": steerRes.Delivered,
		"resumed":   resumed,
		"status":    TaskRunning,
	})
}

func (s *Service) handleApproveTask(w http.ResponseWriter, r *http.Request, caller auth.Principal) {
	t, ok := s.loadOwnedTask(w, r, caller)
	if !ok {
		return
	}
	if t.Status.IsTerminal() {
		writeJSONError(w, http.StatusConflict, "cannot approve a gate on a finished task")
		return
	}
	var req struct {
		GateID            string            `json:"gate_id"`
		Decision          string            `json:"decision"`
		Feedback          string            `json:"feedback,omitempty"`
		ModifiedArguments json.RawMessage   `json:"modified_arguments,omitempty"`
		Answers           map[string]string `json:"answers,omitempty"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	gate, err := s.Tasks.ActivePendingGate(r.Context(), t.SessionID)
	if err != nil || gate == nil {
		writeJSONError(w, http.StatusConflict, "no active pending gate on task")
		return
	}
	gateID := strings.TrimSpace(req.GateID)
	if gateID == "" {
		gateID = gate.GateID
	}
	decision := strings.TrimSpace(req.Decision)
	if decision == "" {
		decision = "allow_once"
	}

	_, encSec, _, err := s.Tasks.GetWithSecrets(r.Context(), caller, t.TaskID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sec, _ := s.decryptSecrets(encSec)
	if err := s.ensureAgentReady(r.Context(), caller, t, sec); err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}

	agentCtx := auth.WithPrincipal(r.Context(), caller)
	var resolveRes clibridge.TaskResolveGateResult
	callErr := s.Hub.Call(agentCtx, t.RunnerID, "task.resolve_gate", clibridge.TaskResolveGateParams{
		TaskID:            t.TaskID,
		SessionID:         t.SessionID,
		GateID:            gateID,
		Decision:          decision,
		Feedback:          req.Feedback,
		ModifiedArguments: req.ModifiedArguments,
		Answers:           req.Answers,
	}, &resolveRes)

	resumed := false
	if callErr != nil || !resolveRes.Delivered {
		// Gate #2 hibernation recovery: the Coder workspace stopped while waiting for
		// human approval, so the original CLI process exited. Resume via `--resume <uuid>`.
		resumePrompt, allowedTools, err := s.prepareHibernateResume(agentCtx, t, sec, gate, decision, req.Feedback, req.Answers)
		if err != nil {
			writeJSONError(w, http.StatusBadGateway, err.Error())
			return
		}
		proxyTok, merr := s.MintTaskProxyToken(t, defaultProxyTokenTTL, s.MaxLLMCallsPerTask)
		if merr != nil {
			writeJSONError(w, http.StatusInternalServerError, merr.Error())
			return
		}
		_, _ = s.Tasks.ResolvePendingGate(r.Context(), t.SessionID, gateID)
		_, _ = s.Tasks.TransitionToRunningIfNoPendingGate(r.Context(), caller.OrgID, caller.UserID, t.TaskID, t.SessionID)
		var startRes clibridge.TaskStartResult
		if serr := s.Hub.Call(agentCtx, t.RunnerID, "task.start", clibridge.TaskStartParams{
			TaskID:          t.TaskID,
			SessionID:       t.SessionID,
			WorktreePath:    t.WorktreePath,
			Prompt:          resumePrompt,
			Model:           t.Model,
			LLMProxyURL:     s.llmProxyBaseURL(),
			LLMProxyToken:   proxyTok,
			EnableProposePR: strings.TrimSpace(sec.ForgeToken) != "",
			Resume:          true,
			AllowedTools:    allowedTools,
		}, &startRes); serr != nil {
			writeJSONError(w, http.StatusBadGateway, "resume vcoder after hibernation failed: "+serr.Error())
			return
		}
		resumed = true
	} else {
		_, _ = s.Tasks.ResolvePendingGate(r.Context(), t.SessionID, gateID)
		_, _ = s.Tasks.TransitionToRunningIfNoPendingGate(r.Context(), caller.OrgID, caller.UserID, t.TaskID, t.SessionID)
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"resumed": resumed,
		"status":  TaskRunning,
	})
}

func (s *Service) prepareHibernateResume(
	ctx context.Context,
	t Task,
	sec persistedTaskSecrets,
	gate *PendingGateView,
	decision, feedback string,
	answers map[string]string,
) (string, []string, error) {
	if gate.GateKind == "question" {
		rawAns, _ := json.Marshal(answers)
		return fmt.Sprintf("The user answered your clarifying question (%s): %s. Please continue executing the task.", gate.ToolName, string(rawAns)), nil, nil
	}
	if strings.EqualFold(decision, "deny") {
		reason := strings.TrimSpace(feedback)
		if reason == "" {
			reason = "user denied the requested tool action"
		}
		return fmt.Sprintf("The user DENIED your pending %s request (%s). Do not repeat the denied action; adjust your plan or summarize.", gate.ToolName, reason), nil, nil
	}
	// If the approved gate was swe_propose_pr and the workspace hibernated during review,
	// publish the PR directly from vcoder-cloudd now that the workspace is back online.
	if (gate.ToolName == clibridge.ToolMCPProposePR || gate.ToolName == ToolSWEProposePR) && strings.TrimSpace(sec.ForgeToken) != "" {
		var args struct {
			Repo          string `json:"repo"`
			BaseBranch    string `json:"base_branch"`
			BranchName    string `json:"branch_name"`
			CommitMessage string `json:"commit_message"`
			Title         string `json:"title"`
			Body          string `json:"body"`
		}
		_ = json.Unmarshal(gate.Arguments, &args)
		var changes clibridge.WorktreeCollectResult
		if err := s.Hub.Call(ctx, t.RunnerID, "worktree.collect_changes", clibridge.WorktreeCollectParams{
			WorktreePath: t.WorktreePath,
			IncludeBlobs: true,
		}, &changes); err != nil {
			return "", nil, fmt.Errorf("collect worktree changes after wake: %w", err)
		}
		prRes, err := s.publishPRForTask(ctx, t, sec, clibridge.PublishPRRequest{
			TaskID:        t.TaskID,
			SessionID:     t.SessionID,
			Repo:          args.Repo,
			BaseBranch:    args.BaseBranch,
			BranchName:    args.BranchName,
			CommitMessage: args.CommitMessage,
			Title:         args.Title,
			Body:          args.Body,
			Files:         changes.Files,
		})
		if err != nil {
			return "", nil, err
		}
		return fmt.Sprintf("The user approved your PR proposal and vcoder-cloud published PR #%d on branch %s (%s). Provide a concise final summary and conclude.", prRes.Number, prRes.BranchName, prRes.HTMLURL), nil, nil
	}
	return fmt.Sprintf("The user APPROVED your previously requested %s action (arguments: %s). The workspace was woken from sleep; please proceed with that approved action and complete the task.", gate.ToolName, string(gate.Arguments)), []string{gate.ToolName}, nil
}

// handleProposePRTask allows callers to explicitly trigger zero-secret PR publishing
// from the task's isolated worktree without exposing Forge tokens to the container.
func (s *Service) handleProposePRTask(w http.ResponseWriter, r *http.Request, caller auth.Principal) {
	t, ok := s.loadOwnedTask(w, r, caller)
	if !ok {
		return
	}
	var req struct {
		Repo          string `json:"repo"`
		BaseBranch    string `json:"base_branch"`
		BranchName    string `json:"branch_name"`
		CommitMessage string `json:"commit_message"`
		Title         string `json:"title"`
		Body          string `json:"body"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	_, encSec, _, err := s.Tasks.GetWithSecrets(r.Context(), caller, t.TaskID)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	sec, err := s.decryptSecrets(encSec)
	if err != nil || strings.TrimSpace(sec.ForgeToken) == "" {
		writeJSONError(w, http.StatusConflict, "forge credentials are no longer available for this task")
		return
	}
	if err := s.ensureAgentReady(r.Context(), caller, t, sec); err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	agentCtx := auth.WithPrincipal(r.Context(), caller)
	var changes clibridge.WorktreeCollectResult
	if err := s.Hub.Call(agentCtx, t.RunnerID, "worktree.collect_changes", clibridge.WorktreeCollectParams{
		WorktreePath: t.WorktreePath,
		IncludeBlobs: true,
	}, &changes); err != nil {
		writeJSONError(w, http.StatusBadRequest, "collect worktree changes: "+err.Error())
		return
	}
	res, err := s.publishPRForTask(r.Context(), t, sec, clibridge.PublishPRRequest{
		TaskID:        t.TaskID,
		SessionID:     t.SessionID,
		Repo:          req.Repo,
		BaseBranch:    req.BaseBranch,
		BranchName:    req.BranchName,
		CommitMessage: req.CommitMessage,
		Title:         req.Title,
		Body:          req.Body,
		Files:         changes.Files,
	})
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Service) handleCancelTask(w http.ResponseWriter, r *http.Request, caller auth.Principal) {
	t, ok := s.loadOwnedTask(w, r, caller)
	if !ok {
		return
	}
	if t.Status.IsTerminal() {
		writeJSON(w, http.StatusOK, map[string]any{"cancelled": t.Status == TaskCancelled, "status": t.Status})
		return
	}
	_, _, webhookSecEnc, _ := s.Tasks.GetWithSecrets(r.Context(), caller, t.TaskID)
	provCancelled := s.cancelProvision(t.TaskID)

	transitioned, err := s.Tasks.TransitionNonTerminal(r.Context(), caller.OrgID, caller.UserID, t.TaskID, TaskCancelled, "", "cancelled by caller")
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.Tasks.ResolvePendingGate(r.Context(), t.SessionID, "")

	agentCancelled := false
	if s.Hub != nil && t.RunnerID != "" && s.Hub.IsAgentOnline(r.Context(), caller, t.RunnerID) {
		var cancelRes clibridge.TaskCancelResult
		cctx, cancel := context.WithTimeout(auth.WithPrincipal(r.Context(), caller), 5*time.Second)
		if cerr := s.Hub.Call(cctx, t.RunnerID, "task.cancel", clibridge.TaskCancelParams{
			TaskID:    t.TaskID,
			SessionID: t.SessionID,
		}, &cancelRes); cerr == nil {
			agentCancelled = cancelRes.Cancelled
		}
		cancel()
	}

	_ = s.Tasks.ClearSecrets(r.Context(), t.SessionID)
	if transitioned {
		_ = s.Tasks.ClearWebhookSecret(r.Context(), t.SessionID)
		t.Status = TaskCancelled
		t.LastError = "cancelled by caller"
		s.notifyTaskWebhookAsync(t, webhookSecEnc, "task.updated")
	}
	writeJSON(w, http.StatusOK, map[string]any{"cancelled": agentCancelled || provCancelled || transitioned})
}

// handleTaskEventsSSE streams persisted + live monotonic task events over SSE.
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

	var ch <-chan clibridge.AgentEvent
	var unsub func()
	if s.Bus != nil {
		ch, unsub = s.Bus.Subscribe(t.SessionID)
		defer unsub()
	}

	lastSent := afterSeq
	if replay, err := s.Tasks.ListEventsSince(r.Context(), t.SessionID, afterSeq); err == nil {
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

	if r.URL.Query().Get("replay_only") == "1" || ch == nil {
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
