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

	coreeco "github.com/curu-labs/agent-core/ecosystem"
	"github.com/curu-labs/agent-core/loop"
	"github.com/curu-labs/agent-core/protocol"
	"github.com/curu-labs/agent-core/runner"
	"github.com/curu-labs/agent-core/scenario"
	"github.com/curu-labs/agent-core/session"
	"github.com/curu-labs/agent-core/tenant"
	"github.com/curu-labs/vcoder-cloud/internal/coder"
	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
	"github.com/curu-labs/vcoder-cloud/internal/gitforge"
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
	Reaper                TurnReaper
	Tasks                 *TaskStore
	Runners               *runner.Hub
	Engine                *loop.Engine
	Authn                 *tenant.Authenticator
	Vault                 *ecosystem.Vault
	Coder                 *coder.Client
	Forge                 *gitforge.Client
	WebSearch             *coreeco.WebSearchManager
	PlatformLLM           PlatformLLMConfig
	ProxySigningKey       string
	ProxyHTTPClient       *http.Client
	WebhookHTTPClient     *http.Client
	WebhookBackoffs       []time.Duration
	ServiceToken          string
	PublicWSURL           string
	TrustedCoderURL       string
	AllowPrivateEndpoints bool
	RunnerReadyTimeout    time.Duration
	ProvisionTimeout      time.Duration
	CheckpointTTL         time.Duration

	bgMu        sync.Mutex
	bgCtx       context.Context
	bgCancel    context.CancelFunc
	bgWG        sync.WaitGroup
	provMu      sync.Mutex
	provCancels map[string]context.CancelFunc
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
	bgCtx, bgCancel := context.WithCancel(context.Background())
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
		ProvisionTimeout:      defaultProvisioningTTL,
		CheckpointTTL:         defaultCheckpointTTL,
		bgCtx:                 bgCtx,
		bgCancel:              bgCancel,
		provCancels:           make(map[string]context.CancelFunc),
	}
	if reaper, ok := store.(TurnReaper); ok {
		svc.Reaper = reaper
	}
	if engine != nil {
		if err := engine.SetProfiles(svc); err != nil {
			bgCancel()
			return nil, err
		}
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

// Shutdown cancels background provisioning/reaper loops and waits for in-flight
// background goroutines to exit until ctx expires.
func (s *Service) Shutdown(ctx context.Context) error {
	s.bgMu.Lock()
	cancel := s.bgCancel
	s.bgMu.Unlock()
	if cancel != nil {
		cancel()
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

// --- HTTP API Handlers (Go 1.26 ServeMux method + path parameter routing) ---

func (s *Service) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write([]byte(`{"status":"ok","service":"vcoder-cloudd"}`))
	})
	if s.Runners != nil {
		mux.HandleFunc("/ws/runner", rejectBrowserOrigin(s.Runners.ServeWS))
		mux.HandleFunc("/internal/runner-rpc", s.Runners.ServeInternalForward)
	}
	mux.HandleFunc("POST /v1/coder/workspaces", s.requireCaller(s.handleCoderListWorkspaces))
	mux.HandleFunc("POST /v1/coder/workspaces/wake", s.requireCaller(s.handleCoderWakeWorkspace))
	mux.HandleFunc("GET /v1/tasks", s.requireCaller(s.handleListTasks))
	mux.HandleFunc("POST /v1/tasks", s.requireCaller(s.handleCreateTask))
	mux.HandleFunc("GET /v1/tasks/{taskID}", s.requireCaller(s.handleGetTask))
	mux.HandleFunc("GET /v1/tasks/{taskID}/events", s.requireCaller(s.handleTaskEventsRoute))
	mux.HandleFunc("POST /v1/tasks/{taskID}/steer", s.requireCaller(s.handleSteerTask))
	mux.HandleFunc("POST /v1/tasks/{taskID}/approve", s.requireCaller(s.handleApproveTask))
	mux.HandleFunc("POST /v1/tasks/{taskID}/cancel", s.requireCaller(s.handleCancelTask))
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
// browser Origin header so non-browser runner endpoints cannot be targeted by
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

func (s *Service) handleListTasks(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	list, err := s.Tasks.List(r.Context(), caller, 30)
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"tasks": list})
}

func (s *Service) loadOwnedTask(w http.ResponseWriter, r *http.Request, caller tenant.Principal) (Task, bool) {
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

func (s *Service) handleGetTask(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	t, ok := s.loadOwnedTask(w, r, caller)
	if !ok {
		return
	}
	detail := TaskDetailResponse{Task: t}
	if !t.Status.IsTerminal() && s.Store != nil {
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
	}
	writeJSON(w, http.StatusOK, detail)
}

func (s *Service) handleTaskEventsRoute(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	t, ok := s.loadOwnedTask(w, r, caller)
	if !ok {
		return
	}
	s.handleTaskEventsSSE(w, r, t)
}

func (s *Service) handleSteerTask(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	t, ok := s.loadOwnedTask(w, r, caller)
	if !ok {
		return
	}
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
	callerCtx := tenant.WithPrincipal(r.Context(), caller)
	res, err := s.Engine.Submit(callerCtx, protocol.TurnSubmitParams{
		SessionID: t.SessionID,
		Prompt:    req.Prompt,
		Priority:  prio,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	_, _ = s.Tasks.TransitionNonTerminal(r.Context(), caller.OrgID, caller.UserID, t.TaskID, TaskRunning, "", "")
	writeJSON(w, http.StatusOK, res)
}

func (s *Service) handleApproveTask(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	t, ok := s.loadOwnedTask(w, r, caller)
	if !ok {
		return
	}
	if t.Status.IsTerminal() {
		writeJSONError(w, http.StatusConflict, "cannot approve a gate on a finished task")
		return
	}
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
	callerCtx := tenant.WithPrincipal(r.Context(), caller)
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
	_, _ = s.Tasks.TransitionNonTerminal(r.Context(), caller.OrgID, caller.UserID, t.TaskID, TaskRunning, "", "")
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": TaskRunning})
}

func (s *Service) handleCancelTask(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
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
	engineCancelled := false
	if s.Engine != nil {
		callerCtx := tenant.WithPrincipal(r.Context(), caller)
		engineCancelled = s.Engine.Cancel(callerCtx, t.SessionID)
	}
	_ = s.Tasks.ClearSecrets(r.Context(), t.SessionID)
	if transitioned {
		_ = s.Tasks.ClearWebhookSecret(r.Context(), t.SessionID)
		t.Status = TaskCancelled
		t.LastError = "cancelled by caller"
		if !engineCancelled {
			s.notifyTaskWebhookAsync(t, webhookSecEnc, "task.updated")
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"cancelled": engineCancelled || provCancelled || transitioned})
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
