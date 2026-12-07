package runner

import (
	"bytes"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
	"github.com/curu-labs/vcoder-cloud/internal/cluster"
	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
	"github.com/curu-labs/vcoder-cloud/internal/protocol"
	"github.com/curu-labs/vcoder-cloud/internal/tenant"
)

var ErrRunnerOffline = errors.New("target runner is offline")

type StreamCallback func(chunk protocol.ToolStreamParams)

// RunnerSummary describes an online Edge/Desktop or Cloud-VM Runner visible to a tenant user.
type RunnerSummary struct {
	RunnerID      string              `json:"runner_id"`
	Mode          protocol.RunnerMode `json:"mode"`
	Hostname      string              `json:"hostname"`
	OS            string              `json:"os"`
	Arch          string              `json:"arch"`
	WorkspaceRoot string              `json:"workspace_root"`
	Capabilities  []string            `json:"capabilities"`
	LastSeenMs    int64               `json:"last_seen_ms"`
}

type connectedRunner struct {
	info        protocol.RunnerRegisterParams
	leaseID     string
	peer        *protocol.Peer
	lastSeen    time.Time
	streamMu    sync.RWMutex
	streamHooks map[string]StreamCallback
}

type HubOptions struct {
	PodID          string
	PodPeerURL     string
	Directory      cluster.RunnerDirectory
	Authenticator  *tenant.Authenticator
	InternalSecret string
	PeerHTTPClient *http.Client
}

// Hub manages outbound WebSocket connections from Desktop and Cloud VM `vcoder-runner` daemons,
// supporting horizontal multi-pod routing via `cluster.RunnerDirectory` and strict owner isolation.
type Hub struct {
	mu             sync.RWMutex
	runners        map[string]*connectedRunner
	authToken      string
	podID          string
	podPeerURL     string
	dir            cluster.RunnerDirectory
	authn          *tenant.Authenticator
	internalSecret string
	peerClient     *http.Client
	readyWaiters   map[string][]chan struct{}
	upgrader       websocket.Upgrader
}

func NewHub(requiredToken string) *Hub {
	return NewClusterHub(requiredToken, HubOptions{})
}

func NewClusterHub(requiredToken string, opts HubOptions) *Hub {
	podID := opts.PodID
	if podID == "" {
		podID = "pod_" + uuid.NewString()[:8]
	}
	hc := opts.PeerHTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 90 * time.Second}
	}
	return &Hub{
		runners:        make(map[string]*connectedRunner),
		authToken:      requiredToken,
		podID:          podID,
		podPeerURL:     strings.TrimRight(opts.PodPeerURL, "/"),
		dir:            opts.Directory,
		authn:          opts.Authenticator,
		internalSecret: opts.InternalSecret,
		peerClient:     hc,
		readyWaiters:   make(map[string][]chan struct{}),
		upgrader: websocket.Upgrader{
			CheckOrigin: func(r *http.Request) bool { return true },
		},
	}
}

// Desktop sessions bind to a workspace-specific identity. A base device token
// authorizes exactly the SHA-256-derived identity reported by that desktop, never
// an arbitrary runner ID sharing a prefix. The desktop canonicalizes its path;
// the server cannot resolve filesystem paths on a different machine.
func deviceTokenAllowsRunner(baseID string, reg protocol.RunnerRegisterParams) bool {
	if baseID == "" || baseID == reg.RunnerID {
		return true
	}
	if reg.Mode != protocol.RunnerModeDesktopLocal || reg.WorkspaceRoot == "" {
		return false
	}
	digest := sha256.Sum256([]byte(reg.WorkspaceRoot))
	return reg.RunnerID == fmt.Sprintf("%s::workspace::%x", baseID, digest)
}

func (h *Hub) ServeWS(w http.ResponseWriter, r *http.Request) {
	conn, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}

	var boundRunnerID string
	var entry *connectedRunner
	var peer *protocol.Peer
	var registerMu sync.Mutex
	connectionClosed := false

	peer = protocol.NewPeer(
		conn,
		func(ctx context.Context, method string, params json.RawMessage) (any, *protocol.RpcError) {
			registerMu.Lock()
			defer registerMu.Unlock()
			if connectionClosed {
				return nil, &protocol.RpcError{Code: protocol.CodeInternalError, Message: "connection closed"}
			}
			if method != "runner.register" {
				return nil, &protocol.RpcError{Code: protocol.CodeMethodNotFound, Message: method}
			}
			var reg protocol.RunnerRegisterParams
			if err := json.Unmarshal(params, &reg); err != nil || reg.RunnerID == "" {
				return nil, &protocol.RpcError{Code: protocol.CodeInvalidParams, Message: "invalid runner.register"}
			}

			// Authenticate via signed JWT device token if `authn` is enabled, else static token / dev `org:user` check.
			if h.authn != nil && h.authn.Enabled() {
				tok := reg.AuthToken
				if tok == "" {
					tok = r.Header.Get("Authorization")
				}
				prin, err := h.authn.VerifyBearer(tok)
				if err != nil {
					return nil, &protocol.RpcError{Code: -32001, Message: err.Error()}
				}
				if !deviceTokenAllowsRunner(prin.RunnerID, reg) {
					return nil, &protocol.RpcError{Code: -32001, Message: "runner_id mismatch with device token"}
				}
				reg.OrgID = prin.OrgID
				reg.OwnerUserID = prin.UserID
			} else if h.authToken != "" {
				if reg.AuthToken != h.authToken {
					return nil, &protocol.RpcError{Code: -32001, Message: "unauthorized runner token"}
				}
			} else if h.authn != nil {
				tok := reg.AuthToken
				if tok == "" {
					tok = r.Header.Get("Authorization")
				}
				if tok != "" {
					if prin, err := h.authn.VerifyBearer(tok); err == nil {
						if reg.OrgID == "" {
							reg.OrgID = prin.OrgID
						}
						if reg.OwnerUserID == "" {
							reg.OwnerUserID = prin.UserID
						}
					}
				}
			}
			if reg.OrgID == "" {
				reg.OrgID = tenant.DefaultDevPrincipal().OrgID
			}

			leaseID := "lease_" + uuid.NewString()
			cr := &connectedRunner{
				info:        reg,
				leaseID:     leaseID,
				peer:        peer,
				lastSeen:    time.Now(),
				streamHooks: make(map[string]StreamCallback),
			}

			h.mu.Lock()
			if prev, exists := h.runners[reg.RunnerID]; exists && prev.peer != peer {
				prev.peer.Close()
			}
			h.runners[reg.RunnerID] = cr
			boundRunnerID = reg.RunnerID
			entry = cr
			if h.dir != nil {
				_ = h.dir.PutRoute(ctx, cluster.RunnerRoute{
					RunnerID: reg.RunnerID, OrgID: reg.OrgID, OwnerUserID: reg.OwnerUserID,
					Mode: reg.Mode, PodID: h.podID, LeaseID: leaseID, PodPeerURL: h.podPeerURL,
				}, 30*time.Second)
			}
			for _, ch := range h.readyWaiters[reg.RunnerID] {
				close(ch)
			}
			delete(h.readyWaiters, reg.RunnerID)
			h.mu.Unlock()

			return protocol.RunnerRegisterResult{
				LeaseID:             leaseID,
				HeartbeatIntervalMs: 5000,
				ServerVersion:       "0.2.0",
			}, nil
		},
		func(method string, params json.RawMessage) {
			switch method {
			case "runner.heartbeat":
				var hb protocol.RunnerHeartbeatParams
				if err := json.Unmarshal(params, &hb); err == nil {
					h.mu.Lock()
					cr := h.runners[hb.RunnerID]
					current := cr != nil && cr.peer == peer && cr.leaseID == hb.LeaseID
					if current {
						cr.lastSeen = time.Now()
					}
					if current && h.dir != nil {
						_ = h.dir.RefreshRoute(context.Background(), cluster.RunnerRoute{
							RunnerID:    cr.info.RunnerID,
							OrgID:       cr.info.OrgID,
							OwnerUserID: cr.info.OwnerUserID,
							Mode:        cr.info.Mode,
							PodID:       h.podID,
							LeaseID:     cr.leaseID,
							PodPeerURL:  h.podPeerURL,
						}, 30*time.Second)
					}
					h.mu.Unlock()
				}
			case "tool.stream":
				var ts protocol.ToolStreamParams
				h.mu.RLock()
				bound := entry
				h.mu.RUnlock()
				if err := json.Unmarshal(params, &ts); err == nil && bound != nil {
					bound.streamMu.RLock()
					cb := bound.streamHooks[ts.ExecutionID]
					bound.streamMu.RUnlock()
					if cb != nil {
						cb(ts)
					}
				}
			}
		},
	)

	_ = peer.Serve(r.Context())

	// A register request may still be finishing when Serve returns. Wait for it
	// before removing this connection's route; compare its lease in Redis too.
	registerMu.Lock()
	defer registerMu.Unlock()
	connectionClosed = true
	h.mu.Lock()
	current := boundRunnerID != "" && h.runners[boundRunnerID] == entry
	if current {
		delete(h.runners, boundRunnerID)
	}
	h.mu.Unlock()
	if current && h.dir != nil {
		_ = h.dir.DeleteRoute(context.Background(), boundRunnerID, h.podID, entry.leaseID)
	}
}

// AuthorizeRunnerAccess verifies that `caller` is permitted to bind or dispatch work to `runnerID`.
func (h *Hub) AuthorizeRunnerAccess(ctx context.Context, caller tenant.Principal, runnerID string) error {
	if runnerID == "" {
		return nil
	}
	h.mu.RLock()
	local := h.runners[runnerID]
	h.mu.RUnlock()
	if local != nil {
		return checkOwner(caller, local.info.OrgID, local.info.OwnerUserID, local.info.Mode)
	}
	if h.dir != nil {
		if route, ok, err := h.dir.GetRoute(ctx, runnerID); err == nil && ok {
			return checkOwner(caller, route.OrgID, route.OwnerUserID, route.Mode)
		}
	}
	return nil
}

// LookupRunnerOwner inspects both local connections and the shared cluster `RunnerDirectory`
// so peer pods can verify ownership of online Cloud Sandbox VMs without process-local state.
func (h *Hub) LookupRunnerOwner(ctx context.Context, runnerID string) (orgID string, ownerUserID string, found bool) {
	if h == nil || runnerID == "" {
		return "", "", false
	}
	h.mu.RLock()
	local := h.runners[runnerID]
	h.mu.RUnlock()
	if local != nil {
		return local.info.OrgID, local.info.OwnerUserID, true
	}
	if h.dir != nil {
		if route, ok, err := h.dir.GetRoute(ctx, runnerID); err == nil && ok {
			return route.OrgID, route.OwnerUserID, true
		}
	}
	return "", "", false
}

// ListRunners returns all connected local runners visible to `caller` under tenant isolation rules.
func (h *Hub) ListRunners(_ context.Context, caller tenant.Principal) []RunnerSummary {
	h.mu.RLock()
	defer h.mu.RUnlock()

	out := make([]RunnerSummary, 0, len(h.runners))
	for _, cr := range h.runners {
		if checkOwner(caller, cr.info.OrgID, cr.info.OwnerUserID, cr.info.Mode) != nil {
			continue
		}
		out = append(out, RunnerSummary{
			RunnerID:      cr.info.RunnerID,
			Mode:          cr.info.Mode,
			Hostname:      cr.info.Hostname,
			OS:            cr.info.OS,
			Arch:          cr.info.Arch,
			WorkspaceRoot: cr.info.WorkspaceRoot,
			Capabilities:  cr.info.Capabilities,
			LastSeenMs:    cr.lastSeen.UnixMilli(),
		})
	}
	return out
}

func checkOwner(caller tenant.Principal, orgID, ownerUserID string, _ protocol.RunnerMode) error {
	if orgID != "" && caller.OrgID != "" && orgID != caller.OrgID {
		return tenant.ErrForbidden
	}
	if ownerUserID != "" && caller.UserID != "" && caller.UserID != ownerUserID {
		return fmt.Errorf("%w: runner belongs to another user", tenant.ErrForbidden)
	}
	return nil
}

func (h *Hub) verifyCallerInContext(ctx context.Context, orgID, ownerUserID string, mode protocol.RunnerMode) error {
	if h.authn == nil || !h.authn.Enabled() {
		return nil
	}
	if caller, ok := tenant.LookupContext(ctx); ok {
		return checkOwner(caller, orgID, ownerUserID, mode)
	}
	return nil
}

func (h *Hub) WaitForRunner(ctx context.Context, runnerID string) error {
	h.mu.Lock()
	if _, ok := h.runners[runnerID]; ok {
		h.mu.Unlock()
		return nil
	}
	ch := make(chan struct{})
	h.readyWaiters[runnerID] = append(h.readyWaiters[runnerID], ch)
	h.mu.Unlock()

	ticker := time.NewTicker(40 * time.Millisecond)
	defer ticker.Stop()
	for {
		if h.dir != nil {
			if _, ok, _ := h.dir.GetRoute(ctx, runnerID); ok {
				return nil
			}
		}
		select {
		case <-ctx.Done():
			return fmt.Errorf("%w: %s", ErrRunnerOffline, runnerID)
		case <-ch:
			return nil
		case <-ticker.C:
		}
	}
}

// ── Cross-Pod Forwarding Endpoint (`/internal/runner-rpc`) ───────────────────

type peerForwardRequest struct {
	RunnerID string          `json:"runner_id"`
	Method   string          `json:"method"` // "workspace.snapshot" | "tool.execute"
	Params   json.RawMessage `json:"params"`
}

func (h *Hub) ServeInternalForward(w http.ResponseWriter, r *http.Request) {
	if h.internalSecret == "" || subtle.ConstantTimeCompare([]byte(r.Header.Get("X-VCoder-Internal-Secret")), []byte(h.internalSecret)) != 1 {
		http.Error(w, "unauthorized peer call", http.StatusUnauthorized)
		return
	}
	var req peerForwardRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}

	h.mu.RLock()
	cr := h.runners[req.RunnerID]
	h.mu.RUnlock()
	if cr == nil {
		http.Error(w, ErrRunnerOffline.Error(), http.StatusNotFound)
		return
	}

	w.Header().Set("Content-Type", "application/json")
	switch req.Method {
	case "workspace.snapshot":
		var p protocol.WorkspaceSnapshotParams
		_ = json.Unmarshal(req.Params, &p)
		var out protocol.WorkspaceSnapshotResult
		if err := cr.peer.Call(r.Context(), "workspace.snapshot", p, &out); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(out)

	case "tool.execute":
		var p protocol.ToolExecuteParams
		if err := json.Unmarshal(req.Params, &p); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		res, err := h.executeLocal(r.Context(), cr, p, nil)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(res)

	case "workspace.rewind":
		var p protocol.WorkspaceRewindParams
		_ = json.Unmarshal(req.Params, &p)
		var out protocol.WorkspaceRewindResult
		if err := cr.peer.Call(r.Context(), "workspace.rewind", p, &out); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(out)

	case "hook.exec":
		var p ecosystem.HookExecRequest
		_ = json.Unmarshal(req.Params, &p)
		var out ecosystem.HookExecResult
		if err := cr.peer.Call(r.Context(), "hook.exec", p, &out); err != nil {
			http.Error(w, err.Error(), http.StatusBadGateway)
			return
		}
		_ = json.NewEncoder(w).Encode(out)

	default:
		http.Error(w, "unsupported forward method", http.StatusBadRequest)
	}
}

func (h *Hub) forwardToPeerPod(ctx context.Context, peerURL, runnerID, method string, params any, out any) error {
	if h.internalSecret == "" {
		return fmt.Errorf("%w: internal peer secret is not configured", tenant.ErrForbidden)
	}
	rawParams, err := json.Marshal(params)
	if err != nil {
		return err
	}
	bodyBytes, err := json.Marshal(peerForwardRequest{
		RunnerID: runnerID,
		Method:   method,
		Params:   rawParams,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(peerURL, "/")+"/internal/runner-rpc", bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if h.internalSecret != "" {
		req.Header.Set("X-VCoder-Internal-Secret", h.internalSecret)
	}
	resp, err := h.peerClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode >= 400 {
		var buf bytes.Buffer
		_, _ = buf.ReadFrom(resp.Body)
		return fmt.Errorf("peer pod %s returned %d: %s", peerURL, resp.StatusCode, strings.TrimSpace(buf.String()))
	}
	return json.NewDecoder(resp.Body).Decode(out)
}

func (h *Hub) WorkspaceSnapshot(ctx context.Context, runnerID string, params protocol.WorkspaceSnapshotParams) (protocol.WorkspaceSnapshotResult, error) {
	h.mu.RLock()
	local := h.runners[runnerID]
	h.mu.RUnlock()
	if local != nil {
		if err := h.verifyCallerInContext(ctx, local.info.OrgID, local.info.OwnerUserID, local.info.Mode); err != nil {
			return protocol.WorkspaceSnapshotResult{}, err
		}
		var out protocol.WorkspaceSnapshotResult
		if err := local.peer.Call(ctx, "workspace.snapshot", params, &out); err != nil {
			return protocol.WorkspaceSnapshotResult{}, err
		}
		return out, nil
	}

	if h.dir != nil {
		if route, ok, err := h.dir.GetRoute(ctx, runnerID); err == nil && ok && route.PodID != h.podID && route.PodPeerURL != "" {
			if err := h.verifyCallerInContext(ctx, route.OrgID, route.OwnerUserID, route.Mode); err != nil {
				return protocol.WorkspaceSnapshotResult{}, err
			}
			var out protocol.WorkspaceSnapshotResult
			if err := h.forwardToPeerPod(ctx, route.PodPeerURL, runnerID, "workspace.snapshot", params, &out); err != nil {
				return protocol.WorkspaceSnapshotResult{}, err
			}
			return out, nil
		}
	}

	waitCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	if err := h.WaitForRunner(waitCtx, runnerID); err != nil {
		return protocol.WorkspaceSnapshotResult{}, err
	}
	return h.WorkspaceSnapshot(ctx, runnerID, params)
}

func (h *Hub) RewindWorkspace(ctx context.Context, runnerID string, params protocol.WorkspaceRewindParams) (protocol.WorkspaceRewindResult, error) {
	h.mu.RLock()
	local := h.runners[runnerID]
	h.mu.RUnlock()
	if local != nil {
		if err := h.verifyCallerInContext(ctx, local.info.OrgID, local.info.OwnerUserID, local.info.Mode); err != nil {
			return protocol.WorkspaceRewindResult{}, err
		}
		var out protocol.WorkspaceRewindResult
		err := local.peer.Call(ctx, "workspace.rewind", params, &out)
		return out, err
	}
	if h.dir != nil {
		if route, ok, err := h.dir.GetRoute(ctx, runnerID); err == nil && ok && route.PodID != h.podID && route.PodPeerURL != "" {
			if err := h.verifyCallerInContext(ctx, route.OrgID, route.OwnerUserID, route.Mode); err != nil {
				return protocol.WorkspaceRewindResult{}, err
			}
			var out protocol.WorkspaceRewindResult
			err := h.forwardToPeerPod(ctx, route.PodPeerURL, runnerID, "workspace.rewind", params, &out)
			return out, err
		}
	}
	return protocol.WorkspaceRewindResult{}, fmt.Errorf("%w: %s", ErrRunnerOffline, runnerID)
}

func (h *Hub) ExecHook(ctx context.Context, runnerID string, req ecosystem.HookExecRequest) (ecosystem.HookExecResult, error) {
	if req.TimeoutMs == 0 {
		req.TimeoutMs = 15_000
	}
	h.mu.RLock()
	local := h.runners[runnerID]
	h.mu.RUnlock()
	if local != nil {
		if err := h.verifyCallerInContext(ctx, local.info.OrgID, local.info.OwnerUserID, local.info.Mode); err != nil {
			return ecosystem.HookExecResult{}, err
		}
		var out ecosystem.HookExecResult
		err := local.peer.Call(ctx, "hook.exec", req, &out)
		return out, err
	}
	if h.dir != nil {
		if route, ok, err := h.dir.GetRoute(ctx, runnerID); err == nil && ok && route.PodID != h.podID && route.PodPeerURL != "" {
			if err := h.verifyCallerInContext(ctx, route.OrgID, route.OwnerUserID, route.Mode); err != nil {
				return ecosystem.HookExecResult{}, err
			}
			var out ecosystem.HookExecResult
			err := h.forwardToPeerPod(ctx, route.PodPeerURL, runnerID, "hook.exec", req, &out)
			return out, err
		}
	}
	return ecosystem.HookExecResult{}, fmt.Errorf("%w: %s", ErrRunnerOffline, runnerID)
}

func (h *Hub) ExecuteTool(ctx context.Context, runnerID string, params protocol.ToolExecuteParams, onStream StreamCallback) (protocol.ToolExecuteResult, error) {
	if params.ExecutionID == "" {
		params.ExecutionID = "exec_" + uuid.NewString()
	}

	for attempt := 0; attempt < 2; attempt++ {
		h.mu.RLock()
		local := h.runners[runnerID]
		h.mu.RUnlock()
		if local != nil {
			if err := h.verifyCallerInContext(ctx, local.info.OrgID, local.info.OwnerUserID, local.info.Mode); err != nil {
				return protocol.ToolExecuteResult{}, err
			}
			res, err := h.executeLocal(ctx, local, params, onStream)
			if err == nil {
				return res, nil
			}
			if !errors.Is(err, protocol.ErrPeerClosed) || params.IdempotencyKey == "" {
				return protocol.ToolExecuteResult{}, err
			}
		} else if h.dir != nil {
			if route, ok, err := h.dir.GetRoute(ctx, runnerID); err == nil && ok && route.PodID != h.podID && route.PodPeerURL != "" {
				if err := h.verifyCallerInContext(ctx, route.OrgID, route.OwnerUserID, route.Mode); err != nil {
					return protocol.ToolExecuteResult{}, err
				}
				var res protocol.ToolExecuteResult
				if fwdErr := h.forwardToPeerPod(ctx, route.PodPeerURL, runnerID, "tool.execute", params, &res); fwdErr == nil {
					return res, nil
				}
			}
		}

		waitCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
		waitErr := h.WaitForRunner(waitCtx, runnerID)
		cancel()
		if waitErr != nil {
			return protocol.ToolExecuteResult{}, waitErr
		}
	}
	return protocol.ToolExecuteResult{}, fmt.Errorf("%w: %s", ErrRunnerOffline, runnerID)
}

func (h *Hub) executeLocal(ctx context.Context, cr *connectedRunner, params protocol.ToolExecuteParams, onStream StreamCallback) (protocol.ToolExecuteResult, error) {
	if onStream != nil {
		cr.streamMu.Lock()
		cr.streamHooks[params.ExecutionID] = onStream
		cr.streamMu.Unlock()
		defer func() {
			cr.streamMu.Lock()
			delete(cr.streamHooks, params.ExecutionID)
			cr.streamMu.Unlock()
		}()
	}

	var res protocol.ToolExecuteResult
	callErr := cr.peer.Call(ctx, "tool.execute", params, &res)
	if callErr == nil {
		return res, nil
	}
	if ctx.Err() != nil {
		cancelCtx, cancel := context.WithTimeout(context.Background(), time.Second)
		var cancelRes protocol.ToolCancelResult
		_ = cr.peer.Call(cancelCtx, "tool.cancel", protocol.ToolCancelParams{
			ExecutionID: params.ExecutionID,
			Reason:      "turn cancelled",
		}, &cancelRes)
		cancel()
		return protocol.ToolExecuteResult{}, ctx.Err()
	}
	return protocol.ToolExecuteResult{}, callErr
}
