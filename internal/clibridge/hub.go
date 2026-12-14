package clibridge

import (
	"bytes"
	"context"
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/auth"
	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

const (
	defaultLeaseTTL      = 45 * time.Second
	defaultHeartbeatMs   = 15_000
	defaultCallTimeout   = 30 * time.Second
	maxInternalBodyBytes = 16 << 20
)

// HubOptions configures the control-plane WebSocket agent hub.
type HubOptions struct {
	Authenticator  *auth.Authenticator
	Directory      AgentDirectory
	PodID          string
	PodPeerURL     string
	InternalSecret string
	LeaseTTL       time.Duration
	PeerHTTPClient *http.Client
}

// HubCallbacks receives upstream notifications and RPC requests from container
// `vcoder-agentd` daemons.
type HubCallbacks struct {
	OnEvent     func(ctx context.Context, caller auth.Principal, evt TaskEventNotification)
	OnGate      func(ctx context.Context, caller auth.Principal, gate TaskGateNotification)
	OnCompleted func(ctx context.Context, caller auth.Principal, done TaskCompletedNotification)
	OnFailed    func(ctx context.Context, caller auth.Principal, fail TaskFailedNotification)
	OnPublishPR func(ctx context.Context, caller auth.Principal, req PublishPRRequest) (PublishPRResponse, error)
}

type agentConn struct {
	runnerID      string
	principal     auth.Principal
	leaseID       string
	workspaceRoot string
	cliVersion    string
	connectedAtMs int64

	ws      *websocket.Conn
	writeMu sync.Mutex

	pendingMu sync.Mutex
	pending   map[string]chan WireFrame
	closed    chan struct{}
	closeOnce sync.Once
}

func (c *agentConn) sendFrame(frame WireFrame) error {
	frame.JSONRPC = "2.0"
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return c.ws.WriteJSON(frame)
}

func (c *agentConn) close() {
	c.closeOnce.Do(func() {
		close(c.closed)
		_ = c.ws.Close()
		c.pendingMu.Lock()
		for id, ch := range c.pending {
			delete(c.pending, id)
			close(ch)
		}
		c.pendingMu.Unlock()
	})
}

func (c *agentConn) call(ctx context.Context, method string, params any) (json.RawMessage, error) {
	rawParams, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	id := "rpc_" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")
	ch := make(chan WireFrame, 1)
	c.pendingMu.Lock()
	select {
	case <-c.closed:
		c.pendingMu.Unlock()
		return nil, errors.New("agent websocket connection closed")
	default:
		c.pending[id] = ch
	}
	c.pendingMu.Unlock()

	if err := c.sendFrame(WireFrame{ID: id, Method: method, Params: rawParams}); err != nil {
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return nil, err
	}

	select {
	case <-ctx.Done():
		c.pendingMu.Lock()
		delete(c.pending, id)
		c.pendingMu.Unlock()
		return nil, ctx.Err()
	case <-c.closed:
		return nil, errors.New("agent disconnected while waiting for RPC response")
	case resp, ok := <-ch:
		if !ok {
			return nil, errors.New("agent disconnected while waiting for RPC response")
		}
		if resp.Error != nil {
			return nil, resp.Error
		}
		return resp.Result, nil
	}
}

// Hub manages outbound WSS connections from Coder workspace `vcoder-agentd`
// daemons and transparently forwards RPCs across multi-pod deployments.
type Hub struct {
	authn          *auth.Authenticator
	dir            AgentDirectory
	podID          string
	podPeerURL     string
	internalSecret string
	leaseTTL       time.Duration
	peerClient     *http.Client
	upgrader       websocket.Upgrader

	cbMu      sync.RWMutex
	callbacks HubCallbacks

	mu      sync.RWMutex
	conns   map[string]*agentConn
	waiters map[string][]chan struct{}
}

func NewHub(opts HubOptions) *Hub {
	dir := opts.Directory
	if dir == nil {
		dir = NewMemoryAgentDirectory()
	}
	podID := strings.TrimSpace(opts.PodID)
	if podID == "" {
		podID = "vcoder-cloudd-0"
	}
	ttl := opts.LeaseTTL
	if ttl <= 0 {
		ttl = defaultLeaseTTL
	}
	peerClient := opts.PeerHTTPClient
	if peerClient == nil {
		peerClient = &http.Client{Timeout: 60 * time.Second}
	}
	return &Hub{
		authn:          opts.Authenticator,
		dir:            dir,
		podID:          podID,
		podPeerURL:     strings.TrimRight(strings.TrimSpace(opts.PodPeerURL), "/"),
		internalSecret: strings.TrimSpace(opts.InternalSecret),
		leaseTTL:       ttl,
		peerClient:     peerClient,
		upgrader: websocket.Upgrader{
			ReadBufferSize:  64 * 1024,
			WriteBufferSize: 64 * 1024,
			CheckOrigin: func(r *http.Request) bool {
				return strings.TrimSpace(r.Header.Get("Origin")) == ""
			},
		},
		conns:   make(map[string]*agentConn),
		waiters: make(map[string][]chan struct{}),
	}
}

// SetCallbacks installs control-plane handlers for agent notifications and PR calls.
func (h *Hub) SetCallbacks(cb HubCallbacks) {
	h.cbMu.Lock()
	h.callbacks = cb
	h.cbMu.Unlock()
}

func (h *Hub) getCallbacks() HubCallbacks {
	h.cbMu.RLock()
	defer h.cbMu.RUnlock()
	return h.callbacks
}

// ServeWS upgrades an outbound WebSocket connection from `vcoder-agentd`.
func (h *Hub) ServeWS(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(r.Header.Get("Origin")) != "" {
		http.Error(w, `{"error":"browser origin is not allowed on agent websocket"}`, http.StatusForbidden)
		return
	}
	if h.authn == nil || !h.authn.Enabled() {
		http.Error(w, `{"error":"authenticator unavailable"}`, http.StatusUnauthorized)
		return
	}
	prin, err := h.authn.VerifyBearer(r.Header.Get("Authorization"))
	if err != nil {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}

	ws, err := h.upgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	ws.SetReadLimit(16 << 20)

	// Require agent.register as the very first frame within 10s.
	_ = ws.SetReadDeadline(time.Now().Add(10 * time.Second))
	var first WireFrame
	if err := ws.ReadJSON(&first); err != nil || first.Method != "agent.register" {
		_ = ws.WriteJSON(WireFrame{
			JSONRPC: "2.0",
			ID:      first.ID,
			Error:   &WireError{Code: -32600, Message: "first frame must be agent.register"},
		})
		_ = ws.Close()
		return
	}
	_ = ws.SetReadDeadline(time.Time{})

	var reg AgentRegisterParams
	if err := json.Unmarshal(first.Params, &reg); err != nil || strings.TrimSpace(reg.RunnerID) == "" {
		_ = ws.WriteJSON(WireFrame{
			JSONRPC: "2.0",
			ID:      first.ID,
			Error:   &WireError{Code: -32602, Message: "runner_id is required"},
		})
		_ = ws.Close()
		return
	}
	reg.RunnerID = strings.TrimSpace(reg.RunnerID)
	if prin.RunnerID != "" && prin.RunnerID != reg.RunnerID {
		_ = ws.WriteJSON(WireFrame{
			JSONRPC: "2.0",
			ID:      first.ID,
			Error:   &WireError{Code: -32001, Message: "token runner_id does not match registered runner_id"},
		})
		_ = ws.Close()
		return
	}

	leaseID := "lease_" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")
	ac := &agentConn{
		runnerID:      reg.RunnerID,
		principal:     auth.Principal{OrgID: prin.OrgID, UserID: prin.UserID, RunnerID: reg.RunnerID},
		leaseID:       leaseID,
		workspaceRoot: strings.TrimSpace(reg.WorkspaceRoot),
		cliVersion:    strings.TrimSpace(reg.CLIVersion),
		connectedAtMs: time.Now().UnixMilli(),
		ws:            ws,
		pending:       make(map[string]chan WireFrame),
		closed:        make(chan struct{}),
	}

	h.registerConn(ac)
	defer h.unregisterConn(ac)

	resBytes, _ := json.Marshal(AgentRegisterResult{
		LeaseID:             leaseID,
		HeartbeatIntervalMs: defaultHeartbeatMs,
	})
	if err := ac.sendFrame(WireFrame{ID: first.ID, Result: resBytes}); err != nil {
		return
	}

	h.readLoop(ac)
}

func (h *Hub) registerConn(ac *agentConn) {
	route := AgentRoute{
		RunnerID:      ac.runnerID,
		OrgID:         ac.principal.OrgID,
		UserID:        ac.principal.UserID,
		PodID:         h.podID,
		PodPeerURL:    h.podPeerURL,
		LeaseID:       ac.leaseID,
		WorkspaceRoot: ac.workspaceRoot,
		CLIVersion:    ac.cliVersion,
		ConnectedAtMs: ac.connectedAtMs,
	}
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = h.dir.PutRoute(ctx, route, h.leaseTTL)
	cancel()

	h.mu.Lock()
	old := h.conns[ac.runnerID]
	h.conns[ac.runnerID] = ac
	waiters := h.waiters[ac.runnerID]
	delete(h.waiters, ac.runnerID)
	h.mu.Unlock()

	if old != nil && old != ac {
		old.close()
	}
	for _, ch := range waiters {
		close(ch)
	}
}

func (h *Hub) unregisterConn(ac *agentConn) {
	ac.close()
	h.mu.Lock()
	if h.conns[ac.runnerID] == ac {
		delete(h.conns, ac.runnerID)
	}
	h.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	_ = h.dir.DeleteRoute(ctx, ac.runnerID, h.podID, ac.leaseID)
	cancel()
}

func (h *Hub) readLoop(ac *agentConn) {
	for {
		var frame WireFrame
		if err := ac.ws.ReadJSON(&frame); err != nil {
			return
		}
		// Response to an outbound Control Plane -> Agent RPC call.
		if frame.Method == "" && frame.ID != "" {
			ac.pendingMu.Lock()
			ch, ok := ac.pending[frame.ID]
			if ok {
				delete(ac.pending, frame.ID)
			}
			ac.pendingMu.Unlock()
			if ok {
				ch <- frame
			}
			continue
		}
		h.handleInbound(ac, frame)
	}
}

func (h *Hub) handleInbound(ac *agentConn, frame WireFrame) {
	cb := h.getCallbacks()
	switch frame.Method {
	case "agent.heartbeat":
		route := AgentRoute{
			RunnerID:      ac.runnerID,
			OrgID:         ac.principal.OrgID,
			UserID:        ac.principal.UserID,
			PodID:         h.podID,
			PodPeerURL:    h.podPeerURL,
			LeaseID:       ac.leaseID,
			WorkspaceRoot: ac.workspaceRoot,
			CLIVersion:    ac.cliVersion,
			ConnectedAtMs: ac.connectedAtMs,
		}
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		_, _ = h.dir.RefreshRoute(ctx, route, h.leaseTTL)
		cancel()
		if frame.ID != "" {
			_ = ac.sendFrame(WireFrame{ID: frame.ID, Result: json.RawMessage(`{"ok":true}`)})
		}

	case "task.event":
		var p TaskEventNotification
		if json.Unmarshal(frame.Params, &p) == nil && cb.OnEvent != nil {
			go cb.OnEvent(context.Background(), ac.principal, p)
		}

	case "task.gate":
		var p TaskGateNotification
		if json.Unmarshal(frame.Params, &p) == nil && cb.OnGate != nil {
			go cb.OnGate(context.Background(), ac.principal, p)
		}

	case "task.completed":
		var p TaskCompletedNotification
		if json.Unmarshal(frame.Params, &p) == nil && cb.OnCompleted != nil {
			go cb.OnCompleted(context.Background(), ac.principal, p)
		}

	case "task.failed":
		var p TaskFailedNotification
		if json.Unmarshal(frame.Params, &p) == nil && cb.OnFailed != nil {
			go cb.OnFailed(context.Background(), ac.principal, p)
		}

	case "task.publish_pr":
		go func() {
			var req PublishPRRequest
			if err := json.Unmarshal(frame.Params, &req); err != nil {
				_ = ac.sendFrame(WireFrame{
					ID:    frame.ID,
					Error: &WireError{Code: -32602, Message: "invalid publish_pr params: " + err.Error()},
				})
				return
			}
			if cb.OnPublishPR == nil {
				_ = ac.sendFrame(WireFrame{
					ID:    frame.ID,
					Error: &WireError{Code: -32601, Message: "PR publishing callback not registered"},
				})
				return
			}
			ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
			defer cancel()
			res, err := cb.OnPublishPR(ctx, ac.principal, req)
			if err != nil {
				_ = ac.sendFrame(WireFrame{
					ID:    frame.ID,
					Error: &WireError{Code: -32000, Message: err.Error()},
				})
				return
			}
			raw, _ := json.Marshal(res)
			_ = ac.sendFrame(WireFrame{ID: frame.ID, Result: raw})
		}()
	}
}

// ListAgents returns all currently online agents owned by caller across the cluster.
func (h *Hub) ListAgents(ctx context.Context, caller auth.Principal) []AgentRoute {
	routes, err := h.dir.ListByOwner(ctx, caller.OrgID, caller.UserID)
	if err != nil {
		log.Printf("[clibridge] list agents error: %v", err)
		return nil
	}
	return routes
}

// IsAgentOnline checks whether runnerID owned by caller is currently connected.
func (h *Hub) IsAgentOnline(ctx context.Context, caller auth.Principal, runnerID string) bool {
	if ac := h.localConn(runnerID, caller); ac != nil {
		return true
	}
	route, ok, err := h.dir.GetRoute(ctx, runnerID)
	if err != nil || !ok {
		return false
	}
	return route.OrgID == caller.OrgID && route.UserID == caller.UserID
}

func (h *Hub) localConn(runnerID string, caller auth.Principal) *agentConn {
	h.mu.RLock()
	ac := h.conns[runnerID]
	h.mu.RUnlock()
	if ac == nil {
		return nil
	}
	if caller.OrgID != "" && caller.UserID != "" {
		if ac.principal.OrgID != caller.OrgID || ac.principal.UserID != caller.UserID {
			return nil
		}
	}
	return ac
}

// WaitForAgent blocks until runnerID owned by caller connects (locally or on a peer pod)
// or ctx expires.
func (h *Hub) WaitForAgent(ctx context.Context, runnerID string) error {
	caller, _ := auth.PrincipalFromContext(ctx)
	if h.IsAgentOnline(ctx, caller, runnerID) {
		return nil
	}

	ch := make(chan struct{})
	h.mu.Lock()
	if ac := h.conns[runnerID]; ac != nil && (caller.OrgID == "" || (ac.principal.OrgID == caller.OrgID && ac.principal.UserID == caller.UserID)) {
		h.mu.Unlock()
		return nil
	}
	h.waiters[runnerID] = append(h.waiters[runnerID], ch)
	h.mu.Unlock()

	defer func() {
		h.mu.Lock()
		list := h.waiters[runnerID]
		for i, w := range list {
			if w == ch {
				h.waiters[runnerID] = append(list[:i], list[i+1:]...)
				break
			}
		}
		h.mu.Unlock()
	}()

	// Poll cluster directory periodically in case the agent connected to a sibling pod.
	poll := time.NewTicker(300 * time.Millisecond)
	defer poll.Stop()

	for {
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ch:
			if h.IsAgentOnline(ctx, caller, runnerID) {
				return nil
			}
		case <-poll.C:
			if h.IsAgentOnline(ctx, caller, runnerID) {
				return nil
			}
		}
	}
}

// Call invokes an RPC method on runnerID (locally or forwarded to the owning peer pod)
// and decodes the JSON result into out (if non-nil).
func (h *Hub) Call(ctx context.Context, runnerID, method string, params, out any) error {
	caller, _ := auth.PrincipalFromContext(ctx)
	if _, hasDeadline := ctx.Deadline(); !hasDeadline {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, defaultCallTimeout)
		defer cancel()
	}

	if ac := h.localConn(runnerID, caller); ac != nil {
		raw, err := ac.call(ctx, method, params)
		if err != nil {
			return err
		}
		if out != nil && len(raw) > 0 {
			return json.Unmarshal(raw, out)
		}
		return nil
	}

	route, ok, err := h.dir.GetRoute(ctx, runnerID)
	if err != nil {
		return fmt.Errorf("lookup agent route: %w", err)
	}
	if !ok {
		return fmt.Errorf("agent %q is offline", runnerID)
	}
	if caller.OrgID != "" && caller.UserID != "" && (route.OrgID != caller.OrgID || route.UserID != caller.UserID) {
		return fmt.Errorf("agent %q does not belong to caller", runnerID)
	}
	if route.PodID == h.podID || route.PodPeerURL == "" {
		return fmt.Errorf("agent %q is not connected to pod %s", runnerID, h.podID)
	}
	return h.forwardCall(ctx, route.PodPeerURL, caller, runnerID, method, params, out)
}

type peerForwardReq struct {
	RunnerID string          `json:"runner_id"`
	OrgID    string          `json:"org_id"`
	UserID   string          `json:"user_id"`
	Method   string          `json:"method"`
	Params   json.RawMessage `json:"params,omitempty"`
}

func (h *Hub) forwardCall(ctx context.Context, peerURL string, caller auth.Principal, runnerID, method string, params, out any) error {
	rawParams, err := json.Marshal(params)
	if err != nil {
		return err
	}
	body, err := json.Marshal(peerForwardReq{
		RunnerID: runnerID,
		OrgID:    caller.OrgID,
		UserID:   caller.UserID,
		Method:   method,
		Params:   rawParams,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, strings.TrimRight(peerURL, "/")+"/internal/runner-rpc", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	if h.internalSecret != "" {
		req.Header.Set("X-VCoder-Internal-Secret", h.internalSecret)
	}
	resp, err := h.peerClient.Do(req)
	if err != nil {
		return fmt.Errorf("forward agent RPC to peer: %w", err)
	}
	defer resp.Body.Close()
	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, maxInternalBodyBytes))
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return fmt.Errorf("peer forward failed (HTTP %d): %s", resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if out != nil && len(respBytes) > 0 {
		return json.Unmarshal(respBytes, out)
	}
	return nil
}

// ServeInternalForward handles cross-pod RPC forwarding (`/internal/runner-rpc`).
func (h *Hub) ServeInternalForward(w http.ResponseWriter, r *http.Request) {
	if h.internalSecret == "" {
		http.Error(w, `{"error":"internal forwarding disabled"}`, http.StatusForbidden)
		return
	}
	got := strings.TrimSpace(r.Header.Get("X-VCoder-Internal-Secret"))
	if len(got) != len(h.internalSecret) || subtle.ConstantTimeCompare([]byte(got), []byte(h.internalSecret)) != 1 {
		http.Error(w, `{"error":"unauthorized"}`, http.StatusUnauthorized)
		return
	}
	var req peerForwardReq
	if err := json.NewDecoder(io.LimitReader(r.Body, maxInternalBodyBytes)).Decode(&req); err != nil {
		http.Error(w, `{"error":"invalid JSON"}`, http.StatusBadRequest)
		return
	}
	ac := h.localConn(req.RunnerID, auth.Principal{OrgID: req.OrgID, UserID: req.UserID})
	if ac == nil {
		http.Error(w, `{"error":"agent not connected locally"}`, http.StatusNotFound)
		return
	}
	raw, err := ac.call(r.Context(), req.Method, req.Params)
	if err != nil {
		http.Error(w, fmt.Sprintf(`{"error":%q}`, err.Error()), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	if len(raw) == 0 {
		_, _ = w.Write([]byte(`{}`))
		return
	}
	_, _ = w.Write(raw)
}

// CloseAll closes all local agent connections cleanly on shutdown.
func (h *Hub) CloseAll() {
	h.mu.Lock()
	list := make([]*agentConn, 0, len(h.conns))
	for _, ac := range h.conns {
		list = append(list, ac)
	}
	h.conns = make(map[string]*agentConn)
	h.mu.Unlock()
	for _, ac := range list {
		ac.close()
	}
}
