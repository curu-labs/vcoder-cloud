package protocol

import (
	"context"
	"encoding/json"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/gorilla/websocket"
)

func TestGoldenVectorsContract(t *testing.T) {
	goldenPath := filepath.Join("..", "..", "specs", "agent-rpc", "golden_vectors.json")
	raw, err := os.ReadFile(goldenPath)
	if err != nil {
		t.Fatalf("read golden_vectors.json: %v", err)
	}
	var root map[string]json.RawMessage
	if err := json.Unmarshal(raw, &root); err != nil {
		t.Fatalf("unmarshal golden root: %v", err)
	}

	var regFrame RawFrame
	if err := json.Unmarshal(root["runner_register_request"], &regFrame); err != nil {
		t.Fatalf("unmarshal register frame: %v", err)
	}
	if !regFrame.IsRequest() || regFrame.Method != "runner.register" {
		t.Fatalf("unexpected register frame: %+v", regFrame)
	}
	var regParams RunnerRegisterParams
	if err := json.Unmarshal(regFrame.Params, &regParams); err != nil {
		t.Fatalf("unmarshal RunnerRegisterParams: %v", err)
	}
	if regParams.RunnerID != "runner_mac_local_01" || regParams.Mode != RunnerModeDesktopLocal {
		t.Fatalf("unexpected RunnerRegisterParams: %+v", regParams)
	}

	var execFrame RawFrame
	if err := json.Unmarshal(root["tool_execute_request"], &execFrame); err != nil {
		t.Fatalf("unmarshal tool_execute_request: %v", err)
	}
	var execParams ToolExecuteParams
	if err := json.Unmarshal(execFrame.Params, &execParams); err != nil {
		t.Fatalf("unmarshal ToolExecuteParams: %v", err)
	}
	if execParams.ToolName != "fs.edit" || execParams.IdempotencyKey != "sess_01:turn_01:call_edit_01" {
		t.Fatalf("unexpected ToolExecuteParams: %+v", execParams)
	}

	var evtFrame RawFrame
	if err := json.Unmarshal(root["session_event_notification"], &evtFrame); err != nil {
		t.Fatalf("unmarshal session_event_notification: %v", err)
	}
	if !evtFrame.IsNotification() {
		t.Fatalf("expected notification frame")
	}
	var evt SessionEventParams
	if err := json.Unmarshal(evtFrame.Params, &evt); err != nil {
		t.Fatalf("unmarshal SessionEventParams: %v", err)
	}
	if evt.Kind != "approval_requested" || evt.Seq != 7 {
		t.Fatalf("unexpected SessionEventParams: %+v", evt)
	}
}

type pipeListener struct {
	ch     chan net.Conn
	closed chan struct{}
}

func newPipeListener() *pipeListener {
	return &pipeListener{
		ch:     make(chan net.Conn, 4),
		closed: make(chan struct{}),
	}
}

func (l *pipeListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.ch:
		return c, nil
	case <-l.closed:
		return nil, net.ErrClosed
	}
}
func (l *pipeListener) Close() error {
	select {
	case <-l.closed:
	default:
		close(l.closed)
	}
	return nil
}
func (l *pipeListener) Addr() net.Addr { return &net.UnixAddr{Name: "pipe", Net: "pipe"} }

func TestBidirectionalPeerOverWebSocket(t *testing.T) {
	upgrader := websocket.Upgrader{CheckOrigin: func(r *http.Request) bool { return true }}
	serverPeerCh := make(chan *Peer, 1)
	ln := newPipeListener()
	defer ln.Close()

	srv := &http.Server{
		Handler: http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			conn, err := upgrader.Upgrade(w, r, nil)
			if err != nil {
				return
			}
			peer := NewPeer(conn, func(ctx context.Context, method string, params json.RawMessage) (any, *RpcError) {
				if method == "runner.register" {
					return RunnerRegisterResult{
						LeaseID:             "lease_test",
						HeartbeatIntervalMs: 5000,
						ServerVersion:       "0.1.0",
					}, nil
				}
				return nil, &RpcError{Code: CodeMethodNotFound, Message: method}
			}, nil)
			serverPeerCh <- peer
			_ = peer.Serve(r.Context())
		}),
	}
	go func() { _ = srv.Serve(ln) }()
	defer srv.Close()

	dialer := websocket.Dialer{
		NetDialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			c1, c2 := net.Pipe()
			ln.ch <- c1
			return c2, nil
		},
	}
	clientConn, _, err := dialer.Dial("ws://pipe/ws", nil)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	clientPeer := NewPeer(clientConn, func(ctx context.Context, method string, params json.RawMessage) (any, *RpcError) {
		if method == "workspace.snapshot" {
			return WorkspaceSnapshotResult{
				WorkspaceRoot: "/tmp/ws",
				VcoderMd:      "# Team Rules",
			}, nil
		}
		return nil, &RpcError{Code: CodeMethodNotFound, Message: method}
	}, nil)
	go func() { _ = clientPeer.Serve(context.Background()) }()
	defer clientPeer.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()

	// 1. Client -> Server RPC
	var regRes RunnerRegisterResult
	if err := clientPeer.Call(ctx, "runner.register", RunnerRegisterParams{RunnerID: "r1"}, &regRes); err != nil {
		t.Fatalf("client->server call failed: %v", err)
	}
	if regRes.LeaseID != "lease_test" {
		t.Fatalf("unexpected lease: %+v", regRes)
	}

	// 2. Server -> Client reverse RPC over the same outbound connection!
	serverPeer := <-serverPeerCh
	var snap WorkspaceSnapshotResult
	if err := serverPeer.Call(ctx, "workspace.snapshot", WorkspaceSnapshotParams{MaxFiles: 50}, &snap); err != nil {
		t.Fatalf("server->client reverse call failed: %v", err)
	}
	if snap.VcoderMd != "# Team Rules" {
		t.Fatalf("unexpected snapshot: %+v", snap)
	}
}
