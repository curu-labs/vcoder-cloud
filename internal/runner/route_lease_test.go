package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/curu-labs/vcoder-cloud/internal/cluster"
	"github.com/curu-labs/vcoder-cloud/internal/protocol"
)

type observedDirectory struct {
	*cluster.MemoryRunnerDirectory
	refreshes atomic.Int32
}

func (d *observedDirectory) RefreshRoute(ctx context.Context, r cluster.RunnerRoute, ttl time.Duration) error {
	d.refreshes.Add(1)
	return d.MemoryRunnerDirectory.RefreshRoute(ctx, r, ttl)
}

func TestReplacedRunnerCleanupAndHeartbeatCannotChangeNewRoute(t *testing.T) {
	dir := &observedDirectory{MemoryRunnerDirectory: cluster.NewMemoryRunnerDirectory()}
	hub := NewClusterHub("", HubOptions{PodID: "pod", Directory: dir})
	done := make(chan int32, 2)
	var requests atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := requests.Add(1)
		hub.ServeWS(w, r)
		done <- id
	}))
	defer srv.Close()
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	register := func() (*protocol.Peer, string) {
		conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
		if err != nil {
			t.Fatal(err)
		}
		peer := protocol.NewPeer(conn, nil, nil)
		t.Cleanup(peer.Close)
		go peer.Serve(ctx)
		var result protocol.RunnerRegisterResult
		if err = peer.Call(ctx, "runner.register", protocol.RunnerRegisterParams{RunnerID: "same", Mode: protocol.RunnerModeDesktopLocal}, &result); err != nil {
			t.Fatal(err)
		}
		return peer, result.LeaseID
	}
	_, oldLease := register()
	current, newLease := register()
	select {
	case id := <-done:
		if id != 1 {
			t.Fatal("unexpected current connection closed")
		}
	case <-ctx.Done():
		t.Fatal("replaced connection did not clean up")
	}
	route, ok, err := dir.GetRoute(ctx, "same")
	if err != nil || !ok || route.LeaseID != newLease {
		t.Fatalf("old cleanup removed new route: %+v %v %v", route, ok, err)
	}
	if err = current.Notify("runner.heartbeat", protocol.RunnerHeartbeatParams{RunnerID: "same", LeaseID: oldLease}); err != nil {
		t.Fatal(err)
	}
	// Serve dispatches notifications before this following request, providing a
	// deterministic barrier without waiting for a heartbeat interval.
	_ = current.Call(ctx, "barrier", map[string]string{}, nil)
	if n := dir.refreshes.Load(); n != 0 {
		t.Fatalf("wrong lease refreshed route %d times", n)
	}
	if err = current.Notify("runner.heartbeat", protocol.RunnerHeartbeatParams{RunnerID: "same", LeaseID: newLease}); err != nil {
		t.Fatal(err)
	}
	_ = current.Call(ctx, "barrier", map[string]string{}, nil)
	if n := dir.refreshes.Load(); n != 1 {
		t.Fatalf("current lease refreshes=%d", n)
	}
}
