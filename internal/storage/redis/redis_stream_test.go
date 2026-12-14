package redis

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/clibridge"
)

type streamRedis struct {
	mu       sync.Mutex
	seq      map[string]uint64
	routes   map[string]string
	streams  map[string][]any
	changed  chan struct{}
	conns    map[net.Conn]bool
	listener net.Listener
	wg       sync.WaitGroup
}

func newStreamRedis(t *testing.T) *streamRedis {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &streamRedis{seq: make(map[string]uint64), routes: make(map[string]string), streams: make(map[string][]any), changed: make(chan struct{}), conns: make(map[net.Conn]bool), listener: l}
	f.wg.Add(1)
	go func() {
		defer f.wg.Done()
		for {
			conn, err := l.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.conns[conn] = true
			f.mu.Unlock()
			f.wg.Add(1)
			go func() {
				defer f.wg.Done()
				defer conn.Close()
				defer func() { f.mu.Lock(); delete(f.conns, conn); f.mu.Unlock() }()
				f.serve(conn)
			}()
		}
	}()
	t.Cleanup(func() {
		l.Close()
		f.mu.Lock()
		for conn := range f.conns {
			conn.Close()
		}
		f.mu.Unlock()
		f.wg.Wait()
	})
	return f
}

func respReply(w io.Writer, val any) {
	switch v := val.(type) {
	case nil:
		fmt.Fprint(w, "$-1\r\n")
	case string:
		fmt.Fprintf(w, "$%d\r\n%s\r\n", len(v), v)
	case uint64:
		fmt.Fprintf(w, ":%d\r\n", v)
	case []any:
		fmt.Fprintf(w, "*%d\r\n", len(v))
		for _, item := range v {
			respReply(w, item)
		}
	}
}

func entriesAfter(entries []any, id string) []any {
	cursor, _ := strconv.ParseUint(strings.TrimSuffix(strings.TrimPrefix(id, "("), "-0"), 10, 64)
	var out []any
	for _, raw := range entries {
		entry := raw.([]any)
		seq, _ := strconv.ParseUint(strings.TrimSuffix(entry[0].(string), "-0"), 10, 64)
		if seq > cursor {
			out = append(out, entry)
		}
	}
	return out
}

func (f *streamRedis) serve(conn net.Conn) {
	rd := bufio.NewReader(conn)
	value, err := readRESPValue(rd)
	if err != nil {
		return
	}
	array, ok := value.([]any)
	if !ok {
		return
	}
	args := make([]string, len(array))
	for i, v := range array {
		args[i], _ = v.(string)
	}
	f.mu.Lock()
	switch args[0] {
	case "SET":
		f.routes[args[1]] = args[2]
		f.mu.Unlock()
		respReply(conn, "OK")
	case "GET":
		if route, ok := f.routes[args[1]]; ok {
			f.mu.Unlock()
			respReply(conn, route)
			return
		}
		seq := f.seq[args[1]]
		f.mu.Unlock()
		if seq == 0 {
			respReply(conn, nil)
		} else {
			respReply(conn, strconv.FormatUint(seq, 10))
		}
	case "SADD", "SREM", "PEXPIRE":
		f.mu.Unlock()
		respReply(conn, uint64(1))
	case "SMEMBERS":
		f.mu.Unlock()
		respReply(conn, []any{})
	case "EVAL":
		if args[1] == refreshRouteScript || args[1] == deleteRouteScript {
			var current clibridge.AgentRoute
			raw, exists := f.routes[args[3]]
			_ = json.Unmarshal([]byte(raw), &current)
			match := exists && current.PodID == args[4] && current.LeaseID == args[5]
			changed := uint64(0)
			if args[1] == deleteRouteScript && match {
				delete(f.routes, args[3])
				changed = 1
			}
			if args[1] == refreshRouteScript && (!exists || match) {
				f.routes[args[3]] = args[6]
				changed = 1
			}
			f.mu.Unlock()
			respReply(conn, changed)
			return
		}
		if args[1] != appendEventScript || args[2] != "2" {
			f.mu.Unlock()
			return
		}
		var explicit uint64
		if len(args) >= 7 {
			explicit, _ = strconv.ParseUint(args[6], 10, 64)
		}
		if explicit > 0 {
			if explicit > f.seq[args[3]] {
				f.seq[args[3]] = explicit
			}
		} else {
			f.seq[args[3]]++
		}
		seq := f.seq[args[3]]
		if explicit > 0 {
			seq = explicit
		}
		f.streams[args[4]] = append(f.streams[args[4]], []any{fmt.Sprintf("%d-0", seq), []any{"e", args[5]}})
		close(f.changed)
		f.changed = make(chan struct{})
		f.mu.Unlock()
		respReply(conn, seq)
	case "XRANGE":
		entries := entriesAfter(f.streams[args[1]], args[2])
		f.mu.Unlock()
		respReply(conn, entries)
	case "XREAD":
		key, cursor := args[len(args)-2], args[len(args)-1]
		closed := make(chan struct{})
		go func() { _, _ = rd.ReadByte(); close(closed) }()
		for {
			entries := entriesAfter(f.streams[key], cursor)
			changed := f.changed
			f.mu.Unlock()
			if len(entries) > 0 {
				respReply(conn, []any{[]any{key, entries}})
				return
			}
			select {
			case <-changed:
			case <-closed:
				return
			case <-time.After(time.Second):
				respReply(conn, nil)
				return
			}
			f.mu.Lock()
		}
	default:
		f.mu.Unlock()
		fmt.Fprint(conn, "-ERR unexpected command\r\n")
	}
}

func TestRedisPeerSubscriptionPreservesSequenceAndCleansUp(t *testing.T) {
	f := newStreamRedis(t)
	a := NewBackend(f.listener.Addr().String(), "")
	b := NewBackend(f.listener.Addr().String(), "")
	ctx := context.Background()
	firstPayload, _ := json.Marshal(map[string]any{"text": "before", "empty": []string{}})
	if err := a.Publish(ctx, clibridge.AgentEvent{SessionID: "s", Kind: "text_delta", Payload: firstPayload}); err != nil {
		t.Fatal(err)
	}
	firstSeq, err := a.LatestSequence(ctx, "s")
	if err != nil || firstSeq != 1 {
		t.Fatalf("first seq=%d err=%v", firstSeq, err)
	}
	chA, unsubA := a.Subscribe("s")
	defer unsubA()
	chB, unsubB := b.Subscribe("s")
	defer unsubB()
	var wg sync.WaitGroup
	const count = 32
	errs := make(chan error, count)
	for i := 0; i < count; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			backend := a
			if i%2 == 0 {
				backend = b
			}
			p, _ := json.Marshal(map[string]int{"i": i})
			errs <- backend.Publish(ctx, clibridge.AgentEvent{SessionID: "s", Kind: "text_delta", Payload: p})
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
	for _, ch := range []<-chan clibridge.AgentEvent{chA, chB} {
		for i := 1; i <= count; i++ {
			select {
			case event := <-ch:
				if event.Seq != firstSeq+uint64(i) {
					t.Fatalf("sequence was renumbered or lost: %+v at %d", event, i)
				}
			case <-time.After(3 * time.Second):
				t.Fatal("other pod did not receive stream event")
			}
		}
	}
	replay, err := b.ReplaySince(ctx, "s", 0)
	if err != nil || len(replay) != count+1 {
		t.Fatalf("replay: %d %v", len(replay), err)
	}
	var payload map[string]json.RawMessage
	if err = json.Unmarshal(replay[0].Payload, &payload); err != nil || string(payload["empty"]) != "[]" {
		t.Fatalf("payload changed: %s", replay[0].Payload)
	}
	if seq, err := b.LatestSequence(ctx, "s"); err != nil || seq != count+1 {
		t.Fatalf("tail=%d err=%v", seq, err)
	}
	start := time.Now()
	unsubA()
	unsubB()
	if time.Since(start) > 500*time.Millisecond {
		t.Fatal("unsubscribe did not interrupt blocking XREAD")
	}
	for _, ch := range []<-chan clibridge.AgentEvent{chA, chB} {
		if _, ok := <-ch; ok {
			t.Fatal("subscription channel remained open")
		}
	}
	deadline := time.Now().Add(time.Second)
	for {
		f.mu.Lock()
		open := len(f.conns)
		f.mu.Unlock()
		if open == 0 {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("leaked %d Redis connections", open)
		}
		time.Sleep(time.Millisecond)
	}
}

func TestRedisReplayFailureDoesNotInventLocalSequence(t *testing.T) {
	f := newStreamRedis(t)
	b := NewBackend(f.listener.Addr().String(), "")
	f.listener.Close()
	if _, err := b.ReplaySince(context.Background(), "s", 0); err == nil {
		t.Fatal("Redis outage must not silently return local history")
	}
}

func TestRouteLeasePreventsStaleDeleteAndRefresh(t *testing.T) {
	f := newStreamRedis(t)
	for _, dir := range []clibridge.AgentDirectory{clibridge.NewMemoryAgentDirectory(), NewBackend(f.listener.Addr().String(), "")} {
		ctx := context.Background()
		old := clibridge.AgentRoute{RunnerID: "r", PodID: "pod1", LeaseID: "old", PodPeerURL: "old"}
		if err := dir.PutRoute(ctx, old, time.Minute); err != nil {
			t.Fatal(err)
		}
		for _, newPod := range []string{"pod1", "pod2"} {
			newRoute := clibridge.AgentRoute{RunnerID: "r", PodID: newPod, LeaseID: "new", PodPeerURL: "new"}
			if err := dir.PutRoute(ctx, newRoute, time.Minute); err != nil {
				t.Fatal(err)
			}
			if err := dir.DeleteRoute(ctx, "r", old.PodID, old.LeaseID); err != nil {
				t.Fatal(err)
			}
			if _, err := dir.RefreshRoute(ctx, old, time.Minute); err != nil {
				t.Fatal(err)
			}
			actual, ok, err := dir.GetRoute(ctx, "r")
			if err != nil || !ok || actual.LeaseID != "new" || actual.PodID != newPod || actual.PodPeerURL != "new" {
				t.Fatalf("stale lease replaced route: %+v %v %v", actual, ok, err)
			}
			if err := dir.DeleteRoute(ctx, "r", newPod, "new"); err != nil {
				t.Fatal(err)
			}
			if _, ok, err := dir.GetRoute(ctx, "r"); err != nil || ok {
				t.Fatalf("current owner failed to delete route: %v %v", ok, err)
			}
		}
	}
}

func TestRedisKeyPrefixIsolatesIndependentProducts(t *testing.T) {
	f := newStreamRedis(t)
	vbot := NewBackendWithOptions(Options{Addr: f.listener.Addr().String(), KeyPrefix: "vbot"})
	vcoder := NewBackendWithOptions(Options{Addr: f.listener.Addr().String(), KeyPrefix: "vcoder_cloud:"})
	ctx := context.Background()

	if err := vbot.PutRoute(ctx, clibridge.AgentRoute{RunnerID: "shared_id", PodID: "vbot_pod", LeaseID: "l1"}, time.Minute); err != nil {
		t.Fatal(err)
	}
	if _, ok, err := vcoder.GetRoute(ctx, "shared_id"); err != nil || ok {
		t.Fatalf("expected vcoder_cloud namespace not to see vbot route, ok=%v err=%v", ok, err)
	}
	p, _ := json.Marshal(map[string]string{"src": "vbot"})
	if err := vbot.Publish(ctx, clibridge.AgentEvent{SessionID: "sess_1", Kind: "text_delta", Payload: p}); err != nil {
		t.Fatal(err)
	}
	if seq, err := vcoder.LatestSequence(ctx, "sess_1"); err != nil || seq != 0 {
		t.Fatalf("expected vcoder_cloud seq=0, got %d (err=%v)", seq, err)
	}
}
