package cluster

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/protocol"
)

// ── Distributed Runner Directory (Cross-Pod Routing + Ownership Binding) ─────

type RunnerRoute struct {
	RunnerID    string              `json:"runner_id"`
	OrgID       string              `json:"org_id"`
	OwnerUserID string              `json:"owner_user_id"`
	Mode        protocol.RunnerMode `json:"mode"`
	PodID       string              `json:"pod_id"`
	LeaseID     string              `json:"lease_id"`
	PodPeerURL  string              `json:"pod_peer_url"`
	ExpiresAtMs int64               `json:"expires_at_ms"`
}

type RunnerDirectory interface {
	PutRoute(ctx context.Context, route RunnerRoute, ttl time.Duration) error
	GetRoute(ctx context.Context, runnerID string) (RunnerRoute, bool, error)
	RefreshRoute(ctx context.Context, route RunnerRoute, ttl time.Duration) error
	DeleteRoute(ctx context.Context, runnerID string, podID string, leaseID string) error
}

// MemoryRunnerDirectory can be shared across in-process test pods or used in single-node deployments.
type MemoryRunnerDirectory struct {
	mu     sync.RWMutex
	routes map[string]RunnerRoute
}

func NewMemoryRunnerDirectory() *MemoryRunnerDirectory {
	return &MemoryRunnerDirectory{routes: make(map[string]RunnerRoute)}
}

func (d *MemoryRunnerDirectory) PutRoute(_ context.Context, route RunnerRoute, ttl time.Duration) error {
	route.ExpiresAtMs = time.Now().Add(ttl).UnixMilli()
	d.mu.Lock()
	d.routes[route.RunnerID] = route
	d.mu.Unlock()
	return nil
}

// A stale heartbeat cannot reclaim a newer connection's route.
func (d *MemoryRunnerDirectory) RefreshRoute(_ context.Context, route RunnerRoute, ttl time.Duration) error {
	d.mu.Lock()
	defer d.mu.Unlock()
	if current, ok := d.routes[route.RunnerID]; ok && (current.PodID != route.PodID || current.LeaseID != route.LeaseID) {
		return nil
	}
	route.ExpiresAtMs = time.Now().Add(ttl).UnixMilli()
	d.routes[route.RunnerID] = route
	return nil
}

func (d *MemoryRunnerDirectory) GetRoute(_ context.Context, runnerID string) (RunnerRoute, bool, error) {
	d.mu.RLock()
	r, ok := d.routes[runnerID]
	d.mu.RUnlock()
	if !ok || time.Now().UnixMilli() > r.ExpiresAtMs {
		return RunnerRoute{}, false, nil
	}
	return r, true, nil
}

func (d *MemoryRunnerDirectory) DeleteRoute(_ context.Context, runnerID, podID, leaseID string) error {
	d.mu.Lock()
	if r, ok := d.routes[runnerID]; ok && (r.PodID == podID && r.LeaseID == leaseID) {
		delete(d.routes, runnerID)
	}
	d.mu.Unlock()
	return nil
}

// ── Hot Event Stream Bus (Separates High-Frequency Token Deltas from DB) ─────

type EventBus interface {
	Publish(ctx context.Context, sessionID, turnID, kind string, payload any) (protocol.SessionEventParams, error)
	ReplaySince(ctx context.Context, sessionID string, afterSeq uint64) ([]protocol.SessionEventParams, error)
	LatestSequence(context.Context, string) (uint64, error)
	Subscribe(sessionID string) (<-chan protocol.SessionEventParams, func())
}

type sessionStream struct {
	mu     sync.RWMutex
	seq    uint64
	ring   []protocol.SessionEventParams
	maxCap int
	subs   map[uint64]chan protocol.SessionEventParams
}

// MemoryEventBus keeps bounded per-session ring buffers and fan-out channels in memory
// (0 disk I/O for `text_delta` / `tool_stream` hot-path frames!).
type MemoryEventBus struct {
	mu       sync.Mutex
	sessions map[string]*sessionStream
	nextSub  atomic.Uint64
	ringCap  int
}

func NewMemoryEventBus(ringCapPerSession int) *MemoryEventBus {
	if ringCapPerSession <= 0 {
		ringCapPerSession = 2048
	}
	return &MemoryEventBus{
		sessions: make(map[string]*sessionStream),
		ringCap:  ringCapPerSession,
	}
}

func (b *MemoryEventBus) getStream(sessionID string) *sessionStream {
	b.mu.Lock()
	defer b.mu.Unlock()
	st, ok := b.sessions[sessionID]
	if !ok {
		st = &sessionStream{
			maxCap: b.ringCap,
			subs:   make(map[uint64]chan protocol.SessionEventParams),
		}
		b.sessions[sessionID] = st
	}
	return st
}

func (b *MemoryEventBus) Publish(_ context.Context, sessionID, turnID, kind string, payload any) (protocol.SessionEventParams, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return protocol.SessionEventParams{}, err
	}
	st := b.getStream(sessionID)
	st.mu.Lock()
	st.seq++
	evt := protocol.SessionEventParams{
		SessionID:   sessionID,
		TurnID:      turnID,
		Seq:         st.seq,
		TimestampMs: uint64(time.Now().UnixMilli()),
		Kind:        kind,
		Payload:     raw,
	}
	st.ring = append(st.ring, evt)
	if len(st.ring) > st.maxCap {
		st.ring = st.ring[len(st.ring)-st.maxCap:]
	}
	for _, ch := range st.subs {
		select {
		case ch <- evt:
		default:
		}
	}
	st.mu.Unlock()
	return evt, nil
}

func (b *MemoryEventBus) ReplaySince(_ context.Context, sessionID string, afterSeq uint64) ([]protocol.SessionEventParams, error) {
	st := b.getStream(sessionID)
	st.mu.RLock()
	defer st.mu.RUnlock()
	var out []protocol.SessionEventParams
	for _, evt := range st.ring {
		if evt.Seq > afterSeq {
			out = append(out, evt)
		}
	}
	return out, nil
}

func (b *MemoryEventBus) LatestSequence(_ context.Context, sessionID string) (uint64, error) {
	st := b.getStream(sessionID)
	st.mu.RLock()
	defer st.mu.RUnlock()
	return st.seq, nil
}

// EnsureMinSequence advances an in-memory session stream counter to at least `minSeq`
// so process restarts backed by SQLite/PostgreSQL never reuse historical event sequence numbers.
func (b *MemoryEventBus) EnsureMinSequence(sessionID string, minSeq uint64) {
	if minSeq == 0 {
		return
	}
	st := b.getStream(sessionID)
	st.mu.Lock()
	if st.seq < minSeq {
		st.seq = minSeq
	}
	st.mu.Unlock()
}

func (b *MemoryEventBus) Subscribe(sessionID string) (<-chan protocol.SessionEventParams, func()) {
	st := b.getStream(sessionID)
	id := b.nextSub.Add(1)
	ch := make(chan protocol.SessionEventParams, 512)

	st.mu.Lock()
	st.subs[id] = ch
	st.mu.Unlock()

	return ch, func() {
		st.mu.Lock()
		delete(st.subs, id)
		st.mu.Unlock()
	}
}

// ── Production Redis Streams & Route Directory (Zero External Dependency RESP2) ─

type pooledRedisConn struct {
	conn net.Conn
	rd   *bufio.Reader
}

type RedisClusterBackend struct {
	addr     string
	password string
	pool     chan *pooledRedisConn
}

func NewRedisClusterBackend(addr, password string) *RedisClusterBackend {
	return &RedisClusterBackend{
		addr:     addr,
		password: password,
		pool:     make(chan *pooledRedisConn, 64),
	}
}

func (r *RedisClusterBackend) PutRoute(ctx context.Context, route RunnerRoute, ttl time.Duration) error {
	route.ExpiresAtMs = time.Now().Add(ttl).UnixMilli()
	raw, err := json.Marshal(route)
	if err != nil {
		return err
	}
	_, err = r.execRESP(ctx, "SET", "vcoder:runner:"+route.RunnerID, string(raw), "PX", strconv.FormatInt(ttl.Milliseconds(), 10))
	return err
}

func (r *RedisClusterBackend) GetRoute(ctx context.Context, runnerID string) (RunnerRoute, bool, error) {
	val, err := r.execRESP(ctx, "GET", "vcoder:runner:"+runnerID)
	if err != nil {
		return RunnerRoute{}, false, err
	}
	s, ok := val.(string)
	if !ok || s == "" {
		return RunnerRoute{}, false, nil
	}
	var route RunnerRoute
	if err := json.Unmarshal([]byte(s), &route); err != nil {
		return RunnerRoute{}, false, err
	}
	return route, true, nil
}

const refreshRouteScript = `
local raw = redis.call('GET', KEYS[1])
if raw then
  local current = cjson.decode(raw)
  if current.pod_id ~= ARGV[1] or current.lease_id ~= ARGV[2] then return 0 end
end
redis.call('SET', KEYS[1], ARGV[3], 'PX', ARGV[4])
return 1`

const deleteRouteScript = `
local raw = redis.call('GET', KEYS[1])
if not raw then return 0 end
local current = cjson.decode(raw)
if current.pod_id ~= ARGV[1] or current.lease_id ~= ARGV[2] then return 0 end
return redis.call('DEL', KEYS[1])`

func (r *RedisClusterBackend) RefreshRoute(ctx context.Context, route RunnerRoute, ttl time.Duration) error {
	route.ExpiresAtMs = time.Now().Add(ttl).UnixMilli()
	raw, err := json.Marshal(route)
	if err != nil {
		return err
	}
	_, err = r.execRESP(ctx, "EVAL", refreshRouteScript, "1", "vcoder:runner:"+route.RunnerID, route.PodID, route.LeaseID, string(raw), strconv.FormatInt(ttl.Milliseconds(), 10))
	return err
}

func (r *RedisClusterBackend) DeleteRoute(ctx context.Context, runnerID, podID, leaseID string) error {
	_, err := r.execRESP(ctx, "EVAL", deleteRouteScript, "1", "vcoder:runner:"+runnerID, podID, leaseID)
	return err
}

// Allocate the event sequence and append in one Redis operation. Separate
// INCR/XADD calls can race across pods and try to append an older stream ID.
const appendEventScript = `
local seq = redis.call('INCR', KEYS[1])
redis.call('XADD', KEYS[2], 'MAXLEN', '~', '4096', tostring(seq) .. '-0', 'e', ARGV[1])
return seq`

func (r *RedisClusterBackend) Publish(ctx context.Context, sessionID, turnID, kind string, payload any) (protocol.SessionEventParams, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return protocol.SessionEventParams{}, err
	}
	evt := protocol.SessionEventParams{SessionID: sessionID, TurnID: turnID, TimestampMs: uint64(time.Now().UnixMilli()), Kind: kind, Payload: raw}
	eventJSON, err := json.Marshal(evt)
	if err != nil {
		return evt, err
	}
	value, err := r.execRESP(ctx, "EVAL", appendEventScript, "2", "vcoder:seq:"+sessionID, "vcoder:events:"+sessionID, string(eventJSON))
	if err != nil {
		return protocol.SessionEventParams{}, err
	}
	seq, ok := value.(int64)
	if !ok || seq <= 0 {
		return protocol.SessionEventParams{}, errors.New("invalid Redis event sequence")
	}
	evt.Seq = uint64(seq)
	return evt, nil
}

func (r *RedisClusterBackend) LatestSequence(ctx context.Context, sessionID string) (uint64, error) {
	value, err := r.execRESP(ctx, "GET", "vcoder:seq:"+sessionID)
	if err != nil {
		return 0, err
	}
	if value == nil {
		return 0, nil
	}
	text, ok := value.(string)
	if !ok {
		return 0, errors.New("invalid Redis sequence counter")
	}
	return strconv.ParseUint(text, 10, 64)
}

func (r *RedisClusterBackend) ReplaySince(ctx context.Context, sessionID string, afterSeq uint64) ([]protocol.SessionEventParams, error) {
	startID := fmt.Sprintf("(%d-0", afterSeq)
	val, err := r.execRESP(ctx, "XRANGE", "vcoder:events:"+sessionID, startID, "+")
	if err != nil {
		return nil, err
	}
	return decodeStreamEntries(val, afterSeq), nil
}

func decodeStreamEntries(val any, afterSeq uint64) []protocol.SessionEventParams {
	entries, ok := val.([]any)
	if !ok {
		return nil
	}
	var out []protocol.SessionEventParams
	for _, rawEntry := range entries {
		pair, ok := rawEntry.([]any)
		if !ok || len(pair) < 2 {
			continue
		}
		id, _ := pair[0].(string)
		seq, err := strconv.ParseUint(strings.TrimSuffix(id, "-0"), 10, 64)
		if err != nil || seq <= afterSeq {
			continue
		}
		fields, ok := pair[1].([]any)
		if !ok {
			continue
		}
		for i := 0; i+1 < len(fields); i += 2 {
			k, _ := fields[i].(string)
			v, _ := fields[i+1].(string)
			if k == "e" && v != "" {
				var evt protocol.SessionEventParams
				if json.Unmarshal([]byte(v), &evt) == nil {
					// Keep payload JSON byte-for-byte; the Redis stream ID owns sequencing.
					evt.Seq = seq
					out = append(out, evt)
				}
			}
		}
	}
	return out
}

// Every pod consumes the shared Redis stream; local fan-out would both miss
// peer events and renumber them independently of the durable stream cursor.
func (r *RedisClusterBackend) Subscribe(sessionID string) (<-chan protocol.SessionEventParams, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	initialCtx, initialCancel := context.WithTimeout(ctx, 3*time.Second)
	cursor, _ := r.LatestSequence(initialCtx, sessionID)
	initialCancel()
	out := make(chan protocol.SessionEventParams, 512)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(out)
		for {
			value, err := r.execRESP(ctx, "XREAD", "COUNT", "256", "BLOCK", "1000", "STREAMS", "vcoder:events:"+sessionID, fmt.Sprintf("%d-0", cursor))
			if ctx.Err() != nil {
				return
			}
			if err != nil {
				select {
				case <-ctx.Done():
					return
				case <-time.After(100 * time.Millisecond):
					continue
				}
			}
			streams, _ := value.([]any)
			for _, raw := range streams {
				pair, ok := raw.([]any)
				if !ok || len(pair) != 2 {
					continue
				}
				for _, evt := range decodeStreamEntries(pair[1], cursor) {
					select {
					case <-ctx.Done():
						return
					case out <- evt:
						cursor = evt.Seq
					}
				}
			}
		}
	}()
	return out, func() { cancel(); <-done }
}

func (r *RedisClusterBackend) dialRESP(ctx context.Context) (*pooledRedisConn, error) {
	var d net.Dialer
	conn, err := d.DialContext(ctx, "tcp", r.addr)
	if err != nil {
		return nil, err
	}
	rd := bufio.NewReader(conn)
	if r.password != "" {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if err := writeRESPArray(conn, []string{"AUTH", r.password}); err != nil {
			_ = conn.Close()
			return nil, err
		}
		if _, err := readRESPValue(rd); err != nil {
			_ = conn.Close()
			return nil, err
		}
	}
	return &pooledRedisConn{conn: conn, rd: rd}, nil
}

func (r *RedisClusterBackend) execRESP(ctx context.Context, args ...string) (any, error) {
	for attempt := 0; attempt < 2; attempt++ {
		var pc *pooledRedisConn
		reused := false
		if r.pool != nil && attempt == 0 {
			select {
			case pc = <-r.pool:
				reused = true
			default:
			}
		}
		if pc == nil {
			var err error
			pc, err = r.dialRESP(ctx)
			if err != nil {
				return nil, err
			}
		}

		var canceled atomic.Bool
		stopClose := context.AfterFunc(ctx, func() {
			canceled.Store(true)
			_ = pc.conn.Close()
		})
		if deadline, ok := ctx.Deadline(); ok {
			_ = pc.conn.SetDeadline(deadline)
		} else {
			_ = pc.conn.SetDeadline(time.Now().Add(5 * time.Second))
		}

		err := writeRESPArray(pc.conn, args)
		var val any
		if err == nil {
			val, err = readRESPValue(pc.rd)
		}
		stopClose()

		if err != nil {
			_ = pc.conn.Close()
			if reused && !canceled.Load() && ctx.Err() == nil {
				continue
			}
			return nil, err
		}

		_ = pc.conn.SetDeadline(time.Time{})
		if r.pool != nil && !canceled.Load() {
			select {
			case r.pool <- pc:
			default:
				_ = pc.conn.Close()
			}
		} else {
			_ = pc.conn.Close()
		}
		return val, nil
	}
	return nil, errors.New("redis command retry exhausted")
}

func writeRESPArray(w io.Writer, args []string) error {
	var b strings.Builder
	fmt.Fprintf(&b, "*%d\r\n", len(args))
	for _, a := range args {
		fmt.Fprintf(&b, "$%d\r\n%s\r\n", len(a), a)
	}
	_, err := io.WriteString(w, b.String())
	return err
}

func readRESPValue(rd *bufio.Reader) (any, error) {
	line, err := rd.ReadString('\n')
	if err != nil {
		return nil, err
	}
	line = strings.TrimSuffix(strings.TrimSuffix(line, "\n"), "\r")
	if len(line) == 0 {
		return nil, errors.New("empty resp reply")
	}
	switch line[0] {
	case '+':
		return line[1:], nil
	case '-':
		return nil, errors.New(line[1:])
	case ':':
		return strconv.ParseInt(line[1:], 10, 64)
	case '$':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, err
		}
		if n < 0 {
			return nil, nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(rd, buf); err != nil {
			return nil, err
		}
		return string(buf[:n]), nil
	case '*':
		n, err := strconv.Atoi(line[1:])
		if err != nil {
			return nil, err
		}
		if n < 0 {
			return nil, nil
		}
		items := make([]any, 0, n)
		for i := 0; i < n; i++ {
			v, err := readRESPValue(rd)
			if err != nil {
				return nil, err
			}
			items = append(items, v)
		}
		return items, nil
	default:
		return line, nil
	}
}
