// Package redis implements clibridge.AgentDirectory and clibridge.EventBus over
// Redis Streams and atomic Lua scripts using a zero-external-dependency RESP2
// client.
package redis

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
	"sync/atomic"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/clibridge"
)

type pooledRedisConn struct {
	conn net.Conn
	rd   *bufio.Reader
}

// DefaultKeyPrefix is the Redis key namespace used when Options.KeyPrefix is empty.
const DefaultKeyPrefix = "agent:"

// Options configures a Redis cluster Backend.
type Options struct {
	Addr     string
	Password string
	DB       int
	// KeyPrefix namespaces runner routes, sequence counters, and event streams so
	// independent products (e.g. "vbot:" vs "vcoder_cloud:") can safely share a
	// Redis deployment without colliding. Defaults to DefaultKeyPrefix ("agent:").
	KeyPrefix string
}

// Backend coordinates runner routes and session event streams across pods via Redis.
type Backend struct {
	addr      string
	password  string
	db        int
	keyPrefix string
	pool      chan *pooledRedisConn
}

func NewBackend(addr, password string) *Backend {
	return NewBackendWithOptions(Options{
		Addr:      addr,
		Password:  password,
		KeyPrefix: DefaultKeyPrefix,
	})
}

func NewBackendWithOptions(opts Options) *Backend {
	prefix := strings.TrimSpace(opts.KeyPrefix)
	if prefix == "" {
		prefix = DefaultKeyPrefix
	}
	if !strings.HasSuffix(prefix, ":") {
		prefix += ":"
	}
	db := opts.DB
	if db < 0 {
		db = 0
	}
	return &Backend{
		addr:      opts.Addr,
		password:  opts.Password,
		db:        db,
		keyPrefix: prefix,
		pool:      make(chan *pooledRedisConn, 64),
	}
}

func (r *Backend) key(kind, id string) string {
	p := r.keyPrefix
	if p == "" {
		p = DefaultKeyPrefix
	}
	return p + kind + ":" + id
}

func (r *Backend) PutRoute(ctx context.Context, route clibridge.AgentRoute, ttl time.Duration) error {
	route.ExpiresAtMs = time.Now().Add(ttl).UnixMilli()
	raw, err := json.Marshal(route)
	if err != nil {
		return err
	}
	if _, err := r.execRESP(ctx, "SET", r.key("runner", route.RunnerID), string(raw), "PX", strconv.FormatInt(ttl.Milliseconds(), 10)); err != nil {
		return err
	}
	if route.OrgID != "" && route.UserID != "" {
		ownerKey := r.key("owner_runners", route.OrgID+":"+route.UserID)
		_, _ = r.execRESP(ctx, "SADD", ownerKey, route.RunnerID)
		_, _ = r.execRESP(ctx, "PEXPIRE", ownerKey, strconv.FormatInt((ttl*4).Milliseconds(), 10))
	}
	return nil
}

func (r *Backend) GetRoute(ctx context.Context, runnerID string) (clibridge.AgentRoute, bool, error) {
	val, err := r.execRESP(ctx, "GET", r.key("runner", runnerID))
	if err != nil {
		return clibridge.AgentRoute{}, false, err
	}
	s, ok := val.(string)
	if !ok || s == "" {
		return clibridge.AgentRoute{}, false, nil
	}
	var route clibridge.AgentRoute
	if err := json.Unmarshal([]byte(s), &route); err != nil {
		return clibridge.AgentRoute{}, false, err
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

func (r *Backend) RefreshRoute(ctx context.Context, route clibridge.AgentRoute, ttl time.Duration) (bool, error) {
	route.ExpiresAtMs = time.Now().Add(ttl).UnixMilli()
	raw, err := json.Marshal(route)
	if err != nil {
		return false, err
	}
	val, err := r.execRESP(ctx, "EVAL", refreshRouteScript, "1", r.key("runner", route.RunnerID), route.PodID, route.LeaseID, string(raw), strconv.FormatInt(ttl.Milliseconds(), 10))
	if err != nil {
		return false, err
	}
	if n, ok := val.(int64); ok {
		return n == 1, nil
	}
	return true, nil
}

func (r *Backend) DeleteRoute(ctx context.Context, runnerID, podID, leaseID string) error {
	_, err := r.execRESP(ctx, "EVAL", deleteRouteScript, "1", r.key("runner", runnerID), podID, leaseID)
	return err
}

func (r *Backend) ListByOwner(ctx context.Context, orgID, userID string) ([]clibridge.AgentRoute, error) {
	ownerKey := r.key("owner_runners", orgID+":"+userID)
	val, err := r.execRESP(ctx, "SMEMBERS", ownerKey)
	if err != nil {
		return nil, err
	}
	members, _ := val.([]any)
	nowMs := time.Now().UnixMilli()
	out := make([]clibridge.AgentRoute, 0, len(members))
	for _, m := range members {
		rid, _ := m.(string)
		if rid == "" {
			continue
		}
		route, ok, gerr := r.GetRoute(ctx, rid)
		if gerr != nil {
			continue
		}
		if !ok || (route.ExpiresAtMs > 0 && nowMs > route.ExpiresAtMs) {
			_, _ = r.execRESP(ctx, "SREM", ownerKey, rid)
			continue
		}
		if route.OrgID == orgID && route.UserID == userID {
			out = append(out, route)
		}
	}
	return out, nil
}

// Allocate or record the event sequence and append in one Redis operation.
const appendEventScript = `
local seq = tonumber(ARGV[2])
if not seq or seq <= 0 then
  seq = redis.call('INCR', KEYS[1])
else
  local cur = tonumber(redis.call('GET', KEYS[1]) or '0')
  if seq > cur then redis.call('SET', KEYS[1], tostring(seq)) end
end
redis.call('XADD', KEYS[2], 'MAXLEN', '~', '4096', tostring(seq) .. '-0', 'e', ARGV[1])
return seq`

func (r *Backend) Publish(ctx context.Context, evt clibridge.AgentEvent) error {
	if evt.CreatedAtMs == 0 {
		evt.CreatedAtMs = time.Now().UnixMilli()
	}
	eventJSON, err := json.Marshal(evt)
	if err != nil {
		return err
	}
	value, err := r.execRESP(ctx, "EVAL", appendEventScript, "2", r.key("seq", evt.SessionID), r.key("events", evt.SessionID), string(eventJSON), strconv.FormatUint(evt.Seq, 10))
	if err != nil {
		return err
	}
	seq, ok := value.(int64)
	if !ok || seq <= 0 {
		return errors.New("invalid Redis event sequence")
	}
	return nil
}

func (r *Backend) LatestSequence(ctx context.Context, sessionID string) (uint64, error) {
	value, err := r.execRESP(ctx, "GET", r.key("seq", sessionID))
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

func (r *Backend) ReplaySince(ctx context.Context, sessionID string, afterSeq uint64) ([]clibridge.AgentEvent, error) {
	startID := fmt.Sprintf("(%d-0", afterSeq)
	val, err := r.execRESP(ctx, "XRANGE", r.key("events", sessionID), startID, "+")
	if err != nil {
		return nil, err
	}
	return decodeStreamEntries(val, afterSeq), nil
}

func decodeStreamEntries(val any, afterSeq uint64) []clibridge.AgentEvent {
	entries, ok := val.([]any)
	if !ok {
		return nil
	}
	var out []clibridge.AgentEvent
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
				var evt clibridge.AgentEvent
				if json.Unmarshal([]byte(v), &evt) == nil {
					evt.Seq = seq
					out = append(out, evt)
				}
			}
		}
	}
	return out
}

func (r *Backend) Subscribe(sessionID string) (<-chan clibridge.AgentEvent, func()) {
	ctx, cancel := context.WithCancel(context.Background())
	initialCtx, initialCancel := context.WithTimeout(ctx, 3*time.Second)
	cursor, _ := r.LatestSequence(initialCtx, sessionID)
	initialCancel()
	out := make(chan clibridge.AgentEvent, 512)
	done := make(chan struct{})
	go func() {
		defer close(done)
		defer close(out)
		for {
			value, err := r.execRESP(ctx, "XREAD", "COUNT", "256", "BLOCK", "1000", "STREAMS", r.key("events", sessionID), fmt.Sprintf("%d-0", cursor))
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

func (r *Backend) dialRESP(ctx context.Context) (*pooledRedisConn, error) {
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
	if r.db > 0 {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		if err := writeRESPArray(conn, []string{"SELECT", strconv.Itoa(r.db)}); err != nil {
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

func (r *Backend) execRESP(ctx context.Context, args ...string) (any, error) {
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
