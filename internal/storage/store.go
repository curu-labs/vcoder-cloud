// Package sqlstore implements session.Store over any database/sql connection
// pool (PostgreSQL or SQLite dialect) without importing third-party SQL drivers.
// Use session/postgres or session/sqlite for driver-wired convenience openers,
// or pass an externally managed *sql.DB directly to New.
package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/agent-core/cluster"
	"github.com/curu-labs/agent-core/protocol"
	"github.com/curu-labs/agent-core/queue"
	"github.com/curu-labs/agent-core/session"
	"github.com/curu-labs/agent-core/tenant"
	"github.com/google/uuid"
)

type Dialect string

const (
	DialectSQLite   Dialect = "sqlite"
	DialectPostgres Dialect = "postgres"
)

// Options customizes table namespacing and presentation defaults for a SQL Store.
type Options struct {
	// TablePrefix namespaces all tables and indexes managed by Store (for example,
	// "vbot_" or "vcoder_") so independent products can isolate storage cleanly.
	// When non-empty, must consist of ASCII letters, digits, and underscores, starting
	// with a letter.
	TablePrefix string
	// UntitledTitle is the fallback SessionSummary.Title when a session has no user
	// message yet. Empty by default so UI consumers can localize untitled sessions.
	UntitledTitle string
}

var sqlstoreTables = map[string]bool{
	"sessions":           true,
	"entries":            true,
	"session_rules":      true,
	"turn_checkpoints":   true,
	"pending_messages":   true,
	"turn_cancellations": true,
	"events":             true,
	"session_waits":      true,
}

var sqlstoreIndexes = map[string]bool{
	"idx_sessions_tenant":        true,
	"idx_entries_session":        true,
	"idx_checkpoints_session":    true,
	"idx_pending_session":        true,
	"idx_session_waits_event":    true,
	"idx_session_waits_deadline": true,
	"idx_session_waits_session":  true,
}

func validateTablePrefix(p string) error {
	if p == "" {
		return nil
	}
	for i := 0; i < len(p); i++ {
		c := p[i]
		isAlpha := (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')
		isDigit := c >= '0' && c <= '9'
		if i == 0 && !isAlpha {
			return fmt.Errorf("sqlstore: invalid TablePrefix %q (must start with ASCII letter)", p)
		}
		if !isAlpha && !isDigit && c != '_' {
			return fmt.Errorf("sqlstore: invalid TablePrefix %q (only ASCII letters, digits, and '_' allowed)", p)
		}
	}
	return nil
}

// Store persists sessions, transcript chains, checkpoints, waits, and milestone
// events in PostgreSQL or SQLite, optionally paired with a hot cluster.EventBus.
type Store struct {
	db            *sql.DB
	postgres      bool
	tablePrefix   string
	untitledTitle string
	hotBus        cluster.EventBus
	instanceID    string

	subsMu sync.RWMutex
	subs   map[string]map[uint64]chan protocol.SessionEventParams
	subSeq uint64
}

// New wraps an open *sql.DB in a Store and ensures the schema is initialized.
func New(db *sql.DB, dialect Dialect, hotBus cluster.EventBus) (*Store, error) {
	return NewWithOptions(db, dialect, hotBus, Options{})
}

// NewWithOptions wraps an open *sql.DB in a Store with custom table prefixing or options.
func NewWithOptions(db *sql.DB, dialect Dialect, hotBus cluster.EventBus, opts Options) (*Store, error) {
	if db == nil {
		return nil, errors.New("sqlstore: nil *sql.DB")
	}
	tablePrefix := strings.TrimSpace(opts.TablePrefix)
	if err := validateTablePrefix(tablePrefix); err != nil {
		return nil, err
	}
	isPG := dialect == DialectPostgres
	prefix := "local_"
	if isPG {
		prefix = "pod_"
	}
	s := &Store{
		db:            db,
		postgres:      isPG,
		tablePrefix:   tablePrefix,
		untitledTitle: opts.UntitledTitle,
		hotBus:        hotBus,
		instanceID:    prefix + strings.ReplaceAll(uuid.NewString()[:12], "-", ""),
		subs:          make(map[string]map[uint64]chan protocol.SessionEventParams),
	}
	if err := s.initSchema(); err != nil {
		return nil, err
	}
	return s, nil
}

func (s *Store) Close() error {
	return s.db.Close()
}

func (s *Store) Database() (*sql.DB, bool) {
	if s == nil {
		return nil, false
	}
	return s.db, s.postgres
}

func isSQLIdentChar(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') || (c >= '0' && c <= '9') || c == '_'
}

func (s *Store) rebind(query string) string {
	if s.tablePrefix == "" && !s.postgres {
		return query
	}
	var out strings.Builder
	out.Grow(len(query) + 32)
	idx := 1
	inQuote := false
	for i := 0; i < len(query); {
		ch := query[i]
		if ch == '\'' {
			out.WriteByte(ch)
			if inQuote && i+1 < len(query) && query[i+1] == '\'' {
				out.WriteByte('\'')
				i += 2
				continue
			}
			inQuote = !inQuote
			i++
			continue
		}
		if !inQuote {
			if s.postgres && ch == '?' {
				out.WriteByte('$')
				out.WriteString(strconv.Itoa(idx))
				idx++
				i++
				continue
			}
			if s.tablePrefix != "" && isSQLIdentChar(ch) {
				j := i + 1
				for j < len(query) && isSQLIdentChar(query[j]) {
					j++
				}
				ident := query[i:j]
				if sqlstoreTables[ident] {
					out.WriteString(s.tablePrefix)
					out.WriteString(ident)
				} else if sqlstoreIndexes[ident] {
					out.WriteString("idx_")
					out.WriteString(s.tablePrefix)
					out.WriteString(ident[4:])
				} else {
					out.WriteString(ident)
				}
				i = j
				continue
			}
		}
		out.WriteByte(ch)
		i++
	}
	return out.String()
}

func (s *Store) initSchema() error {
	autoIncCol := "seq_order INTEGER PRIMARY KEY AUTOINCREMENT"
	if s.postgres {
		autoIncCol = "seq_order BIGSERIAL PRIMARY KEY"
	}
	var stmts []string
	if !s.postgres {
		stmts = append(stmts, `PRAGMA journal_mode=WAL;`)
	}
	stmts = append(stmts,
		`CREATE TABLE IF NOT EXISTS sessions (
			session_id TEXT PRIMARY KEY,
			org_id TEXT NOT NULL DEFAULT 'org_default',
			user_id TEXT NOT NULL DEFAULT 'user_default',
			runner_id TEXT NOT NULL,
			model TEXT NOT NULL,
			permission_mode TEXT NOT NULL,
			system_prompt TEXT NOT NULL,
			is_sidechain INTEGER NOT NULL DEFAULT 0,
			todos_json TEXT NOT NULL DEFAULT '[]',
			active_leaf_id TEXT NOT NULL DEFAULT '',
			active_turn_id TEXT NOT NULL DEFAULT '',
			turn_status TEXT NOT NULL DEFAULT 'idle',
			turn_lease_until_ms BIGINT NOT NULL DEFAULT 0,
			turn_owner TEXT NOT NULL DEFAULT '',
			next_seq BIGINT NOT NULL DEFAULT 1,
			created_at_ms BIGINT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_sessions_tenant ON sessions(org_id, user_id, created_at_ms);`,
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS entries (
			%s,
			id TEXT NOT NULL UNIQUE,
			session_id TEXT NOT NULL,
			turn_id TEXT NOT NULL DEFAULT '',
			event_seq BIGINT NOT NULL DEFAULT 0,
			parent_id TEXT NOT NULL DEFAULT '',
			role TEXT NOT NULL,
			subtype TEXT NOT NULL DEFAULT '',
			blocks_json TEXT NOT NULL,
			streamed_thinking_json TEXT NOT NULL DEFAULT '',
			preserved_json TEXT NOT NULL DEFAULT '',
			created_at_ms BIGINT NOT NULL
		);`, autoIncCol),
		`CREATE INDEX IF NOT EXISTS idx_entries_session ON entries(session_id, seq_order);`,
		`CREATE TABLE IF NOT EXISTS session_rules (
			session_id TEXT NOT NULL,
			rule_key TEXT NOT NULL,
			created_at_ms BIGINT NOT NULL,
			PRIMARY KEY (session_id, rule_key)
		);`,
		`CREATE TABLE IF NOT EXISTS turn_checkpoints (
			gate_id TEXT PRIMARY KEY,
			gate_kind TEXT NOT NULL,
			session_id TEXT NOT NULL,
			org_id TEXT NOT NULL,
			user_id TEXT NOT NULL,
			turn_id TEXT NOT NULL,
			iteration INTEGER NOT NULL,
			rule_key TEXT NOT NULL DEFAULT '',
			payload_json TEXT NOT NULL,
			created_at_ms BIGINT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_checkpoints_session ON turn_checkpoints(session_id);`,
		fmt.Sprintf(`CREATE TABLE IF NOT EXISTS pending_messages (%s, message_id TEXT NOT NULL UNIQUE, session_id TEXT NOT NULL, prompt TEXT NOT NULL, priority TEXT NOT NULL);`, autoIncCol),
		`CREATE INDEX IF NOT EXISTS idx_pending_session ON pending_messages(session_id, seq_order);`,
		`CREATE TABLE IF NOT EXISTS turn_cancellations (session_id TEXT NOT NULL, turn_id TEXT NOT NULL, PRIMARY KEY(session_id, turn_id));`,
		`CREATE TABLE IF NOT EXISTS events (
			session_id TEXT NOT NULL,
			seq BIGINT NOT NULL,
			turn_id TEXT NOT NULL,
			timestamp_ms BIGINT NOT NULL,
			kind TEXT NOT NULL,
			payload_json TEXT NOT NULL,
			PRIMARY KEY (session_id, seq)
		);`,
	)
	stmts = append(stmts, waitsSchema()...)
	for _, q := range stmts {
		if _, err := s.db.Exec(s.rebind(q)); err != nil {
			return fmt.Errorf("init schema: %w", err)
		}
	}
	_, _ = s.db.Exec(s.rebind(`ALTER TABLE entries ADD COLUMN streamed_thinking_json TEXT NOT NULL DEFAULT ''`))
	_, _ = s.db.Exec(s.rebind(`ALTER TABLE entries ADD COLUMN turn_id TEXT NOT NULL DEFAULT ''`))
	_, _ = s.db.Exec(s.rebind(`ALTER TABLE entries ADD COLUMN event_seq BIGINT NOT NULL DEFAULT 0`))
	_, _ = s.db.Exec(s.rebind(`ALTER TABLE sessions ADD COLUMN turn_lease_until_ms BIGINT NOT NULL DEFAULT 0`))
	_, _ = s.db.Exec(s.rebind(`ALTER TABLE sessions ADD COLUMN turn_owner TEXT NOT NULL DEFAULT ''`))
	return nil
}

func (s *Store) CreateSession(ctx context.Context, meta session.SessionMeta) (session.SessionMeta, error) {
	caller := tenant.FromContext(ctx)
	if meta.OrgID == "" {
		meta.OrgID = caller.OrgID
	}
	if meta.UserID == "" {
		meta.UserID = caller.UserID
	}
	if meta.SessionID == "" {
		meta.SessionID = "sess_" + uuid.NewString()
	}
	if meta.PermissionMode == "" {
		meta.PermissionMode = protocol.PermissionModeDefault
	}
	if meta.TurnStatus == "" {
		meta.TurnStatus = session.TurnIdle
	}
	if meta.CreatedAtMs == 0 {
		meta.CreatedAtMs = time.Now().UnixMilli()
	}
	side := 0
	if meta.IsSidechain {
		side = 1
	}
	_, err := s.db.ExecContext(ctx, s.rebind(`
		INSERT INTO sessions (session_id, org_id, user_id, runner_id, model, permission_mode, system_prompt, is_sidechain, active_leaf_id, active_turn_id, turn_status, next_seq, created_at_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?)
	`), meta.SessionID, meta.OrgID, meta.UserID, meta.RunnerID, meta.Model, string(meta.PermissionMode), meta.SystemPrompt, side, meta.ActiveLeafID, meta.ActiveTurnID, string(meta.TurnStatus), meta.CreatedAtMs)
	return meta, err
}

func (s *Store) GetSession(ctx context.Context, sessionID string) (session.SessionMeta, error) {
	var m session.SessionMeta
	var permMode, turnSt string
	var side int
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT session_id, org_id, user_id, runner_id, model, permission_mode, system_prompt, is_sidechain, active_leaf_id, active_turn_id, turn_status, created_at_ms
		FROM sessions WHERE session_id = ?
	`), sessionID).Scan(&m.SessionID, &m.OrgID, &m.UserID, &m.RunnerID, &m.Model, &permMode, &m.SystemPrompt, &side, &m.ActiveLeafID, &m.ActiveTurnID, &turnSt, &m.CreatedAtMs)
	if errors.Is(err, sql.ErrNoRows) {
		return session.SessionMeta{}, session.ErrSessionNotFound
	}
	m.PermissionMode = protocol.PermissionMode(permMode)
	m.TurnStatus = session.TurnStatus(turnSt)
	m.IsSidechain = side != 0
	return m, err
}

func (s *Store) GetSessionAuthorized(ctx context.Context, p tenant.Principal, sessionID string) (session.SessionMeta, error) {
	m, err := s.GetSession(ctx, sessionID)
	if err != nil {
		return session.SessionMeta{}, err
	}
	if m.OrgID != p.OrgID || m.UserID != p.UserID {
		return session.SessionMeta{}, tenant.ErrForbidden
	}
	return m, nil
}

func (s *Store) UpdatePermissionMode(ctx context.Context, sessionID string, mode protocol.PermissionMode) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`UPDATE sessions SET permission_mode = ? WHERE session_id = ?`), string(mode), sessionID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return session.ErrSessionNotFound
	}
	return nil
}

func (s *Store) UpdateModel(ctx context.Context, sessionID, model string) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`UPDATE sessions SET model = ? WHERE session_id = ?`), model, sessionID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return session.ErrSessionNotFound
	}
	return nil
}

func (s *Store) UpdateRunnerID(ctx context.Context, sessionID, runnerID string) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`UPDATE sessions SET runner_id = ? WHERE session_id = ?`), runnerID, sessionID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return session.ErrSessionNotFound
	}
	return nil
}

func (s *Store) ListSessions(ctx context.Context, p tenant.Principal, limit int) ([]session.SessionSummary, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT session_id, runner_id, model, permission_mode, turn_status, created_at_ms
		FROM sessions
		WHERE org_id = ? AND user_id = ? AND is_sidechain = 0
		ORDER BY created_at_ms DESC
		LIMIT ?
	`), p.OrgID, p.UserID, limit)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var rawList []session.SessionSummary
	for rows.Next() {
		var item session.SessionSummary
		var permMode, turnSt string
		if err := rows.Scan(&item.SessionID, &item.RunnerID, &item.Model, &permMode, &turnSt, &item.CreatedAtMs); err != nil {
			return nil, err
		}
		item.PermissionMode = protocol.PermissionMode(permMode)
		item.TurnStatus = session.TurnStatus(turnSt)
		item.UpdatedAtMs = item.CreatedAtMs
		item.Title = s.untitledTitle
		rawList = append(rawList, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(rawList) == 0 {
		return rawList, nil
	}

	idxByID := make(map[string]int, len(rawList))
	args := make([]any, len(rawList))
	holders := make([]string, len(rawList))
	for i := range rawList {
		idxByID[rawList[i].SessionID] = i
		args[i] = rawList[i].SessionID
		holders[i] = "?"
	}
	inClause := strings.Join(holders, ", ")

	if maxRows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT session_id, MAX(created_at_ms)
		FROM entries
		WHERE session_id IN (`+inClause+`)
		GROUP BY session_id
	`), args...); err == nil {
		defer maxRows.Close()
		for maxRows.Next() {
			var sid string
			var lastAt sql.NullInt64
			if maxRows.Scan(&sid, &lastAt) == nil && lastAt.Valid {
				if idx, ok := idxByID[sid]; ok && lastAt.Int64 > rawList[idx].UpdatedAtMs {
					rawList[idx].UpdatedAtMs = lastAt.Int64
				}
			}
		}
	}

	if titleRows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT session_id, blocks_json
		FROM entries
		WHERE seq_order IN (
			SELECT MIN(seq_order)
			FROM entries
			WHERE session_id IN (`+inClause+`) AND role = 'user' AND subtype = ''
			GROUP BY session_id
		)
	`), args...); err == nil {
		defer titleRows.Close()
		for titleRows.Next() {
			var sid, blocksStr string
			if titleRows.Scan(&sid, &blocksStr) != nil || blocksStr == "" {
				continue
			}
			idx, ok := idxByID[sid]
			if !ok {
				continue
			}
			var blocks []session.ContentBlock
			if json.Unmarshal([]byte(blocksStr), &blocks) == nil {
				for _, b := range blocks {
					if b.Type == "text" && strings.TrimSpace(b.Text) != "" {
						title := strings.TrimSpace(b.Text)
						if nl := strings.IndexByte(title, '\n'); nl > 0 {
							title = strings.TrimSpace(title[:nl])
						}
						if r := []rune(title); len(r) > 56 {
							title = string(r[:56]) + "..."
						}
						rawList[idx].Title = title
						break
					}
				}
			}
		}
	}
	return rawList, nil
}

func (s *Store) DeleteSession(ctx context.Context, p tenant.Principal, sessionID string) error {
	if _, err := s.GetSessionAuthorized(ctx, p, sessionID); err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	_, _ = tx.ExecContext(ctx, s.rebind(`DELETE FROM entries WHERE session_id = ?`), sessionID)
	_, _ = tx.ExecContext(ctx, s.rebind(`DELETE FROM events WHERE session_id = ?`), sessionID)
	_, _ = tx.ExecContext(ctx, s.rebind(`DELETE FROM turn_checkpoints WHERE session_id = ?`), sessionID)
	_, _ = tx.ExecContext(ctx, s.rebind(`DELETE FROM session_rules WHERE session_id = ?`), sessionID)
	_, _ = tx.ExecContext(ctx, s.rebind(`DELETE FROM pending_messages WHERE session_id = ?`), sessionID)
	_, _ = tx.ExecContext(ctx, s.rebind(`DELETE FROM turn_cancellations WHERE session_id = ?`), sessionID)
	_, _ = tx.ExecContext(ctx, s.rebind(`DELETE FROM session_waits WHERE session_id = ?`), sessionID)
	if _, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM sessions WHERE session_id = ?`), sessionID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) UpdateTurnState(ctx context.Context, sessionID, turnID string, status session.TurnStatus) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE sessions SET active_turn_id = ?, turn_status = ? WHERE session_id = ?
	`), turnID, string(status), sessionID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return session.ErrSessionNotFound
	}
	return nil
}

func (s *Store) SetTodos(ctx context.Context, sessionID string, todos []session.TodoItem) error {
	raw, err := json.Marshal(todos)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, s.rebind(`UPDATE sessions SET todos_json = ? WHERE session_id = ?`), string(raw), sessionID)
	return err
}

func (s *Store) GetTodos(ctx context.Context, sessionID string) ([]session.TodoItem, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, s.rebind(`SELECT todos_json FROM sessions WHERE session_id = ?`), sessionID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, session.ErrSessionNotFound
	}
	if err != nil || raw == "" {
		return nil, err
	}
	var out []session.TodoItem
	_ = json.Unmarshal([]byte(raw), &out)
	return out, nil
}

func (s *Store) SaveSessionRule(ctx context.Context, sessionID, ruleKey string) error {
	if sessionID == "" || ruleKey == "" {
		return nil
	}
	q := `INSERT OR IGNORE INTO session_rules (session_id, rule_key, created_at_ms) VALUES (?, ?, ?)`
	if s.postgres {
		q = `INSERT INTO session_rules (session_id, rule_key, created_at_ms) VALUES (?, ?, ?) ON CONFLICT DO NOTHING`
	}
	_, err := s.db.ExecContext(ctx, s.rebind(q), sessionID, ruleKey, time.Now().UnixMilli())
	return err
}

func (s *Store) HasSessionRule(ctx context.Context, sessionID, ruleKey string) (bool, error) {
	if sessionID == "" || ruleKey == "" {
		return false, nil
	}
	var dummy int
	err := s.db.QueryRowContext(ctx, s.rebind(`SELECT 1 FROM session_rules WHERE session_id = ? AND rule_key = ?`), sessionID, ruleKey).Scan(&dummy)
	if errors.Is(err, sql.ErrNoRows) {
		return false, nil
	}
	return err == nil, err
}

func (s *Store) SaveCheckpoint(ctx context.Context, cp session.TurnCheckpoint) error {
	if cp.CreatedAtMs == 0 {
		cp.CreatedAtMs = time.Now().UnixMilli()
	}
	raw, err := json.Marshal(cp)
	if err != nil {
		return err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	active, status, err := s.lockTurn(ctx, tx, cp.SessionID)
	if err != nil {
		return err
	}
	if active != cp.TurnID || status != session.TurnRunning {
		return session.ErrTurnNotActive
	}
	var cancelled bool
	if err = tx.QueryRowContext(ctx, s.rebind(`SELECT EXISTS(SELECT 1 FROM turn_cancellations WHERE session_id = ? AND turn_id = ?)`), cp.SessionID, cp.TurnID).Scan(&cancelled); err != nil {
		return err
	}
	if cancelled {
		return context.Canceled
	}
	_, err = tx.ExecContext(ctx, s.rebind(`INSERT INTO turn_checkpoints (gate_id, gate_kind, session_id, org_id, user_id, turn_id, iteration, rule_key, payload_json, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`), cp.GateID, cp.GateKind, cp.SessionID, cp.OrgID, cp.UserID, cp.TurnID, cp.Iteration, cp.RuleKey, string(raw), cp.CreatedAtMs)
	if err != nil {
		return err
	}
	next := session.TurnAwaitingApproval
	if cp.GateKind == "question" {
		next = session.TurnAwaitingQuestion
	}
	if _, err = tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET turn_status = ?, turn_lease_until_ms = 0, turn_owner = '' WHERE session_id = ? AND active_turn_id = ?`), string(next), cp.SessionID, cp.TurnID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) ClaimCheckpoint(ctx context.Context, gateID string) (session.TurnCheckpoint, error) {
	cp, err := s.Checkpoint(ctx, gateID)
	if err != nil {
		return session.TurnCheckpoint{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return session.TurnCheckpoint{}, err
	}
	defer tx.Rollback()
	active, status, err := s.lockTurn(ctx, tx, cp.SessionID)
	if err != nil {
		return session.TurnCheckpoint{}, err
	}
	if active != cp.TurnID || (status != session.TurnAwaitingApproval && status != session.TurnAwaitingQuestion) {
		return session.TurnCheckpoint{}, session.ErrTurnNotActive
	}
	res, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM turn_checkpoints WHERE gate_id = ? AND session_id = ? AND turn_id = ?`), gateID, cp.SessionID, cp.TurnID)
	if err != nil {
		return session.TurnCheckpoint{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return session.TurnCheckpoint{}, session.ErrCheckpointNotFound
	}
	leaseUntil := time.Now().UnixMilli() + session.DefaultTurnLeaseMs
	if _, err = tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET turn_status = 'running', turn_lease_until_ms = ?, turn_owner = ? WHERE session_id = ? AND active_turn_id = ?`), leaseUntil, s.instanceID, cp.SessionID, cp.TurnID); err != nil {
		return session.TurnCheckpoint{}, err
	}
	return cp, tx.Commit()
}

func (s *Store) ExpireStaleCheckpoints(ctx context.Context, cutoffMs int64) (int, error) {
	reaped, err := s.ExpireStaleCheckpointsDetailed(ctx, cutoffMs)
	return len(reaped), err
}

func (s *Store) ExpireStaleCheckpointsDetailed(ctx context.Context, cutoffMs int64) ([]session.ReapedTurn, error) {
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT gate_id, gate_kind, session_id, org_id, user_id, turn_id FROM turn_checkpoints WHERE created_at_ms <= ? ORDER BY created_at_ms ASC LIMIT 100`),
		cutoffMs,
	)
	if err != nil {
		return nil, err
	}
	type staleItem struct {
		gateID    string
		gateKind  string
		sessionID string
		orgID     string
		userID    string
		turnID    string
	}
	var list []staleItem
	for rows.Next() {
		var it staleItem
		if err := rows.Scan(&it.gateID, &it.gateKind, &it.sessionID, &it.orgID, &it.userID, &it.turnID); err == nil {
			list = append(list, it)
		}
	}
	rows.Close()
	if len(list) == 0 {
		return nil, nil
	}

	var reaped []session.ReapedTurn
	for _, it := range list {
		tx, terr := s.db.BeginTx(ctx, nil)
		if terr != nil {
			continue
		}
		_, _, lerr := s.lockTurn(ctx, tx, it.sessionID)
		if lerr != nil {
			_ = tx.Rollback()
			continue
		}
		res, derr := tx.ExecContext(ctx, s.rebind(`DELETE FROM turn_checkpoints WHERE gate_id = ?`), it.gateID)
		if derr != nil {
			_ = tx.Rollback()
			continue
		}
		if n, _ := res.RowsAffected(); n == 1 {
			reason := "pending checkpoint expired after 24h timeout"
			s.repairDanglingToolUsesTx(ctx, tx, it.sessionID, it.turnID, "[Tool execution interrupted: "+reason+"]")
			_, _ = tx.ExecContext(
				ctx,
				s.rebind(`UPDATE sessions SET turn_status = 'failed', turn_lease_until_ms = 0, turn_owner = '' WHERE session_id = ? AND active_turn_id = ? AND turn_status IN ('awaiting_approval', 'awaiting_question')`),
				it.sessionID, it.turnID,
			)
			if tx.Commit() == nil {
				reaped = append(reaped, session.ReapedTurn{
					SessionID:   it.sessionID,
					OrgID:       it.orgID,
					UserID:      it.userID,
					TurnID:      it.turnID,
					GateID:      it.gateID,
					GateKind:    it.gateKind,
					FinalStatus: session.TurnFailed,
					Reason:      reason,
				})
			}
		} else {
			_ = tx.Rollback()
		}
	}
	return reaped, nil
}

func (s *Store) AppendEntry(ctx context.Context, entry session.Entry) (session.Entry, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return session.Entry{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var currentLeaf string
	if err := tx.QueryRowContext(ctx, s.rebind(`SELECT active_leaf_id FROM sessions WHERE session_id = ?`), entry.SessionID).Scan(&currentLeaf); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return session.Entry{}, session.ErrSessionNotFound
		}
		return session.Entry{}, err
	}

	if entry.ID == "" {
		entry.ID = "msg_" + uuid.NewString()
	}
	if entry.ParentID == "" && entry.Subtype != "compact_boundary" {
		entry.ParentID = currentLeaf
	}
	if entry.CreatedAtMs == 0 {
		entry.CreatedAtMs = time.Now().UnixMilli()
	}

	blocksRaw, err := json.Marshal(entry.Blocks)
	if err != nil {
		return session.Entry{}, err
	}
	var thinkingRaw string
	if len(entry.StreamedThinking) > 0 {
		tb, err := json.Marshal(entry.StreamedThinking)
		if err != nil {
			return session.Entry{}, err
		}
		thinkingRaw = string(tb)
	}
	var preservedRaw string
	if entry.PreservedSegment != nil {
		b, err := json.Marshal(entry.PreservedSegment)
		if err != nil {
			return session.Entry{}, err
		}
		preservedRaw = string(b)
	}

	if _, err := tx.ExecContext(ctx, s.rebind(`
		INSERT INTO entries (id, session_id, turn_id, event_seq, parent_id, role, subtype, blocks_json, streamed_thinking_json, preserved_json, created_at_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`), entry.ID, entry.SessionID, entry.TurnID, int64(entry.EventSeq), entry.ParentID, string(entry.Role), entry.Subtype, string(blocksRaw), thinkingRaw, preservedRaw, entry.CreatedAtMs); err != nil {
		return session.Entry{}, err
	}

	if _, err := tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET active_leaf_id = ? WHERE session_id = ?`), entry.ID, entry.SessionID); err != nil {
		return session.Entry{}, err
	}

	if err := tx.Commit(); err != nil {
		return session.Entry{}, err
	}
	return entry, nil
}

type sqlQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (s *Store) loadAllSessionEntriesWith(ctx context.Context, q sqlQueryer, sessionID string) ([]session.Entry, error) {
	rows, err := q.QueryContext(ctx, s.rebind(`
		SELECT id, session_id, turn_id, event_seq, parent_id, role, subtype, blocks_json, streamed_thinking_json, preserved_json, created_at_ms
		FROM entries WHERE session_id = ? ORDER BY seq_order ASC
	`), sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []session.Entry
	for rows.Next() {
		var e session.Entry
		var eventSeq int64
		var roleStr, blocksRaw, thinkingRaw, preservedRaw string
		if err := rows.Scan(&e.ID, &e.SessionID, &e.TurnID, &eventSeq, &e.ParentID, &roleStr, &e.Subtype, &blocksRaw, &thinkingRaw, &preservedRaw, &e.CreatedAtMs); err != nil {
			return nil, err
		}
		if eventSeq > 0 {
			e.EventSeq = uint64(eventSeq)
		}
		e.Role = session.Role(roleStr)
		if err := json.Unmarshal([]byte(blocksRaw), &e.Blocks); err != nil {
			return nil, err
		}
		if thinkingRaw != "" {
			_ = json.Unmarshal([]byte(thinkingRaw), &e.StreamedThinking)
		}
		if preservedRaw != "" {
			var seg session.PreservedSegment
			if err := json.Unmarshal([]byte(preservedRaw), &seg); err == nil {
				e.PreservedSegment = &seg
			}
		}
		list = append(list, e)
	}
	return list, rows.Err()
}

func (s *Store) loadAllSessionEntries(ctx context.Context, sessionID string) ([]session.Entry, error) {
	return s.loadAllSessionEntriesWith(ctx, s.db, sessionID)
}

func (s *Store) ProjectActiveChain(ctx context.Context, sessionID string) ([]session.Entry, error) {
	meta, err := s.GetSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if meta.ActiveLeafID == "" {
		return nil, nil
	}
	entries, err := s.loadAllSessionEntries(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	return session.ProjectChainFromEntries(entries, meta.ActiveLeafID), nil
}

func (s *Store) ReadHistorySnapshot(ctx context.Context, caller tenant.Principal, sessionID string) (session.ConsistentHistorySnapshot, error) {
	var preTxHotSeq uint64
	if s.hotBus != nil {
		preTxHotSeq, _ = s.hotBus.LatestSequence(ctx, sessionID)
	}

	var txOpts *sql.TxOptions
	if s.postgres {
		txOpts = &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true}
	}
	tx, err := s.db.BeginTx(ctx, txOpts)
	if err != nil {
		return session.ConsistentHistorySnapshot{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var meta session.SessionMeta
	var permMode, turnSt, todosRaw string
	var side int
	err = tx.QueryRowContext(ctx, s.rebind(`
		SELECT session_id, org_id, user_id, runner_id, model, permission_mode, system_prompt, is_sidechain, todos_json, active_leaf_id, active_turn_id, turn_status, created_at_ms
		FROM sessions WHERE session_id = ?
	`), sessionID).Scan(
		&meta.SessionID,
		&meta.OrgID,
		&meta.UserID,
		&meta.RunnerID,
		&meta.Model,
		&permMode,
		&meta.SystemPrompt,
		&side,
		&todosRaw,
		&meta.ActiveLeafID,
		&meta.ActiveTurnID,
		&turnSt,
		&meta.CreatedAtMs,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return session.ConsistentHistorySnapshot{}, session.ErrSessionNotFound
	}
	if err != nil {
		return session.ConsistentHistorySnapshot{}, err
	}
	if meta.OrgID != caller.OrgID || meta.UserID != caller.UserID {
		return session.ConsistentHistorySnapshot{}, tenant.ErrForbidden
	}
	meta.PermissionMode = protocol.PermissionMode(permMode)
	meta.TurnStatus = session.TurnStatus(turnSt)
	meta.IsSidechain = side != 0

	var todos []session.TodoItem
	if todosRaw != "" {
		_ = json.Unmarshal([]byte(todosRaw), &todos)
	}

	var entries []session.Entry
	if meta.ActiveLeafID != "" {
		allEntries, eErr := s.loadAllSessionEntriesWith(ctx, tx, sessionID)
		if eErr != nil {
			return session.ConsistentHistorySnapshot{}, eErr
		}
		entries = session.ProjectChainFromEntries(allEntries, meta.ActiveLeafID)
	}

	var entryMaxSeq uint64
	for _, e := range entries {
		if e.EventSeq > entryMaxSeq {
			entryMaxSeq = e.EventSeq
		}
	}

	var activeCP *session.TurnCheckpoint
	if meta.ActiveTurnID != "" && (meta.TurnStatus == session.TurnAwaitingApproval || meta.TurnStatus == session.TurnAwaitingQuestion) {
		var cpRaw string
		cpErr := tx.QueryRowContext(
			ctx,
			s.rebind(`SELECT payload_json FROM turn_checkpoints WHERE session_id = ? AND turn_id = ? ORDER BY created_at_ms DESC LIMIT 1`),
			sessionID,
			meta.ActiveTurnID,
		).Scan(&cpRaw)
		if cpErr == nil && cpRaw != "" {
			var parsed session.TurnCheckpoint
			if json.Unmarshal([]byte(cpRaw), &parsed) == nil {
				activeCP = &parsed
			}
		} else if cpErr != nil && !errors.Is(cpErr, sql.ErrNoRows) {
			return session.ConsistentHistorySnapshot{}, cpErr
		}
	}

	qRows, err := tx.QueryContext(
		ctx,
		s.rebind(`SELECT message_id, prompt, priority FROM pending_messages WHERE session_id = ? ORDER BY CASE priority WHEN 'now' THEN 0 WHEN 'later' THEN 2 ELSE 1 END, seq_order`),
		sessionID,
	)
	if err != nil {
		return session.ConsistentHistorySnapshot{}, err
	}
	var queueItems []queue.QueuedItem
	for qRows.Next() {
		var item queue.QueuedItem
		if err := qRows.Scan(&item.UUID, &item.Prompt, &item.Priority); err != nil {
			qRows.Close()
			return session.ConsistentHistorySnapshot{}, err
		}
		queueItems = append(queueItems, item)
	}
	if err := qRows.Err(); err != nil {
		qRows.Close()
		return session.ConsistentHistorySnapshot{}, err
	}
	qRows.Close()

	evRows, err := tx.QueryContext(
		ctx,
		s.rebind(`SELECT turn_id, seq, timestamp_ms, kind, payload_json FROM events WHERE session_id = ? ORDER BY seq ASC`),
		sessionID,
	)
	if err != nil {
		return session.ConsistentHistorySnapshot{}, err
	}
	var sqlEvents []protocol.SessionEventParams
	sqlMaxSeq := entryMaxSeq
	for evRows.Next() {
		var ev protocol.SessionEventParams
		var payloadStr string
		if err := evRows.Scan(&ev.TurnID, &ev.Seq, &ev.TimestampMs, &ev.Kind, &payloadStr); err != nil {
			evRows.Close()
			return session.ConsistentHistorySnapshot{}, err
		}
		ev.SessionID = sessionID
		ev.Payload = json.RawMessage(payloadStr)
		sqlEvents = append(sqlEvents, ev)
		if ev.Seq > sqlMaxSeq {
			sqlMaxSeq = ev.Seq
		}
	}
	if err := evRows.Err(); err != nil {
		evRows.Close()
		return session.ConsistentHistorySnapshot{}, err
	}
	evRows.Close()
	_ = tx.Rollback()

	upperSeq := sqlMaxSeq
	if preTxHotSeq > upperSeq {
		upperSeq = preTxHotSeq
	}

	lastSeq := sqlMaxSeq
	var inflightCandidates []protocol.SessionEventParams
	bySeq := make(map[uint64]protocol.SessionEventParams)
	for _, ev := range sqlEvents {
		if ev.Seq > entryMaxSeq && ev.Seq <= upperSeq {
			bySeq[ev.Seq] = ev
		}
	}
	if s.hotBus != nil && (meta.TurnStatus == session.TurnRunning || meta.TurnStatus == session.TurnAwaitingApproval || meta.TurnStatus == session.TurnAwaitingQuestion) {
		if hotEvents, hErr := s.hotBus.ReplaySince(ctx, sessionID, entryMaxSeq); hErr == nil {
			for _, ev := range hotEvents {
				if ev.Seq > entryMaxSeq && ev.Seq <= upperSeq {
					bySeq[ev.Seq] = ev
				}
			}
		}
	}
	if len(bySeq) > 0 {
		inflightCandidates = make([]protocol.SessionEventParams, 0, len(bySeq))
		for _, ev := range bySeq {
			inflightCandidates = append(inflightCandidates, ev)
			if ev.Seq > lastSeq {
				lastSeq = ev.Seq
			}
		}
		session.SortEventsBySeq(inflightCandidates)
	}

	return session.ConsistentHistorySnapshot{
		Meta:             meta,
		Entries:          entries,
		Todos:            todos,
		LastSeq:          lastSeq,
		ActiveCheckpoint: activeCP,
		Queue:            queueItems,
		MilestoneEvents:  sqlEvents,
		InflightEvents:   inflightCandidates,
	}, nil
}

func (s *Store) ForkSession(ctx context.Context, sourceSessionID, fromEntryID string) (session.SessionMeta, error) {
	src, err := s.GetSession(ctx, sourceSessionID)
	if err != nil {
		return session.SessionMeta{}, err
	}
	targetLeaf := fromEntryID
	if targetLeaf == "" {
		targetLeaf = src.ActiveLeafID
	}

	all, err := s.loadAllSessionEntries(ctx, sourceSessionID)
	if err != nil {
		return session.SessionMeta{}, err
	}
	byID := make(map[string]session.Entry, len(all))
	for _, e := range all {
		byID[e.ID] = e
	}
	if targetLeaf != "" {
		if _, ok := byID[targetLeaf]; !ok {
			return session.SessionMeta{}, session.ErrEntryNotFound
		}
	}

	var rev []session.Entry
	curr := targetLeaf
	seen := map[string]bool{}
	for curr != "" && !seen[curr] {
		seen[curr] = true
		e, ok := byID[curr]
		if !ok {
			break
		}
		rev = append(rev, e)
		if e.Subtype == "compact_boundary" && e.PreservedSegment != nil && e.PreservedSegment.TailID != "" {
			pCurr := e.PreservedSegment.TailID
			for pCurr != "" && !seen[pCurr] {
				seen[pCurr] = true
				pe, pOk := byID[pCurr]
				if !pOk {
					break
				}
				rev = append(rev, pe)
				if pCurr == e.PreservedSegment.HeadID {
					break
				}
				pCurr = pe.ParentID
			}
			break
		}
		curr = e.ParentID
	}

	newSession, err := s.CreateSession(ctx, session.SessionMeta{
		OrgID:          src.OrgID,
		UserID:         src.UserID,
		RunnerID:       src.RunnerID,
		Model:          src.Model,
		PermissionMode: src.PermissionMode,
		SystemPrompt:   src.SystemPrompt,
	})
	if err != nil {
		return session.SessionMeta{}, err
	}

	idRemap := make(map[string]string, len(rev))
	for i := len(rev) - 1; i >= 0; i-- {
		orig := rev[i]
		newID := "msg_" + uuid.NewString()
		idRemap[orig.ID] = newID
		var clonedSeg *session.PreservedSegment
		if orig.PreservedSegment != nil {
			clonedSeg = &session.PreservedSegment{
				HeadID:   idRemap[orig.PreservedSegment.HeadID],
				TailID:   idRemap[orig.PreservedSegment.TailID],
				AnchorID: idRemap[orig.PreservedSegment.AnchorID],
			}
		}
		cloned := session.Entry{
			ID:               newID,
			SessionID:        newSession.SessionID,
			TurnID:           orig.TurnID,
			ParentID:         idRemap[orig.ParentID],
			Role:             orig.Role,
			Subtype:          orig.Subtype,
			Blocks:           orig.Blocks,
			StreamedThinking: orig.StreamedThinking,
			PreservedSegment: clonedSeg,
		}
		if _, err := s.AppendEntry(ctx, cloned); err != nil {
			return session.SessionMeta{}, err
		}
	}
	return s.GetSession(ctx, newSession.SessionID)
}

func (s *Store) RewindSession(ctx context.Context, sessionID, toEntryID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	_, status, err := s.lockTurn(ctx, tx, sessionID)
	if err != nil {
		return err
	}
	if session.TurnBusy(status) {
		return session.ErrTurnNotActive
	}
	if toEntryID != "" {
		var exists int
		err := tx.QueryRowContext(ctx, s.rebind(`SELECT 1 FROM entries WHERE id = ? AND session_id = ?`), toEntryID, sessionID).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return session.ErrEntryNotFound
		}
		if err != nil {
			return err
		}
	}
	_, _ = tx.ExecContext(ctx, s.rebind(`DELETE FROM turn_checkpoints WHERE session_id = ?`), sessionID)
	_, _ = tx.ExecContext(ctx, s.rebind(`DELETE FROM pending_messages WHERE session_id = ?`), sessionID)
	if _, err := tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET active_leaf_id = ?, turn_status = 'idle', active_turn_id = '' WHERE session_id = ?`), toEntryID, sessionID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) CompactSession(ctx context.Context, sessionID, summaryText string, keepRecent int) (session.Entry, error) {
	chain, err := s.ProjectActiveChain(ctx, sessionID)
	if err != nil {
		return session.Entry{}, err
	}
	latestSeq, _ := s.LatestEventSeq(ctx, sessionID)
	var seg *session.PreservedSegment
	if keepRecent > 0 && len(chain) > keepRecent {
		slice := chain[len(chain)-keepRecent:]
		seg = &session.PreservedSegment{
			HeadID:   slice[0].ID,
			TailID:   slice[len(slice)-1].ID,
			AnchorID: slice[0].ParentID,
		}
	}
	boundary := session.Entry{
		SessionID:        sessionID,
		EventSeq:         latestSeq,
		ParentID:         "",
		Role:             session.RoleUser,
		Subtype:          "compact_boundary",
		Blocks:           []session.ContentBlock{{Type: "text", Text: summaryText}},
		PreservedSegment: seg,
	}
	return s.AppendEntry(ctx, boundary)
}

func (s *Store) AppendEvent(ctx context.Context, sessionID, turnID, kind string, payload any) (protocol.SessionEventParams, error) {
	if s.hotBus != nil {
		if adv, ok := s.hotBus.(cluster.SequenceAdvancer); ok {
			var sqlMax uint64
			if err := s.db.QueryRowContext(ctx, s.rebind(`SELECT COALESCE(MAX(seq), 0) FROM events WHERE session_id = ?`), sessionID).Scan(&sqlMax); err == nil && sqlMax > 0 {
				adv.EnsureMinSequence(sessionID, sqlMax)
			}
		}
		evt, err := s.hotBus.Publish(ctx, sessionID, turnID, kind, payload)
		if err != nil {
			return protocol.SessionEventParams{}, err
		}
		if !session.IsHotTransientEvent(kind) {
			q := `INSERT INTO events (session_id, seq, turn_id, timestamp_ms, kind, payload_json) VALUES (?, ?, ?, ?, ?, ?) ON CONFLICT (session_id, seq) DO NOTHING`
			_, _ = s.db.ExecContext(ctx, s.rebind(q), sessionID, evt.Seq, turnID, int64(evt.TimestampMs), kind, string(evt.Payload))
		}
		return evt, nil
	}

	rawPayload, err := json.Marshal(payload)
	if err != nil {
		return protocol.SessionEventParams{}, err
	}
	nowMs := time.Now().UnixMilli()

	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return protocol.SessionEventParams{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var seq uint64
	if err := tx.QueryRowContext(ctx, s.rebind(`SELECT next_seq FROM sessions WHERE session_id = ?`), sessionID).Scan(&seq); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return protocol.SessionEventParams{}, session.ErrSessionNotFound
		}
		return protocol.SessionEventParams{}, err
	}

	if _, err := tx.ExecContext(ctx, s.rebind(`
		INSERT INTO events (session_id, seq, turn_id, timestamp_ms, kind, payload_json)
		VALUES (?, ?, ?, ?, ?, ?)
	`), sessionID, seq, turnID, nowMs, kind, string(rawPayload)); err != nil {
		return protocol.SessionEventParams{}, err
	}

	if _, err := tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET next_seq = ? WHERE session_id = ?`), seq+1, sessionID); err != nil {
		return protocol.SessionEventParams{}, err
	}

	if err := tx.Commit(); err != nil {
		return protocol.SessionEventParams{}, err
	}

	evt := protocol.SessionEventParams{
		SessionID:   sessionID,
		TurnID:      turnID,
		Seq:         seq,
		TimestampMs: uint64(nowMs),
		Kind:        kind,
		Payload:     rawPayload,
	}

	s.subsMu.RLock()
	for _, ch := range s.subs[sessionID] {
		select {
		case ch <- evt:
		default:
		}
	}
	s.subsMu.RUnlock()

	return evt, nil
}

func (s *Store) ListEventsSince(ctx context.Context, sessionID string, afterSeq uint64) ([]protocol.SessionEventParams, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(`
		SELECT turn_id, seq, timestamp_ms, kind, payload_json
		FROM events WHERE session_id = ? AND seq > ? ORDER BY seq ASC
	`), sessionID, afterSeq)
	if err != nil {
		if s.hotBus != nil {
			return s.hotBus.ReplaySince(ctx, sessionID, afterSeq)
		}
		return nil, err
	}
	var sqlOut []protocol.SessionEventParams
	for rows.Next() {
		var e protocol.SessionEventParams
		var payloadStr string
		if err := rows.Scan(&e.TurnID, &e.Seq, &e.TimestampMs, &e.Kind, &payloadStr); err != nil {
			rows.Close()
			return nil, err
		}
		e.SessionID = sessionID
		e.Payload = json.RawMessage(payloadStr)
		sqlOut = append(sqlOut, e)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	if s.hotBus == nil {
		return sqlOut, nil
	}
	hotOut, hotErr := s.hotBus.ReplaySince(ctx, sessionID, afterSeq)
	if hotErr != nil {
		return sqlOut, nil
	}
	if len(sqlOut) == 0 {
		return hotOut, nil
	}
	bySeq := make(map[uint64]protocol.SessionEventParams, len(sqlOut)+len(hotOut))
	for _, ev := range sqlOut {
		bySeq[ev.Seq] = ev
	}
	for _, ev := range hotOut {
		bySeq[ev.Seq] = ev
	}
	merged := make([]protocol.SessionEventParams, 0, len(bySeq))
	for _, ev := range bySeq {
		merged = append(merged, ev)
	}
	session.SortEventsBySeq(merged)
	return merged, nil
}

func (s *Store) ListMilestoneEvents(ctx context.Context, sessionID string, upToSeq uint64) ([]protocol.SessionEventParams, error) {
	query := `SELECT turn_id, seq, timestamp_ms, kind, payload_json FROM events WHERE session_id = ?`
	args := []any{sessionID}
	if upToSeq > 0 {
		query += ` AND seq <= ?`
		args = append(args, upToSeq)
	}
	query += ` ORDER BY seq ASC`
	rows, err := s.db.QueryContext(ctx, s.rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []protocol.SessionEventParams
	for rows.Next() {
		var e protocol.SessionEventParams
		var payloadStr string
		if err := rows.Scan(&e.TurnID, &e.Seq, &e.TimestampMs, &e.Kind, &payloadStr); err != nil {
			return nil, err
		}
		e.SessionID = sessionID
		e.Payload = json.RawMessage(payloadStr)
		out = append(out, e)
	}
	return out, rows.Err()
}

func (s *Store) LatestEventSeq(ctx context.Context, sessionID string) (uint64, error) {
	var sqlSeq uint64
	sqlErr := s.db.QueryRowContext(ctx, s.rebind(`SELECT COALESCE(MAX(seq), 0) FROM events WHERE session_id = ?`), sessionID).Scan(&sqlSeq)
	if s.hotBus != nil {
		hotSeq, err := s.hotBus.LatestSequence(ctx, sessionID)
		if err != nil {
			if sqlErr == nil {
				return sqlSeq, nil
			}
			return 0, err
		}
		if sqlErr == nil && sqlSeq > hotSeq {
			return sqlSeq, nil
		}
		return hotSeq, nil
	}
	return sqlSeq, sqlErr
}

func (s *Store) SubscribeEvents(sessionID string) (<-chan protocol.SessionEventParams, func()) {
	if s.hotBus != nil {
		return s.hotBus.Subscribe(sessionID)
	}
	ch := make(chan protocol.SessionEventParams, 256)
	s.subsMu.Lock()
	s.subSeq++
	id := s.subSeq
	if s.subs[sessionID] == nil {
		s.subs[sessionID] = make(map[uint64]chan protocol.SessionEventParams)
	}
	s.subs[sessionID][id] = ch
	s.subsMu.Unlock()

	unsubscribe := func() {
		s.subsMu.Lock()
		if m := s.subs[sessionID]; m != nil {
			delete(m, id)
		}
		s.subsMu.Unlock()
	}
	return ch, unsubscribe
}
