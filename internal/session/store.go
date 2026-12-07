package session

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

	"github.com/google/uuid"
	_ "github.com/jackc/pgx/v5/stdlib"
	"github.com/curu-labs/vcoder-cloud/internal/cluster"
	"github.com/curu-labs/vcoder-cloud/internal/protocol"
	"github.com/curu-labs/vcoder-cloud/internal/queue"
	"github.com/curu-labs/vcoder-cloud/internal/tenant"
	_ "modernc.org/sqlite"
)

var (
	ErrSessionNotFound    = errors.New("session not found")
	ErrEntryNotFound      = errors.New("transcript entry not found")
	ErrCheckpointNotFound = errors.New("pending turn checkpoint not found")
)

type Role string

const (
	RoleUser      Role = "user"
	RoleAssistant Role = "assistant"
	RoleSystem    Role = "system"
)

type ContentBlock struct {
	Type       string          `json:"type"` // "text", "tool_use", "tool_result"
	Text       string          `json:"text,omitempty"`
	ToolCallID string          `json:"tool_call_id,omitempty"`
	ToolName   string          `json:"tool_name,omitempty"`
	Input      json.RawMessage `json:"input,omitempty"`
	Content    string          `json:"content,omitempty"`
	IsError    bool            `json:"is_error,omitempty"`
}

type PreservedSegment struct {
	HeadID   string `json:"head_id"`
	TailID   string `json:"tail_id"`
	AnchorID string `json:"anchor_id"`
}

// StreamedThinkingPart stores display-only thinking text and its exact UTF-16 offset
// relative to `Blocks[BlockIndex]` (matching TS `StreamedThinking` in `packages/agent-core`).
// Kept out of `Blocks` so model replay never sends unsigned thinking or empty placeholders.
type StreamedThinkingPart struct {
	BlockIndex int    `json:"block_index"`
	TextOffset int    `json:"text_offset"`
	Text       string `json:"text"`
}

type Entry struct {
	ID               string                 `json:"id"`
	SessionID        string                 `json:"session_id"`
	TurnID           string                 `json:"turn_id,omitempty"`
	EventSeq         uint64                 `json:"event_seq,omitempty"`
	ParentID         string                 `json:"parent_id,omitempty"`
	Role             Role                   `json:"role"`
	Subtype          string                 `json:"subtype,omitempty"` // e.g. "compact_boundary"
	Blocks           []ContentBlock         `json:"blocks"`
	StreamedThinking []StreamedThinkingPart `json:"streamed_thinking,omitempty"`
	PreservedSegment *PreservedSegment      `json:"preserved_segment,omitempty"`
	CreatedAtMs      int64                  `json:"created_at_ms"`
}

// IsDisplayOnlyThinking returns true when an assistant entry carries streamed thinking
// for UI history/fork display but has zero model-visible text or tool blocks.
func (e Entry) IsDisplayOnlyThinking() bool {
	if e.Role != RoleAssistant || len(e.StreamedThinking) == 0 {
		return false
	}
	for _, b := range e.Blocks {
		if b.Type == "tool_use" || b.Type == "tool_result" {
			return false
		}
		if b.Type == "text" && strings.TrimSpace(b.Text) != "" {
			return false
		}
	}
	return true
}

type TodoItem struct {
	Content    string `json:"content"`
	ActiveForm string `json:"activeForm,omitempty"`
	Status     string `json:"status"` // "pending" | "in_progress" | "completed"
}

type TurnStatus string

const (
	TurnIdle             TurnStatus = "idle"
	TurnRunning          TurnStatus = "running"
	TurnAwaitingApproval TurnStatus = "awaiting_approval"
	TurnAwaitingQuestion TurnStatus = "awaiting_question"
	TurnRewinding        TurnStatus = "rewinding"
	TurnCompleted        TurnStatus = "completed"
	TurnCancelled        TurnStatus = "cancelled"
	TurnFailed           TurnStatus = "failed"
)

type SessionMeta struct {
	SessionID      string                  `json:"session_id"`
	OrgID          string                  `json:"org_id"`
	UserID         string                  `json:"user_id"`
	RunnerID       string                  `json:"runner_id"`
	Model          string                  `json:"model"`
	PermissionMode protocol.PermissionMode `json:"permission_mode"`
	SystemPrompt   string                  `json:"system_prompt"`
	IsSidechain    bool                    `json:"is_sidechain,omitempty"`
	ActiveLeafID   string                  `json:"active_leaf_id"`
	ActiveTurnID   string                  `json:"active_turn_id"`
	TurnStatus     TurnStatus              `json:"turn_status"`
	CreatedAtMs    int64                   `json:"created_at_ms"`
}

// PendingToolCall is serialized into `TurnCheckpoint` so zero goroutines stay parked while
// waiting hours/days for human approval or AskUserQuestion responses across 1,000+ users.
type PendingToolCall struct {
	ID        string          `json:"id"`
	Name      string          `json:"name"`
	Arguments json.RawMessage `json:"arguments"`
}

type TurnCheckpoint struct {
	GateID           string            `json:"gate_id"`   // approval_id or question_id
	GateKind         string            `json:"gate_kind"` // "approval" | "question" | "plan_exit" | "delegation" | "takeover"
	SessionID        string            `json:"session_id"`
	OrgID            string            `json:"org_id"`
	UserID           string            `json:"user_id"`
	TurnID           string            `json:"turn_id"`
	Iteration        int               `json:"iteration"`
	RuleKey          string            `json:"rule_key,omitempty"`
	Reason           string            `json:"reason,omitempty"`
	Tainted          bool              `json:"tainted,omitempty"`
	Quiet            bool              `json:"quiet,omitempty"`
	OutboundRequest  json.RawMessage   `json:"outbound_request,omitempty"`
	CompletedResults []ContentBlock    `json:"completed_results"`
	GatedCall        PendingToolCall   `json:"gated_call"`
	RemainingCalls   []PendingToolCall `json:"remaining_calls"`
	CreatedAtMs      int64             `json:"created_at_ms"`
}

// ReapedTurn summarizes an orphaned running turn or expired checkpoint recovered by SQL coordination.
type ReapedTurn struct {
	SessionID   string
	OrgID       string
	UserID      string
	TurnID      string
	GateID      string
	GateKind    string
	FinalStatus TurnStatus
	Reason      string
}

type SessionSummary struct {
	SessionID      string                  `json:"session_id"`
	Title          string                  `json:"title"`
	RunnerID       string                  `json:"runner_id"`
	Model          string                  `json:"model"`
	PermissionMode protocol.PermissionMode `json:"permission_mode"`
	TurnStatus     TurnStatus              `json:"turn_status"`
	CreatedAtMs    int64                   `json:"created_at_ms"`
	UpdatedAtMs    int64                   `json:"updated_at_ms"`
}

type ConsistentHistorySnapshot struct {
	Meta             SessionMeta
	Entries          []Entry
	Todos            []TodoItem
	LastSeq          uint64
	ActiveCheckpoint *TurnCheckpoint
	Queue            []queue.QueuedItem
	MilestoneEvents  []protocol.SessionEventParams
	InflightEvents   []protocol.SessionEventParams
}

type Store interface {
	CreateSession(ctx context.Context, meta SessionMeta) (SessionMeta, error)
	GetSession(ctx context.Context, sessionID string) (SessionMeta, error)
	GetSessionAuthorized(ctx context.Context, p tenant.Principal, sessionID string) (SessionMeta, error)
	ReadHistorySnapshot(ctx context.Context, p tenant.Principal, sessionID string) (ConsistentHistorySnapshot, error)
	ListSessions(ctx context.Context, p tenant.Principal, limit int) ([]SessionSummary, error)
	DeleteSession(ctx context.Context, p tenant.Principal, sessionID string) error
	UpdatePermissionMode(ctx context.Context, sessionID string, mode protocol.PermissionMode) error
	UpdateModel(ctx context.Context, sessionID, model string) error
	UpdateRunnerID(ctx context.Context, sessionID, runnerID string) error
	UpdateTurnState(ctx context.Context, sessionID, turnID string, status TurnStatus) error
	AppendEntry(ctx context.Context, entry Entry) (Entry, error)
	ProjectActiveChain(ctx context.Context, sessionID string) ([]Entry, error)
	ForkSession(ctx context.Context, sourceSessionID, fromEntryID string) (SessionMeta, error)
	RewindSession(ctx context.Context, sessionID, toEntryID string) error
	BeginRewind(ctx context.Context, sessionID, toEntryID string, rewindConversation bool) (string, error)
	CompleteRewind(ctx context.Context, sessionID, rewindID, toEntryID string, rewindConversation bool) error
	AbortRewind(ctx context.Context, sessionID, rewindID string) error
	CompactSession(ctx context.Context, sessionID, summaryText string, keepRecent int) (Entry, error)

	SetTodos(ctx context.Context, sessionID string, todos []TodoItem) error
	GetTodos(ctx context.Context, sessionID string) ([]TodoItem, error)

	SaveSessionRule(ctx context.Context, sessionID, ruleKey string) error
	HasSessionRule(ctx context.Context, sessionID, ruleKey string) (bool, error)

	SaveCheckpoint(ctx context.Context, cp TurnCheckpoint) error
	ClaimCheckpoint(ctx context.Context, gateID string) (TurnCheckpoint, error)
	Checkpoint(ctx context.Context, gateID string) (TurnCheckpoint, error)
	ActiveCheckpoint(ctx context.Context, sessionID string) (*TurnCheckpoint, error)
	ListQueuedMessages(ctx context.Context, sessionID string) ([]queue.QueuedItem, error)
	RemoveQueuedMessage(ctx context.Context, sessionID, messageID string) (bool, error)
	ClearQueuedMessages(ctx context.Context, sessionID string) ([]string, error)
	SteerQueuedMessage(ctx context.Context, sessionID, messageID string) (bool, error)
	UpdateQueuedMessage(ctx context.Context, sessionID, messageID, prompt string) (bool, error)
	EnsureTurnIdle(ctx context.Context, sessionID string) error
	QueueIfBusy(context.Context, string, queue.QueuedItem) (string, bool, error)
	TryStartTurn(context.Context, string, string) (bool, error)
	RequestCancel(context.Context, string) (string, bool, []string, error)
	TurnCancelled(context.Context, string, string) (bool, error)
	RenewTurnLease(ctx context.Context, sessionID, turnID string, leaseUntilMs int64) error
	FinishTurn(context.Context, string, string, TurnStatus) (TurnStatus, bool, error)
	TakeSteering(context.Context, string, string) ([]queue.QueuedItem, error)
	StartQueuedTurn(context.Context, string, string) (queue.QueuedItem, bool, error)

	AppendEvent(ctx context.Context, sessionID, turnID, kind string, payload any) (protocol.SessionEventParams, error)
	ListEventsSince(ctx context.Context, sessionID string, afterSeq uint64) ([]protocol.SessionEventParams, error)
	ListMilestoneEvents(ctx context.Context, sessionID string, upToSeq uint64) ([]protocol.SessionEventParams, error)
	LatestEventSeq(context.Context, string) (uint64, error)
	SubscribeEvents(sessionID string) (<-chan protocol.SessionEventParams, func())
}

// SQLStore supports BOTH PostgreSQL (`pgx` for 1,000+ user multi-pod clusters) and SQLite
// (`sqlite` for local single-binary dev/testing), paired with an optional hot `cluster.EventBus`.
type SQLStore struct {
	db         *sql.DB
	postgres   bool
	hotBus     cluster.EventBus
	instanceID string

	subsMu sync.RWMutex
	subs   map[string]map[uint64]chan protocol.SessionEventParams
	subSeq uint64
}

func NewPostgresStore(pgDSN string, hotBus cluster.EventBus) (*SQLStore, error) {
	db, err := sql.Open("pgx", pgDSN)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(32)
	db.SetMaxIdleConns(8)
	s := &SQLStore{
		db:         db,
		postgres:   true,
		hotBus:     hotBus,
		instanceID: "pod_" + strings.ReplaceAll(uuid.NewString()[:12], "-", ""),
		subs:       make(map[string]map[uint64]chan protocol.SessionEventParams),
	}
	if err := s.initSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func NewSQLiteStore(dsn string) (*SQLStore, error) {
	return NewSQLiteStoreWithBus(dsn, nil)
}

func NewSQLiteStoreWithBus(dsn string, hotBus cluster.EventBus) (*SQLStore, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	s := &SQLStore{
		db:         db,
		postgres:   false,
		hotBus:     hotBus,
		instanceID: "local_" + strings.ReplaceAll(uuid.NewString()[:12], "-", ""),
		subs:       make(map[string]map[uint64]chan protocol.SessionEventParams),
	}
	if err := s.initSchema(); err != nil {
		_ = db.Close()
		return nil, err
	}
	return s, nil
}

func NewMemoryStore() (*SQLStore, error) {
	return NewSQLiteStore(":memory:")
}

func (s *SQLStore) Close() error {
	return s.db.Close()
}

func (s *SQLStore) Database() (*sql.DB, bool) {
	if s == nil {
		return nil, false
	}
	return s.db, s.postgres
}

// rebind converts `?` SQL placeholders into `$1, $2, ...` when running against PostgreSQL.
func (s *SQLStore) rebind(query string) string {
	if !s.postgres {
		return query
	}
	var out strings.Builder
	out.Grow(len(query) + 16)
	idx := 1
	for i := 0; i < len(query); i++ {
		if query[i] == '?' {
			out.WriteByte('$')
			out.WriteString(strconv.Itoa(idx))
			idx++
		} else {
			out.WriteByte(query[i])
		}
	}
	return out.String()
}

func (s *SQLStore) initSchema() error {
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
	for _, q := range stmts {
		if _, err := s.db.Exec(q); err != nil {
			return fmt.Errorf("init schema: %w", err)
		}
	}
	// Idempotent migrations for existing databases created prior to newer columns.
	_, _ = s.db.Exec(`ALTER TABLE entries ADD COLUMN streamed_thinking_json TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE entries ADD COLUMN turn_id TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE entries ADD COLUMN event_seq BIGINT NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE sessions ADD COLUMN turn_lease_until_ms BIGINT NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE sessions ADD COLUMN turn_owner TEXT NOT NULL DEFAULT ''`)
	return nil
}

func (s *SQLStore) CreateSession(ctx context.Context, meta SessionMeta) (SessionMeta, error) {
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
		meta.TurnStatus = TurnIdle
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

func (s *SQLStore) GetSession(ctx context.Context, sessionID string) (SessionMeta, error) {
	var m SessionMeta
	var permMode, turnSt string
	var side int
	err := s.db.QueryRowContext(ctx, s.rebind(`
		SELECT session_id, org_id, user_id, runner_id, model, permission_mode, system_prompt, is_sidechain, active_leaf_id, active_turn_id, turn_status, created_at_ms
		FROM sessions WHERE session_id = ?
	`), sessionID).Scan(&m.SessionID, &m.OrgID, &m.UserID, &m.RunnerID, &m.Model, &permMode, &m.SystemPrompt, &side, &m.ActiveLeafID, &m.ActiveTurnID, &turnSt, &m.CreatedAtMs)
	if errors.Is(err, sql.ErrNoRows) {
		return SessionMeta{}, ErrSessionNotFound
	}
	m.PermissionMode = protocol.PermissionMode(permMode)
	m.TurnStatus = TurnStatus(turnSt)
	m.IsSidechain = side != 0
	return m, err
}

// GetSessionAuthorized strictly enforces `(org_id, user_id)` tenant ownership.
func (s *SQLStore) GetSessionAuthorized(ctx context.Context, p tenant.Principal, sessionID string) (SessionMeta, error) {
	m, err := s.GetSession(ctx, sessionID)
	if err != nil {
		return SessionMeta{}, err
	}
	if m.OrgID != p.OrgID || m.UserID != p.UserID {
		return SessionMeta{}, tenant.ErrForbidden
	}
	return m, nil
}

func (s *SQLStore) UpdatePermissionMode(ctx context.Context, sessionID string, mode protocol.PermissionMode) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`UPDATE sessions SET permission_mode = ? WHERE session_id = ?`), string(mode), sessionID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrSessionNotFound
	}
	return nil
}

func (s *SQLStore) UpdateModel(ctx context.Context, sessionID, model string) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`UPDATE sessions SET model = ? WHERE session_id = ?`), model, sessionID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrSessionNotFound
	}
	return nil
}

func (s *SQLStore) UpdateRunnerID(ctx context.Context, sessionID, runnerID string) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`UPDATE sessions SET runner_id = ? WHERE session_id = ?`), runnerID, sessionID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrSessionNotFound
	}
	return nil
}

func (s *SQLStore) ListSessions(ctx context.Context, p tenant.Principal, limit int) ([]SessionSummary, error) {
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

	var rawList []SessionSummary
	for rows.Next() {
		var item SessionSummary
		var permMode, turnSt string
		if err := rows.Scan(&item.SessionID, &item.RunnerID, &item.Model, &permMode, &turnSt, &item.CreatedAtMs); err != nil {
			return nil, err
		}
		item.PermissionMode = protocol.PermissionMode(permMode)
		item.TurnStatus = TurnStatus(turnSt)
		item.UpdatedAtMs = item.CreatedAtMs
		item.Title = "New Chat"
		rawList = append(rawList, item)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	for i := range rawList {
		sid := rawList[i].SessionID
		var blocksStr string
		if err := s.db.QueryRowContext(ctx, s.rebind(`
			SELECT blocks_json FROM entries
			WHERE session_id = ? AND role = 'user' AND subtype = ''
			ORDER BY seq_order ASC LIMIT 1
		`), sid).Scan(&blocksStr); err == nil && blocksStr != "" {
			var blocks []ContentBlock
			if json.Unmarshal([]byte(blocksStr), &blocks) == nil {
				for _, b := range blocks {
					if b.Type == "text" && strings.TrimSpace(b.Text) != "" {
						title := strings.TrimSpace(b.Text)
						if nl := strings.IndexByte(title, '\n'); nl > 0 {
							title = strings.TrimSpace(title[:nl])
						}
						if len([]rune(title)) > 56 {
							r := []rune(title)
							title = string(r[:56]) + "..."
						}
						rawList[i].Title = title
						break
					}
				}
			}
		}
		var lastAt sql.NullInt64
		if err := s.db.QueryRowContext(ctx, s.rebind(`
			SELECT MAX(created_at_ms) FROM entries WHERE session_id = ?
		`), sid).Scan(&lastAt); err == nil && lastAt.Valid && lastAt.Int64 > rawList[i].UpdatedAtMs {
			rawList[i].UpdatedAtMs = lastAt.Int64
		}
	}
	return rawList, nil
}

func (s *SQLStore) DeleteSession(ctx context.Context, p tenant.Principal, sessionID string) error {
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
	if _, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM sessions WHERE session_id = ?`), sessionID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *SQLStore) UpdateTurnState(ctx context.Context, sessionID, turnID string, status TurnStatus) error {
	res, err := s.db.ExecContext(ctx, s.rebind(`
		UPDATE sessions SET active_turn_id = ?, turn_status = ? WHERE session_id = ?
	`), turnID, string(status), sessionID)
	if err != nil {
		return err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return ErrSessionNotFound
	}
	return nil
}

func (s *SQLStore) SetTodos(ctx context.Context, sessionID string, todos []TodoItem) error {
	raw, err := json.Marshal(todos)
	if err != nil {
		return err
	}
	_, err = s.db.ExecContext(ctx, s.rebind(`UPDATE sessions SET todos_json = ? WHERE session_id = ?`), string(raw), sessionID)
	return err
}

func (s *SQLStore) GetTodos(ctx context.Context, sessionID string) ([]TodoItem, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, s.rebind(`SELECT todos_json FROM sessions WHERE session_id = ?`), sessionID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrSessionNotFound
	}
	if err != nil || raw == "" {
		return nil, err
	}
	var out []TodoItem
	_ = json.Unmarshal([]byte(raw), &out)
	return out, nil
}

func (s *SQLStore) SaveSessionRule(ctx context.Context, sessionID, ruleKey string) error {
	if sessionID == "" || ruleKey == "" {
		return nil
	}
	q := `INSERT OR IGNORE INTO session_rules (session_id, rule_key, created_at_ms) VALUES (?, ?, ?)`
	if s.postgres {
		q = `INSERT INTO session_rules (session_id, rule_key, created_at_ms) VALUES ($1, $2, $3) ON CONFLICT DO NOTHING`
	}
	_, err := s.db.ExecContext(ctx, q, sessionID, ruleKey, time.Now().UnixMilli())
	return err
}

func (s *SQLStore) HasSessionRule(ctx context.Context, sessionID, ruleKey string) (bool, error) {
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

// SaveCheckpoint parks the running turn atomically with its gate.
func (s *SQLStore) SaveCheckpoint(ctx context.Context, cp TurnCheckpoint) error {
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
	if active != cp.TurnID || status != TurnRunning {
		return ErrTurnNotActive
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
	next := TurnAwaitingApproval
	if cp.GateKind == "question" {
		next = TurnAwaitingQuestion
	}
	if _, err = tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET turn_status = ?, turn_lease_until_ms = 0, turn_owner = '' WHERE session_id = ? AND active_turn_id = ?`), string(next), cp.SessionID, cp.TurnID); err != nil {
		return err
	}
	return tx.Commit()
}

// ClaimCheckpoint consumes a gate only after owner and active-turn checks, and
// reserves execution in the same transaction, serializing with cancellation.
func (s *SQLStore) ClaimCheckpoint(ctx context.Context, gateID string) (TurnCheckpoint, error) {
	cp, err := s.Checkpoint(ctx, gateID)
	if err != nil {
		return TurnCheckpoint{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return TurnCheckpoint{}, err
	}
	defer tx.Rollback()
	active, status, err := s.lockTurn(ctx, tx, cp.SessionID)
	if err != nil {
		return TurnCheckpoint{}, err
	}
	if active != cp.TurnID || (status != TurnAwaitingApproval && status != TurnAwaitingQuestion) {
		return TurnCheckpoint{}, ErrTurnNotActive
	}
	res, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM turn_checkpoints WHERE gate_id = ? AND session_id = ? AND turn_id = ?`), gateID, cp.SessionID, cp.TurnID)
	if err != nil {
		return TurnCheckpoint{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return TurnCheckpoint{}, ErrCheckpointNotFound
	}
	leaseUntil := time.Now().UnixMilli() + DefaultTurnLeaseMs
	if _, err = tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET turn_status = 'running', turn_lease_until_ms = ?, turn_owner = ? WHERE session_id = ? AND active_turn_id = ?`), leaseUntil, s.instanceID, cp.SessionID, cp.TurnID); err != nil {
		return TurnCheckpoint{}, err
	}
	return cp, tx.Commit()
}

// ExpireStaleCheckpoints reaps pending `turn_checkpoints` older than `cutoffMs` (e.g., 24h TTL)
// and transitions their parked sessions out of `awaiting_*` so stale gates never accumulate forever.
func (s *SQLStore) ExpireStaleCheckpoints(ctx context.Context, cutoffMs int64) (int, error) {
	reaped, err := s.ExpireStaleCheckpointsDetailed(ctx, cutoffMs)
	return len(reaped), err
}

func (s *SQLStore) ExpireStaleCheckpointsDetailed(ctx context.Context, cutoffMs int64) ([]ReapedTurn, error) {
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

	var reaped []ReapedTurn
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
				reaped = append(reaped, ReapedTurn{
					SessionID:   it.sessionID,
					OrgID:       it.orgID,
					UserID:      it.userID,
					TurnID:      it.turnID,
					GateID:      it.gateID,
					GateKind:    it.gateKind,
					FinalStatus: TurnFailed,
					Reason:      reason,
				})
			}
		} else {
			_ = tx.Rollback()
		}
	}
	return reaped, nil
}

func (s *SQLStore) AppendEntry(ctx context.Context, entry Entry) (Entry, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return Entry{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var currentLeaf string
	if err := tx.QueryRowContext(ctx, s.rebind(`SELECT active_leaf_id FROM sessions WHERE session_id = ?`), entry.SessionID).Scan(&currentLeaf); err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return Entry{}, ErrSessionNotFound
		}
		return Entry{}, err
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
		return Entry{}, err
	}
	var thinkingRaw string
	if len(entry.StreamedThinking) > 0 {
		tb, err := json.Marshal(entry.StreamedThinking)
		if err != nil {
			return Entry{}, err
		}
		thinkingRaw = string(tb)
	}
	var preservedRaw string
	if entry.PreservedSegment != nil {
		b, err := json.Marshal(entry.PreservedSegment)
		if err != nil {
			return Entry{}, err
		}
		preservedRaw = string(b)
	}

	if _, err := tx.ExecContext(ctx, s.rebind(`
		INSERT INTO entries (id, session_id, turn_id, event_seq, parent_id, role, subtype, blocks_json, streamed_thinking_json, preserved_json, created_at_ms)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
	`), entry.ID, entry.SessionID, entry.TurnID, int64(entry.EventSeq), entry.ParentID, string(entry.Role), entry.Subtype, string(blocksRaw), thinkingRaw, preservedRaw, entry.CreatedAtMs); err != nil {
		return Entry{}, err
	}

	if _, err := tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET active_leaf_id = ? WHERE session_id = ?`), entry.ID, entry.SessionID); err != nil {
		return Entry{}, err
	}

	if err := tx.Commit(); err != nil {
		return Entry{}, err
	}
	return entry, nil
}

type sqlQueryer interface {
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
	QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row
}

func (s *SQLStore) loadAllSessionEntriesWith(ctx context.Context, q sqlQueryer, sessionID string) ([]Entry, error) {
	rows, err := q.QueryContext(ctx, s.rebind(`
		SELECT id, session_id, turn_id, event_seq, parent_id, role, subtype, blocks_json, streamed_thinking_json, preserved_json, created_at_ms
		FROM entries WHERE session_id = ? ORDER BY seq_order ASC
	`), sessionID)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var list []Entry
	for rows.Next() {
		var e Entry
		var eventSeq int64
		var roleStr, blocksRaw, thinkingRaw, preservedRaw string
		if err := rows.Scan(&e.ID, &e.SessionID, &e.TurnID, &eventSeq, &e.ParentID, &roleStr, &e.Subtype, &blocksRaw, &thinkingRaw, &preservedRaw, &e.CreatedAtMs); err != nil {
			return nil, err
		}
		if eventSeq > 0 {
			e.EventSeq = uint64(eventSeq)
		}
		e.Role = Role(roleStr)
		if err := json.Unmarshal([]byte(blocksRaw), &e.Blocks); err != nil {
			return nil, err
		}
		if thinkingRaw != "" {
			_ = json.Unmarshal([]byte(thinkingRaw), &e.StreamedThinking)
		}
		if preservedRaw != "" {
			var seg PreservedSegment
			if err := json.Unmarshal([]byte(preservedRaw), &seg); err == nil {
				e.PreservedSegment = &seg
			}
		}
		list = append(list, e)
	}
	return list, rows.Err()
}

func (s *SQLStore) loadAllSessionEntries(ctx context.Context, sessionID string) ([]Entry, error) {
	return s.loadAllSessionEntriesWith(ctx, s.db, sessionID)
}

func projectChainFromEntries(entries []Entry, activeLeafID string) []Entry {
	if activeLeafID == "" || len(entries) == 0 {
		return nil
	}
	byID := make(map[string]Entry, len(entries))
	for _, e := range entries {
		byID[e.ID] = e
	}

	visited := make(map[string]bool)
	var rev []Entry
	currID := activeLeafID
	for currID != "" {
		if visited[currID] {
			break
		}
		visited[currID] = true
		node, ok := byID[currID]
		if !ok {
			break
		}
		rev = append(rev, node)

		if node.Subtype == "compact_boundary" {
			if seg := node.PreservedSegment; seg != nil && seg.TailID != "" {
				var segRev []Entry
				pCurr := seg.TailID
				for pCurr != "" && !visited[pCurr] {
					visited[pCurr] = true
					pNode, exists := byID[pCurr]
					if !exists {
						break
					}
					segRev = append(segRev, pNode)
					if pCurr == seg.HeadID {
						break
					}
					pCurr = pNode.ParentID
				}
				if len(segRev) > 0 {
					boundaryIdx := len(rev) - 1
					withSeg := make([]Entry, 0, len(rev)+len(segRev))
					withSeg = append(withSeg, rev[:boundaryIdx]...)
					withSeg = append(withSeg, segRev...)
					withSeg = append(withSeg, rev[boundaryIdx])
					rev = withSeg
				}
			}
			break
		}
		currID = node.ParentID
	}

	chain := make([]Entry, len(rev))
	for i := range rev {
		chain[i] = rev[len(rev)-1-i]
	}
	return chain
}

func (s *SQLStore) ProjectActiveChain(ctx context.Context, sessionID string) ([]Entry, error) {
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
	return projectChainFromEntries(entries, meta.ActiveLeafID), nil
}

// ReadHistorySnapshot reads session metadata, active transcript chain, todos, active approval/question
// checkpoint, pending queue, and milestone events inside ONE repeatable-read SQL transaction, bounding
// any hot-bus transient deltas to the pre-transaction sequence so `last_seq` never skips a gate or turn event.
func (s *SQLStore) ReadHistorySnapshot(ctx context.Context, caller tenant.Principal, sessionID string) (ConsistentHistorySnapshot, error) {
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
		return ConsistentHistorySnapshot{}, err
	}
	defer func() { _ = tx.Rollback() }()

	var meta SessionMeta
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
		return ConsistentHistorySnapshot{}, ErrSessionNotFound
	}
	if err != nil {
		return ConsistentHistorySnapshot{}, err
	}
	if meta.OrgID != caller.OrgID || meta.UserID != caller.UserID {
		return ConsistentHistorySnapshot{}, tenant.ErrForbidden
	}
	meta.PermissionMode = protocol.PermissionMode(permMode)
	meta.TurnStatus = TurnStatus(turnSt)
	meta.IsSidechain = side != 0

	var todos []TodoItem
	if todosRaw != "" {
		_ = json.Unmarshal([]byte(todosRaw), &todos)
	}

	var entries []Entry
	if meta.ActiveLeafID != "" {
		allEntries, eErr := s.loadAllSessionEntriesWith(ctx, tx, sessionID)
		if eErr != nil {
			return ConsistentHistorySnapshot{}, eErr
		}
		entries = projectChainFromEntries(allEntries, meta.ActiveLeafID)
	}

	var entryMaxSeq uint64
	for _, e := range entries {
		if e.EventSeq > entryMaxSeq {
			entryMaxSeq = e.EventSeq
		}
	}

	var activeCP *TurnCheckpoint
	if meta.ActiveTurnID != "" && (meta.TurnStatus == TurnAwaitingApproval || meta.TurnStatus == TurnAwaitingQuestion) {
		var cpRaw string
		cpErr := tx.QueryRowContext(
			ctx,
			s.rebind(`SELECT payload_json FROM turn_checkpoints WHERE session_id = ? AND turn_id = ? ORDER BY created_at_ms DESC LIMIT 1`),
			sessionID,
			meta.ActiveTurnID,
		).Scan(&cpRaw)
		if cpErr == nil && cpRaw != "" {
			var parsed TurnCheckpoint
			if json.Unmarshal([]byte(cpRaw), &parsed) == nil {
				activeCP = &parsed
			}
		} else if cpErr != nil && !errors.Is(cpErr, sql.ErrNoRows) {
			return ConsistentHistorySnapshot{}, cpErr
		}
	}

	qRows, err := tx.QueryContext(
		ctx,
		s.rebind(`SELECT message_id, prompt, priority FROM pending_messages WHERE session_id = ? ORDER BY CASE priority WHEN 'now' THEN 0 WHEN 'later' THEN 2 ELSE 1 END, seq_order`),
		sessionID,
	)
	if err != nil {
		return ConsistentHistorySnapshot{}, err
	}
	var queueItems []queue.QueuedItem
	for qRows.Next() {
		var item queue.QueuedItem
		if err := qRows.Scan(&item.UUID, &item.Prompt, &item.Priority); err != nil {
			qRows.Close()
			return ConsistentHistorySnapshot{}, err
		}
		queueItems = append(queueItems, item)
	}
	if err := qRows.Err(); err != nil {
		qRows.Close()
		return ConsistentHistorySnapshot{}, err
	}
	qRows.Close()

	evRows, err := tx.QueryContext(
		ctx,
		s.rebind(`SELECT turn_id, seq, timestamp_ms, kind, payload_json FROM events WHERE session_id = ? ORDER BY seq ASC`),
		sessionID,
	)
	if err != nil {
		return ConsistentHistorySnapshot{}, err
	}
	var sqlEvents []protocol.SessionEventParams
	sqlMaxSeq := entryMaxSeq
	for evRows.Next() {
		var ev protocol.SessionEventParams
		var payloadStr string
		if err := evRows.Scan(&ev.TurnID, &ev.Seq, &ev.TimestampMs, &ev.Kind, &payloadStr); err != nil {
			evRows.Close()
			return ConsistentHistorySnapshot{}, err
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
		return ConsistentHistorySnapshot{}, err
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
	if s.hotBus != nil && (meta.TurnStatus == TurnRunning || meta.TurnStatus == TurnAwaitingApproval || meta.TurnStatus == TurnAwaitingQuestion) {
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
		sortEventsBySeq(inflightCandidates)
	}

	return ConsistentHistorySnapshot{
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

func sortEventsBySeq(events []protocol.SessionEventParams) {
	for i := 1; i < len(events); i++ {
		cur := events[i]
		j := i - 1
		for j >= 0 && events[j].Seq > cur.Seq {
			events[j+1] = events[j]
			j--
		}
		events[j+1] = cur
	}
}

func (s *SQLStore) ForkSession(ctx context.Context, sourceSessionID, fromEntryID string) (SessionMeta, error) {
	src, err := s.GetSession(ctx, sourceSessionID)
	if err != nil {
		return SessionMeta{}, err
	}
	targetLeaf := fromEntryID
	if targetLeaf == "" {
		targetLeaf = src.ActiveLeafID
	}

	all, err := s.loadAllSessionEntries(ctx, sourceSessionID)
	if err != nil {
		return SessionMeta{}, err
	}
	byID := make(map[string]Entry, len(all))
	for _, e := range all {
		byID[e.ID] = e
	}
	if targetLeaf != "" {
		if _, ok := byID[targetLeaf]; !ok {
			return SessionMeta{}, ErrEntryNotFound
		}
	}

	var rev []Entry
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

	newSession, err := s.CreateSession(ctx, SessionMeta{
		OrgID:          src.OrgID,
		UserID:         src.UserID,
		RunnerID:       src.RunnerID,
		Model:          src.Model,
		PermissionMode: src.PermissionMode,
		SystemPrompt:   src.SystemPrompt,
	})
	if err != nil {
		return SessionMeta{}, err
	}

	idRemap := make(map[string]string, len(rev))
	for i := len(rev) - 1; i >= 0; i-- {
		orig := rev[i]
		newID := "msg_" + uuid.NewString()
		idRemap[orig.ID] = newID
		var clonedSeg *PreservedSegment
		if orig.PreservedSegment != nil {
			clonedSeg = &PreservedSegment{
				HeadID:   idRemap[orig.PreservedSegment.HeadID],
				TailID:   idRemap[orig.PreservedSegment.TailID],
				AnchorID: idRemap[orig.PreservedSegment.AnchorID],
			}
		}
		cloned := Entry{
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
			return SessionMeta{}, err
		}
	}
	return s.GetSession(ctx, newSession.SessionID)
}

func (s *SQLStore) RewindSession(ctx context.Context, sessionID, toEntryID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	_, status, err := s.lockTurn(ctx, tx, sessionID)
	if err != nil {
		return err
	}
	if turnBusy(status) {
		return ErrTurnNotActive
	}
	if toEntryID != "" {
		var exists int
		err := tx.QueryRowContext(ctx, s.rebind(`SELECT 1 FROM entries WHERE id = ? AND session_id = ?`), toEntryID, sessionID).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return ErrEntryNotFound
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

func (s *SQLStore) CompactSession(ctx context.Context, sessionID, summaryText string, keepRecent int) (Entry, error) {
	chain, err := s.ProjectActiveChain(ctx, sessionID)
	if err != nil {
		return Entry{}, err
	}
	latestSeq, _ := s.LatestEventSeq(ctx, sessionID)
	var seg *PreservedSegment
	if keepRecent > 0 && len(chain) > keepRecent {
		slice := chain[len(chain)-keepRecent:]
		seg = &PreservedSegment{
			HeadID:   slice[0].ID,
			TailID:   slice[len(slice)-1].ID,
			AnchorID: slice[0].ParentID,
		}
	}
	boundary := Entry{
		SessionID: sessionID,
		EventSeq:  latestSeq,
		ParentID:  "",
		Role:      RoleUser,
		Subtype:   "compact_boundary",
		Blocks: []ContentBlock{
			{Type: "text", Text: summaryText},
		},
		PreservedSegment: seg,
	}
	return s.AppendEntry(ctx, boundary)
}

// AppendEvent routes hot-path events (`text_delta`, `tool_stream`) exclusively through `hotBus`
// when configured (protecting Postgres/SQLite from token-level write storms at 1,000+ user scale!).
func (s *SQLStore) AppendEvent(ctx context.Context, sessionID, turnID, kind string, payload any) (protocol.SessionEventParams, error) {
	if s.hotBus != nil {
		if memBus, ok := s.hotBus.(*cluster.MemoryEventBus); ok {
			var sqlMax uint64
			if err := s.db.QueryRowContext(ctx, s.rebind(`SELECT COALESCE(MAX(seq), 0) FROM events WHERE session_id = ?`), sessionID).Scan(&sqlMax); err == nil && sqlMax > 0 {
				memBus.EnsureMinSequence(sessionID, sqlMax)
			}
		}
		evt, err := s.hotBus.Publish(ctx, sessionID, turnID, kind, payload)
		if err != nil {
			return protocol.SessionEventParams{}, err
		}
		// Persist coarse milestone events to cold SQL audit table (upsert-safe across restarts).
		if !isHotTransientEvent(kind) {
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
			return protocol.SessionEventParams{}, ErrSessionNotFound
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

func isHotTransientEvent(kind string) bool {
	return kind == "text_delta" || kind == "thinking_delta" || kind == "tool_stream"
}

func (s *SQLStore) ListEventsSince(ctx context.Context, sessionID string, afterSeq uint64) ([]protocol.SessionEventParams, error) {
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
	sortEventsBySeq(merged)
	return merged, nil
}

func (s *SQLStore) ListMilestoneEvents(ctx context.Context, sessionID string, upToSeq uint64) ([]protocol.SessionEventParams, error) {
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

func (s *SQLStore) LatestEventSeq(ctx context.Context, sessionID string) (uint64, error) {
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

func (s *SQLStore) SubscribeEvents(sessionID string) (<-chan protocol.SessionEventParams, func()) {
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
