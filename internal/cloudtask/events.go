package cloudtask

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/clibridge"
)

// ExpiredGate records a pending human approval or question gate expired by the reaper.
type ExpiredGate struct {
	TaskID    string
	SessionID string
	OrgID     string
	UserID    string
	GateID    string
	GateKind  string
	ToolName  string
}

func (s *TaskStore) migrateEventsAndGates() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS vcoder_cloud_task_events (
			session_id TEXT NOT NULL,
			seq BIGINT NOT NULL,
			task_id TEXT NOT NULL DEFAULT '',
			kind TEXT NOT NULL,
			payload_json TEXT NOT NULL DEFAULT '{}',
			created_at_ms BIGINT NOT NULL,
			PRIMARY KEY (session_id, seq)
		)`,
		`CREATE INDEX IF NOT EXISTS idx_vcoder_cloud_task_events_task ON vcoder_cloud_task_events (task_id, seq)`,
		`CREATE TABLE IF NOT EXISTS vcoder_cloud_task_gates (
			gate_id TEXT PRIMARY KEY,
			task_id TEXT NOT NULL,
			session_id TEXT NOT NULL,
			org_id TEXT NOT NULL,
			user_id TEXT NOT NULL,
			gate_kind TEXT NOT NULL,
			tool_name TEXT NOT NULL,
			reason TEXT NOT NULL DEFAULT '',
			arguments_json TEXT NOT NULL DEFAULT '',
			outbound_preview_json TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL DEFAULT 'pending',
			created_at_ms BIGINT NOT NULL,
			resolved_at_ms BIGINT NOT NULL DEFAULT 0
		)`,
		`CREATE INDEX IF NOT EXISTS idx_vcoder_cloud_task_gates_session ON vcoder_cloud_task_gates (session_id, status, created_at_ms DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_vcoder_cloud_task_gates_status ON vcoder_cloud_task_gates (status, created_at_ms)`,
	}
	for _, st := range stmts {
		if _, err := s.db.Exec(st); err != nil {
			return fmt.Errorf("migrate task events/gates: %w", err)
		}
	}
	return nil
}

// AppendEvent persists a task event with a monotonically increasing per-session
// sequence number (safe across concurrent pods/goroutines via serialized retry).
func (s *TaskStore) AppendEvent(ctx context.Context, taskID, sessionID, kind string, payload json.RawMessage) (clibridge.AgentEvent, error) {
	sessionID = strings.TrimSpace(sessionID)
	if sessionID == "" {
		return clibridge.AgentEvent{}, errors.New("session_id is required")
	}
	if len(payload) == 0 {
		payload = json.RawMessage(`{}`)
	}
	nowMs := time.Now().UnixMilli()

	// Serialize SQLite/in-process writers while keeping PostgreSQL safe via PK retry.
	s.seqMu.Lock()
	defer s.seqMu.Unlock()

	var lastErr error
	for attempt := 0; attempt < 5; attempt++ {
		var nextSeq int64
		row := s.db.QueryRowContext(
			ctx,
			s.rebind(`SELECT COALESCE(MAX(seq), 0) + 1 FROM vcoder_cloud_task_events WHERE session_id = ?`),
			sessionID,
		)
		if err := row.Scan(&nextSeq); err != nil {
			return clibridge.AgentEvent{}, err
		}
		_, err := s.db.ExecContext(
			ctx,
			s.rebind(`INSERT INTO vcoder_cloud_task_events (session_id, seq, task_id, kind, payload_json, created_at_ms)
				VALUES (?, ?, ?, ?, ?, ?)`),
			sessionID, nextSeq, strings.TrimSpace(taskID), strings.TrimSpace(kind), string(payload), nowMs,
		)
		if err == nil {
			return clibridge.AgentEvent{
				Seq:         uint64(nextSeq),
				TaskID:      strings.TrimSpace(taskID),
				SessionID:   sessionID,
				Kind:        strings.TrimSpace(kind),
				Payload:     payload,
				CreatedAtMs: nowMs,
			}, nil
		}
		lastErr = err
	}
	return clibridge.AgentEvent{}, lastErr
}

// ListEventsSince returns persisted events for sessionID with seq > afterSeq.
func (s *TaskStore) ListEventsSince(ctx context.Context, sessionID string, afterSeq uint64) ([]clibridge.AgentEvent, error) {
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT seq, task_id, session_id, kind, payload_json, created_at_ms
			FROM vcoder_cloud_task_events
			WHERE session_id = ? AND seq > ?
			ORDER BY seq ASC`),
		strings.TrimSpace(sessionID), int64(afterSeq),
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var out []clibridge.AgentEvent
	for rows.Next() {
		var ev clibridge.AgentEvent
		var seq int64
		var payloadStr string
		if err := rows.Scan(&seq, &ev.TaskID, &ev.SessionID, &ev.Kind, &payloadStr, &ev.CreatedAtMs); err != nil {
			return nil, err
		}
		ev.Seq = uint64(seq)
		if payloadStr != "" {
			ev.Payload = json.RawMessage(payloadStr)
		}
		out = append(out, ev)
	}
	return out, rows.Err()
}

// SavePendingGate records a pending human approval or question gate for a task.
func (s *TaskStore) SavePendingGate(ctx context.Context, orgID, userID string, g clibridge.TaskGateNotification) (PendingGateView, error) {
	nowMs := time.Now().UnixMilli()
	gateID := strings.TrimSpace(g.GateID)
	if gateID == "" {
		return PendingGateView{}, errors.New("gate_id is required")
	}
	gateKind := strings.TrimSpace(g.GateKind)
	if gateKind == "" {
		gateKind = "approval"
	}
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO vcoder_cloud_task_gates (
			gate_id, task_id, session_id, org_id, user_id, gate_kind, tool_name, reason,
			arguments_json, outbound_preview_json, status, created_at_ms, resolved_at_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'pending', ?, 0)
		ON CONFLICT (gate_id) DO UPDATE SET
			gate_kind = EXCLUDED.gate_kind,
			tool_name = EXCLUDED.tool_name,
			reason = EXCLUDED.reason,
			arguments_json = EXCLUDED.arguments_json,
			outbound_preview_json = EXCLUDED.outbound_preview_json,
			status = 'pending',
			resolved_at_ms = 0`),
		gateID, strings.TrimSpace(g.TaskID), strings.TrimSpace(g.SessionID), orgID, userID,
		gateKind, strings.TrimSpace(g.ToolName), strings.TrimSpace(g.Reason),
		string(g.Arguments), string(g.OutboundPreview), nowMs,
	)
	if err != nil {
		return PendingGateView{}, err
	}
	return PendingGateView{
		GateID:          gateID,
		GateKind:        gateKind,
		ToolName:        strings.TrimSpace(g.ToolName),
		Reason:          strings.TrimSpace(g.Reason),
		Arguments:       g.Arguments,
		OutboundPreview: g.OutboundPreview,
		CreatedAtMs:     nowMs,
	}, nil
}

// ActivePendingGate returns the newest unresolved gate for sessionID, or nil if none.
func (s *TaskStore) ActivePendingGate(ctx context.Context, sessionID string) (*PendingGateView, error) {
	row := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT gate_id, gate_kind, tool_name, reason, arguments_json, outbound_preview_json, created_at_ms
			FROM vcoder_cloud_task_gates
			WHERE session_id = ? AND status = 'pending'
			ORDER BY created_at_ms DESC
			LIMIT 1`),
		strings.TrimSpace(sessionID),
	)
	var g PendingGateView
	var argsStr, previewStr string
	err := row.Scan(&g.GateID, &g.GateKind, &g.ToolName, &g.Reason, &argsStr, &previewStr, &g.CreatedAtMs)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	if argsStr != "" {
		g.Arguments = json.RawMessage(argsStr)
	}
	if previewStr != "" {
		g.OutboundPreview = json.RawMessage(previewStr)
	}
	return &g, nil
}

// ResolvePendingGate marks a pending gate resolved (or all pending gates for a
// session when gateID is empty).
func (s *TaskStore) ResolvePendingGate(ctx context.Context, sessionID, gateID string) (bool, error) {
	nowMs := time.Now().UnixMilli()
	var (
		res sql.Result
		err error
	)
	if strings.TrimSpace(gateID) != "" {
		res, err = s.db.ExecContext(
			ctx,
			s.rebind(`UPDATE vcoder_cloud_task_gates
				SET status = 'resolved', resolved_at_ms = ?
				WHERE session_id = ? AND gate_id = ? AND status = 'pending'`),
			nowMs, strings.TrimSpace(sessionID), strings.TrimSpace(gateID),
		)
	} else {
		res, err = s.db.ExecContext(
			ctx,
			s.rebind(`UPDATE vcoder_cloud_task_gates
				SET status = 'resolved', resolved_at_ms = ?
				WHERE session_id = ? AND status = 'pending'`),
			nowMs, strings.TrimSpace(sessionID),
		)
	}
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

// ExpireStaleGates atomically expires pending gates created at or before cutoffMs
// and returns them so the reaper can fail their parent tasks and fire webhooks.
func (s *TaskStore) ExpireStaleGates(ctx context.Context, cutoffMs int64, limit int) ([]ExpiredGate, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT gate_id, task_id, session_id, org_id, user_id, gate_kind, tool_name
			FROM vcoder_cloud_task_gates
			WHERE status = 'pending' AND created_at_ms <= ?
			ORDER BY created_at_ms ASC
			LIMIT ?`),
		cutoffMs, limit,
	)
	if err != nil {
		return nil, err
	}
	var cands []ExpiredGate
	for rows.Next() {
		var g ExpiredGate
		if err := rows.Scan(&g.GateID, &g.TaskID, &g.SessionID, &g.OrgID, &g.UserID, &g.GateKind, &g.ToolName); err == nil {
			cands = append(cands, g)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	if len(cands) == 0 {
		return nil, nil
	}
	nowMs := time.Now().UnixMilli()
	var expired []ExpiredGate
	for _, c := range cands {
		res, err := s.db.ExecContext(
			ctx,
			s.rebind(`UPDATE vcoder_cloud_task_gates
				SET status = 'expired', resolved_at_ms = ?
				WHERE gate_id = ? AND status = 'pending'`),
			nowMs, c.GateID,
		)
		if err != nil {
			continue
		}
		if n, _ := res.RowsAffected(); n == 1 {
			expired = append(expired, c)
		}
	}
	return expired, nil
}
