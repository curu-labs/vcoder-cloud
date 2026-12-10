package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"time"

	"github.com/curu-labs/agent-core/session"
)

func waitsSchema() []string {
	return []string{
		`CREATE TABLE IF NOT EXISTS session_waits (
			wait_id TEXT PRIMARY KEY,
			session_id TEXT NOT NULL,
			org_id TEXT NOT NULL,
			user_id TEXT NOT NULL,
			turn_id TEXT NOT NULL DEFAULT '',
			event_kind TEXT NOT NULL,
			wait_key TEXT NOT NULL DEFAULT '',
			note TEXT NOT NULL DEFAULT '',
			origin_prompt TEXT NOT NULL DEFAULT '',
			deadline_ms BIGINT NOT NULL,
			arrived INTEGER NOT NULL DEFAULT 0,
			payload_json TEXT NOT NULL DEFAULT '',
			created_at_ms BIGINT NOT NULL
		);`,
		`CREATE INDEX IF NOT EXISTS idx_session_waits_event ON session_waits(event_kind, wait_key);`,
		`CREATE INDEX IF NOT EXISTS idx_session_waits_deadline ON session_waits(deadline_ms);`,
		`CREATE INDEX IF NOT EXISTS idx_session_waits_session ON session_waits(session_id);`,
	}
}

const waitColumns = `wait_id, session_id, org_id, user_id, turn_id, event_kind, wait_key, note, origin_prompt, deadline_ms, arrived, payload_json, created_at_ms`

func scanWait(row interface{ Scan(...any) error }) (session.SessionWait, error) {
	var w session.SessionWait
	var arrived int
	var payload string
	err := row.Scan(&w.WaitID, &w.SessionID, &w.OrgID, &w.UserID, &w.TurnID, &w.Kind, &w.Key, &w.Note, &w.OriginPrompt, &w.DeadlineMs, &arrived, &payload, &w.CreatedAtMs)
	w.Arrived = arrived != 0
	if payload != "" {
		w.Payload = json.RawMessage(payload)
	}
	return w, err
}

func (s *Store) queryWaits(ctx context.Context, query string, args ...any) ([]session.SessionWait, error) {
	rows, err := s.db.QueryContext(ctx, s.rebind(query), args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	var out []session.SessionWait
	for rows.Next() {
		w, err := scanWait(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, w)
	}
	return out, rows.Err()
}

func (s *Store) SaveWait(ctx context.Context, w session.SessionWait) error {
	if w.WaitID == "" || w.SessionID == "" || w.Kind == "" {
		return errors.New("session wait needs an id, a session and a kind")
	}
	if w.CreatedAtMs == 0 {
		w.CreatedAtMs = time.Now().UnixMilli()
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer tx.Rollback()
	if _, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM session_waits WHERE session_id = ? AND event_kind = ? AND wait_key = ?`), w.SessionID, w.Kind, w.Key); err != nil {
		return err
	}
	if _, err := tx.ExecContext(ctx, s.rebind(`INSERT INTO session_waits (`+waitColumns+`) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, '', ?)`),
		w.WaitID, w.SessionID, w.OrgID, w.UserID, w.TurnID, w.Kind, w.Key, w.Note, w.OriginPrompt, w.DeadlineMs, w.CreatedAtMs); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) SessionWaits(ctx context.Context, sessionID string) ([]session.SessionWait, error) {
	return s.queryWaits(ctx, `SELECT `+waitColumns+` FROM session_waits WHERE session_id = ? ORDER BY created_at_ms ASC`, sessionID)
}

func (s *Store) MatchWaits(ctx context.Context, kind, key, sessionID string) ([]session.SessionWait, error) {
	q := `SELECT ` + waitColumns + ` FROM session_waits WHERE event_kind = ? AND (wait_key = '' OR wait_key = ?) AND arrived = 0`
	args := []any{kind, key}
	if sessionID != "" {
		q += ` AND session_id = ?`
		args = append(args, sessionID)
	}
	return s.queryWaits(ctx, q+` ORDER BY created_at_ms ASC`, args...)
}

func (s *Store) DueWaits(ctx context.Context, nowMs int64, limit int) ([]session.SessionWait, error) {
	if limit <= 0 {
		limit = 100
	}
	return s.queryWaits(ctx, `SELECT `+waitColumns+` FROM session_waits WHERE deadline_ms <= ? ORDER BY deadline_ms ASC LIMIT ?`, nowMs, limit)
}

func (s *Store) MarkWaitArrived(ctx context.Context, waitID string, payload json.RawMessage, nowMs int64) (bool, error) {
	res, err := s.db.ExecContext(ctx, s.rebind(`UPDATE session_waits SET arrived = 1, payload_json = ?, deadline_ms = ? WHERE wait_id = ? AND arrived = 0`), string(payload), nowMs, waitID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) ClaimWait(ctx context.Context, waitID, turnID string) (session.SessionWait, error) {
	w, err := scanWait(s.db.QueryRowContext(ctx, s.rebind(`SELECT `+waitColumns+` FROM session_waits WHERE wait_id = ?`), waitID))
	if errors.Is(err, sql.ErrNoRows) {
		return session.SessionWait{}, session.ErrWaitNotFound
	}
	if err != nil {
		return session.SessionWait{}, err
	}
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return session.SessionWait{}, err
	}
	defer tx.Rollback()
	_, status, err := s.lockTurn(ctx, tx, w.SessionID)
	if err != nil {
		return session.SessionWait{}, err
	}
	if session.TurnBusy(status) || status == session.TurnRewinding {
		return session.SessionWait{}, session.ErrTurnNotActive
	}
	w, err = scanWait(tx.QueryRowContext(ctx, s.rebind(`SELECT `+waitColumns+` FROM session_waits WHERE wait_id = ?`), waitID))
	if errors.Is(err, sql.ErrNoRows) {
		return session.SessionWait{}, session.ErrWaitNotFound
	}
	if err != nil {
		return session.SessionWait{}, err
	}
	res, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM session_waits WHERE wait_id = ?`), waitID)
	if err != nil {
		return session.SessionWait{}, err
	}
	if n, _ := res.RowsAffected(); n != 1 {
		return session.SessionWait{}, session.ErrWaitNotFound
	}
	leaseUntil := time.Now().UnixMilli() + session.DefaultTurnLeaseMs
	if _, err := tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET active_turn_id = ?, turn_status = 'running', turn_lease_until_ms = ?, turn_owner = ? WHERE session_id = ?`), turnID, leaseUntil, s.instanceID, w.SessionID); err != nil {
		return session.SessionWait{}, err
	}
	return w, tx.Commit()
}
