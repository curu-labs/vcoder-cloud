package storage

import (
	"context"
	"database/sql"
	"encoding/json"
	"errors"
	"fmt"
	"time"

	"github.com/curu-labs/agent-core/protocol"
	"github.com/curu-labs/agent-core/queue"
	"github.com/curu-labs/agent-core/session"
	"github.com/curu-labs/agent-core/tenant"
	"github.com/google/uuid"
)

func (s *Store) lockTurn(ctx context.Context, tx *sql.Tx, sessionID string) (string, session.TurnStatus, error) {
	res, err := tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET active_turn_id = active_turn_id WHERE session_id = ?`), sessionID)
	if err != nil {
		return "", "", err
	}
	if n, _ := res.RowsAffected(); n == 0 {
		return "", "", session.ErrSessionNotFound
	}
	var turnID string
	var status session.TurnStatus
	err = tx.QueryRowContext(ctx, s.rebind(`SELECT active_turn_id, turn_status FROM sessions WHERE session_id = ?`), sessionID).Scan(&turnID, &status)
	return turnID, status, err
}

func (s *Store) QueueIfBusy(ctx context.Context, sessionID string, item queue.QueuedItem) (string, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, err
	}
	defer tx.Rollback()
	turnID, status, err := s.lockTurn(ctx, tx, sessionID)
	if err != nil {
		return "", false, err
	}
	if status == session.TurnRewinding {
		if !session.RewindLeaseExpired(turnID, time.Now().UnixMilli()) {
			return "", false, session.ErrTurnNotActive
		}
		if _, err := tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET turn_status = 'idle', active_turn_id = '' WHERE session_id = ?`), sessionID); err != nil {
			return "", false, err
		}
		return "", false, tx.Commit()
	}
	if !session.TurnBusy(status) {
		return "", false, nil
	}
	if item.UUID == "" {
		item.UUID = uuid.NewString()
	}
	if item.Priority == "" {
		item.Priority = protocol.PriorityNext
	}
	_, err = tx.ExecContext(ctx, s.rebind(`INSERT INTO pending_messages (message_id, session_id, prompt, priority) VALUES (?, ?, ?, ?)`), item.UUID, sessionID, item.Prompt, string(item.Priority))
	if err != nil {
		return "", false, err
	}
	return turnID, true, tx.Commit()
}

func (s *Store) TryStartTurn(ctx context.Context, sessionID, turnID string) (bool, error) {
	leaseUntil := time.Now().UnixMilli() + session.DefaultTurnLeaseMs
	res, err := s.db.ExecContext(ctx, s.rebind(`UPDATE sessions SET active_turn_id = ?, turn_status = 'running', turn_lease_until_ms = ?, turn_owner = ? WHERE session_id = ? AND turn_status NOT IN ('running', 'awaiting_approval', 'awaiting_question', 'rewinding')`), turnID, leaseUntil, s.instanceID, sessionID)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n == 1, err
}

func (s *Store) RenewTurnLease(ctx context.Context, sessionID, turnID string, leaseUntilMs int64) error {
	if leaseUntilMs <= 0 {
		leaseUntilMs = time.Now().UnixMilli() + session.DefaultTurnLeaseMs
	}
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE sessions SET turn_lease_until_ms = ? WHERE session_id = ? AND active_turn_id = ? AND turn_status = 'running'`),
		leaseUntilMs, sessionID, turnID,
	)
	return err
}

func (s *Store) repairDanglingToolUsesTx(ctx context.Context, tx *sql.Tx, sessionID, turnID, reason string) {
	var leafID string
	if err := tx.QueryRowContext(ctx, s.rebind(`SELECT active_leaf_id FROM sessions WHERE session_id = ?`), sessionID).Scan(&leafID); err != nil || leafID == "" {
		return
	}
	var roleStr, blocksRaw string
	if err := tx.QueryRowContext(ctx, s.rebind(`SELECT role, blocks_json FROM entries WHERE id = ? AND session_id = ?`), leafID, sessionID).Scan(&roleStr, &blocksRaw); err != nil || session.Role(roleStr) != session.RoleAssistant {
		return
	}
	var blocks []session.ContentBlock
	if json.Unmarshal([]byte(blocksRaw), &blocks) != nil {
		return
	}
	var repairBlocks []session.ContentBlock
	for _, b := range blocks {
		if b.Type == "tool_use" && b.ToolCallID != "" {
			repairBlocks = append(repairBlocks, session.ContentBlock{
				Type:       "tool_result",
				ToolCallID: b.ToolCallID,
				Content:    reason,
				IsError:    true,
			})
		}
	}
	if len(repairBlocks) == 0 {
		return
	}
	rawRepair, err := json.Marshal(repairBlocks)
	if err != nil {
		return
	}
	var nextSeq int64
	_ = tx.QueryRowContext(ctx, s.rebind(`SELECT COALESCE(MAX(seq), 0) FROM events WHERE session_id = ?`), sessionID).Scan(&nextSeq)
	repairID := "msg_" + uuid.NewString()
	nowMs := time.Now().UnixMilli()
	if _, err := tx.ExecContext(
		ctx,
		s.rebind(`INSERT INTO entries (id, session_id, turn_id, event_seq, parent_id, role, subtype, blocks_json, streamed_thinking_json, preserved_json, created_at_ms) VALUES (?, ?, ?, ?, ?, ?, '', ?, '', '', ?)`),
		repairID, sessionID, turnID, nextSeq, leafID, string(session.RoleUser), string(rawRepair), nowMs,
	); err == nil {
		_, _ = tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET active_leaf_id = ? WHERE session_id = ?`), repairID, sessionID)
	}
}

func (s *Store) ReapOrphanedTurns(ctx context.Context, nowMs int64, startup bool) ([]session.ReapedTurn, error) {
	if s == nil {
		return nil, nil
	}
	if startup && !s.postgres {
		_, _ = s.db.ExecContext(ctx, s.rebind(`UPDATE sessions SET turn_status = 'idle', active_turn_id = '', turn_lease_until_ms = 0, turn_owner = '' WHERE turn_status = 'rewinding'`))
	}
	var rows *sql.Rows
	var err error
	if startup && !s.postgres {
		rows, err = s.db.QueryContext(
			ctx,
			s.rebind(`SELECT session_id, org_id, user_id, active_turn_id FROM sessions WHERE turn_status = 'running' LIMIT 200`),
		)
	} else {
		rows, err = s.db.QueryContext(
			ctx,
			s.rebind(`SELECT session_id, org_id, user_id, active_turn_id FROM sessions WHERE turn_status = 'running' AND turn_lease_until_ms > 0 AND turn_lease_until_ms <= ? LIMIT 100`),
			nowMs,
		)
	}
	if err != nil {
		return nil, err
	}
	type orphanCand struct {
		sessionID string
		orgID     string
		userID    string
		turnID    string
	}
	var cands []orphanCand
	for rows.Next() {
		var c orphanCand
		if err := rows.Scan(&c.sessionID, &c.orgID, &c.userID, &c.turnID); err == nil {
			cands = append(cands, c)
		}
	}
	rows.Close()
	if len(cands) == 0 {
		return nil, nil
	}

	var reaped []session.ReapedTurn
	for _, c := range cands {
		tx, terr := s.db.BeginTx(ctx, nil)
		if terr != nil {
			continue
		}
		active, status, lerr := s.lockTurn(ctx, tx, c.sessionID)
		if lerr != nil || status != session.TurnRunning || active != c.turnID {
			_ = tx.Rollback()
			continue
		}
		if !(startup && !s.postgres) {
			var leaseUntil int64
			if err := tx.QueryRowContext(ctx, s.rebind(`SELECT turn_lease_until_ms FROM sessions WHERE session_id = ?`), c.sessionID).Scan(&leaseUntil); err != nil || leaseUntil <= 0 || leaseUntil > nowMs {
				_ = tx.Rollback()
				continue
			}
		}
		var wasCancelled bool
		_ = tx.QueryRowContext(ctx, s.rebind(`SELECT EXISTS(SELECT 1 FROM turn_cancellations WHERE session_id = ? AND turn_id = ?)`), c.sessionID, c.turnID).Scan(&wasCancelled)
		finalStatus := session.TurnFailed
		reason := "control plane restarted or worker lease expired before turn completed"
		if wasCancelled {
			finalStatus = session.TurnCancelled
			reason = "turn cancelled before worker exited"
		}
		_, _ = tx.ExecContext(ctx, s.rebind(`DELETE FROM turn_checkpoints WHERE session_id = ? AND turn_id = ?`), c.sessionID, c.turnID)
		s.repairDanglingToolUsesTx(ctx, tx, c.sessionID, c.turnID, "[Tool execution interrupted: "+reason+"]")
		if _, uerr := tx.ExecContext(
			ctx,
			s.rebind(`UPDATE sessions SET turn_status = ?, turn_lease_until_ms = 0, turn_owner = '' WHERE session_id = ? AND active_turn_id = ?`),
			string(finalStatus), c.sessionID, c.turnID,
		); uerr != nil {
			_ = tx.Rollback()
			continue
		}
		if tx.Commit() == nil {
			reaped = append(reaped, session.ReapedTurn{
				SessionID:   c.sessionID,
				OrgID:       c.orgID,
				UserID:      c.userID,
				TurnID:      c.turnID,
				FinalStatus: finalStatus,
				Reason:      reason,
			})
		}
	}
	return reaped, nil
}

func (s *Store) RequestCancel(ctx context.Context, sessionID string) (string, bool, []string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", false, nil, err
	}
	defer tx.Rollback()
	turnID, status, err := s.lockTurn(ctx, tx, sessionID)
	if err != nil {
		return "", false, nil, err
	}
	if !session.TurnBusy(status) {
		return turnID, false, nil, nil
	}
	_, err = tx.ExecContext(ctx, s.rebind(`INSERT INTO turn_cancellations (session_id, turn_id) VALUES (?, ?) ON CONFLICT (session_id, turn_id) DO NOTHING`), sessionID, turnID)
	if err != nil {
		return "", false, nil, err
	}
	var leaseUntil int64
	_ = tx.QueryRowContext(ctx, s.rebind(`SELECT turn_lease_until_ms FROM sessions WHERE session_id = ?`), sessionID).Scan(&leaseUntil)
	deadRunningLease := status == session.TurnRunning && leaseUntil > 0 && leaseUntil <= time.Now().UnixMilli()
	if status != session.TurnRunning || deadRunningLease {
		if _, err = tx.ExecContext(ctx, s.rebind(`DELETE FROM turn_checkpoints WHERE session_id = ? AND turn_id = ?`), sessionID, turnID); err != nil {
			return "", false, nil, err
		}
		s.repairDanglingToolUsesTx(ctx, tx, sessionID, turnID, "[Tool execution cancelled by user]")
		if _, err = tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET turn_status = 'cancelled', turn_lease_until_ms = 0, turn_owner = '' WHERE session_id = ? AND active_turn_id = ?`), sessionID, turnID); err != nil {
			return "", false, nil, err
		}
	}
	rows, err := tx.QueryContext(ctx, s.rebind(`SELECT message_id FROM pending_messages WHERE session_id = ?`), sessionID)
	if err != nil {
		return "", false, nil, err
	}
	var removed []string
	for rows.Next() {
		var id string
		if err = rows.Scan(&id); err != nil {
			rows.Close()
			return "", false, nil, err
		}
		removed = append(removed, id)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return "", false, nil, err
	}
	if _, err = tx.ExecContext(ctx, s.rebind(`DELETE FROM pending_messages WHERE session_id = ?`), sessionID); err != nil {
		return "", false, nil, err
	}
	return turnID, true, removed, tx.Commit()
}

func (s *Store) TurnCancelled(ctx context.Context, sessionID, turnID string) (bool, error) {
	var active string
	var cancelled bool
	err := s.db.QueryRowContext(ctx, s.rebind(`SELECT active_turn_id, EXISTS(SELECT 1 FROM turn_cancellations WHERE session_id = ? AND turn_id = ?) FROM sessions WHERE session_id = ?`), sessionID, turnID, sessionID).Scan(&active, &cancelled)
	if err != nil {
		return true, err
	}
	return active != turnID || cancelled, nil
}

func (s *Store) FinishTurn(ctx context.Context, sessionID, turnID string, status session.TurnStatus) (session.TurnStatus, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return status, false, err
	}
	defer tx.Rollback()
	active, current, err := s.lockTurn(ctx, tx, sessionID)
	if err != nil {
		return status, false, err
	}
	if active != turnID || current != session.TurnRunning {
		return current, false, nil
	}
	var cancelled bool
	if err = tx.QueryRowContext(ctx, s.rebind(`SELECT EXISTS(SELECT 1 FROM turn_cancellations WHERE session_id = ? AND turn_id = ?)`), sessionID, turnID).Scan(&cancelled); err != nil {
		return status, false, err
	}
	if cancelled {
		status = session.TurnCancelled
	}
	if status == session.TurnCancelled || status == session.TurnFailed {
		s.repairDanglingToolUsesTx(ctx, tx, sessionID, turnID, "[Tool execution interrupted before completion]")
	}
	if _, err = tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET turn_status = ?, turn_lease_until_ms = 0, turn_owner = '' WHERE session_id = ? AND active_turn_id = ?`), string(status), sessionID, turnID); err != nil {
		return status, false, err
	}
	return status, true, tx.Commit()
}

func (s *Store) takeQueued(ctx context.Context, tx *sql.Tx, sessionID string, steering bool) ([]queue.QueuedItem, error) {
	query := `SELECT message_id, prompt, priority FROM pending_messages WHERE session_id = ?`
	if steering {
		query += ` AND priority <> 'later'`
	}
	query += ` ORDER BY CASE priority WHEN 'now' THEN 0 WHEN 'later' THEN 2 ELSE 1 END, seq_order`
	if !steering {
		query += ` LIMIT 1`
	}
	rows, err := tx.QueryContext(ctx, s.rebind(query), sessionID)
	if err != nil {
		return nil, err
	}
	var items []queue.QueuedItem
	for rows.Next() {
		var item queue.QueuedItem
		if err = rows.Scan(&item.UUID, &item.Prompt, &item.Priority); err != nil {
			rows.Close()
			return nil, err
		}
		items = append(items, item)
	}
	err = rows.Err()
	rows.Close()
	if err != nil {
		return nil, err
	}
	for _, item := range items {
		if _, err = tx.ExecContext(ctx, s.rebind(`DELETE FROM pending_messages WHERE message_id = ?`), item.UUID); err != nil {
			return nil, err
		}
	}
	return items, nil
}

func (s *Store) TakeSteering(ctx context.Context, sessionID, turnID string) ([]queue.QueuedItem, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer tx.Rollback()
	active, status, err := s.lockTurn(ctx, tx, sessionID)
	if err != nil {
		return nil, err
	}
	if active != turnID || status != session.TurnRunning {
		return nil, session.ErrTurnNotActive
	}
	var cancelled bool
	if err = tx.QueryRowContext(ctx, s.rebind(`SELECT EXISTS(SELECT 1 FROM turn_cancellations WHERE session_id = ? AND turn_id = ?)`), sessionID, turnID).Scan(&cancelled); err != nil {
		return nil, err
	}
	if cancelled {
		return nil, context.Canceled
	}
	items, err := s.takeQueued(ctx, tx, sessionID, true)
	if err != nil {
		return nil, err
	}
	return items, tx.Commit()
}

func (s *Store) StartQueuedTurn(ctx context.Context, sessionID, turnID string) (queue.QueuedItem, bool, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return queue.QueuedItem{}, false, err
	}
	defer tx.Rollback()
	_, status, err := s.lockTurn(ctx, tx, sessionID)
	if err != nil {
		return queue.QueuedItem{}, false, err
	}
	if session.TurnBusy(status) || status == session.TurnRewinding {
		return queue.QueuedItem{}, false, nil
	}
	items, err := s.takeQueued(ctx, tx, sessionID, false)
	if err != nil {
		return queue.QueuedItem{}, false, err
	}
	if len(items) == 0 {
		return queue.QueuedItem{}, false, nil
	}
	leaseUntil := time.Now().UnixMilli() + session.DefaultTurnLeaseMs
	if _, err = tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET active_turn_id = ?, turn_status = 'running', turn_lease_until_ms = ?, turn_owner = ? WHERE session_id = ?`), turnID, leaseUntil, s.instanceID, sessionID); err != nil {
		return queue.QueuedItem{}, false, err
	}
	return items[0], true, tx.Commit()
}

func (s *Store) Checkpoint(ctx context.Context, gateID string) (session.TurnCheckpoint, error) {
	var raw string
	err := s.db.QueryRowContext(ctx, s.rebind(`SELECT payload_json FROM turn_checkpoints WHERE gate_id = ?`), gateID).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return session.TurnCheckpoint{}, session.ErrCheckpointNotFound
	}
	if err != nil {
		return session.TurnCheckpoint{}, err
	}
	var cp session.TurnCheckpoint
	if err = json.Unmarshal([]byte(raw), &cp); err != nil {
		return cp, err
	}
	caller := tenant.FromContext(ctx)
	if caller.OrgID != cp.OrgID || caller.UserID != cp.UserID {
		return session.TurnCheckpoint{}, tenant.ErrForbidden
	}
	meta, err := s.GetSession(ctx, cp.SessionID)
	if err != nil {
		return session.TurnCheckpoint{}, err
	}
	if meta.ActiveTurnID != cp.TurnID || (meta.TurnStatus != session.TurnAwaitingApproval && meta.TurnStatus != session.TurnAwaitingQuestion) {
		return session.TurnCheckpoint{}, session.ErrTurnNotActive
	}
	return cp, nil
}

func (s *Store) ActiveCheckpoint(ctx context.Context, sessionID string) (*session.TurnCheckpoint, error) {
	meta, err := s.GetSession(ctx, sessionID)
	if err != nil {
		return nil, err
	}
	if meta.ActiveTurnID == "" || (meta.TurnStatus != session.TurnAwaitingApproval && meta.TurnStatus != session.TurnAwaitingQuestion) {
		return nil, nil
	}
	var raw string
	err = s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT payload_json FROM turn_checkpoints WHERE session_id = ? AND turn_id = ? ORDER BY created_at_ms DESC LIMIT 1`),
		sessionID,
		meta.ActiveTurnID,
	).Scan(&raw)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var cp session.TurnCheckpoint
	if err := json.Unmarshal([]byte(raw), &cp); err != nil {
		return nil, err
	}
	return &cp, nil
}

func (s *Store) ListQueuedMessages(ctx context.Context, sessionID string) ([]queue.QueuedItem, error) {
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT message_id, prompt, priority FROM pending_messages WHERE session_id = ? ORDER BY CASE priority WHEN 'now' THEN 0 WHEN 'later' THEN 2 ELSE 1 END, seq_order`),
		sessionID,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var items []queue.QueuedItem
	for rows.Next() {
		var item queue.QueuedItem
		if err := rows.Scan(&item.UUID, &item.Prompt, &item.Priority); err != nil {
			return nil, err
		}
		items = append(items, item)
	}
	return items, rows.Err()
}

func (s *Store) EnsureTurnIdle(ctx context.Context, sessionID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	active, status, err := s.lockTurn(ctx, tx, sessionID)
	if err != nil {
		return err
	}
	if session.TurnBusy(status) || (status == session.TurnRewinding && !session.RewindLeaseExpired(active, time.Now().UnixMilli())) {
		return session.ErrTurnNotActive
	}
	return tx.Commit()
}

func (s *Store) BeginRewind(ctx context.Context, sessionID, toEntryID string, rewindConversation bool) (string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return "", err
	}
	defer func() { _ = tx.Rollback() }()

	active, status, err := s.lockTurn(ctx, tx, sessionID)
	if err != nil {
		return "", err
	}
	nowMs := time.Now().UnixMilli()
	if session.TurnBusy(status) || (status == session.TurnRewinding && !session.RewindLeaseExpired(active, nowMs)) {
		return "", session.ErrTurnNotActive
	}
	if rewindConversation && toEntryID != "" {
		var exists int
		err := tx.QueryRowContext(ctx, s.rebind(`SELECT 1 FROM entries WHERE id = ? AND session_id = ?`), toEntryID, sessionID).Scan(&exists)
		if errors.Is(err, sql.ErrNoRows) {
			return "", session.ErrEntryNotFound
		}
		if err != nil {
			return "", err
		}
	}

	rewindID := fmt.Sprintf("rewind_%d_%s", nowMs, uuid.NewString()[:8])
	if _, err := tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET active_turn_id = ?, turn_status = 'rewinding' WHERE session_id = ?`), rewindID, sessionID); err != nil {
		return "", err
	}
	if err := tx.Commit(); err != nil {
		return "", err
	}
	return rewindID, nil
}

func (s *Store) CompleteRewind(ctx context.Context, sessionID, rewindID, toEntryID string, rewindConversation bool) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	active, status, err := s.lockTurn(ctx, tx, sessionID)
	if err != nil {
		return err
	}
	if status != session.TurnRewinding || active != rewindID {
		return session.ErrTurnNotActive
	}
	if rewindConversation {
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
		if _, err := tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET active_leaf_id = ?, turn_status = 'idle', active_turn_id = '' WHERE session_id = ? AND active_turn_id = ?`), toEntryID, sessionID, rewindID); err != nil {
			return err
		}
	} else {
		if _, err := tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET turn_status = 'idle', active_turn_id = '' WHERE session_id = ? AND active_turn_id = ?`), sessionID, rewindID); err != nil {
			return err
		}
	}
	return tx.Commit()
}

func (s *Store) AbortRewind(ctx context.Context, sessionID, rewindID string) error {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()

	active, status, err := s.lockTurn(ctx, tx, sessionID)
	if err != nil {
		return err
	}
	if status != session.TurnRewinding || active != rewindID {
		return nil
	}
	if _, err := tx.ExecContext(ctx, s.rebind(`UPDATE sessions SET turn_status = 'idle', active_turn_id = '' WHERE session_id = ? AND active_turn_id = ?`), sessionID, rewindID); err != nil {
		return err
	}
	return tx.Commit()
}

func (s *Store) RemoveQueuedMessage(ctx context.Context, sessionID, messageID string) (bool, error) {
	res, err := s.db.ExecContext(ctx, s.rebind(`DELETE FROM pending_messages WHERE session_id = ? AND message_id = ?`), sessionID, messageID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) ClearQueuedMessages(ctx context.Context, sessionID string) ([]string, error) {
	tx, err := s.db.BeginTx(ctx, nil)
	if err != nil {
		return nil, err
	}
	defer func() { _ = tx.Rollback() }()

	rows, err := tx.QueryContext(ctx, s.rebind(`SELECT message_id FROM pending_messages WHERE session_id = ?`), sessionID)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			rows.Close()
			return nil, err
		}
		ids = append(ids, id)
	}
	if err := rows.Err(); err != nil {
		rows.Close()
		return nil, err
	}
	rows.Close()

	if len(ids) > 0 {
		if _, err := tx.ExecContext(ctx, s.rebind(`DELETE FROM pending_messages WHERE session_id = ?`), sessionID); err != nil {
			return nil, err
		}
	}
	if err := tx.Commit(); err != nil {
		return nil, err
	}
	return ids, nil
}

func (s *Store) SteerQueuedMessage(ctx context.Context, sessionID, messageID string) (bool, error) {
	res, err := s.db.ExecContext(ctx, s.rebind(`UPDATE pending_messages SET priority = 'now' WHERE session_id = ? AND message_id = ?`), sessionID, messageID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}

func (s *Store) UpdateQueuedMessage(ctx context.Context, sessionID, messageID, prompt string) (bool, error) {
	res, err := s.db.ExecContext(ctx, s.rebind(`UPDATE pending_messages SET prompt = ? WHERE session_id = ? AND message_id = ?`), prompt, sessionID, messageID)
	if err != nil {
		return false, err
	}
	n, _ := res.RowsAffected()
	return n > 0, nil
}
