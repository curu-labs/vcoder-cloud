package cloudtask

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/auth"
)

var ErrTaskNotFound = errors.New("cloud coding task not found")

type TaskStatus string

const (
	TaskWakingWorkspace   TaskStatus = "waking_workspace"
	TaskPreparingWorktree TaskStatus = "preparing_worktree"
	TaskRunning           TaskStatus = "running"
	TaskAwaitingApproval  TaskStatus = "awaiting_approval"
	TaskAwaitingQuestion  TaskStatus = "awaiting_question"
	TaskCompleted         TaskStatus = "completed"
	TaskFailed            TaskStatus = "failed"
	TaskCancelled         TaskStatus = "cancelled"
)

// IsTerminal reports whether the task has finished and no further turns should execute.
func (s TaskStatus) IsTerminal() bool {
	return s == TaskCompleted || s == TaskFailed || s == TaskCancelled
}

type Task struct {
	TaskID          string     `json:"task_id"`
	OrgID           string     `json:"org_id"`
	UserID          string     `json:"user_id"`
	SessionID       string     `json:"session_id"`
	WorkspaceOwner  string     `json:"workspace_owner"`
	WorkspaceName   string     `json:"workspace_name"`
	RunnerID        string     `json:"runner_id"`
	RepoPath        string     `json:"repo_path"`
	BaseBranch      string     `json:"base_branch"`
	WorktreeSlug    string     `json:"worktree_slug"`
	WorktreePath    string     `json:"worktree_path"`
	BranchName      string     `json:"branch_name"`
	Title           string     `json:"title"`
	Prompt          string     `json:"prompt"`
	Model           string     `json:"model,omitempty"`
	Status          TaskStatus `json:"status"`
	Version         int64      `json:"version,omitempty"`
	CoderWebIDEURL  string     `json:"coder_web_ide_url,omitempty"`
	VSCodeRemoteURI string     `json:"vscode_remote_uri,omitempty"`
	PRURL           string     `json:"pr_url,omitempty"`
	Summary         string     `json:"summary,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
	InputTokens     int64      `json:"input_tokens,omitempty"`
	OutputTokens    int64      `json:"output_tokens,omitempty"`
	LLMCalls        int64      `json:"llm_calls,omitempty"`
	WebhookURL      string     `json:"webhook_url,omitempty"`
	CreatedAtMs     int64      `json:"created_at_ms"`
	UpdatedAtMs     int64      `json:"updated_at_ms"`
}

// ReapedProvisioningTask captures a stale provisioning task transitioned to
// failed by the reaper along with its encrypted webhook secret for notification.
type ReapedProvisioningTask struct {
	Task             Task
	WebhookSecretEnc string
}

type TaskStore struct {
	db       *sql.DB
	postgres bool
	seqMu    sync.Mutex
}

func NewTaskStore(db *sql.DB, postgres bool) (*TaskStore, error) {
	if db == nil {
		return nil, errors.New("task store requires non-nil database")
	}
	s := &TaskStore{db: db, postgres: postgres}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	if err := s.migrateEventsAndGates(); err != nil {
		return nil, err
	}
	return s, nil
}

// IsPostgres reports whether the underlying database uses PostgreSQL.
func (s *TaskStore) IsPostgres() bool {
	return s != nil && s.postgres
}

func (s *TaskStore) rebind(q string) string {
	if !s.postgres {
		return q
	}
	var b strings.Builder
	idx := 1
	for i := 0; i < len(q); i++ {
		if q[i] == '?' {
			b.WriteByte('$')
			b.WriteString(strconv.Itoa(idx))
			idx++
		} else {
			b.WriteByte(q[i])
		}
	}
	return b.String()
}

func (s *TaskStore) migrate() error {
	stmts := []string{
		`CREATE TABLE IF NOT EXISTS vcoder_cloud_tasks (
			task_id TEXT PRIMARY KEY,
			org_id TEXT NOT NULL,
			user_id TEXT NOT NULL,
			session_id TEXT NOT NULL,
			workspace_owner TEXT NOT NULL DEFAULT '',
			workspace_name TEXT NOT NULL DEFAULT '',
			runner_id TEXT NOT NULL,
			repo_path TEXT NOT NULL DEFAULT '',
			base_branch TEXT NOT NULL DEFAULT 'main',
			worktree_slug TEXT NOT NULL DEFAULT '',
			worktree_path TEXT NOT NULL DEFAULT '',
			branch_name TEXT NOT NULL DEFAULT '',
			title TEXT NOT NULL DEFAULT '',
			prompt TEXT NOT NULL DEFAULT '',
			model TEXT NOT NULL DEFAULT '',
			status TEXT NOT NULL,
			version BIGINT NOT NULL DEFAULT 1,
			coder_web_ide_url TEXT NOT NULL DEFAULT '',
			vscode_remote_uri TEXT NOT NULL DEFAULT '',
			pr_url TEXT NOT NULL DEFAULT '',
			summary TEXT NOT NULL DEFAULT '',
			last_error TEXT NOT NULL DEFAULT '',
			enc_secrets_json TEXT NOT NULL DEFAULT '',
			webhook_url TEXT NOT NULL DEFAULT '',
			webhook_secret_enc TEXT NOT NULL DEFAULT '',
			input_tokens BIGINT NOT NULL DEFAULT 0,
			output_tokens BIGINT NOT NULL DEFAULT 0,
			llm_calls BIGINT NOT NULL DEFAULT 0,
			created_at_ms BIGINT NOT NULL,
			updated_at_ms BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_vcoder_cloud_tasks_owner ON vcoder_cloud_tasks (org_id, user_id, created_at_ms DESC)`,
		`CREATE INDEX IF NOT EXISTS idx_vcoder_cloud_tasks_session ON vcoder_cloud_tasks (session_id)`,
		`CREATE INDEX IF NOT EXISTS idx_vcoder_cloud_tasks_status_updated ON vcoder_cloud_tasks (status, updated_at_ms)`,
	}
	for _, st := range stmts {
		if _, err := s.db.Exec(st); err != nil {
			return fmt.Errorf("migrate vcoder_cloud_tasks: %w", err)
		}
	}
	// Backfill columns for databases created before multi-replica persistence, usage tracking & optimistic CAS versioning.
	_, _ = s.db.Exec(`ALTER TABLE vcoder_cloud_tasks ADD COLUMN enc_secrets_json TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE vcoder_cloud_tasks ADD COLUMN webhook_url TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE vcoder_cloud_tasks ADD COLUMN webhook_secret_enc TEXT NOT NULL DEFAULT ''`)
	_, _ = s.db.Exec(`ALTER TABLE vcoder_cloud_tasks ADD COLUMN input_tokens BIGINT NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE vcoder_cloud_tasks ADD COLUMN output_tokens BIGINT NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE vcoder_cloud_tasks ADD COLUMN llm_calls BIGINT NOT NULL DEFAULT 0`)
	_, _ = s.db.Exec(`ALTER TABLE vcoder_cloud_tasks ADD COLUMN version BIGINT NOT NULL DEFAULT 1`)
	_, _ = s.db.Exec(`ALTER TABLE vcoder_cloud_tasks ADD COLUMN model TEXT NOT NULL DEFAULT ''`)
	return nil
}

const taskSelectCols = `task_id, org_id, user_id, session_id, workspace_owner, workspace_name, runner_id,
	repo_path, base_branch, worktree_slug, worktree_path, branch_name, title, prompt, model,
	status, version, coder_web_ide_url, vscode_remote_uri, pr_url, summary, last_error,
	input_tokens, output_tokens, llm_calls, webhook_url, created_at_ms, updated_at_ms`

// Save inserts a new task or updates an active (non-terminal) task row, bumping
// its monotonic version. Once a task has reached a terminal state (completed,
// failed, cancelled), Save refuses to overwrite it so late steer/provision/cancel
// writes can never reopen or clobber a finished task.
func (s *TaskStore) Save(ctx context.Context, t Task) error {
	nowMs := time.Now().UnixMilli()
	if t.CreatedAtMs == 0 {
		t.CreatedAtMs = nowMs
	}
	t.UpdatedAtMs = nowMs
	if t.Version <= 0 {
		t.Version = 1
	}
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO vcoder_cloud_tasks (
			task_id, org_id, user_id, session_id, workspace_owner, workspace_name, runner_id,
			repo_path, base_branch, worktree_slug, worktree_path, branch_name, title, prompt, model,
			status, version, coder_web_ide_url, vscode_remote_uri, pr_url, summary, last_error,
			webhook_url, created_at_ms, updated_at_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (task_id) DO UPDATE SET
			session_id = EXCLUDED.session_id,
			workspace_owner = EXCLUDED.workspace_owner,
			workspace_name = EXCLUDED.workspace_name,
			runner_id = EXCLUDED.runner_id,
			worktree_slug = EXCLUDED.worktree_slug,
			worktree_path = EXCLUDED.worktree_path,
			branch_name = EXCLUDED.branch_name,
			model = CASE WHEN EXCLUDED.model != '' THEN EXCLUDED.model ELSE vcoder_cloud_tasks.model END,
			status = EXCLUDED.status,
			version = vcoder_cloud_tasks.version + 1,
			coder_web_ide_url = EXCLUDED.coder_web_ide_url,
			vscode_remote_uri = EXCLUDED.vscode_remote_uri,
			pr_url = EXCLUDED.pr_url,
			summary = EXCLUDED.summary,
			last_error = EXCLUDED.last_error,
			webhook_url = CASE WHEN EXCLUDED.webhook_url != '' THEN EXCLUDED.webhook_url ELSE vcoder_cloud_tasks.webhook_url END,
			updated_at_ms = EXCLUDED.updated_at_ms
		WHERE vcoder_cloud_tasks.org_id = EXCLUDED.org_id
		  AND vcoder_cloud_tasks.user_id = EXCLUDED.user_id
		  AND vcoder_cloud_tasks.status NOT IN ('completed', 'failed', 'cancelled')`),
		t.TaskID, t.OrgID, t.UserID, t.SessionID, t.WorkspaceOwner, t.WorkspaceName, t.RunnerID,
		t.RepoPath, t.BaseBranch, t.WorktreeSlug, t.WorktreePath, t.BranchName, t.Title, t.Prompt, t.Model,
		string(t.Status), t.Version, t.CoderWebIDEURL, t.VSCodeRemoteURI, t.PRURL, t.Summary, t.LastError,
		t.WebhookURL, t.CreatedAtMs, t.UpdatedAtMs,
	)
	return err
}

// CompareAndSave performs an optimistic CAS update on an active (non-terminal)
// task matching `expectedVersion`, bumping `version` by 1. Returns (false, nil)
// if the task was concurrently updated or already transitioned to a terminal state.
func (s *TaskStore) CompareAndSave(ctx context.Context, expectedVersion int64, t Task) (Task, bool, error) {
	nowMs := time.Now().UnixMilli()
	t.UpdatedAtMs = nowMs
	res, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE vcoder_cloud_tasks SET
			session_id = ?,
			workspace_owner = ?,
			workspace_name = ?,
			runner_id = ?,
			worktree_slug = ?,
			worktree_path = ?,
			branch_name = ?,
			status = ?,
			version = version + 1,
			coder_web_ide_url = ?,
			vscode_remote_uri = ?,
			pr_url = ?,
			summary = ?,
			last_error = ?,
			updated_at_ms = ?
		WHERE task_id = ? AND org_id = ? AND user_id = ? AND version = ?
		  AND status NOT IN ('completed', 'failed', 'cancelled')`),
		t.SessionID, t.WorkspaceOwner, t.WorkspaceName, t.RunnerID,
		t.WorktreeSlug, t.WorktreePath, t.BranchName, string(t.Status),
		t.CoderWebIDEURL, t.VSCodeRemoteURI, t.PRURL, t.Summary, t.LastError,
		t.UpdatedAtMs,
		strings.TrimSpace(t.TaskID), t.OrgID, t.UserID, expectedVersion,
	)
	if err != nil {
		return Task{}, false, err
	}
	n, err := res.RowsAffected()
	if err != nil {
		return Task{}, false, err
	}
	if n == 0 {
		return Task{}, false, nil
	}
	t.Version = expectedVersion + 1
	return t, true, nil
}

// TransitionNonTerminal atomically transitions an active (non-terminal) task to
// `status`, clearing secrets if the new status is terminal. Returns (false, nil)
// when the task is already terminal or does not exist.
func (s *TaskStore) TransitionNonTerminal(ctx context.Context, orgID, userID, taskID string, status TaskStatus, summary, lastErr string) (bool, error) {
	nowMs := time.Now().UnixMilli()
	clearSecretsExpr := "enc_secrets_json"
	if status.IsTerminal() {
		clearSecretsExpr = "''"
	}
	q := fmt.Sprintf(`UPDATE vcoder_cloud_tasks SET
		status = ?,
		summary = CASE WHEN ? != '' THEN ? ELSE summary END,
		last_error = CASE WHEN ? != '' THEN ? ELSE last_error END,
		enc_secrets_json = %s,
		version = version + 1,
		updated_at_ms = ?
	WHERE task_id = ? AND org_id = ? AND user_id = ?
	  AND status NOT IN ('completed', 'failed', 'cancelled')`, clearSecretsExpr)
	res, err := s.db.ExecContext(
		ctx,
		s.rebind(q),
		string(status), summary, summary, lastErr, lastErr, nowMs,
		strings.TrimSpace(taskID), orgID, userID,
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// TransitionToRunningIfNoPendingGate atomically transitions an active
// (non-terminal) task to running only when no pending approval/question gates
// remain for its session. This prevents an approve/steer handler from clobbering
// either a terminal transition or a newly emitted follow-up gate.
func (s *TaskStore) TransitionToRunningIfNoPendingGate(ctx context.Context, orgID, userID, taskID, sessionID string) (bool, error) {
	nowMs := time.Now().UnixMilli()
	res, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE vcoder_cloud_tasks SET
			status = 'running',
			version = version + 1,
			updated_at_ms = ?
		WHERE task_id = ? AND org_id = ? AND user_id = ?
		  AND status NOT IN ('completed', 'failed', 'cancelled')
		  AND NOT EXISTS (
		    SELECT 1 FROM vcoder_cloud_task_gates
		    WHERE session_id = ? AND status = 'pending'
		  )`),
		nowMs, strings.TrimSpace(taskID), orgID, userID, strings.TrimSpace(sessionID),
	)
	if err != nil {
		return false, err
	}
	n, err := res.RowsAffected()
	return n > 0, err
}

// UpdatePR records the published PR URL and branch name without overwriting
// concurrent status/summary/error transitions.
func (s *TaskStore) UpdatePR(ctx context.Context, orgID, userID, taskID, prURL, branchName string) error {
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE vcoder_cloud_tasks SET
			pr_url = ?,
			branch_name = CASE WHEN ? != '' THEN ? ELSE branch_name END,
			updated_at_ms = ?
		WHERE task_id = ? AND org_id = ? AND user_id = ?`),
		strings.TrimSpace(prURL), strings.TrimSpace(branchName), strings.TrimSpace(branchName),
		time.Now().UnixMilli(), strings.TrimSpace(taskID), orgID, userID,
	)
	return err
}

// ReapStaleProvisioning atomically fails tasks stuck in waking_workspace or
// preparing_worktree whose updated_at_ms <= cutoffMs, clearing their encrypted
// LLM/Forge secrets and returning them (with webhook secrets) for notification.
func (s *TaskStore) ReapStaleProvisioning(ctx context.Context, cutoffMs int64, limit int, reason string) ([]ReapedProvisioningTask, error) {
	if limit <= 0 || limit > 200 {
		limit = 50
	}
	if strings.TrimSpace(reason) == "" {
		reason = "workspace provisioning timed out or control plane restarted before execution began"
	}
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT `+taskSelectCols+`, webhook_secret_enc
			FROM vcoder_cloud_tasks
			WHERE status IN ('waking_workspace', 'preparing_worktree')
			  AND updated_at_ms <= ?
			ORDER BY updated_at_ms ASC
			LIMIT ?`),
		cutoffMs, limit,
	)
	if err != nil {
		return nil, err
	}
	var cands []ReapedProvisioningTask
	for rows.Next() {
		var t Task
		var st, whSec string
		if serr := rows.Scan(
			&t.TaskID, &t.OrgID, &t.UserID, &t.SessionID, &t.WorkspaceOwner, &t.WorkspaceName, &t.RunnerID,
			&t.RepoPath, &t.BaseBranch, &t.WorktreeSlug, &t.WorktreePath, &t.BranchName, &t.Title, &t.Prompt, &t.Model,
			&st, &t.Version, &t.CoderWebIDEURL, &t.VSCodeRemoteURI, &t.PRURL, &t.Summary, &t.LastError,
			&t.InputTokens, &t.OutputTokens, &t.LLMCalls, &t.WebhookURL, &t.CreatedAtMs, &t.UpdatedAtMs,
			&whSec,
		); serr == nil {
			t.Status = TaskStatus(st)
			cands = append(cands, ReapedProvisioningTask{Task: t, WebhookSecretEnc: whSec})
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
	var reaped []ReapedProvisioningTask
	for _, c := range cands {
		res, uerr := s.db.ExecContext(
			ctx,
			s.rebind(`UPDATE vcoder_cloud_tasks
				SET status = 'failed',
				    last_error = ?,
				    enc_secrets_json = '',
				    version = version + 1,
				    updated_at_ms = ?
				WHERE task_id = ?
				  AND version = ?
				  AND status IN ('waking_workspace', 'preparing_worktree')`),
			reason, nowMs, c.Task.TaskID, c.Task.Version,
		)
		if uerr != nil {
			continue
		}
		if n, _ := res.RowsAffected(); n == 1 {
			c.Task.Status = TaskFailed
			c.Task.LastError = reason
			c.Task.Version++
			c.Task.UpdatedAtMs = nowMs
			reaped = append(reaped, c)
		}
	}
	return reaped, nil
}

func (s *TaskStore) SaveSecretsAndWebhook(ctx context.Context, caller auth.Principal, taskID, encSecrets, webhookURL, webhookSecretEnc string) error {
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE vcoder_cloud_tasks
			SET enc_secrets_json = ?, webhook_url = ?, webhook_secret_enc = ?, updated_at_ms = ?
			WHERE task_id = ? AND org_id = ? AND user_id = ?`),
		encSecrets, webhookURL, webhookSecretEnc, time.Now().UnixMilli(),
		strings.TrimSpace(taskID), caller.OrgID, caller.UserID,
	)
	return err
}

func (s *TaskStore) ClearSecrets(ctx context.Context, sessionID string) error {
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE vcoder_cloud_tasks SET enc_secrets_json = '' WHERE session_id = ?`),
		strings.TrimSpace(sessionID),
	)
	return err
}

func (s *TaskStore) ClearWebhookSecret(ctx context.Context, sessionID string) error {
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE vcoder_cloud_tasks SET webhook_secret_enc = '' WHERE session_id = ?`),
		strings.TrimSpace(sessionID),
	)
	return err
}

func (s *TaskStore) AddUsage(ctx context.Context, sessionID string, inputTokens, outputTokens int) error {
	if inputTokens <= 0 && outputTokens <= 0 {
		return nil
	}
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE vcoder_cloud_tasks
			SET input_tokens = input_tokens + ?,
			    output_tokens = output_tokens + ?,
			    llm_calls = llm_calls + 1,
			    updated_at_ms = ?
			WHERE session_id = ?`),
		inputTokens, outputTokens, time.Now().UnixMilli(), strings.TrimSpace(sessionID),
	)
	return err
}

// RecordProxyCall increments llm_calls (and any parsed token usage) for a
// `/v1/llm-proxy` request against `taskID`.
func (s *TaskStore) RecordProxyCall(ctx context.Context, orgID, userID, taskID string, inputTokens, outputTokens int) error {
	if inputTokens < 0 {
		inputTokens = 0
	}
	if outputTokens < 0 {
		outputTokens = 0
	}
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`UPDATE vcoder_cloud_tasks
			SET input_tokens = input_tokens + ?,
			    output_tokens = output_tokens + ?,
			    llm_calls = llm_calls + 1,
			    updated_at_ms = ?
			WHERE task_id = ? AND org_id = ? AND user_id = ?`),
		inputTokens, outputTokens, time.Now().UnixMilli(), strings.TrimSpace(taskID), orgID, userID,
	)
	return err
}

func scanTaskRow(r interface{ Scan(...any) error }) (Task, error) {
	var t Task
	var st string
	err := r.Scan(
		&t.TaskID, &t.OrgID, &t.UserID, &t.SessionID, &t.WorkspaceOwner, &t.WorkspaceName, &t.RunnerID,
		&t.RepoPath, &t.BaseBranch, &t.WorktreeSlug, &t.WorktreePath, &t.BranchName, &t.Title, &t.Prompt, &t.Model,
		&st, &t.Version, &t.CoderWebIDEURL, &t.VSCodeRemoteURI, &t.PRURL, &t.Summary, &t.LastError,
		&t.InputTokens, &t.OutputTokens, &t.LLMCalls, &t.WebhookURL, &t.CreatedAtMs, &t.UpdatedAtMs,
	)
	t.Status = TaskStatus(st)
	return t, err
}

func (s *TaskStore) Get(ctx context.Context, caller auth.Principal, taskID string) (Task, error) {
	row := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT `+taskSelectCols+` FROM vcoder_cloud_tasks WHERE task_id = ? AND org_id = ? AND user_id = ?`),
		strings.TrimSpace(taskID), caller.OrgID, caller.UserID,
	)
	t, err := scanTaskRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Task{}, ErrTaskNotFound
	}
	return t, err
}

// GetWithSecrets loads a task and its encrypted secrets strictly scoped to (orgID, userID, taskID).
func (s *TaskStore) GetWithSecrets(ctx context.Context, caller auth.Principal, taskID string) (Task, string, string, error) {
	row := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT `+taskSelectCols+`, enc_secrets_json, webhook_secret_enc FROM vcoder_cloud_tasks WHERE task_id = ? AND org_id = ? AND user_id = ?`),
		strings.TrimSpace(taskID), caller.OrgID, caller.UserID,
	)
	var t Task
	var st, encSecrets, webhookSecretEnc string
	err := row.Scan(
		&t.TaskID, &t.OrgID, &t.UserID, &t.SessionID, &t.WorkspaceOwner, &t.WorkspaceName, &t.RunnerID,
		&t.RepoPath, &t.BaseBranch, &t.WorktreeSlug, &t.WorktreePath, &t.BranchName, &t.Title, &t.Prompt, &t.Model,
		&st, &t.Version, &t.CoderWebIDEURL, &t.VSCodeRemoteURI, &t.PRURL, &t.Summary, &t.LastError,
		&t.InputTokens, &t.OutputTokens, &t.LLMCalls, &t.WebhookURL, &t.CreatedAtMs, &t.UpdatedAtMs,
		&encSecrets, &webhookSecretEnc,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Task{}, "", "", ErrTaskNotFound
	}
	if err != nil {
		return Task{}, "", "", err
	}
	t.Status = TaskStatus(st)
	return t, encSecrets, webhookSecretEnc, nil
}

// GetBySession loads the task and its encrypted secrets for a session, strictly
// scoped to (orgID, userID) when orgID/userID are provided.
func (s *TaskStore) GetBySession(ctx context.Context, sessionID, orgID, userID string) (Task, string, string, bool, error) {
	q := `SELECT ` + taskSelectCols + `, enc_secrets_json, webhook_secret_enc FROM vcoder_cloud_tasks WHERE session_id = ?`
	args := []any{strings.TrimSpace(sessionID)}
	if orgID != "" && userID != "" {
		q += ` AND org_id = ? AND user_id = ?`
		args = append(args, orgID, userID)
	}
	row := s.db.QueryRowContext(ctx, s.rebind(q), args...)
	var t Task
	var st, encSecrets, webhookSecretEnc string
	err := row.Scan(
		&t.TaskID, &t.OrgID, &t.UserID, &t.SessionID, &t.WorkspaceOwner, &t.WorkspaceName, &t.RunnerID,
		&t.RepoPath, &t.BaseBranch, &t.WorktreeSlug, &t.WorktreePath, &t.BranchName, &t.Title, &t.Prompt, &t.Model,
		&st, &t.Version, &t.CoderWebIDEURL, &t.VSCodeRemoteURI, &t.PRURL, &t.Summary, &t.LastError,
		&t.InputTokens, &t.OutputTokens, &t.LLMCalls, &t.WebhookURL, &t.CreatedAtMs, &t.UpdatedAtMs,
		&encSecrets, &webhookSecretEnc,
	)
	if errors.Is(err, sql.ErrNoRows) {
		return Task{}, "", "", false, nil
	}
	if err != nil {
		return Task{}, "", "", false, err
	}
	t.Status = TaskStatus(st)
	return t, encSecrets, webhookSecretEnc, true, nil
}

func (s *TaskStore) List(ctx context.Context, caller auth.Principal, limit int) ([]Task, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT `+taskSelectCols+` FROM vcoder_cloud_tasks WHERE org_id = ? AND user_id = ? ORDER BY created_at_ms DESC LIMIT ?`),
		caller.OrgID, caller.UserID, limit,
	)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := []Task{}
	for rows.Next() {
		t, err := scanTaskRow(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, t)
	}
	return out, rows.Err()
}
