package cloudtask

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/tenant"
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
	Status          TaskStatus `json:"status"`
	CoderWebIDEURL  string     `json:"coder_web_ide_url,omitempty"`
	VSCodeRemoteURI string     `json:"vscode_remote_uri,omitempty"`
	PRURL           string     `json:"pr_url,omitempty"`
	Summary         string     `json:"summary,omitempty"`
	LastError       string     `json:"last_error,omitempty"`
	CreatedAtMs     int64      `json:"created_at_ms"`
	UpdatedAtMs     int64      `json:"updated_at_ms"`
}

type TaskStore struct {
	db       *sql.DB
	postgres bool
}

func NewTaskStore(db *sql.DB, postgres bool) (*TaskStore, error) {
	if db == nil {
		return nil, errors.New("task store requires non-nil database")
	}
	s := &TaskStore{db: db, postgres: postgres}
	if err := s.migrate(); err != nil {
		return nil, err
	}
	return s, nil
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
			status TEXT NOT NULL,
			coder_web_ide_url TEXT NOT NULL DEFAULT '',
			vscode_remote_uri TEXT NOT NULL DEFAULT '',
			pr_url TEXT NOT NULL DEFAULT '',
			summary TEXT NOT NULL DEFAULT '',
			last_error TEXT NOT NULL DEFAULT '',
			created_at_ms BIGINT NOT NULL,
			updated_at_ms BIGINT NOT NULL
		)`,
		`CREATE INDEX IF NOT EXISTS idx_vcoder_cloud_tasks_owner ON vcoder_cloud_tasks (org_id, user_id, created_at_ms DESC)`,
	}
	for _, st := range stmts {
		if _, err := s.db.Exec(st); err != nil {
			return fmt.Errorf("migrate vcoder_cloud_tasks: %w", err)
		}
	}
	return nil
}

func (s *TaskStore) Save(ctx context.Context, t Task) error {
	nowMs := time.Now().UnixMilli()
	if t.CreatedAtMs == 0 {
		t.CreatedAtMs = nowMs
	}
	t.UpdatedAtMs = nowMs
	_, err := s.db.ExecContext(
		ctx,
		s.rebind(`INSERT INTO vcoder_cloud_tasks (
			task_id, org_id, user_id, session_id, workspace_owner, workspace_name, runner_id,
			repo_path, base_branch, worktree_slug, worktree_path, branch_name, title, prompt,
			status, coder_web_ide_url, vscode_remote_uri, pr_url, summary, last_error, created_at_ms, updated_at_ms
		) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT (task_id) DO UPDATE SET
			session_id = EXCLUDED.session_id,
			workspace_owner = EXCLUDED.workspace_owner,
			workspace_name = EXCLUDED.workspace_name,
			runner_id = EXCLUDED.runner_id,
			worktree_slug = EXCLUDED.worktree_slug,
			worktree_path = EXCLUDED.worktree_path,
			branch_name = EXCLUDED.branch_name,
			status = EXCLUDED.status,
			coder_web_ide_url = EXCLUDED.coder_web_ide_url,
			vscode_remote_uri = EXCLUDED.vscode_remote_uri,
			pr_url = EXCLUDED.pr_url,
			summary = EXCLUDED.summary,
			last_error = EXCLUDED.last_error,
			updated_at_ms = EXCLUDED.updated_at_ms
		WHERE vcoder_cloud_tasks.org_id = EXCLUDED.org_id AND vcoder_cloud_tasks.user_id = EXCLUDED.user_id`),
		t.TaskID, t.OrgID, t.UserID, t.SessionID, t.WorkspaceOwner, t.WorkspaceName, t.RunnerID,
		t.RepoPath, t.BaseBranch, t.WorktreeSlug, t.WorktreePath, t.BranchName, t.Title, t.Prompt,
		string(t.Status), t.CoderWebIDEURL, t.VSCodeRemoteURI, t.PRURL, t.Summary, t.LastError,
		t.CreatedAtMs, t.UpdatedAtMs,
	)
	return err
}

func scanTaskRow(r interface{ Scan(...any) error }) (Task, error) {
	var t Task
	var st string
	err := r.Scan(
		&t.TaskID, &t.OrgID, &t.UserID, &t.SessionID, &t.WorkspaceOwner, &t.WorkspaceName, &t.RunnerID,
		&t.RepoPath, &t.BaseBranch, &t.WorktreeSlug, &t.WorktreePath, &t.BranchName, &t.Title, &t.Prompt,
		&st, &t.CoderWebIDEURL, &t.VSCodeRemoteURI, &t.PRURL, &t.Summary, &t.LastError,
		&t.CreatedAtMs, &t.UpdatedAtMs,
	)
	t.Status = TaskStatus(st)
	return t, err
}

func (s *TaskStore) Get(ctx context.Context, caller tenant.Principal, taskID string) (Task, error) {
	row := s.db.QueryRowContext(
		ctx,
		s.rebind(`SELECT task_id, org_id, user_id, session_id, workspace_owner, workspace_name, runner_id,
			repo_path, base_branch, worktree_slug, worktree_path, branch_name, title, prompt,
			status, coder_web_ide_url, vscode_remote_uri, pr_url, summary, last_error, created_at_ms, updated_at_ms
			FROM vcoder_cloud_tasks WHERE task_id = ? AND org_id = ? AND user_id = ?`),
		strings.TrimSpace(taskID), caller.OrgID, caller.UserID,
	)
	t, err := scanTaskRow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return Task{}, ErrTaskNotFound
	}
	return t, err
}

func (s *TaskStore) List(ctx context.Context, caller tenant.Principal, limit int) ([]Task, error) {
	if limit <= 0 || limit > 100 {
		limit = 30
	}
	rows, err := s.db.QueryContext(
		ctx,
		s.rebind(`SELECT task_id, org_id, user_id, session_id, workspace_owner, workspace_name, runner_id,
			repo_path, base_branch, worktree_slug, worktree_path, branch_name, title, prompt,
			status, coder_web_ide_url, vscode_remote_uri, pr_url, summary, last_error, created_at_ms, updated_at_ms
			FROM vcoder_cloud_tasks WHERE org_id = ? AND user_id = ? ORDER BY created_at_ms DESC LIMIT ?`),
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
