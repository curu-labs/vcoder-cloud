package cloudtask

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/curu-labs/agent-core/protocol"
	"github.com/curu-labs/agent-core/session"
	"github.com/curu-labs/agent-core/tenant"
	"github.com/curu-labs/vcoder-cloud/internal/coder"
	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
	"github.com/curu-labs/vcoder-cloud/internal/gitforge"
	"github.com/google/uuid"
)

func sanitizeRepoPath(raw string) (string, string, error) {
	clean := strings.TrimSpace(strings.TrimPrefix(raw, "~/"))
	clean = strings.TrimPrefix(clean, "./")
	clean = strings.Trim(clean, "/")
	if clean == "" {
		return "", "repo", nil
	}
	if strings.Contains(clean, "..") || !safeRepoPathRe.MatchString(clean) {
		return "", "", fmt.Errorf("invalid repo_path %q (must be a clean relative path under Coder $HOME)", raw)
	}
	slug := path.Base(clean)
	slug = strings.TrimSuffix(slug, ".git")
	if slug == "" || slug == "." {
		slug = "repo"
	}
	return clean, slug, nil
}

type provisionParams struct {
	caller       tenant.Principal
	task         Task
	shortID      string
	coderBase    string
	coderToken   string
	repoRel      string
	baseBranch   string
	wtSlug       string
	prompt       string
	webhookSecEn string
}

func (s *Service) handleCreateTask(w http.ResponseWriter, r *http.Request, caller tenant.Principal) {
	var req CreateTaskRequest
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeJSONError(w, http.StatusBadRequest, "invalid JSON: "+err.Error())
		return
	}
	if strings.TrimSpace(req.Prompt) == "" {
		writeJSONError(w, http.StatusBadRequest, "prompt is required")
		return
	}
	repoRel, repoSlug, err := sanitizeRepoPath(req.RepoPath)
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, err.Error())
		return
	}
	baseBranch := strings.TrimSpace(req.BaseBranch)
	if baseBranch == "" {
		baseBranch = "main"
	}
	if strings.HasPrefix(baseBranch, "-") || strings.ContainsAny(baseBranch, " \t\n;&|`$") {
		writeJSONError(w, http.StatusBadRequest, "invalid base_branch")
		return
	}
	if strings.TrimSpace(req.LLMBaseURL) != "" {
		if _, err := ecosystem.ValidateExternalEndpoint(req.LLMBaseURL, s.AllowPrivateEndpoints); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid llm_base_url: "+err.Error())
			return
		}
	}
	webhookURL := strings.TrimSpace(req.WebhookURL)
	if webhookURL != "" {
		if _, err := ecosystem.ValidateExternalEndpoint(webhookURL, s.AllowPrivateEndpoints); err != nil {
			writeJSONError(w, http.StatusBadRequest, "invalid webhook_url: "+err.Error())
			return
		}
	}

	owner := strings.TrimSpace(req.WorkspaceOwner)
	wsName := strings.TrimSpace(req.WorkspaceName)
	coderToken := strings.TrimSpace(req.CoderToken)
	coderBase := strings.TrimSpace(req.CoderURL)
	if coderBase == "" {
		coderBase = s.TrustedCoderURL
	}
	if wsName == "" && coderToken == "" {
		writeJSONError(w, http.StatusBadRequest, "workspace_name is required")
		return
	}
	if owner == "" {
		owner = caller.UserID
	}

	shortID := strings.ReplaceAll(uuid.NewString()[:8], "-", "")
	taskID := "vct_" + shortID
	wtSlug := fmt.Sprintf("%s-%s", repoSlug, shortID)
	branchName, err := gitforge.NormalizeSWEBranch(wtSlug, taskID)
	if err != nil {
		branchName = "swe/task-" + shortID
	}

	title := strings.TrimSpace(req.Title)
	if title == "" {
		rns := []rune(strings.TrimSpace(req.Prompt))
		if len(rns) > 48 {
			title = string(rns[:48]) + "..."
		} else {
			title = string(rns)
		}
	}

	runnerID := ""
	if wsName != "" {
		runnerID = coder.CoderRunnerID(owner, wsName)
	}
	wtFolderHint := fmt.Sprintf(".vcoder/worktrees/%s", wtSlug)
	webIDE, vscodeURI := coder.BuildIDELinks(coderBase, owner, wsName, wtFolderHint)

	// Encrypt secrets before creating session/task so misconfigured Vault fails
	// cleanly with 500 without leaving half-created rows behind.
	var encSecrets, encWebhookSec string
	if strings.TrimSpace(req.LLMAPIKey) != "" || strings.TrimSpace(req.ForgeToken) != "" {
		secPayload := persistedTaskSecrets{
			LLMProvider: strings.TrimSpace(req.LLMProvider),
			LLMBaseURL:  strings.TrimSpace(req.LLMBaseURL),
			LLMAPIKey:   strings.TrimSpace(req.LLMAPIKey),
			DefaultMdl:  strings.TrimSpace(req.Model),
			ForgeKind:   strings.TrimSpace(req.ForgeKind),
			ForgeURL:    strings.TrimSpace(req.ForgeURL),
			ForgeToken:  strings.TrimSpace(req.ForgeToken),
			ForgeRepo:   strings.TrimSpace(req.ForgeRepo),
		}
		rawSec, _ := json.Marshal(secPayload)
		encSecrets, err = s.vault().Encrypt(string(rawSec))
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "encrypt task credentials: "+err.Error())
			return
		}
	}
	if strings.TrimSpace(req.WebhookSecret) != "" {
		encWebhookSec, err = s.vault().Encrypt(strings.TrimSpace(req.WebhookSecret))
		if err != nil {
			writeJSONError(w, http.StatusInternalServerError, "encrypt webhook secret: "+err.Error())
			return
		}
	}

	sess, err := s.Store.CreateSession(r.Context(), session.SessionMeta{
		OrgID:          caller.OrgID,
		UserID:         caller.UserID,
		RunnerID:       runnerID,
		Model:          strings.TrimSpace(req.Model),
		PermissionMode: protocol.PermissionModeDefault,
	})
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, "create session: "+err.Error())
		return
	}

	initialStatus := TaskPreparingWorktree
	if coderToken != "" {
		initialStatus = TaskWakingWorkspace
	}

	task := Task{
		TaskID:          taskID,
		OrgID:           caller.OrgID,
		UserID:          caller.UserID,
		SessionID:       sess.SessionID,
		WorkspaceOwner:  owner,
		WorkspaceName:   wsName,
		RunnerID:        runnerID,
		RepoPath:        repoRel,
		BaseBranch:      baseBranch,
		WorktreeSlug:    wtSlug,
		WorktreePath:    wtFolderHint,
		BranchName:      branchName,
		Title:           title,
		Prompt:          req.Prompt,
		Status:          initialStatus,
		Version:         1,
		CoderWebIDEURL:  webIDE,
		VSCodeRemoteURI: vscodeURI,
		WebhookURL:      webhookURL,
	}
	if err := s.Tasks.Save(r.Context(), task); err != nil {
		writeJSONError(w, http.StatusInternalServerError, "save task: "+err.Error())
		return
	}
	if encSecrets != "" || webhookURL != "" || encWebhookSec != "" {
		if err := s.Tasks.SaveSecretsAndWebhook(r.Context(), caller, taskID, encSecrets, webhookURL, encWebhookSec); err != nil {
			writeJSONError(w, http.StatusInternalServerError, "persist task credentials: "+err.Error())
			return
		}
	}

	s.launchProvision(provisionParams{
		caller:       caller,
		task:         task,
		shortID:      shortID,
		coderBase:    coderBase,
		coderToken:   coderToken,
		repoRel:      repoRel,
		baseBranch:   baseBranch,
		wtSlug:       wtSlug,
		prompt:       req.Prompt,
		webhookSecEn: encWebhookSec,
	})

	writeJSON(w, http.StatusAccepted, TaskDetailResponse{Task: task})
}

func (s *Service) launchProvision(p provisionParams) {
	provTimeout := s.ProvisionTimeout
	if provTimeout <= 0 {
		provTimeout = defaultProvisioningTTL
	}
	provCtx, cancel := context.WithTimeout(s.bgContext(), provTimeout)
	s.registerProvisionCancel(p.task.TaskID, cancel)

	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		defer s.unregisterProvisionCancel(p.task.TaskID)
		defer cancel()
		s.runProvision(provCtx, p)
	}()
}

func (s *Service) runProvision(ctx context.Context, p provisionParams) {
	task := p.task

	fail := func(msg string) {
		if ctx.Err() != nil {
			// Check whether the task was explicitly cancelled rather than timing out.
			if cur, err := s.Tasks.Get(context.Background(), p.caller, task.TaskID); err == nil && cur.Status == TaskCancelled {
				return
			}
		}
		dbCtx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		task.Status = TaskFailed
		task.LastError = msg
		updated, ok, err := s.Tasks.CompareAndSave(dbCtx, task.Version, task)
		if err != nil || !ok {
			return
		}
		_ = s.Tasks.ClearSecrets(dbCtx, updated.SessionID)
		_ = s.Tasks.ClearWebhookSecret(dbCtx, updated.SessionID)
		s.notifyTaskWebhookAsync(updated, p.webhookSecEn, "task.updated")
	}

	// 1. Wake persistent Coder workspace if personal Coder token was supplied.
	if p.coderToken != "" {
		ws, _, werr := s.Coder.EnsureWorkspaceRunning(ctx, p.coderBase, p.coderToken, task.WorkspaceOwner, task.WorkspaceName)
		if werr != nil {
			fail("coder workspace wake failed: " + werr.Error())
			return
		}
		task.WorkspaceOwner = ws.OwnerName
		task.WorkspaceName = ws.Name
		task.RunnerID = coder.CoderRunnerID(ws.OwnerName, ws.Name)
		task.CoderWebIDEURL, task.VSCodeRemoteURI = coder.BuildIDELinks(p.coderBase, ws.OwnerName, ws.Name, task.WorktreePath)
		task.Status = TaskPreparingWorktree
		_ = s.Store.UpdateRunnerID(ctx, task.SessionID, task.RunnerID)

		updated, ok, cerr := s.Tasks.CompareAndSave(ctx, task.Version, task)
		if cerr != nil || !ok {
			return
		}
		task = updated
	}

	if ctx.Err() != nil {
		fail("workspace provisioning cancelled or timed out")
		return
	}

	// 2. Wait for the workspace runner to connect.
	readyTimeout := s.RunnerReadyTimeout
	if readyTimeout <= 0 {
		readyTimeout = 30 * time.Second
	}
	waitCtx, waitCancel := context.WithTimeout(ctx, readyTimeout)
	runnerCtx := tenant.WithPrincipal(waitCtx, p.caller)
	waitErr := s.Runners.WaitForRunner(runnerCtx, task.RunnerID)
	waitCancel()
	if waitErr != nil {
		fail(fmt.Sprintf("coder workspace runner %q is not connected (ensure vcoder-runner is paired in ~/.vcoder/cloud-runner.env): %v", task.RunnerID, waitErr))
		return
	}

	// 3. Fetch latest base branch from origin and resolve base_ref (`origin/<base>` when present, else `HEAD`).
	baseRef := "HEAD"
	execCtx := tenant.WithPrincipal(ctx, p.caller)
	if p.repoRel != "" {
		fetchArgs, _ := json.Marshal(map[string]any{
			"command": fmt.Sprintf("git -C %q fetch --quiet origin %q || true", p.repoRel, p.baseBranch),
		})
		_, _ = s.Runners.ExecuteTool(execCtx, task.RunnerID, protocol.ToolExecuteParams{
			ExecutionID: "fetch_" + p.shortID,
			SessionID:   task.SessionID,
			ToolName:    "bash.exec",
			Arguments:   fetchArgs,
			TimeoutMs:   20_000,
		}, nil)

		verifyArgs, _ := json.Marshal(map[string]any{
			"command": fmt.Sprintf("git -C %q rev-parse --verify --quiet %q", p.repoRel, "refs/remotes/origin/"+p.baseBranch),
		})
		if vRes, verr := s.Runners.ExecuteTool(execCtx, task.RunnerID, protocol.ToolExecuteParams{
			ExecutionID: "verify_ref_" + p.shortID,
			SessionID:   task.SessionID,
			ToolName:    "bash.exec",
			Arguments:   verifyArgs,
			TimeoutMs:   5_000,
		}, nil); verr == nil && vRes.Status == protocol.ToolStatusOk && strings.TrimSpace(vRes.Output) != "" {
			baseRef = "origin/" + p.baseBranch
		}
	}

	// 4. Enter locked isolated Git worktree so the developer's primary working tree is never modified.
	wtArgs, _ := json.Marshal(map[string]any{
		"name":      p.wtSlug,
		"repo_path": p.repoRel,
		"base_ref":  baseRef,
		"lock":      true,
	})
	wtRes, err := s.Runners.ExecuteTool(execCtx, task.RunnerID, protocol.ToolExecuteParams{
		ExecutionID: "wt_" + p.shortID,
		SessionID:   task.SessionID,
		ToolName:    "worktree.enter",
		Arguments:   wtArgs,
		TimeoutMs:   15_000,
	}, nil)
	if err != nil || wtRes.Status != protocol.ToolStatusOk {
		errMsg := wtRes.Output
		if err != nil {
			errMsg = err.Error()
		}
		fail("isolated git worktree setup failed: " + strings.TrimSpace(errMsg))
		return
	}

	if idx := strings.Index(wtRes.Output, "/"); idx >= 0 {
		rest := wtRes.Output[idx:]
		if sp := strings.Index(rest, " (branch "); sp > 0 {
			absWT := strings.TrimSpace(rest[:sp])
			task.WorktreePath = absWT
			task.CoderWebIDEURL, task.VSCodeRemoteURI = coder.BuildIDELinks(p.coderBase, task.WorkspaceOwner, task.WorkspaceName, absWT)
		}
	}

	// 5. Atomically transition to running via CAS; if the user cancelled during provisioning, stop cleanly.
	task.Status = TaskRunning
	updated, ok, cerr := s.Tasks.CompareAndSave(ctx, task.Version, task)
	if cerr != nil || !ok {
		return
	}
	task = updated

	if s.Engine == nil {
		fail("swe loop engine is not initialized")
		return
	}
	submitCtx := tenant.WithPrincipal(ctx, p.caller)
	if _, err := s.Engine.Submit(submitCtx, protocol.TurnSubmitParams{
		SessionID: task.SessionID,
		Prompt:    p.prompt,
		Priority:  protocol.PriorityNext,
	}); err != nil {
		fail(err.Error())
		return
	}
}
