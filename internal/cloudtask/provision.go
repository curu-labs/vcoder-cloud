package cloudtask

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"path"
	"strings"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/auth"
	"github.com/curu-labs/vcoder-cloud/internal/clibridge"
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
	caller          auth.Principal
	task            Task
	coderBase       string
	coderToken      string
	repoRel         string
	baseBranch      string
	wtSlug          string
	prompt          string
	enableProposePR bool
	webhookSecEn    string
}

func (s *Service) handleCreateTask(w http.ResponseWriter, r *http.Request, caller auth.Principal) {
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

	// Headless `vcoder --session-id` requires a valid UUID.
	sessionID := uuid.NewString()
	shortID := strings.ReplaceAll(sessionID[:8], "-", "")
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

	model := strings.TrimSpace(req.Model)
	if model == "" {
		model = strings.TrimSpace(s.PlatformLLM.DefaultModel)
	}

	runnerID := ""
	if wsName != "" {
		runnerID = coder.CoderRunnerID(owner, wsName)
	}
	wtFolderHint := fmt.Sprintf(".vcoder/worktrees/%s", wtSlug)
	webIDE, vscodeURI := coder.BuildIDELinks(coderBase, owner, wsName, wtFolderHint)

	// Encrypt all task-scoped credentials (BYOK LLM, Forge token, and Coder wake
	// token for Gate #2 hibernation recovery) in Vault; cleared on terminal state.
	var encSecrets, encWebhookSec string
	hasForge := strings.TrimSpace(req.ForgeToken) != ""
	if strings.TrimSpace(req.LLMAPIKey) != "" || hasForge || coderToken != "" {
		secPayload := persistedTaskSecrets{
			LLMProvider: strings.TrimSpace(req.LLMProvider),
			LLMBaseURL:  strings.TrimSpace(req.LLMBaseURL),
			LLMAPIKey:   strings.TrimSpace(req.LLMAPIKey),
			DefaultMdl:  model,
			ForgeKind:   strings.TrimSpace(req.ForgeKind),
			ForgeURL:    strings.TrimSpace(req.ForgeURL),
			ForgeToken:  strings.TrimSpace(req.ForgeToken),
			ForgeRepo:   strings.TrimSpace(req.ForgeRepo),
			CoderURL:    coderBase,
			CoderToken:  coderToken,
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

	initialStatus := TaskPreparingWorktree
	if coderToken != "" {
		initialStatus = TaskWakingWorkspace
	}

	task := Task{
		TaskID:          taskID,
		OrgID:           caller.OrgID,
		UserID:          caller.UserID,
		SessionID:       sessionID,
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
		Model:           model,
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
		caller:          caller,
		task:            task,
		coderBase:       coderBase,
		coderToken:      coderToken,
		repoRel:         repoRel,
		baseBranch:      baseBranch,
		wtSlug:          wtSlug,
		prompt:          req.Prompt,
		enableProposePR: hasForge,
		webhookSecEn:    encWebhookSec,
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
	if s.Hub == nil {
		fail("cli bridge hub is not initialized")
		return
	}

	// 2. Wait for the Coder workspace `vcoder-agentd` daemon to connect.
	readyTimeout := s.RunnerReadyTimeout
	if readyTimeout <= 0 {
		readyTimeout = 30 * time.Second
	}
	waitCtx, waitCancel := context.WithTimeout(ctx, readyTimeout)
	agentCtx := auth.WithPrincipal(waitCtx, p.caller)
	waitErr := s.Hub.WaitForAgent(agentCtx, task.RunnerID)
	waitCancel()
	if waitErr != nil {
		fail(fmt.Sprintf("coder workspace agent %q is not connected (ensure vcoder-agentd is paired in ~/.vcoder/cloud-runner.env): %v", task.RunnerID, waitErr))
		return
	}

	// 3. Prepare locked isolated Git worktree based on origin/<base> (read-only fetch on primary tree).
	execCtx := auth.WithPrincipal(ctx, p.caller)
	var wtRes clibridge.WorktreePrepareResult
	if err := s.Hub.Call(execCtx, task.RunnerID, "worktree.prepare", clibridge.WorktreePrepareParams{
		TaskID:       task.TaskID,
		RepoPath:     p.repoRel,
		BaseBranch:   p.baseBranch,
		WorktreeSlug: p.wtSlug,
		BranchName:   task.BranchName,
	}, &wtRes); err != nil {
		fail("isolated git worktree setup failed: " + err.Error())
		return
	}

	if strings.TrimSpace(wtRes.WorktreePath) != "" {
		task.WorktreePath = strings.TrimSpace(wtRes.WorktreePath)
		task.CoderWebIDEURL, task.VSCodeRemoteURI = coder.BuildIDELinks(p.coderBase, task.WorkspaceOwner, task.WorkspaceName, task.WorktreePath)
	}
	if strings.TrimSpace(wtRes.BranchName) != "" {
		task.BranchName = strings.TrimSpace(wtRes.BranchName)
	}

	// 4. Atomically transition to running via CAS; if caller cancelled during provisioning, abort cleanly.
	task.Status = TaskRunning
	updated, ok, cerr := s.Tasks.CompareAndSave(ctx, task.Version, task)
	if cerr != nil || !ok {
		return
	}
	task = updated

	// 5. Mint a short-lived task-scoped `/v1/llm-proxy` token and launch headless `vcoder` CLI.
	proxyTok, err := s.MintTaskProxyToken(task, defaultProxyTokenTTL, s.MaxLLMCallsPerTask)
	if err != nil {
		fail("mint task llm proxy token: " + err.Error())
		return
	}

	var startRes clibridge.TaskStartResult
	if err := s.Hub.Call(execCtx, task.RunnerID, "task.start", clibridge.TaskStartParams{
		TaskID:          task.TaskID,
		SessionID:       task.SessionID,
		WorktreePath:    task.WorktreePath,
		Prompt:          p.prompt,
		Model:           task.Model,
		LLMProxyURL:     s.llmProxyBaseURL(),
		LLMProxyToken:   proxyTok,
		EnableProposePR: p.enableProposePR,
		Resume:          false,
	}, &startRes); err != nil {
		fail("launch headless vcoder cli failed: " + err.Error())
		return
	}
}
