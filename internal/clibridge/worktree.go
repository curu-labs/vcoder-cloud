package clibridge

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/gitforge"
)

const maxWorktreeBlobBytes = 10 << 20 // 10 MiB safety cap per file

var safeSlugRe = regexp.MustCompile(`^[A-Za-z0-9._-]+$`)

func resolveConfinedPath(root, rel string) (string, error) {
	absRoot, err := filepath.Abs(root)
	if err != nil {
		return "", err
	}
	if eval, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = eval
	}
	clean := strings.TrimSpace(rel)
	if clean == "" {
		return absRoot, nil
	}
	if filepath.IsAbs(clean) {
		cand := filepath.Clean(clean)
		if eval, err := filepath.EvalSymlinks(cand); err == nil {
			cand = eval
		}
		if !isWithinRoot(absRoot, cand) {
			return "", fmt.Errorf("path %q escapes workspace root %q", rel, absRoot)
		}
		return cand, nil
	}
	joined := filepath.Clean(filepath.Join(absRoot, clean))
	if eval, err := filepath.EvalSymlinks(joined); err == nil {
		joined = eval
	}
	if !isWithinRoot(absRoot, joined) {
		return "", fmt.Errorf("path %q escapes workspace root %q", rel, absRoot)
	}
	return joined, nil
}

func isWithinRoot(root, candidate string) bool {
	if candidate == root {
		return true
	}
	rel, err := filepath.Rel(root, candidate)
	if err != nil {
		return false
	}
	return rel != ".." && !strings.HasPrefix(rel, ".."+string(filepath.Separator))
}

func runGit(ctx context.Context, dir string, timeout time.Duration, args ...string) (string, error) {
	if timeout <= 0 {
		timeout = 15 * time.Second
	}
	gctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	cmd := exec.CommandContext(gctx, "git", args...)
	cmd.Dir = dir
	// Prevent git from ever prompting interactively inside headless Coder containers.
	cmd.Env = append(os.Environ(), "GIT_TERMINAL_PROMPT=0")
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	if err != nil {
		msg := strings.TrimSpace(stderr.String())
		if msg == "" {
			msg = strings.TrimSpace(stdout.String())
		}
		if msg == "" {
			msg = err.Error()
		}
		return stdout.String(), fmt.Errorf("git %s: %s", strings.Join(args, " "), msg)
	}
	return stdout.String(), nil
}

// PrepareIsolatedWorktree fetches origin/<base> without mutating the developer's
// primary working tree and creates a locked isolated Git worktree under
// `<workspaceRoot>/.vcoder/worktrees/<slug>`.
func PrepareIsolatedWorktree(ctx context.Context, workspaceRoot string, p WorktreePrepareParams) (WorktreePrepareResult, error) {
	slug := strings.TrimSpace(p.WorktreeSlug)
	if slug == "" || !safeSlugRe.MatchString(slug) || strings.Contains(slug, "..") {
		return WorktreePrepareResult{}, fmt.Errorf("invalid worktree slug %q", p.WorktreeSlug)
	}
	repoDir, err := resolveConfinedPath(workspaceRoot, p.RepoPath)
	if err != nil {
		return WorktreePrepareResult{}, err
	}
	if _, err := os.Stat(filepath.Join(repoDir, ".git")); err != nil {
		// Allow nested repos or bare/worktree gitdir files via rev-parse check.
		if _, gerr := runGit(ctx, repoDir, 5*time.Second, "rev-parse", "--git-dir"); gerr != nil {
			return WorktreePrepareResult{}, fmt.Errorf("repo_path %q is not a git repository: %w", p.RepoPath, gerr)
		}
	}

	baseBranch := strings.TrimSpace(p.BaseBranch)
	if baseBranch == "" {
		baseBranch = "main"
	}
	if strings.HasPrefix(baseBranch, "-") || strings.ContainsAny(baseBranch, " \t\n;&|`$") {
		return WorktreePrepareResult{}, fmt.Errorf("invalid base_branch %q", baseBranch)
	}

	// Best-effort read-only fetch; offline / local-only repos gracefully fall back to HEAD.
	_, _ = runGit(ctx, repoDir, 20*time.Second, "fetch", "--quiet", "origin", baseBranch)

	baseRef := "HEAD"
	if out, verr := runGit(ctx, repoDir, 5*time.Second, "rev-parse", "--verify", "--quiet", "refs/remotes/origin/"+baseBranch); verr == nil && strings.TrimSpace(out) != "" {
		baseRef = "origin/" + baseBranch
	}

	wtBase := filepath.Join(workspaceRoot, ".vcoder", "worktrees")
	if err := os.MkdirAll(wtBase, 0o700); err != nil {
		return WorktreePrepareResult{}, fmt.Errorf("create worktree base dir: %w", err)
	}
	wtDir := filepath.Join(wtBase, slug)

	branchName := strings.TrimSpace(p.BranchName)
	if branchName == "" {
		norm, nerr := gitforge.NormalizeSWEBranch(slug, p.TaskID)
		if nerr != nil {
			return WorktreePrepareResult{}, nerr
		}
		branchName = norm
	}

	if st, err := os.Stat(wtDir); err == nil && st.IsDir() {
		// Already prepared (e.g., idempotent retry).
		absWT, _ := filepath.Abs(wtDir)
		return WorktreePrepareResult{
			WorktreePath: absWT,
			BaseRef:      baseRef,
			BranchName:   branchName,
		}, nil
	}

	if _, err := runGit(ctx, repoDir, 20*time.Second, "worktree", "add", "--lock", "-B", branchName, wtDir, baseRef); err != nil {
		return WorktreePrepareResult{}, err
	}
	absWT, err := filepath.Abs(wtDir)
	if err != nil {
		absWT = wtDir
	}
	if eval, err := filepath.EvalSymlinks(absWT); err == nil {
		absWT = eval
	}
	return WorktreePrepareResult{
		WorktreePath: absWT,
		BaseRef:      baseRef,
		BranchName:   branchName,
	}, nil
}

// CollectWorktreeChanges inspects both uncommitted changes and commits ahead of
// base in an isolated worktree without ever needing Git credentials.
func CollectWorktreeChanges(ctx context.Context, workspaceRoot string, p WorktreeCollectParams) (WorktreeCollectResult, error) {
	wtDir, err := resolveConfinedPath(workspaceRoot, p.WorktreePath)
	if err != nil {
		return WorktreeCollectResult{}, err
	}
	statusOut, err := runGit(ctx, wtDir, 15*time.Second, "status", "--porcelain=v1", "-uall")
	if err != nil {
		return WorktreeCollectResult{}, err
	}

	var changed []string
	var deleted []string
	var files []WorktreeFileBlob
	seen := make(map[string]bool)

	addDeleted := func(rel string) {
		rel = strings.Trim(rel, `"`)
		if rel == "" || strings.HasPrefix(rel, ".vcoder/") || strings.HasPrefix(rel, ".git/") || seen["del:"+rel] {
			return
		}
		seen["del:"+rel] = true
		seen[rel] = true
		deleted = append(deleted, rel)
		files = append(files, WorktreeFileBlob{Path: rel, Deleted: true})
	}
	addChanged := func(rel string) {
		rel = strings.Trim(rel, `"`)
		if rel == "" || strings.HasPrefix(rel, ".vcoder/") || strings.HasPrefix(rel, ".git/") || seen[rel] {
			return
		}
		seen[rel] = true
		changed = append(changed, rel)
		files = append(files, WorktreeFileBlob{Path: rel, Deleted: false})
	}

	for _, rawLine := range strings.Split(statusOut, "\n") {
		if len(rawLine) < 4 {
			continue
		}
		xy := rawLine[:2]
		rel := strings.TrimSpace(rawLine[3:])
		if idx := strings.Index(rel, " -> "); idx >= 0 {
			addDeleted(rel[:idx])
			rel = rel[idx+4:]
		}
		if strings.Contains(xy, "D") {
			addDeleted(rel)
		} else {
			addChanged(rel)
		}
	}

	// Also capture files already committed locally by `vcoder` CLI on its swe/* branch.
	if baseOut, err := runGit(ctx, wtDir, 10*time.Second, "diff", "--name-status", "HEAD~1..HEAD"); err == nil && len(files) == 0 {
		for _, line := range strings.Split(strings.TrimSpace(baseOut), "\n") {
			parts := strings.Split(line, "\t")
			if len(parts) < 2 {
				continue
			}
			code := parts[0]
			switch {
			case strings.HasPrefix(code, "D"):
				addDeleted(parts[1])
			case strings.HasPrefix(code, "R") && len(parts) >= 3:
				addDeleted(parts[1])
				addChanged(parts[2])
			default:
				addChanged(parts[1])
			}
		}
	}

	if len(files) == 0 {
		return WorktreeCollectResult{}, errors.New("no file changes found in isolated worktree")
	}

	allTouched := append(append([]string(nil), changed...), deleted...)
	sensitive := gitforge.DetectSensitivePaths(allTouched)

	diffOut, _ := runGit(ctx, wtDir, 15*time.Second, "diff", "HEAD")
	if strings.TrimSpace(diffOut) == "" {
		diffOut, _ = runGit(ctx, wtDir, 15*time.Second, "diff", "HEAD~1..HEAD")
	}
	if len(diffOut) > 24_000 {
		diffOut = diffOut[:24_000] + "\n... [diff preview truncated]"
	}

	if p.IncludeBlobs {
		for i := range files {
			if files[i].Deleted {
				continue
			}
			target, rerr := resolveConfinedPath(wtDir, files[i].Path)
			if rerr != nil {
				return WorktreeCollectResult{}, rerr
			}
			info, serr := os.Stat(target)
			if serr != nil {
				return WorktreeCollectResult{}, fmt.Errorf("stat %s: %w", files[i].Path, serr)
			}
			if info.Size() > maxWorktreeBlobBytes {
				return WorktreeCollectResult{}, fmt.Errorf("file %s exceeds %d byte limit", files[i].Path, maxWorktreeBlobBytes)
			}
			raw, rerr := os.ReadFile(target)
			if rerr != nil {
				return WorktreeCollectResult{}, fmt.Errorf("read %s: %w", files[i].Path, rerr)
			}
			files[i].RawBase64 = base64.StdEncoding.EncodeToString(raw)
		}
	}

	return WorktreeCollectResult{
		ChangedFiles:   changed,
		DeletedFiles:   deleted,
		SensitiveFiles: sensitive,
		DiffPreview:    diffOut,
		Files:          files,
	}, nil
}

// CleanupIsolatedWorktree unlocks and removes a task worktree strictly under
// `<workspaceRoot>/.vcoder/worktrees/`.
func CleanupIsolatedWorktree(ctx context.Context, workspaceRoot string, p WorktreeCleanupParams) error {
	wtRoot, err := resolveConfinedPath(workspaceRoot, filepath.Join(".vcoder", "worktrees"))
	if err != nil {
		return err
	}
	wtDir, err := resolveConfinedPath(workspaceRoot, p.WorktreePath)
	if err != nil {
		return err
	}
	if wtDir == wtRoot || !isWithinRoot(wtRoot, wtDir) {
		return fmt.Errorf("refusing to clean worktree outside %q", wtRoot)
	}
	repoDir, err := resolveConfinedPath(workspaceRoot, p.RepoPath)
	if err != nil {
		return err
	}
	_, _ = runGit(ctx, repoDir, 10*time.Second, "worktree", "unlock", wtDir)
	if _, err := runGit(ctx, repoDir, 15*time.Second, "worktree", "remove", "--force", wtDir); err != nil {
		// Fall back to removing directory + pruning if git metadata was already cleared.
		_ = os.RemoveAll(wtDir)
		_, _ = runGit(ctx, repoDir, 10*time.Second, "worktree", "prune")
	}
	return nil
}
