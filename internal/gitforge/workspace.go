package gitforge

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"github.com/google/uuid"
	"github.com/curu-labs/vcoder-cloud/internal/protocol"
	"github.com/curu-labs/vcoder-cloud/internal/runner"
)

type RunnerToolExecutor interface {
	ExecuteTool(ctx context.Context, runnerID string, params protocol.ToolExecuteParams, onStream runner.StreamCallback) (protocol.ToolExecuteResult, error)
}

type WorkspaceChangeSummary struct {
	ChangedFiles   []string       `json:"changed_files"`
	DeletedFiles   []string       `json:"deleted_files,omitempty"`
	SensitiveFiles []string       `json:"sensitive_files,omitempty"`
	DiffPreview    string         `json:"diff_preview,omitempty"`
	Mutations      []FileMutation `json:"-"`
}

// CollectWorkspaceChanges inspects uncommitted / worktree changes inside the Runner's confined
// session workspace (or active `EnterWorktree` directory) without exposing any Git credentials to the Runner.
func CollectWorkspaceChanges(ctx context.Context, exec RunnerToolExecutor, runnerID, sessionID string, includeBlobs bool) (WorkspaceChangeSummary, error) {
	if exec == nil || runnerID == "" {
		return WorkspaceChangeSummary{}, errors.New("runner is not bound to this session")
	}

	statusArgs, _ := json.Marshal(map[string]any{"command": "git status --porcelain=v1 -uall"})
	statusRes, err := exec.ExecuteTool(ctx, runnerID, protocol.ToolExecuteParams{
		ExecutionID: "swe_status_" + uuid.NewString()[:8],
		SessionID:   sessionID,
		ToolName:    "Bash",
		Arguments:   statusArgs,
		TimeoutMs:   15_000,
	}, nil)
	if err != nil {
		return WorkspaceChangeSummary{}, err
	}
	if statusRes.Status != protocol.ToolStatusOk {
		return WorkspaceChangeSummary{}, fmt.Errorf("git status failed in workspace: %s", strings.TrimSpace(statusRes.Output))
	}

	var changed []string
	var deleted []string
	var mutations []FileMutation
	seen := make(map[string]bool)

	for _, rawLine := range strings.Split(statusRes.Output, "\n") {
		if len(rawLine) < 4 {
			continue
		}
		xy := rawLine[:2]
		rel := strings.TrimSpace(rawLine[3:])
		// Handle rename `R  old -> new`
		if idx := strings.Index(rel, " -> "); idx >= 0 {
			oldRel := strings.Trim(rel[:idx], `"`)
			newRel := strings.Trim(rel[idx+4:], `"`)
			if oldRel != "" && !strings.HasPrefix(oldRel, ".vcoder/") && !seen["del:"+oldRel] {
				seen["del:"+oldRel] = true
				deleted = append(deleted, oldRel)
				mutations = append(mutations, FileMutation{Path: oldRel, Deleted: true})
			}
			rel = newRel
		}
		rel = strings.Trim(rel, `"`)
		if rel == "" || strings.HasPrefix(rel, ".vcoder/") || strings.HasPrefix(rel, ".git/") || seen[rel] {
			continue
		}
		seen[rel] = true

		if strings.Contains(xy, "D") {
			deleted = append(deleted, rel)
			mutations = append(mutations, FileMutation{Path: rel, Deleted: true})
		} else {
			changed = append(changed, rel)
			mutations = append(mutations, FileMutation{Path: rel, Deleted: false})
		}
	}

	if len(mutations) == 0 {
		return WorkspaceChangeSummary{}, errors.New("no uncommitted file changes found in active workspace/worktree")
	}

	allTouched := append(append([]string(nil), changed...), deleted...)
	sensitive := DetectSensitivePaths(allTouched)

	diffArgs, _ := json.Marshal(map[string]any{"command": "git diff HEAD"})
	diffRes, _ := exec.ExecuteTool(ctx, runnerID, protocol.ToolExecuteParams{
		ExecutionID: "swe_diff_" + uuid.NewString()[:8],
		SessionID:   sessionID,
		ToolName:    "Bash",
		Arguments:   diffArgs,
		TimeoutMs:   15_000,
	}, nil)
	diffPreview := diffRes.Output
	if len(diffPreview) > 24_000 {
		diffPreview = diffPreview[:24_000] + "\n... [diff preview truncated]"
	}

	if includeBlobs {
		for i := range mutations {
			if mutations[i].Deleted {
				continue
			}
			readArgs, _ := json.Marshal(map[string]any{"file_path": mutations[i].Path})
			readRes, rerr := exec.ExecuteTool(ctx, runnerID, protocol.ToolExecuteParams{
				ExecutionID: "swe_blob_" + uuid.NewString()[:8],
				SessionID:   sessionID,
				ToolName:    "fs.read_raw",
				Arguments:   readArgs,
				TimeoutMs:   15_000,
			}, nil)
			if rerr != nil {
				return WorkspaceChangeSummary{}, fmt.Errorf("read %s from runner: %w", mutations[i].Path, rerr)
			}
			if readRes.Status != protocol.ToolStatusOk {
				return WorkspaceChangeSummary{}, fmt.Errorf("read %s failed: %s", mutations[i].Path, readRes.Output)
			}
			mutations[i].RawBase64 = strings.TrimSpace(readRes.Output)
		}
	}

	return WorkspaceChangeSummary{
		ChangedFiles:   changed,
		DeletedFiles:   deleted,
		SensitiveFiles: sensitive,
		DiffPreview:    diffPreview,
		Mutations:      mutations,
	}, nil
}
