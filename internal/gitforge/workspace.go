package gitforge

// WorkspaceChangeSummary summarizes files modified or deleted inside a task's
// isolated Coder Git worktree without exposing any Git credentials to the pod.
type WorkspaceChangeSummary struct {
	ChangedFiles   []string       `json:"changed_files"`
	DeletedFiles   []string       `json:"deleted_files,omitempty"`
	SensitiveFiles []string       `json:"sensitive_files,omitempty"`
	DiffPreview    string         `json:"diff_preview,omitempty"`
	Mutations      []FileMutation `json:"-"`
}
