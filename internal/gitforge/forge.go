package gitforge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
)

const (
	ForgeKindGitHub = "github"
	ForgeKindGitea  = "gitea"
)

// ForgeConfig describes the target Git forge API endpoint and auth header
// scheme without coupling vcoder-cloud to VBot's AppConnection domain model.
type ForgeConfig struct {
	Kind        string
	EndpointURL string
	AuthHeader  string
	AuthPrefix  string
	Headers     map[string]string
}

var (
	repoFormatRe = regexp.MustCompile(`^[A-Za-z0-9._-]+/[A-Za-z0-9._-]+$`)
	branchSafeRe = regexp.MustCompile(`^[A-Za-z0-9._/-]+$`)
)

type PullRequestFile struct {
	Filename  string `json:"filename"`
	Status    string `json:"status"`
	Additions int    `json:"additions"`
	Deletions int    `json:"deletions"`
	Patch     string `json:"patch,omitempty"`
}

type PullRequestView struct {
	Number     int               `json:"number"`
	Title      string            `json:"title"`
	State      string            `json:"state"`
	HTMLURL    string            `json:"html_url"`
	Author     string            `json:"author"`
	BaseBranch string            `json:"base_branch"`
	HeadBranch string            `json:"head_branch"`
	Body       string            `json:"body"`
	Files      []PullRequestFile `json:"files"`
}

type InlineReviewComment struct {
	Path string `json:"path"`
	Line int    `json:"line"`
	Body string `json:"body"`
}

type CreateReviewInput struct {
	Repo     string                `json:"repo"` // owner/repo
	PRNumber int                   `json:"pr_number"`
	Event    string                `json:"event"` // COMMENT | REQUEST_CHANGES | APPROVE
	Body     string                `json:"body"`
	Comments []InlineReviewComment `json:"comments,omitempty"`
}

type FileMutation struct {
	Path      string // repo-relative forward-slash path
	Deleted   bool
	RawBase64 string // standard base64 content when !Deleted
}

type PublishPRInput struct {
	Repo          string         `json:"repo"`        // owner/repo
	BaseBranch    string         `json:"base_branch"` // e.g. main
	BranchName    string         `json:"branch_name"` // normalized to swe/...
	CommitMessage string         `json:"commit_message"`
	Title         string         `json:"title"`
	Body          string         `json:"body"`
	Files         []FileMutation `json:"-"`
}

type PublishPRResult struct {
	BranchName string `json:"branch_name"`
	CommitSHA  string `json:"commit_sha"`
	PRNumber   int    `json:"pr_number"`
	HTMLURL    string `json:"html_url"`
}

// NormalizeSWEBranch guarantees all AI-generated code branches live under `swe/*`
// and never target or overwrite protected branches (`main`, `master`, `production`, `release/*`).
func NormalizeSWEBranch(raw string, fallbackID string) (string, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(raw, "refs/heads/"))
	if trimmed == "" {
		trimmed = "swe/task-" + fallbackID
	}
	lower := strings.ToLower(trimmed)
	if lower == "main" || lower == "master" || lower == "production" || lower == "prod" || strings.HasPrefix(lower, "release/") {
		return "", fmt.Errorf("refusing to push directly to protected branch %q", trimmed)
	}
	if !strings.HasPrefix(trimmed, "swe/") {
		trimmed = "swe/" + strings.TrimLeft(trimmed, "/")
	}
	if !branchSafeRe.MatchString(trimmed) || strings.Contains(trimmed, "..") {
		return "", fmt.Errorf("invalid branch name %q", trimmed)
	}
	return trimmed, nil
}

// DetectSensitivePaths flags secrets, SSH keys, `.env` files, and CI workflow definitions
// so `swe_propose_pr` highlights them prominently on the Pending Inbox approval card.
func DetectSensitivePaths(paths []string) []string {
	var flagged []string
	for _, p := range paths {
		clean := strings.TrimLeft(path.Clean(strings.ReplaceAll(p, "\\", "/")), "/")
		lower := strings.ToLower(clean)
		base := path.Base(lower)
		if base == ".env" || strings.HasPrefix(base, ".env.") ||
			strings.HasSuffix(lower, ".pem") || strings.HasSuffix(lower, ".key") ||
			strings.HasPrefix(base, "id_rsa") || strings.HasPrefix(base, "id_ed25519") ||
			strings.HasPrefix(lower, ".github/workflows/") ||
			strings.HasPrefix(lower, ".gitea/workflows/") ||
			strings.HasPrefix(lower, ".gitlab-ci") ||
			strings.HasPrefix(lower, ".vcoder/") {
			flagged = append(flagged, clean)
		}
	}
	return flagged
}

func ValidateRepoSlug(repo string) (string, string, error) {
	trimmed := strings.TrimSpace(repo)
	if !repoFormatRe.MatchString(trimmed) || strings.Contains(trimmed, "..") {
		return "", "", fmt.Errorf("invalid repo %q (expected owner/repo)", repo)
	}
	parts := strings.SplitN(trimmed, "/", 2)
	return parts[0], parts[1], nil
}

type Client struct {
	httpClient *http.Client
}

func NewClient(allowPrivate bool) *Client {
	return &Client{
		httpClient: ecosystem.NewSafeHTTPClient(45*time.Second, allowPrivate),
	}
}

func resolveAPIBase(conn ForgeConfig) string {
	u := strings.TrimRight(strings.TrimSpace(conn.EndpointURL), "/")
	if conn.Kind == ForgeKindGitea && !strings.HasSuffix(u, "/api/v1") {
		return u + "/api/v1"
	}
	if u == "" {
		return "https://api.github.com"
	}
	return u
}

func (c *Client) doJSON(ctx context.Context, conn ForgeConfig, secret, method, fullURL string, reqBody any, out any) error {
	var bodyReader io.Reader
	if reqBody != nil {
		raw, err := json.Marshal(reqBody)
		if err != nil {
			return err
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, fullURL, bodyReader)
	if err != nil {
		return err
	}
	req.Header.Set("Accept", "application/json")
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	for k, v := range conn.Headers {
		if !ecosystem.IsReservedHeader(k) {
			req.Header.Set(k, v)
		}
	}
	if secret != "" {
		hdr := conn.AuthHeader
		if hdr == "" {
			hdr = "Authorization"
		}
		prefix := conn.AuthPrefix
		if prefix == "" && conn.Kind == ForgeKindGitea {
			prefix = "token "
		} else if prefix == "" {
			prefix = "Bearer "
		}
		req.Header.Set(hdr, prefix+secret)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	limited := io.LimitReader(resp.Body, 8<<20)
	if resp.StatusCode >= 300 {
		msg, _ := io.ReadAll(io.LimitReader(limited, 2048))
		return fmt.Errorf("%s API %s %s failed (HTTP %d): %s", conn.Kind, method, fullURL, resp.StatusCode, strings.TrimSpace(string(msg)))
	}
	if out != nil {
		return json.NewDecoder(limited).Decode(out)
	}
	return nil
}

// FetchPullRequest retrieves PR metadata and changed files/patches strictly from the Control Plane.
func (c *Client) FetchPullRequest(ctx context.Context, conn ForgeConfig, secret, repo string, prNumber int) (PullRequestView, error) {
	owner, name, err := ValidateRepoSlug(repo)
	if err != nil {
		return PullRequestView{}, err
	}
	if prNumber <= 0 {
		return PullRequestView{}, errors.New("pr_number must be > 0")
	}
	base := resolveAPIBase(conn)

	var prResp struct {
		Number  int    `json:"number"`
		Title   string `json:"title"`
		State   string `json:"state"`
		HTMLURL string `json:"html_url"`
		Body    string `json:"body"`
		User    struct {
			Login string `json:"login"`
		} `json:"user"`
		Base struct {
			Ref string `json:"ref"`
		} `json:"base"`
		Head struct {
			Ref string `json:"ref"`
		} `json:"head"`
	}
	prURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d", base, url.PathEscape(owner), url.PathEscape(name), prNumber)
	if err := c.doJSON(ctx, conn, secret, http.MethodGet, prURL, nil, &prResp); err != nil {
		return PullRequestView{}, err
	}

	var filesResp []PullRequestFile
	filesURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/files", base, url.PathEscape(owner), url.PathEscape(name), prNumber)
	_ = c.doJSON(ctx, conn, secret, http.MethodGet, filesURL, nil, &filesResp)

	return PullRequestView{
		Number:     prResp.Number,
		Title:      prResp.Title,
		State:      prResp.State,
		HTMLURL:    prResp.HTMLURL,
		Author:     prResp.User.Login,
		BaseBranch: prResp.Base.Ref,
		HeadBranch: prResp.Head.Ref,
		Body:       prResp.Body,
		Files:      filesResp,
	}, nil
}

// SubmitReview posts a Pull Request review (`COMMENT` / `REQUEST_CHANGES` / `APPROVE`) via GitHub or Gitea API.
func (c *Client) SubmitReview(ctx context.Context, conn ForgeConfig, secret string, in CreateReviewInput) (string, error) {
	owner, name, err := ValidateRepoSlug(in.Repo)
	if err != nil {
		return "", err
	}
	if in.PRNumber <= 0 {
		return "", errors.New("pr_number must be > 0")
	}
	event := strings.ToUpper(strings.TrimSpace(in.Event))
	if event == "" {
		event = "COMMENT"
	}
	switch event {
	case "COMMENT", "REQUEST_CHANGES", "APPROVE":
	default:
		return "", fmt.Errorf("unsupported review event %q", in.Event)
	}

	base := resolveAPIBase(conn)
	revURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/reviews", base, url.PathEscape(owner), url.PathEscape(name), in.PRNumber)
	payload := map[string]any{
		"event": event,
		"body":  in.Body,
	}
	if len(in.Comments) > 0 {
		comments := make([]map[string]any, 0, len(in.Comments))
		for _, ic := range in.Comments {
			if strings.TrimSpace(ic.Path) == "" || strings.TrimSpace(ic.Body) == "" || ic.Line <= 0 {
				continue
			}
			if conn.Kind == ForgeKindGitea {
				comments = append(comments, map[string]any{
					"path":         ic.Path,
					"new_position": ic.Line,
					"body":         ic.Body,
				})
			} else {
				comments = append(comments, map[string]any{
					"path": ic.Path,
					"line": ic.Line,
					"side": "RIGHT",
					"body": ic.Body,
				})
			}
		}
		if len(comments) > 0 {
			payload["comments"] = comments
		}
	}

	var out struct {
		ID      int64  `json:"id"`
		HTMLURL string `json:"html_url"`
	}
	if err := c.doJSON(ctx, conn, secret, http.MethodPost, revURL, payload, &out); err != nil {
		return "", err
	}
	if out.HTMLURL != "" {
		return out.HTMLURL, nil
	}
	return fmt.Sprintf("%s/pulls/%d#pullrequestreview-%d", strings.TrimSuffix(base, "/api/v1"), in.PRNumber, out.ID), nil
}

// PublishBranchAndCreatePR commits `in.Files` onto a brand-new `swe/*` branch and opens a Pull Request
// directly from the Control Plane over HTTPS — ZERO Git credentials ever enter any Runner or Sandbox.
func (c *Client) PublishBranchAndCreatePR(ctx context.Context, conn ForgeConfig, secret string, in PublishPRInput) (PublishPRResult, error) {
	owner, name, err := ValidateRepoSlug(in.Repo)
	if err != nil {
		return PublishPRResult{}, err
	}
	if len(in.Files) == 0 {
		return PublishPRResult{}, errors.New("no changed files to publish")
	}
	branchName, err := NormalizeSWEBranch(in.BranchName, "auto")
	if err != nil {
		return PublishPRResult{}, err
	}
	baseBranch := strings.TrimSpace(in.BaseBranch)
	if baseBranch == "" {
		baseBranch = "main"
	}
	commitMsg := strings.TrimSpace(in.CommitMessage)
	if commitMsg == "" {
		commitMsg = strings.TrimSpace(in.Title)
	}
	if commitMsg == "" {
		commitMsg = "feat: automated SWE update"
	}

	if conn.Kind == ForgeKindGitea {
		return c.publishGitea(ctx, conn, secret, owner, name, baseBranch, branchName, commitMsg, in)
	}
	return c.publishGitHub(ctx, conn, secret, owner, name, baseBranch, branchName, commitMsg, in)
}

func (c *Client) publishGitHub(ctx context.Context, conn ForgeConfig, secret, owner, name, baseBranch, branchName, commitMsg string, in PublishPRInput) (PublishPRResult, error) {
	base := resolveAPIBase(conn)
	eOwner, eName := url.PathEscape(owner), url.PathEscape(name)

	// 1. Resolve base branch HEAD commit & root tree SHA
	var branchInfo struct {
		Commit struct {
			SHA    string `json:"sha"`
			Commit struct {
				Tree struct {
					SHA string `json:"sha"`
				} `json:"tree"`
			} `json:"commit"`
		} `json:"commit"`
	}
	if err := c.doJSON(ctx, conn, secret, http.MethodGet, fmt.Sprintf("%s/repos/%s/%s/branches/%s", base, eOwner, eName, url.PathEscape(baseBranch)), nil, &branchInfo); err != nil {
		return PublishPRResult{}, fmt.Errorf("resolve base branch %q: %w", baseBranch, err)
	}
	baseCommitSHA := branchInfo.Commit.SHA
	baseTreeSHA := branchInfo.Commit.Commit.Tree.SHA
	if baseCommitSHA == "" || baseTreeSHA == "" {
		return PublishPRResult{}, fmt.Errorf("base branch %q returned empty commit/tree SHA", baseBranch)
	}

	// 2. Upload blobs for modified/added files and build Git tree entries
	treeEntries := make([]map[string]any, 0, len(in.Files))
	for _, f := range in.Files {
		cleanPath := strings.TrimLeft(strings.ReplaceAll(f.Path, "\\", "/"), "/")
		if f.Deleted {
			treeEntries = append(treeEntries, map[string]any{
				"path": cleanPath,
				"mode": "100644",
				"type": "blob",
				"sha":  nil,
			})
			continue
		}
		// Validate base64 before sending
		if _, decErr := base64.StdEncoding.DecodeString(f.RawBase64); decErr != nil {
			return PublishPRResult{}, fmt.Errorf("invalid base64 for %s: %w", cleanPath, decErr)
		}
		var blobRes struct {
			SHA string `json:"sha"`
		}
		if err := c.doJSON(ctx, conn, secret, http.MethodPost, fmt.Sprintf("%s/repos/%s/%s/git/blobs", base, eOwner, eName), map[string]any{
			"content":  f.RawBase64,
			"encoding": "base64",
		}, &blobRes); err != nil {
			return PublishPRResult{}, fmt.Errorf("create git blob for %s: %w", cleanPath, err)
		}
		treeEntries = append(treeEntries, map[string]any{
			"path": cleanPath,
			"mode": "100644",
			"type": "blob",
			"sha":  blobRes.SHA,
		})
	}

	// 3. Create new tree
	var treeRes struct {
		SHA string `json:"sha"`
	}
	if err := c.doJSON(ctx, conn, secret, http.MethodPost, fmt.Sprintf("%s/repos/%s/%s/git/trees", base, eOwner, eName), map[string]any{
		"base_tree": baseTreeSHA,
		"tree":      treeEntries,
	}, &treeRes); err != nil {
		return PublishPRResult{}, fmt.Errorf("create git tree: %w", err)
	}

	// 4. Create atomic commit
	var commitRes struct {
		SHA string `json:"sha"`
	}
	if err := c.doJSON(ctx, conn, secret, http.MethodPost, fmt.Sprintf("%s/repos/%s/%s/git/commits", base, eOwner, eName), map[string]any{
		"message": commitMsg,
		"tree":    treeRes.SHA,
		"parents": []string{baseCommitSHA},
	}, &commitRes); err != nil {
		return PublishPRResult{}, fmt.Errorf("create git commit: %w", err)
	}

	// 5. Create or fast-forward `refs/heads/swe/...`
	refURL := fmt.Sprintf("%s/repos/%s/%s/git/refs", base, eOwner, eName)
	if err := c.doJSON(ctx, conn, secret, http.MethodPost, refURL, map[string]any{
		"ref": "refs/heads/" + branchName,
		"sha": commitRes.SHA,
	}, nil); err != nil {
		// If `swe/...` already exists from an earlier iteration, update ref
		patchURL := fmt.Sprintf("%s/repos/%s/%s/git/refs/heads/%s", base, eOwner, eName, branchName)
		if perr := c.doJSON(ctx, conn, secret, http.MethodPatch, patchURL, map[string]any{
			"sha":   commitRes.SHA,
			"force": true,
		}, nil); perr != nil {
			return PublishPRResult{}, fmt.Errorf("create branch %s: %w", branchName, err)
		}
	}

	// 6. Open Pull Request
	var prRes struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	if err := c.doJSON(ctx, conn, secret, http.MethodPost, fmt.Sprintf("%s/repos/%s/%s/pulls", base, eOwner, eName), map[string]any{
		"title": in.Title,
		"body":  in.Body,
		"head":  branchName,
		"base":  baseBranch,
	}, &prRes); err != nil {
		return PublishPRResult{}, fmt.Errorf("create pull request: %w", err)
	}

	return PublishPRResult{
		BranchName: branchName,
		CommitSHA:  commitRes.SHA,
		PRNumber:   prRes.Number,
		HTMLURL:    prRes.HTMLURL,
	}, nil
}

func (c *Client) publishGitea(ctx context.Context, conn ForgeConfig, secret, owner, name, baseBranch, branchName, commitMsg string, in PublishPRInput) (PublishPRResult, error) {
	base := resolveAPIBase(conn)
	eOwner, eName := url.PathEscape(owner), url.PathEscape(name)

	// Check existing file SHAs on baseBranch so Gitea knows `create` vs `update` vs `delete`
	fileOps := make([]map[string]any, 0, len(in.Files))
	for _, f := range in.Files {
		cleanPath := strings.TrimLeft(strings.ReplaceAll(f.Path, "\\", "/"), "/")
		var existing struct {
			SHA string `json:"sha"`
		}
		metaURL := fmt.Sprintf("%s/repos/%s/%s/contents/%s?ref=%s", base, eOwner, eName, cleanPath, url.QueryEscape(baseBranch))
		existsErr := c.doJSON(ctx, conn, secret, http.MethodGet, metaURL, nil, &existing)

		if f.Deleted {
			if existsErr == nil && existing.SHA != "" {
				fileOps = append(fileOps, map[string]any{
					"operation": "delete",
					"path":      cleanPath,
					"sha":       existing.SHA,
				})
			}
			continue
		}
		op := "create"
		entry := map[string]any{
			"path":    cleanPath,
			"content": f.RawBase64,
		}
		if existsErr == nil && existing.SHA != "" {
			op = "update"
			entry["sha"] = existing.SHA
		}
		entry["operation"] = op
		fileOps = append(fileOps, entry)
	}

	var batchRes struct {
		Commit struct {
			SHA string `json:"sha"`
		} `json:"commit"`
	}
	if err := c.doJSON(ctx, conn, secret, http.MethodPost, fmt.Sprintf("%s/repos/%s/%s/contents", base, eOwner, eName), map[string]any{
		"branch":     baseBranch,
		"new_branch": branchName,
		"message":    commitMsg,
		"files":      fileOps,
	}, &batchRes); err != nil {
		return PublishPRResult{}, fmt.Errorf("gitea batch commit to %s: %w", branchName, err)
	}

	var prRes struct {
		Number  int    `json:"number"`
		HTMLURL string `json:"html_url"`
	}
	if err := c.doJSON(ctx, conn, secret, http.MethodPost, fmt.Sprintf("%s/repos/%s/%s/pulls", base, eOwner, eName), map[string]any{
		"title": in.Title,
		"body":  in.Body,
		"head":  branchName,
		"base":  baseBranch,
	}, &prRes); err != nil {
		return PublishPRResult{}, fmt.Errorf("gitea create pull request: %w", err)
	}

	return PublishPRResult{
		BranchName: branchName,
		CommitSHA:  batchRes.Commit.SHA,
		PRNumber:   prRes.Number,
		HTMLURL:    prRes.HTMLURL,
	}, nil
}
