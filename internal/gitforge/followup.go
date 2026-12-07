package gitforge

// PR Review Follow-Up Thread Inspection & Auto-Resolution (`bot-lite` `prreview_followup.go` parity):
// - Lists unresolved inline review comments/threads left on previous rounds so the PR Reviewer Bot can verify fixes
// - Resolves fixed review threads (`POST /repos/{owner}/{repo}/pulls/comments/{id}/resolve` on Gitea, or replies+closes on GitHub)

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"

	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
)

type PriorReviewThread struct {
	ThreadID string `json:"thread_id"`
	Path     string `json:"path"`
	Line     int    `json:"line"`
	Author   string `json:"author,omitempty"`
	Body     string `json:"body"`
}

func (c *Client) ListUnresolvedReviewThreads(ctx context.Context, conn ecosystem.AppConnection, secret, repo string, prNumber int) ([]PriorReviewThread, error) {
	owner, name, err := ValidateRepoSlug(repo)
	if err != nil {
		return nil, err
	}
	if prNumber <= 0 {
		return nil, errors.New("pr_number must be > 0")
	}
	base := resolveAPIBase(conn)

	// Fetch PR review comments (`GET /repos/{owner}/{repo}/pulls/{pr}/comments`) — supported on both GitHub & Gitea >= 1.20,
	// falling back to Gitea reviews pagination (`GET /repos/{owner}/{repo}/pulls/{pr}/reviews`) if needed.
	var rawComments []struct {
		ID       int64  `json:"id"`
		Path     string `json:"path"`
		Line     int    `json:"line"`
		Position int    `json:"position"`
		Body     string `json:"body"`
		Resolver any    `json:"resolver"` // Gitea sets non-nil resolver object when resolved
		Resolved bool   `json:"resolved"`
		User     struct {
			Login string `json:"login"`
		} `json:"user"`
	}
	commentsURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/comments?per_page=100", base, url.PathEscape(owner), url.PathEscape(name), prNumber)
	if err := c.doJSON(ctx, conn, secret, http.MethodGet, commentsURL, nil, &rawComments); err == nil && len(rawComments) > 0 {
		out := make([]PriorReviewThread, 0, len(rawComments))
		for _, rc := range rawComments {
			if rc.Resolved || rc.Resolver != nil || strings.TrimSpace(rc.Body) == "" {
				continue
			}
			ln := rc.Line
			if ln <= 0 {
				ln = rc.Position
			}
			out = append(out, PriorReviewThread{
				ThreadID: strconv.FormatInt(rc.ID, 10),
				Path:     rc.Path,
				Line:     ln,
				Author:   rc.User.Login,
				Body:     rc.Body,
			})
		}
		return out, nil
	}

	if conn.Kind == ecosystem.ConnKindGitea {
		var reviews []struct {
			ID   int64 `json:"id"`
			User struct {
				Login string `json:"login"`
			} `json:"user"`
		}
		revURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/reviews?limit=30", base, url.PathEscape(owner), url.PathEscape(name), prNumber)
		if err := c.doJSON(ctx, conn, secret, http.MethodGet, revURL, nil, &reviews); err != nil {
			return nil, err
		}
		var out []PriorReviewThread
		seen := map[int64]bool{}
		for _, rv := range reviews {
			if rv.ID <= 0 {
				continue
			}
			var rComments []struct {
				ID       int64  `json:"id"`
				Path     string `json:"path"`
				LineNum  int    `json:"original_position"`
				Resolver any    `json:"resolver"`
				Body     string `json:"body"`
			}
			rcURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/reviews/%d/comments", base, url.PathEscape(owner), url.PathEscape(name), prNumber, rv.ID)
			if c.doJSON(ctx, conn, secret, http.MethodGet, rcURL, nil, &rComments) != nil {
				continue
			}
			for _, rc := range rComments {
				if rc.ID <= 0 || seen[rc.ID] || rc.Resolver != nil || strings.TrimSpace(rc.Body) == "" {
					continue
				}
				seen[rc.ID] = true
				out = append(out, PriorReviewThread{
					ThreadID: strconv.FormatInt(rc.ID, 10),
					Path:     rc.Path,
					Line:     rc.LineNum,
					Author:   rv.User.Login,
					Body:     rc.Body,
				})
			}
		}
		return out, nil
	}
	return []PriorReviewThread{}, nil
}

func (c *Client) ResolveReviewThread(ctx context.Context, conn ecosystem.AppConnection, secret, repo string, prNumber int, threadID, note string) (string, error) {
	owner, name, err := ValidateRepoSlug(repo)
	if err != nil {
		return "", err
	}
	tid := strings.TrimSpace(threadID)
	if tid == "" {
		return "", errors.New("thread_id is required")
	}
	base := resolveAPIBase(conn)

	if conn.Kind == ecosystem.ConnKindGitea {
		// Gitea inline review comment thread resolve endpoint (`resolve_thread` parity)
		resolveURL := fmt.Sprintf("%s/repos/%s/%s/pulls/comments/%s/resolve", base, url.PathEscape(owner), url.PathEscape(name), url.PathEscape(tid))
		if err := c.doJSON(ctx, conn, secret, http.MethodPost, resolveURL, map[string]any{}, nil); err != nil {
			return "", err
		}
		return fmt.Sprintf("已将 Gitea PR #%d 的评审线程 %s 标记为已解决", prNumber, tid), nil
	}

	// GitHub REST fallback: reply to the review comment confirming resolution
	replyBody := strings.TrimSpace(note)
	if replyBody == "" {
		replyBody = "✅ Verified fixed in latest commit."
	}
	replyURL := fmt.Sprintf("%s/repos/%s/%s/pulls/%d/comments/%s/replies", base, url.PathEscape(owner), url.PathEscape(name), prNumber, url.PathEscape(tid))
	if err := c.doJSON(ctx, conn, secret, http.MethodPost, replyURL, map[string]any{"body": replyBody}, nil); err != nil {
		return "", err
	}
	return fmt.Sprintf("已在 GitHub PR #%d 评审线程 %s 回复确认修复", prNumber, tid), nil
}
