package gitforge

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
)

func TestNormalizeSWEBranch_AndSensitivePathGuard(t *testing.T) {
	for _, blocked := range []string{"main", "master", "production", "release/v1.0", "refs/heads/main"} {
		if _, err := NormalizeSWEBranch(blocked, "b1"); err == nil {
			t.Fatalf("expected protected branch %q to be rejected", blocked)
		}
	}
	got, err := NormalizeSWEBranch("fix-login-bug", "b1")
	if err != nil || got != "swe/fix-login-bug" {
		t.Fatalf("expected swe/fix-login-bug, got %q (%v)", got, err)
	}
	sens := DetectSensitivePaths([]string{"src/app.go", ".env.production", ".github/workflows/release.yml", "keys/server.pem"})
	if len(sens) != 3 {
		t.Fatalf("expected 3 sensitive files flagged, got %+v", sens)
	}
}

func TestGiteaPublishBranchAndReview(t *testing.T) {
	gitea := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "token gitea_pat_123" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v1/repos/team/svc/contents/main.go":
			_ = json.NewEncoder(w).Encode(map[string]any{"sha": "old_sha_1"})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/team/svc/contents":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"commit": map[string]any{"sha": "gitea_commit_999"},
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/team/svc/pulls":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"number":   19,
				"html_url": "https://git.internal/team/svc/pulls/19",
			})
		case r.Method == http.MethodPost && r.URL.Path == "/api/v1/repos/team/svc/pulls/19/reviews":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"id":       501,
				"html_url": "https://git.internal/team/svc/pulls/19#issuecomment-501",
			})
		default:
			http.NotFound(w, r)
		}
	}))
	defer gitea.Close()

	client := NewClient(true)
	conn := ecosystem.AppConnection{
		Kind:        ecosystem.ConnKindGitea,
		EndpointURL: gitea.URL,
		AuthHeader:  "Authorization",
		AuthPrefix:  "token ",
	}

	res, err := client.PublishBranchAndCreatePR(context.Background(), conn, "gitea_pat_123", PublishPRInput{
		Repo:       "team/svc",
		BaseBranch: "main",
		BranchName: "feat-metrics",
		Title:      "feat: add metrics",
		Body:       "Unit tests pass",
		Files: []FileMutation{{
			Path:      "main.go",
			RawBase64: base64.StdEncoding.EncodeToString([]byte("package main\n")),
		}},
	})
	if err != nil {
		t.Fatalf("PublishBranchAndCreatePR failed: %v", err)
	}
	if res.BranchName != "swe/feat-metrics" || res.PRNumber != 19 || res.CommitSHA != "gitea_commit_999" {
		t.Fatalf("unexpected publish result: %+v", res)
	}

	revURL, err := client.SubmitReview(context.Background(), conn, "gitea_pat_123", CreateReviewInput{
		Repo:     "team/svc",
		PRNumber: 19,
		Event:    "COMMENT",
		Body:     "Looks solid overall.",
		Comments: []InlineReviewComment{{Path: "main.go", Line: 1, Body: "Add doc comment"}},
	})
	if err != nil || revURL == "" {
		t.Fatalf("SubmitReview failed: %v (%s)", err, revURL)
	}
}
