package clibridge

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/auth"
)

func TestParseCLIStreamLineAndGateResponses(t *testing.T) {
	initLine := `{"type":"system","subtype":"init","session_id":"sess_1","tools":["Bash","Read","mcp__vcoder_cloud__swe_propose_pr"]}`
	p, ok := ParseCLIStreamLine("vct_1", "sess_1", []byte(initLine))
	if !ok || len(p.Events) != 1 || p.Events[0].Kind != "cli_init" {
		t.Fatalf("unexpected init parse: ok=%v %+v", ok, p)
	}

	deltaLine := `{"type":"stream_event","event":{"type":"content_block_delta","delta":{"type":"text_delta","text":"hello"}}}`
	p, ok = ParseCLIStreamLine("vct_1", "sess_1", []byte(deltaLine))
	if !ok || len(p.Events) != 1 || p.Events[0].Kind != "text_delta" {
		t.Fatalf("unexpected delta parse: %+v", p)
	}

	gateLine := `{"type":"control_request","request_id":"req_42","request":{"subtype":"can_use_tool","tool_name":"Bash","tool_use_id":"call_1","input":{"command":"go test ./..."}}}`
	p, ok = ParseCLIStreamLine("vct_1", "sess_1", []byte(gateLine))
	if !ok || p.ControlRequest == nil || p.ControlRequest.RequestID != "req_42" || p.ControlRequest.ToolName != "Bash" {
		t.Fatalf("unexpected control_request parse: %+v", p)
	}

	allowBytes, err := BuildCLIGateResponse("req_42", p.ControlRequest.Input, TaskResolveGateParams{Decision: "allow_once"})
	if err != nil || !strings.Contains(string(allowBytes), `"behavior":"allow"`) || !strings.Contains(string(allowBytes), `go test ./...`) {
		t.Fatalf("unexpected allow response: %s %v", allowBytes, err)
	}

	denyBytes, err := BuildCLIGateResponse("req_42", p.ControlRequest.Input, TaskResolveGateParams{Decision: "deny", Feedback: "no push"})
	if err != nil || !strings.Contains(string(denyBytes), `"behavior":"deny"`) || !strings.Contains(string(denyBytes), `"no push"`) {
		t.Fatalf("unexpected deny response: %s %v", denyBytes, err)
	}

	ansBytes, err := BuildCLIGateResponse("req_q", json.RawMessage(`{"questions":[{"id":"q1"}]}`), TaskResolveGateParams{
		Decision: "allow_once",
		Answers:  map[string]string{"q1": "yes"},
	})
	if err != nil || !strings.Contains(string(ansBytes), `"answers":{"q1":"yes"}`) {
		t.Fatalf("unexpected question answer response: %s %v", ansBytes, err)
	}

	resLine := `{"type":"result","subtype":"success","is_error":false,"result":"All fixed","num_turns":2,"usage":{"input_tokens":120,"output_tokens":45}}`
	p, ok = ParseCLIStreamLine("vct_1", "sess_1", []byte(resLine))
	if !ok || !p.IsResult || p.IsError || p.ResultText != "All fixed" || p.InputTokens != 120 || p.OutputTokens != 45 {
		t.Fatalf("unexpected result parse: %+v", p)
	}
}

func runGitCmd(t *testing.T, dir string, args ...string) {
	t.Helper()
	cmd := exec.Command("git", args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(),
		"GIT_AUTHOR_NAME=Test",
		"GIT_AUTHOR_EMAIL=test@example.com",
		"GIT_COMMITTER_NAME=Test",
		"GIT_COMMITTER_EMAIL=test@example.com",
	)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("git %v in %s failed: %v\n%s", args, dir, err, out)
	}
}

func TestIsolatedWorktreePrepareCollectAndCleanup(t *testing.T) {
	ctx := context.Background()
	wsRoot := t.TempDir()
	originBare := filepath.Join(t.TempDir(), "origin.git")
	runGitCmd(t, filepath.Dir(originBare), "init", "--bare", originBare)

	repoDir := filepath.Join(wsRoot, "repos", "demo")
	if err := os.MkdirAll(repoDir, 0o755); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repoDir, "init", "-b", "main")
	runGitCmd(t, repoDir, "remote", "add", "origin", originBare)
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("base\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	runGitCmd(t, repoDir, "add", "README.md")
	runGitCmd(t, repoDir, "commit", "-m", "initial")
	runGitCmd(t, repoDir, "push", "-u", "origin", "main")

	// Dirty the developer's primary working tree; isolated worktree must leave it untouched.
	if err := os.WriteFile(filepath.Join(repoDir, "README.md"), []byte("developer wip\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	res, err := PrepareIsolatedWorktree(ctx, wsRoot, WorktreePrepareParams{
		TaskID:       "vct_1234",
		RepoPath:     "repos/demo",
		BaseBranch:   "main",
		WorktreeSlug: "demo-1234",
		BranchName:   "swe/demo-1234",
	})
	if err != nil {
		t.Fatalf("PrepareIsolatedWorktree: %v", err)
	}
	if res.BaseRef != "origin/main" {
		t.Fatalf("expected origin/main base ref, got %q", res.BaseRef)
	}
	// Primary checkout must still contain developer wip untouched.
	primaryData, _ := os.ReadFile(filepath.Join(repoDir, "README.md"))
	if string(primaryData) != "developer wip\n" {
		t.Fatalf("primary repo was mutated: %q", string(primaryData))
	}
	// Worktree must have clean origin/main content.
	wtData, _ := os.ReadFile(filepath.Join(res.WorktreePath, "README.md"))
	if string(wtData) != "base\n" {
		t.Fatalf("worktree did not start from origin/main: %q", string(wtData))
	}

	// Make a code change + sensitive file inside the isolated worktree.
	if err := os.WriteFile(filepath.Join(res.WorktreePath, "main.go"), []byte("package main\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(res.WorktreePath, ".github", "workflows"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(res.WorktreePath, ".github", "workflows", "ci.yml"), []byte("name: ci\n"), 0o644); err != nil {
		t.Fatal(err)
	}

	summary, err := CollectWorktreeChanges(ctx, wsRoot, WorktreeCollectParams{
		WorktreePath: res.WorktreePath,
		IncludeBlobs: true,
	})
	if err != nil {
		t.Fatalf("CollectWorktreeChanges: %v", err)
	}
	if len(summary.ChangedFiles) != 2 || len(summary.SensitiveFiles) != 1 {
		t.Fatalf("unexpected summary: %+v", summary)
	}
	foundMain := false
	for _, f := range summary.Files {
		if f.Path == "main.go" {
			raw, _ := base64.StdEncoding.DecodeString(f.RawBase64)
			if string(raw) != "package main\n" {
				t.Fatalf("unexpected blob for main.go: %q", string(raw))
			}
			foundMain = true
		}
	}
	if !foundMain {
		t.Fatalf("missing main.go blob in %+v", summary.Files)
	}

	// Path escape must be rejected.
	if _, err := PrepareIsolatedWorktree(ctx, wsRoot, WorktreePrepareParams{
		RepoPath:     "../../etc",
		WorktreeSlug: "escape",
	}); err == nil {
		t.Fatal("expected path traversal repo_path to be rejected")
	}

	if err := CleanupIsolatedWorktree(ctx, wsRoot, WorktreeCleanupParams{
		RepoPath:     "repos/demo",
		WorktreePath: res.WorktreePath,
	}); err != nil {
		t.Fatalf("CleanupIsolatedWorktree: %v", err)
	}
	if _, err := os.Stat(res.WorktreePath); !os.IsNotExist(err) {
		t.Fatalf("expected worktree directory to be removed")
	}
}

func TestStdioMCPProposePRServer(t *testing.T) {
	var received PublishPRRequest
	ipcSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Authorization") != "Bearer tok_local" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		_ = json.NewDecoder(r.Body).Decode(&received)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(PublishPRResponse{
			Number:     77,
			HTMLURL:    "https://github.com/acme/demo/pull/77",
			BranchName: "swe/demo-77",
		})
	}))
	defer ipcSrv.Close()

	input := strings.Join([]string{
		`{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}`,
		`{"jsonrpc":"2.0","method":"notifications/initialized"}`,
		`{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}`,
		`{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"swe_propose_pr","arguments":{"title":"feat: fix bug","body":"details"}}}`,
	}, "\n") + "\n"

	var out bytes.Buffer
	if err := RunStdioMCPProposePR(context.Background(), strings.NewReader(input), &out, ipcSrv.URL, "tok_local", "vct_77", "sess_77"); err != nil {
		t.Fatalf("RunStdioMCPProposePR: %v", err)
	}
	lines := strings.Split(strings.TrimSpace(out.String()), "\n")
	if len(lines) != 3 {
		t.Fatalf("expected 3 JSON-RPC responses (notification skipped), got %d:\n%s", len(lines), out.String())
	}
	if !strings.Contains(lines[1], `"swe_propose_pr"`) {
		t.Fatalf("tools/list missing swe_propose_pr: %s", lines[1])
	}
	if !strings.Contains(lines[2], `https://github.com/acme/demo/pull/77`) {
		t.Fatalf("tools/call missing PR URL: %s", lines[2])
	}
	if received.TaskID != "vct_77" || received.Title != "feat: fix bug" {
		t.Fatalf("unexpected IPC payload: %+v", received)
	}
}

func TestHubMultiPodForwardingAndOriginRejection(t *testing.T) {
	authn := auth.NewAuthenticator(strings.Repeat("j", 32))
	dir := NewMemoryAgentDirectory()
	internalSec := strings.Repeat("i", 32)

	hubA := NewHub(HubOptions{
		Authenticator:  authn,
		Directory:      dir,
		PodID:          "pod-a",
		InternalSecret: internalSec,
	})
	muxA := http.NewServeMux()
	muxA.HandleFunc("/ws/runner", hubA.ServeWS)
	muxA.HandleFunc("/internal/runner-rpc", hubA.ServeInternalForward)
	srvA := httptest.NewServer(muxA)
	defer srvA.Close()
	hubA.podPeerURL = srvA.URL

	// Browser Origin on /ws/runner must be rejected with 403.
	req, _ := http.NewRequest(http.MethodGet, srvA.URL+"/ws/runner", nil)
	req.Header.Set("Origin", "https://evil.example")
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 for browser origin, got %d", resp.StatusCode)
	}

	caller := auth.Principal{OrgID: "org_1", UserID: "usr_1"}
	runnerTok, err := authn.SignToken(auth.Principal{
		OrgID:    caller.OrgID,
		UserID:   caller.UserID,
		RunnerID: "coder:alice:dev",
		ExpUnix:  time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatal(err)
	}

	wsURL := "ws" + strings.TrimPrefix(srvA.URL, "http") + "/ws/runner"
	agent, err := NewAgent(AgentConfig{
		ControlWSURL:  wsURL,
		RunnerToken:   runnerTok,
		RunnerID:      "coder:alice:dev",
		WorkspaceRoot: t.TempDir(),
		CLIVersion:    "test-cli",
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go func() { _ = agent.RunOnce(ctx) }()

	waitCtx, waitCancel := context.WithTimeout(auth.WithPrincipal(ctx, caller), 5*time.Second)
	defer waitCancel()
	if err := hubA.WaitForAgent(waitCtx, "coder:alice:dev"); err != nil {
		t.Fatalf("WaitForAgent on pod-a: %v", err)
	}

	// Pod B shares the same directory and forwards an RPC to Pod A over /internal/runner-rpc.
	hubB := NewHub(HubOptions{
		Authenticator:  authn,
		Directory:      dir,
		PodID:          "pod-b",
		InternalSecret: internalSec,
	})
	var cancelRes TaskCancelResult
	if err := hubB.Call(auth.WithPrincipal(ctx, caller), "coder:alice:dev", "task.cancel", TaskCancelParams{
		TaskID:    "vct_missing",
		SessionID: "sess_missing",
	}, &cancelRes); err != nil {
		t.Fatalf("cross-pod forwarded Call failed: %v", err)
	}
	if cancelRes.Cancelled {
		t.Fatal("expected cancelled=false for non-running task")
	}
}
