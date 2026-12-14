package cloudtask

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/auth"
	"github.com/curu-labs/vcoder-cloud/internal/clibridge"
)

func TestAsyncCreateTaskReturns202ImmediatelyAndFailsCleanlyWithWebhookRetry(t *testing.T) {
	var attempts atomic.Int32
	var validSig atomic.Bool
	webhookSecret := "whsec_retry_test_secret"
	whSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mac := hmac.New(sha256.New, []byte(webhookSecret))
		mac.Write(body)
		want := "sha256=" + hex.EncodeToString(mac.Sum(nil))
		if r.Header.Get("X-VCoder-Signature") == want {
			validSig.Store(true)
		}
		if attempts.Add(1) == 1 {
			w.WriteHeader(http.StatusInternalServerError)
			return
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer whSrv.Close()

	svc, authn, _ := newTestService(t, "")
	svc.RunnerReadyTimeout = 150 * time.Millisecond
	svc.WebhookBackoffs = []time.Duration{0, 20 * time.Millisecond}
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()

	tok := signUserToken(t, authn, "org_1", "alice")
	createBody, _ := json.Marshal(CreateTaskRequest{
		WorkspaceOwner: "alice",
		WorkspaceName:  "offline-ws",
		RepoPath:       "app",
		Prompt:         "fix bug",
		LLMAPIKey:      "sk-byok",
		WebhookURL:     whSrv.URL,
		WebhookSecret:  webhookSecret,
	})
	start := time.Now()
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/tasks", strings.NewReader(string(createBody)))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted, got %d", resp.StatusCode)
	}
	if time.Since(start) > time.Second {
		t.Fatalf("POST /v1/tasks blocked synchronously for %s", time.Since(start))
	}
	var created TaskDetailResponse
	if err := json.NewDecoder(resp.Body).Decode(&created); err != nil {
		t.Fatal(err)
	}
	if !strings.HasPrefix(created.Task.BranchName, "swe/") {
		t.Fatalf("expected swe/* branch, got %q", created.Task.BranchName)
	}

	svc.WaitBackground()

	got, encSec, _, err := svc.Tasks.GetWithSecrets(context.Background(), auth.Principal{OrgID: "org_1", UserID: "alice"}, created.Task.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != TaskFailed || encSec != "" {
		t.Fatalf("expected failed task with wiped secrets, got status=%s enc=%q", got.Status, encSec)
	}
	if attempts.Load() < 2 || !validSig.Load() {
		t.Fatalf("expected webhook retry with valid HMAC signature, attempts=%d validSig=%v", attempts.Load(), validSig.Load())
	}
}

func TestCancelDuringProvisioningAndTerminalImmutability(t *testing.T) {
	svc, authn, _ := newTestService(t, "")
	svc.RunnerReadyTimeout = 5 * time.Second
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()
	tok := signUserToken(t, authn, "org_1", "alice")

	createBody, _ := json.Marshal(CreateTaskRequest{
		WorkspaceOwner: "alice",
		WorkspaceName:  "slow-ws",
		RepoPath:       "app",
		Prompt:         "refactor",
		LLMAPIKey:      "sk-secret",
	})
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/tasks", strings.NewReader(string(createBody)))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	var created TaskDetailResponse
	_ = json.NewDecoder(resp.Body).Decode(&created)
	resp.Body.Close()

	// Cancel immediately while provisioning is waiting on runner.
	cReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/tasks/"+created.Task.TaskID+"/cancel", nil)
	cReq.Header.Set("Authorization", "Bearer "+tok)
	cResp, err := http.DefaultClient.Do(cReq)
	if err != nil {
		t.Fatal(err)
	}
	cResp.Body.Close()
	if cResp.StatusCode != http.StatusOK {
		t.Fatalf("cancel status = %d", cResp.StatusCode)
	}

	svc.WaitBackground()

	caller := auth.Principal{OrgID: "org_1", UserID: "alice"}
	got, encSec, _, err := svc.Tasks.GetWithSecrets(context.Background(), caller, created.Task.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != TaskCancelled || encSec != "" {
		t.Fatalf("expected cancelled task with cleared secrets, got status=%s enc=%q", got.Status, encSec)
	}

	// Late Save/CAS attempt must never reopen a terminal task.
	got.Status = TaskRunning
	if _, ok, err := svc.Tasks.CompareAndSave(context.Background(), got.Version, got); err != nil || ok {
		t.Fatalf("terminal task must not be reopened by CAS: ok=%v err=%v", ok, err)
	}
}

func TestReaperExpiresStaleGatesAndStaleProvisioning(t *testing.T) {
	svc, _, _ := newTestService(t, "")
	ctx := context.Background()
	caller := auth.Principal{OrgID: "org_1", UserID: "alice"}

	// 1. Task awaiting approval with an expired pending gate.
	tGate := Task{
		TaskID:    "vct_gate1",
		OrgID:     caller.OrgID,
		UserID:    caller.UserID,
		SessionID: "33333333-4444-4555-8666-777777777777",
		RunnerID:  "coder:alice:dev",
		Status:    TaskAwaitingApproval,
	}
	if err := svc.Tasks.Save(ctx, tGate); err != nil {
		t.Fatal(err)
	}
	if _, err := svc.Tasks.SavePendingGate(ctx, caller.OrgID, caller.UserID, clibridge.TaskGateNotification{
		TaskID:    tGate.TaskID,
		SessionID: tGate.SessionID,
		GateID:    "gate_old",
		GateKind:  "approval",
		ToolName:  "Bash",
	}); err != nil {
		t.Fatal(err)
	}
	// Backdate gate creation so reaper expires it.
	_, _ = svc.Tasks.db.Exec(`UPDATE vcoder_cloud_task_gates SET created_at_ms = ? WHERE gate_id = 'gate_old'`, time.Now().Add(-48*time.Hour).UnixMilli())

	// 2. Task stranded in waking_workspace on startup.
	tProv := Task{
		TaskID:    "vct_prov1",
		OrgID:     caller.OrgID,
		UserID:    caller.UserID,
		SessionID: "44444444-5555-4666-8777-888888888888",
		RunnerID:  "coder:alice:dev",
		Status:    TaskWakingWorkspace,
	}
	if err := svc.Tasks.Save(ctx, tProv); err != nil {
		t.Fatal(err)
	}

	rep, err := svc.ReapOnce(ctx, true)
	if err != nil {
		t.Fatalf("ReapOnce: %v", err)
	}
	if rep.ExpiredGates != 1 || rep.StaleProvisioning != 1 {
		t.Fatalf("unexpected reap report: %+v", rep)
	}
	g1, _ := svc.Tasks.Get(ctx, caller, tGate.TaskID)
	g2, _ := svc.Tasks.Get(ctx, caller, tProv.TaskID)
	if g1.Status != TaskFailed || g2.Status != TaskFailed {
		t.Fatalf("expected both reaped tasks to fail, got %s and %s", g1.Status, g2.Status)
	}
}

func TestZeroSecretLLMProxyHeadStreamingBYOKQuotaAndRevocation(t *testing.T) {
	var seenAuth string
	var seenPath string
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seenAuth = r.Header.Get("Authorization")
		seenPath = r.URL.Path
		w.Header().Set("Content-Type", "text/event-stream")
		w.WriteHeader(http.StatusOK)
		_, _ = io.WriteString(w, "data: {\"id\":\"c1\",\"choices\":[{\"delta\":{\"content\":\"hi\"}}],\"usage\":{\"prompt_tokens\":17,\"completion_tokens\":9}}\n\n")
		_, _ = io.WriteString(w, "data: [DONE]\n\n")
	}))
	defer upstream.Close()

	svc, _, _ := newTestService(t, "")
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()

	// 1. HEAD /v1/llm-proxy startup probe must return 200 OK without auth.
	headResp, err := http.Head(ts.URL + "/v1/llm-proxy")
	if err != nil {
		t.Fatal(err)
	}
	headResp.Body.Close()
	if headResp.StatusCode != http.StatusOK {
		t.Fatalf("HEAD /v1/llm-proxy status = %d, want 200", headResp.StatusCode)
	}

	ctx := context.Background()
	caller := auth.Principal{OrgID: "org_1", UserID: "alice"}
	task := Task{
		TaskID:    "vct_proxy1",
		OrgID:     caller.OrgID,
		UserID:    caller.UserID,
		SessionID: "55555555-6666-4777-8888-999999999999",
		RunnerID:  "coder:alice:dev",
		Status:    TaskRunning,
	}
	if err := svc.Tasks.Save(ctx, task); err != nil {
		t.Fatal(err)
	}
	enc, _ := svc.Vault.Encrypt(`{"llm_provider":"openai","llm_base_url":"` + upstream.URL + `","llm_api_key":"sk-byok-real"}`)
	if err := svc.Tasks.SaveSecretsAndWebhook(ctx, caller, task.TaskID, enc, "", ""); err != nil {
		t.Fatal(err)
	}

	proxyTok, err := svc.MintTaskProxyToken(task, time.Hour, 1)
	if err != nil {
		t.Fatal(err)
	}

	// 2. First streaming OpenAI call succeeds, injects real BYOK key upstream, and records token usage.
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/llm-proxy/v1/chat/completions", strings.NewReader(`{"model":"claude-sonnet-5.5","stream":true}`))
	req.Header.Set("Authorization", "Bearer "+proxyTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK || !strings.Contains(string(body), `"content":"hi"`) {
		t.Fatalf("proxy response status=%d body=%s", resp.StatusCode, body)
	}
	if seenAuth != "Bearer sk-byok-real" || seenPath != "/v1/chat/completions" {
		t.Fatalf("unexpected upstream request: auth=%q path=%q", seenAuth, seenPath)
	}

	got, _ := svc.Tasks.Get(ctx, caller, task.TaskID)
	if got.LLMCalls != 1 || got.InputTokens != 17 || got.OutputTokens != 9 {
		t.Fatalf("unexpected recorded usage: calls=%d in=%d out=%d", got.LLMCalls, got.InputTokens, got.OutputTokens)
	}

	// 3. Second call exceeds MaxCalls=1 -> 429 Too Many Requests.
	req2, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/llm-proxy/v1/chat/completions", strings.NewReader(`{}`))
	req2.Header.Set("Authorization", "Bearer "+proxyTok)
	resp2, _ := http.DefaultClient.Do(req2)
	resp2.Body.Close()
	if resp2.StatusCode != http.StatusTooManyRequests {
		t.Fatalf("expected 429 after quota, got %d", resp2.StatusCode)
	}

	// 4. After task finishes, even a fresh token is immediately revoked (403).
	_, _ = svc.Tasks.TransitionNonTerminal(ctx, caller.OrgID, caller.UserID, task.TaskID, TaskCompleted, "done", "")
	freshTok, _ := svc.MintTaskProxyToken(task, time.Hour, 10)
	req3, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/llm-proxy/v1/chat/completions", strings.NewReader(`{}`))
	req3.Header.Set("Authorization", "Bearer "+freshTok)
	resp3, _ := http.DefaultClient.Do(req3)
	resp3.Body.Close()
	if resp3.StatusCode != http.StatusForbidden {
		t.Fatalf("expected 403 on terminal task, got %d", resp3.StatusCode)
	}
}

func TestRunnerWSRejectsBrowserOrigin(t *testing.T) {
	svc, _, _ := newTestService(t, "")
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()

	for _, path := range []string{"/ws/runner", "/ws/agent"} {
		req, _ := http.NewRequest(http.MethodGet, ts.URL+path, nil)
		req.Header.Set("Origin", "https://attacker.example")
		resp, err := http.DefaultClient.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != http.StatusForbidden {
			t.Fatalf("expected 403 on %s with Origin, got %d", path, resp.StatusCode)
		}
	}
}
