package cloudtask

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/curu-labs/agent-core/loop"
	"github.com/curu-labs/agent-core/runner"
	"github.com/curu-labs/agent-core/session"
	"github.com/curu-labs/agent-core/tenant"
	"github.com/curu-labs/vcoder-cloud/internal/coder"
	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
	"github.com/curu-labs/vcoder-cloud/internal/storage"
)

func newTestCloudService(t *testing.T) (*Service, *storage.Store, *tenant.Authenticator) {
	t.Helper()
	db, dialect, err := storage.OpenDatabase("", filepath.Join(t.TempDir(), "batch4.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = db.Close() })

	st, err := storage.NewWithOptions(db, dialect, nil, storage.Options{TablePrefix: "vcoder_"})
	if err != nil {
		t.Fatal(err)
	}
	ts, err := NewTaskStore(db, false)
	if err != nil {
		t.Fatal(err)
	}
	jwtSecret := strings.Repeat("j", 32)
	masterKey := strings.Repeat("m", 32)
	authn := tenant.NewAuthenticator(jwtSecret)
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	svc, err := NewService(st, ts, hub, nil, authn, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	eng, err := loop.NewEngine(st, hub, mockLLM{}, loop.Config{
		Profiles:     svc,
		DefaultModel: "vcoder-swe-default",
	})
	if err != nil {
		t.Fatal(err)
	}
	svc.Engine = eng
	svc.Vault = ecosystem.NewVault(masterKey)
	svc.ProxySigningKey = jwtSecret
	svc.RunnerReadyTimeout = 150 * time.Millisecond
	svc.WebhookBackoffs = []time.Duration{0, 5 * time.Millisecond, 10 * time.Millisecond}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		defer cancel()
		_ = svc.Shutdown(ctx)
	})
	return svc, st, authn
}

func TestAsyncCreateTaskReturns202ImmediatelyAndFailsCleanlyWithWebhookRetry(t *testing.T) {
	svc, _, authn := newTestCloudService(t)
	svc.AllowPrivateEndpoints = true

	var webhookAttempts atomic.Int32
	var mu sync.Mutex
	var lastEvent, lastSig string
	var lastBody []byte

	webhookHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		n := webhookAttempts.Add(1)
		body, _ := io.ReadAll(r.Body)
		if n < 3 {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		mu.Lock()
		lastEvent = r.Header.Get("X-VCoder-Event")
		lastSig = r.Header.Get("X-VCoder-Signature")
		lastBody = body
		mu.Unlock()
		w.WriteHeader(http.StatusOK)
	})
	svc.WebhookHTTPClient = &http.Client{Transport: memTripper{h: webhookHandler}}

	// Mock Coder returning an already-running workspace; runner is offline so provisioning fails asynchronously.
	coderMux := http.NewServeMux()
	coderMux.HandleFunc("/api/v2/workspaces/alice/dev-k8s", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id": "ws-1", "name": "dev-k8s", "owner_name": "alice",
			"latest_build": map[string]any{"status": "running"},
		})
	})
	svc.Coder = coder.NewClient(coder.ClientConfig{
		TrustedBaseURL: "https://coder.example",
		HTTPClient:     &http.Client{Transport: memTripper{h: coderMux}},
	})
	svc.TrustedCoderURL = "https://coder.example"

	alice := tenant.Principal{OrgID: "org_curu", UserID: "alice"}
	tok, _ := authn.SignToken(alice)

	createBody, _ := json.Marshal(CreateTaskRequest{
		WorkspaceOwner: "alice",
		WorkspaceName:  "dev-k8s",
		CoderToken:     "coder_tok_123",
		RepoPath:       "workspace/order-svc",
		BaseBranch:     "main",
		Prompt:         "Fix timeout bug",
		LLMAPIKey:      "sk-alice-byok",
		WebhookURL:     "https://office.example/webhooks/vcoder",
		WebhookSecret:  "whsec_super_secret_key_for_hmac_32b",
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/tasks", bytes.NewReader(createBody))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	start := time.Now()
	svc.Handler().ServeHTTP(rec, req)
	elapsed := time.Since(start)

	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202 Accepted immediately, got %d: %s", rec.Code, rec.Body.String())
	}
	if elapsed > time.Second {
		t.Fatalf("POST /v1/tasks blocked for %v; expected immediate async return", elapsed)
	}

	var detail TaskDetailResponse
	if err := json.Unmarshal(rec.Body.Bytes(), &detail); err != nil {
		t.Fatalf("decode response: %v", err)
	}
	if detail.Task.Status != TaskWakingWorkspace {
		t.Fatalf("initial status = %q, want %q", detail.Task.Status, TaskWakingWorkspace)
	}
	if !strings.HasPrefix(detail.Task.BranchName, "swe/") {
		t.Fatalf("branch_name = %q, want unified swe/* prefix", detail.Task.BranchName)
	}

	// Wait for background provisioning (fails waiting for runner) + 3 webhook retry attempts.
	svc.WaitBackground()

	got, encSec, encWH, err := svc.Tasks.GetWithSecrets(context.Background(), alice, detail.Task.TaskID)
	if err != nil {
		t.Fatalf("GetWithSecrets: %v", err)
	}
	if got.Status != TaskFailed {
		t.Fatalf("final status = %q, want failed", got.Status)
	}
	if encSec != "" || encWH != "" {
		t.Fatalf("expected task and webhook secrets cleared after async provision failure, got encSec=%q encWH=%q", encSec, encWH)
	}
	if webhookAttempts.Load() != 3 {
		t.Fatalf("webhook attempts = %d, want 3 (2 retries after 503)", webhookAttempts.Load())
	}

	mu.Lock()
	ev, sig, body := lastEvent, lastSig, lastBody
	mu.Unlock()
	if ev != "task.updated" {
		t.Fatalf("webhook event = %q, want task.updated", ev)
	}
	mac := hmac.New(sha256.New, []byte("whsec_super_secret_key_for_hmac_32b"))
	mac.Write(body)
	wantSig := "sha256=" + hex.EncodeToString(mac.Sum(nil))
	if sig != wantSig {
		t.Fatalf("webhook signature = %q, want %q", sig, wantSig)
	}
}

func TestCancelDuringProvisioningAndTerminalImmutability(t *testing.T) {
	svc, _, authn := newTestCloudService(t)
	svc.RunnerReadyTimeout = 5 * time.Second

	alice := tenant.Principal{OrgID: "org_curu", UserID: "alice"}
	tok, _ := authn.SignToken(alice)

	createBody, _ := json.Marshal(CreateTaskRequest{
		WorkspaceOwner: "alice",
		WorkspaceName:  "dev-k8s",
		RepoPath:       "workspace/app",
		Prompt:         "Refactor auth",
		LLMAPIKey:      "sk-secret-to-wipe",
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/tasks", bytes.NewReader(createBody))
	req.Header.Set("Authorization", "Bearer "+tok)
	rec := httptest.NewRecorder()
	svc.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusAccepted {
		t.Fatalf("expected 202, got %d: %s", rec.Code, rec.Body.String())
	}
	var created TaskDetailResponse
	_ = json.Unmarshal(rec.Body.Bytes(), &created)

	// Cancel immediately while provisioning is waiting for runner.
	cancelReq := httptest.NewRequest(http.MethodPost, "/v1/tasks/"+created.Task.TaskID+"/cancel", strings.NewReader(`{}`))
	cancelReq.Header.Set("Authorization", "Bearer "+tok)
	cancelRec := httptest.NewRecorder()
	svc.Handler().ServeHTTP(cancelRec, cancelReq)
	if cancelRec.Code != http.StatusOK {
		t.Fatalf("cancel failed (%d): %s", cancelRec.Code, cancelRec.Body.String())
	}

	svc.WaitBackground()

	got, encSec, _, err := svc.Tasks.GetWithSecrets(context.Background(), alice, created.Task.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != TaskCancelled || encSec != "" {
		t.Fatalf("expected cancelled with cleared secrets, got status=%s encSec=%q", got.Status, encSec)
	}

	// Late Save or CompareAndSave MUST NOT reopen a terminal task.
	reopen := got
	reopen.Status = TaskRunning
	if err := svc.Tasks.Save(context.Background(), reopen); err != nil {
		t.Fatalf("Save on terminal task returned error: %v", err)
	}
	if _, ok, err := svc.Tasks.CompareAndSave(context.Background(), got.Version, reopen); err != nil || ok {
		t.Fatalf("CompareAndSave must refuse terminal overwrite, got ok=%v err=%v", ok, err)
	}
	after, _ := svc.Tasks.Get(context.Background(), alice, created.Task.TaskID)
	if after.Status != TaskCancelled {
		t.Fatalf("terminal status was overwritten to %q", after.Status)
	}
}

func TestReaperRecoversOrphanTurnsExpiredCheckpointsAndStaleProvisioning(t *testing.T) {
	svc, st, _ := newTestCloudService(t)
	ctx := context.Background()
	alice := tenant.Principal{OrgID: "org_curu", UserID: "alice"}

	// 1. Orphaned running turn (expired lease)
	sessOrphan, err := st.CreateSession(tenant.WithPrincipal(ctx, alice), session.SessionMeta{RunnerID: "coder:alice:ws"})
	if err != nil {
		t.Fatal(err)
	}
	ok, err := st.TryStartTurn(ctx, sessOrphan.SessionID, "turn_orphan")
	if err != nil || !ok {
		t.Fatalf("TryStartTurn: ok=%v err=%v", ok, err)
	}
	if err := st.RenewTurnLease(ctx, sessOrphan.SessionID, "turn_orphan", time.Now().Add(-time.Minute).UnixMilli()); err != nil {
		t.Fatal(err)
	}
	if err := svc.Tasks.Save(ctx, Task{
		TaskID: "vct_orphan", OrgID: alice.OrgID, UserID: alice.UserID,
		SessionID: sessOrphan.SessionID, RunnerID: "coder:alice:ws", Status: TaskRunning,
	}); err != nil {
		t.Fatal(err)
	}
	encSec, _ := svc.Vault.Encrypt(`{"llm_api_key":"sk-orphan"}`)
	_ = svc.Tasks.SaveSecretsAndWebhook(ctx, alice, "vct_orphan", encSec, "", "")

	// 2. Stale approval checkpoint (>24h old)
	sessGate, err := st.CreateSession(tenant.WithPrincipal(ctx, alice), session.SessionMeta{RunnerID: "coder:alice:ws"})
	if err != nil {
		t.Fatal(err)
	}
	if ok, err := st.TryStartTurn(ctx, sessGate.SessionID, "turn_gate"); err != nil || !ok {
		t.Fatalf("TryStartTurn(gate): ok=%v err=%v", ok, err)
	}
	if err := svc.Tasks.Save(ctx, Task{
		TaskID: "vct_gate", OrgID: alice.OrgID, UserID: alice.UserID,
		SessionID: sessGate.SessionID, RunnerID: "coder:alice:ws", Status: TaskAwaitingApproval,
	}); err != nil {
		t.Fatal(err)
	}
	if err := st.SaveCheckpoint(ctx, session.TurnCheckpoint{
		GateID:      "gate_old",
		GateKind:    "approval",
		SessionID:   sessGate.SessionID,
		OrgID:       alice.OrgID,
		UserID:      alice.UserID,
		TurnID:      "turn_gate",
		GatedCall:   session.PendingToolCall{ID: "tc1", Name: "swe_propose_pr"},
		CreatedAtMs: time.Now().Add(-48 * time.Hour).UnixMilli(),
	}); err != nil {
		t.Fatal(err)
	}

	// 3. Stale provisioning task (waking_workspace from crashed pod)
	if err := svc.Tasks.Save(ctx, Task{
		TaskID: "vct_stale_prov", OrgID: alice.OrgID, UserID: alice.UserID,
		SessionID: "sess_stale_prov", RunnerID: "coder:alice:ws", Status: TaskPreparingWorktree,
	}); err != nil {
		t.Fatal(err)
	}
	_ = svc.Tasks.SaveSecretsAndWebhook(ctx, alice, "vct_stale_prov", encSec, "", "")

	rep, err := svc.ReapOnce(ctx, true)
	if err != nil {
		t.Fatalf("ReapOnce: %v", err)
	}
	if rep.OrphanTurns != 1 || rep.ExpiredCheckpoints != 1 || rep.StaleProvisioning != 1 {
		t.Fatalf("unexpected reap report: %+v", rep)
	}

	for _, id := range []string{"vct_orphan", "vct_gate", "vct_stale_prov"} {
		got, sec, _, gerr := svc.Tasks.GetWithSecrets(ctx, alice, id)
		if gerr != nil {
			t.Fatalf("GetWithSecrets(%s): %v", id, gerr)
		}
		if got.Status != TaskFailed {
			t.Fatalf("task %s status = %q, want failed", id, got.Status)
		}
		if sec != "" {
			t.Fatalf("task %s secrets were not cleared after reap", id)
		}
	}
}

func TestZeroSecretLLMProxyStreamingBYOKQuotaAndRevocation(t *testing.T) {
	svc, st, _ := newTestCloudService(t)
	svc.PlatformLLM = PlatformLLMConfig{
		ProviderKind: "anthropic",
		BaseURL:      "https://platform-llm.example",
		APIKey:       "sk-platform-never-in-container",
	}

	var mu sync.Mutex
	var seenPath, seenAuth, seenAPIKey string
	upstreamHandler := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenPath = r.URL.Path
		seenAuth = r.Header.Get("Authorization")
		seenAPIKey = r.Header.Get("x-api-key")
		mu.Unlock()

		if r.URL.Path == "/v1/messages" {
			w.Header().Set("Content-Type", "text/event-stream")
			w.WriteHeader(http.StatusOK)
			_, _ = w.Write([]byte("event: message_start\ndata: {\"type\":\"message_start\",\"message\":{\"usage\":{\"input_tokens\":420,\"output_tokens\":10}}}\n\n"))
			_, _ = w.Write([]byte("event: message_delta\ndata: {\"type\":\"message_delta\",\"usage\":{\"output_tokens\":85}}\n\n"))
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte(`{"id":"chatcmpl-1","usage":{"prompt_tokens":150,"completion_tokens":45}}`))
	})
	svc.ProxyHTTPClient = &http.Client{Transport: memTripper{h: upstreamHandler}}

	ctx := context.Background()
	alice := tenant.Principal{OrgID: "org_curu", UserID: "alice"}

	// Platform-key task with max_calls=2
	sessPlat, _ := st.CreateSession(tenant.WithPrincipal(ctx, alice), session.SessionMeta{RunnerID: "coder:alice:ws"})
	taskPlat := Task{
		TaskID: "vct_proxy_plat", OrgID: alice.OrgID, UserID: alice.UserID,
		SessionID: sessPlat.SessionID, RunnerID: "coder:alice:ws", Status: TaskRunning,
	}
	_ = svc.Tasks.Save(ctx, taskPlat)

	proxyTok, err := svc.MintTaskProxyToken(taskPlat, time.Hour, 2)
	if err != nil {
		t.Fatalf("MintTaskProxyToken: %v", err)
	}

	// 1. Anthropic SSE streaming call injects platform key, strips proxy token, and records SSE usage
	req := httptest.NewRequest(http.MethodPost, "/v1/llm-proxy/v1/messages", strings.NewReader(`{"model":"claude-sonnet-4","stream":true}`))
	req.Header.Set("x-api-key", proxyTok)
	rec := httptest.NewRecorder()
	svc.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("proxy anthropic status = %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "message_delta") {
		t.Fatalf("expected SSE body streamed through, got %s", rec.Body.String())
	}
	mu.Lock()
	if seenPath != "/v1/messages" || seenAPIKey != "sk-platform-never-in-container" || seenAuth != "" {
		t.Fatalf("upstream received path=%q x-api-key=%q auth=%q", seenPath, seenAPIKey, seenAuth)
	}
	mu.Unlock()

	gotPlat, _ := svc.Tasks.Get(ctx, alice, taskPlat.TaskID)
	if gotPlat.InputTokens != 420 || gotPlat.OutputTokens != 85 || gotPlat.LLMCalls != 1 {
		t.Fatalf("unexpected proxy usage accounting: %+v", gotPlat)
	}

	// 2. Second call succeeds; third call hits max_calls=2 quota (429)
	req2 := httptest.NewRequest(http.MethodPost, "/v1/llm-proxy/v1/messages", strings.NewReader(`{}`))
	req2.Header.Set("Authorization", "Bearer "+proxyTok)
	rec2 := httptest.NewRecorder()
	svc.Handler().ServeHTTP(rec2, req2)
	if rec2.Code != http.StatusOK {
		t.Fatalf("second proxy call failed: %d", rec2.Code)
	}

	req3 := httptest.NewRequest(http.MethodPost, "/v1/llm-proxy/v1/messages", strings.NewReader(`{}`))
	req3.Header.Set("Authorization", "Bearer "+proxyTok)
	rec3 := httptest.NewRecorder()
	svc.Handler().ServeHTTP(rec3, req3)
	if rec3.Code != http.StatusTooManyRequests {
		t.Fatalf("expected 429 on quota exceeded, got %d: %s", rec3.Code, rec3.Body.String())
	}

	// 3. BYOK task injects decrypted BYOK key via Bearer and blocks SSRF metadata URL
	sessBYOK, _ := st.CreateSession(tenant.WithPrincipal(ctx, alice), session.SessionMeta{RunnerID: "coder:alice:ws"})
	taskBYOK := Task{
		TaskID: "vct_proxy_byok", OrgID: alice.OrgID, UserID: alice.UserID,
		SessionID: sessBYOK.SessionID, RunnerID: "coder:alice:ws", Status: TaskRunning,
	}
	_ = svc.Tasks.Save(ctx, taskBYOK)
	rawSec, _ := json.Marshal(persistedTaskSecrets{
		LLMProvider: "openai",
		LLMBaseURL:  "https://byok.alice.example/v1",
		LLMAPIKey:   "sk-byok-secret-key",
	})
	encSec, _ := svc.Vault.Encrypt(string(rawSec))
	_ = svc.Tasks.SaveSecretsAndWebhook(ctx, alice, taskBYOK.TaskID, encSec, "", "")

	byokTok, _ := svc.MintTaskProxyToken(taskBYOK, time.Hour, 10)
	reqBYOK := httptest.NewRequest(http.MethodPost, "/v1/llm-proxy/v1/chat/completions", strings.NewReader(`{"model":"gpt-4.1"}`))
	reqBYOK.Header.Set("Authorization", "Bearer "+byokTok)
	recBYOK := httptest.NewRecorder()
	svc.Handler().ServeHTTP(recBYOK, reqBYOK)
	if recBYOK.Code != http.StatusOK {
		t.Fatalf("BYOK proxy failed (%d): %s", recBYOK.Code, recBYOK.Body.String())
	}
	mu.Lock()
	if seenPath != "/v1/chat/completions" || seenAuth != "Bearer sk-byok-secret-key" || seenAPIKey != "" {
		t.Fatalf("BYOK upstream headers wrong: path=%q auth=%q x-api-key=%q", seenPath, seenAuth, seenAPIKey)
	}
	mu.Unlock()
	gotBYOK, _ := svc.Tasks.Get(ctx, alice, taskBYOK.TaskID)
	if gotBYOK.InputTokens != 150 || gotBYOK.OutputTokens != 45 || gotBYOK.LLMCalls != 1 {
		t.Fatalf("unexpected BYOK usage: %+v", gotBYOK)
	}

	// 4. Completing the task immediately revokes the proxy token (403 Forbidden)
	_, _ = svc.Tasks.TransitionNonTerminal(ctx, alice.OrgID, alice.UserID, taskBYOK.TaskID, TaskCompleted, "done", "")
	reqRevoked := httptest.NewRequest(http.MethodPost, "/v1/llm-proxy/v1/chat/completions", strings.NewReader(`{}`))
	reqRevoked.Header.Set("Authorization", "Bearer "+byokTok)
	recRevoked := httptest.NewRecorder()
	svc.Handler().ServeHTTP(recRevoked, reqRevoked)
	if recRevoked.Code != http.StatusForbidden {
		t.Fatalf("expected 403 after task completion, got %d: %s", recRevoked.Code, recRevoked.Body.String())
	}

	// 5. SSRF metadata IP in BYOK base URL is rejected with 400 Bad Request
	sessSSRF, _ := st.CreateSession(tenant.WithPrincipal(ctx, alice), session.SessionMeta{RunnerID: "coder:alice:ws"})
	taskSSRF := Task{
		TaskID: "vct_proxy_ssrf", OrgID: alice.OrgID, UserID: alice.UserID,
		SessionID: sessSSRF.SessionID, RunnerID: "coder:alice:ws", Status: TaskRunning,
	}
	_ = svc.Tasks.Save(ctx, taskSSRF)
	rawSSRF, _ := json.Marshal(persistedTaskSecrets{
		LLMProvider: "openai",
		LLMBaseURL:  "http://169.254.169.254/latest",
		LLMAPIKey:   "sk-ssrf",
	})
	encSSRF, _ := svc.Vault.Encrypt(string(rawSSRF))
	_ = svc.Tasks.SaveSecretsAndWebhook(ctx, alice, taskSSRF.TaskID, encSSRF, "", "")
	ssrfTok, _ := svc.MintTaskProxyToken(taskSSRF, time.Hour, 10)
	reqSSRF := httptest.NewRequest(http.MethodPost, "/v1/llm-proxy/v1/chat/completions", strings.NewReader(`{}`))
	reqSSRF.Header.Set("Authorization", "Bearer "+ssrfTok)
	recSSRF := httptest.NewRecorder()
	svc.Handler().ServeHTTP(recSSRF, reqSSRF)
	if recSSRF.Code != http.StatusBadRequest {
		t.Fatalf("expected 400 on SSRF metadata BYOK URL, got %d: %s", recSSRF.Code, recSSRF.Body.String())
	}
}

func TestRunnerWSRejectsBrowserOrigin(t *testing.T) {
	svc, _, _ := newTestCloudService(t)
	req := httptest.NewRequest(http.MethodGet, "/ws/runner", nil)
	req.Header.Set("Origin", "https://evil.example")
	rec := httptest.NewRecorder()
	svc.Handler().ServeHTTP(rec, req)
	if rec.Code != http.StatusForbidden {
		t.Fatalf("expected 403 Forbidden for browser Origin on /ws/runner, got %d: %s", rec.Code, rec.Body.String())
	}
}
