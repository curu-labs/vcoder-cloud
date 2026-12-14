package cloudtask

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"strings"
	"testing"

	"github.com/curu-labs/agent-core/llm"
	"github.com/curu-labs/agent-core/loop"
	"github.com/curu-labs/agent-core/runner"
	"github.com/curu-labs/agent-core/scenario"
	"github.com/curu-labs/agent-core/session"
	"github.com/curu-labs/agent-core/tenant"
	"github.com/curu-labs/vcoder-cloud/internal/coder"
	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
	"github.com/curu-labs/vcoder-cloud/internal/storage"
)

type mockLLM struct{}

func (mockLLM) StreamTurn(_ context.Context, _ llm.StreamRequest, _ llm.StreamCallbacks) (llm.StreamResult, error) {
	return llm.StreamResult{
		Text:       "Implemented timeout fix and verified unit tests in isolated worktree.",
		StopReason: "end_turn",
	}, nil
}

type memTripper struct {
	h http.Handler
}

func (m memTripper) RoundTrip(r *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	m.h.ServeHTTP(rec, r)
	return rec.Result(), nil
}

func TestCloudTaskStoreAndCoderWakeAPI(t *testing.T) {
	db, dialect, err := storage.OpenDatabase("", filepath.Join(t.TempDir(), "vcoder_cloud.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st, err := storage.NewWithOptions(db, dialect, nil, storage.Options{TablePrefix: "vcoder_"})
	if err != nil {
		t.Fatalf("storage.NewWithOptions: %v", err)
	}
	ts, err := NewTaskStore(db, false)
	if err != nil {
		t.Fatal(err)
	}

	authn := tenant.NewAuthenticator("test-jwt-secret")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})

	coderMux := http.NewServeMux()
	coderMux.HandleFunc("/api/v2/workspaces", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"workspaces": []map[string]any{{
				"id":         "ws-123",
				"name":       "dev-k8s",
				"owner_name": "alice",
				"latest_build": map[string]any{
					"status": "running",
				},
			}},
		})
	})
	coderMux.HandleFunc("/api/v2/workspaces/alice/dev-k8s", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":         "ws-123",
			"name":       "dev-k8s",
			"owner_name": "alice",
			"latest_build": map[string]any{
				"status": "running",
			},
		})
	})

	coderCli := coder.NewClient(coder.ClientConfig{
		TrustedBaseURL: "https://coder.corp.internal",
		HTTPClient:     &http.Client{Transport: memTripper{h: coderMux}},
	})

	svc, err := NewService(st, ts, hub, nil, authn, coderCli, false)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	eng, err := loop.NewEngine(st, hub, mockLLM{}, loop.Config{
		Profiles:     svc,
		DefaultModel: "vcoder-swe-default",
	})
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	svc.Engine = eng
	svc.ServiceToken = "internal-vbot-bridge-token"
	svc.PublicWSURL = "wss://vcoder-cloud.corp.internal/ws/runner"

	handler := svc.Handler()

	// 1. Test `/v1/coder/workspaces/wake` via external service-to-service auth headers
	body, _ := json.Marshal(map[string]any{
		"coder_token":     "coder_tok_alice",
		"workspace_owner": "alice",
		"workspace_name":  "dev-k8s",
	})
	req := httptest.NewRequest(http.MethodPost, "/v1/coder/workspaces/wake", bytes.NewReader(body))
	req.Header.Set("X-VCoder-Service-Token", "internal-vbot-bridge-token")
	req.Header.Set("X-VCoder-Org-Id", "org_curu")
	req.Header.Set("X-VCoder-User-Id", "alice")
	rec := httptest.NewRecorder()
	handler.ServeHTTP(rec, req)

	if rec.Code != http.StatusOK {
		t.Fatalf("expected 200 on wake, got %d: %s", rec.Code, rec.Body.String())
	}
	if !strings.Contains(rec.Body.String(), "cloud-runner.env") || !strings.Contains(rec.Body.String(), "coder:alice:dev-k8s") {
		t.Fatalf("expected pairing command and coder runner id, got %s", rec.Body.String())
	}

	// 2. Verify cross-tenant task isolation in TaskStore
	alice := tenant.Principal{OrgID: "org_curu", UserID: "alice"}
	bob := tenant.Principal{OrgID: "org_curu", UserID: "bob"}
	if err := svc.Tasks.Save(context.Background(), Task{
		TaskID:         "vct_01",
		OrgID:          alice.OrgID,
		UserID:         alice.UserID,
		SessionID:      "sess_01",
		WorkspaceOwner: "alice",
		WorkspaceName:  "dev-k8s",
		RunnerID:       "coder:alice:dev-k8s",
		RepoPath:       "workspace/order-svc",
		Status:         TaskCompleted,
		Summary:        "Fixed bug",
	}); err != nil {
		t.Fatalf("Save task: %v", err)
	}
	if _, err := svc.Tasks.Get(context.Background(), bob, "vct_01"); err == nil {
		t.Fatalf("expected cross-user Get to fail")
	}
	got, err := svc.Tasks.Get(context.Background(), alice, "vct_01")
	if err != nil || got.Summary != "Fixed bug" {
		t.Fatalf("unexpected Get task: %+v err=%v", got, err)
	}
}

func TestMultiReplicaSWEProfileAndStrictTenantBYOKIsolation(t *testing.T) {
	dsn := "file:" + filepath.Join(t.TempDir(), "replicas.sqlite") + "?_pragma=busy_timeout(5000)"
	db1, d1, err := storage.OpenDatabase("", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db1.Close()
	st1, err := storage.NewWithOptions(db1, d1, nil, storage.Options{TablePrefix: "vcoder_"})
	if err != nil {
		t.Fatal(err)
	}
	ts1, err := NewTaskStore(db1, false)
	if err != nil {
		t.Fatal(err)
	}

	db2, d2, err := storage.OpenDatabase("", dsn)
	if err != nil {
		t.Fatal(err)
	}
	defer db2.Close()
	st2, err := storage.NewWithOptions(db2, d2, nil, storage.Options{TablePrefix: "vcoder_"})
	if err != nil {
		t.Fatal(err)
	}
	ts2, err := NewTaskStore(db2, false)
	if err != nil {
		t.Fatal(err)
	}

	vault := ecosystem.NewVault("shared-cluster-master-key")
	authn := tenant.NewAuthenticator("jwt-secret")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})

	podA, err := NewService(st1, ts1, hub, nil, authn, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	podA.Vault = vault

	podB, err := NewService(st2, ts2, hub, nil, authn, nil, false)
	if err != nil {
		t.Fatal(err)
	}
	podB.Vault = vault

	ctx := context.Background()
	alice := tenant.Principal{OrgID: "org_curu", UserID: "alice"}
	bob := tenant.Principal{OrgID: "org_curu", UserID: "bob"}

	sessAlice, err := st1.CreateSession(tenant.WithPrincipal(ctx, alice), session.SessionMeta{
		RunnerID: "coder:alice:ws",
		Model:    "alice-byok-model",
	})
	if err != nil {
		t.Fatal(err)
	}
	sessBob, err := st1.CreateSession(tenant.WithPrincipal(ctx, bob), session.SessionMeta{
		RunnerID: "coder:bob:ws",
		Model:    "platform-model",
	})
	if err != nil {
		t.Fatal(err)
	}

	if err := podA.Tasks.Save(ctx, Task{
		TaskID:         "vct_alice",
		OrgID:          alice.OrgID,
		UserID:         alice.UserID,
		SessionID:      sessAlice.SessionID,
		WorkspaceOwner: "alice",
		WorkspaceName:  "ws",
		RunnerID:       "coder:alice:ws",
		Status:         TaskRunning,
	}); err != nil {
		t.Fatal(err)
	}
	rawSec, _ := json.Marshal(persistedTaskSecrets{
		LLMProvider: "openai",
		LLMBaseURL:  "https://gateway.alice.example/v1",
		LLMAPIKey:   "sk-alice-private-key",
		DefaultMdl:  "alice-byok-model",
		ForgeKind:   "github",
		ForgeToken:  "ghp_alice_pat",
		ForgeRepo:   "acme/order-svc",
	})
	encSec, err := vault.Encrypt(string(rawSec))
	if err != nil {
		t.Fatal(err)
	}
	if err := podA.Tasks.SaveSecretsAndWebhook(ctx, alice, "vct_alice", encSec, "", ""); err != nil {
		t.Fatal(err)
	}

	if err := podA.Tasks.Save(ctx, Task{
		TaskID:         "vct_bob",
		OrgID:          bob.OrgID,
		UserID:         bob.UserID,
		SessionID:      sessBob.SessionID,
		WorkspaceOwner: "bob",
		WorkspaceName:  "ws",
		RunnerID:       "coder:bob:ws",
		Status:         TaskRunning,
	}); err != nil {
		t.Fatal(err)
	}

	// Replica B (zero pod-local RAM state!) resolves Alice's SWE Profile + BYOK + swe_propose_pr
	aliceRef := scenario.SessionRef{
		SessionID:       sessAlice.SessionID,
		OrgID:           alice.OrgID,
		UserID:          alice.UserID,
		PrimaryRunnerID: "coder:alice:ws",
		Model:           "alice-byok-model",
	}
	profAlice, err := podB.Resolve(ctx, aliceRef)
	if err != nil {
		t.Fatalf("podB.Resolve(alice): %v", err)
	}
	if profAlice.Name != "swe" {
		t.Fatalf("profAlice.Name = %q, want swe", profAlice.Name)
	}
	sysPrompt := profAlice.SystemPrompt(scenario.PromptContext{})
	if !strings.Contains(sysPrompt, "VCoder Cloud") || strings.Contains(sysPrompt, "You are VBot") {
		t.Fatalf("expected VCoder Cloud identity without VBot branding, got:\n%s", sysPrompt)
	}
	if _, ok := profAlice.Tool(ToolSWEProposePR); !ok {
		t.Fatal("expected swe_propose_pr tool when ForgeToken is configured")
	}
	aliceProv, aliceMdl, err := profAlice.Models.Main(ctx, aliceRef)
	if err != nil || aliceProv == nil || aliceMdl != "alice-byok-model" {
		t.Fatalf("expected Alice's BYOK provider on podB, got prov=%v model=%q err=%v", aliceProv, aliceMdl, err)
	}

	// Bob's session MUST NOT receive Alice's BYOK provider or Forge PR tool!
	bobRef := scenario.SessionRef{
		SessionID:       sessBob.SessionID,
		OrgID:           bob.OrgID,
		UserID:          bob.UserID,
		PrimaryRunnerID: "coder:bob:ws",
		Model:           "platform-model",
	}
	profBob, err := podB.Resolve(ctx, bobRef)
	if err != nil {
		t.Fatalf("podB.Resolve(bob): %v", err)
	}
	if _, ok := profBob.Tool(ToolSWEProposePR); ok {
		t.Fatal("Bob has no ForgeToken and must not see swe_propose_pr")
	}
	bobProv, bobMdl, err := profBob.Models.Main(ctx, bobRef)
	if err != nil || bobProv != nil || bobMdl != "platform-model" {
		t.Fatalf("CRITICAL: Bob received non-nil BYOK provider (%v) or wrong model (%q)!", bobProv, bobMdl)
	}

	// Cross-tenant attempt (Bob trying to resolve Alice's sessionID) must fail closed
	if _, err := podB.Resolve(ctx, scenario.SessionRef{
		SessionID: sessAlice.SessionID,
		OrgID:     bob.OrgID,
		UserID:    bob.UserID,
	}); err == nil {
		t.Fatal("expected cross-user session resolution to fail")
	}

	// Usage accounting persists across pods and SSE replays events
	profBob.Lifecycle.OnUsage(ctx, scenario.UsageInfo{
		Session: bobRef,
		TurnID:  "turn_1",
		Purpose: scenario.PurposeMain,
		Usage:   llm.Usage{InputTokens: 1200, OutputTokens: 350},
	})
	bobTask, err := podA.Tasks.Get(ctx, bob, "vct_bob")
	if err != nil || bobTask.InputTokens != 1200 || bobTask.OutputTokens != 350 || bobTask.LLMCalls != 1 {
		t.Fatalf("expected usage persisted across replicas, got %+v (err=%v)", bobTask, err)
	}

	_, _ = st1.AppendEvent(ctx, sessBob.SessionID, "turn_1", "activity", map[string]any{"phase": "working", "step": "Running tests"})
	bobTok, _ := authn.SignToken(bob)
	sseReq := httptest.NewRequest(http.MethodGet, "/v1/tasks/vct_bob/events?replay_only=1", nil)
	sseReq.Header.Set("Authorization", "Bearer "+bobTok)
	sseRec := httptest.NewRecorder()
	podB.Handler().ServeHTTP(sseRec, sseReq)
	if sseRec.Code != http.StatusOK || !strings.Contains(sseRec.Body.String(), "event: activity") {
		t.Fatalf("expected SSE activity event replay, got %d:\n%s", sseRec.Code, sseRec.Body.String())
	}
}

func TestTerminalTaskClearsSecretsAndRejectsSteer(t *testing.T) {
	db, dialect, err := storage.OpenDatabase("", filepath.Join(t.TempDir(), "secrets_cleanup.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st, err := storage.NewWithOptions(db, dialect, nil, storage.Options{TablePrefix: "vcoder_"})
	if err != nil {
		t.Fatal(err)
	}
	ts, err := NewTaskStore(db, false)
	if err != nil {
		t.Fatal(err)
	}

	vault := ecosystem.NewVault(strings.Repeat("k", 32))
	authn := tenant.NewAuthenticator(strings.Repeat("j", 32))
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
	svc.Vault = vault

	ctx := context.Background()
	alice := tenant.Principal{OrgID: "org_curu", UserID: "alice"}
	aliceTok, err := authn.SignToken(alice)
	if err != nil {
		t.Fatal(err)
	}

	seedTaskWithSecrets := func(taskID string) string {
		t.Helper()
		sess, serr := st.CreateSession(tenant.WithPrincipal(ctx, alice), session.SessionMeta{
			RunnerID: "coder:alice:ws",
			Model:    "alice-model",
		})
		if serr != nil {
			t.Fatal(serr)
		}
		if err := svc.Tasks.Save(ctx, Task{
			TaskID:         taskID,
			OrgID:          alice.OrgID,
			UserID:         alice.UserID,
			SessionID:      sess.SessionID,
			WorkspaceOwner: "alice",
			WorkspaceName:  "ws",
			RunnerID:       "coder:alice:ws",
			Status:         TaskRunning,
		}); err != nil {
			t.Fatal(err)
		}
		rawSec, _ := json.Marshal(persistedTaskSecrets{
			LLMAPIKey:  "sk-secret-key",
			ForgeToken: "ghp_secret_pat",
		})
		encSec, err := vault.Encrypt(string(rawSec))
		if err != nil {
			t.Fatal(err)
		}
		encWebhook, err := vault.Encrypt("whsec_signing_secret")
		if err != nil {
			t.Fatal(err)
		}
		if err := svc.Tasks.SaveSecretsAndWebhook(ctx, alice, taskID, encSec, "", encWebhook); err != nil {
			t.Fatal(err)
		}
		return sess.SessionID
	}

	// 1. Completing a task clears both enc_secrets_json and webhook_secret_enc
	sessDone := seedTaskWithSecrets("vct_done")
	svc.syncTaskFromSession(ctx, scenario.SessionRef{
		SessionID: sessDone,
		OrgID:     alice.OrgID,
		UserID:    alice.UserID,
	}, TaskCompleted, "")
	gotTask, encSec, encWH, ok, err := svc.Tasks.GetBySession(ctx, sessDone, alice.OrgID, alice.UserID)
	if err != nil || !ok {
		t.Fatalf("GetBySession(done): ok=%v err=%v", ok, err)
	}
	if gotTask.Status != TaskCompleted || encSec != "" || encWH != "" {
		t.Fatalf("expected completed task secrets cleared, got status=%s encSec=%q encWH=%q", gotTask.Status, encSec, encWH)
	}

	// 2. Steering a completed task fails closed with 409 Conflict
	steerReq := httptest.NewRequest(http.MethodPost, "/v1/tasks/vct_done/steer", strings.NewReader(`{"prompt":"keep going"}`))
	steerReq.Header.Set("Authorization", "Bearer "+aliceTok)
	steerRec := httptest.NewRecorder()
	svc.Handler().ServeHTTP(steerRec, steerReq)
	if steerRec.Code != http.StatusConflict {
		t.Fatalf("expected 409 Conflict when steering finished task, got %d: %s", steerRec.Code, steerRec.Body.String())
	}

	// 3. Failing a task clears secrets
	sessFail := seedTaskWithSecrets("vct_fail")
	svc.syncTaskFromSession(ctx, scenario.SessionRef{
		SessionID: sessFail,
		OrgID:     alice.OrgID,
		UserID:    alice.UserID,
	}, TaskFailed, "unit tests failed")
	gotFail, encSecFail, encWHFail, ok, err := svc.Tasks.GetBySession(ctx, sessFail, alice.OrgID, alice.UserID)
	if err != nil || !ok || gotFail.Status != TaskFailed || encSecFail != "" || encWHFail != "" {
		t.Fatalf("expected failed task secrets cleared, got status=%s encSec=%q encWH=%q err=%v", gotFail.Status, encSecFail, encWHFail, err)
	}

	// 4. Cancelling via HTTP API clears secrets immediately
	sessCancel := seedTaskWithSecrets("vct_cancel")
	cancelReq := httptest.NewRequest(http.MethodPost, "/v1/tasks/vct_cancel/cancel", strings.NewReader(`{}`))
	cancelReq.Header.Set("Authorization", "Bearer "+aliceTok)
	cancelRec := httptest.NewRecorder()
	svc.Handler().ServeHTTP(cancelRec, cancelReq)
	if cancelRec.Code != http.StatusOK {
		t.Fatalf("cancel failed (%d): %s", cancelRec.Code, cancelRec.Body.String())
	}
	gotCancel, encSecCancel, encWHCancel, ok, err := svc.Tasks.GetBySession(ctx, sessCancel, alice.OrgID, alice.UserID)
	if err != nil || !ok || gotCancel.Status != TaskCancelled || encSecCancel != "" || encWHCancel != "" {
		t.Fatalf("expected cancelled task secrets cleared, got status=%s encSec=%q encWH=%q err=%v", gotCancel.Status, encSecCancel, encWHCancel, err)
	}
}

func TestRequireCallerFailsClosedWhenAuthUnconfiguredOrBadServiceToken(t *testing.T) {
	db, dialect, err := storage.OpenDatabase("", filepath.Join(t.TempDir(), "auth_fail_closed.sqlite"))
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	st, err := storage.NewWithOptions(db, dialect, nil, storage.Options{TablePrefix: "vcoder_"})
	if err != nil {
		t.Fatal(err)
	}
	ts, err := NewTaskStore(db, false)
	if err != nil {
		t.Fatal(err)
	}

	// Empty JWT secret must NOT fall back to DefaultDevPrincipal on HTTP endpoints.
	svc, err := NewService(st, ts, nil, nil, tenant.NewAuthenticator(""), nil, false)
	if err != nil {
		t.Fatal(err)
	}
	svc.ServiceToken = strings.Repeat("s", 32)

	reqNoAuth := httptest.NewRequest(http.MethodGet, "/v1/tasks", nil)
	recNoAuth := httptest.NewRecorder()
	svc.Handler().ServeHTTP(recNoAuth, reqNoAuth)
	if recNoAuth.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 when JWT authn is disabled, got %d: %s", recNoAuth.Code, recNoAuth.Body.String())
	}

	// Wrong X-VCoder-Service-Token must fail with 401 even if Authorization were also passed.
	authn := tenant.NewAuthenticator(strings.Repeat("j", 32))
	svc.Authn = authn
	tok, _ := authn.SignToken(tenant.Principal{OrgID: "org_curu", UserID: "alice"})
	reqBadSvc := httptest.NewRequest(http.MethodGet, "/v1/tasks", nil)
	reqBadSvc.Header.Set("X-VCoder-Service-Token", "wrong-service-token")
	reqBadSvc.Header.Set("Authorization", "Bearer "+tok)
	recBadSvc := httptest.NewRecorder()
	svc.Handler().ServeHTTP(recBadSvc, reqBadSvc)
	if recBadSvc.Code != http.StatusUnauthorized {
		t.Fatalf("expected 401 on wrong X-VCoder-Service-Token, got %d: %s", recBadSvc.Code, recBadSvc.Body.String())
	}
}
