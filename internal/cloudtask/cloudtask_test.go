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
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/auth"
	"github.com/curu-labs/vcoder-cloud/internal/clibridge"
	"github.com/curu-labs/vcoder-cloud/internal/coder"
	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
	"github.com/curu-labs/vcoder-cloud/internal/storage"
)

func newTestService(t *testing.T, coderSrvURL string) (*Service, *auth.Authenticator, string) {
	t.Helper()
	dbPath := filepath.Join(t.TempDir(), "vcoder-cloud.sqlite")
	db, dialect, err := storage.OpenDatabase("", dbPath)
	if err != nil {
		t.Fatalf("open db: %v", err)
	}
	t.Cleanup(func() { _ = db.Close() })

	taskStore, err := NewTaskStore(db, dialect == storage.DialectPostgres)
	if err != nil {
		t.Fatalf("new task store: %v", err)
	}

	jwtSecret := strings.Repeat("j", 32)
	masterKey := strings.Repeat("m", 32)
	authn := auth.NewAuthenticator(jwtSecret)
	bus := clibridge.NewMemoryEventBus(256)
	dir := clibridge.NewMemoryAgentDirectory()
	hub := clibridge.NewHub(clibridge.HubOptions{
		Authenticator: authn,
		Directory:     dir,
		PodID:         "test-pod",
	})
	coderCli := coder.NewClient(coder.ClientConfig{
		TrustedBaseURL: coderSrvURL,
		AllowPrivate:   true,
	})
	svc, err := NewService(taskStore, hub, bus, authn, coderCli, true)
	if err != nil {
		t.Fatalf("new service: %v", err)
	}
	svc.Vault = ecosystem.NewVault(masterKey)
	svc.ProxySigningKey = jwtSecret
	svc.ServiceToken = strings.Repeat("s", 32)
	svc.TrustedCoderURL = coderSrvURL
	svc.RunnerReadyTimeout = 2 * time.Second
	svc.WebhookBackoffs = []time.Duration{0, 10 * time.Millisecond}
	t.Cleanup(func() {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
		defer cancel()
		_ = svc.Shutdown(ctx)
	})
	return svc, authn, jwtSecret
}

func signUserToken(t *testing.T, authn *auth.Authenticator, orgID, userID string) string {
	t.Helper()
	tok, err := authn.SignToken(auth.Principal{
		OrgID:   orgID,
		UserID:  userID,
		ExpUnix: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("sign user token: %v", err)
	}
	return tok
}

func TestCloudTaskStoreAndCoderWakeAPI(t *testing.T) {
	started := false
	writeWS := func(w http.ResponseWriter) {
		status := "stopped"
		agStatus := "disconnected"
		if started {
			status = "running"
			agStatus = "connected"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":         "ws_1",
			"name":       "dev-box",
			"owner_name": "alice",
			"latest_build": map[string]any{
				"status": status,
				"resources": []map[string]any{{
					"agents": []map[string]any{{"name": "main", "status": agStatus}},
				}},
			},
		})
	}
	coderSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/users/me":
			_ = json.NewEncoder(w).Encode(map[string]any{"id": "u_1", "username": "alice"})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/workspaces":
			rec := httptest.NewRecorder()
			writeWS(rec)
			var one map[string]any
			_ = json.Unmarshal(rec.Body.Bytes(), &one)
			_ = json.NewEncoder(w).Encode(map[string]any{"workspaces": []any{one}})
		case r.Method == http.MethodGet && r.URL.Path == "/api/v2/workspaces/alice/dev-box":
			writeWS(w)
		case r.Method == http.MethodPost && r.URL.Path == "/api/v2/workspaces/ws_1/builds":
			started = true
			w.WriteHeader(http.StatusCreated)
			_, _ = w.Write([]byte(`{"id":"build_2"}`))
		default:
			http.NotFound(w, r)
		}
	}))
	defer coderSrv.Close()

	svc, authn, _ := newTestService(t, coderSrv.URL)
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()
	tok := signUserToken(t, authn, "org_acme", "alice")

	// Wake workspace API should start stopped workspace and return pairing command.
	body := `{"coder_url":"` + coderSrv.URL + `","coder_token":"ct_123","workspace_owner":"alice","workspace_name":"dev-box"}`
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/coder/workspaces/wake", strings.NewReader(body))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("wake status = %d", resp.StatusCode)
	}
	var wakeResp struct {
		WokeFromSleep  bool   `json:"woke_from_sleep"`
		PairingCommand string `json:"pairing_command"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&wakeResp); err != nil {
		t.Fatal(err)
	}
	if !wakeResp.WokeFromSleep || !strings.Contains(wakeResp.PairingCommand, "VCODER_RUNNER_TOKEN=") {
		t.Fatalf("unexpected wake response: %+v", wakeResp)
	}

	// List workspaces must succeed.
	listReq, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/coder/workspaces", strings.NewReader(`{"coder_url":"`+coderSrv.URL+`","coder_token":"ct_123"}`))
	listReq.Header.Set("Authorization", "Bearer "+tok)
	listResp, err := http.DefaultClient.Do(listReq)
	if err != nil {
		t.Fatal(err)
	}
	listResp.Body.Close()
	if listResp.StatusCode != http.StatusOK {
		t.Fatalf("list workspaces status = %d", listResp.StatusCode)
	}
}

func TestStrictTenantIsolationAndSSEEventReplay(t *testing.T) {
	svc, authn, _ := newTestService(t, "")
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()

	ctx := context.Background()
	alice := auth.Principal{OrgID: "org_a", UserID: "alice"}
	bob := auth.Principal{OrgID: "org_a", UserID: "bob"}

	task := Task{
		TaskID:         "vct_iso1",
		OrgID:          alice.OrgID,
		UserID:         alice.UserID,
		SessionID:      "11111111-2222-4333-8444-555555555555",
		WorkspaceOwner: "alice",
		WorkspaceName:  "dev",
		RunnerID:       "coder:alice:dev",
		RepoPath:       "app",
		BaseBranch:     "main",
		Status:         TaskRunning,
	}
	if err := svc.Tasks.Save(ctx, task); err != nil {
		t.Fatal(err)
	}
	svc.publishEvent(ctx, task.TaskID, task.SessionID, "text_delta", json.RawMessage(`{"text":"hello"}`))
	svc.publishEvent(ctx, task.TaskID, task.SessionID, "tool_use", json.RawMessage(`{"tool_name":"Read"}`))

	// Bob must not be able to read Alice's task or SSE events.
	bobTok := signUserToken(t, authn, bob.OrgID, bob.UserID)
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/tasks/vct_iso1", nil)
	req.Header.Set("Authorization", "Bearer "+bobTok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusNotFound {
		t.Fatalf("expected 404 for cross-user read, got %d", resp.StatusCode)
	}

	// Alice replays events with replay_only=1 & after_seq=1.
	aliceTok := signUserToken(t, authn, alice.OrgID, alice.UserID)
	sseReq, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/tasks/vct_iso1/events?replay_only=1&after_seq=1", nil)
	sseReq.Header.Set("Authorization", "Bearer "+aliceTok)
	sseResp, err := http.DefaultClient.Do(sseReq)
	if err != nil {
		t.Fatal(err)
	}
	defer sseResp.Body.Close()
	var buf bytes.Buffer
	_, _ = buf.ReadFrom(sseResp.Body)
	if !strings.Contains(buf.String(), "id: 2\nevent: tool_use") || strings.Contains(buf.String(), "text_delta") {
		t.Fatalf("unexpected SSE replay after_seq=1:\n%s", buf.String())
	}
}

func TestTerminalTaskClearsSecretsAndRejectsSteer(t *testing.T) {
	svc, authn, _ := newTestService(t, "")
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()
	ctx := context.Background()
	alice := auth.Principal{OrgID: "org_a", UserID: "alice"}

	task := Task{
		TaskID:    "vct_term1",
		OrgID:     alice.OrgID,
		UserID:    alice.UserID,
		SessionID: "22222222-3333-4444-8555-666666666666",
		RunnerID:  "coder:alice:dev",
		Status:    TaskRunning,
	}
	if err := svc.Tasks.Save(ctx, task); err != nil {
		t.Fatal(err)
	}
	enc, _ := svc.Vault.Encrypt(`{"llm_api_key":"sk-secret","forge_token":"ghp_secret"}`)
	if err := svc.Tasks.SaveSecretsAndWebhook(ctx, alice, task.TaskID, enc, "", ""); err != nil {
		t.Fatal(err)
	}

	svc.onAgentCompleted(ctx, alice, clibridge.TaskCompletedNotification{
		TaskID:    task.TaskID,
		SessionID: task.SessionID,
		Summary:   "Done",
	})

	got, encAfter, _, err := svc.Tasks.GetWithSecrets(ctx, alice, task.TaskID)
	if err != nil {
		t.Fatal(err)
	}
	if got.Status != TaskCompleted || got.Summary != "Done" || encAfter != "" {
		t.Fatalf("expected completed task with cleared secrets, got status=%s summary=%q enc=%q", got.Status, got.Summary, encAfter)
	}

	// Steer on finished task must return 409 Conflict.
	tok := signUserToken(t, authn, alice.OrgID, alice.UserID)
	req, _ := http.NewRequest(http.MethodPost, ts.URL+"/v1/tasks/vct_term1/steer", strings.NewReader(`{"prompt":"more"}`))
	req.Header.Set("Authorization", "Bearer "+tok)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusConflict {
		t.Fatalf("expected 409 on steer of terminal task, got %d", resp.StatusCode)
	}
}

func TestRequireCallerFailsClosedWhenAuthUnconfiguredOrBadServiceToken(t *testing.T) {
	dbPath := filepath.Join(t.TempDir(), "failclosed.sqlite")
	db, dialect, err := storage.OpenDatabase("", dbPath)
	if err != nil {
		t.Fatal(err)
	}
	defer db.Close()
	taskStore, _ := NewTaskStore(db, dialect == storage.DialectPostgres)
	svc, _ := NewService(taskStore, nil, nil, auth.NewAuthenticator(""), nil, true)
	svc.ServiceToken = strings.Repeat("s", 32)
	ts := httptest.NewServer(svc.Handler())
	defer ts.Close()

	// Unauthenticated request -> 401
	resp, _ := http.Get(ts.URL + "/v1/tasks")
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401, got %d", resp.StatusCode)
	}

	// Wrong service token -> 401
	req, _ := http.NewRequest(http.MethodGet, ts.URL+"/v1/tasks", nil)
	req.Header.Set("X-VCoder-Service-Token", "wrong")
	req.Header.Set("X-VCoder-Org-Id", "o")
	req.Header.Set("X-VCoder-User-Id", "u")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("expected 401 for wrong service token, got %d", resp.StatusCode)
	}

	// Valid service token missing org/user -> 400
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/v1/tasks", nil)
	req.Header.Set("X-VCoder-Service-Token", svc.ServiceToken)
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusBadRequest {
		t.Fatalf("expected 400 when org/user missing, got %d", resp.StatusCode)
	}

	// Valid service token with org/user -> 200
	req, _ = http.NewRequest(http.MethodGet, ts.URL+"/v1/tasks", nil)
	req.Header.Set("X-VCoder-Service-Token", svc.ServiceToken)
	req.Header.Set("X-VCoder-Org-Id", "org_1")
	req.Header.Set("X-VCoder-User-Id", "usr_1")
	resp, _ = http.DefaultClient.Do(req)
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("expected 200 with valid service token + org/user, got %d", resp.StatusCode)
	}
}
