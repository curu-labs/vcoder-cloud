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
	"github.com/curu-labs/agent-core/policy"
	"github.com/curu-labs/agent-core/runner"
	"github.com/curu-labs/agent-core/session"
	"github.com/curu-labs/agent-core/tenant"
	"github.com/curu-labs/vcoder-cloud/internal/coder"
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
	st, err := session.NewSQLiteStore(filepath.Join(t.TempDir(), "vcoder_cloud.sqlite"))
	if err != nil {
		t.Fatalf("NewSQLiteStore: %v", err)
	}
	defer st.Close()

	authn := tenant.NewAuthenticator("test-jwt-secret")
	hub := runner.NewClusterHub("", runner.HubOptions{Authenticator: authn})
	eng := loop.NewEngine(st, hub, policy.NewBroker(), mockLLM{}, loop.Config{})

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

	svc, err := NewService(st, hub, eng, authn, coderCli, false)
	if err != nil {
		t.Fatalf("NewService: %v", err)
	}
	svc.ServiceToken = "internal-vbot-bridge-token"
	svc.PublicWSURL = "wss://vcoder-cloud.corp.internal/ws/runner"

	handler := svc.Handler()

	// 1. Test `/v1/coder/workspaces/wake` via VBot service-to-service auth headers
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

// Cloud SWE task sessions must run the agent-core engine in the SWE scenario;
// an empty Scenario would fall back to the office prompt and tool catalogue.
func TestResolveSessionBotUsesSWEScenario(t *testing.T) {
	s := &Service{taskBySess: map[string]string{"sess_1": "task_1"}, sessionCred: map[string]taskSecretContext{}}
	prof, ok := s.ResolveSessionBot(context.Background(), "sess_1")
	if !ok {
		t.Fatal("expected task session to resolve as a bot session")
	}
	if prof.Scenario != loop.ScenarioSWE || prof.EffectiveScenario() != loop.ScenarioSWE {
		t.Fatalf("Scenario = %q, want %q", prof.Scenario, loop.ScenarioSWE)
	}
	if _, ok := s.ResolveSessionBot(context.Background(), "unknown"); ok {
		t.Fatal("non-task session must not resolve as a bot session")
	}
}
