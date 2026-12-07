package coder

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

type memRoundTripper struct {
	handler http.Handler
}

func (m memRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	m.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func TestCoderClientListAndWakeStoppedWorkspace(t *testing.T) {
	var state atomic.Int32 // 0 = stopped, 1 = starting, 2 = running
	var startCalls atomic.Int32

	mux := http.NewServeMux()
	mux.HandleFunc("/api/v2/users/me", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Coder-Session-Token") != "coder_pat_alice" {
			http.Error(w, "bad token", http.StatusUnauthorized)
			return
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":       "u-1",
			"username": "alice",
			"email":    "alice@curu.dev",
		})
	})
	writeWS := func(w http.ResponseWriter) {
		st := "stopped"
		ag := "disconnected"
		switch state.Load() {
		case 1:
			st = "starting"
			state.Store(2)
		case 2:
			st = "running"
			ag = "connected"
		}
		_ = json.NewEncoder(w).Encode(map[string]any{
			"id":                    "ws-uuid-01",
			"name":                  "dev-main",
			"owner_name":            "alice",
			"template_name":         "k8s-fullstack",
			"template_display_name": "K8s Fullstack Dev",
			"latest_build": map[string]any{
				"id":     "b-1",
				"status": st,
				"resources": []map[string]any{{
					"agents": []map[string]any{{"name": "main", "status": ag}},
				}},
			},
		})
	}
	mux.HandleFunc("/api/v2/workspaces", func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("Coder-Session-Token") != "coder_pat_alice" {
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		rec := httptest.NewRecorder()
		writeWS(rec)
		var single map[string]any
		_ = json.Unmarshal(rec.Body.Bytes(), &single)
		_ = json.NewEncoder(w).Encode(map[string]any{"workspaces": []any{single}})
	})
	mux.HandleFunc("/api/v2/workspaces/alice/dev-main", func(w http.ResponseWriter, r *http.Request) {
		writeWS(w)
	})
	mux.HandleFunc("/api/v2/workspaces/ws-uuid-01/builds", func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var body map[string]string
		_ = json.NewDecoder(r.Body).Decode(&body)
		if body["transition"] != "start" {
			http.Error(w, "expected start transition", http.StatusBadRequest)
			return
		}
		startCalls.Add(1)
		state.Store(1)
		w.WriteHeader(http.StatusCreated)
		_, _ = w.Write([]byte(`{"id":"b-2","status":"starting"}`))
	})

	cli := NewClient(ClientConfig{
		TrustedBaseURL: "https://coder.example.com",
		HTTPClient:     &http.Client{Transport: memRoundTripper{handler: mux}},
		PollInterval:   10 * time.Millisecond,
		StartTimeout:   2 * time.Second,
	})

	ctx := context.Background()
	list, err := cli.ListWorkspaces(ctx, "", "coder_pat_alice")
	if err != nil || len(list) != 1 {
		t.Fatalf("ListWorkspaces err=%v list=%+v", err, list)
	}
	if list[0].Status != "stopped" || list[0].RunnerID != "coder:alice:dev-main" {
		t.Fatalf("unexpected workspace summary: %+v", list[0])
	}

	woken, didWake, err := cli.EnsureWorkspaceRunning(ctx, "", "coder_pat_alice", "", "dev-main")
	if err != nil {
		t.Fatalf("EnsureWorkspaceRunning failed: %v", err)
	}
	if !didWake || startCalls.Load() != 1 || woken.Status != "running" {
		t.Fatalf("expected workspace to wake once to running, got didWake=%v calls=%d ws=%+v", didWake, startCalls.Load(), woken)
	}

	webIDE, vscode := BuildIDELinks("https://coder.example.com", "alice", "dev-main", "/home/alice/.vcoder/worktrees/order-t1")
	if !strings.Contains(webIDE, "/@alice/dev-main/apps/code-server?folder=") || !strings.Contains(vscode, "vscode://coder.coder-remote/open?") {
		t.Fatalf("unexpected IDE deep links: web=%q vscode=%q", webIDE, vscode)
	}
}
