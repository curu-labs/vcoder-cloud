package runner

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/websocket"
	"github.com/curu-labs/vcoder-cloud/internal/protocol"
	"github.com/curu-labs/vcoder-cloud/internal/tenant"
)

func TestDeviceJWTAllowsOnlyExactWorkspaceIdentity(t *testing.T) {
	// SHA-256("/workspace") is shared with the desktop's UTF-8 path contract.
	const derived = "device::workspace::c52ddf65534b7b46035084358ab7902be4bfef220bdb503ac7039cc861905b05"
	for _, tt := range []struct {
		name, id, root string
		mode           protocol.RunnerMode
		allow          bool
	}{
		{"legacy", "device", "/workspace", protocol.RunnerModeDesktopLocal, true},
		{"derived", derived, "/workspace", protocol.RunnerModeDesktopLocal, true},
		{"utf8", "device::workspace::4b34309d85d778b72cb4eb42dc8b9fc8868d84dd25d7e92fd2ed789c2ec8f8ae", "/工作区/项目", protocol.RunnerModeDesktopLocal, true},
		{"different_path", derived, "/other", protocol.RunnerModeDesktopLocal, false},
		{"arbitrary_suffix", "device::workspace::other", "/workspace", protocol.RunnerModeDesktopLocal, false},
		{"different_base", strings.Replace(derived, "device::", "another::", 1), "/workspace", protocol.RunnerModeDesktopLocal, false},
		{"cloud_vm", derived, "/workspace", protocol.RunnerModeCloudVM, false},
		{"missing_path", derived, "", protocol.RunnerModeDesktopLocal, false},
	} {
		t.Run(tt.name, func(t *testing.T) {
			auth := tenant.NewAuthenticator("test-device-secret")
			token, err := auth.SignToken(tenant.Principal{OrgID: "org", UserID: "user", RunnerID: "device", ExpUnix: time.Now().Add(time.Hour).Unix()})
			if err != nil {
				t.Fatal(err)
			}
			hub := NewClusterHub("", HubOptions{Authenticator: auth})
			srv := httptest.NewServer(http.HandlerFunc(hub.ServeWS))
			defer srv.Close()
			conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
			if err != nil {
				t.Fatal(err)
			}
			peer := protocol.NewPeer(conn, nil, nil)
			defer peer.Close()
			go peer.Serve(context.Background())
			ctx, cancel := context.WithTimeout(context.Background(), time.Second)
			defer cancel()
			var result protocol.RunnerRegisterResult
			err = peer.Call(ctx, "runner.register", protocol.RunnerRegisterParams{RunnerID: tt.id, WorkspaceRoot: tt.root, Mode: tt.mode, AuthToken: token}, &result)
			if (err == nil) != tt.allow {
				t.Fatalf("allow=%v error=%v", tt.allow, err)
			}
		})
	}
}

func TestDevOrgUserTokenBindsRunnerOwnerWithoutJWTSecret(t *testing.T) {
	auth := tenant.NewAuthenticator("")
	hub := NewClusterHub("", HubOptions{Authenticator: auth})
	srv := httptest.NewServer(http.HandlerFunc(hub.ServeWS))
	defer srv.Close()

	conn, _, err := websocket.DefaultDialer.Dial("ws"+strings.TrimPrefix(srv.URL, "http"), nil)
	if err != nil {
		t.Fatal(err)
	}
	peer := protocol.NewPeer(conn, nil, nil)
	defer peer.Close()
	go peer.Serve(context.Background())

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	var result protocol.RunnerRegisterResult
	if err := peer.Call(ctx, "runner.register", protocol.RunnerRegisterParams{
		RunnerID:      "desktop-local-dev",
		WorkspaceRoot: "/workspace",
		Mode:          protocol.RunnerModeDesktopLocal,
		AuthToken:     "acme:local-user",
	}, &result); err != nil {
		t.Fatalf("runner.register failed: %v", err)
	}

	caller := tenant.Principal{OrgID: "acme", UserID: "local-user"}
	if err := hub.AuthorizeRunnerAccess(ctx, caller, "desktop-local-dev"); err != nil {
		t.Fatalf("expected acme:local-user to authorize runner, got %v", err)
	}
	if list := hub.ListRunners(ctx, caller); len(list) != 1 || list[0].RunnerID != "desktop-local-dev" {
		t.Fatalf("expected ListRunners to include desktop-local-dev, got %+v", list)
	}

	otherTenant := tenant.Principal{OrgID: "org_default", UserID: "user_default"}
	if err := hub.AuthorizeRunnerAccess(ctx, otherTenant, "desktop-local-dev"); err == nil {
		t.Fatalf("expected cross-tenant caller to be denied")
	}
}
