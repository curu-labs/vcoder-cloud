package runner

import (
	"github.com/curu-labs/vcoder-cloud/internal/tenant"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestInternalForwardFailsClosedWithoutSharedSecret(t *testing.T) {
	for _, secret := range []string{"", "configured-peer-secret"} {
		hub := NewClusterHub("", HubOptions{Authenticator: tenant.NewAuthenticator("jwt-is-enabled"), InternalSecret: secret})
		for _, header := range []string{"", "wrong-secret"} {
			req := httptest.NewRequest(http.MethodPost, "/internal/runner-rpc", strings.NewReader(`{"runner_id":"runner","method":"tool.execute","params":{}}`))
			req.Header.Set("X-VCoder-Internal-Secret", header)
			rec := httptest.NewRecorder()
			hub.ServeInternalForward(rec, req)
			if rec.Code != http.StatusUnauthorized {
				t.Fatalf("secret configured=%v header=%q status=%d", secret != "", header, rec.Code)
			}
		}
	}
	hub := NewClusterHub("", HubOptions{InternalSecret: "configured-peer-secret"})
	req := httptest.NewRequest(http.MethodPost, "/internal/runner-rpc", strings.NewReader(`{"runner_id":"offline","method":"tool.execute","params":{}}`))
	req.Header.Set("X-VCoder-Internal-Secret", "configured-peer-secret")
	rec := httptest.NewRecorder()
	hub.ServeInternalForward(rec, req)
	if rec.Code != http.StatusNotFound {
		t.Fatalf("authenticated call should reach runner lookup, got %d", rec.Code)
	}
}
