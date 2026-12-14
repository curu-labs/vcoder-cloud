package auth

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestAuthenticatorSignVerifyAndFailClosed(t *testing.T) {
	disabled := NewAuthenticator("")
	if disabled.Enabled() {
		t.Fatal("empty secret must fail closed")
	}
	if _, err := disabled.VerifyBearer("Bearer anything"); err == nil {
		t.Fatal("disabled authenticator must reject tokens")
	}

	a := NewAuthenticator(strings.Repeat("k", 32))
	tok, err := a.SignToken(Principal{
		OrgID:    "org_1",
		UserID:   "usr_1",
		RunnerID: "coder:alice:dev",
		ExpUnix:  time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	p, err := a.VerifyBearer("Bearer " + tok)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if p.OrgID != "org_1" || p.UserID != "usr_1" || p.RunnerID != "coder:alice:dev" {
		t.Fatalf("unexpected principal: %+v", p)
	}

	if _, err := NewAuthenticator(strings.Repeat("x", 32)).VerifyToken(tok); err == nil {
		t.Fatal("wrong signing key must fail verification")
	}

	expired, err := a.SignToken(Principal{
		OrgID:   "org_1",
		UserID:  "usr_1",
		ExpUnix: time.Now().Add(-time.Minute).Unix(),
	})
	if err != nil {
		t.Fatalf("sign expired: %v", err)
	}
	if _, err := a.VerifyToken(expired); err == nil {
		t.Fatal("expired token must fail verification")
	}

	ctx := WithPrincipal(context.Background(), p)
	got, ok := PrincipalFromContext(ctx)
	if !ok || got != p {
		t.Fatalf("context principal mismatch: ok=%v got=%+v", ok, got)
	}
}
