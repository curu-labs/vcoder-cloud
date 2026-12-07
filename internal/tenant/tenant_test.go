package tenant

import (
	"errors"
	"testing"
	"time"
)

func TestJWTSignVerifyAndQuotaEnforcement(t *testing.T) {
	auth := NewAuthenticator("super-secret-enterprise-hmac-key")
	tok, err := auth.SignToken(Principal{
		OrgID:   "acme",
		UserID:  "eng_alice",
		ExpUnix: time.Now().Add(time.Hour).Unix(),
	})
	if err != nil {
		t.Fatalf("SignToken: %v", err)
	}

	got, err := auth.VerifyBearer("Bearer " + tok)
	if err != nil || got.OrgID != "acme" || got.UserID != "eng_alice" {
		t.Fatalf("VerifyBearer failed: %+v, err=%v", got, err)
	}

	if _, err := auth.VerifyBearer("Bearer tampered." + tok); !errors.Is(err, ErrUnauthorized) {
		t.Fatalf("expected ErrUnauthorized on tampered token, got %v", err)
	}

	lim := NewLimiter(QuotaConfig{MaxConcurrentTurnsPerUser: 2, MaxTokensPerMinutePerUser: 1000})
	rel1, err := lim.AcquireTurnSlot(got)
	if err != nil {
		t.Fatal(err)
	}
	rel2, err := lim.AcquireTurnSlot(got)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := lim.AcquireTurnSlot(got); !errors.Is(err, ErrQuotaExceeded) {
		t.Fatalf("expected 3rd concurrent turn to be rejected with ErrQuotaExceeded, got %v", err)
	}
	rel1()
	rel2()

	// Different user has isolated quota!
	bob := Principal{OrgID: "acme", UserID: "eng_bob"}
	relBob, err := lim.AcquireTurnSlot(bob)
	if err != nil {
		t.Fatalf("bob should not be affected by alice's quota: %v", err)
	}
	relBob()
}
