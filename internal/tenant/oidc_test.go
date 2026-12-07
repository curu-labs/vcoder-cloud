package tenant

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"io"
	"math/big"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"
)

type handlerRoundTripper struct {
	handler http.Handler
}

func (rt handlerRoundTripper) RoundTrip(req *http.Request) (*http.Response, error) {
	rec := httptest.NewRecorder()
	rt.handler.ServeHTTP(rec, req)
	return rec.Result(), nil
}

func signTestRS256JWT(t *testing.T, priv *rsa.PrivateKey, kid string, claims map[string]any) string {
	t.Helper()
	hdrBytes, _ := json.Marshal(map[string]string{
		"alg": "RS256",
		"typ": "JWT",
		"kid": kid,
	})
	bodyBytes, _ := json.Marshal(claims)
	input := base64.RawURLEncoding.EncodeToString(hdrBytes) + "." + base64.RawURLEncoding.EncodeToString(bodyBytes)
	sum := sha256.Sum256([]byte(input))
	sig, err := rsa.SignPKCS1v15(rand.Reader, priv, crypto.SHA256, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	return input + "." + base64.RawURLEncoding.EncodeToString(sig)
}

func TestOIDCAuthorizationCodePKCEAndJWKSValidation(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	const issuer = "https://sso.example.com"
	const clientID = "vcoder-web-bot"
	const kid = "key-2026-01"

	var capturedChallenge string
	mux := http.NewServeMux()
	mux.HandleFunc("/.well-known/openid-configuration", func(w http.ResponseWriter, r *http.Request) {
		_ = json.NewEncoder(w).Encode(map[string]string{
			"issuer":                 issuer,
			"authorization_endpoint": issuer + "/authorize",
			"token_endpoint":         issuer + "/oauth/token",
			"jwks_uri":               issuer + "/.well-known/jwks.json",
		})
	})
	mux.HandleFunc("/.well-known/jwks.json", func(w http.ResponseWriter, r *http.Request) {
		eBytes := big.NewInt(int64(rsaKey.PublicKey.E)).Bytes()
		_ = json.NewEncoder(w).Encode(map[string]any{
			"keys": []map[string]string{
				{
					"kty": "RSA",
					"kid": kid,
					"use": "sig",
					"alg": "RS256",
					"n":   base64.RawURLEncoding.EncodeToString(rsaKey.PublicKey.N.Bytes()),
					"e":   base64.RawURLEncoding.EncodeToString(eBytes),
				},
			},
		})
	})
	mux.HandleFunc("/oauth/token", func(w http.ResponseWriter, r *http.Request) {
		raw, _ := io.ReadAll(r.Body)
		vals, _ := url.ParseQuery(string(raw))
		if vals.Get("code") != "auth_code_123" {
			http.Error(w, "invalid code", http.StatusBadRequest)
			return
		}
		// Verify PKCE S256 verifier matches challenge!
		verifier := vals.Get("code_verifier")
		sum := sha256.Sum256([]byte(verifier))
		gotChallenge := base64.RawURLEncoding.EncodeToString(sum[:])
		if gotChallenge != capturedChallenge {
			http.Error(w, "pkce mismatch", http.StatusBadRequest)
			return
		}

		idTok := signTestRS256JWT(t, rsaKey, kid, map[string]any{
			"iss":                issuer,
			"aud":                clientID,
			"sub":                "emp_00891",
			"preferred_username": "alice.wang",
			"email":              "alice.wang@example.com",
			"name":               "Alice Wang",
			"org_id":             "org_acme_rd",
			"exp":                time.Now().Add(time.Hour).Unix(),
		})
		_ = json.NewEncoder(w).Encode(map[string]string{
			"access_token": "opaque_access",
			"id_token":     idTok,
			"token_type":   "Bearer",
		})
	})

	authn := NewAuthenticator("super-secret-enterprise-hmac")
	oidc := NewOIDCProvider(OIDCConfig{
		ProviderName: "Enterprise SSO",
		IssuerURL:    issuer,
		ClientID:     clientID,
		RedirectURL:  "https://bot.example.com/auth/callback",
		HTTPClient:   &http.Client{Transport: handlerRoundTripper{handler: mux}},
	}, authn)

	redirectURL, state, err := oidc.BeginAuthFlow(context.Background(), "https://bot.example.com")
	if err != nil {
		t.Fatalf("BeginAuthFlow: %v", err)
	}
	parsedRedirect, _ := url.Parse(redirectURL)
	capturedChallenge = parsedRedirect.Query().Get("code_challenge")
	if capturedChallenge == "" || parsedRedirect.Query().Get("code_challenge_method") != "S256" {
		t.Fatalf("expected PKCE S256 challenge in %s", redirectURL)
	}

	prin, vcoderJWT, returnOrigin, err := oidc.HandleCallback(context.Background(), state, "auth_code_123")
	if err != nil {
		t.Fatalf("HandleCallback: %v", err)
	}
	if prin.OrgID != "org_acme_rd" || prin.UserID != "alice.wang" || prin.Email != "alice.wang@example.com" {
		t.Fatalf("unexpected mapped principal: %+v", prin)
	}
	if returnOrigin != "https://bot.example.com" {
		t.Fatalf("unexpected return origin: %q", returnOrigin)
	}

	// Verify issued VCoder JWT passes Authenticator.VerifyBearer
	verified, err := authn.VerifyBearer(vcoderJWT)
	if err != nil || verified.UserID != "alice.wang" || verified.OrgID != "org_acme_rd" {
		t.Fatalf("VerifyBearer failed: %v (%+v)", err, verified)
	}

	// Replay of the same state MUST fail
	if _, _, _, err := oidc.HandleCallback(context.Background(), state, "auth_code_123"); err == nil || !strings.Contains(err.Error(), "state") {
		t.Fatalf("expected state replay rejection, got %v", err)
	}

	// Untrusted foreign return origin MUST be rejected to prevent JWT fragment exfiltration
	if _, _, err := oidc.BeginAuthFlow(context.Background(), "https://evil.attacker.example"); err == nil {
		t.Fatalf("expected untrusted foreign returnOrigin to be rejected")
	}

	// Loopback desktop origin (`http://127.0.0.1:<port>`) MUST be allowed
	if _, _, err := oidc.BeginAuthFlow(context.Background(), "http://127.0.0.1:19527"); err != nil {
		t.Fatalf("expected loopback desktop returnOrigin to be allowed, got %v", err)
	}

	// ID token missing `exp` claim MUST be rejected
	noExpTok := signTestRS256JWT(t, rsaKey, kid, map[string]any{
		"iss": issuer,
		"aud": clientID,
		"sub": "emp_00891",
	})
	if _, _, err := oidc.VerifyExternalIDToken(context.Background(), noExpTok); err == nil || !strings.Contains(err.Error(), "exp") {
		t.Fatalf("expected missing exp claim rejection, got %v", err)
	}
}
