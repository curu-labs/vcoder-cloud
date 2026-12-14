// Package auth provides fail-closed HMAC-SHA256 JWT authentication and
// tenant principal context propagation for vcoder-cloud.
package auth

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

// Principal identifies an authenticated caller (user or Coder workspace agent).
type Principal struct {
	OrgID    string `json:"org_id"`
	UserID   string `json:"user_id"`
	RunnerID string `json:"runner_id,omitempty"`
	ExpUnix  int64  `json:"exp,omitempty"`
}

type principalCtxKey struct{}

// WithPrincipal attaches p to ctx.
func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, principalCtxKey{}, p)
}

// PrincipalFromContext retrieves the Principal stored in ctx, if any.
func PrincipalFromContext(ctx context.Context) (Principal, bool) {
	if ctx == nil {
		return Principal{}, false
	}
	p, ok := ctx.Value(principalCtxKey{}).(Principal)
	return p, ok
}

// Authenticator signs and verifies HS256 JWT tokens. It fails closed whenever
// no secret is configured.
type Authenticator struct {
	secret []byte
}

// NewAuthenticator creates an Authenticator with the given HMAC secret.
func NewAuthenticator(secret string) *Authenticator {
	s := strings.TrimSpace(secret)
	if s == "" {
		return &Authenticator{}
	}
	return &Authenticator{secret: []byte(s)}
}

// Enabled reports whether the authenticator has a non-empty signing secret.
func (a *Authenticator) Enabled() bool {
	return a != nil && len(a.secret) > 0
}

var jwtHeaderB64 = base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))

// SignToken encodes and signs p as an HS256 JWT.
func (a *Authenticator) SignToken(p Principal) (string, error) {
	if !a.Enabled() {
		return "", errors.New("authenticator secret is not configured")
	}
	if strings.TrimSpace(p.OrgID) == "" || strings.TrimSpace(p.UserID) == "" {
		return "", errors.New("org_id and user_id are required")
	}
	payload, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	signingInput := jwtHeaderB64 + "." + base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

// VerifyToken validates an HS256 JWT and returns its Principal.
func (a *Authenticator) VerifyToken(raw string) (Principal, error) {
	if !a.Enabled() {
		return Principal{}, errors.New("authenticator is disabled")
	}
	raw = strings.TrimSpace(raw)
	parts := strings.Split(raw, ".")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || parts[2] == "" {
		return Principal{}, errors.New("malformed jwt")
	}
	var hdr struct {
		Alg string `json:"alg"`
	}
	hdrBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil || json.Unmarshal(hdrBytes, &hdr) != nil || hdr.Alg != "HS256" {
		return Principal{}, errors.New("unsupported jwt alg")
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return Principal{}, errors.New("invalid jwt signature encoding")
	}
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(parts[0] + "." + parts[1]))
	if !hmac.Equal(gotSig, mac.Sum(nil)) {
		return Principal{}, errors.New("invalid jwt signature")
	}
	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return Principal{}, errors.New("invalid jwt payload encoding")
	}
	var p Principal
	if err := json.Unmarshal(payloadBytes, &p); err != nil {
		return Principal{}, errors.New("invalid jwt payload")
	}
	if strings.TrimSpace(p.OrgID) == "" || strings.TrimSpace(p.UserID) == "" {
		return Principal{}, errors.New("incomplete jwt claims")
	}
	if p.ExpUnix > 0 && time.Now().Unix() >= p.ExpUnix {
		return Principal{}, errors.New("jwt expired")
	}
	return p, nil
}

// VerifyBearer parses an HTTP "Authorization: Bearer <jwt>" header.
func (a *Authenticator) VerifyBearer(authHeader string) (Principal, error) {
	h := strings.TrimSpace(authHeader)
	if len(h) <= 7 || !strings.EqualFold(h[:7], "Bearer ") {
		return Principal{}, errors.New("missing bearer token")
	}
	return a.VerifyToken(strings.TrimSpace(h[7:]))
}
