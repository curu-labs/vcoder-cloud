package tenant

import (
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"
)

var (
	ErrUnauthorized  = errors.New("unauthorized: missing or invalid credentials")
	ErrForbidden     = errors.New("forbidden: cross-tenant or cross-user access denied")
	ErrQuotaExceeded = errors.New("quota exceeded: concurrent turns or token rate limit reached")
)

type ctxKey struct{}

// Principal identifies an authenticated enterprise user or runner device.
type Principal struct {
	OrgID       string `json:"org_id"`
	UserID      string `json:"user_id"`
	Email       string `json:"email,omitempty"`
	DisplayName string `json:"name,omitempty"`
	RunnerID    string `json:"runner_id,omitempty"` // non-empty for device tokens
	ExpUnix     int64  `json:"exp,omitempty"`
}

func DefaultDevPrincipal() Principal {
	return Principal{OrgID: "org_default", UserID: "user_default"}
}

func WithPrincipal(ctx context.Context, p Principal) context.Context {
	return context.WithValue(ctx, ctxKey{}, p)
}

func LookupContext(ctx context.Context) (Principal, bool) {
	if p, ok := ctx.Value(ctxKey{}).(Principal); ok && p.OrgID != "" && p.UserID != "" {
		return p, true
	}
	return Principal{}, false
}

func FromContext(ctx context.Context) Principal {
	if p, ok := LookupContext(ctx); ok {
		return p
	}
	return DefaultDevPrincipal()
}

// Authenticator verifies HMAC-SHA256 signed JWTs (for Web/Desktop/CLI users and Runner devices).
// When `secret` is empty (local dev/single-user mode), unauthenticated requests map to `DefaultDevPrincipal()`.
type Authenticator struct {
	secret []byte
}

func NewAuthenticator(secret string) *Authenticator {
	return &Authenticator{secret: []byte(secret)}
}

func (a *Authenticator) Enabled() bool {
	return len(a.secret) > 0
}

func (a *Authenticator) SignToken(p Principal) (string, error) {
	if len(a.secret) == 0 {
		return "", errors.New("authenticator secret is empty")
	}
	hdr := base64.RawURLEncoding.EncodeToString([]byte(`{"alg":"HS256","typ":"JWT"}`))
	bodyBytes, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	payload := base64.RawURLEncoding.EncodeToString(bodyBytes)
	signingInput := hdr + "." + payload
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(signingInput))
	sig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return signingInput + "." + sig, nil
}

func (a *Authenticator) VerifyBearer(rawAuthHeaderOrToken string) (Principal, error) {
	tok := strings.TrimSpace(rawAuthHeaderOrToken)
	if strings.HasPrefix(strings.ToLower(tok), "bearer ") {
		tok = strings.TrimSpace(tok[7:])
	}
	if !a.Enabled() {
		if tok == "" {
			return DefaultDevPrincipal(), nil
		}
		// Allow lightweight `org:user` test tokens when HMAC secret is unset, or static runner tokens.
		if parts := strings.SplitN(tok, ":", 2); len(parts) == 2 && parts[0] != "" && parts[1] != "" {
			return Principal{OrgID: parts[0], UserID: parts[1]}, nil
		}
		return DefaultDevPrincipal(), nil
	}
	if tok == "" {
		return Principal{}, ErrUnauthorized
	}

	segs := strings.Split(tok, ".")
	if len(segs) != 3 {
		return Principal{}, ErrUnauthorized
	}
	signingInput := segs[0] + "." + segs[1]
	mac := hmac.New(sha256.New, a.secret)
	mac.Write([]byte(signingInput))
	expectedSig := mac.Sum(nil)

	gotSig, err := base64.RawURLEncoding.DecodeString(segs[2])
	if err != nil || !hmac.Equal(gotSig, expectedSig) {
		return Principal{}, ErrUnauthorized
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(segs[1])
	if err != nil {
		return Principal{}, ErrUnauthorized
	}
	var p Principal
	if err := json.Unmarshal(payloadBytes, &p); err != nil || p.OrgID == "" || p.UserID == "" {
		return Principal{}, ErrUnauthorized
	}
	if p.ExpUnix > 0 && time.Now().Unix() > p.ExpUnix {
		return Principal{}, fmt.Errorf("%w: token expired", ErrUnauthorized)
	}
	return p, nil
}

// ── 1000+ User Concurrency & Token-Bucket Rate Limiter ───────────────────────

type QuotaConfig struct {
	MaxConcurrentTurnsPerUser int
	MaxTokensPerMinutePerUser int
}

type userBucket struct {
	activeTurns int
	tokensLeft  float64
	lastRefill  time.Time
}

// Limiter enforces per-user active turn caps and per-minute token budgets across 1,000+ users.
type Limiter struct {
	cfg   QuotaConfig
	mu    sync.Mutex
	users map[string]*userBucket
}

func NewLimiter(cfg QuotaConfig) *Limiter {
	if cfg.MaxConcurrentTurnsPerUser <= 0 {
		cfg.MaxConcurrentTurnsPerUser = 5
	}
	if cfg.MaxTokensPerMinutePerUser <= 0 {
		cfg.MaxTokensPerMinutePerUser = 250_000
	}
	return &Limiter{
		cfg:   cfg,
		users: make(map[string]*userBucket),
	}
}

func (l *Limiter) AcquireTurnSlot(p Principal) (func(), error) {
	key := p.OrgID + "/" + p.UserID
	now := time.Now()

	l.mu.Lock()
	b := l.getOrCreateLocked(key, now)
	if b.activeTurns >= l.cfg.MaxConcurrentTurnsPerUser {
		curActive := b.activeTurns
		l.mu.Unlock()
		return nil, fmt.Errorf("%w: user %s already has %d active turns", ErrQuotaExceeded, p.UserID, curActive)
	}
	if b.tokensLeft <= 0 {
		l.mu.Unlock()
		return nil, fmt.Errorf("%w: user %s minute token budget exhausted", ErrQuotaExceeded, p.UserID)
	}
	b.activeTurns++
	l.mu.Unlock()

	var once sync.Once
	release := func() {
		once.Do(func() {
			l.mu.Lock()
			if ub := l.users[key]; ub != nil && ub.activeTurns > 0 {
				ub.activeTurns--
			}
			l.mu.Unlock()
		})
	}
	return release, nil
}

func (l *Limiter) RecordTokens(p Principal, tokens int) {
	if tokens <= 0 {
		return
	}
	key := p.OrgID + "/" + p.UserID
	now := time.Now()
	l.mu.Lock()
	b := l.getOrCreateLocked(key, now)
	b.tokensLeft -= float64(tokens)
	l.mu.Unlock()
}

func (l *Limiter) getOrCreateLocked(key string, now time.Time) *userBucket {
	b, ok := l.users[key]
	if !ok {
		b = &userBucket{
			tokensLeft: float64(l.cfg.MaxTokensPerMinutePerUser),
			lastRefill: now,
		}
		l.users[key] = b
		return b
	}
	elapsedMin := now.Sub(b.lastRefill).Minutes()
	if elapsedMin > 0 {
		refill := elapsedMin * float64(l.cfg.MaxTokensPerMinutePerUser)
		b.tokensLeft = min(float64(l.cfg.MaxTokensPerMinutePerUser), b.tokensLeft+refill)
		b.lastRefill = now
	}
	return b
}
