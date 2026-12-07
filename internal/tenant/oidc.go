package tenant

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"math/big"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"
)

type OIDCConfig struct {
	ProviderName   string
	IssuerURL      string
	ClientID       string
	ClientSecret   string
	RedirectURL    string
	AuthEndpoint   string
	TokenEndpoint  string
	JWKSURL        string
	DefaultOrgID   string
	Scopes         []string
	AllowedOrigins []string
	SessionTTL     time.Duration
	HTTPClient     *http.Client
}

type oidcDiscoveryDoc struct {
	Issuer                string `json:"issuer"`
	AuthorizationEndpoint string `json:"authorization_endpoint"`
	TokenEndpoint         string `json:"token_endpoint"`
	JWKSURI               string `json:"jwks_uri"`
}

type pendingAuthState struct {
	CodeVerifier string
	ReturnOrigin string
	ExpiresAt    time.Time
}

type jwkKey struct {
	Kty string `json:"kty"`
	Kid string `json:"kid"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	N   string `json:"n"`
	E   string `json:"e"`
}

type jwksDoc struct {
	Keys []jwkKey `json:"keys"`
}

// OIDCProvider implements standard OpenID Connect 1.0 Authorization Code + PKCE (S256)
// and RS256 JWKS ID-token verification for enterprise SSO login.
type OIDCProvider struct {
	cfg   OIDCConfig
	authn *Authenticator
	hc    *http.Client

	mu            sync.Mutex
	discovered    *oidcDiscoveryDoc
	states        map[string]pendingAuthState
	jwksKeys      map[string]*rsa.PublicKey
	jwksFetchedAt time.Time
}

func NewOIDCProvider(cfg OIDCConfig, authn *Authenticator) *OIDCProvider {
	if cfg.ProviderName == "" {
		cfg.ProviderName = "Enterprise SSO"
	}
	if cfg.DefaultOrgID == "" {
		cfg.DefaultOrgID = "org_enterprise"
	}
	if len(cfg.Scopes) == 0 {
		cfg.Scopes = []string{"openid", "profile", "email"}
	}
	if cfg.SessionTTL <= 0 {
		cfg.SessionTTL = 24 * time.Hour
	}
	hc := cfg.HTTPClient
	if hc == nil {
		hc = &http.Client{Timeout: 15 * time.Second}
	}
	return &OIDCProvider{
		cfg:      cfg,
		authn:    authn,
		hc:       hc,
		states:   make(map[string]pendingAuthState),
		jwksKeys: make(map[string]*rsa.PublicKey),
	}
}

func (p *OIDCProvider) Enabled() bool {
	return p != nil && strings.TrimSpace(p.cfg.IssuerURL) != "" && strings.TrimSpace(p.cfg.ClientID) != ""
}

func (p *OIDCProvider) ProviderName() string {
	if p == nil {
		return ""
	}
	return p.cfg.ProviderName
}

func (p *OIDCProvider) ensureDiscovery(ctx context.Context) (oidcDiscoveryDoc, error) {
	p.mu.Lock()
	if p.discovered != nil {
		doc := *p.discovered
		p.mu.Unlock()
		return doc, nil
	}
	p.mu.Unlock()

	if p.cfg.AuthEndpoint != "" && p.cfg.TokenEndpoint != "" && p.cfg.JWKSURL != "" {
		doc := oidcDiscoveryDoc{
			Issuer:                strings.TrimRight(p.cfg.IssuerURL, "/"),
			AuthorizationEndpoint: p.cfg.AuthEndpoint,
			TokenEndpoint:         p.cfg.TokenEndpoint,
			JWKSURI:               p.cfg.JWKSURL,
		}
		p.mu.Lock()
		p.discovered = &doc
		p.mu.Unlock()
		return doc, nil
	}

	discURL := strings.TrimRight(p.cfg.IssuerURL, "/") + "/.well-known/openid-configuration"
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, discURL, nil)
	if err != nil {
		return oidcDiscoveryDoc{}, err
	}
	resp, err := p.hc.Do(req)
	if err != nil {
		return oidcDiscoveryDoc{}, fmt.Errorf("oidc discovery failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return oidcDiscoveryDoc{}, fmt.Errorf("oidc discovery returned %d", resp.StatusCode)
	}
	var doc oidcDiscoveryDoc
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return oidcDiscoveryDoc{}, err
	}
	p.mu.Lock()
	p.discovered = &doc
	p.mu.Unlock()
	return doc, nil
}

// BeginAuthFlow generates a CSRF state + S256 PKCE challenge and returns the IdP redirect URL.
func (p *OIDCProvider) BeginAuthFlow(ctx context.Context, returnOrigin string) (string, string, error) {
	if !p.Enabled() {
		return "", "", errors.New("OIDC SSO is not configured")
	}
	doc, err := p.ensureDiscovery(ctx)
	if err != nil {
		return "", "", err
	}

	state, err := randomBase64URL(24)
	if err != nil {
		return "", "", err
	}
	verifier, err := randomBase64URL(32)
	if err != nil {
		return "", "", err
	}
	sum := sha256.Sum256([]byte(verifier))
	challenge := base64.RawURLEncoding.EncodeToString(sum[:])

	now := time.Now()
	safeReturnOrigin, err := p.ValidateReturnOrigin(returnOrigin)
	if err != nil {
		return "", "", err
	}
	p.mu.Lock()
	for k, v := range p.states {
		if now.After(v.ExpiresAt) {
			delete(p.states, k)
		}
	}
	p.states[state] = pendingAuthState{
		CodeVerifier: verifier,
		ReturnOrigin: safeReturnOrigin,
		ExpiresAt:    now.Add(10 * time.Minute),
	}
	p.mu.Unlock()

	u, err := url.Parse(doc.AuthorizationEndpoint)
	if err != nil {
		return "", "", err
	}
	q := u.Query()
	q.Set("response_type", "code")
	q.Set("client_id", p.cfg.ClientID)
	q.Set("redirect_uri", p.cfg.RedirectURL)
	q.Set("scope", strings.Join(p.cfg.Scopes, " "))
	q.Set("state", state)
	q.Set("code_challenge", challenge)
	q.Set("code_challenge_method", "S256")
	u.RawQuery = q.Encode()

	return u.String(), state, nil
}

// HandleCallback exchanges the OAuth authorization code, verifies the RS256 OIDC ID token,
// and mints a VCoder multi-tenant JWT.
func (p *OIDCProvider) HandleCallback(ctx context.Context, state, code string) (Principal, string, string, error) {
	if state == "" || code == "" {
		return Principal{}, "", "", fmt.Errorf("%w: missing state or code", ErrUnauthorized)
	}

	p.mu.Lock()
	st, exists := p.states[state]
	delete(p.states, state)
	p.mu.Unlock()
	if !exists || time.Now().After(st.ExpiresAt) {
		return Principal{}, "", "", fmt.Errorf("%w: invalid or expired OIDC state", ErrUnauthorized)
	}

	doc, err := p.ensureDiscovery(ctx)
	if err != nil {
		return Principal{}, "", "", err
	}

	form := url.Values{}
	form.Set("grant_type", "authorization_code")
	form.Set("code", code)
	form.Set("redirect_uri", p.cfg.RedirectURL)
	form.Set("client_id", p.cfg.ClientID)
	if p.cfg.ClientSecret != "" {
		form.Set("client_secret", p.cfg.ClientSecret)
	}
	form.Set("code_verifier", st.CodeVerifier)

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, doc.TokenEndpoint, strings.NewReader(form.Encode()))
	if err != nil {
		return Principal{}, "", "", err
	}
	req.Header.Set("Content-Type", "application/x-www-form-urlencoded")
	req.Header.Set("Accept", "application/json")

	resp, err := p.hc.Do(req)
	if err != nil {
		return Principal{}, "", "", fmt.Errorf("oidc token exchange failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return Principal{}, "", "", fmt.Errorf("%w: token endpoint returned %d", ErrUnauthorized, resp.StatusCode)
	}

	var tokResp struct {
		IDToken string `json:"id_token"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&tokResp); err != nil || tokResp.IDToken == "" {
		return Principal{}, "", "", fmt.Errorf("%w: missing id_token in OIDC response", ErrUnauthorized)
	}

	prin, vcoderJWT, err := p.VerifyExternalIDToken(ctx, tokResp.IDToken)
	if err != nil {
		return Principal{}, "", "", err
	}
	return prin, vcoderJWT, st.ReturnOrigin, nil
}

// VerifyExternalIDToken validates an RS256 OIDC ID token against the provider's JWKS
// and issues a signed VCoder session JWT.
func (p *OIDCProvider) VerifyExternalIDToken(ctx context.Context, rawIDToken string) (Principal, string, error) {
	if !p.Enabled() {
		return Principal{}, "", errors.New("OIDC SSO is not configured")
	}
	doc, err := p.ensureDiscovery(ctx)
	if err != nil {
		return Principal{}, "", err
	}

	segs := strings.Split(strings.TrimSpace(rawIDToken), ".")
	if len(segs) != 3 {
		return Principal{}, "", fmt.Errorf("%w: malformed id_token", ErrUnauthorized)
	}

	hdrBytes, err := base64.RawURLEncoding.DecodeString(segs[0])
	if err != nil {
		return Principal{}, "", ErrUnauthorized
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
	}
	if err := json.Unmarshal(hdrBytes, &hdr); err != nil || hdr.Alg != "RS256" {
		return Principal{}, "", fmt.Errorf("%w: unsupported id_token alg %q (expected RS256)", ErrUnauthorized, hdr.Alg)
	}

	pubKey, err := p.lookupRSAPublicKey(ctx, doc.JWKSURI, hdr.Kid)
	if err != nil {
		return Principal{}, "", err
	}

	sigBytes, err := base64.RawURLEncoding.DecodeString(segs[2])
	if err != nil {
		return Principal{}, "", ErrUnauthorized
	}
	digest := sha256.Sum256([]byte(segs[0] + "." + segs[1]))
	if err := rsa.VerifyPKCS1v15(pubKey, crypto.SHA256, digest[:], sigBytes); err != nil {
		return Principal{}, "", fmt.Errorf("%w: invalid id_token signature", ErrUnauthorized)
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(segs[1])
	if err != nil {
		return Principal{}, "", ErrUnauthorized
	}
	var claims map[string]any
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return Principal{}, "", ErrUnauthorized
	}

	iss, _ := claims["iss"].(string)
	expectedIss := strings.TrimRight(doc.Issuer, "/")
	if expectedIss == "" {
		expectedIss = strings.TrimRight(p.cfg.IssuerURL, "/")
	}
	if strings.TrimRight(iss, "/") != expectedIss {
		return Principal{}, "", fmt.Errorf("%w: issuer mismatch (%q != %q)", ErrUnauthorized, iss, expectedIss)
	}
	if !audienceMatches(claims["aud"], p.cfg.ClientID) {
		return Principal{}, "", fmt.Errorf("%w: audience mismatch", ErrUnauthorized)
	}
	expFloat, hasExp := claims["exp"].(float64)
	if !hasExp {
		return Principal{}, "", fmt.Errorf("%w: id_token missing exp claim", ErrUnauthorized)
	}
	if time.Now().Unix() > int64(expFloat)+30 {
		return Principal{}, "", fmt.Errorf("%w: id_token expired", ErrUnauthorized)
	}

	orgID := firstStringClaim(claims, "org_id", "tenant_id", "hd")
	if orgID == "" {
		orgID = p.cfg.DefaultOrgID
	}
	userID := firstStringClaim(claims, "preferred_username", "email", "sub")
	if userID == "" {
		return Principal{}, "", fmt.Errorf("%w: id_token has no user identifier", ErrUnauthorized)
	}

	prin := Principal{
		OrgID:       sanitizeSlug(orgID),
		UserID:      userID,
		Email:       firstStringClaim(claims, "email"),
		DisplayName: firstStringClaim(claims, "name", "preferred_username"),
		ExpUnix:     time.Now().Add(p.cfg.SessionTTL).Unix(),
	}

	var signed string
	if p.authn != nil && p.authn.Enabled() {
		signed, err = p.authn.SignToken(prin)
		if err != nil {
			return Principal{}, "", err
		}
	} else {
		signed = prin.OrgID + ":" + prin.UserID
	}
	return prin, signed, nil
}

func (p *OIDCProvider) lookupRSAPublicKey(ctx context.Context, jwksURI, kid string) (*rsa.PublicKey, error) {
	p.mu.Lock()
	cached := p.jwksKeys[kid]
	fresh := time.Since(p.jwksFetchedAt) < 10*time.Minute && len(p.jwksKeys) > 0
	if cached == nil && kid == "" && len(p.jwksKeys) == 1 {
		for _, v := range p.jwksKeys {
			cached = v
		}
	}
	p.mu.Unlock()
	if cached != nil && fresh {
		return cached, nil
	}

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, jwksURI, nil)
	if err != nil {
		return nil, err
	}
	resp, err := p.hc.Do(req)
	if err != nil {
		return nil, fmt.Errorf("fetch jwks: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("jwks returned %d", resp.StatusCode)
	}

	var doc jwksDoc
	if err := json.NewDecoder(resp.Body).Decode(&doc); err != nil {
		return nil, err
	}

	parsed := make(map[string]*rsa.PublicKey)
	var firstKey *rsa.PublicKey
	for _, k := range doc.Keys {
		if k.Kty != "RSA" || k.N == "" || k.E == "" {
			continue
		}
		nBytes, err1 := base64.RawURLEncoding.DecodeString(k.N)
		eBytes, err2 := base64.RawURLEncoding.DecodeString(k.E)
		if err1 != nil || err2 != nil {
			continue
		}
		eInt := 0
		for _, b := range eBytes {
			eInt = (eInt << 8) | int(b)
		}
		if eInt <= 1 {
			continue
		}
		pub := &rsa.PublicKey{
			N: new(big.Int).SetBytes(nBytes),
			E: eInt,
		}
		parsed[k.Kid] = pub
		if firstKey == nil {
			firstKey = pub
		}
	}

	p.mu.Lock()
	p.jwksKeys = parsed
	p.jwksFetchedAt = time.Now()
	p.mu.Unlock()

	if pub := parsed[kid]; pub != nil {
		return pub, nil
	}
	if kid == "" && firstKey != nil {
		return firstKey, nil
	}
	return nil, fmt.Errorf("%w: signing key %q not found in JWKS", ErrUnauthorized, kid)
}

func audienceMatches(audClaim any, clientID string) bool {
	switch v := audClaim.(type) {
	case string:
		return v == clientID
	case []any:
		for _, item := range v {
			if s, ok := item.(string); ok && s == clientID {
				return true
			}
		}
	}
	return false
}

func firstStringClaim(claims map[string]any, keys ...string) string {
	for _, k := range keys {
		if v, ok := claims[k].(string); ok && strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func sanitizeSlug(raw string) string {
	return strings.Map(func(r rune) rune {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '_' || r == '-' || r == '.' {
			return r
		}
		return '_'
	}, raw)
}

// ValidateReturnOrigin enforces strict redirect origin hygiene and allowlist checks
// so minted `#vcoder_jwt=...` fragments can never be redirected to untrusted domains.
func (p *OIDCProvider) ValidateReturnOrigin(origin string) (string, error) {
	var allowed []string
	if p != nil {
		allowed = append(allowed, p.cfg.AllowedOrigins...)
		if p.cfg.RedirectURL != "" {
			if ru, err := url.Parse(strings.TrimSpace(p.cfg.RedirectURL)); err == nil && ru.Scheme != "" && ru.Host != "" {
				allowed = append(allowed, ru.Scheme+"://"+ru.Host)
			}
		}
	}
	return SanitizeAllowedReturnOrigin(origin, allowed, true)
}

func SanitizeAllowedReturnOrigin(origin string, allowedOrigins []string, enforceAllowlist bool) (string, error) {
	trimmed := strings.TrimSpace(origin)
	if trimmed == "" {
		return "/", nil
	}
	if strings.ContainsAny(trimmed, "\r\n\t\\") {
		return "", fmt.Errorf("%w: invalid return origin", ErrForbidden)
	}
	u, err := url.Parse(trimmed)
	if err != nil {
		return "", fmt.Errorf("%w: malformed return origin", ErrForbidden)
	}
	if u.User != nil {
		return "", fmt.Errorf("%w: userinfo not allowed in return origin", ErrForbidden)
	}
	if u.Scheme == "" {
		if strings.HasPrefix(trimmed, "/") && !strings.HasPrefix(trimmed, "//") {
			return trimmed, nil
		}
		return "", fmt.Errorf("%w: invalid relative return origin", ErrForbidden)
	}
	if u.Scheme != "http" && u.Scheme != "https" {
		return "", fmt.Errorf("%w: unsupported return origin scheme %q", ErrForbidden, u.Scheme)
	}
	if u.Host == "" {
		return "", fmt.Errorf("%w: missing return origin host", ErrForbidden)
	}

	normalizedOrigin := strings.ToLower(u.Scheme + "://" + u.Host)
	cleanTarget := u.Scheme + "://" + u.Host + strings.TrimRight(u.EscapedPath(), "/")
	if isLoopbackHost(u.Hostname()) {
		return cleanTarget, nil
	}

	if enforceAllowlist || len(allowedOrigins) > 0 {
		matched := false
		for _, candidate := range allowedOrigins {
			candTrimmed := strings.TrimSpace(candidate)
			if candTrimmed == "" {
				continue
			}
			if cu, cErr := url.Parse(candTrimmed); cErr == nil && cu.Scheme != "" && cu.Host != "" {
				if strings.ToLower(cu.Scheme+"://"+cu.Host) == normalizedOrigin {
					matched = true
					break
				}
			}
		}
		if !matched {
			return "", fmt.Errorf("%w: return origin %q is not in allowed origins", ErrForbidden, normalizedOrigin)
		}
	}
	return cleanTarget, nil
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	return h == "127.0.0.1" || h == "localhost" || h == "::1"
}

func randomBase64URL(numBytes int) (string, error) {
	buf := make([]byte, numBytes)
	if _, err := rand.Read(buf); err != nil {
		return "", err
	}
	return base64.RawURLEncoding.EncodeToString(buf), nil
}
