package cloudtask

import (
	"bufio"
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/auth"
	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
)

const (
	proxyTokenPrefix     = "vcp_"
	defaultProxyTokenTTL = 2 * time.Hour
	maxProxyRequestBytes = 16 << 20 // 16 MiB
)

// TaskProxyClaims are embedded in short-lived task-scoped `/v1/llm-proxy`
// tokens injected into Coder containers so real platform/BYOK keys never enter
// any workspace pod.
type TaskProxyClaims struct {
	TaskID   string `json:"task_id"`
	OrgID    string `json:"org_id"`
	UserID   string `json:"user_id"`
	ExpUnix  int64  `json:"exp"`
	MaxCalls int64  `json:"max_calls,omitempty"`
}

func (s *Service) proxyHMACKey() ([]byte, error) {
	raw := strings.TrimSpace(s.ProxySigningKey)
	if raw == "" {
		return nil, errors.New("llm proxy signing key is not configured")
	}
	sum := sha256.Sum256([]byte("vcoder-cloud-llm-proxy-v1:" + raw))
	return sum[:], nil
}

// MintTaskProxyToken issues a short-lived HMAC-SHA256 token scoped strictly to
// `task` with an optional call cap. The token becomes invalid immediately once
// `task` enters a terminal state (completed/failed/cancelled).
func (s *Service) MintTaskProxyToken(task Task, ttl time.Duration, maxCalls int64) (string, error) {
	key, err := s.proxyHMACKey()
	if err != nil {
		return "", err
	}
	if strings.TrimSpace(task.TaskID) == "" || strings.TrimSpace(task.OrgID) == "" || strings.TrimSpace(task.UserID) == "" {
		return "", errors.New("task_id, org_id, and user_id are required to mint proxy token")
	}
	if ttl <= 0 {
		ttl = defaultProxyTokenTTL
	}
	claims := TaskProxyClaims{
		TaskID:   strings.TrimSpace(task.TaskID),
		OrgID:    strings.TrimSpace(task.OrgID),
		UserID:   strings.TrimSpace(task.UserID),
		ExpUnix:  time.Now().Add(ttl).Unix(),
		MaxCalls: maxCalls,
	}
	payload, err := json.Marshal(claims)
	if err != nil {
		return "", err
	}
	encPayload := base64.RawURLEncoding.EncodeToString(payload)
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(encPayload))
	encSig := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))
	return proxyTokenPrefix + encPayload + "." + encSig, nil
}

// VerifyTaskProxyToken validates the signature and expiry of a `/v1/llm-proxy` token.
func (s *Service) VerifyTaskProxyToken(raw string) (TaskProxyClaims, error) {
	key, err := s.proxyHMACKey()
	if err != nil {
		return TaskProxyClaims{}, err
	}
	raw = strings.TrimSpace(raw)
	if !strings.HasPrefix(raw, proxyTokenPrefix) {
		return TaskProxyClaims{}, errors.New("invalid proxy token prefix")
	}
	body := strings.TrimPrefix(raw, proxyTokenPrefix)
	parts := strings.SplitN(body, ".", 2)
	if len(parts) != 2 || parts[0] == "" || parts[1] == "" {
		return TaskProxyClaims{}, errors.New("malformed proxy token")
	}
	gotSig, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return TaskProxyClaims{}, errors.New("invalid proxy token signature encoding")
	}
	mac := hmac.New(sha256.New, key)
	mac.Write([]byte(parts[0]))
	if !hmac.Equal(gotSig, mac.Sum(nil)) {
		return TaskProxyClaims{}, errors.New("invalid proxy token signature")
	}
	rawClaims, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return TaskProxyClaims{}, errors.New("invalid proxy token payload")
	}
	var claims TaskProxyClaims
	if err := json.Unmarshal(rawClaims, &claims); err != nil {
		return TaskProxyClaims{}, errors.New("invalid proxy token claims")
	}
	if claims.TaskID == "" || claims.OrgID == "" || claims.UserID == "" {
		return TaskProxyClaims{}, errors.New("incomplete proxy token claims")
	}
	if claims.ExpUnix <= time.Now().Unix() {
		return TaskProxyClaims{}, errors.New("proxy token expired")
	}
	return claims, nil
}

func extractProxyToken(r *http.Request) string {
	if auth := strings.TrimSpace(r.Header.Get("Authorization")); auth != "" {
		if len(auth) > 7 && strings.EqualFold(auth[:7], "Bearer ") {
			return strings.TrimSpace(auth[7:])
		}
	}
	if key := strings.TrimSpace(r.Header.Get("x-api-key")); key != "" {
		return key
	}
	return ""
}

func buildUpstreamLLMURL(baseURL, protocolKind string) string {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	if base == "" {
		if protocolKind == "openai" {
			base = "https://api.openai.com"
		} else {
			base = "https://api.anthropic.com"
		}
	}
	suffix := "/v1/messages"
	if protocolKind == "openai" {
		suffix = "/v1/chat/completions"
	}
	if strings.HasSuffix(base, "/v1") {
		return base + strings.TrimPrefix(suffix, "/v1")
	}
	return base + suffix
}

var hopByHopHeaders = map[string]bool{
	"connection":          true,
	"keep-alive":          true,
	"proxy-authenticate":  true,
	"proxy-authorization": true,
	"te":                  true,
	"trailer":             true,
	"transfer-encoding":   true,
	"upgrade":             true,
}

func (s *Service) handleLLMProxy(w http.ResponseWriter, r *http.Request, protocolKind string) {
	tok := extractProxyToken(r)
	if tok == "" {
		writeJSONError(w, http.StatusUnauthorized, "missing task proxy token")
		return
	}
	claims, err := s.VerifyTaskProxyToken(tok)
	if err != nil {
		writeJSONError(w, http.StatusUnauthorized, err.Error())
		return
	}
	if s.Tasks == nil {
		writeJSONError(w, http.StatusServiceUnavailable, "task store unavailable")
		return
	}

	caller := auth.Principal{OrgID: claims.OrgID, UserID: claims.UserID}
	task, encSecrets, _, err := s.Tasks.GetWithSecrets(r.Context(), caller, claims.TaskID)
	if errors.Is(err, ErrTaskNotFound) {
		writeJSONError(w, http.StatusUnauthorized, "task not found")
		return
	}
	if err != nil {
		writeJSONError(w, http.StatusInternalServerError, err.Error())
		return
	}
	if task.Status.IsTerminal() {
		writeJSONError(w, http.StatusForbidden, "task is no longer active; proxy token revoked")
		return
	}
	if claims.MaxCalls > 0 && task.LLMCalls >= claims.MaxCalls {
		writeJSONError(w, http.StatusTooManyRequests, "task LLM call quota exceeded")
		return
	}

	var sec persistedTaskSecrets
	if encSecrets != "" {
		plain, derr := s.vault().Decrypt(encSecrets)
		if derr != nil {
			writeJSONError(w, http.StatusInternalServerError, "decrypt task llm credentials failed")
			return
		}
		_ = json.Unmarshal([]byte(plain), &sec)
	}

	var (
		upstreamURL string
		apiKey      string
		useBearer   bool
		hc          *http.Client
	)
	if strings.TrimSpace(sec.LLMAPIKey) != "" {
		if strings.TrimSpace(sec.LLMBaseURL) != "" {
			if _, verr := ecosystem.ValidateExternalEndpoint(sec.LLMBaseURL, s.AllowPrivateEndpoints); verr != nil {
				writeJSONError(w, http.StatusBadRequest, "invalid BYOK llm_base_url: "+verr.Error())
				return
			}
		}
		upstreamURL = buildUpstreamLLMURL(sec.LLMBaseURL, protocolKind)
		apiKey = strings.TrimSpace(sec.LLMAPIKey)
		useBearer = protocolKind == "openai"
		if s.ProxyHTTPClient != nil {
			hc = s.ProxyHTTPClient
		} else {
			hc = ecosystem.NewSafeHTTPClient(0, s.AllowPrivateEndpoints)
			hc.Timeout = 0 // Preserve long-lived SSE streams; governed by request context.
		}
	} else {
		if strings.TrimSpace(s.PlatformLLM.APIKey) == "" {
			writeJSONError(w, http.StatusServiceUnavailable, "platform LLM credentials not configured")
			return
		}
		upstreamURL = buildUpstreamLLMURL(s.PlatformLLM.BaseURL, protocolKind)
		apiKey = strings.TrimSpace(s.PlatformLLM.APIKey)
		useBearer = protocolKind == "openai" || s.PlatformLLM.UseBearerAuth
		if s.ProxyHTTPClient != nil {
			hc = s.ProxyHTTPClient
		} else {
			hc = &http.Client{Timeout: 0}
		}
	}

	reqBody, err := io.ReadAll(io.LimitReader(r.Body, maxProxyRequestBytes+1))
	if err != nil {
		writeJSONError(w, http.StatusBadRequest, "read request body: "+err.Error())
		return
	}
	if len(reqBody) > maxProxyRequestBytes {
		writeJSONError(w, http.StatusRequestEntityTooLarge, "request body exceeds limit")
		return
	}

	upReq, err := http.NewRequestWithContext(r.Context(), http.MethodPost, upstreamURL, bytes.NewReader(reqBody))
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "build upstream request: "+err.Error())
		return
	}
	for _, hdr := range []string{"Content-Type", "Accept", "Anthropic-Version", "Anthropic-Beta"} {
		if v := strings.TrimSpace(r.Header.Get(hdr)); v != "" {
			upReq.Header.Set(hdr, v)
		}
	}
	if upReq.Header.Get("Content-Type") == "" {
		upReq.Header.Set("Content-Type", "application/json")
	}
	if protocolKind == "anthropic" && upReq.Header.Get("Anthropic-Version") == "" {
		upReq.Header.Set("Anthropic-Version", "2023-06-01")
	}
	if useBearer {
		upReq.Header.Set("Authorization", "Bearer "+apiKey)
	} else {
		upReq.Header.Set("x-api-key", apiKey)
	}

	resp, err := hc.Do(upReq)
	if err != nil {
		writeJSONError(w, http.StatusBadGateway, "upstream LLM error: "+err.Error())
		return
	}
	defer resp.Body.Close()

	for k, vals := range resp.Header {
		if hopByHopHeaders[strings.ToLower(k)] {
			continue
		}
		for _, v := range vals {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)

	flusher, _ := w.(http.Flusher)
	sniffer := &llmUsageSniffer{isSSE: strings.Contains(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")}
	buf := make([]byte, 4096)
	for {
		n, rerr := resp.Body.Read(buf)
		if n > 0 {
			chunk := buf[:n]
			sniffer.Observe(chunk)
			if _, werr := w.Write(chunk); werr != nil {
				break
			}
			if flusher != nil {
				flusher.Flush()
			}
		}
		if rerr != nil {
			break
		}
	}
	sniffer.Finish()

	if resp.StatusCode >= 200 && resp.StatusCode < 400 {
		recCtx, cancel := context.WithTimeout(context.WithoutCancel(r.Context()), 3*time.Second)
		_ = s.Tasks.RecordProxyCall(recCtx, task.OrgID, task.UserID, task.TaskID, sniffer.inputTokens, sniffer.outputTokens)
		cancel()
	}
}

// llmUsageSniffer extracts input/output token counts from either Anthropic/OpenAI
// SSE streams or JSON responses without buffering full streaming payloads.
type llmUsageSniffer struct {
	isSSE        bool
	lineBuf      bytes.Buffer
	jsonBuf      bytes.Buffer
	inputTokens  int
	outputTokens int
}

func (u *llmUsageSniffer) Observe(chunk []byte) {
	if u.isSSE {
		u.lineBuf.Write(chunk)
		for {
			data := u.lineBuf.Bytes()
			nl := bytes.IndexByte(data, '\n')
			if nl < 0 {
				if u.lineBuf.Len() > 1<<20 {
					u.lineBuf.Reset()
				}
				break
			}
			line := string(bytes.TrimSpace(data[:nl]))
			u.lineBuf.Next(nl + 1)
			u.parseSSELine(line)
		}
		return
	}
	if u.jsonBuf.Len() < 1<<20 {
		u.jsonBuf.Write(chunk)
	}
}

func (u *llmUsageSniffer) Finish() {
	if u.isSSE {
		if u.lineBuf.Len() > 0 {
			sc := bufio.NewScanner(&u.lineBuf)
			for sc.Scan() {
				u.parseSSELine(strings.TrimSpace(sc.Text()))
			}
		}
		return
	}
	if u.jsonBuf.Len() > 0 {
		u.parseUsageJSON(u.jsonBuf.Bytes())
	}
}

func (u *llmUsageSniffer) parseSSELine(line string) {
	if !strings.HasPrefix(line, "data:") {
		return
	}
	payload := strings.TrimSpace(strings.TrimPrefix(line, "data:"))
	if payload == "" || payload == "[DONE]" {
		return
	}
	u.parseUsageJSON([]byte(payload))
}

func (u *llmUsageSniffer) parseUsageJSON(raw []byte) {
	var envelope struct {
		Usage *struct {
			InputTokens      int `json:"input_tokens"`
			OutputTokens     int `json:"output_tokens"`
			PromptTokens     int `json:"prompt_tokens"`
			CompletionTokens int `json:"completion_tokens"`
		} `json:"usage"`
		Message *struct {
			Usage *struct {
				InputTokens  int `json:"input_tokens"`
				OutputTokens int `json:"output_tokens"`
			} `json:"usage"`
		} `json:"message"`
	}
	if json.Unmarshal(raw, &envelope) != nil {
		return
	}
	if envelope.Message != nil && envelope.Message.Usage != nil {
		if envelope.Message.Usage.InputTokens > u.inputTokens {
			u.inputTokens = envelope.Message.Usage.InputTokens
		}
		if envelope.Message.Usage.OutputTokens > u.outputTokens {
			u.outputTokens = envelope.Message.Usage.OutputTokens
		}
	}
	if envelope.Usage != nil {
		in := envelope.Usage.InputTokens
		if in == 0 {
			in = envelope.Usage.PromptTokens
		}
		out := envelope.Usage.OutputTokens
		if out == 0 {
			out = envelope.Usage.CompletionTokens
		}
		if in > u.inputTokens {
			u.inputTokens = in
		}
		if out > u.outputTokens {
			u.outputTokens = out
		}
	}
}
