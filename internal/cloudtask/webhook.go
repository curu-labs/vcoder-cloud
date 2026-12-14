package cloudtask

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"strings"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
)

var defaultWebhookBackoffs = []time.Duration{
	0,
	1 * time.Second,
	4 * time.Second,
}

func (s *Service) webhookBackoffs() []time.Duration {
	if len(s.WebhookBackoffs) > 0 {
		return s.WebhookBackoffs
	}
	return defaultWebhookBackoffs
}

func (s *Service) notifyTaskWebhookAsync(t Task, webhookSecretEnc, eventKind string) {
	u := strings.TrimSpace(t.WebhookURL)
	if u == "" {
		return
	}
	if _, err := ecosystem.ValidateExternalEndpoint(u, s.AllowPrivateEndpoints); err != nil {
		return
	}
	var secret string
	if webhookSecretEnc != "" {
		secret, _ = s.vault().Decrypt(webhookSecretEnc)
	}
	body, err := json.Marshal(map[string]any{
		"event":        eventKind,
		"timestamp_ms": time.Now().UnixMilli(),
		"task":         t,
	})
	if err != nil {
		return
	}
	hc := s.WebhookHTTPClient
	if hc == nil {
		hc = ecosystem.NewSafeHTTPClient(10*time.Second, s.AllowPrivateEndpoints)
	}
	backoffs := s.webhookBackoffs()
	baseCtx := s.bgContext()

	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		deliverWebhookWithRetry(baseCtx, hc, u, secret, eventKind, body, backoffs)
	}()
}

func deliverWebhookWithRetry(
	ctx context.Context,
	hc *http.Client,
	targetURL, secret, eventKind string,
	body []byte,
	backoffs []time.Duration,
) bool {
	if len(backoffs) == 0 {
		backoffs = []time.Duration{0}
	}
	var sig string
	if secret != "" {
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		sig = "sha256=" + hex.EncodeToString(mac.Sum(nil))
	}
	for _, wait := range backoffs {
		if wait > 0 {
			timer := time.NewTimer(wait)
			select {
			case <-ctx.Done():
				timer.Stop()
				return false
			case <-timer.C:
			}
		}
		attemptCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
		req, err := http.NewRequestWithContext(attemptCtx, http.MethodPost, targetURL, bytes.NewReader(body))
		if err != nil {
			cancel()
			return false
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-VCoder-Event", eventKind)
		if sig != "" {
			req.Header.Set("X-VCoder-Signature", sig)
		}
		resp, err := hc.Do(req)
		cancel()
		if err == nil && resp != nil {
			code := resp.StatusCode
			_ = resp.Body.Close()
			if code >= 200 && code < 300 {
				return true
			}
			// Do not retry non-429 client errors (e.g. 400/401/403/404).
			if code >= 400 && code < 500 && code != http.StatusTooManyRequests {
				return false
			}
		}
	}
	return false
}
