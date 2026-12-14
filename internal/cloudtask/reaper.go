package cloudtask

import (
	"context"
	"log"
	"time"
)

const (
	defaultReapInterval    = 30 * time.Second
	defaultGateTTL         = 24 * time.Hour
	defaultProvisioningTTL = 5 * time.Minute
)

// ReapReport summarizes recovery actions performed by a single ReapOnce pass.
type ReapReport struct {
	ExpiredGates      int
	StaleProvisioning int
}

// ReapOnce expires stale approval/question gates and fails provisioning tasks
// stranded by crashed pods or timed-out workspace wakes.
func (s *Service) ReapOnce(ctx context.Context, startup bool) (ReapReport, error) {
	var rep ReapReport
	if s.Tasks == nil {
		return rep, nil
	}
	nowMs := time.Now().UnixMilli()

	gateTTL := s.GateTTL
	if gateTTL <= 0 {
		gateTTL = defaultGateTTL
	}
	expiredGates, err := s.Tasks.ExpireStaleGates(ctx, nowMs-gateTTL.Milliseconds(), 50)
	if err != nil {
		return rep, err
	}
	for _, eg := range expiredGates {
		t, _, whSec, ok, gerr := s.Tasks.GetBySession(ctx, eg.SessionID, eg.OrgID, eg.UserID)
		if gerr != nil || !ok || t.Status.IsTerminal() {
			continue
		}
		const expiredReason = "approval or question gate expired"
		transitioned, cerr := s.Tasks.TransitionNonTerminal(ctx, t.OrgID, t.UserID, t.TaskID, TaskFailed, "", expiredReason)
		if cerr != nil || !transitioned {
			continue
		}
		_ = s.Tasks.ClearSecrets(ctx, t.SessionID)
		_ = s.Tasks.ClearWebhookSecret(ctx, t.SessionID)
		t.Status = TaskFailed
		t.LastError = expiredReason
		s.notifyTaskWebhookAsync(t, whSec, "task.updated")
		rep.ExpiredGates++
	}

	provTTL := s.ProvisionTimeout
	if provTTL <= 0 {
		provTTL = defaultProvisioningTTL
	}
	cutoff := nowMs - provTTL.Milliseconds()
	reason := "workspace provisioning timed out before execution began"
	if startup && !s.Tasks.IsPostgres() {
		cutoff = nowMs
		reason = "control plane restarted during workspace provisioning"
	}
	stale, err := s.Tasks.ReapStaleProvisioning(ctx, cutoff, 50, reason)
	if err != nil {
		return rep, err
	}
	for _, item := range stale {
		_ = s.Tasks.ClearWebhookSecret(ctx, item.Task.SessionID)
		s.notifyTaskWebhookAsync(item.Task, item.WebhookSecretEnc, "task.updated")
		rep.StaleProvisioning++
	}

	return rep, nil
}

// StartReaper runs an initial startup recovery pass and then periodically reaps
// expired gates and stuck provisioning tasks until ctx ends.
func (s *Service) StartReaper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = defaultReapInterval
	}
	if rep, err := s.ReapOnce(ctx, true); err != nil {
		log.Printf("[vcoder-cloudd] startup reaper error: %v", err)
	} else if rep.ExpiredGates > 0 || rep.StaleProvisioning > 0 {
		log.Printf("[vcoder-cloudd] startup reaper recovered gates=%d provisioning=%d",
			rep.ExpiredGates, rep.StaleProvisioning)
	}

	s.bgWG.Add(1)
	go func() {
		defer s.bgWG.Done()
		ticker := time.NewTicker(interval)
		defer ticker.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-ticker.C:
				if rep, err := s.ReapOnce(ctx, false); err != nil {
					log.Printf("[vcoder-cloudd] reaper error: %v", err)
				} else if rep.ExpiredGates > 0 || rep.StaleProvisioning > 0 {
					log.Printf("[vcoder-cloudd] reaper recovered gates=%d provisioning=%d",
						rep.ExpiredGates, rep.StaleProvisioning)
				}
			}
		}
	}()
}
