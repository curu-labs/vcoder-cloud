package cloudtask

import (
	"context"
	"log"
	"time"

	"github.com/curu-labs/agent-core/scenario"
	"github.com/curu-labs/agent-core/session"
)

const (
	defaultReapInterval    = 30 * time.Second
	defaultCheckpointTTL   = 24 * time.Hour
	defaultProvisioningTTL = 5 * time.Minute
)

// TurnReaper is satisfied by *storage.Store and exposes crash-recovery and
// stale approval-gate expiration hooks.
type TurnReaper interface {
	ReapOrphanedTurns(ctx context.Context, nowMs int64, startup bool) ([]session.ReapedTurn, error)
	ExpireStaleCheckpointsDetailed(ctx context.Context, cutoffMs int64) ([]session.ReapedTurn, error)
}

// ReapReport summarizes recovery actions performed by a single ReapOnce pass.
type ReapReport struct {
	OrphanTurns        int
	ExpiredCheckpoints int
	StaleProvisioning  int
}

// ReapOnce recovers orphaned running turns, expires stale approval/question
// checkpoints, and fails provisioning tasks stranded by crashed pods.
func (s *Service) ReapOnce(ctx context.Context, startup bool) (ReapReport, error) {
	var rep ReapReport
	nowMs := time.Now().UnixMilli()

	if s.Reaper != nil {
		reapedTurns, err := s.Reaper.ReapOrphanedTurns(ctx, nowMs, startup)
		if err != nil {
			return rep, err
		}
		for _, rt := range reapedTurns {
			st := TaskFailed
			if rt.FinalStatus == session.TurnCancelled {
				st = TaskCancelled
			}
			s.syncTaskFromSession(ctx, scenario.SessionRef{
				SessionID: rt.SessionID,
				OrgID:     rt.OrgID,
				UserID:    rt.UserID,
			}, st, rt.Reason)
			rep.OrphanTurns++
		}

		cpTTL := s.CheckpointTTL
		if cpTTL <= 0 {
			cpTTL = defaultCheckpointTTL
		}
		expired, err := s.Reaper.ExpireStaleCheckpointsDetailed(ctx, nowMs-cpTTL.Milliseconds())
		if err != nil {
			return rep, err
		}
		for _, ex := range expired {
			reason := ex.Reason
			if reason == "" {
				reason = "approval or question gate expired"
			}
			s.syncTaskFromSession(ctx, scenario.SessionRef{
				SessionID: ex.SessionID,
				OrgID:     ex.OrgID,
				UserID:    ex.UserID,
			}, TaskFailed, reason)
			rep.ExpiredCheckpoints++
		}
	}

	if s.Tasks != nil {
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
	}

	return rep, nil
}

// StartReaper runs an initial startup recovery pass and then periodically reaps
// orphaned turns, expired gates, and stuck provisioning tasks until ctx ends.
func (s *Service) StartReaper(ctx context.Context, interval time.Duration) {
	if interval <= 0 {
		interval = defaultReapInterval
	}
	if rep, err := s.ReapOnce(ctx, true); err != nil {
		log.Printf("[vcoder-cloudd] startup reaper error: %v", err)
	} else if rep.OrphanTurns > 0 || rep.ExpiredCheckpoints > 0 || rep.StaleProvisioning > 0 {
		log.Printf("[vcoder-cloudd] startup reaper recovered turns=%d checkpoints=%d provisioning=%d",
			rep.OrphanTurns, rep.ExpiredCheckpoints, rep.StaleProvisioning)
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
				} else if rep.OrphanTurns > 0 || rep.ExpiredCheckpoints > 0 || rep.StaleProvisioning > 0 {
					log.Printf("[vcoder-cloudd] reaper recovered turns=%d checkpoints=%d provisioning=%d",
						rep.OrphanTurns, rep.ExpiredCheckpoints, rep.StaleProvisioning)
				}
			}
		}
	}()
}
