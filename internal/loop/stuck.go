package loop

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"github.com/curu-labs/vcoder-cloud/internal/llm"
	"github.com/curu-labs/vcoder-cloud/internal/session"
)

type StuckStage int

const (
	StuckNone StuckStage = iota
	StuckWarn
	StuckAbort
)

type StuckAssessment struct {
	Stage   StuckStage
	Pattern string
	Message string
}

type stepFootprint struct {
	actionSig string
	errorSig  string
}

// StuckDetector monitors iteration-level tool call & outcome footprints to catch
// unproductive loops (identical repeats, A<->B ping-pong oscillations, and repeated
// identical errors) before an unattended Bot burns its full iteration/TPM budget.
type StuckDetector struct {
	history []stepFootprint
	warned  bool
}

func NewStuckDetector() *StuckDetector {
	return &StuckDetector{}
}

func (d *StuckDetector) RecordStep(calls []llm.ToolCall, results []session.ContentBlock) StuckAssessment {
	if len(calls) == 0 {
		return StuckAssessment{Stage: StuckNone}
	}

	var actionParts []string
	for _, tc := range calls {
		actionParts = append(actionParts, hashToolCall(tc))
	}
	actionSig := shortHash(strings.Join(actionParts, "|"))

	var errParts []string
	for _, r := range results {
		if r.IsError && strings.TrimSpace(r.Content) != "" {
			errParts = append(errParts, normalizeErrorText(r.Content))
		}
	}
	var errorSig string
	if len(errParts) > 0 {
		errorSig = shortHash(strings.Join(errParts, "|"))
	}

	d.history = append(d.history, stepFootprint{
		actionSig: actionSig,
		errorSig:  errorSig,
	})

	pattern := d.detectPattern()
	if pattern == "" {
		return StuckAssessment{Stage: StuckNone}
	}

	if !d.warned {
		d.warned = true
		return StuckAssessment{
			Stage:   StuckWarn,
			Pattern: pattern,
			Message: fmt.Sprintf(
				"<system-reminder>\nStuck loop detected (%s). Stop repeating the failing or redundant tool sequence; inspect root causes, try an alternative approach, or summarize the blocker for the user.\n</system-reminder>",
				pattern,
			),
		}
	}

	return StuckAssessment{
		Stage:   StuckAbort,
		Pattern: pattern,
		Message: fmt.Sprintf("agent halted by StuckDetector (%s persisted after warning)", pattern),
	}
}

func (d *StuckDetector) detectPattern() string {
	n := len(d.history)
	// 1. Repeating identical action batch 3 consecutive iterations
	if n >= 3 {
		a, b, c := d.history[n-3], d.history[n-2], d.history[n-1]
		if a.actionSig == b.actionSig && b.actionSig == c.actionSig {
			return "repeating_identical_actions"
		}
	}

	// 2. Alternating A <-> B ping-pong cycle across 4 iterations
	if n >= 4 {
		s1, s2, s3, s4 := d.history[n-4], d.history[n-3], d.history[n-2], d.history[n-1]
		if s1.actionSig != s2.actionSig && s1.actionSig == s3.actionSig && s2.actionSig == s4.actionSig {
			return "alternating_ping_pong_cycle"
		}
	}

	// 3. Repeating identical non-empty error outcome 4 consecutive iterations
	if n >= 4 {
		e1, e2, e3, e4 := d.history[n-4].errorSig, d.history[n-3].errorSig, d.history[n-2].errorSig, d.history[n-1].errorSig
		if e1 != "" && e1 == e2 && e2 == e3 && e3 == e4 {
			return "repeating_identical_error"
		}
	}

	return ""
}

func shortHash(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:8])
}

func normalizeErrorText(s string) string {
	trimmed := strings.TrimSpace(s)
	if len(trimmed) > 512 {
		trimmed = trimmed[:512]
	}
	return trimmed
}
