package loop

import (
	"context"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/llm"
	"github.com/curu-labs/vcoder-cloud/internal/policy"
	"github.com/curu-labs/vcoder-cloud/internal/protocol"
	"github.com/curu-labs/vcoder-cloud/internal/session"
	"github.com/curu-labs/vcoder-cloud/internal/tenant"
)

func checkpointStore(t *testing.T, gate string) (*session.SQLStore, session.SessionMeta, context.Context) {
	t.Helper()
	ctx := tenant.WithPrincipal(context.Background(), tenant.Principal{OrgID: "review-org", UserID: "review-user"})
	st, err := session.NewMemoryStore()
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { st.Close() })
	meta, err := st.CreateSession(ctx, session.SessionMeta{OrgID: "review-org", UserID: "review-user", RunnerID: "fake-runner", Model: "fake-model", PermissionMode: protocol.PermissionModeDefault})
	if err != nil {
		t.Fatal(err)
	}
	cp := session.TurnCheckpoint{GateID: gate, GateKind: "approval", SessionID: meta.SessionID, OrgID: meta.OrgID, UserID: meta.UserID, TurnID: "old-turn", GatedCall: session.PendingToolCall{ID: "write-1", Name: "Write", Arguments: json.RawMessage(`{"file_path":"fake.txt","content":"fake"}`)}}
	if err = st.UpdateTurnState(ctx, meta.SessionID, cp.TurnID, session.TurnRunning); err != nil {
		t.Fatal(err)
	}
	if err = st.SaveCheckpoint(ctx, cp); err != nil {
		t.Fatal(err)
	}
	return st, meta, ctx
}

func TestCancelledApprovalMustNotExecute(t *testing.T) {
	st, meta, ctx := checkpointStore(t, "cancel-gate")
	fr := &fakeRunner{}
	eng := NewEngine(st, fr, policy.NewBroker(), llm.NewScriptedProvider(func(_ llm.StreamRequest) (llm.StreamResult, error) { return llm.StreamResult{Text: "done"}, nil }), Config{})
	if !eng.Cancel(ctx, meta.SessionID) {
		t.Fatal("cancel rejected")
	}
	err := eng.RespondApproval(ctx, protocol.ApprovalRespondParams{SessionID: meta.SessionID, ApprovalID: "cancel-gate", Decision: protocol.ApprovalAllowOnce})
	if !errors.Is(err, session.ErrCheckpointNotFound) {
		t.Fatalf("canceled gate must be gone: %v", err)
	}
	current, err := st.GetSession(ctx, meta.SessionID)
	if err != nil || current.TurnStatus != session.TurnCancelled || fr.execCount != 0 {
		t.Fatalf("cancelled turn resumed: %+v calls=%d err=%v", current, fr.execCount, err)
	}
}

func TestQuotaRejectionMustKeepCheckpoint(t *testing.T) {
	st, meta, ctx := checkpointStore(t, "quota-gate")
	lim := tenant.NewLimiter(tenant.QuotaConfig{MaxConcurrentTurnsPerUser: 1})
	release, err := lim.AcquireTurnSlot(tenant.Principal{OrgID: meta.OrgID, UserID: meta.UserID})
	if err != nil {
		t.Fatal(err)
	}
	fr := &fakeRunner{}
	eng := NewEngine(st, fr, policy.NewBroker(), llm.NewScriptedProvider(func(_ llm.StreamRequest) (llm.StreamResult, error) { return llm.StreamResult{Text: "done"}, nil }), Config{Limiter: lim})
	params := protocol.ApprovalRespondParams{SessionID: meta.SessionID, ApprovalID: "quota-gate", Decision: protocol.ApprovalAllowOnce}
	err = eng.RespondApproval(ctx, params)
	release()
	if !errors.Is(err, tenant.ErrQuotaExceeded) {
		t.Fatalf("expected quota rejection, got %v", err)
	}
	if _, err = st.Checkpoint(ctx, "quota-gate"); err != nil {
		t.Fatalf("checkpoint disappeared after retriable quota rejection: %v", err)
	}
	ch, unsub := st.SubscribeEvents(meta.SessionID)
	defer unsub()
	if err = eng.RespondApproval(ctx, params); err != nil {
		t.Fatalf("retry failed: %v", err)
	}
	for {
		select {
		case evt := <-ch:
			if evt.Kind == "turn_completed" {
				if fr.execCount != 1 {
					t.Fatalf("expected one approved execution, got %d", fr.execCount)
				}
				return
			}
		case <-time.After(time.Second):
			t.Fatal("approval retry did not complete")
		}
	}
}

func TestOtherPodRunningMustQueueAndCancel(t *testing.T) {
	ctx := context.Background()
	st, err := session.NewMemoryStore()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	meta, err := st.CreateSession(ctx, session.SessionMeta{RunnerID: "fake", Model: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	// This is the persistent state observed by Pod B while Pod A executes a turn.
	if err = st.UpdateTurnState(ctx, meta.SessionID, "pod-a-active-turn", session.TurnRunning); err != nil {
		t.Fatal(err)
	}
	eng := NewEngine(st, &fakeRunner{}, policy.NewBroker(), llm.NewScriptedProvider(func(_ llm.StreamRequest) (llm.StreamResult, error) { return llm.StreamResult{Text: "done"}, nil }), Config{})
	if !eng.Cancel(ctx, meta.SessionID) {
		t.Error("cancel from another pod returned false for running turn")
	}
	result, err := eng.Submit(ctx, protocol.TurnSubmitParams{SessionID: meta.SessionID, Prompt: "second prompt"})
	if err != nil {
		t.Fatal(err)
	}
	if !result.Queued || result.TurnID != "pod-a-active-turn" {
		t.Errorf("created concurrent turn instead of queueing: %+v", result)
	}
}

type cancellableProvider struct {
	entered chan struct{}
	stopped chan struct{}
}

func (p *cancellableProvider) StreamTurn(ctx context.Context, _ llm.StreamRequest, _ llm.StreamCallbacks) (llm.StreamResult, error) {
	close(p.entered)
	<-ctx.Done()
	close(p.stopped)
	return llm.StreamResult{}, ctx.Err()
}
func TestCrossPodCancelReachesExecutingWorker(t *testing.T) {
	ctx := context.Background()
	st, err := session.NewMemoryStore()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	meta, err := st.CreateSession(ctx, session.SessionMeta{RunnerID: "fake", Model: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	provider := &cancellableProvider{entered: make(chan struct{}), stopped: make(chan struct{})}
	first := NewEngine(st, &fakeRunner{}, policy.NewBroker(), provider, Config{})
	second := NewEngine(st, &fakeRunner{}, policy.NewBroker(), llm.NewScriptedProvider(), Config{})
	ch, unsub := st.SubscribeEvents(meta.SessionID)
	defer unsub()
	result, err := first.Submit(ctx, protocol.TurnSubmitParams{SessionID: meta.SessionID, Prompt: "blocked"})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-provider.entered:
	case <-time.After(time.Second):
		t.Fatal("worker not started")
	}
	queued, err := second.Submit(ctx, protocol.TurnSubmitParams{SessionID: meta.SessionID, Prompt: "queued", MessageID: "ui-queued-1"})
	if err != nil || !queued.Queued || queued.TurnID != result.TurnID {
		t.Fatalf("wrong routing: %+v %v", queued, err)
	}
	if !second.Cancel(ctx, meta.SessionID) {
		t.Fatal("remote cancel rejected")
	}
	select {
	case <-provider.stopped:
	case <-time.After(time.Second):
		t.Fatal("remote cancel did not cancel model context")
	}
	seenCancel, seenQueueRemoval := false, false
	for {
		select {
		case evt := <-ch:
			if evt.Kind == "messages_cancelled" {
				var payload struct {
					IDs []string `json:"message_ids"`
				}
				if err := json.Unmarshal(evt.Payload, &payload); err != nil || len(payload.IDs) != 1 || payload.IDs[0] != "ui-queued-1" {
					t.Fatalf("wrong canceled IDs: %s", evt.Payload)
				}
				seenQueueRemoval = true
			}
			if evt.Kind == "turn_cancelled" {
				seenCancel = true
			}
			if seenCancel && seenQueueRemoval {
				return
			}
		case <-time.After(time.Second):
			t.Fatal("worker did not acknowledge cancellation")
		}
	}
}

func TestApprovalPreflightDoesNotConsumeAnotherSessionGate(t *testing.T) {
	st, meta, ctx := checkpointStore(t, "protected-gate")
	eng := NewEngine(st, &fakeRunner{}, policy.NewBroker(), llm.NewScriptedProvider(), Config{})
	params := protocol.ApprovalRespondParams{SessionID: meta.SessionID, ApprovalID: "protected-gate", Decision: protocol.ApprovalAllowOnce}
	other := tenant.WithPrincipal(ctx, tenant.Principal{OrgID: "review-org", UserID: "other-user"})
	if err := eng.RespondApproval(other, params); !errors.Is(err, tenant.ErrForbidden) {
		t.Fatalf("expected forbidden, got %v", err)
	}
	params.SessionID = "wrong-session"
	if err := eng.RespondApproval(ctx, params); !errors.Is(err, session.ErrTurnNotActive) {
		t.Fatalf("expected wrong-session error, got %v", err)
	}
	if _, err := st.Checkpoint(ctx, "protected-gate"); err != nil {
		t.Fatalf("invalid caller consumed gate: %v", err)
	}
	current, err := st.GetSession(ctx, meta.SessionID)
	if err != nil || current.TurnStatus != session.TurnAwaitingApproval {
		t.Fatalf("invalid caller changed session: %+v %v", current, err)
	}
}

func TestQuestionQuotaFailureCanRetryAndCancelledQuestionCannotResume(t *testing.T) {
	st, meta, ctx := checkpointStore(t, "unused-approval")
	// Cancel the initial fixture and start a new question turn.
	eng := NewEngine(st, &fakeRunner{}, policy.NewBroker(), llm.NewScriptedProvider(func(_ llm.StreamRequest) (llm.StreamResult, error) { return llm.StreamResult{Text: "answered"}, nil }), Config{Limiter: tenant.NewLimiter(tenant.QuotaConfig{MaxConcurrentTurnsPerUser: 1})})
	if !eng.Cancel(ctx, meta.SessionID) {
		t.Fatal("fixture cancel failed")
	}
	started, err := st.TryStartTurn(ctx, meta.SessionID, "question-turn")
	if err != nil || !started {
		t.Fatal("question reservation failed", err)
	}
	cp := session.TurnCheckpoint{GateID: "question-gate", GateKind: "question", SessionID: meta.SessionID, OrgID: meta.OrgID, UserID: meta.UserID, TurnID: "question-turn", GatedCall: session.PendingToolCall{ID: "question", Name: "AskUserQuestion"}}
	if err = st.SaveCheckpoint(ctx, cp); err != nil {
		t.Fatal(err)
	}
	release, err := eng.limiter.AcquireTurnSlot(tenant.Principal{OrgID: meta.OrgID, UserID: meta.UserID})
	if err != nil {
		t.Fatal(err)
	}
	params := protocol.QuestionRespondParams{SessionID: meta.SessionID, QuestionID: cp.GateID, Answers: map[string]string{"q": "a"}}
	if err = eng.RespondQuestion(ctx, params); !errors.Is(err, tenant.ErrQuotaExceeded) {
		t.Fatalf("expected quota error, got %v", err)
	}
	release()
	if _, err = st.Checkpoint(ctx, cp.GateID); err != nil {
		t.Fatal("quota failure consumed question", err)
	}
	if !eng.Cancel(ctx, meta.SessionID) {
		t.Fatal("question cancellation failed")
	}
	if err = eng.RespondQuestion(ctx, params); !errors.Is(err, session.ErrCheckpointNotFound) {
		t.Fatalf("cancelled question accepted: %v", err)
	}
}

type gatedProvider struct {
	entered chan struct{}
	proceed chan struct{}
}

func (p *gatedProvider) StreamTurn(ctx context.Context, req llm.StreamRequest, _ llm.StreamCallbacks) (llm.StreamResult, error) {
	if len(req.Messages) == 1 {
		p.entered <- struct{}{}
		select {
		case <-p.proceed:
		case <-ctx.Done():
			return llm.StreamResult{}, ctx.Err()
		}
		return llm.StreamResult{ToolCalls: []llm.ToolCall{{ID: "read-call", Name: "Read", Arguments: json.RawMessage(`{"file_path":"fake.txt"}`)}}}, nil
	}
	return llm.StreamResult{Text: "done"}, nil
}

func TestPeerQueueIsDeliveredByExecutingPod(t *testing.T) {
	ctx := context.Background()
	st, err := session.NewMemoryStore()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	meta, err := st.CreateSession(ctx, session.SessionMeta{RunnerID: "fake", Model: "fake", PermissionMode: protocol.PermissionModeBypass})
	if err != nil {
		t.Fatal(err)
	}
	p := &gatedProvider{entered: make(chan struct{}, 1), proceed: make(chan struct{})}
	owner := NewEngine(st, &fakeRunner{}, policy.NewBroker(), p, Config{})
	peer := NewEngine(st, &fakeRunner{}, policy.NewBroker(), llm.NewScriptedProvider(), Config{})
	ch, unsub := st.SubscribeEvents(meta.SessionID)
	defer unsub()
	turn, err := owner.Submit(ctx, protocol.TurnSubmitParams{SessionID: meta.SessionID, Prompt: "first"})
	if err != nil {
		t.Fatal(err)
	}
	select {
	case <-p.entered:
	case <-time.After(time.Second):
		t.Fatal("not started")
	}
	queued, err := peer.Submit(ctx, protocol.TurnSubmitParams{SessionID: meta.SessionID, Prompt: "steer from peer", Priority: protocol.PriorityNow})
	if err != nil || !queued.Queued || queued.TurnID != turn.TurnID {
		t.Fatalf("peer did not queue: %+v %v", queued, err)
	}
	close(p.proceed)
	sawSteering := false
	for {
		select {
		case evt := <-ch:
			if evt.Kind == "steering_injected" {
				var payload map[string]any
				_ = json.Unmarshal(evt.Payload, &payload)
				sawSteering = payload["prompt"] == "steer from peer" && payload["priority"] == "now"
			}
			if evt.Kind == "turn_completed" {
				if !sawSteering {
					t.Fatal("message queued on peer was never delivered")
				}
				return
			}
		case <-time.After(time.Second):
			t.Fatal("completion timeout")
		}
	}
}

func TestConcurrentPodsReserveExactlyOneTurn(t *testing.T) {
	ctx := context.Background()
	st, err := session.NewMemoryStore()
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	meta, err := st.CreateSession(ctx, session.SessionMeta{RunnerID: "fake", Model: "fake"})
	if err != nil {
		t.Fatal(err)
	}
	provider := &cancellableProvider{entered: make(chan struct{}), stopped: make(chan struct{})}
	engines := []*Engine{NewEngine(st, &fakeRunner{}, policy.NewBroker(), provider, Config{}), NewEngine(st, &fakeRunner{}, policy.NewBroker(), provider, Config{})}
	type result struct {
		turn protocol.TurnSubmitResult
		err  error
	}
	results := make(chan result, 12)
	ch, unsub := st.SubscribeEvents(meta.SessionID)
	defer unsub()
	for i := 0; i < 12; i++ {
		go func(i int) {
			r, err := engines[i%2].Submit(ctx, protocol.TurnSubmitParams{SessionID: meta.SessionID, Prompt: "concurrent"})
			results <- result{r, err}
		}(i)
	}
	starts := 0
	id := ""
	for i := 0; i < 12; i++ {
		r := <-results
		if r.err != nil {
			t.Fatal(r.err)
		}
		if !r.turn.Queued {
			starts++
		}
		if id == "" {
			id = r.turn.TurnID
		}
		if id != r.turn.TurnID {
			t.Fatalf("multiple turn owners: %s vs %s", id, r.turn.TurnID)
		}
	}
	if starts != 1 {
		t.Fatalf("started %d turns instead of 1", starts)
	}
	select {
	case <-provider.entered:
	case <-time.After(time.Second):
		t.Fatal("owner never ran")
	}
	if !engines[1].Cancel(ctx, meta.SessionID) {
		t.Fatal("cancel failed")
	}
	for {
		select {
		case evt := <-ch:
			if evt.Kind == "turn_cancelled" {
				return
			}
		case <-time.After(time.Second):
			t.Fatal("cancel timeout")
		}
	}
}
