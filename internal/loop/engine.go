package loop

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"sync"
	"time"

	"github.com/google/uuid"
	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
	"github.com/curu-labs/vcoder-cloud/internal/llm"
	"github.com/curu-labs/vcoder-cloud/internal/policy"
	"github.com/curu-labs/vcoder-cloud/internal/prompt"
	"github.com/curu-labs/vcoder-cloud/internal/protocol"
	"github.com/curu-labs/vcoder-cloud/internal/queue"
	"github.com/curu-labs/vcoder-cloud/internal/runner"
	"github.com/curu-labs/vcoder-cloud/internal/session"
	"github.com/curu-labs/vcoder-cloud/internal/tenant"
)

type RunnerClient interface {
	WorkspaceSnapshot(ctx context.Context, runnerID string, params protocol.WorkspaceSnapshotParams) (protocol.WorkspaceSnapshotResult, error)
	ExecuteTool(ctx context.Context, runnerID string, params protocol.ToolExecuteParams, onStream runner.StreamCallback) (protocol.ToolExecuteResult, error)
}

type sessionRuntime struct {
	mu            sync.Mutex
	running       bool
	activeTurnID  string
	originPrompt  string
	quietTurn     bool
	concludeTurn  bool
	taintedTurn   bool
	cancelTurn    context.CancelFunc
	cancelStream  context.CancelFunc
	cancelTool    context.CancelFunc
	snapshotCache *protocol.WorkspaceSnapshotResult
}

type Config struct {
	MaxIterations       int
	MaxSubagentSteps    int
	AutoCompactTokenCap int
	MaxToolResultChars  int
	Limiter             *tenant.Limiter
	MCP                 *ecosystem.McpManager
	WebSearch           *ecosystem.WebSearchManager
	Hooks               *ecosystem.HookRegistry
	Audit               *ecosystem.AuditSink
	Bots                BotHooks
}

// Engine drives multi-tenant, checkpoint-resumable Cloud Agent Turns across stateless worker pods.
type Engine struct {
	store    session.Store
	runners  RunnerClient
	policy   *policy.Broker
	provider llm.Provider
	limiter  *tenant.Limiter
	cfg      Config
	botHooks BotHooks

	mu       sync.Mutex
	sessions map[string]*sessionRuntime
}

func NewEngine(store session.Store, runners RunnerClient, broker *policy.Broker, provider llm.Provider, cfg Config) *Engine {
	if cfg.MaxIterations <= 0 {
		cfg.MaxIterations = 25
	}
	if cfg.MaxSubagentSteps <= 0 {
		cfg.MaxSubagentSteps = 12
	}
	if cfg.AutoCompactTokenCap <= 0 {
		cfg.AutoCompactTokenCap = 120_000
	}
	if cfg.MaxToolResultChars <= 0 {
		cfg.MaxToolResultChars = 32_000
	}
	lim := cfg.Limiter
	if lim == nil {
		lim = tenant.NewLimiter(tenant.QuotaConfig{})
	}
	return &Engine{
		store:    store,
		runners:  runners,
		policy:   broker,
		provider: provider,
		limiter:  lim,
		cfg:      cfg,
		botHooks: cfg.Bots,
		sessions: make(map[string]*sessionRuntime),
	}
}

func (e *Engine) SetBotHooks(h BotHooks) {
	e.mu.Lock()
	e.botHooks = h
	e.mu.Unlock()
}

func (e *Engine) getBotHooks() BotHooks {
	e.mu.Lock()
	defer e.mu.Unlock()
	return e.botHooks
}

func (e *Engine) getRuntime(sessionID string) *sessionRuntime {
	e.mu.Lock()
	defer e.mu.Unlock()
	rt, ok := e.sessions[sessionID]
	if !ok {
		rt = &sessionRuntime{}
		e.sessions[sessionID] = rt
	}
	return rt
}

// Submit starts a Turn or enqueues the prompt if the session is actively running or awaiting a gate.
func (e *Engine) Submit(ctx context.Context, params protocol.TurnSubmitParams) (protocol.TurnSubmitResult, error) {
	meta, err := e.store.GetSession(ctx, params.SessionID)
	if err != nil {
		return protocol.TurnSubmitResult{}, err
	}
	item := queue.QueuedItem{UUID: params.MessageID, Prompt: params.Prompt, Priority: params.Priority}
	if item.UUID == "" {
		item.UUID = uuid.NewString()
	}
	if item.Priority == "" {
		item.Priority = protocol.PriorityNext
	}
	for {
		active, queued, err := e.store.QueueIfBusy(ctx, params.SessionID, item)
		if err != nil {
			return protocol.TurnSubmitResult{}, err
		}
		if queued {
			_, _ = e.store.AppendEvent(ctx, params.SessionID, active, "message_queued", map[string]any{"uuid": item.UUID, "message_id": item.UUID, "prompt": item.Prompt, "priority": item.Priority})
			if item.Priority == protocol.PriorityNow {
				e.preemptForUrgentSteering(params.SessionID)
			}
			return protocol.TurnSubmitResult{TurnID: active, Queued: true}, nil
		}
		releaseSlot, err := e.limiter.AcquireTurnSlot(tenant.Principal{OrgID: meta.OrgID, UserID: meta.UserID})
		if err != nil {
			return protocol.TurnSubmitResult{}, err
		}
		turnID := "turn_" + uuid.NewString()
		acquired, err := e.store.TryStartTurn(ctx, params.SessionID, turnID)
		if err != nil {
			releaseSlot()
			return protocol.TurnSubmitResult{}, err
		}
		if !acquired {
			releaseSlot()
			continue
		}
		entryID := params.MessageID
		e.launchTurn(meta.SessionID, turnID, releaseSlot, func(turnCtx context.Context) {
			e.startFreshTurn(turnCtx, meta.SessionID, turnID, entryID, params.Prompt)
		})
		return protocol.TurnSubmitResult{TurnID: turnID}, nil
	}
}

func (e *Engine) Cancel(ctx context.Context, sessionID string) bool {
	turnID, requested, removed, err := e.store.RequestCancel(ctx, sessionID)
	if err != nil || !requested {
		return false
	}
	if len(removed) > 0 {
		_, _ = e.store.AppendEvent(ctx, sessionID, turnID, "messages_cancelled", map[string]any{"message_ids": removed})
	}
	rt := e.getRuntime(sessionID)
	rt.mu.Lock()
	if rt.activeTurnID == turnID && rt.cancelTurn != nil {
		rt.cancelTurn()
	}
	rt.mu.Unlock()
	if meta, err := e.store.GetSession(ctx, sessionID); err == nil && meta.ActiveTurnID == turnID && meta.TurnStatus == session.TurnCancelled {
		_, _ = e.store.AppendEvent(ctx, sessionID, turnID, "turn_cancelled", map[string]any{})
		if hooks := e.getBotHooks(); hooks != nil {
			hooks.OnBotTurnTerminated(ctx, sessionID, turnID, session.TurnCancelled)
		}
	}
	return true
}

// RespondApproval rehydrates a suspended `TurnCheckpoint` from SQL on ANY Pod in the cluster
// (zero goroutines were held while waiting!) and resumes execution seamlessly.
func (e *Engine) RespondApproval(ctx context.Context, p protocol.ApprovalRespondParams) error {
	if p.Decision != protocol.ApprovalAllowOnce &&
		p.Decision != protocol.ApprovalAllowWithPatch &&
		p.Decision != protocol.ApprovalAllowSession &&
		p.Decision != protocol.ApprovalDeny {
		return errors.New("invalid approval decision")
	}
	cp, err := e.store.Checkpoint(ctx, p.ApprovalID)
	if err != nil {
		return err
	}
	if (cp.GateKind != "approval" && cp.GateKind != "takeover") || (p.SessionID != "" && p.SessionID != cp.SessionID) {
		return session.ErrTurnNotActive
	}
	releaseSlot, err := e.limiter.AcquireTurnSlot(tenant.Principal{OrgID: cp.OrgID, UserID: cp.UserID})
	if err != nil {
		return err
	}
	cp, err = e.store.ClaimCheckpoint(ctx, p.ApprovalID)
	if err != nil {
		releaseSlot()
		return err
	}
	if p.Decision == protocol.ApprovalAllowSession && cp.RuleKey != "" {
		rt := e.getRuntime(cp.SessionID)
		rt.mu.Lock()
		isTainted := cp.Tainted || rt.taintedTurn
		rt.mu.Unlock()
		if !isTainted {
			_ = e.store.SaveSessionRule(ctx, cp.SessionID, cp.RuleKey)
		}
	}

	effectiveArgs := cp.GatedCall.Arguments
	patched := false
	if len(p.ModifiedArguments) > 0 && json.Valid(p.ModifiedArguments) {
		effectiveArgs = p.ModifiedArguments
		patched = true
	}

	_, _ = e.store.AppendEvent(ctx, cp.SessionID, cp.TurnID, "approval_resolved", map[string]any{
		"approval_id":  p.ApprovalID,
		"tool_call_id": cp.GatedCall.ID,
		"decision":     p.Decision,
		"patched":      patched,
	})

	e.launchTurn(cp.SessionID, cp.TurnID, releaseSlot, func(turnCtx context.Context) {
		e.resumeCheckpoint(turnCtx, cp, func(meta session.SessionMeta) session.ContentBlock {
			if p.Decision == protocol.ApprovalDeny {
				msg := "User rejected tool execution"
				if p.Feedback != "" {
					msg += ": " + p.Feedback
				}
				return session.ContentBlock{
					Type:       "tool_result",
					ToolCallID: cp.GatedCall.ID,
					Content:    msg,
					IsError:    true,
				}
			}
			if cp.GatedCall.Name == "ExitPlanMode" {
				_ = e.store.UpdatePermissionMode(context.Background(), cp.SessionID, protocol.PermissionModeDefault)
				return session.ContentBlock{
					Type:       "tool_result",
					ToolCallID: cp.GatedCall.ID,
					Content:    "Plan approved by user. Transitioned out of Plan Mode; you may now implement the plan.",
				}
			}
			if cp.GatedCall.Name == "WebSearch" {
				rt := e.getRuntime(cp.SessionID)
				rt.mu.Lock()
				rt.taintedTurn = true
				rt.mu.Unlock()
				return e.executeApprovedWebSearch(turnCtx, meta, cp.TurnID, llm.ToolCall{
					ID:        cp.GatedCall.ID,
					Name:      cp.GatedCall.Name,
					Arguments: effectiveArgs,
				})
			}
			if cp.GatedCall.Name == ToolRequestTakeover {
				return session.ContentBlock{
					Type:       "tool_result",
					ToolCallID: cp.GatedCall.ID,
					Content:    "User completed manual desktop operation and handed back control; you may take a fresh browser_snapshot and continue.",
				}
			}
			if hooks := e.getBotHooks(); hooks != nil {
				if botProf, isBot := hooks.ResolveSessionBot(context.Background(), cp.SessionID); isBot {
					if IsBotCloudDispatchedTool(cp.GatedCall.Name) {
						return e.executeBotCloudToolTracked(
							turnCtx,
							hooks,
							tenant.Principal{OrgID: meta.OrgID, UserID: meta.UserID},
							meta,
							cp.TurnID,
							botProf,
							llm.ToolCall{
								ID:        cp.GatedCall.ID,
								Name:      cp.GatedCall.Name,
								Arguments: effectiveArgs,
							},
						)
					}
				}
			}
			return e.dispatchApprovedRunnerTool(turnCtx, meta, cp.TurnID, llm.ToolCall{
				ID:        cp.GatedCall.ID,
				Name:      cp.GatedCall.Name,
				Arguments: effectiveArgs,
			})
		})
	})
	return nil
}

// RespondQuestion rehydrates an `AskUserQuestion` checkpoint from SQL and resumes the Turn.
func (e *Engine) RespondQuestion(ctx context.Context, p protocol.QuestionRespondParams) error {
	cp, err := e.store.Checkpoint(ctx, p.QuestionID)
	if err != nil {
		return err
	}
	if cp.GateKind != "question" || (p.SessionID != "" && p.SessionID != cp.SessionID) {
		return session.ErrTurnNotActive
	}
	releaseSlot, err := e.limiter.AcquireTurnSlot(tenant.Principal{OrgID: cp.OrgID, UserID: cp.UserID})
	if err != nil {
		return err
	}
	cp, err = e.store.ClaimCheckpoint(ctx, p.QuestionID)
	if err != nil {
		releaseSlot()
		return err
	}

	ansBytes, _ := json.Marshal(p.Answers)
	_, _ = e.store.AppendEvent(ctx, cp.SessionID, cp.TurnID, "question_answered", map[string]any{
		"question_id":  p.QuestionID,
		"tool_call_id": cp.GatedCall.ID,
		"answers":      p.Answers,
	})

	e.launchTurn(cp.SessionID, cp.TurnID, releaseSlot, func(turnCtx context.Context) {
		e.resumeCheckpoint(turnCtx, cp, func(_ session.SessionMeta) session.ContentBlock {
			return session.ContentBlock{
				Type:       "tool_result",
				ToolCallID: cp.GatedCall.ID,
				Content:    "User answers: " + string(ansBytes),
			}
		})
	})
	return nil
}

// ResumeDelegation rehydrates a parked `send_message` (`GateKind == "delegation"`) checkpoint
// on ANY pod once the consulted colleague Bot finishes its turn (zero goroutines held while waiting!).
func (e *Engine) ResumeDelegation(ctx context.Context, gateID, sessionID, replyContent string, isErr bool) error {
	cp, err := e.store.Checkpoint(ctx, gateID)
	if err != nil {
		return err
	}
	if cp.GateKind != "delegation" || (sessionID != "" && sessionID != cp.SessionID) {
		return session.ErrTurnNotActive
	}
	releaseSlot, err := e.limiter.AcquireTurnSlot(tenant.Principal{OrgID: cp.OrgID, UserID: cp.UserID})
	if err != nil {
		return err
	}
	cp, err = e.store.ClaimCheckpoint(ctx, gateID)
	if err != nil {
		releaseSlot()
		return err
	}
	e.launchTurn(cp.SessionID, cp.TurnID, releaseSlot, func(turnCtx context.Context) {
		e.resumeCheckpoint(turnCtx, cp, func(_ session.SessionMeta) session.ContentBlock {
			return session.ContentBlock{
				Type:       "tool_result",
				ToolCallID: cp.GatedCall.ID,
				Content:    applyToolResultBudget(replyContent, e.cfg.MaxToolResultChars),
				IsError:    isErr,
			}
		})
	})
	return nil
}

// NotifyUrgentSteering triggers immediate stream cut (`step_cut`) and 1s foreground tool grace preemption
// when a queued message is promoted to `now` via `queue.steer`.
func (e *Engine) NotifyUrgentSteering(sessionID string) {
	e.preemptForUrgentSteering(sessionID)
}

// preemptForUrgentSteering cuts an in-flight LLM stream immediately (`step_cut`) and gives any
// blocking foreground Runner tool a 1-second grace window before interrupting it (`G6`).
func (e *Engine) preemptForUrgentSteering(sessionID string) {
	rt := e.getRuntime(sessionID)
	rt.mu.Lock()
	streamCancel := rt.cancelStream
	toolCancel := rt.cancelTool
	rt.mu.Unlock()
	if streamCancel != nil {
		streamCancel()
	}
	if toolCancel != nil {
		time.AfterFunc(1*time.Second, toolCancel)
	}
}

func (e *Engine) startFreshTurn(ctx context.Context, sessionID, turnID, requestedEntryID, initialPrompt string) {
	rt := e.getRuntime(sessionID)
	rt.mu.Lock()
	rt.originPrompt = initialPrompt
	rt.quietTurn = false
	rt.concludeTurn = false
	rt.taintedTurn = false
	rt.mu.Unlock()

	bg := context.Background()
	entryID := strings.TrimSpace(requestedEntryID)
	if entryID == "" {
		entryID = "msg_" + uuid.NewString()
	}
	evt, _ := e.store.AppendEvent(bg, sessionID, turnID, "turn_started", map[string]any{
		"prompt":     initialPrompt,
		"entry_id":   entryID,
		"message_id": entryID,
	})

	if _, err := e.store.AppendEntry(bg, session.Entry{
		ID:        entryID,
		SessionID: sessionID,
		TurnID:    turnID,
		EventSeq:  evt.Seq,
		Role:      session.RoleUser,
		Blocks:    []session.ContentBlock{{Type: "text", Text: initialPrompt}},
	}); err != nil {
		e.finishTurn(sessionID, turnID, session.TurnFailed, err)
		return
	}

	e.runTurnFromIteration(ctx, sessionID, turnID, 0)
}

func (e *Engine) resumeCheckpoint(ctx context.Context, cp session.TurnCheckpoint, resolveGated func(session.SessionMeta) session.ContentBlock) {
	bg := context.Background()
	rt := e.getRuntime(cp.SessionID)
	rt.mu.Lock()
	if cp.Tainted {
		rt.taintedTurn = true
	}
	if cp.Quiet {
		rt.quietTurn = true
	}
	rt.mu.Unlock()

	meta, err := e.store.GetSession(bg, cp.SessionID)
	if err != nil {
		e.finishTurn(cp.SessionID, cp.TurnID, session.TurnFailed, err)
		return
	}

	results := append([]session.ContentBlock(nil), cp.CompletedResults...)
	results = append(results, resolveGated(meta))
	if ctx.Err() != nil {
		e.finishTurn(cp.SessionID, cp.TurnID, session.TurnCancelled, nil)
		return
	}

	var remCalls []llm.ToolCall
	for _, rc := range cp.RemainingCalls {
		remCalls = append(remCalls, llm.ToolCall{ID: rc.ID, Name: rc.Name, Arguments: rc.Arguments})
	}
	if len(remCalls) > 0 {
		var lastSig string
		repeatCount := 0
		moreRes, suspended, cancelled := e.executeToolBatch(ctx, meta, cp.TurnID, cp.Iteration, results, remCalls, &lastSig, &repeatCount)
		if suspended {
			e.parkRuntime(cp.SessionID)
			return
		}
		if cancelled {
			e.finishTurn(cp.SessionID, cp.TurnID, session.TurnCancelled, nil)
			return
		}
		results = moreRes
	}

	resSeq, _ := e.store.LatestEventSeq(bg, cp.SessionID)
	_, _ = e.store.AppendEntry(bg, session.Entry{
		SessionID: cp.SessionID,
		TurnID:    cp.TurnID,
		EventSeq:  resSeq,
		Role:      session.RoleUser,
		Blocks:    results,
	})

	e.runTurnFromIteration(ctx, cp.SessionID, cp.TurnID, cp.Iteration+1)
}

func (e *Engine) runTurnFromIteration(ctx context.Context, sessionID, turnID string, startIter int) {
	rt := e.getRuntime(sessionID)
	bg := context.Background()

	meta, err := e.store.GetSession(bg, sessionID)
	if err != nil {
		e.finishTurn(sessionID, turnID, session.TurnFailed, err)
		return
	}

	hooks := e.getBotHooks()
	if hooks != nil && meta.RunnerID != "" {
		if werr := hooks.EnsureRunnerAwake(ctx, sessionID, turnID, meta.RunnerID); werr != nil {
			e.finishTurn(sessionID, turnID, session.TurnFailed, werr)
			return
		}
	}

	snap := e.ensureWorkspaceSnapshot(ctx, rt, meta, turnID)
	var lastSig string
	repeatCount := 0
	stuck := NewStuckDetector()
	turnStart := time.Now()
	totalInTok := 0
	totalOutTok := 0
	totalTools := 0

	for iter := startIter; iter < e.cfg.MaxIterations; iter++ {
		if ctx.Err() != nil {
			e.finishTurn(sessionID, turnID, session.TurnCancelled, nil)
			return
		}

		// Refresh session metadata in case permission_mode changed mid-turn (e.g. EnterPlanMode)
		if latest, err := e.store.GetSession(bg, sessionID); err == nil {
			meta = latest
		}

		if iter > 0 {
			steered, err := e.store.TakeSteering(ctx, sessionID, turnID)
			if err != nil {
				e.finishTurn(sessionID, turnID, session.TurnFailed, err)
				return
			}
			for _, item := range steered {
				entryID := strings.TrimSpace(item.UUID)
				if entryID == "" {
					entryID = "msg_" + uuid.NewString()
				}
				evt, _ := e.store.AppendEvent(bg, sessionID, turnID, "steering_injected", map[string]any{
					"uuid":       entryID,
					"message_id": entryID,
					"entry_id":   entryID,
					"prompt":     item.Prompt,
					"priority":   item.Priority,
				})
				_, _ = e.store.AppendEntry(bg, session.Entry{
					ID:        entryID,
					SessionID: sessionID,
					TurnID:    turnID,
					EventSeq:  evt.Seq,
					Role:      session.RoleUser,
					Blocks:    []session.ContentBlock{{Type: "text", Text: item.Prompt}},
				})
			}
		}

		chain, err := e.store.ProjectActiveChain(bg, sessionID)
		if err != nil {
			e.finishTurn(sessionID, turnID, session.TurnFailed, err)
			return
		}
		chain = MaskStaleObservations(chain, 0, 0)

		// Periodic `<system-reminder>` task-tracking nudge (1:1 parity with `reminders.ts`)
		if prompt.ShouldInjectTaskReminder(chain, true) {
			todos, _ := e.store.GetTodos(bg, sessionID)
			chain = append(chain, session.Entry{
				SessionID: sessionID,
				Role:      session.RoleUser,
				Blocks:    []session.ContentBlock{{Type: "text", Text: prompt.BuildTaskReminderMessage(todos)}},
			})
		}

		var botProf BotRuntimeProfile
		var isBotSession bool
		if hooks != nil {
			botProf, isBotSession = hooks.ResolveSessionBot(bg, sessionID)
		}

		toolSpecs := llm.CLIParityToolSpecs(nil)
		if e.cfg.WebSearch != nil && e.cfg.WebSearch.Enabled() {
			toolSpecs = append(toolSpecs, e.cfg.WebSearch.ToolSpec(time.Now()))
		}
		var mcpInstructions string
		if e.cfg.MCP != nil {
			toolSpecs = append(toolSpecs, e.cfg.MCP.ToolSpecs()...)
			mcpInstructions = e.cfg.MCP.InstructionsSection()
		}
		if isBotSession {
			toolSpecs = append(toolSpecs, BotIntrinsicToolSpecs()...)
			if hooks != nil {
				toolSpecs = append(
					toolSpecs,
					hooks.ResolveBotCloudTools(ctx, tenant.Principal{OrgID: meta.OrgID, UserID: meta.UserID}, meta.RunnerID, botProf)...,
				)
			}
			toolSpecs = FilterSpecsByBotProfile(toolSpecs, botProf)
		}
		enabledMap := make(map[string]bool, len(toolSpecs))
		for _, ts := range toolSpecs {
			enabledMap[ts.Name] = true
		}
		appendSys := meta.SystemPrompt
		if isBotSession && botProf.PromptSection != "" {
			appendSys = strings.TrimSpace(appendSys + "\n" + botProf.PromptSection)
		}
		sysPrompt := prompt.BuildCliParitySystemPrompt(prompt.SystemPromptOptions{
			EnabledTools:       enabledMap,
			Snapshot:           snap,
			MCPInstructions:    mcpInstructions,
			AppendSystemPrompt: appendSys,
			PermissionMode:     meta.PermissionMode,
		})

		if isBotSession && hooks != nil {
			if berr := hooks.CheckBotDailyBudget(bg, sessionID); berr != nil {
				e.finishTurn(sessionID, turnID, session.TurnFailed, berr)
				return
			}
		}

		streamCtx, cancelStream := context.WithCancel(ctx)
		rt.mu.Lock()
		rt.cancelStream = cancelStream
		rt.mu.Unlock()

		var streamMaxSeq uint64
		var streamedTextBuf strings.Builder
		activeProvider, activeModel := e.resolveProviderAndModel(bg, meta)
		streamRes, err := activeProvider.StreamTurn(streamCtx, llm.StreamRequest{
			Model:        activeModel,
			SystemPrompt: sysPrompt,
			Messages:     chain,
			Tools:        toolSpecs,
		}, llm.StreamCallbacks{
			OnTextDelta: func(delta string) {
				streamedTextBuf.WriteString(delta)
				if evt, err := e.store.AppendEvent(bg, sessionID, turnID, "text_delta", map[string]any{"delta": delta}); err == nil && evt.Seq > streamMaxSeq {
					streamMaxSeq = evt.Seq
				}
			},
			OnThinkingDelta: func(delta string) {
				if evt, err := e.store.AppendEvent(bg, sessionID, turnID, "thinking_delta", map[string]any{"delta": delta}); err == nil && evt.Seq > streamMaxSeq {
					streamMaxSeq = evt.Seq
				}
			},
		})
		rt.mu.Lock()
		rt.cancelStream = nil
		rt.mu.Unlock()
		cancelStream()

		if err != nil {
			// Preempted mid-stream by `now` urgent steering while the Turn itself was NOT cancelled!
			if ctx.Err() == nil && streamCtx.Err() != nil {
				partial := strings.TrimSpace(streamedTextBuf.String())
				cutEvt, _ := e.store.AppendEvent(bg, sessionID, turnID, "step_cut", map[string]any{
					"partial_text": partial,
					"reason":       "urgent_steering",
				})
				if partial != "" {
					_, _ = e.store.AppendEntry(bg, session.Entry{
						SessionID: sessionID,
						TurnID:    turnID,
						EventSeq:  cutEvt.Seq,
						Role:      session.RoleAssistant,
						Blocks: []session.ContentBlock{{
							Type: "text",
							Text: partial + "\n\n[已响应你的紧急插话中断当前输出]",
						}},
					})
				}
				continue
			}
			if errors.Is(err, context.Canceled) || ctx.Err() != nil {
				e.finishTurn(sessionID, turnID, session.TurnCancelled, nil)
				return
			}
			e.finishTurn(sessionID, turnID, session.TurnFailed, err)
			return
		}
		if streamRes.IncompleteStream {
			e.finishTurn(sessionID, turnID, session.TurnFailed, errors.New("model stream disconnected prematurely before completion"))
			return
		}

		totalInTok += streamRes.Usage.InputTokens
		totalOutTok += streamRes.Usage.OutputTokens
		totalTools += len(streamRes.ToolCalls)
		e.limiter.RecordTokens(
			tenant.Principal{OrgID: meta.OrgID, UserID: meta.UserID},
			streamRes.Usage.InputTokens+streamRes.Usage.OutputTokens,
		)
		if isBotSession && hooks != nil {
			hooks.RecordBotUsage(bg, sessionID, streamRes.Usage.InputTokens, streamRes.Usage.OutputTokens)
		}

		var assistantBlocks []session.ContentBlock
		if streamRes.Text != "" {
			assistantBlocks = append(assistantBlocks, session.ContentBlock{
				Type: "text",
				Text: streamRes.Text,
			})
		}
		for i := range streamRes.ToolCalls {
			if streamRes.ToolCalls[i].ID == "" {
				streamRes.ToolCalls[i].ID = "call_" + uuid.NewString()
			}
			tc := streamRes.ToolCalls[i]
			assistantBlocks = append(assistantBlocks, session.ContentBlock{
				Type:       "tool_use",
				ToolCallID: tc.ID,
				ToolName:   tc.Name,
				Input:      tc.Arguments,
			})
		}

		hasThinking := hasNonEmptyThinking(streamRes.StreamedThinking)
		if len(assistantBlocks) == 0 && hasThinking {
			if streamRes.StopReason != "" && streamRes.StopReason != "end_turn" && streamRes.StopReason != "stop" {
				e.finishTurn(sessionID, turnID, session.TurnFailed, fmt.Errorf("pure thinking turn stopped with %s before completion", streamRes.StopReason))
				return
			}
		}

		if len(assistantBlocks) > 0 || hasThinking {
			if assistantBlocks == nil {
				assistantBlocks = []session.ContentBlock{}
			}
			entrySeq := streamMaxSeq
			if entrySeq == 0 {
				entrySeq, _ = e.store.LatestEventSeq(bg, sessionID)
			}
			_, _ = e.store.AppendEntry(bg, session.Entry{
				SessionID:        sessionID,
				TurnID:           turnID,
				EventSeq:         entrySeq,
				Role:             session.RoleAssistant,
				Blocks:           assistantBlocks,
				StreamedThinking: streamRes.StreamedThinking,
			})
		}

		if len(streamRes.ToolCalls) == 0 {
			if streamRes.Usage.InputTokens >= e.cfg.AutoCompactTokenCap {
				e.runLLMAutoCompact(ctx, meta, turnID, sysPrompt, streamRes.Usage.InputTokens)
			}
			if !e.finishTurn(sessionID, turnID, session.TurnCompleted, nil) {
				return
			}
			if e.cfg.Audit != nil {
				e.cfg.Audit.Emit(ecosystem.AuditEvent{
					OrgID:        meta.OrgID,
					UserID:       meta.UserID,
					SessionID:    sessionID,
					TurnID:       turnID,
					Model:        meta.Model,
					Status:       string(session.TurnCompleted),
					InputTokens:  totalInTok,
					OutputTokens: totalOutTok,
					ToolCalls:    totalTools,
					DurationMs:   time.Since(turnStart).Milliseconds(),
				})
			}
			rt.mu.Lock()
			isQuiet := rt.quietTurn
			rt.mu.Unlock()
			doneEvt, _ := e.store.AppendEvent(bg, sessionID, turnID, "turn_completed", map[string]any{
				"text":  streamRes.Text,
				"usage": streamRes.Usage,
				"quiet": isQuiet,
			})
			if hooks != nil {
				hooks.MarkBotTurnFinished(bg, sessionID, doneEvt.Seq, isQuiet)
			}
			return
		}

		toolResults, suspended, cancelled := e.executeToolBatch(ctx, meta, turnID, iter, nil, streamRes.ToolCalls, &lastSig, &repeatCount)
		if suspended {
			// Worker exits cleanly with ZERO blocked goroutines! Checkpoint is safely stored in SQL.
			e.parkRuntime(sessionID)
			return
		}
		if cancelled {
			e.finishTurn(sessionID, turnID, session.TurnCancelled, nil)
			return
		}

		assess := stuck.RecordStep(streamRes.ToolCalls, toolResults)
		if assess.Stage == StuckWarn {
			_, _ = e.store.AppendEvent(bg, sessionID, turnID, "stuck_warning", map[string]any{
				"pattern": assess.Pattern,
			})
			toolResults = append(toolResults, session.ContentBlock{
				Type: "text",
				Text: assess.Message,
			})
		}

		resSeq, _ := e.store.LatestEventSeq(bg, sessionID)
		_, _ = e.store.AppendEntry(bg, session.Entry{
			SessionID: sessionID,
			TurnID:    turnID,
			EventSeq:  resSeq,
			Role:      session.RoleUser,
			Blocks:    toolResults,
		})

		rt.mu.Lock()
		shouldConclude := rt.concludeTurn
		isQuietNow := rt.quietTurn
		rt.mu.Unlock()
		if shouldConclude {
			if e.finishTurn(sessionID, turnID, session.TurnCompleted, nil) {
				doneEvt, _ := e.store.AppendEvent(bg, sessionID, turnID, "turn_completed", map[string]any{
					"text":       "",
					"handed_off": true,
					"quiet":      isQuietNow,
				})
				if hooks != nil {
					hooks.MarkBotTurnFinished(bg, sessionID, doneEvt.Seq, isQuietNow)
				}
			}
			return
		}

		if assess.Stage == StuckAbort {
			_, _ = e.store.AppendEvent(bg, sessionID, turnID, "stuck_detected", map[string]any{
				"pattern": assess.Pattern,
				"reason":  assess.Message,
			})
			e.finishTurn(sessionID, turnID, session.TurnFailed, errors.New(assess.Message))
			return
		}
	}

	e.finishTurn(sessionID, turnID, session.TurnFailed, errors.New("exceeded maximum agent loop iterations"))
}

// runLLMAutoCompact invokes the LLM with VCoder's verbatim `NO_TOOLS_PREAMBLE + BASE_COMPACT_PROMPT`,
// strips `<analysis>` via `FormatCompactSummary`, and writes a `compact_boundary` entry.
func (e *Engine) runLLMAutoCompact(ctx context.Context, meta session.SessionMeta, turnID, sysPrompt string, inputTokens int) {
	bg := context.Background()
	chain, err := e.store.ProjectActiveChain(bg, meta.SessionID)
	if err != nil || len(chain) == 0 {
		return
	}
	compactMessages := append([]session.Entry(nil), chain...)
	compactMessages = append(compactMessages, session.Entry{
		SessionID: meta.SessionID,
		Role:      session.RoleUser,
		Blocks:    []session.ContentBlock{{Type: "text", Text: prompt.GetCompactPrompt("")}},
	})

	activeProvider, activeModel := e.resolveProviderAndModel(bg, meta)
	sumRes, err := activeProvider.StreamTurn(ctx, llm.StreamRequest{
		Model:        activeModel,
		SystemPrompt: sysPrompt,
		Messages:     compactMessages,
		Tools:        nil, // strictly no tools during compaction turn
	}, llm.StreamCallbacks{})

	if err != nil || sumRes.IncompleteStream || len(sumRes.ToolCalls) > 0 {
		return
	}
	summaryBody := strings.TrimSpace(sumRes.Text)
	if strings.TrimSpace(prompt.FormatCompactSummary(summaryBody)) == "" {
		return
	}
	persistedSummary := prompt.GetCompactUserSummaryMessage(summaryBody, true, true)
	_, _ = e.store.CompactSession(bg, meta.SessionID, persistedSummary, 4)
	_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "session_compacted", map[string]any{
		"input_tokens": inputTokens,
		"summary":      persistedSummary,
	})
}

func (e *Engine) executeToolBatch(
	ctx context.Context,
	meta session.SessionMeta,
	turnID string,
	iter int,
	priorResults []session.ContentBlock,
	calls []llm.ToolCall,
	lastSig *string,
	repeatCount *int,
) (results []session.ContentBlock, suspended bool, cancelled bool) {
	results = append([]session.ContentBlock(nil), priorResults...)

	allParallelSafe := len(calls) > 1
	for _, c := range calls {
		if !policy.IsReadOnlyTool(c.Name) && c.Name != "Agent" {
			allParallelSafe = false
			break
		}
		if meta.PermissionMode == protocol.PermissionModePlan && c.Name == "Agent" {
			if e.policy.Evaluate(meta.SessionID, meta.PermissionMode, c.Name, c.Arguments).Verdict != policy.VerdictAllow {
				allParallelSafe = false
				break
			}
		}
	}

	if allParallelSafe {
		batchOut := make([]session.ContentBlock, len(calls))
		var wg sync.WaitGroup
		for i, call := range calls {
			wg.Add(1)
			go func(idx int, tc llm.ToolCall) {
				defer wg.Done()
				block, _ := e.runOrCheckpointSingleTool(ctx, meta, turnID, iter, nil, tc, nil)
				batchOut[idx] = block
			}(i, call)
		}
		wg.Wait()
		results = append(results, batchOut...)
		return results, false, ctx.Err() != nil
	}

	for i, tc := range calls {
		if ctx.Err() != nil {
			return nil, false, true
		}
		sig := hashToolCall(tc)
		if sig == *lastSig {
			*repeatCount++
		} else {
			*lastSig = sig
			*repeatCount = 1
		}
		if *repeatCount >= 3 {
			results = append(results, session.ContentBlock{
				Type:       "tool_result",
				ToolCallID: tc.ID,
				Content:    "Loop detected: identical tool call repeated 3 times consecutively; try a different approach.",
				IsError:    true,
			})
			continue
		}

		block, didSuspend := e.runOrCheckpointSingleTool(ctx, meta, turnID, iter, results, tc, calls[i+1:])
		if didSuspend {
			return results, true, false
		}
		results = append(results, block)
		if ctx.Err() != nil {
			return nil, false, true
		}
	}
	return results, false, false
}

func (e *Engine) runOrCheckpointSingleTool(
	ctx context.Context,
	meta session.SessionMeta,
	turnID string,
	iter int,
	completedSoFar []session.ContentBlock,
	tc llm.ToolCall,
	remaining []llm.ToolCall,
) (session.ContentBlock, bool) {
	bg := context.Background()
	callID := tc.ID
	if callID == "" {
		callID = "call_" + uuid.NewString()
	}

	// 0. Run matching PreToolUse Command Hooks on the Runner (`hooks/commandExecutor.ts` parity)
	if hookSender, ok := e.runners.(ecosystem.HookRunner); ok && e.cfg.Hooks != nil && meta.RunnerID != "" {
		for _, hr := range e.cfg.Hooks.MatchingRules(ecosystem.HookPreToolUse, tc.Name) {
			hookIn, _ := json.Marshal(map[string]any{
				"hook_event_name": "PreToolUse",
				"session_id":      meta.SessionID,
				"turn_id":         turnID,
				"tool_name":       tc.Name,
				"tool_input":      tc.Arguments,
			})
			hres, herr := hookSender.ExecHook(ctx, meta.RunnerID, ecosystem.HookExecRequest{
				Command:   hr.Command,
				StdinJSON: hookIn,
				TimeoutMs: hr.TimeoutMs,
			})
			if herr == nil && (hres.Kind == "blocking" || hres.PermissionBehavior == "deny") {
				msg := hres.BlockingError
				if msg == "" {
					msg = "blocked by PreToolUse hook"
				}
				_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "hook_blocked", map[string]any{
					"tool_call_id": callID,
					"tool_name":    tc.Name,
					"reason":       msg,
				})
				return errBlock(callID, "PreToolUse hook blocked execution: "+msg), false
			}
		}
	}

	hooks := e.getBotHooks()
	var botProf BotRuntimeProfile
	var isBotSession bool
	if hooks != nil {
		botProf, isBotSession = hooks.ResolveSessionBot(bg, meta.SessionID)
		if isBotSession && !IsToolPermittedForBot(tc.Name, botProf) {
			return errBlock(callID, fmt.Sprintf("Tool %q is outside this Bot's role allowlist.", tc.Name)), false
		}
	}

	// 0b. Handle Bot-granted Cloud App MCP & Git Forge tools (`pr_fetch`, `pr_comment`, `swe_propose_pr`, `mcp__*`)
	if isBotSession && hooks != nil {
		caller := tenant.Principal{OrgID: meta.OrgID, UserID: meta.UserID}
		handled, baseVerdict, baseReason, outboundPreview, prepErr := hooks.PrepareBotCloudTool(
			ctx, caller, meta.SessionID, turnID, meta.RunnerID, botProf, tc.Name, tc.Arguments,
		)
		if handled {
			if prepErr != nil {
				return errBlock(callID, prepErr.Error()), false
			}
			if meta.PermissionMode == protocol.PermissionModePlan && !policy.IsReadOnlyTool(tc.Name) {
				return errBlock(callID, "mutating cloud/MCP tool execution is disabled in Plan Mode"), false
			}
			rt := e.getRuntime(meta.SessionID)
			rt.mu.Lock()
			isTainted := rt.taintedTurn
			rt.mu.Unlock()

			eval := ApplyBotApprovalOverlay(policy.Evaluation{
				Verdict: baseVerdict,
				Reason:  baseReason,
				RuleKey: "cloud:" + tc.Name,
			}, botProf, tc.Name, tc.Arguments, isTainted)

			switch eval.Verdict {
			case policy.VerdictDeny:
				_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "tool_denied", map[string]any{
					"tool_call_id": callID,
					"tool_name":    tc.Name,
					"reason":       eval.Reason,
				})
				return errBlock(callID, "Permission denied: "+eval.Reason), false

			case policy.VerdictAsk:
				if tc.Name == ToolSendMessage {
					gateID := "dlg_" + uuid.NewString()
					tc.ID = callID
					var rawOutbound json.RawMessage
					if outboundPreview != nil {
						rawOutbound, _ = json.Marshal(outboundPreview)
					}
					cp := e.buildCheckpoint(gateID, "delegation", meta, turnID, iter, "", eval.Reason, rawOutbound, completedSoFar, tc, remaining)
					if err := e.store.SaveCheckpoint(bg, cp); err != nil {
						return errBlock(callID, "failed to persist delegation checkpoint: "+err.Error()), false
					}
					go func() {
						authBg := tenant.WithPrincipal(bg, caller)
						if derr := hooks.DispatchCheckpointedDelegation(authBg, caller, meta.SessionID, turnID, gateID, botProf, tc.Arguments); derr != nil {
							_ = e.ResumeDelegation(authBg, gateID, meta.SessionID, derr.Error(), true)
						}
					}()
					return session.ContentBlock{}, true
				}

				approvalID := "appr_" + uuid.NewString()
				gateKind := "approval"
				if tc.Name == ToolRequestTakeover {
					approvalID = "take_" + uuid.NewString()
					gateKind = "takeover"
				}
				tc.ID = callID
				effectivePreview := outboundPreview
				if isTainted {
					effectivePreview = attachTaintPreview(outboundPreview)
				}
				var rawOutbound json.RawMessage
				if effectivePreview != nil {
					rawOutbound, _ = json.Marshal(effectivePreview)
				}
				cp := e.buildCheckpoint(approvalID, gateKind, meta, turnID, iter, eval.RuleKey, eval.Reason, rawOutbound, completedSoFar, tc, remaining)
				if err := e.store.SaveCheckpoint(bg, cp); err != nil {
					return errBlock(callID, "failed to persist approval checkpoint: "+err.Error()), false
				}
				evtPayload := map[string]any{
					"approval_id":  approvalID,
					"gate_kind":    gateKind,
					"tool_call_id": callID,
					"tool_name":    tc.Name,
					"reason":       eval.Reason,
					"arguments":    tc.Arguments,
					"tainted":      isTainted,
				}
				if effectivePreview != nil {
					evtPayload["outbound_request"] = effectivePreview
				}
				_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "approval_requested", evtPayload)
				hooks.OnGateCreated(bg, caller, meta.SessionID, approvalID, gateKind, botProf.Name, tc.Name, eval.Reason, tc.Arguments)
				return session.ContentBlock{}, true
			}

			tc.ID = callID
			return e.executeBotCloudToolTracked(ctx, hooks, caller, meta, turnID, botProf, tc), false
		}
	}

	// 0b-fallback. Route global Cloud MCP tool invocations (`mcp__<server>__<tool>`) when not managed by per-Bot AppStore
	if srvName, mcpTool, isMcp := ecosystem.ParseMcpToolName(tc.Name); isMcp {
		if e.cfg.MCP == nil {
			return errBlock(callID, "MCP manager is not configured"), false
		}
		if meta.PermissionMode == protocol.PermissionModePlan {
			return errBlock(callID, "MCP tool execution disabled in Plan Mode"), false
		}
		out, isErr, err := e.cfg.MCP.CallTool(ctx, srvName, mcpTool, tc.Arguments)
		if err != nil {
			return errBlock(callID, err.Error()), false
		}
		return session.ContentBlock{
			Type:       "tool_result",
			ToolCallID: callID,
			Content:    applyToolResultBudget(out, e.cfg.MaxToolResultChars),
			IsError:    isErr,
		}, false
	}

	// 0c. Handle persistent Bot intrinsic tools (`memory_save`, `memory_forget`, `wait_for`, `no_update`)
	if isBotSession && hooks != nil {
		caller := tenant.Principal{OrgID: meta.OrgID, UserID: meta.UserID}
		switch tc.Name {
		case ToolMemorySave:
			var p struct {
				Content string `json:"content"`
			}
			if err := json.Unmarshal(tc.Arguments, &p); err != nil {
				return errBlock(callID, "invalid memory_save arguments: "+err.Error()), false
			}
			memID, err := hooks.SaveMemory(ctx, caller, botProf.BotID, p.Content)
			if err != nil {
				return errBlock(callID, err.Error()), false
			}
			return session.ContentBlock{
				Type:       "tool_result",
				ToolCallID: callID,
				Content:    fmt.Sprintf("Saved to long-term memory (%s).", memID),
			}, false

		case ToolMemoryForget:
			var p struct {
				MemoryID string `json:"memory_id"`
			}
			if err := json.Unmarshal(tc.Arguments, &p); err != nil {
				return errBlock(callID, "invalid memory_forget arguments: "+err.Error()), false
			}
			if err := hooks.ForgetMemory(ctx, caller, botProf.BotID, p.MemoryID); err != nil {
				return errBlock(callID, err.Error()), false
			}
			return session.ContentBlock{
				Type:       "tool_result",
				ToolCallID: callID,
				Content:    fmt.Sprintf("Forgot memory %s.", p.MemoryID),
			}, false

		case ToolWaitFor:
			var p struct {
				Event     string `json:"event"`
				ProcessID string `json:"process_id"`
				Minutes   int    `json:"minutes"`
				Note      string `json:"note"`
			}
			if err := json.Unmarshal(tc.Arguments, &p); err != nil {
				return errBlock(callID, "invalid wait_for arguments: "+err.Error()), false
			}
			rt := e.getRuntime(meta.SessionID)
			rt.mu.Lock()
			originPrompt := rt.originPrompt
			rt.mu.Unlock()
			wakeID, err := hooks.RegisterWakeup(ctx, meta.SessionID, p.Event, p.ProcessID, p.Minutes, p.Note, originPrompt)
			if err != nil {
				return errBlock(callID, err.Error()), false
			}
			return session.ContentBlock{
				Type:       "tool_result",
				ToolCallID: callID,
				Content:    fmt.Sprintf("Wakeup %s registered (%s, %d min). Conclude your current response now; you will be woken up automatically.", wakeID, p.Event, p.Minutes),
			}, false

		case ToolNoUpdate:
			rt := e.getRuntime(meta.SessionID)
			rt.mu.Lock()
			rt.quietTurn = true
			rt.mu.Unlock()
			return session.ContentBlock{
				Type:       "tool_result",
				ToolCallID: callID,
				Content:    "Marked current turn as quiet (no_update); unread badge will stay suppressed.",
			}, false
		}
	}

	// 1. Handle Cloud-native interactive/orchestration tools (`TodoWrite`, `EnterPlanMode`, `AskUserQuestion`, `Agent`)
	switch tc.Name {
	case "TodoWrite":
		var p struct {
			Todos []session.TodoItem `json:"todos"`
		}
		if err := json.Unmarshal(tc.Arguments, &p); err != nil {
			return errBlock(callID, "invalid TodoWrite arguments: "+err.Error()), false
		}
		_ = e.store.SetTodos(bg, meta.SessionID, p.Todos)
		_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "todos_updated", map[string]any{"todos": p.Todos})
		return session.ContentBlock{
			Type:       "tool_result",
			ToolCallID: callID,
			Content:    fmt.Sprintf("Todos have been modified successfully (%d items).", len(p.Todos)),
		}, false

	case "EnterPlanMode":
		_ = e.store.UpdatePermissionMode(bg, meta.SessionID, protocol.PermissionModePlan)
		_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "permission_mode_changed", map[string]any{"mode": protocol.PermissionModePlan})
		return session.ContentBlock{
			Type:       "tool_result",
			ToolCallID: callID,
			Content:    "Entered read-only Plan Mode. Explore the codebase, clarify questions if needed, and call ExitPlanMode when your plan is ready.",
		}, false

	case "AskUserQuestion":
		questionID := "q_" + uuid.NewString()
		tc.ID = callID
		cp := e.buildCheckpoint(questionID, "question", meta, turnID, iter, "", "", nil, completedSoFar, tc, remaining)
		if err := e.store.SaveCheckpoint(bg, cp); err != nil {
			return errBlock(callID, "failed to save question checkpoint: "+err.Error()), false
		}
		_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "question_requested", map[string]any{
			"question_id":  questionID,
			"tool_call_id": callID,
			"arguments":    tc.Arguments,
		})
		if isBotSession && hooks != nil {
			hooks.OnGateCreated(bg, tenant.Principal{OrgID: meta.OrgID, UserID: meta.UserID}, meta.SessionID, questionID, "question", botProf.Name, "AskUserQuestion", "需要你回答确认问题", tc.Arguments)
		}
		return session.ContentBlock{}, true

	case "Agent":
		eval := e.policy.Evaluate(meta.SessionID, meta.PermissionMode, tc.Name, tc.Arguments)
		if eval.Verdict == policy.VerdictDeny {
			return errBlock(callID, "Permission denied: "+eval.Reason), false
		}
		report := e.runSubagentSync(ctx, meta, turnID, callID, tc.Arguments)
		return report, false
	}

	// 1b. Validate WebSearch locally before prompting user or touching network (`webTools.ts` parity)
	var webSearchPreview *ecosystem.OutboundSearchPreview
	if tc.Name == "WebSearch" {
		if e.cfg.WebSearch == nil || !e.cfg.WebSearch.Enabled() {
			return errBlock(callID, "WebSearch is unavailable: no trusted search backend is configured."), false
		}
		preview, _, err := e.cfg.WebSearch.ValidateAndPreview(tc.Arguments)
		if err != nil {
			return errBlock(callID, err.Error()), false
		}
		webSearchPreview = &preview
	}

	// 2. Policy & durable session-rule check
	rt := e.getRuntime(meta.SessionID)
	rt.mu.Lock()
	isTainted := rt.taintedTurn
	rt.mu.Unlock()

	eval := e.policy.Evaluate(meta.SessionID, meta.PermissionMode, tc.Name, tc.Arguments)
	if !isTainted && eval.Verdict == policy.VerdictAsk && eval.RuleKey != "" {
		if allowed, _ := e.store.HasSessionRule(bg, meta.SessionID, eval.RuleKey); allowed {
			eval.Verdict = policy.VerdictAllow
		}
	}
	if isBotSession {
		eval = ApplyBotApprovalOverlay(eval, botProf, tc.Name, tc.Arguments, isTainted)
	}

	switch eval.Verdict {
	case policy.VerdictDeny:
		_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "tool_denied", map[string]any{
			"tool_call_id": callID,
			"tool_name":    tc.Name,
			"reason":       eval.Reason,
		})
		return errBlock(callID, "Permission denied: "+eval.Reason), false

	case policy.VerdictAsk:
		approvalID := "appr_" + uuid.NewString()
		tc.ID = callID
		var previewAny any
		if webSearchPreview != nil {
			previewAny = webSearchPreview
		}
		if isTainted {
			previewAny = attachTaintPreview(previewAny)
		}
		var rawOutbound json.RawMessage
		if previewAny != nil {
			rawOutbound, _ = json.Marshal(previewAny)
		}
		cp := e.buildCheckpoint(approvalID, "approval", meta, turnID, iter, eval.RuleKey, eval.Reason, rawOutbound, completedSoFar, tc, remaining)
		if err := e.store.SaveCheckpoint(bg, cp); err != nil {
			return errBlock(callID, "failed to persist approval checkpoint: "+err.Error()), false
		}
		evtPayload := map[string]any{
			"approval_id":  approvalID,
			"tool_call_id": callID,
			"tool_name":    tc.Name,
			"reason":       eval.Reason,
			"arguments":    tc.Arguments,
			"tainted":      isTainted,
		}
		if previewAny != nil {
			evtPayload["outbound_request"] = previewAny
		}
		_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "approval_requested", evtPayload)
		if isBotSession && hooks != nil {
			hooks.OnGateCreated(bg, tenant.Principal{OrgID: meta.OrgID, UserID: meta.UserID}, meta.SessionID, approvalID, "approval", botProf.Name, tc.Name, eval.Reason, tc.Arguments)
		}
		return session.ContentBlock{}, true
	}

	if tc.Name == "ExitPlanMode" {
		_ = e.store.UpdatePermissionMode(bg, meta.SessionID, protocol.PermissionModeDefault)
		return session.ContentBlock{
			Type:       "tool_result",
			ToolCallID: callID,
			Content:    "Exited Plan Mode.",
		}, false
	}
	if tc.Name == "WebSearch" {
		return e.executeApprovedWebSearch(ctx, meta, turnID, tc), false
	}

	return e.dispatchApprovedRunnerTool(ctx, meta, turnID, tc), false
}

func (e *Engine) executeBotCloudToolTracked(
	ctx context.Context,
	hooks BotHooks,
	caller tenant.Principal,
	meta session.SessionMeta,
	turnID string,
	prof BotRuntimeProfile,
	tc llm.ToolCall,
) session.ContentBlock {
	bg := context.Background()
	callID := tc.ID
	if callID == "" {
		callID = "call_" + uuid.NewString()
	}
	execID := "exec_" + uuid.NewString()
	_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "tool_started", map[string]any{
		"execution_id": execID,
		"tool_call_id": callID,
		"tool_name":    tc.Name,
		"arguments":    tc.Arguments,
	})
	out, isErr, taintTurn, concludeTurn, err := hooks.ExecuteBotCloudTool(ctx, caller, meta.SessionID, turnID, meta.RunnerID, prof, tc.Name, tc.Arguments)
	if taintTurn || concludeTurn {
		rt := e.getRuntime(meta.SessionID)
		rt.mu.Lock()
		if taintTurn {
			rt.taintedTurn = true
		}
		if concludeTurn {
			rt.concludeTurn = true
		}
		rt.mu.Unlock()
	}
	if err != nil {
		_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "tool_finished", map[string]any{
			"execution_id": execID,
			"tool_call_id": callID,
			"tool_name":    tc.Name,
			"status":       "error",
			"error":        err.Error(),
		})
		return errBlock(callID, err.Error())
	}
	bounded := applyToolResultBudget(out, e.cfg.MaxToolResultChars)
	status := protocol.ToolStatusOk
	if isErr {
		status = protocol.ToolStatusError
	}
	_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "tool_finished", map[string]any{
		"execution_id": execID,
		"tool_call_id": callID,
		"tool_name":    tc.Name,
		"status":       status,
		"output":       bounded,
	})
	return session.ContentBlock{
		Type:       "tool_result",
		ToolCallID: callID,
		Content:    bounded,
		IsError:    isErr,
	}
}

func (e *Engine) executeApprovedWebSearch(ctx context.Context, meta session.SessionMeta, turnID string, tc llm.ToolCall) session.ContentBlock {
	bg := context.Background()
	callID := tc.ID
	if callID == "" {
		callID = "call_" + uuid.NewString()
	}
	execID := "exec_" + uuid.NewString()
	_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "tool_started", map[string]any{
		"execution_id": execID,
		"tool_call_id": callID,
		"tool_name":    tc.Name,
		"arguments":    tc.Arguments,
	})
	if e.cfg.WebSearch == nil || !e.cfg.WebSearch.Enabled() {
		errMsg := "WebSearch is unavailable: no trusted search backend is configured."
		_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "tool_finished", map[string]any{
			"execution_id": execID,
			"tool_call_id": callID,
			"tool_name":    tc.Name,
			"status":       "error",
			"error":        errMsg,
		})
		return errBlock(callID, errMsg)
	}
	out, err := e.cfg.WebSearch.Execute(ctx, tc.Arguments)
	if err != nil {
		_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "tool_finished", map[string]any{
			"execution_id": execID,
			"tool_call_id": callID,
			"tool_name":    tc.Name,
			"status":       "error",
			"error":        err.Error(),
		})
		return errBlock(callID, err.Error())
	}
	rt := e.getRuntime(meta.SessionID)
	rt.mu.Lock()
	rt.taintedTurn = true
	rt.mu.Unlock()
	bounded := applyToolResultBudget(out, e.cfg.MaxToolResultChars)
	_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "tool_finished", map[string]any{
		"execution_id": execID,
		"tool_call_id": callID,
		"tool_name":    tc.Name,
		"status":       protocol.ToolStatusOk,
		"output":       bounded,
	})
	return session.ContentBlock{
		Type:       "tool_result",
		ToolCallID: callID,
		Content:    bounded,
	}
}

func hasNonEmptyThinking(parts []session.StreamedThinkingPart) bool {
	for _, p := range parts {
		if strings.TrimSpace(p.Text) != "" {
			return true
		}
	}
	return false
}

// runSubagentSync executes an isolated `Explore` / `Plan` / `general-purpose` subagent loop
// sharing the parent's `RunnerID` while enforcing strict `DisallowedTools` and context isolation.
func (e *Engine) runSubagentSync(ctx context.Context, parentMeta session.SessionMeta, parentTurnID, parentCallID string, rawArgs json.RawMessage) session.ContentBlock {
	bg := context.Background()
	var args struct {
		SubagentType string `json:"subagent_type"`
		Description  string `json:"description"`
		Prompt       string `json:"prompt"`
	}
	if err := json.Unmarshal(rawArgs, &args); err != nil || strings.TrimSpace(args.Prompt) == "" {
		return errBlock(parentCallID, "invalid Agent arguments: prompt is required")
	}

	def := prompt.LookupSubagentDefinition(args.SubagentType)
	subMode := parentMeta.PermissionMode
	if def.ReadOnly {
		subMode = protocol.PermissionModePlan
	}

	subCtx := tenant.WithPrincipal(ctx, tenant.Principal{OrgID: parentMeta.OrgID, UserID: parentMeta.UserID})
	subSess, err := e.store.CreateSession(subCtx, session.SessionMeta{
		OrgID:          parentMeta.OrgID,
		UserID:         parentMeta.UserID,
		RunnerID:       parentMeta.RunnerID,
		Model:          parentMeta.Model,
		PermissionMode: subMode,
		SystemPrompt:   def.SystemPrompt,
		IsSidechain:    true,
	})
	if err != nil {
		return errBlock(parentCallID, "failed to create subagent session: "+err.Error())
	}

	_, _ = e.store.AppendEvent(bg, parentMeta.SessionID, parentTurnID, "subagent_started", map[string]any{
		"tool_call_id":     parentCallID,
		"subagent_session": subSess.SessionID,
		"subagent_type":    def.AgentType,
		"description":      args.Description,
	})

	_, _ = e.store.AppendEntry(bg, session.Entry{
		SessionID: subSess.SessionID,
		Role:      session.RoleUser,
		Blocks:    []session.ContentBlock{{Type: "text", Text: args.Prompt}},
	})

	allowedTools := llm.CLIParityToolSpecs(def.DisallowedTools)
	var finalReport string

	for step := 0; step < e.cfg.MaxSubagentSteps; step++ {
		if ctx.Err() != nil {
			return errBlock(parentCallID, "subagent cancelled")
		}
		subChain, err := e.store.ProjectActiveChain(bg, subSess.SessionID)
		if err != nil {
			return errBlock(parentCallID, err.Error())
		}
		subProvider, subModel := e.resolveProviderAndModel(bg, parentMeta)
		if strings.TrimSpace(subSess.Model) != "" {
			subModel = subSess.Model
		}
		res, err := subProvider.StreamTurn(ctx, llm.StreamRequest{
			Model:        subModel,
			SystemPrompt: def.SystemPrompt,
			Messages:     subChain,
			Tools:        allowedTools,
		}, llm.StreamCallbacks{})
		if err != nil {
			return errBlock(parentCallID, "subagent model error: "+err.Error())
		}

		e.limiter.RecordTokens(
			tenant.Principal{OrgID: parentMeta.OrgID, UserID: parentMeta.UserID},
			res.Usage.InputTokens+res.Usage.OutputTokens,
		)

		var aBlocks []session.ContentBlock
		if res.Text != "" {
			aBlocks = append(aBlocks, session.ContentBlock{Type: "text", Text: res.Text})
		}
		for i := range res.ToolCalls {
			if res.ToolCalls[i].ID == "" {
				res.ToolCalls[i].ID = "subcall_" + uuid.NewString()
			}
			tc := res.ToolCalls[i]
			aBlocks = append(aBlocks, session.ContentBlock{
				Type:       "tool_use",
				ToolCallID: tc.ID,
				ToolName:   tc.Name,
				Input:      tc.Arguments,
			})
		}
		if len(aBlocks) > 0 {
			_, _ = e.store.AppendEntry(bg, session.Entry{
				SessionID: subSess.SessionID,
				Role:      session.RoleAssistant,
				Blocks:    aBlocks,
			})
		}

		if len(res.ToolCalls) == 0 {
			finalReport = res.Text
			break
		}

		var subResults []session.ContentBlock
		for _, tc := range res.ToolCalls {
			if def.DisallowedTools[tc.Name] {
				subResults = append(subResults, errBlock(tc.ID, "tool "+tc.Name+" is disallowed in "+def.AgentType+" subagent"))
				continue
			}
			if def.ReadOnly && !policy.IsReadOnlyTool(tc.Name) {
				ev := e.policy.Evaluate(subSess.SessionID, protocol.PermissionModePlan, tc.Name, tc.Arguments)
				if ev.Verdict != policy.VerdictAllow {
					subResults = append(subResults, errBlock(tc.ID, "read-only subagent cannot run mutating tool: "+tc.Name))
					continue
				}
			}
			subResults = append(subResults, e.dispatchApprovedRunnerTool(ctx, subSess, parentTurnID, tc))
		}
		_, _ = e.store.AppendEntry(bg, session.Entry{
			SessionID: subSess.SessionID,
			Role:      session.RoleUser,
			Blocks:    subResults,
		})
	}

	_, _ = e.store.AppendEvent(bg, parentMeta.SessionID, parentTurnID, "subagent_completed", map[string]any{
		"tool_call_id":     parentCallID,
		"subagent_session": subSess.SessionID,
		"subagent_type":    def.AgentType,
	})
	if strings.TrimSpace(finalReport) == "" {
		finalReport = "(subagent finished with empty report)"
	}
	return session.ContentBlock{
		Type:       "tool_result",
		ToolCallID: parentCallID,
		Content:    finalReport,
	}
}

func (e *Engine) dispatchApprovedRunnerTool(ctx context.Context, meta session.SessionMeta, turnID string, tc llm.ToolCall) session.ContentBlock {
	bg := context.Background()
	callID := tc.ID
	if callID == "" {
		callID = "call_" + uuid.NewString()
	}
	execID := "exec_" + uuid.NewString()
	idemKey := fmt.Sprintf("%s:%s:%s", meta.SessionID, turnID, callID)

	_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "tool_started", map[string]any{
		"execution_id": execID,
		"tool_call_id": callID,
		"tool_name":    tc.Name,
		"arguments":    tc.Arguments,
	})

	toolCtx, cancelTool := context.WithCancel(ctx)
	rt := e.getRuntime(meta.SessionID)
	rt.mu.Lock()
	rt.cancelTool = cancelTool
	rt.mu.Unlock()

	res, err := e.runners.ExecuteTool(toolCtx, meta.RunnerID, protocol.ToolExecuteParams{
		ExecutionID:    execID,
		IdempotencyKey: idemKey,
		SessionID:      meta.SessionID,
		TurnID:         turnID,
		ToolName:       tc.Name,
		Arguments:      tc.Arguments,
		TimeoutMs:      60_000,
	}, func(chunk protocol.ToolStreamParams) {
		_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "tool_stream", map[string]any{
			"execution_id": execID,
			"tool_call_id": callID,
			"stream":       chunk.Stream,
			"seq":          chunk.Seq,
			"chunk":        chunk.Chunk,
		})
	})
	rt.mu.Lock()
	rt.cancelTool = nil
	rt.mu.Unlock()
	cancelTool()

	if err != nil {
		if ctx.Err() == nil && toolCtx.Err() != nil {
			msg := "Foreground tool interrupted after 1s grace period to handle urgent user steering (`now`); resume or inspect background state after addressing the user's new instruction."
			_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "tool_finished", map[string]any{
				"execution_id": execID,
				"tool_call_id": callID,
				"status":       "preempted",
				"output":       msg,
			})
			return session.ContentBlock{
				Type:       "tool_result",
				ToolCallID: callID,
				Content:    msg,
			}
		}
		_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "tool_finished", map[string]any{
			"execution_id": execID,
			"tool_call_id": callID,
			"status":       "error",
			"error":        err.Error(),
		})
		return errBlock(callID, "Runner execution error: "+err.Error())
	}

	output := applyToolResultBudget(res.Output, e.cfg.MaxToolResultChars)
	evtPayload := map[string]any{
		"execution_id": execID,
		"tool_call_id": callID,
		"tool_name":    tc.Name,
		"status":       res.Status,
		"output":       output,
		"unified_diff": res.UnifiedDiff,
		"exit_code":    res.ExitCode,
		"cached":       res.Cached,
	}
	if filePath := extractToolFilePath(tc.Arguments); filePath != "" {
		evtPayload["file_path"] = filePath
	}
	_, _ = e.store.AppendEvent(bg, meta.SessionID, turnID, "tool_finished", evtPayload)

	return session.ContentBlock{
		Type:       "tool_result",
		ToolCallID: callID,
		Content:    output,
		IsError:    res.Status != protocol.ToolStatusOk,
	}
}

func (e *Engine) ensureWorkspaceSnapshot(ctx context.Context, rt *sessionRuntime, meta session.SessionMeta, turnID string) *protocol.WorkspaceSnapshotResult {
	rt.mu.Lock()
	cached := rt.snapshotCache
	rt.mu.Unlock()
	if cached != nil || meta.RunnerID == "" || e.runners == nil {
		return cached
	}
	snap, err := e.runners.WorkspaceSnapshot(ctx, meta.RunnerID, protocol.WorkspaceSnapshotParams{
		MaxFiles:        150,
		IncludeGit:      true,
		IncludeSkills:   true,
		IncludeVcoderMd: true,
	})
	if err != nil {
		return nil
	}
	rt.mu.Lock()
	rt.snapshotCache = &snap
	rt.mu.Unlock()
	_, _ = e.store.AppendEvent(context.Background(), meta.SessionID, turnID, "workspace_snapshot_loaded", map[string]any{
		"workspace_root": snap.WorkspaceRoot,
		"git_branch":     snap.GitBranch,
		"has_vcoder_md":  snap.VcoderMd != "",
		"skills_count":   len(snap.Skills),
	})
	return &snap
}

func (e *Engine) parkRuntime(sessionID string) {
	rt := e.getRuntime(sessionID)
	rt.mu.Lock()
	rt.running = false
	rt.cancelTurn = nil
	rt.mu.Unlock()
}

func (e *Engine) finishTurn(sessionID, turnID string, status session.TurnStatus, turnErr error) bool {
	bg := context.Background()
	final, updated, err := e.store.FinishTurn(bg, sessionID, turnID, status)
	rt := e.getRuntime(sessionID)
	rt.mu.Lock()
	if rt.activeTurnID == turnID {
		rt.running = false
		rt.activeTurnID = ""
		rt.cancelTurn = nil
	}
	rt.mu.Unlock()
	if err != nil || !updated {
		return false
	}
	switch final {
	case session.TurnCancelled:
		_, _ = e.store.AppendEvent(bg, sessionID, turnID, "turn_cancelled", map[string]any{})
		if hooks := e.getBotHooks(); hooks != nil {
			hooks.OnBotTurnTerminated(bg, sessionID, turnID, final)
		}
	case session.TurnFailed:
		msg := "unknown error"
		if turnErr != nil {
			msg = turnErr.Error()
		}
		_, _ = e.store.AppendEvent(bg, sessionID, turnID, "turn_failed", map[string]any{"error": msg})
		if hooks := e.getBotHooks(); hooks != nil {
			hooks.OnBotTurnTerminated(bg, sessionID, turnID, final)
		}
	}
	return final == status
}

func attachTaintPreview(base any) map[string]any {
	out := map[string]any{"tainted": true}
	if base == nil {
		return out
	}
	raw, err := json.Marshal(base)
	if err != nil {
		return out
	}
	var m map[string]any
	if json.Unmarshal(raw, &m) == nil && m != nil {
		m["tainted"] = true
		return m
	}
	return out
}

// launchTurn owns cancellation until execution exits. A peer pod requests cancellation
// in SQL; the worker propagates it to the model/runner context without sticky routing.
func (e *Engine) launchTurn(sessionID, turnID string, releaseSlot func(), run func(context.Context)) {
	ctx, cancel := context.WithCancel(context.Background())
	rt := e.getRuntime(sessionID)
	rt.mu.Lock()
	rt.running = true
	rt.activeTurnID = turnID
	rt.cancelTurn = cancel
	rt.mu.Unlock()
	go func() {
		watcherDone := make(chan struct{})
		go func() {
			defer close(watcherDone)
			ticker := time.NewTicker(100 * time.Millisecond)
			leaseTicker := time.NewTicker(12 * time.Second)
			defer ticker.Stop()
			defer leaseTicker.Stop()
			for {
				select {
				case <-ctx.Done():
					return
				case <-leaseTicker.C:
					_ = e.store.RenewTurnLease(ctx, sessionID, turnID, time.Now().UnixMilli()+session.DefaultTurnLeaseMs)
				case <-ticker.C:
					stopped, err := e.store.TurnCancelled(ctx, sessionID, turnID)
					if err != nil || stopped {
						cancel()
						return
					}
				}
			}
		}()
		defer func() { cancel(); <-watcherDone; releaseSlot(); e.startQueuedTurn(sessionID) }()
		stopped, err := e.store.TurnCancelled(ctx, sessionID, turnID)
		if err != nil || stopped {
			e.finishTurn(sessionID, turnID, session.TurnCancelled, err)
			return
		}
		run(ctx)
	}()
}

// DrainQueuedTurn resumes any pending queued message on an idle/recovered session.
func (e *Engine) DrainQueuedTurn(sessionID string) {
	e.startQueuedTurn(sessionID)
}

func (e *Engine) resolveProviderAndModel(ctx context.Context, meta session.SessionMeta) (llm.Provider, string) {
	activeProvider := e.provider
	activeModel := meta.Model
	if upResolver, ok := e.getBotHooks().(UserProviderResolver); ok {
		if userProv, userDefaultModel := upResolver.ResolveUserProvider(ctx, tenant.Principal{OrgID: meta.OrgID, UserID: meta.UserID}); userProv != nil {
			activeProvider = userProv
			if strings.TrimSpace(activeModel) == "" && strings.TrimSpace(userDefaultModel) != "" {
				activeModel = userDefaultModel
			}
		}
	}
	return activeProvider, activeModel
}

func (e *Engine) startQueuedTurn(sessionID string) {
	ctx := context.Background()
	meta, err := e.store.GetSession(ctx, sessionID)
	if err != nil {
		return
	}
	releaseSlot, err := e.limiter.AcquireTurnSlot(tenant.Principal{OrgID: meta.OrgID, UserID: meta.UserID})
	if err != nil {
		return
	}
	turnID := "turn_" + uuid.NewString()
	item, started, err := e.store.StartQueuedTurn(ctx, sessionID, turnID)
	if err != nil || !started {
		releaseSlot()
		return
	}
	e.launchTurn(sessionID, turnID, releaseSlot, func(turnCtx context.Context) { e.startFreshTurn(turnCtx, sessionID, turnID, item.UUID, item.Prompt) })
}

func (e *Engine) buildCheckpoint(
	gateID, gateKind string,
	meta session.SessionMeta,
	turnID string,
	iter int,
	ruleKey string,
	reason string,
	outboundRequest json.RawMessage,
	completed []session.ContentBlock,
	gated llm.ToolCall,
	remaining []llm.ToolCall,
) session.TurnCheckpoint {
	rt := e.getRuntime(meta.SessionID)
	rt.mu.Lock()
	isTainted := rt.taintedTurn
	isQuiet := rt.quietTurn
	rt.mu.Unlock()
	rem := make([]session.PendingToolCall, len(remaining))
	for i, r := range remaining {
		rem[i] = session.PendingToolCall{ID: r.ID, Name: r.Name, Arguments: r.Arguments}
	}
	return session.TurnCheckpoint{
		GateID:           gateID,
		GateKind:         gateKind,
		SessionID:        meta.SessionID,
		OrgID:            meta.OrgID,
		UserID:           meta.UserID,
		TurnID:           turnID,
		Iteration:        iter,
		RuleKey:          ruleKey,
		Reason:           reason,
		Tainted:          isTainted,
		Quiet:            isQuiet,
		OutboundRequest:  outboundRequest,
		CompletedResults: completed,
		GatedCall:        session.PendingToolCall{ID: gated.ID, Name: gated.Name, Arguments: gated.Arguments},
		RemainingCalls:   rem,
	}
}

func extractToolFilePath(rawArgs json.RawMessage) string {
	if len(rawArgs) == 0 {
		return ""
	}
	var p struct {
		FilePath string `json:"file_path"`
		Path     string `json:"path"`
	}
	if err := json.Unmarshal(rawArgs, &p); err != nil {
		return ""
	}
	if strings.TrimSpace(p.FilePath) != "" {
		return strings.TrimSpace(p.FilePath)
	}
	return strings.TrimSpace(p.Path)
}

func applyToolResultBudget(output string, maxChars int) string {
	if maxChars <= 0 {
		return output
	}
	runes := []rune(output)
	if len(runes) <= maxChars {
		return output
	}
	half := maxChars / 2
	omitted := len(runes) - maxChars
	return fmt.Sprintf(
		"%s\n\n... [omitted %d characters to protect context budget; narrow Grep/Read range if exact middle lines are needed] ...\n\n%s",
		string(runes[:half]),
		omitted,
		string(runes[len(runes)-half:]),
	)
}

func errBlock(callID, msg string) session.ContentBlock {
	return session.ContentBlock{
		Type:       "tool_result",
		ToolCallID: callID,
		Content:    msg,
		IsError:    true,
	}
}

func hashToolCall(tc llm.ToolCall) string {
	h := sha256.New()
	h.Write([]byte(tc.Name))
	h.Write([]byte{0})
	h.Write(tc.Arguments)
	return hex.EncodeToString(h.Sum(nil))
}
