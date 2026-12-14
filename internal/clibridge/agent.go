package clibridge

import (
	"bufio"
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/google/uuid"
	"github.com/gorilla/websocket"
)

// AgentConfig configures the container-side `vcoder-agentd` bridge daemon.
type AgentConfig struct {
	ControlWSURL  string
	RunnerToken   string
	RunnerID      string
	WorkspaceRoot string
	CLIBin        string // defaults to "vcoder"
	SelfBin       string // defaults to os.Executable() for stdio MCP `mcp-pr` subcommand
	SelfMCPArgs   []string
	CLIVersion    string
	ExtraEnv      []string
	Dialer        *websocket.Dialer
}

type pendingGateEntry struct {
	requestID string
	toolName  string
	origInput json.RawMessage
}

type runningCLITask struct {
	taskID       string
	sessionID    string
	worktreePath string
	cmd          *exec.Cmd
	stdin        io.WriteCloser
	stdinMu      sync.Mutex
	cancel       context.CancelFunc
	done         chan struct{}

	gateMu   sync.Mutex
	gates    map[string]pendingGateEntry
	reported atomic.Bool
}

func (rt *runningCLITask) writeStdinLine(line []byte) error {
	rt.stdinMu.Lock()
	defer rt.stdinMu.Unlock()
	if rt.stdin == nil {
		return errors.New("cli stdin closed")
	}
	_, err := rt.stdin.Write(append(line, '\n'))
	return err
}

// Agent runs inside a persistent Coder Workspace container, maintaining an
// outbound WSS connection to `vcoder-cloudd` and managing headless `vcoder` CLI
// subprocesses inside isolated Git worktrees.
type Agent struct {
	cfg AgentConfig

	ipcLn    net.Listener
	ipcSrv   *http.Server
	ipcURL   string
	ipcToken string

	wsMu      sync.Mutex
	ws        *websocket.Conn
	writeMu   sync.Mutex
	pendingMu sync.Mutex
	pending   map[string]chan WireFrame

	tasksMu sync.Mutex
	tasks   map[string]*runningCLITask // keyed by taskID
}

// NewAgent initializes a container-side Agent daemon.
func NewAgent(cfg AgentConfig) (*Agent, error) {
	if strings.TrimSpace(cfg.ControlWSURL) == "" {
		return nil, errors.New("ControlWSURL is required")
	}
	if strings.TrimSpace(cfg.RunnerID) == "" {
		return nil, errors.New("RunnerID is required")
	}
	if strings.TrimSpace(cfg.WorkspaceRoot) == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			return nil, fmt.Errorf("resolve home dir: %w", err)
		}
		cfg.WorkspaceRoot = home
	}
	absRoot, err := filepath.Abs(cfg.WorkspaceRoot)
	if err != nil {
		return nil, err
	}
	if eval, err := filepath.EvalSymlinks(absRoot); err == nil {
		absRoot = eval
	}
	cfg.WorkspaceRoot = absRoot
	if strings.TrimSpace(cfg.CLIBin) == "" {
		cfg.CLIBin = "vcoder"
	}
	if strings.TrimSpace(cfg.SelfBin) == "" {
		if exe, err := os.Executable(); err == nil {
			cfg.SelfBin = exe
		}
	}
	if strings.TrimSpace(cfg.CLIVersion) == "" {
		cfg.CLIVersion = detectCLIVersion(cfg.CLIBin)
	}
	if cfg.Dialer == nil {
		cfg.Dialer = websocket.DefaultDialer
	}

	tokBytes := make([]byte, 24)
	if _, err := rand.Read(tokBytes); err != nil {
		return nil, err
	}
	return &Agent{
		cfg:      cfg,
		ipcToken: hex.EncodeToString(tokBytes),
		pending:  make(map[string]chan WireFrame),
		tasks:    make(map[string]*runningCLITask),
	}, nil
}

func detectCLIVersion(cliBin string) string {
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	out, err := exec.CommandContext(ctx, cliBin, "--version").Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

func (a *Agent) startIPC() error {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return err
	}
	a.ipcLn = ln
	a.ipcURL = fmt.Sprintf("http://%s/publish-pr", ln.Addr().String())
	mux := http.NewServeMux()
	mux.HandleFunc("POST /publish-pr", a.handleIPCPublishPR)
	a.ipcSrv = &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() {
		_ = a.ipcSrv.Serve(ln)
	}()
	return nil
}

func (a *Agent) stopIPC() {
	if a.ipcSrv != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
		_ = a.ipcSrv.Shutdown(ctx)
		cancel()
	}
}

func (a *Agent) handleIPCPublishPR(w http.ResponseWriter, r *http.Request) {
	got := strings.TrimSpace(strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer "))
	if len(got) != len(a.ipcToken) || subtle.ConstantTimeCompare([]byte(got), []byte(a.ipcToken)) != 1 {
		http.Error(w, "unauthorized", http.StatusUnauthorized)
		return
	}
	var req PublishPRRequest
	if err := json.NewDecoder(io.LimitReader(r.Body, 1<<20)).Decode(&req); err != nil {
		http.Error(w, "invalid json: "+err.Error(), http.StatusBadRequest)
		return
	}
	a.tasksMu.Lock()
	rt := a.tasks[req.TaskID]
	a.tasksMu.Unlock()
	if rt == nil {
		http.Error(w, "task is not active on this agent", http.StatusNotFound)
		return
	}
	changes, err := CollectWorktreeChanges(r.Context(), a.cfg.WorkspaceRoot, WorktreeCollectParams{
		WorktreePath: rt.worktreePath,
		IncludeBlobs: true,
	})
	if err != nil {
		http.Error(w, "collect worktree changes failed: "+err.Error(), http.StatusBadRequest)
		return
	}
	req.Files = changes.Files

	raw, err := a.callControlPlane(r.Context(), "task.publish_pr", req)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

// Run connects to vcoder-cloudd and auto-reconnects with exponential backoff
// until ctx is cancelled.
func (a *Agent) Run(ctx context.Context) error {
	if err := a.startIPC(); err != nil {
		return fmt.Errorf("start local MCP PR IPC: %w", err)
	}
	defer a.stopIPC()
	defer a.stopAllTasks()

	backoff := time.Second
	for {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		err := a.connectAndServeOnce(ctx)
		if ctx.Err() != nil {
			return ctx.Err()
		}
		log.Printf("[vcoder-agentd] disconnected (%v); reconnecting in %s", err, backoff)
		timer := time.NewTimer(backoff)
		select {
		case <-ctx.Done():
			timer.Stop()
			return ctx.Err()
		case <-timer.C:
		}
		backoff *= 2
		if backoff > 30*time.Second {
			backoff = 30 * time.Second
		}
	}
}

// RunOnce connects once and serves until the connection drops or ctx cancels
// (convenient for integration tests).
func (a *Agent) RunOnce(ctx context.Context) error {
	if err := a.startIPC(); err != nil {
		return fmt.Errorf("start local MCP PR IPC: %w", err)
	}
	defer a.stopIPC()
	defer a.stopAllTasks()
	return a.connectAndServeOnce(ctx)
}

func (a *Agent) connectAndServeOnce(ctx context.Context) error {
	hdr := http.Header{}
	if strings.TrimSpace(a.cfg.RunnerToken) != "" {
		hdr.Set("Authorization", "Bearer "+strings.TrimSpace(a.cfg.RunnerToken))
	}
	ws, _, err := a.cfg.Dialer.DialContext(ctx, a.cfg.ControlWSURL, hdr)
	if err != nil {
		return err
	}
	ws.SetReadLimit(16 << 20)

	a.wsMu.Lock()
	a.ws = ws
	a.wsMu.Unlock()

	defer func() {
		a.wsMu.Lock()
		if a.ws == ws {
			a.ws = nil
		}
		a.wsMu.Unlock()
		_ = ws.Close()
		a.failAllPending()
	}()

	stopClose := context.AfterFunc(ctx, func() { _ = ws.Close() })
	defer stopClose()

	// Send agent.register handshake.
	host, _ := os.Hostname()
	regParams, _ := json.Marshal(AgentRegisterParams{
		RunnerID:      a.cfg.RunnerID,
		WorkspaceRoot: a.cfg.WorkspaceRoot,
		CLIVersion:    a.cfg.CLIVersion,
		Hostname:      host,
	})
	if err := a.sendFrame(WireFrame{ID: "reg_1", Method: "agent.register", Params: regParams}); err != nil {
		return fmt.Errorf("send agent.register: %w", err)
	}
	var regResp WireFrame
	if err := ws.ReadJSON(&regResp); err != nil {
		return fmt.Errorf("read agent.register response: %w", err)
	}
	if regResp.Error != nil {
		return fmt.Errorf("agent.register rejected: %s", regResp.Error.Message)
	}
	var regResult AgentRegisterResult
	_ = json.Unmarshal(regResp.Result, &regResult)
	hbInterval := time.Duration(regResult.HeartbeatIntervalMs) * time.Millisecond
	if hbInterval < 5*time.Second {
		hbInterval = 15 * time.Second
	}

	hbDone := make(chan struct{})
	defer close(hbDone)
	go func() {
		t := time.NewTicker(hbInterval)
		defer t.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case <-hbDone:
				return
			case <-t.C:
				a.tasksMu.Lock()
				active := len(a.tasks)
				a.tasksMu.Unlock()
				p, _ := json.Marshal(AgentHeartbeatParams{RunnerID: a.cfg.RunnerID, ActiveTasks: active})
				_ = a.sendFrame(WireFrame{Method: "agent.heartbeat", Params: p})
			}
		}
	}()

	for {
		var frame WireFrame
		if err := ws.ReadJSON(&frame); err != nil {
			return err
		}
		if frame.Method == "" && frame.ID != "" {
			a.pendingMu.Lock()
			ch, ok := a.pending[frame.ID]
			if ok {
				delete(a.pending, frame.ID)
			}
			a.pendingMu.Unlock()
			if ok {
				ch <- frame
			}
			continue
		}
		go a.handleControlRequest(ctx, frame)
	}
}

func (a *Agent) sendFrame(frame WireFrame) error {
	frame.JSONRPC = "2.0"
	a.wsMu.Lock()
	ws := a.ws
	a.wsMu.Unlock()
	if ws == nil {
		return errors.New("not connected to control plane")
	}
	a.writeMu.Lock()
	defer a.writeMu.Unlock()
	_ = ws.SetWriteDeadline(time.Now().Add(15 * time.Second))
	return ws.WriteJSON(frame)
}

func (a *Agent) notify(method string, payload any) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return
	}
	_ = a.sendFrame(WireFrame{Method: method, Params: raw})
}

func (a *Agent) callControlPlane(ctx context.Context, method string, params any) (json.RawMessage, error) {
	rawParams, err := json.Marshal(params)
	if err != nil {
		return nil, err
	}
	id := "ag_" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")
	ch := make(chan WireFrame, 1)
	a.pendingMu.Lock()
	a.pending[id] = ch
	a.pendingMu.Unlock()

	if err := a.sendFrame(WireFrame{ID: id, Method: method, Params: rawParams}); err != nil {
		a.pendingMu.Lock()
		delete(a.pending, id)
		a.pendingMu.Unlock()
		return nil, err
	}
	select {
	case <-ctx.Done():
		a.pendingMu.Lock()
		delete(a.pending, id)
		a.pendingMu.Unlock()
		return nil, ctx.Err()
	case resp, ok := <-ch:
		if !ok {
			return nil, errors.New("control plane connection closed")
		}
		if resp.Error != nil {
			return nil, resp.Error
		}
		return resp.Result, nil
	}
}

func (a *Agent) failAllPending() {
	a.pendingMu.Lock()
	for id, ch := range a.pending {
		delete(a.pending, id)
		close(ch)
	}
	a.pendingMu.Unlock()
}

func (a *Agent) replyResult(id string, v any) {
	if id == "" {
		return
	}
	raw, _ := json.Marshal(v)
	_ = a.sendFrame(WireFrame{ID: id, Result: raw})
}

func (a *Agent) replyError(id string, code int, msg string) {
	if id == "" {
		return
	}
	_ = a.sendFrame(WireFrame{ID: id, Error: &WireError{Code: code, Message: msg}})
}

func (a *Agent) handleControlRequest(ctx context.Context, frame WireFrame) {
	switch frame.Method {
	case "worktree.prepare":
		var p WorktreePrepareParams
		if err := json.Unmarshal(frame.Params, &p); err != nil {
			a.replyError(frame.ID, -32602, err.Error())
			return
		}
		res, err := PrepareIsolatedWorktree(ctx, a.cfg.WorkspaceRoot, p)
		if err != nil {
			a.replyError(frame.ID, -32000, err.Error())
			return
		}
		a.replyResult(frame.ID, res)

	case "worktree.collect_changes":
		var p WorktreeCollectParams
		if err := json.Unmarshal(frame.Params, &p); err != nil {
			a.replyError(frame.ID, -32602, err.Error())
			return
		}
		res, err := CollectWorktreeChanges(ctx, a.cfg.WorkspaceRoot, p)
		if err != nil {
			a.replyError(frame.ID, -32000, err.Error())
			return
		}
		a.replyResult(frame.ID, res)

	case "worktree.cleanup":
		var p WorktreeCleanupParams
		if err := json.Unmarshal(frame.Params, &p); err != nil {
			a.replyError(frame.ID, -32602, err.Error())
			return
		}
		if err := CleanupIsolatedWorktree(ctx, a.cfg.WorkspaceRoot, p); err != nil {
			a.replyError(frame.ID, -32000, err.Error())
			return
		}
		a.replyResult(frame.ID, map[string]bool{"ok": true})

	case "task.start":
		var p TaskStartParams
		if err := json.Unmarshal(frame.Params, &p); err != nil {
			a.replyError(frame.ID, -32602, err.Error())
			return
		}
		res, err := a.startCLITask(ctx, p)
		if err != nil {
			a.replyError(frame.ID, -32000, err.Error())
			return
		}
		a.replyResult(frame.ID, res)

	case "task.steer":
		var p TaskSteerParams
		if err := json.Unmarshal(frame.Params, &p); err != nil {
			a.replyError(frame.ID, -32602, err.Error())
			return
		}
		delivered := a.steerCLITask(p)
		a.replyResult(frame.ID, TaskSteerResult{Delivered: delivered})

	case "task.resolve_gate":
		var p TaskResolveGateParams
		if err := json.Unmarshal(frame.Params, &p); err != nil {
			a.replyError(frame.ID, -32602, err.Error())
			return
		}
		delivered := a.resolveCLIGate(p)
		a.replyResult(frame.ID, TaskResolveGateResult{Delivered: delivered})

	case "task.cancel":
		var p TaskCancelParams
		if err := json.Unmarshal(frame.Params, &p); err != nil {
			a.replyError(frame.ID, -32602, err.Error())
			return
		}
		cancelled := a.cancelCLITask(p.TaskID)
		a.replyResult(frame.ID, TaskCancelResult{Cancelled: cancelled})

	default:
		a.replyError(frame.ID, -32601, "unsupported method: "+frame.Method)
	}
}

var strippedSecretEnvKeys = map[string]bool{
	"VOYAH_API_KEY":        true,
	"VOYAH_AUTH_TOKEN":     true,
	"VOYAH_BASE_URL":       true,
	"ANTHROPIC_API_KEY":    true,
	"ANTHROPIC_AUTH_TOKEN": true,
	"ANTHROPIC_BASE_URL":   true,
	"OPENAI_API_KEY":       true,
	"OPENAI_BASE_URL":      true,
	"GITHUB_TOKEN":         true,
	"GH_TOKEN":             true,
	"GITLAB_TOKEN":         true,
	"FORGE_TOKEN":          true,
	"VCODER_RUNNER_TOKEN":  true,
}

func buildSandboxedCLIEnv(baseEnv []string, homeDir, proxyURL, proxyToken string, extra []string) []string {
	out := make([]string, 0, len(baseEnv)+len(extra)+8)
	for _, kv := range baseEnv {
		if eq := strings.IndexByte(kv, '='); eq > 0 {
			k := kv[:eq]
			if strippedSecretEnvKeys[k] || k == "HOME" {
				continue
			}
		}
		out = append(out, kv)
	}
	out = append(out,
		"HOME="+homeDir,
		"VOYAH_BASE_URL="+proxyURL,
		"VOYAH_API_KEY="+proxyToken,
		"ANTHROPIC_BASE_URL="+proxyURL,
		"ANTHROPIC_API_KEY="+proxyToken,
		"CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC=1",
		"DISABLE_TELEMETRY=1",
		"GIT_TERMINAL_PROMPT=0",
	)
	out = append(out, extra...)
	return out
}

func (a *Agent) startCLITask(parentCtx context.Context, p TaskStartParams) (TaskStartResult, error) {
	if strings.TrimSpace(p.TaskID) == "" || strings.TrimSpace(p.SessionID) == "" {
		return TaskStartResult{}, errors.New("task_id and session_id are required")
	}
	wtDir, err := resolveConfinedPath(a.cfg.WorkspaceRoot, p.WorktreePath)
	if err != nil {
		return TaskStartResult{}, err
	}

	// Cancel any stale process for the same task before launching a fresh or resumed one.
	a.cancelCLITask(p.TaskID)

	args := []string{
		"-p",
		"--permission-prompt-tool", "stdio",
		"--input-format", "stream-json",
		"--output-format", "stream-json",
		"--verbose",
		"--include-partial-messages",
		"--disallowed-tools", "EnterWorktree,ExitWorktree,Bash(git push:*)",
	}
	if p.Resume {
		args = append(args, "--resume", p.SessionID)
	} else {
		args = append(args, "--session-id", p.SessionID)
	}
	if m := strings.TrimSpace(p.Model); m != "" {
		args = append(args, "--model", m)
	}
	if len(p.AllowedTools) > 0 {
		args = append(args, "--allowed-tools", strings.Join(p.AllowedTools, ","))
	}
	sysAdd := strings.TrimSpace(p.SystemPromptAdd)
	if p.EnableProposePR {
		prHint := "You are operating inside an isolated Git worktree managed by vcoder-cloud. Never run git push directly. When changes are verified and ready for review, call mcp__vcoder_cloud__swe_propose_pr to submit a single-card PR Diff approval to the user."
		if sysAdd != "" {
			sysAdd = sysAdd + "\n\n" + prHint
		} else {
			sysAdd = prHint
		}
		if a.cfg.SelfBin != "" && a.ipcURL != "" {
			mcpArgs := append([]string(nil), a.cfg.SelfMCPArgs...)
			if len(mcpArgs) == 0 {
				mcpArgs = []string{"mcp-pr"}
			}
			mcpArgs = append(mcpArgs,
				"--ipc-url", a.ipcURL,
				"--ipc-token", a.ipcToken,
				"--task-id", p.TaskID,
				"--session-id", p.SessionID,
			)
			mcpCfg, _ := json.Marshal(map[string]any{
				"mcpServers": map[string]any{
					"vcoder_cloud": map[string]any{
						"command": a.cfg.SelfBin,
						"args":    mcpArgs,
					},
				},
			})
			args = append(args, "--mcp-config", string(mcpCfg), "--strict-mcp-config")
		}
	}
	if sysAdd != "" {
		args = append(args, "--append-system-prompt", sysAdd)
	}

	taskCtx, cancel := context.WithCancel(parentCtx)
	cmd := exec.CommandContext(taskCtx, a.cfg.CLIBin, args...)
	cmd.Dir = wtDir
	cmd.Env = buildSandboxedCLIEnv(os.Environ(), a.cfg.WorkspaceRoot, p.LLMProxyURL, p.LLMProxyToken, a.cfg.ExtraEnv)

	stdin, err := cmd.StdinPipe()
	if err != nil {
		cancel()
		return TaskStartResult{}, err
	}
	stdout, err := cmd.StdoutPipe()
	if err != nil {
		cancel()
		return TaskStartResult{}, err
	}
	stderr, err := cmd.StderrPipe()
	if err != nil {
		cancel()
		return TaskStartResult{}, err
	}

	if err := cmd.Start(); err != nil {
		cancel()
		return TaskStartResult{}, fmt.Errorf("launch %s: %w", a.cfg.CLIBin, err)
	}

	rt := &runningCLITask{
		taskID:       p.TaskID,
		sessionID:    p.SessionID,
		worktreePath: wtDir,
		cmd:          cmd,
		stdin:        stdin,
		cancel:       cancel,
		done:         make(chan struct{}),
		gates:        make(map[string]pendingGateEntry),
	}

	a.tasksMu.Lock()
	a.tasks[p.TaskID] = rt
	a.tasksMu.Unlock()

	if strings.TrimSpace(p.Prompt) != "" {
		userLine, _ := BuildCLIUserMessage(p.Prompt)
		if err := rt.writeStdinLine(userLine); err != nil {
			a.cancelCLITask(p.TaskID)
			return TaskStartResult{}, fmt.Errorf("write initial prompt: %w", err)
		}
	}

	go a.pumpCLIProcess(taskCtx, rt, stdout, stderr)

	pid := 0
	if cmd.Process != nil {
		pid = cmd.Process.Pid
	}
	return TaskStartResult{Started: true, PID: pid}, nil
}

func (a *Agent) pumpCLIProcess(ctx context.Context, rt *runningCLITask, stdout, stderr io.Reader) {
	defer close(rt.done)
	defer func() {
		a.tasksMu.Lock()
		if a.tasks[rt.taskID] == rt {
			delete(a.tasks, rt.taskID)
		}
		a.tasksMu.Unlock()
		rt.cancel()
	}()

	var stderrBuf bytes.Buffer
	stderrDone := make(chan struct{})
	go func() {
		defer close(stderrDone)
		_, _ = io.Copy(&stderrBuf, io.LimitReader(stderr, 16*1024))
	}()

	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 64*1024), 8<<20)

	for scanner.Scan() {
		parsed, ok := ParseCLIStreamLine(rt.taskID, rt.sessionID, scanner.Bytes())
		if !ok {
			continue
		}
		for _, evt := range parsed.Events {
			a.notify("task.event", evt)
		}
		if parsed.ControlRequest != nil && parsed.ControlRequest.Subtype == "can_use_tool" {
			a.handleCLICanUseTool(ctx, rt, parsed.ControlRequest)
		}
		if parsed.IsResult {
			rt.reported.Store(true)
			if parsed.IsError {
				msg := parsed.ResultText
				if msg == "" {
					msg = "headless vcoder exited with error"
				}
				a.notify("task.failed", TaskFailedNotification{
					TaskID:    rt.taskID,
					SessionID: rt.sessionID,
					Error:     msg,
				})
			} else {
				a.notify("task.completed", TaskCompletedNotification{
					TaskID:       rt.taskID,
					SessionID:    rt.sessionID,
					Summary:      parsed.ResultText,
					InputTokens:  parsed.InputTokens,
					OutputTokens: parsed.OutputTokens,
					NumTurns:     parsed.NumTurns,
				})
			}
			// Close stdin cleanly so `-p --input-format stream-json` exits promptly.
			rt.stdinMu.Lock()
			if rt.stdin != nil {
				_ = rt.stdin.Close()
				rt.stdin = nil
			}
			rt.stdinMu.Unlock()
		}
	}

	waitErr := rt.cmd.Wait()
	<-stderrDone

	if !rt.reported.Load() && ctx.Err() == nil {
		msg := strings.TrimSpace(stderrBuf.String())
		if msg == "" && waitErr != nil {
			msg = waitErr.Error()
		}
		if msg == "" {
			msg = "vcoder process exited unexpectedly without result"
		}
		a.notify("task.failed", TaskFailedNotification{
			TaskID:    rt.taskID,
			SessionID: rt.sessionID,
			Error:     msg,
		})
	}
}

func (a *Agent) handleCLICanUseTool(ctx context.Context, rt *runningCLITask, cr *CLIControlRequest) {
	gateID := cr.RequestID
	if gateID == "" {
		gateID = "gate_" + strings.ReplaceAll(uuid.NewString()[:12], "-", "")
	}
	rt.gateMu.Lock()
	rt.gates[gateID] = pendingGateEntry{
		requestID: cr.RequestID,
		toolName:  cr.ToolName,
		origInput: cr.Input,
	}
	rt.gateMu.Unlock()

	gateKind := "approval"
	reason := fmt.Sprintf("Approve %s tool execution", cr.ToolName)
	var outboundPreview json.RawMessage

	switch cr.ToolName {
	case "AskUserQuestion":
		gateKind = "question"
		reason = "VCoder is asking a clarifying question"
	case ToolMCPProposePR, "swe_propose_pr":
		gateKind = "approval"
		var in struct {
			Repo          string `json:"repo"`
			BaseBranch    string `json:"base_branch"`
			BranchName    string `json:"branch_name"`
			CommitMessage string `json:"commit_message"`
			Title         string `json:"title"`
			Body          string `json:"body"`
		}
		_ = json.Unmarshal(cr.Input, &in)
		summary, err := CollectWorktreeChanges(ctx, a.cfg.WorkspaceRoot, WorktreeCollectParams{
			WorktreePath: rt.worktreePath,
			IncludeBlobs: false,
		})
		if err == nil {
			reason = fmt.Sprintf("Approve creating PR %q (%d changed files)", in.Title, len(summary.ChangedFiles))
			if len(summary.SensitiveFiles) > 0 {
				reason += fmt.Sprintf(" [sensitive paths: %s]", strings.Join(summary.SensitiveFiles, ", "))
			}
			previewObj := map[string]any{
				"kind":            "swe_propose_pr",
				"repo":            in.Repo,
				"base_branch":     in.BaseBranch,
				"branch_name":     in.BranchName,
				"commit_message":  in.CommitMessage,
				"title":           in.Title,
				"body":            in.Body,
				"changed_files":   summary.ChangedFiles,
				"deleted_files":   summary.DeletedFiles,
				"sensitive_files": summary.SensitiveFiles,
				"diff_preview":    summary.DiffPreview,
			}
			outboundPreview, _ = json.Marshal(previewObj)
		} else {
			reason = fmt.Sprintf("Approve creating PR %q (diff preview unavailable: %v)", in.Title, err)
		}
	}

	a.notify("task.gate", TaskGateNotification{
		TaskID:          rt.taskID,
		SessionID:       rt.sessionID,
		GateID:          gateID,
		GateKind:        gateKind,
		ToolName:        cr.ToolName,
		Reason:          reason,
		Arguments:       cr.Input,
		OutboundPreview: outboundPreview,
	})
}

func (a *Agent) steerCLITask(p TaskSteerParams) bool {
	a.tasksMu.Lock()
	rt := a.tasks[p.TaskID]
	a.tasksMu.Unlock()
	if rt == nil {
		return false
	}
	if p.Interrupt {
		ctrl, _ := BuildCLIInterruptControl("int_" + strings.ReplaceAll(uuid.NewString()[:8], "-", ""))
		_ = rt.writeStdinLine(ctrl)
	}
	line, err := BuildCLIUserMessage(p.Prompt)
	if err != nil {
		return false
	}
	return rt.writeStdinLine(line) == nil
}

func (a *Agent) resolveCLIGate(p TaskResolveGateParams) bool {
	a.tasksMu.Lock()
	rt := a.tasks[p.TaskID]
	a.tasksMu.Unlock()
	if rt == nil {
		return false
	}
	rt.gateMu.Lock()
	entry, ok := rt.gates[p.GateID]
	if ok {
		delete(rt.gates, p.GateID)
	}
	rt.gateMu.Unlock()
	if !ok {
		return false
	}
	respLine, err := BuildCLIGateResponse(entry.requestID, entry.origInput, p)
	if err != nil {
		return false
	}
	return rt.writeStdinLine(respLine) == nil
}

func (a *Agent) cancelCLITask(taskID string) bool {
	a.tasksMu.Lock()
	rt := a.tasks[taskID]
	if rt != nil {
		delete(a.tasks, taskID)
	}
	a.tasksMu.Unlock()
	if rt == nil {
		return false
	}
	rt.reported.Store(true)
	rt.cancel()
	rt.stdinMu.Lock()
	if rt.stdin != nil {
		_ = rt.stdin.Close()
		rt.stdin = nil
	}
	rt.stdinMu.Unlock()
	if rt.cmd != nil && rt.cmd.Process != nil {
		_ = rt.cmd.Process.Kill()
	}
	select {
	case <-rt.done:
	case <-time.After(2 * time.Second):
	}
	return true
}

func (a *Agent) stopAllTasks() {
	a.tasksMu.Lock()
	ids := make([]string, 0, len(a.tasks))
	for id := range a.tasks {
		ids = append(ids, id)
	}
	a.tasksMu.Unlock()
	for _, id := range ids {
		a.cancelCLITask(id)
	}
}
