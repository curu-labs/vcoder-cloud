package main

import (
	"context"
	"flag"
	"log"
	"os"
	"os/signal"
	"strings"
	"syscall"

	"github.com/curu-labs/vcoder-cloud/internal/clibridge"
)

func envOr(fallback string, keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return fallback
}

func main() {
	// Subcommand invoked by headless `vcoder` CLI via `--mcp-config` to expose
	// `mcp__vcoder_cloud__swe_propose_pr` over stdio without leaking Git tokens.
	if len(os.Args) > 1 && os.Args[1] == "mcp-pr" {
		fs := flag.NewFlagSet("mcp-pr", flag.ExitOnError)
		ipcURL := fs.String("ipc-url", "", "Localhost IPC URL of parent vcoder-agentd")
		ipcToken := fs.String("ipc-token", "", "Per-process bearer token for parent vcoder-agentd IPC")
		taskID := fs.String("task-id", "", "Active vcoder-cloud task ID")
		sessionID := fs.String("session-id", "", "Active vcoder-cloud session ID")
		_ = fs.Parse(os.Args[2:])
		if err := clibridge.RunStdioMCPProposePR(context.Background(), os.Stdin, os.Stdout, *ipcURL, *ipcToken, *taskID, *sessionID); err != nil {
			log.Fatalf("[vcoder-agentd mcp-pr] %v", err)
		}
		return
	}

	wsURL := flag.String("ws-url", envOr("", "VCODER_CLOUD_WS_URL", "VCODER_CONTROL_WS"), "vcoder-cloudd outbound WebSocket URL")
	token := flag.String("token", envOr("", "VCODER_RUNNER_TOKEN", "VCODER_DEVICE_TOKEN"), "Signed runner JWT token")
	runnerID := flag.String("runner-id", envOr("", "VCODER_RUNNER_ID"), "Unique Coder workspace runner ID (coder:<owner>:<workspace>)")
	workspaceRoot := flag.String("workspace", envOr("", "VCODER_WORKSPACE_ROOT", "HOME"), "Confined Coder workspace root ($HOME)")
	cliBin := flag.String("cli-bin", envOr("vcoder", "VCODER_CLI_BIN"), "Preinstalled headless vcoder CLI binary path")
	flag.Parse()

	agent, err := clibridge.NewAgent(clibridge.AgentConfig{
		ControlWSURL:  *wsURL,
		RunnerToken:   *token,
		RunnerID:      *runnerID,
		WorkspaceRoot: *workspaceRoot,
		CLIBin:        *cliBin,
	})
	if err != nil {
		log.Fatalf("[vcoder-agentd] init failed: %v", err)
	}

	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	log.Printf("[vcoder-agentd] starting runner_id=%s workspace=%s cli=%s control_ws=%s", *runnerID, *workspaceRoot, *cliBin, *wsURL)
	if err := agent.Run(ctx); err != nil && ctx.Err() == nil {
		log.Fatalf("[vcoder-agentd] exited: %v", err)
	}
}
