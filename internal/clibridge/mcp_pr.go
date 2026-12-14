package clibridge

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"
)

// RunStdioMCPProposePR serves a minimal, zero-dependency MCP JSON-RPC 2.0 server
// over stdio exposing a single `swe_propose_pr` tool to headless `vcoder` CLI.
// When called (after `can_use_tool` approval), it forwards the PR metadata over
// authenticated localhost IPC to parent `vcoder-agentd`, which collects worktree
// blobs and invokes `vcoder-cloudd`'s zero-secret GitForge publisher.
func RunStdioMCPProposePR(ctx context.Context, r io.Reader, w io.Writer, ipcURL, ipcToken, taskID, sessionID string) error {
	scanner := bufio.NewScanner(r)
	scanner.Buffer(make([]byte, 64*1024), 4<<20)
	client := &http.Client{Timeout: 90 * time.Second}

	writeResp := func(v any) error {
		b, err := json.Marshal(v)
		if err != nil {
			return err
		}
		_, err = fmt.Fprintf(w, "%s\n", b)
		return err
	}

	for scanner.Scan() {
		select {
		case <-ctx.Done():
			return ctx.Err()
		default:
		}
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      any             `json:"id,omitempty"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params,omitempty"`
		}
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		// Notifications have no ID and must not receive a response.
		if req.ID == nil && strings.HasPrefix(req.Method, "notifications/") {
			continue
		}

		switch req.Method {
		case "initialize":
			_ = writeResp(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"protocolVersion": "2024-11-05",
					"capabilities": map[string]any{
						"tools": map[string]any{},
					},
					"serverInfo": map[string]any{
						"name":    "vcoder_cloud",
						"version": "0.4.0",
					},
				},
			})

		case "ping":
			_ = writeResp(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result":  map[string]any{},
			})

		case "tools/list":
			_ = writeResp(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"tools": []map[string]any{
						{
							"name":        "swe_propose_pr",
							"description": "Submit the current isolated Git worktree changes for human PR review and zero-secret Pull Request creation on vcoder-cloud (never push with git directly).",
							"inputSchema": map[string]any{
								"type":     "object",
								"required": []string{"title"},
								"properties": map[string]any{
									"repo":           map[string]any{"type": "string", "description": "owner/repo override (optional)"},
									"base_branch":    map[string]any{"type": "string", "description": "target base branch (optional)"},
									"branch_name":    map[string]any{"type": "string", "description": "swe/* branch name override (optional)"},
									"commit_message": map[string]any{"type": "string", "description": "commit message (defaults to title)"},
									"title":          map[string]any{"type": "string", "description": "Pull Request title"},
									"body":           map[string]any{"type": "string", "description": "Pull Request markdown description"},
								},
								"additionalProperties": false,
							},
						},
					},
				},
			})

		case "tools/call":
			var call struct {
				Name      string          `json:"name"`
				Arguments json.RawMessage `json:"arguments"`
			}
			if err := json.Unmarshal(req.Params, &call); err != nil || call.Name != "swe_propose_pr" {
				_ = writeResp(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": map[string]any{
						"isError": true,
						"content": []map[string]any{{"type": "text", "text": fmt.Sprintf("unknown tool %q", call.Name)}},
					},
				})
				continue
			}

			var args struct {
				Repo          string `json:"repo"`
				BaseBranch    string `json:"base_branch"`
				BranchName    string `json:"branch_name"`
				CommitMessage string `json:"commit_message"`
				Title         string `json:"title"`
				Body          string `json:"body"`
			}
			if err := json.Unmarshal(call.Arguments, &args); err != nil || strings.TrimSpace(args.Title) == "" {
				_ = writeResp(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"result": map[string]any{
						"isError": true,
						"content": []map[string]any{{"type": "text", "text": "invalid swe_propose_pr arguments: title is required"}},
					},
				})
				continue
			}

			payload, _ := json.Marshal(PublishPRRequest{
				TaskID:        taskID,
				SessionID:     sessionID,
				Repo:          args.Repo,
				BaseBranch:    args.BaseBranch,
				BranchName:    args.BranchName,
				CommitMessage: args.CommitMessage,
				Title:         args.Title,
				Body:          args.Body,
			})
			httpReq, err := http.NewRequestWithContext(ctx, http.MethodPost, ipcURL, bytes.NewReader(payload))
			if err != nil {
				_ = writeResp(mcpToolErr(req.ID, err.Error()))
				continue
			}
			httpReq.Header.Set("Content-Type", "application/json")
			httpReq.Header.Set("Authorization", "Bearer "+ipcToken)
			httpResp, err := client.Do(httpReq)
			if err != nil {
				_ = writeResp(mcpToolErr(req.ID, "failed to reach vcoder-agentd PR IPC: "+err.Error()))
				continue
			}
			respBody, _ := io.ReadAll(io.LimitReader(httpResp.Body, 1<<20))
			_ = httpResp.Body.Close()
			if httpResp.StatusCode < 200 || httpResp.StatusCode >= 300 {
				_ = writeResp(mcpToolErr(req.ID, strings.TrimSpace(string(respBody))))
				continue
			}
			_ = writeResp(map[string]any{
				"jsonrpc": "2.0",
				"id":      req.ID,
				"result": map[string]any{
					"content": []map[string]any{{"type": "text", "text": strings.TrimSpace(string(respBody))}},
				},
			})

		default:
			if req.ID != nil {
				_ = writeResp(map[string]any{
					"jsonrpc": "2.0",
					"id":      req.ID,
					"error":   map[string]any{"code": -32601, "message": "method not found: " + req.Method},
				})
			}
		}
	}
	return scanner.Err()
}

func mcpToolErr(id any, msg string) map[string]any {
	return map[string]any{
		"jsonrpc": "2.0",
		"id":      id,
		"result": map[string]any{
			"isError": true,
			"content": []map[string]any{{"type": "text", "text": msg}},
		},
	}
}
