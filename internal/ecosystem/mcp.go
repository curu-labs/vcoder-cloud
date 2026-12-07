package ecosystem

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/llm"
)

// ── 1:1 Enterprise MCP Server Policy (`mcp/serverPolicy.ts` Parity) ──────────

type McpPolicyEntry struct {
	ServerName    string   `json:"serverName,omitempty"`
	ServerCommand []string `json:"serverCommand,omitempty"`
	ServerURL     string   `json:"serverUrl,omitempty"`
}

type McpServerPolicy struct {
	// Nil = unrestricted; non-nil empty slice = nothing allowed.
	Allowed     *[]McpPolicyEntry `json:"allowed,omitempty"`
	Denied      []McpPolicyEntry  `json:"denied,omitempty"`
	ManagedOnly bool              `json:"managedOnly,omitempty"`
}

type McpServerDescriptor struct {
	Name         string   `json:"name"`
	Command      string   `json:"command,omitempty"`
	Args         []string `json:"args,omitempty"`
	URL          string   `json:"url,omitempty"`
	Instructions string   `json:"instructions,omitempty"`
}

// EvaluateMcpPolicy enforces enterprise `denied` > `allowed` > `managedOnly` rules.
func EvaluateMcpPolicy(server McpServerDescriptor, policy McpServerPolicy, hasManagedLayer bool) (bool, string) {
	for _, d := range policy.Denied {
		if matchesMcpEntry(server, d) {
			return false, fmt.Sprintf("MCP server %q is blocked by enterprise denylist", server.Name)
		}
	}
	if policy.ManagedOnly && !hasManagedLayer {
		return false, fmt.Sprintf("MCP server %q blocked: allowManagedMcpServersOnly is enabled", server.Name)
	}
	if policy.Allowed != nil {
		allowed := *policy.Allowed
		if len(allowed) == 0 {
			return false, fmt.Sprintf("MCP server %q blocked: enterprise allowlist is empty", server.Name)
		}
		matched := false
		for _, a := range allowed {
			if matchesMcpEntry(server, a) {
				matched = true
				break
			}
		}
		if !matched {
			return false, fmt.Sprintf("MCP server %q is not in enterprise allowlist", server.Name)
		}
	}
	return true, ""
}

func matchesMcpEntry(srv McpServerDescriptor, entry McpPolicyEntry) bool {
	if entry.ServerName != "" && entry.ServerName == srv.Name {
		return true
	}
	if len(entry.ServerCommand) > 0 && srv.Command != "" {
		cmd := append([]string{srv.Command}, srv.Args...)
		if len(cmd) == len(entry.ServerCommand) {
			eq := true
			for i := range cmd {
				if cmd[i] != entry.ServerCommand[i] {
					eq = false
					break
				}
			}
			if eq {
				return true
			}
		}
	}
	if entry.ServerURL != "" && srv.URL != "" {
		escaped := regexp.QuoteMeta(entry.ServerURL)
		pattern := "^" + strings.ReplaceAll(escaped, `\*`, ".*") + "$"
		if rx, err := regexp.Compile(pattern); err == nil && rx.MatchString(srv.URL) {
			return true
		}
	}
	return false
}

// ── Cloud HTTP JSON-RPC MCP Bridge (`mcp__<server>__<tool>`) ─────────────────

type registeredMcpServer struct {
	desc  McpServerDescriptor
	tools []llm.ToolSpec
}

type McpManager struct {
	mu         sync.RWMutex
	policy     McpServerPolicy
	managed    bool
	servers    map[string]*registeredMcpServer
	httpClient *http.Client
}

func NewMcpManager(policy McpServerPolicy, hasManagedLayer bool, client *http.Client) *McpManager {
	if client == nil {
		client = &http.Client{Timeout: 20 * time.Second}
	}
	return &McpManager{
		policy:     policy,
		managed:    hasManagedLayer,
		servers:    make(map[string]*registeredMcpServer),
		httpClient: client,
	}
}

// RegisterHTTPServer checks enterprise policy, calls `tools/list` on the remote MCP endpoint,
// and exposes discovered tools under canonical `mcp__<server>__<tool>` names.
func (m *McpManager) RegisterHTTPServer(ctx context.Context, desc McpServerDescriptor) error {
	if ok, reason := EvaluateMcpPolicy(desc, m.policy, m.managed); !ok {
		return fmt.Errorf("mcp policy rejected: %s", reason)
	}
	var listRes struct {
		Instructions string `json:"instructions"`
		Tools        []struct {
			Name        string          `json:"name"`
			Description string          `json:"description"`
			InputSchema json.RawMessage `json:"inputSchema"`
		} `json:"tools"`
	}
	if err := m.callMcpRPC(ctx, desc.URL, "tools/list", map[string]any{}, &listRes); err != nil {
		return err
	}
	if listRes.Instructions != "" && desc.Instructions == "" {
		desc.Instructions = listRes.Instructions
	}

	var specs []llm.ToolSpec
	for _, t := range listRes.Tools {
		schema := t.InputSchema
		if len(schema) == 0 {
			schema = json.RawMessage(`{"type":"object","properties":{}}`)
		}
		specs = append(specs, llm.ToolSpec{
			Name:        fmt.Sprintf("mcp__%s__%s", desc.Name, t.Name),
			Description: fmt.Sprintf("[MCP:%s] %s", desc.Name, t.Description),
			InputSchema: schema,
		})
	}

	m.mu.Lock()
	m.servers[desc.Name] = &registeredMcpServer{desc: desc, tools: specs}
	m.mu.Unlock()
	return nil
}

func (m *McpManager) ToolSpecs() []llm.ToolSpec {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var out []llm.ToolSpec
	for _, srv := range m.servers {
		out = append(out, srv.tools...)
	}
	return out
}

func (m *McpManager) InstructionsSection() string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var blocks []string
	for _, srv := range m.servers {
		if strings.TrimSpace(srv.desc.Instructions) != "" {
			blocks = append(blocks, fmt.Sprintf("## %s\n%s", srv.desc.Name, strings.TrimSpace(srv.desc.Instructions)))
		}
	}
	if len(blocks) == 0 {
		return ""
	}
	return "# MCP Server Instructions\n\nThe following MCP servers have provided instructions for how to use their tools and resources:\n\n" + strings.Join(blocks, "\n\n")
}

// ParseMcpToolName splits `mcp__<server>__<tool>` into `(server, tool, true)`.
func ParseMcpToolName(fullName string) (string, string, bool) {
	if !strings.HasPrefix(fullName, "mcp__") {
		return "", "", false
	}
	rest := strings.TrimPrefix(fullName, "mcp__")
	idx := strings.Index(rest, "__")
	if idx <= 0 || idx+2 >= len(rest) {
		return "", "", false
	}
	return rest[:idx], rest[idx+2:], true
}

func (m *McpManager) CallTool(ctx context.Context, serverName, toolName string, arguments json.RawMessage) (string, bool, error) {
	m.mu.RLock()
	srv := m.servers[serverName]
	m.mu.RUnlock()
	if srv == nil {
		return "", true, fmt.Errorf("mcp server %q is not registered", serverName)
	}

	var rawArgs any = map[string]any{}
	if len(arguments) > 0 {
		_ = json.Unmarshal(arguments, &rawArgs)
	}
	var callRes struct {
		IsError bool `json:"isError"`
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
	}
	if err := m.callMcpRPC(ctx, srv.desc.URL, "tools/call", map[string]any{
		"name":      toolName,
		"arguments": rawArgs,
	}, &callRes); err != nil {
		return "", true, err
	}
	var texts []string
	for _, c := range callRes.Content {
		if c.Text != "" {
			texts = append(texts, c.Text)
		}
	}
	return strings.Join(texts, "\n"), callRes.IsError, nil
}

func (m *McpManager) callMcpRPC(ctx context.Context, endpoint, method string, params any, out any) error {
	bodyBytes, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0",
		"id":      1,
		"method":  method,
		"params":  params,
	})
	if err != nil {
		return err
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodPost, endpoint, bytes.NewReader(bodyBytes))
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	resp, err := m.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	var rpcResp struct {
		Result json.RawMessage `json:"result"`
		Error  *struct {
			Code    int    `json:"code"`
			Message string `json:"message"`
		} `json:"error"`
	}
	if err := json.NewDecoder(resp.Body).Decode(&rpcResp); err != nil {
		return err
	}
	if rpcResp.Error != nil {
		return fmt.Errorf("mcp error (%d): %s", rpcResp.Error.Code, rpcResp.Error.Message)
	}
	if out != nil && len(rpcResp.Result) > 0 {
		return json.Unmarshal(rpcResp.Result, out)
	}
	return nil
}
