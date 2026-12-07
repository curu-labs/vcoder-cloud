package coder

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"strings"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
)

var (
	ErrCoderNotConfigured = errors.New("coder endpoint or session token is missing")
	ErrCoderUnauthorized  = errors.New("coder api returned 401/403 unauthorized")
	ErrWorkspaceNotFound  = errors.New("coder workspace not found")
)

type User struct {
	ID       string `json:"id"`
	Username string `json:"username"`
	Email    string `json:"email,omitempty"`
	Name     string `json:"name,omitempty"`
}

type WorkspaceSummary struct {
	ID               string `json:"id"`
	Name             string `json:"name"`
	OwnerName        string `json:"owner_name"`
	TemplateName     string `json:"template_name,omitempty"`
	TemplateDisplay  string `json:"template_display_name,omitempty"`
	Status           string `json:"status"` // running | stopped | starting | stopping | failed | pending
	AgentStatus      string `json:"agent_status,omitempty"`
	RunnerID         string `json:"runner_id"`
	RunnerOnline     bool   `json:"runner_online"`
	CoderWebIDEURL   string `json:"coder_web_ide_url"`
	VSCodeRemoteURI  string `json:"vscode_remote_uri"`
	LastUsedAt       string `json:"last_used_at,omitempty"`
}

type ClientConfig struct {
	TrustedBaseURL string
	AllowPrivate   bool
	HTTPClient     *http.Client
	PollInterval   time.Duration
	StartTimeout   time.Duration
}

// Client interacts with an existing Kubernetes Coder (`coder/coder`) cluster over `/api/v2`
// strictly using the user's personal Coder Session Token / OAuth token. It NEVER creates or
// destroys user workspaces—only inspects and wakes (`transition: "start"`) persistent workspaces.
type Client struct {
	trustedBaseURL string
	allowPrivate   bool
	customHC       *http.Client
	safeHC         *http.Client
	trustedHC      *http.Client
	pollInterval   time.Duration
	startTimeout   time.Duration
}

func NewClient(cfg ClientConfig) *Client {
	poll := cfg.PollInterval
	if poll <= 0 {
		poll = 1500 * time.Millisecond
	}
	timeout := cfg.StartTimeout
	if timeout <= 0 {
		timeout = 90 * time.Second
	}
	return &Client{
		trustedBaseURL: strings.TrimRight(strings.TrimSpace(cfg.TrustedBaseURL), "/"),
		allowPrivate:   cfg.AllowPrivate,
		customHC:       cfg.HTTPClient,
		safeHC:         ecosystem.NewSafeHTTPClient(20*time.Second, cfg.AllowPrivate),
		trustedHC:      &http.Client{Timeout: 20 * time.Second},
		pollInterval:   poll,
		startTimeout:   timeout,
	}
}

func CoderRunnerID(owner, workspaceName string) string {
	return "coder:" + strings.TrimSpace(owner) + ":" + strings.TrimSpace(workspaceName)
}

func BuildIDELinks(baseURL, owner, workspaceName, folderPath string) (webIDE string, vscodeURI string) {
	base := strings.TrimRight(strings.TrimSpace(baseURL), "/")
	own := strings.TrimSpace(owner)
	ws := strings.TrimSpace(workspaceName)
	folder := strings.TrimSpace(folderPath)

	if base != "" && own != "" && ws != "" {
		webIDE = fmt.Sprintf("%s/@%s/%s/apps/code-server", base, url.PathEscape(own), url.PathEscape(ws))
		if folder != "" {
			webIDE += "?folder=" + url.QueryEscape(folder)
		}
	}
	if own != "" && ws != "" {
		q := url.Values{}
		q.Set("owner", own)
		q.Set("workspace", ws)
		if folder != "" {
			q.Set("folder", folder)
		}
		if base != "" {
			q.Set("url", base)
		}
		vscodeURI = "vscode://coder.coder-remote/open?" + q.Encode()
	}
	return webIDE, vscodeURI
}

func (c *Client) resolveEndpointAndClient(rawBaseURL string) (string, *http.Client, error) {
	base := strings.TrimRight(strings.TrimSpace(rawBaseURL), "/")
	if base == "" {
		base = c.trustedBaseURL
	}
	if base == "" {
		return "", nil, ErrCoderNotConfigured
	}
	if c.customHC != nil {
		return base, c.customHC, nil
	}
	if c.trustedBaseURL != "" && strings.EqualFold(base, c.trustedBaseURL) {
		return base, c.trustedHC, nil
	}
	if !c.allowPrivate {
		if _, err := ecosystem.ValidateExternalEndpoint(base, false); err != nil {
			return "", nil, fmt.Errorf("invalid coder endpoint: %w", err)
		}
	}
	return base, c.safeHC, nil
}

func (c *Client) doJSON(ctx context.Context, rawBaseURL, token, method, apiPath string, reqBody any, out any) (string, error) {
	tok := strings.TrimSpace(token)
	if tok == "" {
		return "", ErrCoderNotConfigured
	}
	base, hc, err := c.resolveEndpointAndClient(rawBaseURL)
	if err != nil {
		return "", err
	}
	var bodyReader io.Reader
	if reqBody != nil {
		raw, merr := json.Marshal(reqBody)
		if merr != nil {
			return "", merr
		}
		bodyReader = bytes.NewReader(raw)
	}
	req, err := http.NewRequestWithContext(ctx, method, base+apiPath, bodyReader)
	if err != nil {
		return "", err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Coder-Session-Token", tok)
	if reqBody != nil {
		req.Header.Set("Content-Type", "application/json")
	}

	resp, err := hc.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()

	respBytes, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	if resp.StatusCode == http.StatusUnauthorized || resp.StatusCode == http.StatusForbidden {
		return "", fmt.Errorf("%w: %s", ErrCoderUnauthorized, strings.TrimSpace(string(respBytes)))
	}
	if resp.StatusCode == http.StatusNotFound {
		return "", ErrWorkspaceNotFound
	}
	if resp.StatusCode >= 300 {
		return "", fmt.Errorf("coder api %s %s failed (%d): %s", method, apiPath, resp.StatusCode, strings.TrimSpace(string(respBytes)))
	}
	if out != nil && len(respBytes) > 0 {
		if err := json.Unmarshal(respBytes, out); err != nil {
			return "", fmt.Errorf("decode coder api response: %w", err)
		}
	}
	return base, nil
}

func (c *Client) CurrentUser(ctx context.Context, baseURL, token string) (User, error) {
	var u User
	_, err := c.doJSON(ctx, baseURL, token, http.MethodGet, "/api/v2/users/me", nil, &u)
	return u, err
}

type rawCoderWorkspace struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	OwnerName           string `json:"owner_name"`
	TemplateName        string `json:"template_name"`
	TemplateDisplayName string `json:"template_display_name"`
	LastUsedAt          string `json:"last_used_at"`
	LatestBuild         struct {
		ID        string `json:"id"`
		Status    string `json:"status"`
		Resources []struct {
			Agents []struct {
				Name   string `json:"name"`
				Status string `json:"status"`
			} `json:"agents"`
		} `json:"resources"`
	} `json:"latest_build"`
}

func toWorkspaceSummary(base string, rw rawCoderWorkspace) WorkspaceSummary {
	agentStatus := ""
	for _, res := range rw.LatestBuild.Resources {
		for _, ag := range res.Agents {
			agentStatus = ag.Status
			if ag.Status == "connected" {
				break
			}
		}
	}
	webIDE, vscodeURI := BuildIDELinks(base, rw.OwnerName, rw.Name, "")
	return WorkspaceSummary{
		ID:              rw.ID,
		Name:            rw.Name,
		OwnerName:       rw.OwnerName,
		TemplateName:    rw.TemplateName,
		TemplateDisplay: rw.TemplateDisplayName,
		Status:          strings.ToLower(strings.TrimSpace(rw.LatestBuild.Status)),
		AgentStatus:     agentStatus,
		RunnerID:        CoderRunnerID(rw.OwnerName, rw.Name),
		CoderWebIDEURL:  webIDE,
		VSCodeRemoteURI: vscodeURI,
		LastUsedAt:      rw.LastUsedAt,
	}
}

func (c *Client) ListWorkspaces(ctx context.Context, baseURL, token string) ([]WorkspaceSummary, error) {
	var payload struct {
		Workspaces []rawCoderWorkspace `json:"workspaces"`
	}
	resolvedBase, err := c.doJSON(ctx, baseURL, token, http.MethodGet, "/api/v2/workspaces?q=owner:me", nil, &payload)
	if err != nil {
		return nil, err
	}
	out := make([]WorkspaceSummary, 0, len(payload.Workspaces))
	for _, rw := range payload.Workspaces {
		out = append(out, toWorkspaceSummary(resolvedBase, rw))
	}
	return out, nil
}

func (c *Client) GetWorkspace(ctx context.Context, baseURL, token, owner, workspaceName string) (WorkspaceSummary, error) {
	own := strings.TrimSpace(owner)
	if own == "" {
		me, err := c.CurrentUser(ctx, baseURL, token)
		if err != nil {
			return WorkspaceSummary{}, err
		}
		own = me.Username
	}
	wsName := strings.TrimSpace(workspaceName)
	if wsName == "" {
		list, err := c.ListWorkspaces(ctx, baseURL, token)
		if err != nil {
			return WorkspaceSummary{}, err
		}
		if len(list) == 0 {
			return WorkspaceSummary{}, ErrWorkspaceNotFound
		}
		return list[0], nil
	}
	var rw rawCoderWorkspace
	apiPath := fmt.Sprintf("/api/v2/workspaces/%s/%s", url.PathEscape(own), url.PathEscape(wsName))
	resolvedBase, err := c.doJSON(ctx, baseURL, token, http.MethodGet, apiPath, nil, &rw)
	if err != nil {
		return WorkspaceSummary{}, err
	}
	return toWorkspaceSummary(resolvedBase, rw), nil
}

// EnsureWorkspaceRunning checks the user's persistent Coder Workspace and triggers an autostart build
// (`transition: "start"`) if it is currently hibernated/stopped, polling until `status == "running"`.
func (c *Client) EnsureWorkspaceRunning(ctx context.Context, baseURL, token, owner, workspaceName string) (WorkspaceSummary, bool, error) {
	ws, err := c.GetWorkspace(ctx, baseURL, token, owner, workspaceName)
	if err != nil {
		return WorkspaceSummary{}, false, err
	}
	if ws.Status == "running" {
		return ws, false, nil
	}

	woke := false
	if ws.Status == "stopped" || ws.Status == "canceled" || ws.Status == "failed" || ws.Status == "" {
		buildPath := fmt.Sprintf("/api/v2/workspaces/%s/builds", url.PathEscape(ws.ID))
		_, err := c.doJSON(ctx, baseURL, token, http.MethodPost, buildPath, map[string]any{
			"transition": "start",
		}, nil)
		if err != nil {
			return WorkspaceSummary{}, false, fmt.Errorf("start hibernated coder workspace %s/%s: %w", ws.OwnerName, ws.Name, err)
		}
		woke = true
	}

	waitCtx, cancel := context.WithTimeout(ctx, c.startTimeout)
	defer cancel()

	ticker := time.NewTicker(c.pollInterval)
	defer ticker.Stop()

	for {
		select {
		case <-waitCtx.Done():
			return ws, woke, fmt.Errorf("timed out waiting for coder workspace %s/%s to reach running state (last=%s)", ws.OwnerName, ws.Name, ws.Status)
		case <-ticker.C:
			latest, gerr := c.GetWorkspace(waitCtx, baseURL, token, ws.OwnerName, ws.Name)
			if gerr == nil {
				ws = latest
				if ws.Status == "running" {
					return ws, woke, nil
				}
				if ws.Status == "failed" || ws.Status == "canceled" {
					return ws, woke, fmt.Errorf("coder workspace %s/%s build ended in status %s", ws.OwnerName, ws.Name, ws.Status)
				}
			}
		}
	}
}
