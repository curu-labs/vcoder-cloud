package ecosystem

import "strings"

const (
	ConnKindMCPHTTP = "mcp_http"
	ConnKindGitHub  = "github"
	ConnKindGitea   = "gitea"
	ConnKindCoder   = "coder"
)

var reservedHeaders = map[string]bool{
	"host":              true,
	"content-length":    true,
	"transfer-encoding": true,
	"connection":        true,
	"mcp-session-id":    true,
}

func IsReservedHeader(name string) bool {
	return reservedHeaders[strings.ToLower(strings.TrimSpace(name))]
}

type AppConnection struct {
	ConnectionID string            `json:"connection_id"`
	OrgID        string            `json:"org_id"`
	UserID       string            `json:"user_id"`
	Name         string            `json:"name"`
	Slug         string            `json:"slug"`
	Kind         string            `json:"kind"`
	EndpointURL  string            `json:"endpoint_url"`
	AuthHeader   string            `json:"auth_header"`
	AuthPrefix   string            `json:"auth_prefix"`
	Headers      map[string]string `json:"headers,omitempty"`
}
