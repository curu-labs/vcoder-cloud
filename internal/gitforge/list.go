package gitforge

// Read-only repository and pull-request discovery adapted from
// `bot-lite/control/internal/run/{repolist.go,prlist.go}`:
// - `ListRepos`: lists accessible GitHub (`affiliation=owner,collaborator,organization_member`)
//   and Gitea (`/user` -> `uid` -> `/repos/search?uid=...&private=true`) repositories.
// - `ListPullRequests`: paginated PR listing with state/author/title filtering, draft/merged tags,
//   and readable Chinese formatting so SWE / PR Review Bots don't force users to hunt PR numbers manually.

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/curu-labs/vcoder-cloud/internal/ecosystem"
)

const (
	repoListPageSize   = 50
	prListPageSize     = 30
	prListMaxFetch     = 150
	defaultPRListLimit = 20
	maxPRListLimit     = 50
)

type ListedRepo struct {
	FullName      string `json:"full_name"`
	HTMLURL       string `json:"html_url"`
	DefaultBranch string `json:"default_branch,omitempty"`
	Private       bool   `json:"private"`
}

type ListPullRequestsInput struct {
	Repo   string `json:"repo"`             // owner/repo
	State  string `json:"state,omitempty"`  // open | closed | all (default open)
	Author string `json:"author,omitempty"` // optional author login filter
	Query  string `json:"query,omitempty"`  // optional title substring filter
	Limit  int    `json:"limit,omitempty"`  // default 20, max 50
}

type ListedPullRequest struct {
	Number  int    `json:"number"`
	Title   string `json:"title"`
	State   string `json:"state"`
	Draft   bool   `json:"draft,omitempty"`
	Merged  bool   `json:"merged,omitempty"`
	HTMLURL string `json:"html_url"`
	User    string `json:"user"`
	Updated string `json:"updated"`
	Head    string `json:"head"`
	Base    string `json:"base"`
}

// ListRepos returns up to 50 recently updated repositories accessible by the connection's token.
func (c *Client) ListRepos(ctx context.Context, conn ecosystem.AppConnection, secret string, limit int) ([]ListedRepo, error) {
	if limit <= 0 || limit > repoListPageSize {
		limit = repoListPageSize
	}
	base := resolveAPIBase(conn)
	var rawList []map[string]any

	if conn.Kind == ecosystem.ConnKindGitea {
		var me map[string]any
		if err := c.doJSON(ctx, conn, secret, http.MethodGet, base+"/user", nil, &me); err != nil {
			return nil, fmt.Errorf("查询 Gitea 当前账号失败: %w", err)
		}
		uid := asAnyInt(me["id"])
		if uid == 0 {
			return nil, fmt.Errorf("无法确定 Gitea 用户 ID")
		}
		var searchWrap struct {
			Data []map[string]any `json:"data"`
		}
		searchURL := fmt.Sprintf("%s/repos/search?uid=%d&private=true&sort=updated&order=desc&limit=%d&page=1", base, uid, limit)
		if err := c.doJSON(ctx, conn, secret, http.MethodGet, searchURL, nil, &searchWrap); err != nil {
			return nil, err
		}
		rawList = searchWrap.Data
	} else {
		ghURL := fmt.Sprintf("%s/user/repos?affiliation=owner,collaborator,organization_member&sort=updated&direction=desc&per_page=%d&page=1", base, limit)
		if err := c.doJSON(ctx, conn, secret, http.MethodGet, ghURL, nil, &rawList); err != nil {
			return nil, err
		}
	}

	out := make([]ListedRepo, 0, len(rawList))
	for _, m := range rawList {
		full := firstAnyString(m, "full_name", "name")
		if full == "" {
			continue
		}
		out = append(out, ListedRepo{
			FullName:      full,
			HTMLURL:       firstAnyString(m, "html_url", "url"),
			DefaultBranch: firstAnyString(m, "default_branch"),
			Private:       asAnyBool(m["private"]),
		})
	}
	return out, nil
}

func FormatRepoList(connName string, repos []ListedRepo) string {
	if len(repos) == 0 {
		return fmt.Sprintf("连接 [%s] 下未查到可访问的代码仓库，请确认令牌具备仓库读取权限。", connName)
	}
	var sb strings.Builder
	fmt.Fprintf(&sb, "在 [%s] 下找到最近更新的 %d 个代码仓库：\n", connName, len(repos))
	for _, r := range repos {
		vis := "public"
		if r.Private {
			vis = "private"
		}
		def := r.DefaultBranch
		if def == "" {
			def = "main"
		}
		fmt.Fprintf(&sb, "- %s (%s, 默认分支: %s)", r.FullName, vis, def)
		if r.HTMLURL != "" {
			fmt.Fprintf(&sb, " — %s", r.HTMLURL)
		}
		sb.WriteByte('\n')
	}
	return strings.TrimSpace(sb.String())
}

// ListPullRequests queries GitHub or Gitea PRs with pagination, author/title filtering, and formatting.
func (c *Client) ListPullRequests(
	ctx context.Context,
	conn ecosystem.AppConnection,
	secret string,
	in ListPullRequestsInput,
) ([]ListedPullRequest, string, error) {
	owner, repo, err := ValidateRepoSlug(in.Repo)
	if err != nil {
		return nil, "", err
	}
	state := strings.ToLower(strings.TrimSpace(in.State))
	if state == "" {
		state = "open"
	}
	if state != "open" && state != "closed" && state != "all" {
		return nil, "", fmt.Errorf("invalid state %q (expected open, closed, or all)", in.State)
	}
	limit := in.Limit
	if limit <= 0 {
		limit = defaultPRListLimit
	}
	if limit > maxPRListLimit {
		limit = maxPRListLimit
	}
	author := strings.TrimSpace(in.Author)
	query := strings.TrimSpace(in.Query)
	needFilter := author != "" || query != ""
	base := resolveAPIBase(conn)

	var matched []ListedPullRequest
	fetched := 0
	truncated := false

	for page := 1; ; page++ {
		var pageURL string
		if conn.Kind == ecosystem.ConnKindGitea {
			pageURL = fmt.Sprintf(
				"%s/repos/%s/%s/pulls?state=%s&sort=recentupdate&limit=%d&page=%d",
				base, url.PathEscape(owner), url.PathEscape(repo), url.QueryEscape(state), prListPageSize, page,
			)
		} else {
			pageURL = fmt.Sprintf(
				"%s/repos/%s/%s/pulls?state=%s&sort=updated&direction=desc&per_page=%d&page=%d",
				base, url.PathEscape(owner), url.PathEscape(repo), url.QueryEscape(state), prListPageSize, page,
			)
		}
		var rawItems []map[string]any
		if err := c.doJSON(ctx, conn, secret, http.MethodGet, pageURL, nil, &rawItems); err != nil {
			return nil, "", err
		}
		fetched += len(rawItems)
		for _, m := range rawItems {
			pr := parseListedPR(m)
			if !matchListedPR(pr, author, query) {
				continue
			}
			if len(matched) < limit {
				matched = append(matched, pr)
			}
		}
		if len(rawItems) < prListPageSize {
			break
		}
		if fetched >= prListMaxFetch || (!needFilter && len(matched) >= limit) || (needFilter && len(matched) >= limit) {
			truncated = true
			break
		}
	}

	formatted := formatPRList(owner+"/"+repo, state, author, query, matched, fetched, truncated)
	return matched, formatted, nil
}

func parseListedPR(m map[string]any) ListedPullRequest {
	p := ListedPullRequest{
		Number:  asAnyInt(m["number"]),
		Title:   asAnyString(m["title"]),
		State:   strings.ToLower(asAnyString(m["state"])),
		Draft:   asAnyBool(m["draft"]),
		Merged:  asAnyBool(m["merged"]) || strings.TrimSpace(asAnyString(m["merged_at"])) != "",
		HTMLURL: firstAnyString(m, "html_url", "url"),
		User:    asAnyLogin(m["user"]),
		Updated: formatPRTime(firstAnyString(m, "updated_at", "updated")),
		Head:    asAnyRef(m["head"]),
		Base:    asAnyRef(m["base"]),
	}
	if p.Number == 0 {
		p.Number = asAnyInt(m["index"])
	}
	return p
}

func matchListedPR(p ListedPullRequest, author, query string) bool {
	if author != "" && !strings.EqualFold(p.User, author) {
		return false
	}
	if query != "" && !strings.Contains(strings.ToLower(p.Title), strings.ToLower(query)) {
		return false
	}
	return true
}

func formatPRList(repo, state, author, query string, items []ListedPullRequest, fetched int, truncated bool) string {
	var b strings.Builder
	stateLabel := "打开"
	switch state {
	case "closed":
		stateLabel = "已关闭"
	case "all":
		stateLabel = "全部"
	}
	if len(items) == 0 {
		fmt.Fprintf(&b, "仓库 %s 没有符合条件的%s PR。", repo, stateLabel)
		if author != "" || query != "" {
			var parts []string
			if author != "" {
				parts = append(parts, "作者 "+author)
			}
			if query != "" {
				parts = append(parts, "标题含“"+query+"”")
			}
			fmt.Fprintf(&b, " 筛选条件：%s。", strings.Join(parts, "，"))
		}
		if truncated {
			fmt.Fprintf(&b, " 已读取最近 %d 条，后面可能还有未检查的记录。", fetched)
		}
		return b.String()
	}

	if truncated {
		fmt.Fprintf(&b, "仓库 %s 的%s PR 至少有 %d 个，下面列出前 %d 个。", repo, stateLabel, len(items), len(items))
		if fetched > len(items) && (author != "" || query != "") {
			fmt.Fprintf(&b, "（在已读取的 %d 条中筛选）", fetched)
		}
	} else if author != "" || query != "" {
		fmt.Fprintf(&b, "仓库 %s 当前有 %d 个符合条件的%s PR。", repo, len(items), stateLabel)
	} else {
		fmt.Fprintf(&b, "仓库 %s 当前有 %d 个%s PR。", repo, len(items), stateLabel)
	}
	b.WriteString(" 可直接使用 pr_fetch(repo, pr_number) 查看任意 PR 的详细 Diff：\n")
	for _, p := range items {
		fmt.Fprintf(&b, "\n#%d %s", p.Number, p.Title)
		var meta []string
		if p.User != "" {
			meta = append(meta, p.User)
		}
		st := p.State
		if p.Draft {
			st = "draft"
		}
		if p.Merged {
			st = "merged"
		}
		if st != "" {
			meta = append(meta, st)
		}
		if p.Head != "" && p.Base != "" {
			meta = append(meta, p.Head+" -> "+p.Base)
		}
		if p.Updated != "" {
			meta = append(meta, "更新于 "+p.Updated)
		}
		if len(meta) > 0 {
			fmt.Fprintf(&b, " — %s", strings.Join(meta, "，"))
		}
		if p.HTMLURL != "" {
			fmt.Fprintf(&b, "\n%s", p.HTMLURL)
		}
	}
	return b.String()
}

func asAnyString(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	default:
		return ""
	}
}

func firstAnyString(m map[string]any, keys ...string) string {
	for _, k := range keys {
		if s := asAnyString(m[k]); s != "" {
			return s
		}
	}
	return ""
}

func asAnyBool(v any) bool {
	b, _ := v.(bool)
	return b
}

func asAnyInt(v any) int {
	switch x := v.(type) {
	case int:
		return x
	case int64:
		return int(x)
	case float64:
		return int(x)
	case json.Number:
		n, _ := x.Int64()
		return int(n)
	case string:
		n, _ := strconv.Atoi(strings.TrimSpace(x))
		return n
	default:
		return 0
	}
}

func asAnyLogin(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		if s := asAnyString(x["login"]); s != "" {
			return s
		}
		return asAnyString(x["username"])
	default:
		return ""
	}
}

func asAnyRef(v any) string {
	switch x := v.(type) {
	case string:
		return strings.TrimSpace(x)
	case map[string]any:
		return asAnyString(x["ref"])
	default:
		return ""
	}
}

func formatPRTime(s string) string {
	s = strings.TrimSpace(s)
	if s == "" {
		return ""
	}
	for _, layout := range []string{time.RFC3339Nano, time.RFC3339} {
		if t, err := time.Parse(layout, s); err == nil {
			return t.In(time.FixedZone("CST", 8*3600)).Format("2006-01-02 15:04")
		}
	}
	if len(s) >= 16 && s[4] == '-' && s[10] == 'T' {
		return s[:10] + " " + s[11:16]
	}
	return s
}
