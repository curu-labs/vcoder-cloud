package loop

import (
	"context"
	"encoding/json"
	"regexp"
	"strings"

	"github.com/curu-labs/vcoder-cloud/internal/llm"
	"github.com/curu-labs/vcoder-cloud/internal/policy"
	"github.com/curu-labs/vcoder-cloud/internal/session"
	"github.com/curu-labs/vcoder-cloud/internal/tenant"
)

// BotRuntimeProfile supplies the resolved identity, prompt augmentation, tool allowlist,
// and layered regex approval rules for a persistent Bot's primary session.
type BotRuntimeProfile struct {
	BotID          string
	Name           string
	Role           string
	PromptSection  string
	ToolsAllowlist []string
	RequireRules   []string
	AllowRules     []string
}

// BotHooks decouples `loop.Engine` from concrete SQL / SandboxPool / Ecosystem / GitForge /
// Delegate / Channel / Takeover packages while enabling full Bot-first runtime behavior.
type BotHooks interface {
	ResolveSessionBot(ctx context.Context, sessionID string) (BotRuntimeProfile, bool)
	SaveMemory(ctx context.Context, caller tenant.Principal, botID, content string) (memoryID string, err error)
	ForgetMemory(ctx context.Context, caller tenant.Principal, botID, memoryID string) error
	RegisterWakeup(ctx context.Context, sessionID, eventKind, processID string, minutes int, note, originPrompt string) (wakeupID string, err error)
	MarkBotTurnFinished(ctx context.Context, sessionID string, seq uint64, quiet bool)
	OnBotTurnTerminated(ctx context.Context, sessionID, turnID string, status session.TurnStatus)
	EnsureRunnerAwake(ctx context.Context, sessionID, turnID, runnerID string) error

	// M5: Per-Bot daily Token budget guard & usage accounting + zero-goroutine delegation dispatch
	CheckBotDailyBudget(ctx context.Context, sessionID string) error
	RecordBotUsage(ctx context.Context, sessionID string, inputTokens, outputTokens int)
	DispatchCheckpointedDelegation(
		ctx context.Context,
		caller tenant.Principal,
		fromSessionID, fromTurnID, gateID string,
		prof BotRuntimeProfile,
		rawArgs json.RawMessage,
	) error

	// M3 + M4 + M5: Per-Bot Cloud Tools (`mcp__*`, `repo_list`, `pr_list`, `pr_*`, `swe_propose_pr`, `browser_*`),
	// Deliverables (`deliver_file`), Progressive Schedule (`schedule_create`), Delegation, Feishu, and Takeover.
	ResolveBotCloudTools(ctx context.Context, caller tenant.Principal, runnerID string, prof BotRuntimeProfile) []llm.ToolSpec
	PrepareBotCloudTool(
		ctx context.Context,
		caller tenant.Principal,
		sessionID, turnID, runnerID string,
		prof BotRuntimeProfile,
		toolName string,
		rawArgs json.RawMessage,
	) (handled bool, verdict policy.Verdict, reason string, outboundPreview any, err error)
	ExecuteBotCloudTool(
		ctx context.Context,
		caller tenant.Principal,
		sessionID, turnID, runnerID string,
		prof BotRuntimeProfile,
		toolName string,
		rawArgs json.RawMessage,
	) (output string, isError bool, taintTurn bool, concludeTurn bool, err error)
	OnGateCreated(
		ctx context.Context,
		caller tenant.Principal,
		sessionID, gateID, gateKind, botName, toolName, reason string,
		rawArgs json.RawMessage,
	)
}

// UserProviderResolver is an optional extension implemented by `ControlPlane` so user-level BYOK
// custom LLM configurations override the default platform `llm.Provider` and default model cleanly.
type UserProviderResolver interface {
	ResolveUserProvider(ctx context.Context, caller tenant.Principal) (provider llm.Provider, defaultModel string)
}

const (
	ToolMemorySave      = "memory_save"
	ToolMemoryForget    = "memory_forget"
	ToolWaitFor         = "wait_for"
	ToolNoUpdate        = "no_update"
	ToolDeliverFile     = "deliver_file"
	ToolScheduleCreate  = "schedule_create"
	ToolNotifyFeishu    = "notify_feishu"
	ToolRequestTakeover = "request_takeover"
	ToolSendMessage     = "send_message"
	ToolHandoff         = "handoff"

	// Cloud Skills & Bot Self-Evolution / Export (`bot-lite` `0003-skill`, `bot_export`, `botrole.go`, `botcreate.go`)
	ToolSkillList        = "skill_list"
	ToolSkillLoad        = "skill_load"
	ToolSkillSave        = "skill_save"
	ToolSkillDelete      = "skill_delete"
	ToolBotExport        = "bot_export"
	ToolBotUpdateProfile = "bot_update_profile"
	ToolCreateBot        = "create_bot"

	// External App Catalog & Feishu Onboarding (`0002-mcp`, `0006-feishu`)
	ToolAppConnect           = "app_connect"
	ToolAppGrant             = "app_grant"
	ToolAppRevoke            = "app_revoke"
	ToolRequestFeishuConnect = "request_feishu_connect"
	ToolRequestFeishuPair    = "request_feishu_pair_code"
	ToolSetAway              = "set_away"

	ToolRepoList        = "repo_list"
	ToolPRList          = "pr_list"
	ToolPRFetch         = "pr_fetch"
	ToolPRComment       = "pr_comment"
	ToolPRResolveThread = "pr_resolve_thread"
	ToolSWEProposePR    = "swe_propose_pr"

	ToolBrowserOpen       = "browser_open"
	ToolBrowserSnapshot   = "browser_snapshot"
	ToolBrowserClick      = "browser_click"
	ToolBrowserType       = "browser_type"
	ToolBrowserPress      = "browser_press"
	ToolBrowserTabs       = "browser_tabs"
	ToolBrowserScreenshot = "browser_screenshot"
	ToolBrowserUpload     = "browser_upload"
)

var alwaysAllowedBotTools = map[string]bool{
	ToolMemorySave:       true,
	ToolMemoryForget:     true,
	ToolWaitFor:          true,
	ToolNoUpdate:         true,
	ToolDeliverFile:      true,
	ToolScheduleCreate:   true,
	ToolNotifyFeishu:     true,
	ToolRequestTakeover:  true,
	ToolSendMessage:      true,
	ToolHandoff:          true,
	ToolSkillList:        true,
	ToolSkillLoad:        true,
	ToolSkillSave:        true,
	ToolSkillDelete:      true,
	ToolBotExport:        true,
	ToolBotUpdateProfile: true,
	ToolCreateBot:        true,
	ToolAppConnect:       true,
	ToolAppGrant:         true,
	ToolAppRevoke:        true,
	ToolSetAway:          true,
}

func BotIntrinsicToolSpecs() []llm.ToolSpec {
	return []llm.ToolSpec{
		{
			Name:        ToolMemorySave,
			Description: "将值得跨任务长期保留的关键事实、用户偏好或工作结论存入当前 Bot 的私有记忆（单条不超过 500 字节）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["content"],"properties":{"content":{"type":"string","description":"简洁明确的长期记忆条目（<=500字节）"}}}`),
		},
		{
			Name:        ToolMemoryForget,
			Description: "根据记忆 ID 删除当前 Bot 一条已过时或不再准确的私有记忆。",
			InputSchema: json.RawMessage(`{"type":"object","required":["memory_id"],"properties":{"memory_id":{"type":"string","description":"系统提示中展示的记忆 ID，如 mem_xxx"}}}`),
		},
		{
			Name:        ToolWaitFor,
			Description: "登记一个自唤醒等待条件（等待指定分钟数或后台进程结束），登记成功后请直接结束本轮对话；条件触发时系统会自动唤醒你并带回 note。",
			InputSchema: json.RawMessage(`{"type":"object","required":["event","minutes","note"],"properties":{"event":{"type":"string","enum":["timer","process_exit"],"description":"唤醒事件类型"},"process_id":{"type":"string","description":"当 event='process_exit' 时要监听的后台任务 ID"},"minutes":{"type":"integer","description":"等待时长或最长超时分钟数（1..1440）"},"note":{"type":"string","description":"留给醒来后的自己的待办说明"}}}`),
		},
		{
			Name:        ToolNoUpdate,
			Description: "在定时巡检或唤醒任务中，若检查发现一切正常、无新变化需要打扰用户，调用此工具静默完成本轮（不点亮未读红点）。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"summary":{"type":"string","description":"仅供审计记录的简短检查说明"}}}`),
		},
		{
			Name:        ToolDeliverFile,
			Description: "将工作区（/workspace）中已生成的报告、脚本或文档登记为正式「交付物」，用户可在抽屉的交付物面板随时查看与下载（无需在回复里大段粘贴文件全文）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["path"],"properties":{"path":{"type":"string","description":"/workspace 下的文件路径"},"note":{"type":"string","description":"简短说明该交付物的内容与用途"}}}`),
		},
		{
			Name:        ToolScheduleCreate,
			Description: "在用户明确要求建立周期性例行任务时，生成定时调度草案并提交审批卡片（用户确认后生效，每个 Bot 最多 5 个例行任务）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["name","cron_expr","prompt"],"properties":{"name":{"type":"string","description":"例行任务名称"},"cron_expr":{"type":"string","description":"5段 Cron 表达式（最小间隔 >= 3 分钟），如 0 9 * * 1-5"},"prompt":{"type":"string","description":"每次触发时执行的完整指令与静默/汇报规则"}}}`),
		},
		{
			Name:        ToolSendMessage,
			Description: "向花名册中的另一位专职 AI 同事发起同步问询并挂起等待其回复（零协程占用，内置最大深度 3 层与互等死锁防护；不要向正在等你回复的同事反向调用）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["bot","message"],"properties":{"bot":{"type":"string","description":"目标同事名称、Bot ID 或角色标识（如 SWE 工程师 / 代码评审员）"},"message":{"type":"string","description":"要请教或委托核查的具体问题与上下文"}}}`),
		},
		{
			Name:        ToolHandoff,
			Description: "将整项任务连同当前上下文摘要正式移交给花名册中的专职 AI 同事继续执行，调用成功后你当前的回合将自动收尾。",
			InputSchema: json.RawMessage(`{"type":"object","required":["bot","task"],"properties":{"bot":{"type":"string","description":"接手同事名称、Bot ID 或角色标识"},"task":{"type":"string","description":"移交后的完整目标、约束与验收标准"}}}`),
		},
		{
			Name:        ToolNotifyFeishu,
			Description: "将关键告警、任务结论或进展摘要主动推送至用户绑定的飞书私聊（无需指定收件人）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["message"],"properties":{"message":{"type":"string","description":"要发送到用户飞书私聊的正文"}}}`),
		},
		{
			Name:        ToolRequestTakeover,
			Description: "当网页操作遇到登录鉴权、人机验证（CAPTCHA / Turnstile）或支付确认时，挂起当前回合请求用户在远程桌面中亲自处理（严禁自行绕过验证），用户交还桌面后自动续跑。",
			InputSchema: json.RawMessage(`{"type":"object","required":["reason"],"properties":{"reason":{"type":"string","description":"需要用户接管桌面的具体原因，如：需要登录内部 SSO"},"url":{"type":"string","description":"可选当前页面 URL"}}}`),
		},
		{
			Name:        ToolSkillList,
			Description: "列出当前可用的云端技能目录（包含平台公共引导技能与用户自建技能，标注当前 Bot 用过的技能）。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		{
			Name:        ToolSkillLoad,
			Description: "按技能名称读取完整的云端技能操作规程（如 swe-onboarding、codereview-onboarding、plane-onboarding 等）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["name"],"properties":{"name":{"type":"string","description":"技能名称，如 swe-onboarding"}}}`),
		},
		{
			Name:        ToolSkillSave,
			Description: "将一套与用户验证过的可复用 SOP 保存为用户自建云端技能（需经用户审批确认；严禁在技能正文中包含任何密钥或密码）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["name","description","body"],"properties":{"name":{"type":"string","description":"小写字母、数字与连字符，如 release-check"},"description":{"type":"string","description":"一句话说明触发场景"},"body":{"type":"string","description":"Markdown 格式的可复用步骤与约束"}}}`),
		},
		{
			Name:        ToolSkillDelete,
			Description: "删除一条过时的用户自建云端技能（需经用户审批确认；公共技能不可删除）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["name"],"properties":{"name":{"type":"string","description":"要删除的自建技能名称或 ID"}}}`),
		},
		{
			Name:        ToolBotExport,
			Description: "将当前 Bot 的岗位设定、脱敏后的长期记忆与精选自建技能生成分享导出草稿（用户可下载 JSON 或一键发布 XXXX-XXXX 分享码）。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"memories":{"type":"array","items":{"type":"string"},"description":"可选：脱敏筛选后保留的记忆文本列表"},"skills":{"type":"array","items":{"type":"string"},"description":"可选：随包导出的自建技能名称列表"},"getting_started":{"type":"string","description":"可选：导入后推荐阅读的首轮技能名称"}}}`),
		},
		{
			Name:        ToolBotUpdateProfile,
			Description: "按用户明确指示更新你自己的名称、头像（emoji）或岗位工作准则（instructions）。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string","description":"可选新名称（1..32字）"},"avatar":{"type":"string","description":"可选新 Emoji 头像"},"instructions":{"type":"string","description":"可选更新后的完整岗位准则"}}}`),
		},
		{
			Name:        ToolCreateBot,
			Description: "在用户直接要求新建专职同事时，在花名册中创建一位新 AI 同事（权限自动取当前 Bot 工具白名单的子集，禁止在委派或定时任务中调用）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["name"],"properties":{"name":{"type":"string","description":"新同事名称（1..32字）"},"avatar":{"type":"string","description":"可选 Emoji 头像"},"role":{"type":"string","description":"可选角色标识，默认 general"},"instructions":{"type":"string","description":"新同事的岗位职责与工作准则"},"tools_allowlist":{"type":"array","items":{"type":"string"},"description":"可选工具白名单（自动裁剪为不高于当前 Bot 的权限交集）"}}}`),
		},
		{
			Name:        ToolAppConnect,
			Description: "当需要使用平台预置目录中用户尚未连接的外部应用（如 github / gitea / plane / jira / confluence / feishu / rancher / postman）时，弹出连接引导卡让用户安全配置凭据（你不会接触任何令牌）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["app"],"properties":{"app":{"type":"string","description":"应用标识，如 plane、github、jira、feishu"}}}`),
		},
		{
			Name:        ToolAppGrant,
			Description: "向用户申请授权使用某个已连接但尚未授权给你的外部应用（用户批准后即可调用其 MCP 或代码仓库工具）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["app"],"properties":{"app":{"type":"string","description":"已连接的应用标识或名称"}}}`),
		},
		{
			Name:        ToolAppRevoke,
			Description: "按用户要求立即取消当前 Bot 对某个外部应用的访问授权。",
			InputSchema: json.RawMessage(`{"type":"object","required":["app"],"properties":{"app":{"type":"string","description":"要取消授权的应用标识或名称"}}}`),
		},
		{
			Name:        ToolSetAway,
			Description: "切换用户的飞书外出模式（away=true 表示离开电脑需飞书推送；away=false 表示回到桌面免打扰）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["away"],"properties":{"away":{"type":"boolean","description":"是否开启外出模式"}}}`),
		},
	}
}

func BotFeishuOnboardingToolSpecs() []llm.ToolSpec {
	return []llm.ToolSpec{
		{
			Name:        ToolRequestFeishuConnect,
			Description: "弹出飞书应用连接卡片（支持飞书扫码一键创建应用或填写 AppID/AppSecret，凭据仅存于控制面加密仓）。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"replace":{"type":"boolean","description":"仅用户明确要求更换飞书应用时设为 true"}}}`),
		},
		{
			Name:        ToolRequestFeishuPair,
			Description: "为用户生成 10 分钟有效的一次性飞书私聊配对码卡片，用户在飞书私聊发送「绑定 <配对码>」即可完成绑定。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
		},
	}
}

func BotForgeToolSpecs() []llm.ToolSpec {
	return []llm.ToolSpec{
		{
			Name:        ToolRepoList,
			Description: "只读列出已授权 GitHub / Gitea 连接下可访问的最近更新代码仓库列表。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"connection_id":{"type":"string","description":"可选指定代码托管连接 ID"},"limit":{"type":"integer","description":"返回数量上限（默认 30，最大 50）"}}}`),
		},
		{
			Name:        ToolPRList,
			Description: "只读列出指定 GitHub / Gitea 仓库的 Pull Request 列表，支持按状态、作者或标题关键词筛选。",
			InputSchema: json.RawMessage(`{"type":"object","required":["repo"],"properties":{"repo":{"type":"string","description":"目标仓库 owner/repo"},"state":{"type":"string","enum":["open","closed","all"],"description":"默认 open"},"author":{"type":"string","description":"可选按作者筛选"},"query":{"type":"string","description":"可选按标题关键词筛选"},"limit":{"type":"integer","description":"返回条数上限（默认 20，最大 50）"},"connection_id":{"type":"string","description":"可选指定连接 ID"}}}`),
		},
		{
			Name:        ToolPRFetch,
			Description: "只读拉取 GitHub / Gitea 仓库指定 Pull Request 的标题、描述、分支信息与文件级 Patch Diff（凭据留在控制面，不进入沙箱）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["repo","pr_number"],"properties":{"repo":{"type":"string","description":"目标仓库 owner/repo"},"pr_number":{"type":"integer","description":"PR 编号（正整数）"},"connection_id":{"type":"string","description":"可选指定连接 ID"}}}`),
		},
		{
			Name:        ToolPRComment,
			Description: "向 GitHub / Gitea Pull Request 提交结构化审查结论与行级评审意见（触发待办收件箱审批，用户微调批准后发出）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["repo","pr_number","body"],"properties":{"repo":{"type":"string","description":"目标仓库 owner/repo"},"pr_number":{"type":"integer","description":"PR 编号"},"event":{"type":"string","enum":["COMMENT","REQUEST_CHANGES","APPROVE"],"description":"评审结论类型，默认 COMMENT"},"body":{"type":"string","description":"结构化总评 Markdown"},"comments":{"type":"array","items":{"type":"object","required":["path","line","body"],"properties":{"path":{"type":"string"},"line":{"type":"integer"},"body":{"type":"string"}}}}}}`),
		},
		{
			Name:        ToolPRResolveThread,
			Description: "在二次评审 PR 并确认上一轮指出的问题已修复后，将对应的历史行内评审线程标记为已解决（Gitea resolve_thread / GitHub 确认回复）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["repo","pr_number","thread_id"],"properties":{"repo":{"type":"string","description":"目标仓库 owner/repo"},"pr_number":{"type":"integer","description":"PR 编号"},"thread_id":{"type":"string","description":"pr_fetch 返回的 prior_threads[].thread_id"},"note":{"type":"string","description":"可选解决确认说明"},"connection_id":{"type":"string","description":"可选指定连接 ID"}}}`),
		},
		{
			Name:        ToolSWEProposePR,
			Description: "采集当前工作区/Worktree 中未提交的代码改动生成单卡 Diff 审批；用户批准后由控制面盲注凭据自动推送到新 swe/* 分支并创建 Pull Request（严禁直接 git push）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["repo","title","body"],"properties":{"repo":{"type":"string","description":"目标仓库 owner/repo"},"base_branch":{"type":"string","description":"目标基线分支，默认 main"},"branch_name":{"type":"string","description":"建议分支名，自动规范化为 swe/* 前缀"},"commit_message":{"type":"string","description":"Git 提交信息"},"title":{"type":"string","description":"Pull Request 标题"},"body":{"type":"string","description":"Pull Request 改动背景与测试验证摘要"},"connection_id":{"type":"string","description":"可选指定代码托管连接 ID"}}}`),
		},
	}
}

func BotBrowserToolSpecs() []llm.ToolSpec {
	return []llm.ToolSpec{
		{
			Name:        ToolBrowserOpen,
			Description: "在持久云电脑的伴生浏览器中打开指定 URL 并返回可交互元素快照（[e1], [e2]...）。遇到登录或验证码时请调用 request_takeover。",
			InputSchema: json.RawMessage(`{"type":"object","required":["url"],"properties":{"url":{"type":"string"}}}`),
		},
		{
			Name:        ToolBrowserSnapshot,
			Description: "获取云电脑浏览器当前标签页的可交互元素编号（[e1]...）与可见文本快照。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{}}`),
		},
		{
			Name:        ToolBrowserClick,
			Description: "按最新快照中的元素编号（如 e1）点击云电脑浏览器页面元素并返回更新后的快照。",
			InputSchema: json.RawMessage(`{"type":"object","required":["ref"],"properties":{"ref":{"type":"string","description":"如 e1"}}}`),
		},
		{
			Name:        ToolBrowserType,
			Description: "向最新快照中的输入框编号（如 e2）填入文本，可选回车提交。",
			InputSchema: json.RawMessage(`{"type":"object","required":["ref","text"],"properties":{"ref":{"type":"string"},"text":{"type":"string"},"submit":{"type":"boolean"}}}`),
		},
		{
			Name:        ToolBrowserPress,
			Description: "在云电脑浏览器当前页面发送按键（如 Enter、Escape、PageDown）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["key"],"properties":{"key":{"type":"string"}}}`),
		},
		{
			Name:        ToolBrowserTabs,
			Description: "管理云电脑浏览器多标签页：list 列出全部标签、new 新建标签（可选带 url）、select 按 1-based 序号切换标签、close 关闭标签。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"action":{"type":"string","enum":["list","select","new","close"],"description":"默认 list"},"index":{"type":"integer","description":"标签序号（从 1 开始）"},"url":{"type":"string","description":"action=new 时打开的网址"}}}`),
		},
		{
			Name:        ToolBrowserScreenshot,
			Description: "截取云电脑浏览器当前页面保存到 /workspace/screenshots/ 供核查。",
			InputSchema: json.RawMessage(`{"type":"object","properties":{"name":{"type":"string"}}}`),
		},
		{
			Name:        ToolBrowserUpload,
			Description: "向云电脑浏览器页面中的文件上传控件（如 e3）注入 /workspace 下的一个或多个文件（自动拦截系统文件选择框）。",
			InputSchema: json.RawMessage(`{"type":"object","required":["ref","paths"],"properties":{"ref":{"type":"string","description":"上传按钮或 input[type=file] 的元素编号，如 e3"},"paths":{"type":"array","items":{"type":"string"},"description":"/workspace 下的相对或绝对文件路径列表"}}}`),
		},
	}
}

func IsBrowserTool(toolName string) bool {
	switch toolName {
	case ToolBrowserOpen, ToolBrowserSnapshot, ToolBrowserClick, ToolBrowserType, ToolBrowserPress, ToolBrowserTabs, ToolBrowserScreenshot, ToolBrowserUpload:
		return true
	default:
		return false
	}
}

func IsBotCloudDispatchedTool(toolName string) bool {
	switch toolName {
	case ToolDeliverFile, ToolScheduleCreate, ToolSendMessage, ToolHandoff, ToolNotifyFeishu, ToolRequestTakeover,
		ToolSkillList, ToolSkillLoad, ToolSkillSave, ToolSkillDelete,
		ToolBotExport, ToolBotUpdateProfile, ToolCreateBot,
		ToolAppConnect, ToolAppGrant, ToolAppRevoke,
		ToolRequestFeishuConnect, ToolRequestFeishuPair, ToolSetAway:
		return true
	}
	return IsForgeCloudTool(toolName) ||
		IsBrowserTool(toolName) ||
		strings.HasPrefix(toolName, "mcp__")
}

func FilterSpecsByBotProfile(specs []llm.ToolSpec, prof BotRuntimeProfile) []llm.ToolSpec {
	if len(prof.ToolsAllowlist) == 0 {
		return specs
	}
	allow := make(map[string]bool, len(prof.ToolsAllowlist))
	for _, name := range prof.ToolsAllowlist {
		allow[strings.TrimSpace(name)] = true
	}
	out := make([]llm.ToolSpec, 0, len(specs))
	for _, sp := range specs {
		if alwaysAllowedBotTools[sp.Name] || strings.HasPrefix(sp.Name, "mcp__") || allow[sp.Name] {
			out = append(out, sp)
		}
	}
	return out
}

func IsToolPermittedForBot(toolName string, prof BotRuntimeProfile) bool {
	if alwaysAllowedBotTools[toolName] || strings.HasPrefix(toolName, "mcp__") || len(prof.ToolsAllowlist) == 0 {
		return true
	}
	for _, name := range prof.ToolsAllowlist {
		if strings.TrimSpace(name) == toolName {
			return true
		}
	}
	return false
}

func IsForgeCloudTool(toolName string) bool {
	switch toolName {
	case ToolRepoList, ToolPRList, ToolPRFetch, ToolPRComment, ToolPRResolveThread, ToolSWEProposePR:
		return true
	default:
		return false
	}
}

func ApplyBotApprovalOverlay(eval policy.Evaluation, prof BotRuntimeProfile, toolName string, rawArgs json.RawMessage, tainted bool) policy.Evaluation {
	if eval.Verdict == policy.VerdictDeny || toolName == ToolSendMessage {
		return eval
	}
	haystack := toolName + " " + string(rawArgs)
	for _, pat := range prof.RequireRules {
		if re, err := regexp.Compile(pat); err == nil && re.MatchString(haystack) {
			return policy.Evaluation{
				Verdict: policy.VerdictAsk,
				Reason:  "Matched Bot role approval rule: " + pat,
				RuleKey: eval.RuleKey,
			}
		}
	}
	if !tainted && eval.Verdict == policy.VerdictAsk &&
		toolName != ToolSWEProposePR &&
		toolName != ToolPRComment &&
		toolName != ToolRequestTakeover &&
		toolName != ToolScheduleCreate {
		for _, pat := range prof.AllowRules {
			if re, err := regexp.Compile(pat); err == nil && re.MatchString(haystack) {
				eval.Verdict = policy.VerdictAllow
				return eval
			}
		}
	}
	if tainted && !policy.IsReadOnlyTool(toolName) && eval.Verdict == policy.VerdictAllow {
		return policy.Evaluation{
			Verdict: policy.VerdictAsk,
			Reason:  "Turn ingested external untrusted content (tainted); write/exec requires explicit confirmation",
		}
	}
	return eval
}
