# VCoder Cloud (`vcoder-cloud`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**依托 Kubernetes [Coder](https://github.com/coder/coder) 常驻远程开发工作区与官方无界面 Headless `vcoder` CLI 的云端自主软件工程控制面。**

`vcoder-cloud` 是 Curu Labs 产品矩阵中的**专业云端编码控制面**，与日常办公桌面工作台 **[VBot App](https://github.com/curu-labs/vbot-app)**、办公控制面 **[VBot Control Plane (`vbot-controld`)](https://github.com/curu-labs/vbot-controld)** 及本地编程终端 **`vcoder`** 协同工作，对外通过 OpenAPI C3 契约（[api/openapi.yaml](api/openapi.yaml)）独立提供服务，**零依赖任何 VBot 仓库**。

## 核心架构特性

1. **100% 纯 Go 控制面（`cmd/vcoder-cloudd`）+ 容器内 Headless `vcoder` CLI 桥接（`cmd/vcoder-agentd`）**：
   - Coder Workspace 容器内直接运行预装的官方 `vcoder` CLI（`-p --permission-prompt-tool stdio --input-format stream-json --output-format stream-json`），与本机 CLI 保持 100% 提示词、工具语义与 SWE 评测同构，不再维护第二套 Go SWE Agent Loop；
   - 容器内仅由 `coder_script (run_on_start = true)` 自启动零外部依赖的静态单二进制 **`vcoder-agentd`**（出站反向 WSS 连接，支持多副本 Redis 路由与跨 Pod 转发，容器内零模型密钥与零永久 Git PAT）；
   - 高危/变更工具与 `mcp__vcoder_cloud__swe_propose_pr` 通过 `can_use_tool` 门禁挂起等待人工审批；即使等待期间 Coder Workspace 空闲休眠，批准时控制面也会自动唤醒并通过 `vcoder --resume <session_id>` 依托 Coder 持久卷无损续跑。
2. **零密钥流式模型代理（`/v1/llm-proxy`）**：
   - `vcoder-cloudd` 仅向容器注入指向 `/v1/llm-proxy` 的 `VOYAH_BASE_URL` 与按任务签发、带调用额度且终态即刻吊销的短期令牌 `vcp_*`；平台主 Key 与用户 BYOK Key 始终加密留在 `vcoder-cloudd` Vault 中，绝不进容器。
3. **主力工作区物理防踩踏与控制面零密钥提 PR（`internal/gitforge` + `vcoder-agentd mcp-pr`）**：
   - 对用户主工作目录仅执行只读 `git fetch`，每次任务在 `~/.vcoder/worktrees/<slug>` 创建基于 `origin/<base>` 的锁定独立 Git Worktree，并通过 `--disallowed-tools "EnterWorktree,ExitWorktree,Bash(git push:*)"` 物理禁止逃逸与直接推送；
   - `vcoder-agentd` 通过 `--mcp-config` 向 CLI 暴露本地 stdio MCP 工具 `mcp__vcoder_cloud__swe_propose_pr`：触发时自动附带 Worktree Diff 预览进入单卡 PR 审批，批准后由 `vcoder-cloudd` 零密钥在 `swe/*` 分支提交并创建 PR（同时提供显式 `POST /v1/tasks/{taskID}/propose-pr`）。
4. **个人 Coder 授权与无损唤醒（`internal/coder`）**：
   - 仅查询与唤醒（`transition: "start"`）用户既有常驻主力 Workspace，绝不擅自创建或销毁用户开发环境；所有任务级凭据（BYOK / Forge / Coder Token）在任务进入终态后立即清除。

## 构建与测试

```bash
go test -count=1 -race ./...
go build -o bin/vcoder-cloudd ./cmd/vcoder-cloudd
go build -o bin/vcoder-agentd ./cmd/vcoder-agentd
```

基于 [MIT License](LICENSE) 开源。
