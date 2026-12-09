# VCoder Cloud (`vcoder-cloud`)

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**依托 Kubernetes [Coder](https://github.com/coder/coder) 常驻远程开发工作区的云端自主软件工程 Agent 平台。**

`vcoder-cloud` 是 Curu Labs 产品矩阵中的**专业云端编码引擎**，与日常办公桌面工作台 **[VBot App](https://github.com/curu-labs/vbot-app)**、办公控制面 **[VBot Control Plane (`vbot-controld`)](https://github.com/curu-labs/vbot-controld)** 及本地终端/IDE 编程副驾 **`vcoder`** 协同工作：
- **VBot (`vbot-app` + `vbot-controld`)** 承载 7×24 日常办公、跨 SaaS 应用（飞书 / Plane / Confluence）协同、轻量办公 VM 与统一审批收件箱；
- 当办公同事或研发人员发起**仓库级代码开发、Bug 修复、全量编译单测与 PR 提审**任务时，交由 **`vcoder-cloud`** 按需唤醒用户在既有 K8s Coder 集群中的**常驻主力 Workspace**，并在物理锁定的独立 **Git Worktree** 内完成编码与验证。

## 核心架构特性

1. **Go SWE 控制面（`cmd/vcoder-cloudd`）+ 共享 Agent 内核（[`agent-core`](https://github.com/curu-labs/agent-core)）**：
   - Agent Loop、`Explore / Plan` 代码子代理、`StuckDetector` 死循环检测、`ObservationMasking`、`TurnCheckpoint` 零协程审批挂起等内核能力来自 `agent-core`（版本见 `go.mod`），与 `vbot-controld` 共用同一份代码；本仓以 `Scenario = swe` 接入（编程提示词、CLI-Parity 工具集与编程压缩提示词），并负责任务编排与零密钥 `gitforge` PR 发布；
   - Coder Workspace Pod 内仅由 `coder_script (run_on_start = true)` 自启动零外部依赖的静态单二进制 **`vcoder-runner`**（同样来自 `agent-core` 的 Releases；出站反向 WSS 连接，无需暴露入站端口，容器内零模型密钥与零永久 Git PAT）。
2. **个人 Coder 授权与无损唤醒（`internal/coder`）**：
   - 使用用户个人授权的 `Coder-Session-Token` 调用 Coder `/api/v2`，仅查询与唤醒（`transition: "start"`）用户既有常驻主力 Workspace，绝不擅自创建或销毁用户开发环境。
3. **主力工作区物理防踩踏（Locked Git Worktree Confinement）**：
   - 对用户主目录（如 `~/workspace/<repo>`）仅执行只读 `git fetch`；
   - 每次任务强制在 `~/.vcoder/worktrees/<repo>-<task_id>` 建立独立 Git Worktree 并启用 `WorkspaceGuard` 锁定（拒绝 `ExitWorktree` 或 `..` 越界），天然共享 `~/.cargo`、`~/go/pkg/mod`、`pnpm` 缓存且零扰动开发者正在编辑的主工作树；
   - 自动生成直达该 Worktree 的 **Coder Web IDE (`code-server`)** 与 **VS Code Remote** 一键接管深链。

## 构建与测试

```bash
go test -count=1 -race ./...
go build -o bin/vcoder-cloudd ./cmd/vcoder-cloudd
```

Agent 内核与 `vcoder-runner` 的修改请提交到 [`agent-core`](https://github.com/curu-labs/agent-core)，发版后在本仓 `go get github.com/curu-labs/agent-core@<版本>` 升级。

基于 [MIT License](LICENSE) 开源。
