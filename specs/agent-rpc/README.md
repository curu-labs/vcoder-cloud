# Agent & Bot RPC Specification (`specs/agent-rpc/`)

本目录定义 **Desktop 客户端 ↔ 云端控制面（`bot-controld`）↔ 同构执行器（`vcoder-runner`）** 的唯一公开协议契约与黄金测试样本（`golden_vectors.json`）。

## 核心契约原则

1. **出站连接零入站暴露**：桌面本地 Runner 与云端持久 Machine Runner 均主动向控制面发起受鉴权 WSS 连接（`/ws/runner`），沙箱不开任何入站端口。
2. **副作用严格幂等**：所有 `tool.execute` 请求携带稳定 `idempotency_key`（`<session_id>:<turn_id>:<tool_call_id>`），断线重连对账绝不重复执行写操作或 Shell 命令。
3. **单一单调 `seq` 事件源**：会话消息、流式增量、工具输出、统一待办（`approval` / `question` / `takeover`）与队列状态共享单调递增 `seq`；历史快照返回 `snapshot_seq`，实时订阅从 `snapshot_seq + 1` 无缝续接。
4. **向后兼容演进**：桌面安装包发版周期慢于云端滚动更新，协议字段遵循“只增不破坏”原则，变更同步更新测试向量供 Rust / Go / TypeScript 三侧校验。
