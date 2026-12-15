# Elfin 架构与 Corin 契约锚点

Elfin 是基于 **Corin** 的模块化 AI Agent 运行时，严格遵循 Tier-0 → Tier-3 单向 crate DAG、自动 Corin 4 角色分层（`domain → service::core → service → plugin/interceptor`）与可执行架构守卫（`xtask arch`）。

## 1. 核心 Crate 分层

| 层级 | Crate | 职责 |
|---|---|---|
| **Tier-0** | `elfin-fs` | 零外部依赖的文件系统原语（原子写、OS 排他锁、SHA-256、Windows verbatim 路径处理） |
| **Tier-0** | `elfin-ir` | 零异步运行时、零 HTTP、零 Corin 依赖的核心契约（`AgentEventEnvelope`、`RunRequest`/`RunResult`、`ToolSpec`、`CheckObservation`、`PermissionMode`、`SensitivePathPolicy`、`CanonicalJson`、XML 消毒与脱敏） |
| **Tier-0** | `elfin-contracts` | 以 `#[corin::service(envelope = "object")]` 声明 `approval@1`、`permission@1`、`context@1`、`session@1`、`provider@1`、`tools@1` 与 `engine@1` 的服务 trait 与强类型 `<Trait>Client` |
| **Tier-1** | `elfin-permission` (`permission@1`, `approval@1`) | 三模式权限策略核（`Auto`/`AcceptEdits`/`BypassPermissions`）、硬拒绝底线、L1 语义风险分类器、单次决策令牌、宿主 L1 `MethodAllowList` 与 L2 `PermissionCallInterceptor` |
| **Tier-1** | `elfin-context` (`context@1`) | KV-Cache 友好 `CompactionCheckpoint` 投影、确定性 `microCompact` 折叠、Artifact 外部化、头尾结构化摘要、有界溢出升级与多语种 token 估算 |
| **Tier-1** | `elfin-provider` (`provider@1`) | OpenAI Completions/Responses、Anthropic Messages、SSE 流式与工具调用、结构化重试、凭据脱敏、离线 Tape 回放与 `Fiber::update` 零重启热更新 |
| **Tier-1** | `elfin-tools` (`tools@1`) | `ToolRegistry`/`TypedTool`、工作区内置工具、`corin-process` T3 进程隔离（`RemoteToolsPlugin` + `elfin-tools-worker`）、Stdio MCP Client 与 `CompositeToolsPlugin` |
| **Tier-1** | `elfin-session` (`session@1`) | JSONL 增量追加、OS 排他锁、乐观锁 CAS、旁路 Artifact、`list`/`fork`/`delete`/`repair` 与孤儿工具调用修复 |
| **Tier-1** | `elfin-sandbox` | 默认原地 OS 沙箱（AppContainer/Bubblewrap/Seatbelt）、受控出站代理、零信任凭据代理与离线快照批处理事务 |
| **Tier-2** | `elfin-engine` (`engine@1`) | 模块化 Agent 主循环、`optional_inject` 消费 `context@1`、`permission@1`/`approval@1` 治理接入、收敛与预算控制、无损合并事件信封 |
| **Tier-3** | `elfin-host` | 共享 7 层运行时宿主编排（`mount_host_stack`）、L1 RBAC、代理策略解析与受管 `JsonlBatchWriter` |
| **Tier-3** | `elfin-cli` (`cli@1`) | 独立 `elfin` 入口（`crossterm` raw-mode TUI、纯文本 CLI、无头 `--json` NDJSON 流与无状态交互审批） |
| **Tier-3** | `elfin-eval` | 黄金评测集、T3 压测与 soak、一/二阶 RSI 与零 Docker DeepSWE 评测及溯源校验 |

## 2. 架构决策记录（ADR）

- [ADR 0002：Agent 主循环演进](adr/0002-agent-loop-evolution.md)
- [ADR 0003：工具进程隔离（T3）](adr/0003-tools-process-isolation.md)
- [ADR 0004：上下文插件抽取（`context@1`）](adr/0004-context-plugin-extraction.md)
- [ADR 0005：权限治理插件（`permission@1`）与宿主双层强执](adr/0005-permission-plugin.md)
- [ADR 0006：沙箱架构](adr/0006-sandbox-architecture.md)

## 3. Corin 契约锚点（由 `xtask arch` 硬门禁守护）

- **强类型契约与方法矩阵**：所有跨服务契约由 `elfin-contracts` 的 `#[corin::service(envelope = "object")]` 定义并经由强类型 `<Trait>Client` 调用（`provider@1::stream`、`tools@1::execute_stream`、`engine@1::run_stream` 为 `#[stream]` 流方法，其余为值方法）。
- **凭证安全**：JSON 面仅接受已注册模型别名，拒绝内联模型；对外摘要、`Debug`、错误消息与 Tape 均脱敏密钥与 URL 凭据；默认禁用 HTTP 自动重定向。
- **归因优先级**：仅两级——宿主 Corin 作用域 `current_correlation_id()` → `options.correlation_id`，不读取 `caller_meta`。
- **错误契约（Corin ADR 0013 / ADR 0015）**：值面与流面统一返回结构化 `corin::core::ErrorPayload`，在 T1/T3 `TraceSink` 中保留精确错误码与 `variant_sha256`。
- **声明式能力、超时与协作取消**：通过 `CallOptions::with_cancel` 与 `CallOptions::with_timeout` 跨 T1/T3 传播取消与截止时间；阻塞 I/O 统一经 `corin::core::run_blocking_io` 卸载。
- **受管并发**：异步任务全部经 `Ctx::spawn_scoped` 绑定 fiber 生命周期，生产源码裸 `spawn` 受 `xtask arch` 精确调用点白名单守卫。
- **流式终态**：Provider 流以唯一 `Done` 或 `Error` 结算，`Error` 后必须以结构化传输 `Err` 关闭；Engine 的 `RunFailed`/`RunCancelled` 为领域终态，传输错误单独经流 `Err` 传播。
- **同步原语纪律与锁序审计（Corin ADR 0016）**：所有 T1 插件与宿主生产代码统一使用 `corin::core::sync::{Mutex, RwLock, Condvar}`（调试构建与 `--release --features corin/lock-audit` 自动检测锁序反转）；测试跨任务握手禁止边沿触发的 `notify_waiters()`，统一采用电平触发 `Latch`/`watch`。
- **Workspace 安全 Lint SSOT**：根 `Cargo.toml` 的 `[workspace.lints]` 强制 `unsafe_op_in_unsafe_fn = "deny"`、`clippy::undocumented_unsafe_blocks = "deny"`、`clippy::too_many_arguments = "deny"`；各 crate/bin 根文件强制 `#![forbid(unsafe_code)]`（仅 3 处审计 OS FFI 白名单文件使用 `#![deny(unsafe_code)]`）与 `#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]`。
