<p align="center">
  <img src="docs/assets/elfin-logo-banner.jpg" alt="Elfin" width="640" />
</p>

# Elfin

基于 [`corin`](https://crates.io/crates/corin) `1.2.0` 与 `corin-process` `1.2.0` 的模块化 AI Agent 运行时。

## Quickstart

默认安全姿态为 **写/命令需人工审批**（`EnginePluginConfig` 默认 `ApprovalMode::FailClosedWrites`，底层 `ToolsPluginConfig` 默认 `enable_shell: false`，交互式 `elfin` CLI 默认开启 `shell` 并在每次写文件或执行命令前弹人工审批确认）。通过独立二进制 `elfin`（`elfin-cli` / `cli@1`）交互运行（TTY 自动启用 ANSI TUI，管道/脚本自动切换纯文本 CLI 或 `--json` NDJSON）：

```powershell
$env:DEEPSEEK_API_KEY = "sk-..."

# 1. 默认挂载当前目录工具（只读/搜索直接可用，写操作与 shell 命令均需人工审批确认）
.\elfin
# 或通过 cargo 运行：.\cargo.cmd run --locked --offline -p elfin-cli

# 2. 纯对话模式（不挂载工作区工具）
.\cargo.cmd run --locked --offline -p elfin-cli -- --no-tools

# 3. 挂载指定工作区 + 显式交互审批 + T3 进程隔离（需先构建 elfin-tools-worker）
.\cargo.cmd build --locked --offline -p elfin-tools --bin elfin-tools-worker
.\cargo.cmd run --locked --offline -p elfin-cli -- `
  --workspace . --approve-writes --isolate-tools

# 4. 无头脚本模式（NDJSON 事件流）
.\cargo.cmd run --locked --offline -p elfin-cli -- --json -p "总结当前仓库结构"
```

> 如需关闭 `shell` 工具、持久化会话、切换 OpenAI/Anthropic 预设、指定模型或只读巡检，可加 `--no-shell`、`--session-dir <dir>`、`--provider <deepseek|openai|anthropic>`、`--model <alias>`、`--read-only`，或运行 `cargo run --locked -p elfin-cli -- --help`。可通过 `~/.elfin/settings.json`（`--settings <path>`）或在交互式 CLI 中随时执行 `/settings`（如 `/settings setup`、`/settings base_url <url>`、`/settings api_key <key>`、`/settings model <id>`）持久化配置 `base_url`、`api_key` 与 `model`。

## 核心模块

- **`elfin-ir`**：零异步运行时、零 HTTP、零 Corin 依赖的轻量核心契约 crate（仅依赖 `serde` / `serde_json` / `thiserror`，提供 `AgentEventEnvelope`、`RunRequest`、`RunResult`、`ToolSpec`、`WireModelSummary`、`ErrorPayload` 映射与凭据脱敏原语）。
- **`elfin-contracts`**：Tier-0 跨服务强类型契约 crate，以 `#[corin::service(envelope = "object")]` 声明 `approval@1`、`context@1`、`session@1`、`provider@1`、`tools@1` 与 `engine@1` 的服务 trait 与强类型 `<Trait>Client`，使各服务实现完全解耦。CLI 与 eval 的 Engine 生产路径统一经由 `EngineContractClient` 调用，保留鉴权、拦截、追踪与协作取消。
- **`context@1`（`elfin-context`）**：Tier-1 上下文管理插件，提供 KV-Cache 友好 `CompactionCheckpoint` 投影、确定性 `microCompact` 工具输出折叠、头尾摘要（经 `provider@1::complete`）、有界溢出升级与多语种 token 估算（`prepare` / `on_overflow` / `estimate`），并支持 `Config` 热更新。
- **`provider@1`**：支持 OpenAI Completions / Responses、Anthropic Messages、SSE 流式与工具调用、结构化重试、凭据脱敏与离线 Tape 回放。
- **`tools@1`**：工作区路径约束与核心工具（`read_file`、`read_image`、`search_files`、`write_file`、`edit_file`、`shell`）；基于 `corin-process` 的 T3 子进程隔离（`RemoteToolsPlugin` + `elfin-tools-worker`）；Stdio MCP Client 与 `CompositeToolsPlugin`；工具流式输出。
- **`session@1`**：JSONL 增量追加 + OS 排他文件锁 + 乐观锁 CAS + `list`/`fork`/`delete`/`repair` 与崩溃孤儿工具调用自动修复。
- **`engine@1`**：模块化主循环、`optional_inject` 消费 `context@1`（未挂载时退化为 `PassThroughContextPolicy`，支持 `require_context_service` 强约束）、`approval@1` 审批接入与同块增量无损合并事件信封。
- **`cli@1`（`elfin-cli`）**：独立 `elfin` 入口插件（基于 `crossterm` 实现跨平台 raw-mode 终端输入），支持 TTY 自适应 ANSI TUI、纯文本 CLI、无头 `--json` NDJSON 流与交互式工具审批。
- **`elfin-eval`**：黄金评测集、T3 高并发压测与 soak、一阶 RSI 闭环、二阶性能/KV 优化与零 Docker DeepSWE Meta-RSI 闭环。

详细架构决策见 [`docs/adr/0002-agent-loop-evolution.md`](docs/adr/0002-agent-loop-evolution.md)、[`docs/adr/0003-tools-process-isolation.md`](docs/adr/0003-tools-process-isolation.md) 与 [`docs/adr/0004-context-plugin-extraction.md`](docs/adr/0004-context-plugin-extraction.md)。

## 本地实测快照（DeepSWE 12 题）

2026-12-05 使用 `deepseek-flash` 在 12 题零 Docker DeepSWE 基准上测得的本地参考快照（为避免大体积 JSON 轨迹膨胀仓库，原始轨迹未随仓公开；可用下方 `elfin-eval --swe-eval` 命令自行复现）：

- **`dev`（6 题）**：**4/6 Resolved（66.7%）**，mean F2P **99.45%**，P2P **100%**，LLM KV-Cache 命中率 **99.29%**
- **`heldout`（6 题）**：**5/6 Resolved（83.3%）**，mean F2P **99.16%**，P2P **100%**，LLM KV-Cache 命中率 **99.19%**
- **合计（12 题）**：**9/12 Resolved（75.0%）**，mean F2P **99.3%**，P2P **100%**，KV-Cache 命中率 **99.25%**

## 契约锚点

- **强类型契约与方法矩阵**：`approval@1`、`context@1`、`session@1`、`provider@1`、`tools@1` 与 `engine@1` 全部由 `elfin-contracts` 的 `#[corin::service(envelope = "object")]` 定义并默认通过强类型 `<Trait>Client` 调用；`provider@1` 的 `list_models` / `complete` 为值方法（流面退化为单元素流），`stream` 为流专用方法（`#[stream]`）；`tools@1` 提供 `list` / `execute` 与流专用 `execute_stream`（`#[stream]`），在 T1、T3、MCP 与 Composite 实现间统一；`engine@1` 的 `run` 为值方法，`run_stream` 为流专用方法。
- **凭证安全**：JSON 面仅接受已注册模型别名，拒绝内联模型；对外摘要、`Debug`、错误消息与 Tape 均脱敏密钥与 URL 凭据；默认禁用 HTTP 自动重定向。
- **归因优先级**：仅两级——**宿主 Corin 作用域 (`current_correlation_id()`) → `options.correlation_id`**，不读取 `caller_meta`。
- **错误契约（`corin` ADR 0013 / ADR 0015）**：服务在值面与流面（通过 `StreamSink::fail_error_payload` / `fail_after_drain_payload`）统一返回结构化 `corin::core::ErrorPayload`，并在 T1/T3 `TraceSink` 中保留精确错误码与 `variant_sha256`。Engine 的 DTO 解码与未知方法诊断交由宏标准适配器处理，不再由手写分派特判为 `engine.bad_request`。
- **声明式能力、超时与协作取消**：`EnginePlugin` 静态声明 `optional_inject`；主循环通过 `CallOptions::with_cancel` 与 `CallOptions::with_timeout` 跨 T1/T3 传播运行取消与单工具截止时间；阻塞 I/O 统一经 `corin::core::run_blocking_io` 卸载。
- **受管并发**：异步任务全部经 `Ctx::spawn_scoped` 绑定到所属 fiber 生命周期，生产源码裸 `spawn` 受 `xtask arch` 白名单守卫。
- **流式终态**：Provider 流以唯一 `Done` 或 `Error`（含 `partial`）领域事件结算；`Error` 后还必须以结构化传输 `Err` 关闭，不得将错误事件后的 EOF 当作成功。Engine 的 `RunFailed` / `RunCancelled` 仍是领域终态，传输错误单独通过流 `Err` 传播。
- **同步原语纪律与锁序审计（`corin` ADR 0016）**：所有 T1 插件与宿主生产代码统一使用 `corin::core::sync::{Mutex, RwLock, Condvar}`（毒化不传播，调试构建与 `--release --features corin/lock-audit` 自动检测跨锁类反转与同锁类无序嵌套）；测试跨任务握手禁止边沿触发的 `notify_waiters()`，统一采用电平触发 `Latch`；两条规则均由 `xtask arch` 硬门禁守护。
- **T3 进程隔离边界**：`RemoteToolsPlugin` 提供故障域、资源上限与凭据隔离，**不是** OS 安全沙箱，不得宣称为沙箱。

## 构建与门禁

跨平台标准命令（CI、Linux、macOS 及标准 Windows 环境均直接使用 `cargo`）：

```sh
cargo fmt --all -- --check
cargo run --locked -p xtask -- arch
cargo run --locked -p xtask -- test
cargo clippy --workspace --all-targets --locked -- -D warnings
cargo build --release --locked -p elfin-cli --bin elfin
cargo build --release --locked -p elfin-tools --bin elfin-tools-worker
```

> **Windows GNU + 中文工作区路径可选包装**：如在 Windows GNU 工具链且仓库位于非 ASCII 路径下，可用 `.\cargo.cmd ...` 替代 `cargo ...`（默认将 `CARGO_TARGET_DIR` / `CARGO_HOME` 指向纯 ASCII 缓存目录，支持通过 `CORIN_CACHE_BASE` 覆盖；预热缓存后可追加 `--offline`）。勿对 `Cargo.lock` 执行无过滤 `cargo update` 以免引入 `windows-sys >= 0.61`（见 `CONTRIBUTING.md` 中的解除条件说明）。

常用离线与在线评测命令（`elfin-eval`）：

```powershell
# 离线黄金评测 + 调度基准 + KV-Cache 长程基准
.\cargo.cmd run --locked --offline -p elfin-eval -- --bench-iters 5
.\cargo.cmd run --locked --offline -p elfin-eval -- --head-bench

# 在线 DeepSWE 评测与二阶 Meta-RSI（需 DEEPSEEK_API_KEY 或 OPENAI_API_KEY）
.\cargo.cmd run --locked --offline -p elfin-eval -- --swe-eval --swe-split dev --concurrency 3
.\cargo.cmd run --locked --offline -p elfin-eval -- --swe-meta-rsi
```
