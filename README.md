<p align="center">
  <img src="docs/assets/elfin-logo-banner.jpg" alt="Elfin" width="640" />
</p>

# Elfin

基于 [`rust-cordis-sdk`](https://crates.io/crates/rust-cordis-sdk) `0.2.0` 与 `rust-cordis-process` `0.2.0` 的模块化 AI Agent 运行时，也是 `rust-cordis`「Agent + 模块化服务宿主 + 自演进（RSI）」演进主线的第一真实消费者。

## Quickstart（3 分钟跑通）

默认安全姿态为 **fail-closed**（`EnginePluginConfig` 默认 `ApprovalMode::FailClosedWrites`，`ToolsPluginConfig` 默认 `enable_shell: false`）。本地交互式运行 `chat_repl`：

```powershell
$env:DEEPSEEK_API_KEY = "sk-..."

# 1. 纯对话模式
.\cargo.cmd run --locked -p elfin-engine --example chat_repl

# 2. 挂载工作区工具 + 显式交互审批 + T3 子进程隔离（推荐）
.\cargo.cmd run --locked -p elfin-engine --example chat_repl -- `
  --workspace . --approve-writes --isolate-tools
```

> 如需启用 `shell` 工具、持久化会话或只读巡检，可加 `--session-dir <dir>`、`--read-only` 或查看 [`crates/engine/examples/chat_repl.rs`](crates/engine/examples/chat_repl.rs) 顶部参数说明。

## 已落地能力

- **`provider@1`**：支持 OpenAI Completions / Responses、Anthropic Messages、SSE 流式与工具调用、结构化重试、凭据脱敏与离线 Tape 回放。
- **`tools@1`**：工作区路径约束与核心工具（`read_file`、`read_image`、`search_files`、`edit_file`、`shell`）；基于 `rust-cordis-process` 的 T3 子进程隔离（`RemoteToolsPlugin` + `elfin-tools-worker`）；Stdio MCP Client 与 `CompositeToolsPlugin`；工具流式输出。
- **`session@1`**：JSONL 增量追加 + OS 排他文件锁 + 乐观锁 CAS + `list`/`fork`/`delete`/`repair` 与崩溃孤儿工具调用自动修复。
- **`engine@1`**：模块化主循环、KV-Cache 友好压缩检查点（`ContextPolicy`）、`approval@1` 审批接入与同块增量无损合并事件信封。
- **`elfin-eval`**：黄金评测集、T3 高并发压测与 soak、一阶 RSI 闭环、二阶性能/KV 优化与零 Docker DeepSWE Meta-RSI 闭环。

## 下一步演进主线

1. **DeepSWE 真实任务破零**：强化多处原子编辑、上下文搜索与失败轨迹归因，扩充评测样本以突破 `Resolved 0%`。
2. **独立 `elfin` CLI/TUI 产品化**：将交互能力从 `chat_repl` 示例升级为正式二进制与脚本化无头入口。
3. **Subagent 委托与 OS 级沙箱**：基于 `parent_run_id` 与 `Ctx::spawn_scoped` 落地只读调研子 Agent，并在 T3 worker 上叠加 ADR 0004 OS 沙箱。
4. **Meta-RSI 持续演化流水线**：扩展可演化策略面并产出可复现基准报告。

详细设计决策见 [`docs/adr/0002-agent-loop-evolution.md`](docs/adr/0002-agent-loop-evolution.md) 与 [`docs/adr/0003-tools-process-isolation.md`](docs/adr/0003-tools-process-isolation.md)。

## 契约锚点（`provider@1`）

- **方法矩阵**：`complete`、`stream`、`list_models` 均同时支持 `call_iface` 与 `call_iface_stream`（值方法在流面为单元素流；`stream` 在值面委托给 `complete`）。
- **凭证安全**：JSON 面仅接受已注册模型别名，拒绝内联模型；对外摘要、`Debug`、错误消息与 Tape 均脱敏密钥与 URL 凭据；默认禁用 HTTP 自动重定向。
- **归因优先级**：仅两级——**宿主 Cordis 作用域 (`current_correlation_id()`) → `options.correlation_id`**，不读取 `caller_meta`。
- **错误契约（`rust-cordis` ADR 0004 / ADR 0013）**：`ExternService` 在 `call_iface` 与 `call_iface_stream`（通过 `StreamSink::fail_error`）上统一返回 `cordis::core::ErrorPayload`（与 `cordis::abi::ErrorPayload` 严格同一 `TypeId`），并在 T1 `TraceSink` 中保留精确错误码。
- **声明式能力与协作取消**：`EnginePlugin` 静态声明 `optional_inject`；主循环通过 `CallOptions::with_cancel` 跨 T1/T3 传播运行取消与单工具超时取消。
- **受管并发**：异步任务全部经 `Ctx::spawn_scoped` 绑定到所属 fiber 生命周期，生产源码裸 `spawn` 受 `xtask arch` 白名单守卫。
- **流式终态**：已启动的 `stream` 总是以唯一 `Done` 或 `Error`（含 `partial`）事件结算后关闭。

## 构建与门禁

Windows GNU 工具链请统一通过 `.\cargo.cmd` 执行（避免中文路径与缺失独立 MinGW 链接器问题，且勿对 `Cargo.lock` 执行无过滤 `cargo update` 触发 `windows-sys 0.61`）：

```powershell
.\cargo.cmd fmt --all -- --check
.\cargo.cmd run --locked --offline -p xtask -- arch
.\cargo.cmd run --locked --offline -p xtask -- test
.\cargo.cmd clippy --workspace --all-targets --locked --offline -- -D warnings
```

常用离线与在线评测命令（`elfin-eval`）：

```powershell
# 离线黄金评测 + 调度基准 + KV-Cache 长程基准
.\cargo.cmd run --locked --offline -p elfin-eval -- --bench-iters 5
.\cargo.cmd run --locked --offline -p elfin-eval -- --head-bench

# 在线 DeepSWE 评测与二阶 Meta-RSI（需 DEEPSEEK_API_KEY 或 OPENAI_API_KEY）
.\cargo.cmd run --locked --offline -p elfin-eval -- --swe-eval --swe-split dev
.\cargo.cmd run --locked --offline -p elfin-eval -- --swe-meta-rsi
```
