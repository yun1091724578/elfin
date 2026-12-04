<p align="center">
  <img src="docs/assets/elfin-logo-banner.jpg" alt="Elfin" width="640" />
</p>

# Elfin

基于 [`rust-cordis-sdk`](https://crates.io/crates/rust-cordis-sdk) `0.1.9` 的模块化 AI Agent 运行时，也是 `rust-cordis`「Agent + 模块化服务宿主 + 自演进（RSI）」演进主线的第一真实消费者。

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

## 演进大方向

- **默认可用性与反证测试**：补齐默认 `ProviderContextSummarizer` 装配、显式 `session` 修复入口、异步 spill 写盘，以及 ABI/SSE/JSONL 边界的 fuzz/proptest。
- **T3 载体上提与生态打通**：将 `crates/tools/src/remote` 上提为独立 `rust-cordis-process`；通过 MCP Client 接入外部工具生态；补齐工具流式输出与会话 `list`/`fork`。
- **Eval 驱动基线**：建立离线 Tape + 真实仓库多步任务评测集，以通过率、轮次、token 成本与错误分布校准演进。
- **RSI 最小闭环**：以 `Elfin` 自身 T3 策略/工具 worker 为首个被演化对象，跑通双版本并行金丝雀 + IO Schema 校验 + Trace 归因回滚。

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
