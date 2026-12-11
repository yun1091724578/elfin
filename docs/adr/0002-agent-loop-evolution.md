# ADR 0002：Agent 主循环内核、策略平面与持久化契约

- **状态**：Accepted
- **日期**：2026-12-02
- **关联**：`engine@1` 契约、`corin` ADR 0009/0013、README「契约锚点」
- **影响范围**：`crates/agent-ir`、`crates/engine`、`crates/tools`、`crates/session`、`xtask`
- **一句话**：以精简模块化主循环承载契约与预算/取消安全，通过进程内策略 trait 与 `optional_inject` 扩展治理能力，并通过 `xtask arch` 守卫模块分层。

---

## 1. 核心决策

| # | 决策 | 理由 | 被否方案 |
| --- | --- | --- | --- |
| D1 | **决策类扩展用进程内 trait，观察类走 Corin 事件** | `corin` 的 `ctx.emit` 返回 `Option<Dyn>`，无错误通道、无背压，`Mode::Emit` 丢弃返回值；审批/压缩等必须 fail-closed 的介入不能建在广播上 | 全部走 `ctx.emit`（会导致静默失守的审批） |
| D2 | **保持单 async 任务 + `Ctx::spawn_scoped` 并发工具** | 延续 fiber 托管取消与 `cancel_grace_ms` 清理边界，零裸 `spawn` | 引入 actor / 任务图框架 |
| D3 | **轻量拆模块，不造内部 `Port` trait 样板** | `route.rs`、`settle.rs`、`budget.rs` 本身即纯函数/纯状态，零 mock 即可穷举表驱动单测；带 Corin `App` + Tape 的端到端测试运行迅速，无需额外 `Port` 适配层 | 强制抽象多层内部 `Port` trait 导致代码膨胀 |
| D4 | **预算与三态安全留在内核，不重复做传输重试** | `TurnBudget` + 三态工具结算 + 取消留痕是 `engine@1` 内核的核心契约保障；传输层 429/网络重试继续由 `provider@1` 承担，`engine` 只做语义级恢复（截断自愈、`ContextLengthExceeded` 压缩重试） | 预算外置或 engine/provider 双重传输重试 |
| D5 | **版本化线契约，服务键保持 `engine@1`** | `AgentEventEnvelope { v, seq, ts_ms, session_id, run_id, event }` + `#[non_exhaustive]`，避免 `serde(flatten)` 与内部标签冲突；`RunRequest` 携带 `client_run_id`、`parent_run_id`、`resume`；`ToolSpec` 携带 `read_only` | 无信封平铺事件或直接分叉 `engine@2` |
| D6 | **Hot 增量优先无损合并，绝不静默丢字** | `EventSink` 在消费端慢导致通道满时，对同块相邻 `TextDelta`/`ThinkingDelta`/`ToolCallDelta` 做有界**无损合并（coalesce）**，在发送非增量事件或终态前刷出，兼顾不反压流与 UI 不缺字；终态走独立非阻塞 `oneshot` | 允许任意丢弃 `TextDelta` 导致实时画面缺字 |

---

## 2. 引擎模块布局与依赖分层

依赖方向由 `xtask/src/arch/` 与 `xtask/src/arch_hygiene/` 按实际源码动态校验（`plugin → service → {run/*, event, session, tools, policy/*, config, error}`）：

```text
crates/engine/src/
  lib.rs  config.rs  error.rs  plugin.rs  service.rs
  session.rs          async SessionStore (append + CAS) / SessionCoordinator / LRU 淘汰
  tools.rs            FrozenToolCatalog / 屏障分段 / 头尾+单轮+图片截断 / 异步 before_tool & after_tool
  event.rs            EventSink：v=1 信封、单调 seq、同块增量无损合并、终态 oneshot
  policy/
    mod.rs  approval.rs  context.rs（`context@1` 桥接与 `PassThroughContextPolicy` 兜底；完整策略见 ADR 0004 `elfin-context`）  observer.rs  tool.rs
  run/
    mod.rs            FrozenRunPlan / LoopRuntime / execute_run / RunExecution 主循环
    budget.rs         BudgetGuard：收口取消、墙钟、轮次、工具计数判定
    journal.rs        运行时消息日志与检查点投影
    recovery.rs       线兼容降级状态机（`strip_images` / `strip_reasoning`）与溢出重试结算
    route.rs          纯函数 `StopReason × ToolCall` 路由 + 表驱动单测
    turn.rs           ProviderTurn + PartialAccumulator（流消费与增量累加）
    tool_phase.rs     屏障段调度、Ctx::spawn_scoped InFlightTool、cancel_grace 排空、三态结算
    settle.rs         纯终态 Settlement 构造与单出口结算
    state.rs          RunState 与预算/工具统计状态机
```

---

## 3. 核心契约与子系统设计

### 3.1 事件与运行契约（`elfin-ir`）
- `AgentEventEnvelope { v, seq, ts_ms, session_id, run_id, event }` 统一包装所有运行事件，`AgentEvent` 标记 `#[non_exhaustive]` 并提供 `#[serde(other)] Unknown` 向前兼容变体。
- `RunResult` 携带 `{event_seq_start, event_seq_end}`，`RunRequest` 支持 `client_run_id`、`parent_run_id`、`resume`。

### 3.2 工作区工具（`tools@1`，`elfin-tools`）
- 提供受工作区路径约束（非 OS 内核沙箱）的 `read_file`、`read_image`、`search_files`、`write_file`、`edit_file`、`shell`（默认 `enable_shell: false`）。
- `shell` 采用环境变量白名单隔离（`env_clear()` 防止凭据泄漏）、Windows Job Object 进程树/孙进程杀灭、`cmd /D /S /C` 原生引号保留、控制台/ANSI 代码页解码，并通过 `corin_process::run_blocking_io` 卸载阻塞 I/O。
- `fs_tools` 与 `write_tool` 支持 UTF-8 BOM + CRLF/LF 行尾保留、原子临时文件替换（`sync_data` + `MoveFileExW`/`rename`）、`ReadLedger` 先读后改与外部修改 `(len, mtime, content_hash)` 冲突校验、递归 `.gitignore` 规则。

### 3.3 上下文压缩与工具治理
- **KV-Cache 友好上下文策略（`ContextPolicy`，完整实现见 ADR 0004 `crates/context` / `context@1`）**：`CompactionCheckpoint` 持久化至 `SessionRecord` / `SessionAppend` 与 JSONL；大步长切点冻结前缀（跨轮与跨重启逐字节一致）；感知 `provider@1::list_models` 窗口元数据按比例缩放阈值；分语种估算与摘要头尾保留；`Message::User { synthetic: true }` 标记保护推理边界。
- **工具治理与外部审批（`ToolPolicy` + `approval@1` + `read_only_mode`）**：
  - `EnginePlugin::optional_inject()` 静态声明 `["tools@1", "session@1", "approval@1", "context@1"]`；`CorinApprovalProvider` 调用 `approval@1::decide`（默认 `ApprovalMode::FailClosedWrites` + 协作取消传播）。
  - `read_only_mode` 在 `snapshot_tool_catalog` 阶段隐藏非只读工具并在 `before_tool` 二次兜底。
  - O(1) 尾部窗口 doom-loop 防护（周期 1 与周期 2 震荡检测）、碰撞安全的 `{pid}_{seq}` 有界 spill 目录、`AllowWithArgs` 改写审计留痕。

### 3.4 会话持久化与崩溃恢复（`session@1`，`elfin-session`）
- JSONL 增量追加 + 跨进程 OS 排他文件锁（Windows `LockFileEx` / Unix `flock`，支持取消轮询）+ `expected_version` 乐观锁 CAS + 锁校验 O(1) 元数据缓存。
- `SessionJournal::load` 自动修复崩溃遗留孤儿 `ToolCall`（补 `[TOOL_OUTCOME_UNKNOWN]` + `<turn_aborted reason="recovered_crash">`）。

### 3.5 Corin 宿主集成
- 核心插件均实现 `Plugin::config_schema()`；`EnginePlugin` 与 `ToolsPlugin` 实现 `volatile_paths()` + `apply_volatile()` 原地热更新；`elfin-cli` 示范 `Store::set_call_auth_hook` 最小权限调用校验。

---

## 4. 明确不做

- 不做 DAG/工作流编排（属宿主或 workflow 层）；
- 不做分布式租约/心跳、远程会话或跨进程事件（`corin` 单宿主模型，CAS 乐观锁足够）；
- 不做 `engine` 内重复的 HTTP 传输层重试（由 `provider@1` 承担）；
- 不为脱离 Corin 内存 `App` 强造多层内部 `Port` trait 样板。

## 5. 取消传播树、进程终止边界与会话槽位状态

### 取消传播层次

```text
App::close()
  └─ EnginePlugin::effect dispose (有界排空)
       └─ EngineService::cancel_all() / 外部 CallOptions::cancel / engine.cancel(session_id) / 流丢弃
            └─ Run 级 CancelToken (+ BudgetGuard wall-time / turn / cost 硬上限)
                 ├─ Provider 流式请求 (Drop-to-Cancel 断开 HTTP 流)
                 ├─ Tool 级 child CancelToken (受 min(tool_timeout, remaining_wall) 约束)
                 │    ├─ T1 进程内工具：协作式取消（不强杀阻塞系统调用；不回滚已提交写副作用）
                 │    └─ T3 / 子进程工具 (corin-process / shell / proc_start / mcp)：
                 │         NDJSON cancel/shutdown 协议 + OS 进程树终止
                 │         (Windows Job Object KILL_ON_JOB_CLOSE / Unix kill(-pgid, SIGTERM -> SIGKILL))
                 └─ Read-only Observers (100ms 非终态 / 250ms 终态有界超时，超时经 Corin ctx.log(Level::Warn) 落告警)
```

### `SessionSlotState` 状态迁移与对外可见性

| 内部槽位 | 对外 `SessionSnapshot.slot_state` | `is_running` | `can_accept_run()` | 行为语义 |
|---|---|---|---|---|
| 无占位 | `idle` | `false` | `true` | 可立即发起新 `run` / `reset` / `delete` |
| `Running` | `running` | `true` | `false` | 活跃执行中，接受 `steer` 与 `cancel` |
| `Closing` | `settling` | `false` | `false` | 终态已锁定，正在通知终态观察者；拒绝新 `steer` / `run` / `reset` 直至 `SessionRunGuard` 释放 |
| `Resetting` | `resetting` | `false` | `false` | 持久化会话正在重置/删除，拒绝并发 `run` |
