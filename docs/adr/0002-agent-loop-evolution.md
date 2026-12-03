# ADR 0002：主循环从「单文件 MVP」演进为「精简内核 + 契约先行 + 负载校准的策略平面」

- **状态**：Accepted（Rev 1 — 评审收敛版）
- **日期**：2026-12-02
- **关联**：`engine@1` 契约、`rust-cordis` ADR 0009/0013、README「契约锚点」
- **影响范围**：`crates/agent-ir`（`engine.rs` 事件信封与请求 DTO）、`crates/engine`（模块化内核与 `EventSink`）、`xtask/src/arch.rs`（engine 内部 DAG 守卫）
- **一句话**：先趁零外部消费者窗口钉死事件/请求契约并把 `loop_runner.rs` 拆解为清晰子模块，随即落地真实 `tools@1` 插件，用真实负载校准后续策略平面与 `session@1` 持久化。

---

## 1. 背景与现状（核实版）

早期 Phase 1/2 演进已将主循环正确性与基础存储能力基本稳固：
- 20 组离线 Tape 端到端测试覆盖了多轮工具、规范化 `tool_call_id`、`tool_choice` 首轮作用域、截断自愈、取消三态与 `cancel_grace_ms` 宽限排空、`steer` 零丢失闭环、确定性虚拟墙钟、工具头尾与单轮水填预算；
- `SessionStore` 已升级为基于 `BoxFuture` 的**异步增量 `append` + `expected_version` 乐观锁 CAS**，Turn-1 初始 `User` 延迟至首次提交或 `<turn_aborted>` 落盘（纯追加、零回滚），并支持可选空闲 LRU 淘汰；
- 终态事件（`RunCompleted`/`RunFailed`/`RunCancelled`/`RunBudgetExceeded`）已通过独立非阻塞 `oneshot` 交付，与有界 `mpsc` 解耦。

当前真正卡住演进的剩余债有四项：

| 事实 | 证据 |
| --- | --- |
| `loop_runner.rs` 仍为单文件大状态机 | `loop_runner.rs` 约 1.7k 行，集中了流消费、路由、工具段并发、预算判定（25 处散落 cancel/deadline 检查）、增量持久化与结算；`xtask/src/arch.rs` 硬编码了 7 个必需文件名 |
| 事件面缺版本/序号/统一归属信封 | `AgentEvent` 未标 `#[non_exhaustive]`，10 个变体仅 `RunStarted` 直接带 `run_id`，无 `v` / `seq` / `ts_ms` |
| 高频增量与非终态生命周期共享有界 `mpsc` | `ModelEvent` 逐 token 增量与 `TurnStarted`/`ToolCall*` 同走 `mpsc`，慢消费者会反压 `provider@1` 流 |
| 钩子缝隙尚无外部策略接入点 | `assemble_context`/`before_tool`/`after_tool` 已异步化但仍为私有方法；`ToolSpec` 缺少 `read_only` 元信息；尚无显式 `resume` 入口 |

---

## 2. 核心决策（经源码核实后的收敛结论）

| # | 决策 | 理由 | 被否方案 |
| --- | --- | --- | --- |
| D1 | **决策类扩展用进程内 trait，观察类走 Cordis 事件** | 核实 `rust-cordis/crates/core/src/event.rs`：`dispatch` 返回 `Option<Dyn>`，无错误通道、无背压，`Mode::Emit` 丢弃返回值；审批/压缩等必须 fail-closed 的介入不能建在广播上 | 全部走 `ctx.emit`（会导致静默失守的审批） |
| D2 | **保持单 async 任务 + `Ctx::spawn_scoped` 并发工具** | 延续 fiber 托管取消与 `cancel_grace_ms` 清理边界，零裸 `spawn` | 引入 actor / 任务图框架 |
| D3 | **轻量拆模块，不造 5 套内部 `Port` trait 样板** | `route.rs`、`settle.rs`、`budget.rs` 本身即纯函数/纯状态，零 mock 即可穷举表驱动单测；带 Cordis `App` + Tape 的 20 组全链路测试仅需 0.5 秒，无需为了绕过 `App` 造 5 层 `Port` 适配层 | 强制抽象 5 套内部 `Port` trait 导致代码膨胀 |
| D4 | **预算与三态安全留在内核，不重复做传输重试** | `TurnBudget` + 三态工具结算 + 取消留痕是 `engine@1` 内核的核心契约保障；传输层 429/网络重试继续由 `provider@1` 承担，`engine` 只做语义级恢复（截断自愈、后续 `ContextLengthExceeded` 压缩重试） | 预算外置或 engine/provider 双重传输重试 |
| D5 | **趁零外部消费者窗口一次钉死线契约，键名保持 `engine@1`** | 引入显式信封 `AgentEventEnvelope { v, seq, ts_ms, session_id, run_id, event }` + `#[non_exhaustive]`，避免 `serde(flatten)` 与内部标签冲突；`RunRequest` 预留 `client_run_id`、`parent_run_id`、`resume`；`ToolSpec` 增 `read_only` | 错过窗口后续开 `engine@2` 双份维护 |
| D6 | **Hot 增量优先无损合并，绝不静默丢字** | `EventSink` 在消费端慢导致通道满时，对同块相邻 `TextDelta`/`ThinkingDelta` 做有界**无损合并（coalesce）**，在发送非增量事件或终态前刷出，兼顾不反压流与 UI 不缺字 | 允许任意丢弃 `TextDelta` 导致实时画面缺字 |
| D7 | **先跑通真实 `tools@1`，再以真实负载校准策略平面与 `session@1`** | 避免在没有真实文件/Shell 工具负载前闭门设计 `ContextPolicy` / `ApprovalProvider` / `spill` 导致二次返工 | 先花 10–15 周纯重构引擎不落任何真实工具 |

---

## 3. 目标模块布局（Step A 落地形态）

依赖方向（由 `xtask/src/arch.rs` 强制，不再硬编码文件名）：`plugin → service → {run/*, event, session, tools, config, error}`。

```text
crates/engine/src/
  lib.rs  config.rs  error.rs  plugin.rs  service.rs
  session.rs          async SessionStore (append + CAS) / SessionCoordinator / LRU 淘汰
  tools.rs            FrozenToolCatalog / 屏障分段 / 头尾+单轮+图片截断 / 异步 before_tool & after_tool
  event.rs            EventSink：v=1 信封、单调 seq、同块 Text/Thinking delta 无损合并、终态 oneshot
  run/
    mod.rs            FrozenRunPlan / LoopRuntime / execute_run / RunExecution 主循环（≤ 260 行）
    budget.rs         BudgetGuard：收口取消、墙钟、轮次、工具计数判定
    route.rs          纯函数 `StopReason × ToolCall` 路由 + 24 格表驱动单测
    turn.rs           ProviderTurn + PartialAccumulator（流消费与增量累加）
    tool_phase.rs     屏障段调度、Ctx::spawn_scoped InFlightTool、cancel_grace 排空、三态结算
    settle.rs         纯终态 Settlement 构造与单出口结算
```

---

## 4. 三步务实演进路线

### Step A：锁契约 + 轻量拆内核（立即执行）
- 升级 `xtask/src/arch.rs`：从 `crates/engine/src/` 目录与 `lib.rs` 模块声明动态校验三层 DAG，移除 7 个硬编码文件名。
- 锁定 `agent-ir` 一次性契约：`AgentEventEnvelope { v, seq, ts_ms, session_id, run_id, event }`、`#[non_exhaustive]`、`RunResult.{event_seq_start, event_seq_end}`、`RunRequest.{client_run_id, parent_run_id, resume}`、`ToolSpec.read_only`。
- 将 `loop_runner.rs` 拆分为 `event.rs` + `run/{mod,budget,route,turn,tool_phase,settle}.rs`，补齐 `route.rs` 24 格表驱动单测、`EventSink` 无损合并单测与 `resume` 端到端测试。
- 验收：`run/mod.rs ≤ 260 行`；`fmt` / `clippy -D warnings` / `xtask arch` / `xtask test` 全绿。

### Step B：落地首批真实 `tools@1` 插件（Tier 1，`cordis-agent-tools`）
- 实现工作区路径约束（非 OS 内核沙箱）与 `read_file`、`edit_file`、`search_files`、`shell`（默认 `enable_shell: false` 显式开启），已完成生产级加固：
  - `shell` 默认环境变量白名单隔离（`env_clear()` 防止 API Key/Token 泄漏）、Windows Job Object 进程树/孙进程杀灭、`cmd /D /S /C` `raw_arg` 原生引号保留、Windows 控制台/ANSI 代码页无损解码、受控阻塞 IO 卸载（`blocking::run_blocking_io` 登记于 `xtask arch` 白名单）；
  - `fs_tools` 支持 UTF-8 BOM + CRLF/LF 无损编辑、唯一临时文件 + `sync_data` + `MoveFileExW`/`rename` 原子写、先读后改与外部修改 `(len, mtime, hash)` 冲突校验、递归 `.gitignore` 规则遵守。

### Step C：以真实负载校准策略平面、持久化 `session@1` 与 Cordis 深度集成（已全部落地）
- **KV-Cache 友好上下文策略（`ContextPolicy`）**：`CompactionCheckpoint` 持久化至 `SessionRecord` / `SessionAppend` 与 JSONL；大步长切点冻结前缀（跨轮与跨重启逐字节一致，不重复调用 Summarizer）；模型窗口元数据感知（`provider@1::list_models` 按比例缩放 soft/hard 阈值）；分语种（CJK）+ 固定图片 token 估算；摘要头尾保尾；`Message::User { synthetic: true }` 标记保护 DeepSeek `reasoning_content` 边界。
- **工具治理与外部审批（`ToolPolicy` + `approval@1` + `read_only_mode`）**：
  - `EnginePlugin::optional_inject()` 静态声明 `["tools@1", "session@1", "approval@1"]`；新增 `CordisApprovalProvider` 调用 `approval@1::decide`（`EnginePluginConfig` 默认 `ApprovalMode::FailClosedWrites` + 协作取消传播），支持外部 UI 插件接入审批；
  - 引擎级与请求级 `read_only_mode` 在 `snapshot_tool_catalog` 阶段直接隐藏非只读工具并在 `before_tool` 二次兜底；
  - O(1) 尾部窗口 doom-loop 防护（支持周期 1 与周期 2 `A→B→A→B` 震荡检测）、碰撞安全的 `{pid}_{seq}` 有界 spill 目录、`AllowWithArgs` 改写审计留痕。
- **持久化 `session@1`（Tier 1，`cordis-agent-session`）**：
  - JSONL 增量追加 + 跨进程 OS 排他文件锁（Windows `LockFileEx` / Unix `flock`，支持取消轮询）+ 锁校验 O(1) 元数据缓存 + 受控阻塞 IO 卸载；
  - 引擎侧 `SessionJournal::load` 自动修复崩溃遗留孤儿 `ToolCall`（补 `[TOOL_OUTCOME_UNKNOWN]` + `<turn_aborted reason="recovered_crash">`），`EventSink` 修复慢消费者合并卡滞并支持 `ToolCallDelta` 无损合并与终态不丢字。
- **Cordis 高级能力与向前兼容**：
  - 四个核心插件实现 `Plugin::config_schema()`；`EnginePlugin` 与 `ToolsPlugin` 实现 `volatile_paths()` + `apply_volatile()` 原地热更新；`chat_repl` 示范 `Store::set_call_auth_hook` 最小权限调用校验；`AgentEvent` 增加 `#[serde(other)] Unknown` 向前兼容变体。

---

## 5. 本 ADR 明确不做

- 不做 DAG/工作流编排（属宿主或 workflow 层）；
- 不做分布式租约/心跳、远程会话或跨进程事件（`rust-cordis` 单宿主模型，CAS 乐观锁足够）；
- 不做 `engine` 内重复的 HTTP 传输层重试（由 `provider@1` 承担）；
- 不为“脱离 Cordis 内存 `App`”强造 5 层内部 `Port` trait 样板。
