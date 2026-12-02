# ADR 0001：`cordis-agent-engine` 主循环插件边界与精简 MVP 契约

- **状态**：Accepted（Rev 2）
- **日期**：2026-12-02
- **适用范围**：`cordis-agent-ir`（Tier 0）、`cordis-agent-provider`（复用共享请求信封）、`cordis-agent-engine`（Tier 2）、`xtask/src/arch.rs`
- **基线依赖**：`rust-cordis-sdk 0.1.9`（`default-features = false`，含 `rust-cordis` ADR 0013 三平面能力：`Plugin::optional_inject`、统一 `cordis::core::ErrorPayload` + T1 `TraceSink` 精确错误码、`CallContext` / `CallOptions::with_cancel` / `OP_CANCEL`）

---

## 1. 背景与目标

`cordis-agent` 已完成 Tier 0 纯契约层（`cordis-agent-ir`）与 Tier 1 模型提供层（`cordis-agent-provider`，服务键 `provider@1`），并已迁移到 crates.io 正式版 `rust-cordis-sdk 0.1.8`。

本 ADR 旨在开工前钉死可替换主循环插件 `cordis-agent-engine`（服务键 `engine@1`）的架构边界、运行请求与事件契约、异常/取消/截断/抢占状态机不变式，将首期收敛为**全离线 Tape 回放可验收的精简 MVP**，同时为 Phase 2 钩子与外部会话存储预留清晰演进缝隙。

---

## 2. 架构决策

### 决策 1：纯 Cordis 服务契约解耦与单次 `run` 冻结（KV Cache & Thinking 一致性）

- `cordis-agent-engine` 位于 **Tier 2**，仅依赖：
  - `cordis-agent-ir`（Tier 0）
  - `rust-cordis-sdk 0.1.8`（`default-features = false`）
  - 基础运行时/序列化依赖（`tokio` 禁止 `full`、`serde`、`serde_json`、`thiserror`）
- **`xtask/src/arch.rs` 强制禁止 `cordis-agent-engine` 编译期依赖**：
  - `cordis-agent-provider`、`cordis-agent-tools`、`cordis-agent-session`
  - `rust-cordis-host`、`cordis-agent-cli`、`cordis-agent-tui`
  - （集成测试仅允许通过 `[dev-dependencies]` 引入 `cordis-agent-provider` 的 `TapeReplayTransport` 与 `ProviderPlugin`）
- 主循环全部通过 Cordis 服务接口协作：
  - 必需依赖：`Plugin::inject()` 声明 `Inject::of(&["provider@1"])`，经 `Ctx::call_iface_stream_with("provider@1", 1, "stream", ..., CallOptions::new().with_cancel(run_cancel))` 调用，将显式运行取消与 `AsyncStream::drop`（Drop-to-Cancel）统一传播至 T1 `CallContext::cancel()` 与 T2 `OP_CANCEL`，并自动继承 `correlation_id`、结构化 ADR 0004 `ErrorPayload` 与 T1 `TraceSink` 精确错误码追踪。
  - 可选依赖：`Plugin::optional_inject()` 静态声明 `["tools@1"]`（挂载前即可被 `Capabilities` / `inspect` / `loader.report` / `MethodAllowList` 审阅，挂载后由内核硬封闭；未挂载时退化为纯对话模式，模型工具列表为空）。
- 将 `provider@1` 请求信封（`ProviderCallRequest`）上移至 `cordis-agent-ir`，由 `provider` 与 `engine` 共同复用，消除手拼 JSON 漂移。
- 延续 `xtask arch` **零裸 `spawn` 守卫**：所有后台任务一律通过 `Ctx::spawn_scoped` / `Fiber::spawn_scoped` 绑定到宿主 fiber 生命周期。
- **单次 `run` 前缀与配置冻结不变式**：
  - 同一次 `run` 的全部轮次内，`model` 别名、`provider_options`（含 Anthropic `thinking` / `reasoning_effort` 配置，避免工具循环中途变更导致 thinking 被静默关闭与缓存失效）、`system_prompt` 以及排序后的 `tools@1::list` 快照**全部冻结不变**，且禁止向 `system_prompt` 注入动态时间戳或轮次计数，以最大化 KV Cache 命中率。

### 决策 2：Session 归属、内存生命周期与 `provider@1` 重载影响

- MVP 阶段**不新建 `cordis-agent-session` crate 或 `session@1` 服务**。
- `cordis-agent-engine` 内部通过窄 `SessionStore` trait（`load` / `save` / `reset`）操作会话，默认使用按 `session_id` 隔离的 `InMemorySessionStore`：
  - **单会话串行**：同一 `session_id` 同时最多允许 1 个活跃 `run`；并发提交立即 fail-closed 返回 `engine.session_busy`。活跃槽位由 **RAII `SessionRunGuard`** 持有，无论正常退出、取消还是 panic 均保证释放。
  - **容量边界**：内存会话总数受 `EnginePluginConfig::max_sessions`（默认 `1024`）限制，超限创建新会话返回 `engine.resource_exhausted`。
  - **`system_prompt` 归属**：Session 持久化 `system_prompt: Option<String>`——首次 `run` 写入（缺省回退 `EnginePluginConfig::default_system_prompt`），后续 `run` 传 `None` 沿用会话既有值，传 `Some(new)` 时更新（仅在两次独立 `run` 之间生效，单次 `run` 内冻结；变更会使 KV Cache 前缀失效）。
- **已核实的 Cordis 重载生命周期边界**：
  - 因 `engine` 声明 `Inject::required(["provider@1"])`，按 `rust-cordis` 依赖激活语义（`store.rs`），当 `provider@1` 被卸载或重新挂载时，Cordis 会连带卸载并重启 `engine` fiber，导致默认的内部 `InMemorySessionStore` 会话全部清空。
  - MVP 明确接受默认内存态的这一限制（这也是 Phase 2 抽离持久化 `session@1` 的直接动因）；同时 `EnginePlugin::with_session_store(Arc<dyn SessionStore>)` 允许宿主在需要跨重载保活时从外部传入共享内存或自定义存储实例。

### 决策 3：最小 `tools@1` 契约、屏障分段并发、三态工具结果与安全上限

- `cordis-agent-ir` 新增最小工具契约 DTO：
  - `ToolSpec { definition: ToolDefinition, #[serde(default)] parallel_safe: bool }`（默认 `false`，保守串行）
  - `ToolExecutionRequest { tool_call_id: String, name: String, arguments: Value, #[serde(default, skip_serializing_if = "Option::is_none")] timeout_ms: Option<u64> }`
  - `ToolExecutionOutput { content: Vec<UserContent>, #[serde(default)] is_error: bool }`
- `tools@1` 在 MVP 暴露 2 个 `call_iface` 值方法（流式工具进度输出延后）：
  - `list`：`{}` → `Vec<ToolSpec>`（在 `run` 启动时拉取一次并冻结，按 `definition.name` 字典序稳定排序，检测重名工具立即 fail-closed 返回 `engine.protocol`）
  - `execute`：`ToolExecutionRequest` → `ToolExecutionOutput`
- **调度与结果不变式**：
  1. **屏障分段并发**：将本轮有效 `ToolCall` 序列切分为连续段——连续 `parallel_safe == true` 并发执行（受 `max_parallel_tools` 限制，默认 `8`），任意 `parallel_safe == false` 独占成为串行屏障段。
  2. **按下标槽位收集**：结果槽位按调用数组下标 `0..calls.len()` 绑定并按模型原序提交，绝不用 `tool_call_id` 做 map key，防止模型同轮输出重复 `tool_call_id` 互相覆盖。
  3. **三态工具结果语义（严格区分未执行与结果未知）**：
     - **已完成**：保留真实 `ToolResultMessage`；未知工具名、`parse_error.is_some()` 坏参数、`tools@1` 未挂载或工具返回错误均转为 `is_error: true` 的 `ToolResultMessage` 回喂模型自愈。
     - **未启动（`TOOL_NOT_STARTED`）**：因 `steer`、`cancel`、`max_wall_time_ms` 或 `Length` 截断而**尚未发起执行**的工具，补齐合成 `ToolResultMessage { is_error: true }`，明确前缀 `[TOOL_NOT_STARTED]` 及原因，告知模型未产生副作用。
     - **执行中被中止（`TOOL_OUTCOME_UNKNOWN`）**：**已经发起执行**但在飞期间被 `cancel`、单工具超时或 `max_wall_time_ms` 中止的工具，补齐合成 `ToolResultMessage { is_error: true }`，明确前缀 `[TOOL_OUTCOME_UNKNOWN]` 及耗时（如 `aborted after {elapsed}ms; side effects may have partially occurred — verify current state before retrying`），防止模型盲目重跑重复副作用。
  4. **单工具超时与取消边界**：
     - 每次工具调用的有效超时为 `min(effective_tool_timeout_ms, 剩余 max_wall_time_ms)`，并写入 `ToolExecutionRequest.timeout_ms` 透传给工具提供方。
     - **取消契约边界**：`tools@1::list` 与 `tools@1::execute` 均通过 `Ctx::call_iface_with(..., CallOptions::new().with_cancel(tool_cancel))` 传递派生自 `run_cancel` 的子取消令牌（单工具超时到期同样立即触发 `tool_cancel.cancel()` 与 Drop-to-Cancel），将协作取消统一传播至 T1 `CallContext::cancel()` 与 T2 `OP_CANCEL`（`sdk::Ctx::on_cancel`），同时继续透传 `ToolExecutionRequest.timeout_ms`（流式 stdout 进度输出留至 Phase 2）。
  5. **分级输出与图片字节上限**：单条 `ToolExecutionOutput` 文本总字节数超过 `max_tool_output_bytes`（默认 `32 KiB`，最小 `1 KiB`）时在 UTF-8 字符边界做头尾（40%/60%）安全截断；单轮所有工具输出总字节数超过 `max_turn_tool_output_bytes`（默认 `128 KiB`）时按模型调用序确定性水填裁剪；单条工具图片载荷受 `max_tool_image_bytes`（默认 `4 MiB`）约束，防止单条或多条巨型日志/截图打爆上下文或 OOM。

### 决策 4：工具触发条件、完整 `StopReason` 路由表、取消可见标记与权威层历史不变式

- **MVP 明确不做流式投机执行**：工具仅在 `provider@1::stream` 交付终态 `AssistantMessageEvent::Done` 后按以下规则触发。
- **核心触发原则（修复 `finish_reason: "stop"` 兼容端点坑）**：
  - **是否进入工具阶段由消息中是否存在 `incomplete == false` 的完整 `ToolCall` 块决定，而非仅看 `stop_reason == ToolUse`**（已核实 `openai_completions.rs:496-506` 会把 vLLM/Ollama/中转返回的 `finish_reason: "stop"` + `tool_calls` 映射为 `StopReason::Stop`）。
- **8 种 `StopReason` 完整路由表**：

  | `Done.message.stop_reason` | 存在 `incomplete == false` 的 `ToolCall` | 存在 `incomplete == true` 的 `ToolCall`（无完整调用） | 无任何 `ToolCall` |
  | --- | --- | --- | --- |
  | `Stop` / `ToolUse` | 剥离任何混杂的 `incomplete == true` 块，提交 assistant，进入工具阶段（先经预算与 `steer` 判定） | 视为协议/截断异常：若 `ToolUse` 则不落盘发 `RunFailed(Protocol)`；若 `Stop` 则按下方 `Length` 截断反馈或 `Protocol` 处理 | `ToolUse` → **协议错误**（不落盘，`RunFailed(Protocol)`，防空转）；`Stop` → 提交 assistant，原子检查 `steer`，空则 `RunCompleted(Stop)` |
  | `Length` | **绝不执行工具**；剥离所有 `incomplete == true` 块；对已闭合 `ToolCall` 按序补齐 `[TOOL_NOT_STARTED] response truncated by max_tokens; not executed`；若存在被剥离的 `incomplete == true` 块则追加一条 `<tool_call_truncated>` 用户反馈消息；**若剩余 turn 预算 > 0 则继续下一轮自愈**（Pi 语义），否则发 `RunBudgetExceeded(MaxTurns)` | 剥离 `incomplete == true` 块（保留剩余文本/思考块，非空才落盘），追加 `<tool_call_truncated>` 用户反馈告知模型“工具参数因 `max_tokens` 被截断、未执行，请拆分或缩短参数重试”；**若剩余 turn 预算 > 0 则继续下一轮**，否则 `RunBudgetExceeded(MaxTurns)` | 正常落盘文本，发 `RunCompleted(Length)` |
  | `Refusal` / `ContentFilter` | 绝不执行工具；剥离全部 `ToolCall` 块（剩余非空才落盘），发 `RunCompleted` | 剥离全部 `ToolCall` 块（剩余非空才落盘），发 `RunCompleted` | 正常落盘，发 `RunCompleted` |
  | `PauseTurn` | 存在完整客户端 `ToolCall` 时执行工具（防止悬空调用） | 剥离 `incomplete == true` 块并按 `Length` 截断处理 | 正常落盘，发 `RunCompleted(PauseTurn)`（MVP 由上层决定是否续跑） |
  | `Error` / `Aborted`（异常出现在 `Done` 中） | 视同流失败：不落盘，发 `RunFailed(Protocol)` | 视同流失败：不落盘，发 `RunFailed(Protocol)` | 视同流失败：不落盘，发 `RunFailed(Protocol)` |

  > 注：核对 `crates/provider/src/transform.rs:286-290` 可知 `transform_messages` 会跳过 `incomplete == true` 的 `ToolCall` 并丢弃对应 `ToolResult`，因此 `Length` 截断恢复必须**剥离 `incomplete == true` 块并通过 `<tool_call_truncated>` 用户消息反馈给模型**，不能把反馈绑定在 `incomplete == true` 的 `ToolResult` 上，否则模型下一轮将完全看不见截断提示。

- **不变式 4.1（取消留痕 vs 首轮传输失败回滚）**：
  - **显式取消（`cancel` / 流 drop / `max_wall_time_ms` 硬截止）——只追加、不回滚历史（Codex `#9042` / PR `#9043`）**：
    - 流阶段被取消：立即 `drop(AsyncStream)` 同步中止上游流，`partial` 仅通过终态事件上报、不作为正常 assistant 落盘；**保留本轮已追加的 `User` 输入及此前已提交轮次**，并追加一条模型可见的用户标记消息（`<turn_aborted reason="...">Previous turn was interrupted before completion. Any tool marked TOOL_OUTCOME_UNKNOWN may have partially executed; verify current state before continuing.</turn_aborted>`），避免下一轮模型盲目重复执行被中断计划。
    - 工具阶段被取消：保留已完成工具结果，按决策 3 三态规则分别补齐 `[TOOL_OUTCOME_UNKNOWN]`（在飞被中止）与 `[TOOL_NOT_STARTED]`（未启动），再追加上述 `<turn_aborted>` 标记消息。
  - **首轮 `RunFailed`（0 轮已提交时的传输/鉴权/协议失败）**：
    - 若本次 `run` 在**任何轮次都未提交过 `AssistantMessage` 且非用户取消**的情况下直接以 `RunFailed` 结束（含上游 `provider@1` 未发终态事件就提前 EOF），则回滚本次 `run` 尚未获得任何响应的 `User` 输入（避免调用方重试 `run` 时堆叠重复 `User` 消息，MVP 暂不单设 `continue` 方法）；一旦第 1 轮已提交过 `AssistantMessage`，后续轮次 `RunFailed` 绝不回滚已提交历史。
- **不变式 4.2（引擎权威性声明）**：
  - `engine` 维护的历史不变式（无悬空 `tool_call_id`、严格调用序、无未闭合 `incomplete == true` 工具块）是**唯一权威**；`provider/src/transform.rs` 的修复逻辑仅作为面向外部直接调用 `provider@1` 时的兜底。
  - 单元测试与集成测试必须直接断言 `get_session()` 返回的原始 `messages` 满足上述全部不变式，绝不依赖 `transform_messages` 掩盖引擎缺陷。
- **未来演进前置约束（Phase 2+ 若引入投机执行）**：
  - 仅允许对显式标注只读、通过 `before_tool` 审批钩子且 `parallel_safe == true` 的工具启用投机执行；若流最终以 `Error` / `Cancelled` 收尾，assistant 与投机结果均不写入历史（或明确标记中断）。

### 决策 5：单队列 + 原子安全边界 `steer`、晚到处理与未消费退回

- MVP 仅提供**有界单队列 + `steer`**（默认容量 `max_steer_queue = 16`，满返回 `engine.queue_full`；延后 `followUp` / `inject` / `claim`）。
- **跳过未启动工具的显式取舍**：
  - MVP 选择 **安全边界跳过未启动工具**：当用户在多工具批次中途发 `steer` 时，通常意味着模型规划已跑偏；等待当前正在执行的屏障段收敛（不撕裂在飞副作用），随后跳过其余未启动工具（按 `[TOOL_NOT_STARTED]` 补齐），立即 drain-all 追加全部待处理 `steer` 消息进入下一轮，兼顾止损速度与副作用安全。
  - （注：Pi 较新版本偏向等待整轮结束再注入；二者均合理，本 ADR 显式选定“屏障段后跳过未启动工具”以便尽快纠偏。）
- **3 个边界与竞态契约**：
  1. **原子退出检查点（杜绝 Codex 丢消息竞态）**：模型以 `Stop` 结束且无有效工具时，**在同一把 session 互斥锁内原子检查待处理 `steer` 队列与释放活跃 run 槽位**——队列非空则 **drain-all 顺序取出**并继续下一轮；队列为空才释放槽位并发 `RunCompleted`。
  2. **晚到 `steer`**：若 `steer` 在 `run` 已完成释放槽位之后才到达，明确返回 `engine.session_not_found`，由上层调用方直接发起新一轮 `run`（不隐式降级为 `followUp`，保持语义单一）。
  3. **异常退出退回（Pi 输入框退回语义）**：当 `run` 因 `Failed` / `Cancelled` / `BudgetExceeded` 结束时，清空会话内排队 `steer` 并在 `RunResult.unconsumed_steers: Vec<Vec<UserContent>>` 中完整退回给调用方，不静默丢弃用户输入。
- **`cancel(session_id)` 立即中止**：
  - 每次 `run` 用 `CancelToken::link_all` 联动：`Ctx::generation_cancel_token()` + 本次 `run` 的 `run_cancel`（`cancel` 方法或流消费端 drop 触发） + 可选外部 `CancelToken`。

### 决策 6：`TurnBudget` 精确边界、上下文溢出与 Phase 2 钩子挂载点位

- **内置 `TurnBudget`**（置于 `cordis-agent-ir`，静态校验拒绝 0 值）：
  ```rust
  pub struct TurnBudget {
      pub max_turns: u32,                // 默认 50（> 0，适配编码任务）
      pub max_tool_calls: u32,           // 默认 200（> 0）
      pub max_wall_time_ms: Option<u64>, // 默认 None（拒绝 Some(0)）
  }
  ```
- **精确边界语义**：
  - **`max_turns`**：发起每轮 `provider@1` 前检查 `turns_executed >= max_turns`；此外当本轮已是第 `max_turns` 轮且模型返回需进入工具阶段的 `ToolCall` 时，因已无下一轮模型预算消费工具结果，**不执行该批工具、不落盘该条 assistant 消息**，直接发 `RunBudgetExceeded(MaxTurns)`。
  - **`max_tool_calls`**：进入工具阶段前检查 `tool_calls_executed + batch.len() > max_tool_calls`；若超额，**整批不执行、不落盘该条 assistant 消息**，直接发 `RunBudgetExceeded(MaxToolCalls)`（零半截副作用、零悬空 ID）。
  - **`max_wall_time_ms`（硬截止）**：到期立即触发硬中断——流阶段 drop `AsyncStream` 不落盘 `partial`；工具阶段中止在飞工具并按三态规则补齐 `[TOOL_OUTCOME_UNKNOWN]` / `[TOOL_NOT_STARTED]` 及 `<turn_aborted reason="wall_time_budget_exceeded">` 标记，随后发 `RunBudgetExceeded(WallTime)`。
- **语义错误与上下文溢出边界**：
  - 传输重试继续完全由 `provider@1` 承担；透传出的 `ContextLengthExceeded` / `Auth` / `RateLimited` / `Protocol` 在 MVP 直接发 `RunFailed` 退出。
  - **MVP 显式接受**：因 MVP 不做上下文压缩，发生 `ContextLengthExceeded` 后会话历史只增不减，调用方需显式调用 `reset_session` 恢复（自动压缩归 Phase 2）。
- **Phase 2 钩子挂载点位（MVP 不执行，但主循环状态机按这 4 个清晰节点分层，保证 Phase 2 无需重写状态机）**：
  1. `assemble_context`：每轮组装 `Context` 发送给 `provider@1` 前（未来挂 `microCompact` / 上下文压缩）；
  2. `before_tool`：调度单个工具调用前（未来挂工具审批/权限拦截）；
  3. `after_tool`：工具产出 `ToolExecutionOutput` 后、写入历史前（未来挂结果脱敏/大输出落盘引用）；
  4. `on_turn_end`：单轮结算并检查是否继续下一轮前（未来挂观测与自定义停止/续跑策略）。

### 决策 7：`engine@1` 双面契约、完整 Schema、事件流与测试确定性

`EnginePlugin` 在 Cordis 注册 `"engine@1"`（静态声明 `optional_inject = ["tools@1"]` 与 `version`），同时提供 T1 强类型 `EngineService::of(&ctx)` 与 `ExternService` JSON/流面（`trace_native_calls() == true`、`is_async_stream() == true`、`stream_window() == 64`、统一 `cordis::core::ErrorPayload` 且 T1 `TraceSink` 保留精确错误码、`CallContext::cancel()` 接入 `run` 值/流面取消、两级 `correlation_id` 优先级：`current_correlation_id()` → `request.provider_options.correlation_id`）：

- **入参 Schema（全部 `#[serde(deny_unknown_fields)]`）**：
  - `RunRequest { session_id: String, input: Vec<UserContent>, model: Option<String>, system_prompt: Option<String>, tool_choice: Option<ToolChoice>, provider_options: WireStreamOptions, budget: Option<TurnBudget>, tool_timeout_ms: Option<u64> }`（`session_id` 与 `input` 必须非空；`model` 仅允许模型别名，缺省回退 `EnginePluginConfig::default_model` 再回退 `provider@1` 默认模型；`budget` 与 `tool_timeout_ms` 均可在单次 `run` 覆盖默认配置并接受非零校验）
  - `SteerRequest { session_id: String, content: Vec<UserContent> }`（均非空）
  - `CancelRequest { session_id: String }` / `SessionRequest { session_id: String }`
- **`EnginePluginConfig`**（`Plugin::validate()` 静态校验 + `Plugin::config_schema()` JSON Schema + `Plugin::volatile_paths()` 原地热更新）：
  - `default_model: Option<String>`、`default_system_prompt: Option<String>`、`default_budget: TurnBudget`、`max_parallel_tools: usize`（默认 `8`，`>= 1`）、`max_tool_output_bytes: usize`（默认 `32_768`，`>= 1024`）、`max_turn_tool_output_bytes: usize`（默认 `131_072`，`>= 1024`）、`max_tool_image_bytes: usize`（默认 `4_194_304`，`>= 1024`）、`default_tool_timeout_ms: Option<u64>`（默认 `Some(60_000)`，拒绝 `Some(0)`）、`cancel_grace_ms: u64`（默认 `200`）、`max_steer_queue: usize`（默认 `16`，`>= 1`）、`max_sessions: usize`（默认 `1024`，`>= 1`）、`max_concurrent_runs: usize`（默认 `64`，`>= 1`）、`store_timeout_ms: u64`（默认 `10_000`，`>= 1`）、`event_channel_capacity: usize`（默认 `64`，`>= 1`）、`read_only_mode: bool`（默认 `false`）、`approval_mode: ApprovalMode`（默认 `auto`）。
- **方法矩阵**：

  | 方法 | `call_iface`（值面） | `call_iface_stream`（流面） |
  | --- | --- | --- |
  | `run` | 返回 `RunResult`（含 `status`、`stop_reason`、`budget_reason`、`error: Option<EngineError>`、`final_message`、`turns`、`tool_calls`、饱和累计 `usage`、`unconsumed_steers`；注：业务终态包裹在 `Ok(RunResult)` 中以携带完整账本，Cordis `TraceSink` 对 `engine@1.run` 记 `Outcome::Ok`，业务成败以 `RunResult.status` 为准） | 推送 `AgentEvent` 序列，非终态走有界通道、唯一终态走独立非阻塞 `oneshot` 通道防背压死锁 |
  | `steer` | 返回 `SteerOutcome { accepted: true, queued }`（无活跃 run 返回 `engine.session_not_found`，队满返回 `engine.queue_full`） | 单元素流 |
  | `cancel` | 幂等取消活跃 run，返回 `CancelOutcome { cancelled }` | 单元素流 |
  | `get_session` | 返回 `SessionSnapshot { session_id, system_prompt, messages, is_running }` | 单元素流 |
  | `reset_session` | 清空空闲会话（运行中拒绝返回 `engine.session_busy`） | 单元素流 |

- **事件流、背压与消费端丢弃语义**：
  - `AgentEvent`：`RunStarted` / `TurnStarted` / `ModelEvent` / `ToolCallStarted` / `ToolCallFinished` / `SteerApplied` + **唯一终态事件四选一**（`RunCompleted` / `RunBudgetExceeded` / `RunCancelled` / `RunFailed { error: EngineError, .. }`）。
  - **显式说明**：`ModelEvent` 中透传的 `provider@1` `Done` / `Error` **不是** `engine@1` 的终态事件；调用方仅以四选一的 `Run*` 事件判定运行结束。
  - **背压与丢弃**：主循环运行在 `Fiber::spawn_scoped` 托管任务中，非终态事件通过有界通道（默认 64）推送并受 `cancel` 与 `max_wall_time_ms` 约束，唯一终态事件通过独立非阻塞 `oneshot` 交付（确保慢消费者下触发 `cancel` / `App::close()` / `provider@1` 重载永不死锁且绝不丢失终态事件）；消费端提前 drop `AsyncStream`（或 `EngineEventStream`）触发 `run_cancel` 并由托管任务结算三态历史与释放 `SessionRunGuard`。
- **ADR 0004 `ErrorPayload` 错误码**：
  - `engine.bad_request` / `engine.config` / `engine.session_busy` / `engine.session_not_found` / `engine.queue_full` / `engine.resource_exhausted` / `engine.cancelled` / `engine.provider_error` / `engine.protocol` / `engine.lifecycle_unavailable`。
- **`Usage` 累计口径**：累加所有已结算轮次以及终态失败/取消时若存在的 `partial.usage`（饱和加法防溢出）。
- **测试确定性**：`EngineService` 支持注入时钟（`Clock`）与 `run_id` 生成器（默认系统毫秒时钟 + 原子递增 `run-{n}`），便于离线 Tape 回放确定性比对历史。

---

## 3. 明确延后项（Out of Scope for MVP）

- 流式投机工具执行
- `ResourceKeyed` 细粒度路径/锁并发分类
- `followUp` 双队列、`inject`、`claim` 归还与 `continue`（`agentLoopContinue`）方法
- `microCompact`（确定性版本号 + KV Cache 单调断点）与自动上下文压缩
- 4 个 Phase 2 钩子的实际 Cordis 事件派发（工具审批、大输出卸载、重复失败检测等）
- JSONL / SQLite 持久化、独立 `session@1` 服务、跨 ABI 流式可取消工具、对外 JSON-RPC 协议、维护模式

---

## 4. MVP 验收标准（全离线 Tape 回放 + CI 门禁）

1. **多轮工具、前缀冻结与屏障并发**：验证 `tools@1::list` 单次快照且按 `name` 稳定排序、重名工具 fail-closed；连续 `parallel_safe == true` 并发（受 `max_parallel_tools` 限制）、`parallel_safe == false` 串行屏障；同轮重复 `tool_call_id` 按下标收集不互盖；结果严格按模型顺序落盘。
2. **工具自愈、超时与输出上限**：未知工具、`parse_error` 坏参数、`tools@1` 未挂载、单工具超时（`tool_timeout_ms` 透传并标 `[TOOL_OUTCOME_UNKNOWN]`）、超大输出 UTF-8 安全截断（`max_tool_output_bytes`）。
3. **`StopReason` 完整路由与 `Length` 自愈**：`Stop` 带完整 `ToolCall`（兼容网关场景）正常执行工具；`ToolUse` 0 调用报 `Protocol`；`Length` 带截断/闭合 `ToolCall` 剥离 `incomplete == true`、对闭合调用补 `[TOOL_NOT_STARTED]`、追加 `<tool_call_truncated>` 并自动继续下一轮自愈（受 `max_turns` 兜底）；`Refusal` / `PauseTurn` 正常收尾；无终态事件 EOF 报 `Protocol`。
4. **取消留痕与三态工具结算**：流中途取消与工具中途取消均不回滚历史、分别标 `[TOOL_OUTCOME_UNKNOWN]` 与 `[TOOL_NOT_STARTED]` 并追加 `<turn_aborted>`；首轮 `RunFailed` 回滚孤立 `User` 输入，第 2 轮 `RunFailed` 保留第 1 轮已提交历史；消费端提前 drop `AsyncStream` 触发取消并释放会话锁；所有断言直接检查 `get_session()` 原始 `messages`（不依赖 `transform_messages` 兜底）。
5. **`steer` 三时机、原子退出边界与退回**：流生成中、工具段中、`Stop` 原子退出边界投递 `steer`；队列满返回 `engine.queue_full`；run 结束后晚到 `steer` 返回 `engine.session_not_found`；异常退出在 `RunResult.unconsumed_steers` 完整退回排队内容。
6. **预算与生命周期**：`max_turns`（含末轮 `ToolUse` 不产生无意义副作用）、`max_tool_calls`（整批拒绝）、`max_wall_time_ms`（硬截止）；`App::close()` / 插件卸载排空在飞 run 且零残留；验证 `provider@1` 重新挂载时内存会话清空与 `EnginePlugin::with_session_store` 跨重载保活；T1 `TraceSink` 归因与注入时钟/ID 确定性回放。
7. **架构与质量门禁**：
   - `xtask/src/arch.rs` 登记 `cordis-agent-engine`（Tier 2）并附带负例单测；
   - `.\cargo.cmd fmt --all -- --check`、`.\cargo.cmd run --locked --offline -p xtask -- arch`、`.\cargo.cmd run --locked --offline -p xtask -- test`、`.\cargo.cmd clippy --workspace --all-targets --locked --offline -- -D warnings` 全部通过。
