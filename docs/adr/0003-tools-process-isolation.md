# ADR 0003：`tools@1` 进程外隔离（T3 子进程载体）

- **状态**：Accepted（Rev 1）
- **日期**：2026-12-02
- **关联**：`engine@1` 契约 / ADR 0002（演进路线）；`rust-cordis` ADR 0001（第二载体契约）、0003（错误契约）、0005（信任模型）、0009（RSI 部署与观测地板）、0013（调用取消）
- **影响范围**：`crates/tools`（新增共享 `os_job` + 通用 T3 载体 `remote/{wire,transport,supervisor}` + `RemoteToolsPlugin` + worker 二进制）、`crates/engine`（按 `ErrorPayload` `(category, certainty)` 结构化映射，极小改动）、`xtask/src/arch.rs`（spawn 白名单 + D11 AST 边界守卫）、`chat_repl`（`--isolate-tools`）
- **一句话**：把执行 shell / 写文件的 `tools@1` 从宿主进程挪到一个**受监管的子进程**里，`engine@1` 一行协议都不改；先拿到「故障域 + 资源上限 + 凭据物理隔离」，OS 级沙箱另立 ADR 0004 在此边界上叠加。

---

## 1. 背景与核实结论

### 1.1 为什么要做

`tools@1` 是全系统风险最高的插件：它在宿主进程内以宿主权限执行文件/Shell 操作。当前默认安全姿势为 `ToolsPluginConfig::enable_shell = false`、`EnginePluginConfig::approval_mode = ApprovalMode::FailClosedWrites`，并具备路径/工作目录约束、shell 环境变量白名单、Job Object 进程树清理与 `approval@1` 审批。但仍有三个结构性缺口：

| 缺口 | 后果 |
|---|---|
| 同一地址空间 | 工具里任何 panic / 内存破坏 / 死锁 = 整个 agent 宿主崩溃 |
| 共享凭据 | 宿主进程持有 provider API Key；同进程代码理论上都能读到（环境变量白名单只保护 shell 子进程，不保护工具插件本身） |
| 无单插件资源上限 | `rust-cordis` policy.rs:83-84 明确：真正的硬限制需要 cgroup/Job Object 或进程外载体 |

对比 DSH（见对比报告）：DSH 用 OS 沙箱解决，但其插件全部同进程，**拿不到故障域隔离**。进程外 `tools@1` 是 Elfin 可以做出差异化的方向。

### 1.2 对 rust-cordis 0.1.9 的核实（重要更正）

> [!IMPORTANT]
> **rust-cordis 0.1.9 没有实现 T3。** 之前对比报告中「rust-cordis 支持 T1/T2/T3」的说法不准确，应更正为：**已实现 T1（进程内原生）与 T2（进程内 cdylib），T3 只有接缝与书面契约。**
>
> *[现状更新：通用 T3 载体现已按本 ADR 演进并上提至 `rust-cordis-process 0.2.0`。]*

| 事实 | 证据（`rust-cordis/`） |
|---|---|
| T3 标注「暂未实现」「不提供沙箱」 | `docs/support-contract.md`；`rust-cordis` ADR 0001 |
| 没有任何 IPC 传输、子进程监管、Job Object 代码 | 生产代码无 `std::process::Command`；`crates/core` 的 tokio 不含 `process` feature |
| 但**接缝已就绪**：换载体不动内核 | `ExternService`（`crates/core/src/dyn_value.rs:136-215`）注释：「换载体（WASM/进程外）不动内核」 |
| 第二载体验收标准：core 与 abi **零行改动**，只新增一个 `impl Plugin` + 远程 fake 测试集 | ADR 0001 §6 L154-159 |
| 远程取消契约：**发 abort 消息 + 本地立即结算，绝不等远端 ack** | ADR 0001 §4 L100-102 |
| 断连错误 `Disconnected` + `Unknown`「仅保留给进程外载体」，当前无生产者 | ADR 0003 L44, L88-93 |
| T3 也**不是信任边界**，禁止宣称「沙箱/安全隔离」 | ADR 0001 L54-57；ADR 0005 L192, L221, L406 |
| 子进程优先于 Wasm（可 kill、任意语言、无需 ABI 冻结） | ADR 0009 L218-219 |
| 跨 T2 边界只传 `caller_meta`，**不传 caller 身份与 correlation_id** | `crates/host/src/ffi_exports.rs:441-455`；ADR 0011 |

**结论**：T3 必须由 Elfin 自己实现，但可以严格按 rust-cordis 已写好的契约做，并且**不需要依赖 `rust-cordis-host`**——只用 `rust-cordis-core` 的 `Plugin` + `ExternService` + `Ctx::provide` + `Ctx::spawn_scoped` 即可，正好符合本仓 `xtask arch` 对核心 crate 禁止依赖 host 的约束。

---

## 2. 决策

| # | 决策 | 理由 | 被否方案 |
|---|---|---|---|
| D1 | **采用子进程载体，不用 Wasm，也不用 T2 cdylib** | 可 kill、可设 Job 资源上限、凭据物理隔离；T2 与宿主同地址空间，拿不到故障域 | Wasm（WASI 无法跑 shell，且需新依赖）；T2 cdylib（同进程，无收益） |
| D2 | **`engine@1` 零协议改动**：远程代理在宿主侧以同一服务键 `tools@1` 提供 `list` / `execute` | engine 只认 `tools@1` 契约；本地与远程两种模式可以互换、可以 A/B 对跑同一套测试 | 新增 `tools@2` 或 engine 内感知进程 |
| D3 | **代理只依赖 `rust-cordis-core` 公开 API**（`impl Plugin` + `ExternService`） | 满足 rust-cordis ADR 0001 §6 验收标准（核心零改动）；满足本仓 `xtask arch` 对 Tier-1 禁止依赖 host 的规则 | 等上游实现 T3（无排期） |
| D4 | **自定义极简线协议 `tools-wire/1`：stdio 上的换行分隔 JSON（NDJSON）** | 零新增依赖（`serde_json` 已有）；Windows/Unix 一致；便于抓包与回放 | 命名管道/Unix socket（平台分叉）；gRPC/protobuf（新依赖） |
| D5 | **取消：发 `cancel` 帧 + 本地立即结算，宽限期后杀进程树**，绝不等远端 ack | 直接沿用 rust-cordis ADR 0001 §4；与现有 `cancel_grace` 三态语义一致 | 等待 worker 确认（hung worker 会拖死 run） |
| D6 | **子进程死亡 = 定义断连错误 `tools.disconnected`（category `transport`，certainty `unknown`）**，engine 映射为 `[TOOL_OUTCOME_UNKNOWN]` | 填补 rust-cordis ADR 0003 预留但无生产者的 `Disconnected` 语义；对模型诚实：副作用可能已发生 | 当作普通工具错误（会诱导模型盲目重试有副作用的命令） |
| D7 | **宿主侧持有 worker 的 Job Object（`KILL_ON_JOB_CLOSE` + 内存/进程数上限）** | 宿主崩溃 → 句柄关闭 → worker 与所有孙进程被 OS 回收；单插件资源上限 | 只靠 worker 自己清理（worker 卡死即失效） |
| D8 | **凭据物理隔离：worker 以清空后的环境启动，只接收白名单变量** | provider API Key 根本不进入 worker 进程，比 Phase 3 的「shell 子进程白名单」更进一步 | 继承宿主环境 |
| D9 | **明确不宣称沙箱**：本 ADR 只提供故障域、资源上限、凭据隔离；文件/网络/权限收窄另立 ADR 0004 | 与 rust-cordis ADR 0005 口径一致，避免安全夸大 | 一次性把 OS 沙箱也做进来（范围失控） |
| D10 | **默认仍为进程内模式**；进程外通过 `RemoteToolsPlugin`（或 `chat_repl --isolate-tools`）显式开启，待 P1 稳定后再评估切默认 | 渐进上线、可回退 | 一步切默认 |
| D11 | **先下游、后上游；通用载体层与 `tools@1` 业务适配层严格解耦** | `wire` / `transport` / `supervisor` 不引用任何 `tools` 领域类型，只认通用 `(method, args, ErrorPayload)`；用真实负载跑稳后整块上提到 `rust-cordis` 作为只依赖 `rust-cordis-core` 的独立 crate（`rust-cordis-process`），**绝不改 `core`/`abi`，也不塞进 `rust-cordis-host`**；该 T3 载体同时作为后续 RSI 双版本并行金丝雀的主边界 | 直接先改上游（发布与 `--offline --locked` 迭代慢，且缺少真实负载校准） |

---

## 3. 架构

```mermaid
flowchart LR
    subgraph Host["宿主进程（持有 API Key）"]
        E["engine@1"] -->|"call_iface tools@1 list/execute + CancelToken"| P["RemoteToolsPlugin（ExternService 代理）"]
        P --> S["Supervisor：spawn / 健康检查 / 重启 / 熔断"]
        S --> J["Job Object（KILL_ON_JOB_CLOSE + 内存/进程数上限）"]
    end
    subgraph Worker["elfin-tools-worker 子进程（清空环境，cwd = workspace）"]
        W["NDJSON 帧循环（多路复用 id）"] --> T["ToolsService（现有实现，零改动复用）"]
        T --> SH["shell 孙进程（再嵌套 Job）"]
    end
    P <-->|"stdin / stdout：tools-wire/1"| W
    W -.->|"stderr：结构化日志"| P
```

### 3.1 代码布局（不新增 crate，守住 crate 数与依赖）

```text
crates/tools/
  src/
    remote/
      mod.rs          RemoteToolsPlugin（impl Plugin）+ RemoteToolsService（impl ExternService）
      wire.rs         tools-wire/1 帧定义（Hello/Req/Cancel/Res/Configure/Ping/Pong/Shutdown）
      supervisor.rs   子进程生命周期、重启退避、熔断、Job Object
      transport.rs    帧读写（有界行长度）、id 多路复用、待决表
    bin/
      elfin-tools-worker.rs          worker 入口：读 stdin 帧 → ToolsService::execute → 写 stdout 帧
```

- worker 直接复用现有 `ToolsService`（读写文件、搜索、shell 全部不改），只多一个帧循环外壳。
- `RemoteToolsPlugin::provision()` 同样声明 `tools@1`；宿主二选一挂载 `ToolsPlugin` 或 `RemoteToolsPlugin`。

---

## 4. 线协议 `tools-wire/1`

- **传输**：worker 的 stdin（宿主→worker）、stdout（worker→宿主），每帧一行 UTF-8 JSON；stderr 只用于日志，宿主有界读取。
- **帧上限**：单行 ≤ 8 MiB（大于 engine 单轮 128 KiB 输出上限与图片上限的总和，留足余量）；超限视为协议错误并重启 worker。
- **多路复用**：每个请求带宿主分配的单调 `id: u64`，支持并行只读工具同时在飞。

| 方向 | 帧 | 字段 | 说明 |
|---|---|---|---|
| W→H | `hello` | `proto: "tools-wire/1"`, `worker_version`, `pid`, `capabilities` | 启动握手；`proto` 不匹配立即拒绝（协议协商） |
| H→W | `configure` | `id`, `config: ToolsPluginConfig` | 握手后首帧（需等待 `res` 确认）；也用于 volatile 热更新（按 `config_gen` 防竞态） |
| H→W | `req` | `id`, `method: "list" \| "execute"`, `args`, `deadline_ms?`, `correlation_id?`, `caller?` | **显式携带** correlation 与调用方身份（T2 边界不传，需自带） |
| H→W | `cancel` | `id`, `reason` | 单向、幂等；宿主发出后**立即本地结算**，不等回应 |
| W→H | `res` | `id`, `ok: Value` \| `err: ErrorPayload` | 每个 `req` 至多一个 `res`；已结算的 `id` 收到迟到 `res` 直接丢弃 |
| H→W / W→H | `ping` / `pong` | `seq` | 空闲心跳，检测 hang |
| H→W | `shutdown` | `deadline_ms` | 优雅退出；超时后由 Job 强杀 |

> [!NOTE]
> `tools@1` 当前只有值调用（`list` / `execute`），v1 协议不做流式；未来的工具进度流（`stream_chunk` / `stream_end`）可在 `proto` 版本内以新帧类型追加，旧 worker 通过 `capabilities` 协商降级。

---

## 5. 生命周期与故障语义

### 5.1 状态机

```mermaid
stateDiagram-v2
    [*] --> Spawning
    Spawning --> Ready: hello + configure 成功
    Spawning --> Backoff: 启动失败 / 握手超时 / 协议不匹配
    Ready --> Ready: req / res
    Ready --> Draining: dispose / shutdown
    Ready --> Crashed: 进程退出 / stdout EOF / 心跳超时 / 帧错误
    Crashed --> Backoff: 结算全部在飞请求为 tools.disconnected
    Backoff --> Spawning: 下次调用时惰性重启（指数退避）
    Backoff --> Tripped: 窗口内重启次数超限
    Tripped --> Backoff: 冷却期结束
    Draining --> [*]: shutdown 完成或 Job 强杀
```

### 5.2 错误映射（宿主侧 `ErrorPayload`）

| 场景 | code | category | certainty | engine 表现 |
|---|---|---|---|---|
| 调用前 worker 不可用 / 熔断中 / 握手协议不匹配 | `tools.unavailable` / `tools.protocol` | `transport` / `protocol` | `not_executed` | **`[TOOL_NOT_STARTED]`**（明确未执行，模型可安全重试或换策略） |
| 调用在飞时 worker 退出 / EOF / 心跳超时 | `tools.disconnected` | `transport` | `unknown` | **`[TOOL_OUTCOME_UNKNOWN]`**（副作用可能已发生） |
| 在途协议违规（坏帧、超长行、畸形 `res`） | `tools.protocol` | `protocol` | `unknown` | 同上，并重启 worker |
| 取消 / 卸载 | `host_cancel` / `host_lifecycle`（沿用 rust-cordis） | `cancel` / `lifecycle` | `not_executed` / `unknown` | 现有三态取消语义不变 |
| worker 内工具业务错误 | 原样透传 `ToolExecutionOutput { is_error: true }` | — | — | 与进程内模式一致 |

engine 侧唯一改动：`invoke_tools_service` 按 ADR 0004 `ErrorPayload` 的 `(category, certainty)` 结构化分流，对 `transport | protocol | lifecycle | cancel` 类别按 `certainty == "unknown"` 映射为 `[TOOL_OUTCOME_UNKNOWN]`、按 `certainty == "not_executed"` 映射为 `[TOOL_NOT_STARTED]`（不硬编码 `"tools.*"` 错误码）。

### 5.3 取消与超时

1. engine 的 `tool_cancel` 触发 → 代理写 `cancel` 帧 → **立即**返回 `host_cancel`（不等 worker）。
2. worker 收到 `cancel` → 走现有 `CancelToken` 路径杀 shell 孙进程树（Phase 3 的 Job Object 仍生效）。
3. 若 worker 在 `cancel_grace` 内未结算该 `id`，代理只记录「迟到结果丢弃」，不阻塞 run。
4. 若 worker 整体无响应（心跳超时），Supervisor 终止 worker 的 Job → 全部在飞请求结算为 `tools.disconnected`。

### 5.4 有状态数据的影响

- `ReadLedger`（先读后改指纹）位于 worker 内：worker 重启后清空 → 已读文件需重新 `read_file` 才能编辑。这是**fail-closed 的安全退化**，可接受，并在错误文案中提示。
- volatile 配置以 `configure` 帧下发；worker 重启后由 Supervisor 自动重放最新配置。

---

## 6. 安全边界（本 ADR 做什么、不做什么）

| 能力 | 本 ADR（P0–P1） | 留给 ADR 0004（OS 沙箱） |
|---|---|---|
| 故障域隔离（panic / 死锁 / 内存破坏不拖垮宿主） | ✅ | — |
| 单插件资源上限（Job：进程内存、活动进程数、可选 CPU 速率） | ✅ Windows；Unix 用进程组 + `setrlimit`（零依赖 FFI） | cgroup v2 |
| 凭据隔离（provider API Key 不进入 worker） | ✅ 清空环境 + 白名单 | — |
| worker 二进制准入 | ✅ 可选 SHA-256 钉住（复用 session crate 已有零依赖 SHA-256） | 签名校验 |
| 文件系统收窄（只能写 workspace） | ❌（仍只有路径约束） | Windows 受限令牌/AppContainer、Linux Landlock、macOS Seatbelt |
| 网络收窄 | ❌ | 同上 |
| 降权运行 | ❌ | 同上 |

> [!WARNING]
> 文档、日志与 CLI 帮助中**禁止**把进程外模式称为「沙箱」或「安全隔离」，统一称「进程隔离 / 故障域隔离」，与 rust-cordis ADR 0005 保持一致。

---

## 7. 已锁定的工程约束与后续演进项

1. **零新增依赖（已锁定）**：worker 管道读写不启用 `tokio/process` feature（避免引入 `signal-hook-registry` 或额外 `windows-sys` feature 触碰 Windows-GNU lockfile 守卫）。采用 `std::process` 管道 + 专用有界阻塞读线程（统一收口至 `xtask arch` `PRODUCTION_SPAWN_ALLOWLIST` 审计白名单），通过 `tokio::sync` 通道将帧送回异步侧。
2. **单实例多路复用 worker（已锁定）**：v1 每个 `RemoteToolsPlugin` 实例起一个 worker 子进程，通过单调 `id` 多路复用并发请求；按会话隔离的独立 worker 留待后续按需演进。
3. **worker 二进制定位**：默认按 `worker_path` 配置 → 环境变量 `ELFIN_TOOLS_WORKER_BIN`（兼容旧名 `CORDIS_TOOLS_WORKER_BIN`） → 当前可执行文件同目录 `elfin-tools-worker(.exe)` 依次定位；`cargo test` 下优先支持 `CARGO_BIN_EXE_elfin-tools-worker`。
4. **同步元信息声明与上提准备**：`Plugin::provision` / `inject` / `config_schema` / `volatile_paths` 在 `apply()` 前同步调用；`RemoteToolsPlugin` 当前静态声明，未来上提为通用 `rust-cordis-process` 时通过外部 manifest / Builder 显式规格或启动前 `--describe` 探针提供声明。
5. **心跳参数**：默认空闲 5s `ping`、15s 无 `pong` 判死；worker 端 `ping` 由独立读线程即时回复 `pong`，与长耗时工具执行解耦。

---

## 8. 落地计划

| 阶段 | 内容 | 验收 |
|---|---|---|
| **P0 协议与对等** | `wire.rs` + worker 二进制 + `RemoteToolsPlugin`；握手、多路复用、取消（本地立即结算）、清空环境启动 | **现有 `tools_e2e` 与 engine 工具相关 e2e 在 `isolation: "process"` 下原样全绿**（对等性）；worker 内读不到宿主设置的 `CORDIS_TEST_API_KEY` |
| **P1 监管与故障语义** | Supervisor 状态机、Job Object 资源上限、心跳、惰性重启 + 指数退避 + 熔断、`tools.disconnected` 映射 | 远程 fake 测试集（rust-cordis ADR 0001 §6 要求）：worker 执行中被 kill → `[TOOL_OUTCOME_UNKNOWN]`；worker hang → 心跳判死并重启；超长帧 → `tools.protocol`；宿主 drop → worker 与孙进程全部消失；协议版本不匹配 → 拒绝启动 |
| **P2 默认值与工具链** | `chat_repl --isolate-tools`；SHA-256 准入；评估切默认 | 真实 DeepSeek 端到端编码任务在进程外模式下跑通 |
| **后续** | ADR 0004：在 worker 边界上叠加 OS 沙箱（Windows 受限令牌 → Linux Landlock → macOS Seatbelt） | 另行评审 |

所有阶段均需通过本仓 4 道门禁（`fmt --check`、`clippy -D warnings`、`xtask arch`、`xtask test`），且 `Cargo.lock` 零新增三方 crate。

---

## 9. 本 ADR 明确不做

- 不修改 `rust-cordis` core / abi（遵守其 ADR 0001 §6）；
- 不引入 Wasm 运行时、gRPC 或任何新三方依赖；
- 不实现 OS 级文件/网络/权限收窄（ADR 0004）；
- 不改变 `engine@1` / `tools@1` 对外契约，也不改变默认挂载方式（进程内仍为默认）；
- 不把 `provider@1` / `session@1` 迁出进程（风险低、收益小，必要时复用本协议框架另议）。
