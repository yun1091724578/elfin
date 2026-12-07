# ADR 0003：`tools@1` 进程外隔离（T3 子进程载体）

- **状态**：Accepted
- **日期**：2026-12-02
- **关联**：`engine@1` 契约 / ADR 0002；`rust-cordis` ADR 0001（第二载体契约）、0003（错误契约）、0005（信任模型）、0009（RSI 部署与观测地板）、0013（调用取消）
- **影响范围**：`rust-cordis-process`、`crates/tools/src/remote/mod.rs`、`crates/tools/src/bin/elfin-tools-worker.rs`、`crates/engine`、`crates/cli`、`xtask`
- **一句话**：通过 `rust-cordis-process` 将执行 shell / 写文件的 `tools@1` 置于受监管子进程内，在不改动 `engine@1` 协议的前提下提供故障域、资源上限与凭据物理隔离（非 OS 安全沙箱）。

---

## 1. 背景与目标

`tools@1` 是全系统风险最高的插件：它在工作区内执行文件与 Shell 操作。即便默认关闭 `enable_shell`、开启 `ApprovalMode::FailClosedWrites`，并具备工作区路径约束、shell 环境变量白名单、Job Object 进程树清理与 `approval@1` 审批，进程内运行仍有三个结构性缺口：

| 缺口 | 后果 |
|---|---|
| 同一地址空间 | 工具内任何 panic / 内存破坏 / 死锁都会影响整个宿主进程 |
| 共享凭据 | 宿主进程持有 provider API Key（环境变量白名单只保护 shell 孙进程，不保护同进程代码） |
| 无单插件资源上限 | 内存/子进程数硬限制需要 cgroup/Job Object 与独立进程边界 |

通用 T3 载体契约基于 `rust-cordis-core` 与 `rust-cordis-process` 构建，不修改 `core`/`abi`、不依赖 `rust-cordis-host`，满足 `xtask arch` 对核心 crate 的分层约束；同时与 `rust-cordis` ADR 0005 保持一致：**T3 载体不是信任边界，不宣称为 OS 安全沙箱**。

---

## 2. 核心决策

| # | 决策 | 理由 | 被否方案 |
|---|---|---|---|
| D1 | **采用子进程载体，不用 Wasm 或 T2 cdylib** | 可 kill、可设 Job 资源上限、凭据物理隔离；T2 与宿主同地址空间，无故障域隔离 | Wasm（WASI 无法跑通用 shell）；T2 cdylib（同进程，无收益） |
| D2 | **`engine@1` 零协议改动**：远程代理以同一服务键 `tools@1` 提供 `list` / `execute` | engine 只认 `tools@1` 契约；进程内与进程外两种模式可互换并对跑同一测试集 | 新增 `tools@2` 或在 engine 内感知进程 |
| D3 | **代理仅依赖 `rust-cordis-core` + `rust-cordis-process` 公开 API** | 满足 `rust-cordis` ADR 0001 §6（core/abi 零改动）与本仓 `xtask arch` 分层规则 | 依赖 `rust-cordis-host` |
| D4 | **线协议 `tools-wire/1`：stdio 上的换行分隔 JSON（NDJSON）** | 零新增三方依赖；Windows/Unix 一致；便于抓包与回放 | 命名管道/Unix socket（平台分叉）；gRPC/protobuf |
| D5 | **取消：发 `cancel` 帧 + 本地立即结算，宽限期后杀进程树** | 遵循 `rust-cordis` ADR 0001 §4，与 `cancel_grace` 三态语义一致，绝不等远端 ack | 等待 worker 确认（hung worker 会拖死 run） |
| D6 | **子进程死亡 = `tools.disconnected`（`transport`, `unknown`）** | engine 映射为 `[TOOL_OUTCOME_UNKNOWN]`，对模型诚实告知副作用可能已发生 | 当作普通工具错误（诱导盲目重试） |
| D7 | **宿主侧持有 worker 的 Job Object（`KILL_ON_JOB_CLOSE` + 内存/进程数上限）** | 宿主崩溃或关闭时句柄释放，worker 与所有孙进程由 OS 回收，同时施加单插件资源上限 | 仅靠 worker 自身清理 |
| D8 | **凭据物理隔离：worker 以清空后的环境启动，仅接收白名单变量** | provider API Key 不进入 worker 进程地址空间 | 继承宿主环境 |
| D9 | **明确不宣称沙箱** | 本机制只提供故障域、资源上限、凭据隔离；OS 级文件/网络/降权收窄属独立 OS 沙箱层 | 夸大为安全沙箱 |
| D10 | **默认进程内模式，`--isolate-tools` / `RemoteToolsPlugin` 按需开启** | 兼顾零配置启动与进程隔离可选切换 | 强制全部场景起子进程 |

---

## 3. 架构与代码布局

```mermaid
flowchart LR
    subgraph Host["宿主进程（持有 API Key）"]
        E["engine@1"] -->|"call_iface tools@1 list/execute + CancelToken"| P["RemoteToolsPlugin（ExternService 代理）"]
        P --> S["Supervisor：spawn / 健康检查 / 重启 / 熔断"]
        S --> J["Job Object（KILL_ON_JOB_CLOSE + 内存/进程数上限）"]
    end
    subgraph Worker["elfin-tools-worker 子进程（清空环境，cwd = workspace）"]
        W["NDJSON 帧循环（多路复用 id）"] --> T["ToolsService（复用进程内实现）"]
        T --> SH["shell 孙进程（再嵌套 Job）"]
    end
    P <-->|"stdin / stdout：tools-wire/1"| W
    W -.->|"stderr：结构化日志"| P
```

### 3.1 代码布局

- **`rust-cordis-process`**：通用 T3 进程外载体原语（`wire`、`transport`、`supervisor`、`JobLimits`、`run_blocking_io`）。
- **`crates/tools/src/remote/mod.rs`**：`RemoteToolsPlugin` / `RemoteToolsService`、`RemoteToolsConfig` 与 `tools@1` 业务适配层。
- **`crates/tools/src/bin/elfin-tools-worker.rs`**：worker 二进制入口，读取 stdin NDJSON 帧并委托 `ToolsService` 执行。

`RemoteToolsPlugin::provision()` 同样声明 `tools@1`；宿主二选一挂载 `ToolsPlugin` 或 `RemoteToolsPlugin`。

---

## 4. 线协议 `tools-wire/1`

- **传输**：worker 的 stdin（宿主→worker）、stdout（worker→宿主），每帧一行 UTF-8 JSON；stderr 仅用于日志并受有界读取。
- **帧上限**：单行上限默认 `DEFAULT_MAX_FRAME_BYTES`（最大 `MAX_ALLOWED_FRAME_BYTES`）；超限视为协议错误并重启 worker。
- **多路复用**：每个请求携带宿主分配的单调 `id: u64`，支持并行只读工具同时在飞。

| 方向 | 帧 | 字段 | 说明 |
|---|---|---|---|
| W→H | `hello` | `proto: "tools-wire/1"`, `worker_version`, `pid`, `capabilities` | 启动握手；`proto` 不匹配立即拒绝 |
| H→W | `configure` | `id`, `config: ToolsPluginConfig` | 握手后首帧及 volatile 热更新下发 |
| H→W | `req` | `id`, `method: "list" \| "execute"`, `args`, `deadline_ms?`, `correlation_id?`, `caller?` | 显式携带 correlation 与调用方身份 |
| H→W | `req_stream` | `id`, `method`, `args`, `initial_credits`, `deadline_ms?`, `correlation_id?`, `caller?` | 启动带初始信用窗口的流式工具调用 |
| H→W | `stream_credit` | `id`, `credits` | 宿主消费后补充流式信用配额（背压控制） |
| W→H | `stream_chunk` | `id`, `item` | 单条流式进度/输出帧 |
| W→H | `stream_end` | `id`, `err?` | 流式终态（正常关闭或附带 `ErrorPayload` 结束） |
| H→W | `cancel` | `id`, `reason` | 单向、幂等；宿主发出后立即本地结算 |
| W→H | `res` | `id`, `ok: Value` \| `err: ErrorPayload` | 每个 `req` 至多一个 `res`；已结算 `id` 的迟到响应直接丢弃 |
| H→W / W→H | `ping` / `pong` | `seq` | 空闲心跳，检测 hang |
| H→W | `shutdown` | `deadline_ms` | 优雅退出；超时后由 Job 强杀 |

> [!NOTE]
> `tools@1` 的远程代理同时支持一元调用（`list` / `execute`）与基于 `rust-cordis-process 0.3.0`（`run_async_stdio_worker`）信用窗口背压的流式转发（`req_stream` / `stream_credit` / `stream_chunk` / `stream_end`）。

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
| 调用前 worker 不可用 / 熔断中 / 握手协议不匹配 | `tools.unavailable` / `tools.protocol` | `transport` / `protocol` | `not_executed` | **`[TOOL_NOT_STARTED]`**（明确未执行，可安全重试或换策略） |
| 调用在飞时 worker 退出 / EOF / 心跳超时 | `tools.disconnected` | `transport` | `unknown` | **`[TOOL_OUTCOME_UNKNOWN]`**（副作用可能已发生） |
| 在途协议违规（坏帧、超长行、畸形 `res`） | `tools.protocol` | `protocol` | `unknown` | 同上，并重启 worker |
| 取消 / 卸载 | `host_cancel` / `host_lifecycle` | `cancel` / `lifecycle` | `not_executed` / `unknown` | 三态取消语义 |
| worker 内工具业务错误 | 原样透传 `ToolExecutionOutput { is_error: true }` | — | — | 与进程内模式一致 |

engine 侧按 `(category, certainty)` 结构化分流，对 `transport | protocol | lifecycle | cancel` 类别按 `certainty == "unknown"` 映射为 `[TOOL_OUTCOME_UNKNOWN]`、按 `certainty == "not_executed"` 映射为 `[TOOL_NOT_STARTED]`。

### 5.3 取消与超时

1. engine 的 `tool_cancel` 触发 → 代理写 `cancel` 帧 → **立即**返回 `host_cancel`（不等 worker）。
2. worker 收到 `cancel` → 走 `CancelToken` 路径杀灭 shell 孙进程树。
3. 若 worker 在 `cancel_grace` 内未结算该 `id`，代理记录「迟到结果丢弃」，不阻塞 run。
4. 若 worker 整体无响应（心跳超时），Supervisor 终止 worker 的 Job → 全部在飞请求结算为 `tools.disconnected`。

### 5.4 有状态数据的影响

- `ReadLedger`（先读后改指纹）位于 worker 内：worker 重启后清空 → 已读文件需重新 `read_file` 才能编辑或覆写，保持 **fail-closed** 退化并在错误文案中提示。
- volatile 配置以 `configure` 帧下发；worker 重启后由 Supervisor 自动重放最新配置。

---

## 6. 安全边界

| 能力 | 当前 T3 进程隔离 | OS 级沙箱边界 |
|---|---|---|
| 故障域隔离（panic / 死锁 / 内存破坏不拖垮宿主） | ✅ | — |
| 单插件资源上限（Job：进程内存、活动进程数、可选 CPU 速率） | ✅ Windows；Unix 进程组树杀（当前未启用 `setrlimit` / cgroup 内存硬限）；另支持 `SandboxPolicy`（`advisory` / `strict` fail-closed 能力探测） | cgroup v2 |
| 凭据隔离（provider API Key 不进入 worker） | ✅ 清空环境 + 白名单 | — |
| worker 二进制准入 | ✅ 可选 SHA-256 校验 | 签名校验 |
| 文件系统收窄（OS 级路径强制） | ❌（仅工作区路径约束） | Windows 受限令牌/AppContainer、Linux Landlock、macOS Seatbelt |
| 网络收窄 / 降权运行 | ❌ | 同上 |

> [!WARNING]
> 文档、日志与 CLI 帮助中**禁止**把进程外模式称为「沙箱」或「安全隔离」，统一称「进程隔离 / 故障域隔离」，与 `rust-cordis` ADR 0005 保持一致。

---

## 7. 工程约束

1. **零新增三方依赖**：不启用 `tokio/process` feature（避免引入 `signal-hook-registry` 或额外 `windows-sys` feature），由 `rust-cordis-process` 封装 `std::process` 管道与受管阻塞读线程。
2. **单实例多路复用 worker**：每个 `RemoteToolsPlugin` 实例起一个 worker 子进程，通过单调 `id` 多路复用并发请求。
3. **worker 二进制定位**：按 `worker_path` 配置 → `ELFIN_TOOLS_WORKER_BIN`（兼容 `CORDIS_TOOLS_WORKER_BIN`） → 当前可执行文件同目录 `elfin-tools-worker(.exe)` 依次定位；`cargo test` 下优先支持 `CARGO_BIN_EXE_elfin-tools-worker`。
4. **心跳参数**：默认空闲 5s `ping`、15s 无 `pong` 判死；worker 端 `ping` 由独立读线程即时回复 `pong`，与长耗时工具执行解耦。

---

## 8. 明确不做

- 不修改 `rust-cordis` core / abi；
- 不引入 Wasm 运行时、gRPC 或任何新三方依赖；
- 不在本边界内实现 OS 级文件/网络/权限收窄（属独立 OS 沙箱边界）；
- 不改变 `engine@1` / `tools@1` 对外契约，也不改变默认挂载方式（进程内仍为默认）；
- 不把 `provider@1` / `session@1` 迁出进程。
