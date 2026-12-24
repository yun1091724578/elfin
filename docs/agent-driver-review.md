# Agent Driver 二次架构复审及实施指南

状态：评审草案，未采纳，未实现。基线：Elfin `44d3b44`，相邻 Corin `f109f69`。Elfin [锁文件](../Cargo.lock#L90) 用注册表的 Corin 1.5.0；本地 Corin 用于理解契约，不作为构建依赖。下文新服务、命令、测试名均为建议，不是已发布接口。

**结论：保留 `elfin-engine`、`elfin-goal`、`elfin-driver`。先证明两轮之间的执行权、结算与停机语义，再开放自动续行。** 第一版只面向显式选择、同一受控宿主、同一个持久 Session 后端。普通 `engine@1` 使用者不需要挂载 Goal 或 Driver。不做常驻调度、独立模型裁判、Teams 或通用工作流。

## 1. 复审纠偏：现有代码如何改变方案

| 代码事实 | 对上一版的修正 |
|---|---|
| [settle_run](../crates/engine/src/run/settle.rs#L153) 先进入 Closing，等待内部观察者，181 行释放 guard，182 行才 `delivery.deliver()`。 | 内部观察者可见 Settling；外部流收到正常终态时旧槽已释放。不要轮询 `get_session` 等 Idle，它返回消息快照，且检查和下一次准入并不原子。关注空隙中的新写者。 |
| [stream_bridge](../crates/engine/src/stream_bridge.rs#L153) 缺少终态时会交付合成的 `RunFailed`，随后传输报错。 | 驱动器必须读到传输结束。只收一个业务终态还不能结算；合成零用量不是实际消耗。 |
| [run/turn.rs](../crates/engine/src/run/turn.rs#L981) 在返回 Complete 前可能已改成 Closing；[run/mod.rs](../crates/engine/src/run/mod.rs#L318) 的 Stop Hook 之后还能阻止结束并 `continue`；[coordinator](../crates/engine/src/session/coordinator.rs#L375) 只给 Running 发送取消。 | 存在待复现的控制失效路径。先做 P0 探针，不能默认 Stop Hook 再入后仍可 steer/cancel，也不能让 Driver 再执行一遍 Stop Hook。 |
| [SteerRequest、CancelRequest](../crates/agent-ir/src/engine/service.rs#L89) 只定位会话；[RunStarted](../crates/engine/src/run/mod.rs#L122) 早于 Journal 加载。 | 迟到的控制请求可能击中无关 Run。RunStarted 只表示尝试开始，不能证明会话版本已匹配、已经调用模型或已有可持久化的实例。 |
| [Engine 预算](../crates/engine/src/service.rs#L311) 是 `req.budget.unwrap_or(cfg.default_budget)`。 | 只传 `max_turns` 会替换整个默认对象。受控入口要逐字段取交集，普通入口保持原语义。 |
| [Journal](../crates/engine/src/run/journal.rs#L124) 在新会话内存中生成 instance；[JSONL append](../crates/session/src/jsonl/mod.rs#L320) 按操作持锁，checkpoint 也推进消息版本。 | 不能假定第一次 Run 前已有持久 instance。不能把 `version` 当作工作区版本，也不能用 append 的短锁宣称整轮排他。 |
| [CLI 组装](../crates/cli/src/app.rs#L643) 在共享 host stack 之后安装 Engine；[Eval](../crates/eval/src/runner.rs#L316) 也自己安装 Engine。 | 不在 `mount_host_stack` 中提前挂 Driver。两个入口都在 Engine 成功挂载后调用同一个可选装配步骤。 |

## 2. 先锁定支持边界和所有权

### 首个可验收切片

在现有持久会话中，用户显式发起一次目标。受控测试夹具给出 `Incomplete`，随后 `Satisfied`，恰好发生两个 Engine Run，预算累计一次/轮，普通聊天不变。换成 `Unknown` 时只执行一轮并暂停。夹具只用于测试；没有真实可靠的评估来源之前，不向用户承诺通用自然语言自动续行。

- **Engine** 是单 Run 执行、会话槽、工具治理与消息提交的唯一权威。可接受通用执行前置条件，不接收 `GoalState`，不调用 Goal 或 Driver。
- **Goal** 校验目标内容、合法迁移、版本和已结算用量；不调模型、不执行命令、不持有会话历史副本。**Session** 提供物理存储、实例绑定和 CAS，不做目标决策。
- **Driver** 持有本次调用的局部状态。一个 Round 最多启动一个 Run；同一次 Drive 可以有多轮。不维护第二份会话锁、全局任务表、永久 Drive 日志或新事件总线。
- **Corin** 管理 Fiber 代次、服务鉴权、跨服务调用、传输终态与协作取消。按 Corin ADR 0015/0016 和 [Elfin 贡献约定](../CONTRIBUTING.md#L63)，调用走生成 Client，结构化 `ErrorPayload` 保留 code/category/certainty/retry/detail；不用 `local_direct`、弱事件总线或裸 `tokio::spawn`。业务 Stop Hook 与 Corin 高级 hook API 不是一回事。

### 会话支持矩阵

| 情况 | 第一版行为 |
|---|---|
| 已存在、可写、实例明确的 `session@1` JSONL；Host 确认 Engine 使用它 | 可进入实验模式。使用实际工作区命名空间，拒绝不一致实例。 |
| 首次启动、Session 尚无持久实例 | 首个切片显式提示先完成普通首轮。开放新会话 `--goal` 前在 Session 层增加受限的首次建档事务；验证不上浮空会话、不重复触发 SessionStart、不绕过容量上限。不要用假用户消息、伪造 instance 或无条件空 append 占位。 |
| `with_session_store`、Engine 私有内存、外部自定义 Store、临时评测目录 | 默认不开放持久恢复。临时 Eval 可显式启用单次夹具，不能作为重启恢复通过的依据。仅看到 `session@1` 已挂载不足以证明同源，见 [后端选择](../crates/engine/src/session/stores.rs#L15) 和 [外部 Store 优先级](../crates/engine/src/plugin.rs#L297)。 |
| 两个进程共享可写工作区或同一会话 | 版本检查不能阻止另一个进程在检查后执行副作用。首版仅在宿主能确保独占的隔离环境启用自动写入；无法保证时禁用可写自动续行。不要仅写一条文档警告就对任意目录开放。 |

**先明确不保证什么**：Goal CAS 能保证相同轮次的持久结算至多一次，不保证外部副作用恰好一次。会话未变也不代表文件未变。跨重启要重新确认授权和工作区，旧验证证据降级为未知。

## 3. 最小服务和装配方式

按 [xtask 实际规则](../xtask/src/rules.rs#L233) 登记：IR/Contracts 0，Session/Goal 1，Engine/Driver 2，Host 3，CLI/Eval 4，集成测试 5。Tier 是编译依赖层，不是 Corin 的 T1/T3 载体。新业务 crate 不引入彼此的具体实现；只有装配方依赖实现。模块保持 `domain → service::core → service → plugin` 的职责顺序，依赖指向内层。

| 入口（建议名） | 调用方与范围 | 约束 |
|---|---|---|
| Session 所有的 `goal_load` / `goal_cas` | Goal 专用 | 不给 Driver 全部 Session 权限。优先在同一 Session 插件上另提供受限契约；如扩展既有 trait，先检查所有实现者及旧客户端兼容性。 |
| `goal@1.get/create/control` | 可信 CLI；Driver 只获 get；Eval 按夹具明确声明 | `control` 仅用户指令。不可把预算任意上调、强制完成和内部结算放入相同授权面。 |
| `goal@1.advance` | Driver 专用 | 枚举限定 Begin / Settle / Block，不接受调用方任意替换 Goal 快照。 |
| `driver@1.drive_stream` | 可信 CLI / 显式启用的 Eval | 第一版只做流式入口。若后续需要聚合结果，复用同一执行函数，不复制控制循环。 |
| Engine 受控执行入口 | Driver 专用 | 复用现有 Run 核心，附加 expected instance/version、attempt 标识、预算上限、输入来源。优先窄契约，不直接破坏 `RunRequest` 的 `deny_unknown_fields`。 |

**注意现有宽授权**：[CLI](../crates/permission/src/interceptor.rs#L45) 和 [Eval](../crates/host/src/rbac.rs#L27) 已有 engine 服务级放行。在 `engine@1` 上直接追加“内部方法”会一并授权。建议独立服务键，或先收紧并穷举原有方法。新键还必须纳入 [AccessGate](../crates/cli/src/access/gate.rs#L77)，不能旁路切换保护。以 Corin caller 身份授权，不以 `client_run_id`、`caller_meta` 或 DTO 中的 `origin` 授权。测试用真实插件身份，不只用 root。

`GoalPlugin.inject` 声明所需 Session 元数据能力，`DriverPlugin.inject` 声明 Goal 和 Engine 受控入口，CLI 可选注入二者。按 [依赖验证](../crates/cli/tests/plugin_dependencies.rs#L7) 登记全部 provision 和可选边。保留普通宿主不挂 Goal 的组合；不得出现 `Engine → Goal → Driver` 或 `Tools → Driver`。不要修改 Corin 或增加本地 Cargo patch。

## 4. 可实现的状态与结算协议

### 4.1 只持久化一份有界目标记录

建议存储键为工作区内的 `(session_id, instance)`；值包含 `goal_id, revision, objective, phase, limits, consumed, pending_attempt?, last_settlement?, stop_request?`。`pending_attempt` 记录预期消息版本、唯一 attempt、轮次和预留预算；`last_settlement` 保存同一 attempt 的结果摘要及结算后版本，非完整工具输出。`drive_id` 只用于本次调用跟踪，不是权限或第二份状态机。

- `phase`：Pending / Active / Paused / Blocked / Completed / Cancelled。`stop_request` 表示请求已受理，不等于 Run 已退出。存在 pending 时禁止 clear、替换目标、重新开始或冲掉未结算记录。
- 所有写入核对实例、目标身份和 revision。Clear 保留代次或更换不可复用的 goal_id，防止删除后旧请求命中新目标。Settle 同一 attempt、同一结果重发只返回既有结果；不同载荷或旧 attempt 拒绝，无第二次扣费。
- 在 Session 层复用现有路径编码、排他锁、受管阻塞 I/O 和原子写。优先探针验证独立小记录，不放入可由工具读取的 Artifact 目录。消息版本与 Goal revision 分开；CAS、实例比对和写入同一临界区。无状态更新不应刷新 `/continue` 排序。不要复制会话全文或把摘要当完成凭据。
- [reset/delete](../crates/session/src/jsonl/mod.rs#L679) 在同一清理边界处理目标；残留文件即使未删除也不能绑定新实例。第一版 fork 默认**不复制**目标，尤其是按历史消息数量截断的 fork。repair/vacuum、热重载、插件重新挂载不得自动恢复执行。旧格式、损坏记录、无实例、容量超限均需测试。

### 4.2 一轮执行的操作顺序

1. 用户启动或显式恢复。校验目标实例、权限、访问档位、执行范围和剩余额度。新 Drive 不重置累计用量。暂停或取消通过带版本的用户命令提交；实际开始仍需授权的 Driver 调用。
2. Goal 在同一次 CAS 中检查可推进、无 pending、无停止请求、预算充足，记录 `pending_attempt` 并预留一轮。竞争调用只有一个成功。**这一步是轮次获准点**：此前已提交的停止请求禁止发起该轮；此后到达的请求针对已获准轮，尽力中断并禁止下一轮，不承诺撤回已发出的副作用。
3. Driver 只发一次受控 Run。Engine 先 [取得会话槽](../crates/engine/src/service.rs#L282)，在 [Journal 加载](../crates/engine/src/run/journal.rs#L108) 得到真实记录后、修复写入、SessionStart Hook、模型或工具调用前校验预期实例与版本。禁止客户端先 `get_session` 再普通 `run` 代替此检查。版本冲突返回明确未执行错误。
4. 首轮只使用本次用户真实请求；后续轮使用服务端受限的合成续行输入。复用 [stage_synthetic_user_text](../crates/engine/src/run/journal.rs#L368) 的来源语义，明确它会写入历史，限制长度和次数。不可把 `resume=true` 加普通非空 input 当成合成输入；[当前代码](../crates/engine/src/run/mod.rs#L270) 仍会调用 `stage_user_input`。不生成 ReviewIntent、不重复注入项目规则、不改历史 system 前缀。目标元数据独立于消息，模型可见投影不是状态权威。
5. 从 Engine 流提取有界观察并转发原始 Envelope。校验 attempt 关联、run_id、唯一终态和正常传输结束。**受控 Run 需返回本轮最后一次成功提交的 `(instance, version)` 收据**，来源为 Journal 已提交状态，不得在释放槽后重新加载然后冒认本轮版本。缺收据不得自动续行。不要把内部 observer 当成外部终态。
6. Goal 的 Settle 在同一存储边界检查本轮收据与当前 Journal 版本，核算已知用量、处理停止请求、清 pending、写结果摘要并推进 revision。若暂停恰好更新了 revision，重新读当前记录，仅在同一 pending attempt 上合并结算，绝不重新调用 Engine。若 Journal 已变化则仍保留已知消耗并阻塞，不采用他人的结果。下一轮仍需步骤 3 再验版本。
7. **先提交再通知**。仅在提交成功后发布 `RoundSettled` 和最终业务结果。下游断开不能改变已提交结果。持久化结果不确定时只读回核对，不得借用新调用绕开父取消自动再跑。重启发现 pending，展示待核对状态，禁止自动重放；用户核实工作区及费用后显式处理。处理未知用量前不得释放预留额度。

### 4.3 控制、取消与背压

- 第一版 `/goal pause` 采用**轮界暂停**：目标 CAS 后提示“已请求，当前轮结束后暂停”。`cancel` 同样拦住下一轮。若需要立即中断，走绑定当前调用的取消链，而非把迟到的 session-only cancel 发送给新 Run。传输中断不承诺完成结算。实时 steer 在实现 `(instance, attempt)` 条件投递前先留在 CLI 输入框；未消费文本保留，不能自动作为下一轮用户授权。
- 以 [Engine 的服务流](../crates/engine/src/service.rs#L927) 为参考，区分 handler 返回与生产者结束。使用生成 Client 和 `ctx.child_options()`；确需跨 handler 生命周期时由所属 Fiber `spawn_scoped` 托管，首次 poll 前就建立 sink 的结束保证。不要用新 token 覆盖继承的取消链。验证超时、消费者 Drop、代次卸载、首次 poll 前取消和慢消费者；不用无界通道。
- 有业务终态且流正常结束才接受；无终态、重复终态、错 run、尾随传输错误均不得启动下一轮。正常业务阻塞不是 RPC 失败。传输错误保留原始 `ErrorPayload`，另记是否可证明无副作用。`app.close().await` 正常收尾，不能假设意外 drop 会执行 disposer。

## 5. 自动续行的明确判据

**第一版切片只实现一个有限的可验证目标类型**：由可信宿主预先绑定的测试检查，给出目标标识、检查标识、覆盖范围和工作区版本依据。先通过离线夹具同构验证，再接已有独立验收入口。检查在受控权限和预算内运行，不能把用户输入或工具输出直接拼成待执行命令。无绑定、结果过期、无法区分工作区变更或只收到模型自述时，返回 `Unknown`。普通自然语言目标允许记录和人工确认，但不自动认定已验证。

| 优先顺序 | 条件 | 处理 |
|---|---|---|
| 1 | 未知副作用、状态冲突、流异常 | 保存可确认的信息，阻塞核对；不重放 |
| 2 | 停止请求、未消费用户输入、权限变化 | 核算已知消耗并取消或暂停；不静默提高权限 |
| 3 | Run 非 Completed、待人工决定、已触发内部停止保护 | 保留原因并停止；不在外层重置内层失败/收敛限制 |
| 4 | 绑定的目标检查 `Satisfied` 且证据仍新鲜 | 完成；最后一轮恰好用完额度仍可完成 |
| 5 | 预算耗尽、无进展上限、检查缺失或 Unknown | 阻塞或待确认，记录具体原因 |
| 6 | 明确 `Incomplete`、有可执行的下一步、预算允许 | 结算后重新尝试 Begin，不能依靠模型随意输出的“继续” |

`CheckObservation` [明确不能证明任务完成](../crates/agent-ir/src/types.rs#L1077)。`ToolCallFinished.metadata` 可为空，不据 stdout、模型文本或工具名猜测成功。原有 Stop Hook 在 Run 内最多阻断 3 次；若未能可靠区分内部保护耗尽与自然结束，先禁止这类场景自动续行。不要用 Goal 再执行一次 Hook。

预算按各字段取 `min(Engine 有效配置, 用户上限, Goal 剩余量, 父调用剩余时间对应限制)`，缺省不抹去已有上限；零剩余直接停止。时间用单调钟，记录累计活跃时长，含评估、等待和结算，不含用户暂停；不跨重启比较 Instant。费用未知不记为零，不宣称能在单次模型请求过程中精确硬截断。未知执行需保留预留额并禁止自动恢复。

## 6. 合并顺序与退出条件

| PR | 改动范围 | 必须通过的验收，失败时停在哪 |
|---|---|---|
| 0：先复现 | `crates/engine/tests/` 新建独立测试；复用 Tape、Latch/watch 和现有 Hook fixture | Stop Hook 首次拒绝后阻塞第二次模型调用，断言槽仍 Running、steer 可接收、目标取消能命中。用无 Hook 和一次 Allow 作对照。若失败先独立修复：最终决定退出后才封槽，保留最后一次原子检查和未消费输入；不能在丢失队列后盲目重建 Running。 |
| 1：存储探针 | `agent-ir`、`contracts`、`session/src/jsonl`、`session/src/service.rs` | 两个存储实例争相 Begin 恰好一个成功；Goal 更新不改变 Journal version；旧记录、reset/delete 同名重建、fork、repair、损坏尾部和落盘失败不串目标。无持久实例先拒绝。 |
| 2：Goal | `crates/goal`、工作区清单、`xtask/src/rules.rs`、RBAC、插件依赖测试 | 仅挂 Session + Goal 即可验证迁移、相同结算去重、旧 attempt 拒绝、Pause 与 Settle 冲突合并；无 Provider、Engine 依赖。 |
| 3：受控 Run | `engine/src/service.rs`、`session/coordinator.rs`、`run/journal.rs`、`run/settle.rs`、新增窄契约 | 在 A 释放槽后插入 B 再执行 A2，断言 A2 在 Hook/模型/工具之前失败。验证旧版 Run、普通输入、合成输入、历史压缩、预算只传一项、迟到控制。大文件按现有职责分模块，不突破 1100 行守卫。 |
| 4：Driver | `crates/driver`，纯决策函数 + 流式服务 | 用 2 轮 Tape 和受信测试判据跑通；重复终态、尾随错误、Drop、卸载、无进展、用量未知均不新增 Run。故障注入覆盖 Begin 后、工具后、收据后、CAS 后回包前。统计模型请求数与实际副作用次数，不能只看最后状态。 |
| 5：装配与交互 | `cli/src/app.rs`、`cli/src/access/gate.rs`、`cli/src/service/core.rs`、`eval/src/runner.rs`、`host/src/rbac.rs` | 同一个可选装配步骤，Engine 后、前端前。验证普通 CLI/JSON 逐事件兼容、真实身份拒绝越权、切换期间拒绝、隔离宿主限制、重启不自启。首版仅显式实验开关。 |
| 6：发布决策 | `eval-harness` 和现有 Eval 入口 | 固定模型、任务、权限、总时间、总用量，对比原始 Engine、Driver 一轮、Driver 有界续行。统计 delivered、错误完成、人工干预、重复副作用、每成功交付成本、缓存前缀。首轮上下文差异要可解释。安全负例任一失败即不发布。 |

### 首批现有基线命令（Windows GNU）

```powershell
.\cargo.cmd test --locked -p elfin-engine --lib -- stream_bridge:: snapshot_exposes_settling_slot_state
.\cargo.cmd test --locked -p elfin-engine --test p0_lifecycle_and_cancel_regressions p0_terminal_observer_completes_before_next_run_can_acquire_session
.\cargo.cmd test --locked -p elfin-cli --test plugin_dependencies
.\cargo.cmd run --locked -p xtask -- arch
```

这些命令覆盖既有契约，不替代上表新增测试。代码落地后按 [贡献指南](../CONTRIBUTING.md#L49) 执行各 crate 测试、fmt、arch、doc、clippy 及发布前 CI。故障交错使用显式握手，不靠固定 sleep。若首版无法证明自动续行的判据或权限上限，保留手动推进，不将实验选项切到默认路径。
