# Agent Driver 第八版实施指南

**状态：正式编码实施与验收基线。** 对照版本为 Elfin `4d0a64b`（含 `6732950` 的执行与流结算修复），[锁文件](../Cargo.lock#L91) 使用注册表 Corin 1.5.0。相邻 Corin `f109f69` 的 ADR 0015、0016 用于解释设计。下文规定待实现的行为和验收条件，接口名为建议名。现有实现以源码链接为准。

**首版只新增一个可选的 DriverPlugin。** Goal 是 `elfin-driver/src/domain/` 内的纯 Rust 领域模块。Engine 继续独占单 Run 执行权，Session 负责持久化条件写入。每轮最多发起一次 Run，只有本轮结算已确认且目标仍可推进时才能申请下一轮。

**开工顺序。** PR 0 和 PR 1 可直接启动。PR 2 先验证损坏尾部的恢复出口，PR 3 先验证条件取消时业务终态能否交付。两项通过后再合入 Driver 编排。固定检查器的进程治理探针提前到 PR 0，正式接入留在 PR 5。各阶段失败时的边界见 §6。

## 1. 首版交付范围

| 阶段 | 交付与验收 | 开放范围 |
|---|---|---|
| A · 执行内核 | 离线 Tape 依次返回 `Incomplete`、`Satisfied`，恰好执行两次 Run、每轮记账一次。改为 `Unknown` 时只执行一次并暂停。注入中断后不重放。 | 隔离测试宿主和显式启用的 Eval 夹具 |
| B · 一个真实目标 | 宿主预先绑定一个固定测试目标。用可复现的失败、修复、通过案例验证两轮闭环；检查失效、后台写入或权限变化时停止。 | 仅在全部安全负例通过后提供实验性 CLI 入口，默认关闭 |

首版使用专用隔离宿主、独立可写工作区和一个已存在的 JSONL 会话。同一宿主最多一个活跃 Drive。宿主须确认 Engine 与 Driver 使用同一 Session 后端、工作区和实例，且独占该工作区的写入路径。仅发现 `session@1` 已挂载不够，参见[后端选择](../crates/engine/src/session/stores.rs#L15)和[外部 Store 优先级](../crates/engine/src/plugin.rs#L297)。内存、自定义 Store、无实例旧记录和首次建档均不进入受控执行。临时 Eval 不能证明重启恢复有效。 首版目标仅接受有长度上限的纯文本，以创建时确认的原文作为首次请求。附件和多模态输入留在普通聊天路径。

暂缓独立 Goal 服务、通用流框架、后台任务编排、实时受控 steer、自动恢复、通用人工对账和自然语言裁判。未启用实验的宿主仍可只挂普通 `engine@1`。不修改 Corin，不添加本地 Cargo 覆盖。

## 2. 谁负责什么

| 组件 | 负责 | 边界 |
|---|---|---|
| Host / CLI / Eval | 装配、授权、工作区隔离、固定检查绑定、用户指令与展示 | 不写 Goal 快照，不从模型文本推断授权 |
| DriverPlugin | 编排单次 Drive，调用 Engine、检查器和 Session，处理冲突及通知 | 不持有第二把会话锁，不重跑 Stop Hook，不维护常驻任务表 |
| Goal 领域模块 | 纯函数根据旧状态、命令和执行事实计算下一状态、预算与停止原因 | 无 I/O、RPC、Fiber 或插件生命周期。只有这里决定合法迁移和记账 |
| Engine | 会话槽、单 Run、工具治理、Journal 提交、执行归属与阻塞事实 | 只识别通用 attempt 和前置条件，不读取目标内容或决定是否达标 |
| Session | 在原有锁内校验实例、版本和写入条件，保护未决记录，原子替换单条记录 | 不判断预算、目标完成或恢复策略，不跨 RPC 持锁 |

### 2.1 调用与授权

沿用[工程分层](../xtask/src/rules.rs#L233)。IR 和 Contracts 为 Tier 0，Session 为 Tier 1，Engine 和新增 `elfin-driver` 为 Tier 2，Host 为 Tier 3，CLI / Eval 为 Tier 4。Driver 不依赖 Engine、Session 或 Host 的实现。Goal 先放在 Driver 内，出现独立消费者或独立信任边界后再评估拆分。

| 建议入口 | 允许的调用方 | 限制 |
|---|---|---|
| `driver@1.drive_stream` | 可信 CLI、显式授权的 Eval | 仅启动或显式恢复已绑定目标。用户不传入任意检查命令 |
| `driver@1.get/create/control` | 可信 CLI；Eval 仅获夹具必需的方法 | `get` 返回当前目标快照及活动 Drive 身份。`create` 仅接受新建或显式条件替换。`control` 仅接受 Pause、Cancel，按 §5.3 绑定原始调用。禁止提交任意快照、强制完成或提高预算 |
| `driver@1.reconcile/abandon` | 授权的人工处置入口 | 分开授权，要求明确确认、匹配未决 attempt 且原执行已停止。Eval 无处置权 |
| Session 受限的 `goal_load / goal_cas` | Driver 专用 | 只访问目标记录及关联的 Journal 标识。Driver 不获得完整 Session 权限 |
| Engine 受控流 | Driver 专用 | 独立服务键，复用原执行循环，普通 `RunRequest` 和流格式保持兼容 |
| 同一受控 Engine 键的只读历史检查 | Driver 专用 | 对同一实例和版本分别返回消息配对与未核实副作用的结论，附版本，不占用执行轮次，不触发修复、Hook 或工具 |
| 同一受控 Engine 键的 `cancel_attempt` | Driver 专用 | 按 session_id、instance、attempt_id 条件取消内部 Run，不取消流传输，不授予普通会话控制权 |
| Session 受限尾部修复 | 经授权的宿主维护入口 | 仅按 §3.4 人工处置。普通 Driver、工具和 Eval 无此权限 |
| 受限副作用核实 | 授权宿主通过 Engine 维护入口调用 | 仅按 §3.5 核实指定工具调用。Engine 验证证据，Session 条件写入核实结果。Driver、工具和 Eval 不得直接清除标记 |
| Session 受限契约的 `confirm_effect` | 仅授权 Engine 调用 | 通过生成 Client 按稳定身份和版本确认单个标记，不接受任意快照。使用受限服务键和方法白名单，避免继承[普通 Session 的服务级授权](../crates/permission/src/interceptor.rs#L35)。宿主经 Engine 维护入口核实，普通 CLI、Driver、Tools 和 Eval 均不得直接调用 |
| Session 受控快照读取与追加 | Engine 专用 | 只读诊断仅核对实例和版本；执行读取还须匹配未决 attempt，返回同一份已验证快照；追加时复查归属与当前消息版本 |

Begin、Settle、Block 是内部领域操作，不向 CLI 暴露。Driver 是受信写入者，纯函数提供可测试的业务约束，无法隔离恶意 Driver。若以后要求独立防护这一信任边界，需先重新评估服务拆分。

[CLI](../crates/permission/src/interceptor.rs#L45) 和 [Eval](../crates/host/src/rbac.rs#L27) 已获 Engine 服务级权限，[Engine](../crates/permission/src/interceptor.rs#L35) 也获 Session 服务级权限。新增窄能力使用独立服务键和方法白名单，按 Corin caller 授权，禁止用 DTO、`caller_meta` 或 `client_run_id` 代替。用真实插件身份覆盖拒绝路径。

### 2.2 装配与生命周期

[CLI](../crates/cli/src/app.rs#L643) 和 [Eval](../crates/eval/src/runner.rs#L316) 在 Engine 挂载成功后共用可选装配步骤。Driver 用 `inject` 声明受控 Engine 与 Session 目标存储能力，CLI 用 `optional_inject` 声明 Driver。受控组合须确保 Engine 可访问同源受控快照。按[插件依赖测试](../crates/cli/tests/plugin_dependencies.rs#L7)验证有无 Driver 的组合。能力消失时关闭入口，禁止降级为普通 Run。

遵守[贡献约定](../CONTRIBUTING.md#L64)。新服务声明 `envelope = "object"`，调用走生成 Client，传递 `call_ctx.child_options()`，局部超时只能缩短父截止时间。保留 `ErrorPayload` 的 code、category、certainty、retry、detail。禁止用直调、弱事件或裸后台任务绕开调用管线。

参照 [Engine 服务流](../crates/engine/src/service.rs#L928)，跨 handler 的生产者由所属 Fiber 的 `spawn_scoped` 托管，首次 poll 前建立 sink 结束保证。使用有界背压，同时监听调用与装载代次取消。卸载时停止新 Begin，按依赖顺序排空，`effect` 释放资源，显式 `app.close().await`。取消等待不能证明阻塞 I/O 已结束。清理回调不补发结算，意外 Drop 后按 §5.2 读回持久状态。

## 3. 会话、执行与工作区保护

### 3.1 Session 保护从 Begin 到结算的记录

[settle_run](../crates/engine/src/run/settle.rs#L153) 等待内部观察者后先释放槽，再交付外部终态。此时目标检查和结算尚未完成。Engine 槽只覆盖单 Run，持久 `pending_attempt` 覆盖从 Begin 成功到结算或人工处置提交的整个区间。不能通过轮询 Idle 取得执行权。

在工具不可写的会话存储中，按工作区命名空间和 `(session_id, instance)` 保存一条有界记录。包含 `goal_id, revision, objective, initial_input_committed, phase, limits, consumed, expected_version, pending_attempt?, stop_request?, last_settlement?`。累计轮数、上一轮规范化失败摘要和无进展计数随结算持久化。检查绑定只存可信标识和范围，恢复时由宿主重新核实。未决项保存唯一 attempt、轮次、预期版本、预留和已知分量。最近结算只保留标识、结果摘要与结算版本。目标记录独立于消息和工具可读 Artifact，不改变 Journal version 或会话活动排序。

Driver 读取目标快照及 Journal 标识，在锁外执行 Goal 纯函数。Session 在同一会话锁内按下表检查条件，成功时原子替换单条目标记录并递增 revision。所有操作都要匹配 session_id 和真实 instance；新建和替换均分配不可复用的 goal_id，除首次创建外都校验现有 goal_id。普通写入和维护在相同锁内检查未决标识。不跨 RPC 持锁，不同时重写两份文件。

| 操作 | Goal 条件 | Journal 版本条件 | attempt 与允许的改动 |
|---|---|---|---|
| Create | 不存在 | 等于创建快照 | 无 pending，创建 Ready |
| Create（显式替换） | 旧 goal_id 和精确 revision | 等于用户确认的当前版本 | 仅 Completed / Cancelled，无 pending、无活动 Drive 和写者。原子写入新 goal_id 的 Ready 记录 |
| Begin | 精确 revision | 等于目标 expected_version | 无 pending，写入新 attempt 和预留 |
| Pause / Cancel | 精确 revision | 不比较消息版本 | 只改停止意图或无 pending 时的阶段；保留预留、记账和版本 |
| Block | 精确 revision | 不依赖消息进度 | 匹配当前 attempt，只能保留 pending 并补充阻塞事实 |
| Settle | 精确 revision | Confirmed 用收据版本，NotRequired 用 Begin 版本 | 匹配当前 attempt，按 §5.2 一次记账并清 pending |
| 冲突记账 | 精确 revision | 同一实例重读的当前版本 | 同一 attempt，执行和必需消耗均明确时只记账并转 Blocked，已受理 Cancel 则转 Cancelled。不得采用他人版本续行 |
| Reconcile / Abandon | 精确 revision | 等于人工确认时观察的版本 | 匹配未决 attempt，按 §5.2 处置 |
| 显式启动 / 恢复 | 精确 revision | 等于用户确认的当前版本 | 无 pending，保留累计消耗，清除已处理的暂停意图并更新预期版本。即使阶段仍为 Ready 也递增 revision |

将条件比较封装在受限存储接口内。只允许专用停止请求更新和保留未决项的 Block 省略 Journal 版本比较，不对任意快照提供跳过校验的开关。冲突时按操作重读并由 Goal 重新判断，控制请求的重试边界见 §5.3，禁止覆盖更新后的目标。旧控制命令不得跟随目标替换或显式恢复进入新一轮。

**同一会话的下一个目标。** 普通 Create 遇到已有记录返回冲突。显式替换沿用 `goal_cas`，不先删除旧目标。替换与启动共用宿主准入互斥，检查旧调用已退出。一次写入更换目标身份并推进 revision，保留 Session 消息、实例和 Journal 版本。新目标独立确认原文、限额和检查绑定，首轮标志为 false，清空旧轮次、停止意图和结算摘要。宿主已有的累计限制按 §5.1 继续生效。回包丢失先按新旧身份读回，不自动再建目标。

Ready 或 Paused 须先取消并完成结算；Blocked 须先解决未决项和阻塞原因并结束旧目标。首版禁止直接替换 Abandoned，隔离保存未知事实和预留，独立维护后方可按宿主策略处理。不得借 clear、reset/delete 或淘汰规避这一限制。

| 未决期间的操作 | 处理 |
|---|---|
| 再次 Begin、替换目标、clear、普通 Run 或手动压缩 | 拒绝。失败不得改变已有预留 |
| [reset/delete](../crates/session/src/jsonl/mod.rs#L679)、普通修复、会重写历史的外部维护 | 在释放资源或改动文件前拒绝。存储层落盘前再次检查。仅允许 §3.4 的受限尾部修复和 §3.5 的指定副作用核实 |
| [自动淘汰](../crates/session/src/jsonl/mod.rs#L820) | 在候选会话锁内复查并跳过，不能仅依靠扫描时的保护列表 |
| 当前受控 Run 的 Journal 写入 | 只接受匹配的实例、attempt 与预期消息版本。普通追加和旧 attempt 不能冒用 |
| 当前受控追加触发的[自动 Vacuum](../crates/session/src/jsonl/vacuum.rs#L154) | 作为同一次追加提交，在原会话锁内校验实例、attempt 和预期版本。原子替换后 Journal 版本只推进一次，保留未知标记、稳定身份及核实依据，Goal 的 pending 与预留不变。无法保留这些事实时拒绝提交；替换失败时原 Journal 仍须可读 |
| 只读查看、暂停、取消、核对、放弃 | 只允许无写入的读取。控制和处置遵守 §5，未决期间 fork 暂拒绝 |

绑定前拒绝新写者，排空既有 Run 和维护操作。绑定期间关闭普通写入和资源清理入口。重启后即使不挂 Driver 也要在普通 Run 产生副作用前及存储写入时拒绝绕过 pending。解除绑定前确认无未决项和活动写者。无未决项且不涉及 Abandoned 隔离记录时 reset/delete 清理目标，残留记录不得绑定同名新实例，fork 不复制目标。Abandoned 的隔离记录也不得自动淘汰。损坏记录不得视作空记录。

**Fork 的受控准入。** [Fork 会生成新实例](../crates/session/src/jsonl/ops_fork.rs#L156)。源会话有 pending 时仍拒绝 Fork。其余情况保留普通 Fork 行为，不复制 Goal。派生会话若继承未核实的执行事实，或历史截断后无法判定副作用归属，Session 须保留可追溯的待核实状态，拒绝受控 Begin。新实例或截断本身不能证明副作用已消失。已确认事实仅在能核实其来源和适用范围时沿用，不因换实例重复核对。

### 3.2 Engine 保护单 Run 的控制归属

[现有控制请求](../crates/agent-ir/src/engine/service.rs#L89) 只定位 session_id。在已有 Running 槽内记录 `Ordinary` 或 `Controlled(instance, attempt_id)`，获取槽时一次设置。普通 [steer](../crates/engine/src/session/coordinator.rs#L284) 和 [cancel](../crates/engine/src/session/coordinator.rs#L378) 必须在同一临界区核对归属并取出对应 token 或入队。迟到请求命中受控槽时拒绝，输入留在 CLI；绑定调用取消、全局停机仍有效。

条件取消复用 [Coordinator 的 Run token](../crates/engine/src/session/coordinator.rs#L378)。受控槽在取得时记录预期实例和 attempt，在同一临界区核对三项身份和 Running 状态、复制该槽 token，出锁后只取消这枚 token。未命中、已封槽或身份不符时返回未命中，禁止退回 `cancel_session`。命中只说明已发出停止信号，最终结果以原流为准。

复用 [Run 循环](../crates/engine/src/run/mod.rs#L316) 中 Stop Hook 决策后的取消检查和[原子封槽](../crates/engine/src/session/coordinator.rs#L334)。[已有回归](../crates/integration-tests/tests/hooks_e2e.rs#L181)保护普通 Run 的 steer、取消和未消费输入返还。受控模式只收窄控制入口，不重复执行 Hook。

### 3.3 宿主保护权限和工作区

[Tools 使用宿主工作区](../crates/tools/src/service.rs#L46)，不同会话可访问同一文件树。受控宿主拒绝第二个可写会话、共享额外写目录和未受治理的写入通道。只有独立工作区的其他宿主可并行。按 [CLI 的目录解析](../crates/cli/src/app.rs#L449)核实实际会话目录和检查定义不在任何工具可写范围内。路径别名、外部写者或隔离能力无法核实时拒绝启动。

CLI 参照[现有执行入口](../crates/cli/src/service/core.rs#L443)，将 [AccessController::enter_session](../crates/cli/src/access.rs#L757) 的保护覆盖整个 Drive，包含轮间检查与结算。Eval 必须提供等价的准入互斥。[AccessGate](../crates/cli/src/access/gate.rs#L77) 纳入新增执行入口。绑定权限、目录、沙箱和检查配置，在 Begin、Engine 准入、检查前及采信前复核。会话互斥本身不能阻止交互审批改变权限。

- 范围内的单次批准继续走原工具治理。扩大权限、切换目录或更换检查配置须先暂停并重新确认，禁止在本轮静默生效。
- **撤权和降权优先。** 不等待 Drive 退出才禁止旧权限派发。先关闭相关入口，取消受影响的执行，确认活动写者停止后再完成[配置切换](../crates/cli/src/access.rs#L609)。切换失败保持关闭。热重载、绑定失效或不能确认写者退出时禁止下一轮，保留未决保护。

受控工具集禁止 `proc_start`，同时禁用 [Shell 前台超时自动转后台](../crates/tools/src/shell/mod.rs#L990)，检查器也受此限制。启动前和验收前核实无存活写者，参考[后台进程检查](../crates/cli/src/access.rs#L265)。仅禁工具名无法约束任意命令派生的进程。无法限制写入范围、证明进程退出或识别工作区变化时，关闭可写自动续行。T3 隔离不能替代工作区隔离。

### 3.4 未决会话的受限尾部修复

[默认配置](../crates/session/src/config.rs#L25)拒绝损坏尾部。受控路径保持严格读取。普通 [repair_with_cancel](../crates/session/src/jsonl/mod.rs#L214) 包含清理空文件等行为，不能原样作为未决期间的例外。复用 Session 的解析和锁，增加以下受限步骤。

1. 宿主排除旧 Driver 继续派发的可能，确认原执行、后台写者和阻塞写入均已退出，保持独占。若无法证明，继续隔离。
2. 在会话锁内只读诊断。要求目标记录可读，goal_id、revision、pending attempt、会话头和 instance 匹配。只允许完整有效前缀之后的最后一条未写完记录，拒绝中段损坏、空文件、损坏头、完整但非法的尾行和实例不符。不能只依据[普通尾部容错标记](../crates/session/src/jsonl/reader.rs#L386)决定修复。
3. 展示有效前缀版本、拟截断长度和原文件摘要，锁外取得明确人工确认。此入口以原文件摘要、有效前缀和上述身份为条件，不要求先成功加载完整 Journal。重新加锁复查，原件有变化即退出。先在工具不可写位置保存并核验原始副本，再仅截去残尾、同步文件、失效缓存并严格重读。备份失败禁止截断。
4. 修复不更新目标预期版本、不结算、不清 pending、不释放预留。重读成功后进入 §3.5 的消息检查，仍按 §5.2 保持待核对；中途崩溃或回包丢失先重新诊断，禁止盲目再次截断。无法恢复时保留原件和隔离状态，交由离线维护，禁止自动重建或重新绑定。

### 3.5 消息配对与未核实副作用

JSONL 解析成功只证明文件可读。即使没有残尾，进程也可能在写入 Assistant 的 ToolCall 后、写入 ToolResult 前退出。Engine 从[现有配对算法](../crates/engine/src/run/journal.rs#L208)提取只读判断，复用同一套调用 ID、批次和历史窗口规则。不得在检查中直接调用[会补写内存消息的加载路径](../crates/engine/src/run/journal.rs#L131)，Driver 不解析或重建历史。

**分别判断历史结构和副作用。** [恢复逻辑](../crates/engine/src/run/journal.rs#L260)可能补齐缺失结果，但操作是否生效仍然未知。Engine 对新产生的未知结果保留可持久化的结构化标记，关联会话实例和工具调用；后续消息追加、压缩或更换目标不能自行解除标记。只有可信核对证据才能解除。Driver 不从文本前缀、`is_error` 或尾部配对成功推断副作用已核清。旧历史缺少足够证据时，拒绝受控执行并转独立维护。

**副作用记录的持久身份。** 受控调用使用 `(来源 session_instance, attempt_id, tool_call_id)` 标识，attempt_id 跨重启不可复用，同一 attempt 内的工具调用 ID 必须唯一。[默认 Run ID 生成器](../crates/engine/src/session/types.rs#L102) 重新创建后会从初始序列开始，不能单用 run_id 或 tool_call_id 匹配证据。普通 Run 缺少 attempt 时，在生成记录时分配独立且不可复用的持久标识。Fork 保留来源身份，确认写入仍须校验当前目标实例；历史来源无法确认时拒绝受控准入。

在受限修复后、Reconcile 转为可恢复状态前、显式启动或恢复前检查。Driver 只接受与观察到的实例和 Journal 版本一致的结论，后续 CAS 仍核对同一版本；版本变化则丢弃结论。实际 Run 准入在自己的已验证快照上再检查一次。

| 结果 | 首版处理 |
|---|---|
| 调用一一配对，且有可信依据确认无未核实副作用 | 允许继续核对其他执行事实。结果顺序可不同，配对本身不证明工具成功 |
| 配对缺失，或虽已配对但副作用未核清或无法判定 | 禁止自动补写和恢复。未决目标保留 pending，写者停止后可按下述步骤核实副作用。缺失消息仍须独立维护，无法核实时可按 §5.2 放弃 |
| 重复结果、外来 ID、孤立结果、调用 ID 歧义 | 拒绝猜测配对，隔离并保留证据 |

**先核实执行事实，再结算目标。** 两步均可独立重试，不重新调用工具。

1. 宿主确认旧调用和写者已停止，提交与指定工具调用绑定的可信证据。此步允许读取仍有未知标记的记录，无须先通过 Reconcile。Engine 核验证据后调用 `confirm_effect`。Session 在锁内比对当前实例、观察版本、副作用记录的持久身份和原标记；有关联 pending 时同时匹配目标和 attempt。仅将匹配项改为已核实，保留核实依据并推进 Journal 版本，不改消息、Goal、预留或费用。同一目标实例、持久身份和证据的重交先核对已保存的确认结果，命中时直接返回，不重复推进版本，冲突证据拒绝。
2. Driver 重新读取实例与版本，复查配对和全部未核实项。两项通过后，才按 §5.2 对同一 pending 执行 Reconcile。两步间崩溃时保留 pending，重启后读回已确认事实，不能重复记账。证据不足或核实入口不可用时保持隔离，允许按条件放弃。

首版不增加在线消息修复写入口。独立维护后须重新读取并通过检查，人工核对未知副作用。不能证明安全时继续隔离。已有 pending 的普通维护禁令仍有效；无 pending 的不合格历史在 Begin 前拒绝，避免反复预留。

## 4. 一轮执行与最小终态

### 4.1 受控流只补充现有结果缺少的事实

复用 [RunResult](../crates/agent-ir/src/engine/service.rs#L175) 的身份、状态、停止原因、用量和未消费输入。受控终态在原始终态 Envelope 外仅增加以下信息，普通流保持不变。

| 补充信息 | 规则 |
|---|---|
| `attempt_id` | 绑定 Begin。检查流内 session_id、run_id 一致性及终态关联 |
| `commit` | Engine 在放槽前冻结 `CommitOutcome`，按下表区分。禁止放槽后读回冒认本轮提交 |
| `initial_input_observation` | Engine 报告本轮 `InitialInputObservation`，取值为 `NotSubmitted / Committed / Unknown`。独立于 Goal 持久布尔值，见 §4.2 |
| `cost_complete` | 受控终态必填布尔值。Engine 报告本轮费用是否完整，`RunResult.usage.cost` 仍承载已知小计。无论是否设置费用上限，Driver 都须将两者传给 Goal，不从小计或空 `blockers` 推断完整性，不改变普通 `engine@1` 格式 |
| `blockers` | 结构化记录工具结果未知、必要提交未确认、内部保护耗尽、必需用量缺失等明确事实。未知类别阻止自动续行 |

| CommitOutcome | Engine 必须证明的事实 | Driver 的处理 |
|---|---|---|
| `NotRequired` | 本轮没有提交，也没有必须落盘的变更，Journal 仍应处于 Begin 版本。例如[首轮暂存输入](../crates/engine/src/run/journal.rs#L369)未提交即失败 | 若执行与必需用量均明确，按实际消耗结算并停止。无提交不等于免费，不授予自动续行资格 |
| `Confirmed(instance, version)` | 本轮有提交，所有必要写入均已确认。版本取自 Journal 最后一次已确认提交 | 允许继续判断，仍须核对身份、工具结果和目标检查 |
| `Unconfirmed` | 必要写入失败、回包不确定，或不能证明前两类 | 保留 pending 和预留，等待核对。不得用早先的成功版本替代 |

[终态刷写](../crates/engine/src/run/journal.rs#L583) 有 best-effort 路径，先前成功的版本不能掩盖后续必要写入失败。由 Engine 明确哪些写入影响恢复和续行，记录其确认结果。[工具分发](../crates/engine/src/tools/dispatch.rs#L283)和[历史修复](../crates/engine/src/run/journal.rs#L260)在判定处报告阻塞事实，Driver 不解析文本前缀。能证明未执行的准入拒绝按 §5 单独处理。

保留 Host 的 [next_engine_event](../crates/host/src/engine_stream.rs#L31)，Driver 独立适配受控流，先共享协议用例。只接受唯一终态之后的正常关闭，尾部等待取现有 1 秒与父剩余时间的较小值。无终态、错身份、重复终态、尾随事件、错误或超时均停止。特别覆盖 [stream_bridge](../crates/engine/src/stream_bridge.rs#L153) 合成失败再报错的路径，合成零值不能用于计费。

### 4.2 执行顺序

1. **显式启动。** 创建、重新启动 Ready 或恢复时确认目标、检查绑定、版本、权限与预算。按 §3.5 核对历史。读取原始会话时禁止隐式升级。[普通 JSONL 加载](../crates/session/src/jsonl/mod.rs#L168) 可能补写 instance，旧格式须在进入实验前独立维护。
2. **Begin。** Goal 检查阶段为 `Ready`、无未决项、无停止请求、允许推进且预算充足。CAS 匹配目标预期 Journal 版本并预留一轮。只有明确收到本次 Begin 成功的调用可派发一次。回包丢失时不猜测、不重发 Run。派发权只属于获准的当前调用，不能从读回的 pending 恢复。
3. **受控准入。** Engine [取得槽](../crates/engine/src/service.rs#L287)后，通过 Session 校验 pending、实例、版本及已提交的 Cancel，使用同一份快照初始化 Journal。若取得槽前取消信号未命中而存储已有 Cancel，返回明确未执行。否则在修复、Hook、模型、工具之前拒绝冲突或需要修复的历史。[RunStarted](../crates/engine/src/run/mod.rs#L126) 不证明准入成功。
4. **执行。** 依据首轮输入的提交事实选择内容，不能按轮号推断。已提交后只允许服务端[有界合成输入](../crates/engine/src/run/journal.rs#L379)，限制长度和次数，写入历史但不产生新授权、ReviewIntent 或重复项目规则。[普通非空输入](../crates/engine/src/run/mod.rs#L273) 即使带 resume 仍会走用户输入路径。
5. **检查。** 按 §4.3 转发非终态事件，确认流正常关闭后区分 Run 终态与目标终态。重读控制请求，调用 §5.1 的统一决策函数。仅在其返回“执行检查”时运行绑定检查并计入消耗。
6. **Settle。** Goal 根据本轮事实和最新控制请求计算下一状态。Driver 按 §3.1 选择条件并提交 CAS。暂停或取消抢先更新 revision 时，只能针对同一未决 attempt 重算。未知结果走 Block，Journal 冲突按 §5.2 处理。
7. **通知。** 结算确认后才能发出 `RoundSettled` 和目标结果。Corin 的 `PushOutcome::Sent` 仅表示传输层已接受事件，不保证 CLI 已读取、渲染或用户已确认。首版不增加逐轮 ACK。仅在决策允许续行且 `RoundSettled` 发送返回 `Sent` 后，复查当前 Drive、父调用取消状态和持久停止请求，再携带本次 Settle 返回的 revision 和已确认版本回到步骤 2。停止请求改变 revision 时旧 Begin 必须失败，禁止刷新后重跑。通知失败不回滚结算，按 §4.3 收尾。

**首轮输入。** 新目标的 `initial_input_committed` 初始为 false，只记录已确认的持久事实。Engine 通过受控终态单独报告本轮观察。参照 [Journal 提交](../crates/engine/src/run/journal.rs#L406)和[丢失回包后的批次核对](../crates/engine/src/run/journal.rs#L522)，不能以暂存、同文匹配、模型调用、轮次或元数据提交推断真实输入已写入。

| 本轮观察 | Goal 处理 |
|---|---|
| `NotSubmitted` | 确认本轮没有提交真实输入，保留原值。已有 true 的合成续行可正常结算；原值为 false 时核清消耗后暂停或取消。仅暂停且重新授权后才能再次使用原文 |
| `Committed` | 确认本轮真实输入所在批次已落盘，正常结算时置 true，即使随后执行失败也不回退 |
| `Unknown` | 保留原值和 pending，记录待核对事实，禁止重发或续行 |

拒绝将缺字段、未知枚举值或矛盾组合（如 `NotRequired` 同时报 `Committed`）默认为未提交。此类结果一律保留 pending。无法正常结算时，把可证实的提交事实随未决记录保留，人工核对后再合并；原值为 true 时不得退回 false。

**派发与去重。** 受信 Driver 对每个 attempt 只消费一次派发权，禁用受控 Run 的自动重试、重连重发和并发副本。重复回调或同一 Begin 成功结果的重复交付不得产生第二次 RPC。Engine 槽可拒绝并发执行，不能在放槽后凭相同版本识别所有重复请求，尤其是 `NotRequired`。首版不提供 Engine 持久派发去重，不支持多 Driver 接管，也不引入永久 Run 日志。

### 4.3 下游不读取时如何收尾

Engine → Driver 和 Driver → CLI 是两条独立的有界流。[Engine 桥接层](../crates/engine/src/stream_bridge.rs#L149)等待发送容量时，若 Driver 又卡在向 CLI 发送，原流终态也可能无法到达。首版逐条转发，每次发送同时监听父取消、代次退出、有限的下游等待上限和扣除收尾预留后的剩余时间，取最早到达者。该上限独立于 §4.1 的终态后等待时间。

1. 下游仍连接但持续不可写时，停止转发并标记本次交付失败。通过受控取消停止仍在执行的 Run，取消请求本身也有时限。检查已开始时请求停止。不得阻塞等待取消回包才读取 Engine 流。
2. 父调用仍有效时，在剩余收尾预算内继续读取原流，只保留结算所需的有界事实。跳过尚未开始的检查。若正常关闭、事实完整且写者已停止，结算为 Paused，已受理 Cancel 则转 Cancelled。否则保留 pending。禁止开始下一轮。
3. 在传输仍允许时以明确错误结束下游，不能发送成功终态或无限等待错误送达。若 Settle 已提交才遇到通知失败，不回滚、不再次记账，读回持久记录，仅对符合条件的目标允许显式启动或恢复。下游已 Drop、父超时或卸载时直接遵守 §5.3，不另起后台消费者。

## 5. 结算、恢复与停止

### 5.1 固定检查、停止判据与预算

阶段 B 仅实现一个固定 Rust 测试目标。宿主用内部 Rust trait 绑定检查 ID、固定测试清单、工作区、可执行文件、参数、范围和超时。检查器不单独挂插件，不拼接用户输入或工具输出。验证测试定义和覆盖范围未变，采信前再次核对工作区。构建产物写入隔离目录。[CheckObservation](../crates/agent-ir/src/types.rs#L1077) 不能独立证明完成。

宿主适配器复用现有受管进程能力，参考[验证工具](../crates/tools/src/verification.rs#L1)和[进程启动守卫](../xtask/src/rules.rs#L18)。领域模块和 Driver 不直接启动 Cargo，不从 CLI 或 Host 绕开守卫。固定可执行文件和参数仍会运行工作区中的构建脚本、依赖和测试代码。探针须覆盖这些子进程的目录权限、环境、网络策略、有界输出、超时、取消及进程树回收。不能证明已停止时保留 pending。不能满足现有工程门禁时只交付 A，不扩大白名单来通过验收。

**可信结果的最低要求。** PR 0 用宿主控制的固定夹具证明分类可行，PR 5 用真实目标重复验证。执行前冻结非空的预期用例 ID 集合和检查定义。检查器必须能区分构建、测试发现、逐例执行和进程退出，核对本次运行的有效证据与预期集合完全一致，每个用例恰好一个可信终态。出现忽略、过滤、重复或额外用例，或因平台差异及结果截断无法核实时，均返回 `Unknown`。

退出码、普通 stdout、测试程序自行写出的报告都不能单独证明成功。使用工作区代码无法冒充的宿主观察结果，测试程序输出仅供诊断。即使观察到断言失败，只要覆盖不全或执行异常，仍优先返回 `Unknown`。探针不能区分真实结果与伪造输出时，停止阶段 B 接入，保留离线夹具。

| 观察结果 | 判定 |
|---|---|
| 绑定测试全部实际执行并通过，证据新鲜 | `Satisfied` |
| 套件正常完成，存在可定位的断言失败，能给出失败用例及修复范围 | `Incomplete`，下一步限定为修复这些失败 |
| 编译或启动失败、超时、崩溃、漏跑、测试定义或范围变化、结果过期、无法可靠分类 | `Unknown`，正常退出码或模型自述均不足以确认成功 |

用排序后的失败用例标识和稳定断言类别生成有界摘要，排除时间戳、临时路径和日志噪声。首次失败计 1，相同摘要连续出现则加 1，不同摘要重置为 1。达到宿主配置的有限阈值即暂停。无法可靠比较时返回 `Unknown`。摘要和计数随 Settle 一起持久化，重新启动不清零。

**Goal 用一个纯函数按下表顺序决策。** Driver 只提供事实并执行返回的动作。检查前先判断第 1～3 项；均未命中、提交为 `Confirmed` 且检查预算充足时返回“执行检查”，否则按表停止。检查结束或结算 CAS 冲突后，以最新事实重新调用同一函数，不重复执行已完成的检查。可安全结算时 Cancel 优先于 Pause，两者均优先于完成或续行。曾被 Stop Hook 阻断后正常结束仍可检查；内部保护耗尽则按第 3 项暂停。

| 优先级 | 条件 | 处理 |
|---|---|---|
| 1 | 身份或版本冲突、执行、副作用或首轮输入提交不明、写者未退出、Engine 原流异常、缺少提交分类、`Unconfirmed`、必需用量未确认 | 按 §5.2 区分明确未执行、已知冲突和未决结果。不能证明安全时保留 pending |
| 2 | 下游转发超时、停止请求、未消费输入、权限或工作区绑定失效 | 结算已知结果并暂停或取消，保留未消费输入 |
| 3 | `NotRequired`、Run 非 Completed（含 `BudgetExceeded`）、内部停止保护耗尽、等待人工决定或无法识别的阻塞原因 | 执行事实已知时结算后暂停，保留原因。未知阻塞若影响执行确定性，按第 1 项处理 |
| 4 | 可信且新鲜的 `Satisfied` | 结算为 Completed。最后一轮恰好用完额度仍可完成 |
| 5 | 额度不足、无进展达到上限、检查缺失或 `Unknown` | 执行事实已知时结算并暂停，说明原因 |
| 6 | `Incomplete`、存在下一步且仍有额度 | 结算后重新申请 Begin。其他情形一律暂停 |

**预算作用域。** Engine 的 [TurnBudget](../crates/agent-ir/src/engine/types.rs#L192) 约束单次 Run。Goal 按目标跨 Drive 保留累计用量，显式替换后新目标使用重新授权的额度，旧消耗不退款、不重复扣除。宿主仅按已配置的范围和生命周期执行累计限制。未提供此能力时不承诺跨目标或跨重启总额控制，不新增计费服务。

**Round 与 Turn 分开计量。** `max_rounds` 限制 Goal 可执行的受控 Run 数，每次 Begin 预留一个 Round。Engine 的 [`max_turns`](../crates/agent-ir/src/engine/types.rs#L192) 只限制单个 Run 内的模型 Turn。若配置目标级 `max_total_turns`，按 [Engine 实际完成的 Turn 数](../crates/engine/src/budget.rs#L151) 跨 Run 累计。剩余 Round 数不能作为单次 Run 的 Turn 上限，工具调用也按独立单位计数。

[Engine 普通入口](../crates/engine/src/service.rs#L312) 会整体替换默认预算。受控入口仅在相同计量单位内按字段取 Engine 有效配置、用户上限和目标剩余额度及宿主已配置的适用剩余额度的最小值，时间另受父截止点限制。Begin 前无可用 Round 时停止。派发前复查本轮已获预留和适用的 Run 限额；最后一个已预留的 Round 仍可执行。有效 Run 限额为零时停止，不传零或将零改成无限额。首版必须配置有限 Round 数、活跃时间和无进展上限。显式恢复不重置累计消耗和无进展计数。无可靠进展依据时不自动续行。

**计时边界。** 当前 Drive 用单调钟和父截止点限制总时长，覆盖准入、执行、等待、检查与收尾。派发前扣出有限收尾时间，剩余不足则不派发。持久化以准备本轮结算快照时已知的活跃时间为准，按区间增量累计，暂停时间不计。CAS 冲突重算时从同一起点重新取样，不能叠加失败尝试的快照。当前 Drive 内后续轮次仍按实际经过时间扣减，跨重启不比较单调时钟。最后一次落盘及回包延迟不另写一次 CAS 补记，因此跨重启的累计值存在这一测量误差。崩溃后必需时间用量无法核实时保留预留。

**费用完整性。** [Usage 累计](../crates/agent-ir/src/types.rs#L423) 会保留已知分量，最终 `cost` 有值不能证明每次调用都有计量。受控 Engine 逐次检查模型、摘要、压缩及失败请求返回的部分用量，独立记录已知小计和完整性。即使未启用费用上限也要记录缺口，不能只依赖[现有预算检测](../crates/engine/src/budget.rs#L175)。后续有效费用、换轮或恢复都不能覆盖此前缺口。

Goal 将 `cost_complete` 与既有累计完整性取逻辑与，随结算或未决记录保存。未启用费用限制时，`false` 表示只知道小计，总费用未知，不因这一项单独阻塞。启用费用限制时，Engine 同时在 `blockers` 报告必需用量未确认；即使该原因漏报，Goal 也须按 `false` 触发优先级 1，保留 pending 和必要预留。核清后只计入一次最终总量。缺失或非法字段按受控终态协议异常处理，不默认完整。单次模型调用可能超出估算，超额照实记录并停止。

### 5.2 目标状态与异常恢复

持久阶段只有 `Ready / Paused / Blocked / Completed / Cancelled / Abandoned`。`Running` 只属于当前调用。`Ready` 表示业务上允许申请 Begin，不触发执行。`pending_attempt` 单独表示一轮尚未结算。“执行中”指 Ready 且有 pending。结算动作由 §5.1 的统一决策函数决定，下表仅映射持久状态。

| 当前状态 | 操作或事实 | 结果 |
|---|---|---|
| 不存在 | Create | Ready，无 pending，等待显式启动 |
| Ready，无 pending | 显式启动 | Ready，无 pending，推进 revision 后才登记新 Drive |
| Ready，无 pending | Begin | Ready，有 pending，预留一轮 |
| Ready，无 pending | Pause / Cancel | Paused / Cancelled，阻止下一次 Begin |
| 执行中 | Pause / Cancel | 保留 pending 和预留，记录停止请求。Cancel 可升级 Pause，反向不得降级 |
| 执行中 | §5.1 返回完成、续行、暂停或取消 | 清 pending，分别进入 Completed、Ready、Paused 或 Cancelled。续行保存预期版本，停止保存原因 |
| 执行中 | §5.1 返回冲突记账或保留未决项 | 冲突记账按 §3.1 清 pending，转 Blocked，已受理 Cancel 时转 Cancelled；保留未决项时转 Blocked，保留 pending 和停止请求 |
| Blocked，有 pending | Reconcile / Abandon | 核对后 Paused 或 Cancelled；放弃后 Abandoned。清 pending |
| Paused 或 Blocked，无 pending | 显式恢复 / Cancel | 重新核实后 Ready，清除已处理的 Pause / 直接 Cancelled |
| Completed、Cancelled、Abandoned | Begin 或恢复 | 拒绝 |
| Completed 或 Cancelled，无 pending 且旧调用已退出 | 显式条件替换 | 旧目标保持终态语义，新目标以新身份进入 Ready，不自动执行 |
| Abandoned 或其他非终态 | 直接替换 | 拒绝，按 §3.1 处置 |

其余迁移默认拒绝。相同停止请求幂等。结算时将已处理的停止意图写入摘要并清空 stop_request；存在未决执行时不得清空。**重启只读回状态，不启动执行。** Settle 已成功而下一次 Begin 尚未发生时，Ready 无 pending，可由用户重新启动。发现遗留 pending 时，即使磁盘阶段仍为 Ready，也按待核对处理；旧调用确定退出后先用同一 attempt 条件转为 Blocked，再允许人工处置。活跃 Drive 尚未退出时禁止第二个调用接管。

**异常与记账规则**

| 场景 | 持久处理 |
|---|---|
| 正常结算 | 在一次 CAS 内计入实际消耗、清 pending、写最近摘要、更新预期版本和阶段。相同 attempt 与相同结果只返回最近一次结算，不同载荷或旧 attempt 拒绝 |
| 明确未执行且无消耗 | 即使受控流建立前即拒绝，也须核对实例和 attempt。释放预留并暂停，已受理取消则进入 Cancelled。版本冲突按下一行处理 |
| Journal 已变化但执行与消耗明确 | 重读同一实例和 pending，使用当前版本作为条件，仅记账并阻塞（已受理取消则进入 Cancelled）。保留原预期版本供核对，不能将他人的提交当成本轮收据 |
| 回包丢失 | 只读核对目标身份、attempt 和摘要。匹配则返回既有结果；未决则停止。禁止重发 Run 或绕开父取消 |
| 未决执行结果未知、带 pending 重启、写入失败 | 能写时保留 pending、预留和已知分量，不能写时保留原记录。界面显示待核对，禁止自动重放，超时不解除保护 |

**核对**仅支持证据齐全的未决轮次。宿主确认原调用、阻塞写入和后台任务均已停止，用户核实工作区与必需用量。在宿主排除旧 Driver 继续派发的可能后，用目标身份、实例、revision、attempt 和人工观察的 Journal 版本做条件写入。先按 §3.5 核实副作用，并在最新版本通过消息配对和副作用检查，再核实真实输入是否已提交并保存确认值，最终总量只计一次，清 pending 后进入 Paused 或按已受理的取消进入 Cancelled。核对不能直接完成或启动目标。

**放弃**处理证据无法补齐的目标。仍须证明旧 Driver 无法再派发且原执行和写者已停止。经授权用户明确确认后，原子写入不可恢复的 Abandoned 终态，记下已知消耗、未知项、预留和原因，清除活动 pending。未知额度不得作为已退还余额复用。不能证明已停止时继续保护，不以放弃绕过活动写者检查。

显式启动或恢复须重新确认当前版本、授权与检查绑定，旧验证证据失效。CAS 只保证同一轮次至多记账一次，不能保证外部副作用恰好一次。

### 5.3 业务停止与调用中断

| 触发 | 取消范围 | 收尾 |
|---|---|---|
| Pause | 不取消当前 Run，轮界暂停 | 提交停止请求后跳过尚未开始的检查，结算已知结果 |
| Cancel | 先确认停止请求已持久化，再对当前 Run 发 `cancel_attempt` 或通知检查器停止 | 继续读取原 Engine 流，保留外层 Drive 的结算机会。执行退出或必需用量无法确认时保留 pending |
| 传输 Drop、父调用超时、Fiber 卸载 | 整条调用链取消 | 不保证还能发起 CAS。读回前不宣称结算成功，不自动重放 |

**原始控制归属。** Driver 在本装载代次只保留当前 Drive 的局部身份、目标、活动 attempt 和检查取消句柄。显式启动、恢复和重新装载后的新调用使用不可复用的 `drive_id`。CLI 从启动确认或 `get` 快照取得该值，在用户发出指令时固定 `goal_id`、`expected_revision`、`expected_drive_id` 和 `action`，连同会话和实例一并发送。`drive_id` 只做关联，授权仍取 Corin caller。

- 有活动 Drive 时，`expected_drive_id` 必填且必须等于原始调用。handler 首次收到、每次重读后和重试前均验证，不能在收到延迟请求时填入当前 Drive 身份。缺失或不匹配直接拒绝，即使 revision 碰巧相同。
- 无活动 Drive 时只接受明确无 Drive 归属且精确匹配用户快照的命令，不重试。启动登记和退出摘除期间拒绝不明确的归属，提示重新读取。退出按身份摘除，旧请求不能降级为无 Drive 控制。
- 锁内核对归属，锁外执行 RPC。显式启动、恢复和替换推进 revision，使在途旧写入不能越过切换。只在同一目标、同一实例和同一原始 Drive 内按下表重试。

| Pause / Cancel 碰到的变化 | 处理 |
|---|---|
| 同一目标和 Drive 只因 Settle 推进 revision | 在调用剩余预算内，重读后按新 revision 有界重试停止请求。若 Ready 且无 pending，直接落为 Paused 或 Cancelled |
| 同一 Drive 的下一轮 Begin 先提交 | 记录停止意图，拦住后续轮次。Cancel 只针对此次 CAS 确认的当前 attempt；禁止用旧 token 命中新轮 |
| 已到终态或停止意图已满足 | 返回当前结果，不改账。Cancel 可以升级已提交的 Pause |
| 目标替换、显式恢复、Drive 或装载代次改变 | 拒绝旧控制，不能重新绑定。无活动调用时只允许对用户明确选中的当前快照执行合法迁移，不跨 revision 自动重试 |
| 重试耗尽、回包丢失或控制写入无法确认 | 读回核对，不能证明已受理时明确返回冲突或未知，不能声称已停止 |

只有停止请求可按上表重试。旧 Begin 失败不得刷新 revision 重跑。未决执行的停止请求与 Settle 竞争时，以成功 CAS 的顺序为准。

**执行中断。** [锁定版本](../Cargo.lock#L103)的 `corin-core` 流契约测试（`tests/three_planes_core.rs` 中的 `stream_token.cancel()`）表明，取消 RPC token 可使消费者收到 `StreamErrorKind::Cancelled`。因此业务 Cancel 不触发 Engine 流的传输 token。

1. 派发前登记本次 attempt 并复查停止意图。Run 尚未发出时发现 Cancel，按明确未执行结算。派发与登记 Running 槽之间的竞争由 §4.2 的取得槽后的准入复查覆盖。
2. 已派发时，Driver 通过同一受控 Engine 的生成 Client 单独调用 `cancel_attempt`。即使返回未命中或回包丢失，也继续按原截止时间消费原流，不改用普通 cancel，不重发 Run。原流正常关闭且事实完整时按 §5.1 结算，传输中断或事实未知时保留 pending。
3. 若仅检查尚未开始，跳过检查并结算已有 Run 的消耗。检查已开始时只通知匹配的检查器停止，确认其进程树退出。检查与结算分别继承 Drive 父调用的取消和截止点，业务停止不得取消结算分支。
4. CLI 主动停止优先提交业务 Cancel 并继续消费流。真正的 Drop、超时或卸载仍沿 Corin 取消链传播，禁止创建脱离父调用的任务或 token 补跑、补结算。

## 6. 合并顺序与验收

PR 0 先建立可重复的竞争夹具并记录现有行为，PR 1 可同步开发。探针允许暴露未满足条件，但须标明缺口和阻塞阶段，不能把未通过的用例当成后续能力已实现。PR 2、3 分别验证存储和执行契约，均通过后才合入 PR 4。

| PR | 范围 | 合并前必须验证 |
|---|---|---|
| 0 | 基线与竞争夹具 | 跑通下列现有基线。用 Latch、watch 或观察者定位槽登记、放槽、检查和结算边界。对比 RPC 取消与内部 Run 取消，构造残尾和重复派发样本，记录进程治理和八组测试分类探针结果，无法区分的样本阻塞阶段 B |
| 1 | Driver 内的 Goal 纯模块与架构登记 | 不启动 Corin，覆盖 §5.2 全部合法迁移和非法请求。验证 Cancel 优先级、旧控制拒绝、首轮观察三态、布尔值不可回退、条件替换、计时重算不重复扣费、超限暂停和永久放弃 |
| 2 | Session 受限存储与维护保护 | 两个存储实例竞争 Begin 只有一个成功。连续追加 Journal 不妨碍 Pause，旧 revision 不能覆盖新目标。放槽后结算前 reset/delete 被拒、淘汰跳过。旧实例、同名重建、损坏记录、写入失败和未挂 Driver 的重启均不绕过保护。受限修复用例见下表 |
| 3 | Engine 受控入口和最小终态 | 迟到普通 steer/cancel 不能命中受控槽，普通控制与停机不回归。版本冲突和未配对历史在 Hook 前拒绝，诊断不改文件。Provider 首轮失败无需提交时返回 NotRequired 和已知用量。早期提交成功而必要尾写失败时不得给出有效收据 |
| 4 | DriverPlugin 与隔离夹具，交付 A | 两轮、Unknown、重复终态、尾随错误、慢消费者、首次 poll 前取消、卸载及结算回包丢失。Settle 后、Begin 前崩溃可显式启动，轮间暂停拦住旧 Begin。业务取消保留结算机会，NotRequired 按已知费用记账，父调用 Drop 不重放。统计模型请求和真实副作用次数，验证没有重放 |
| 5 | 隔离宿主、授权与固定检查，交付 B | 既有 Run 未排空或第二会话共享写目录时拒绝绑定。撤权立即阻止旧权限派发，连续相同失败达阈值后暂停。Begin 后权限变化、后台进程、Shell 自动转后台、检查定义被改动均不能静默续行。未知费用可放弃且不能恢复。受管检查器通过下表用例及 `xtask arch` |
| 6 | CLI、Eval 与发布评测 | 真实身份越权测试、普通聊天及 JSON 兼容。固定任务、权限、模型和总预算，对比普通 Engine、单轮 Driver 与有界续行，统计交付率、误判完成、干预、重复副作用与每次成功成本 |

### 必须覆盖的故障交错

| 阶段 | 注入点 | 必须观察到的结果 |
|---|---|---|
| PR 2 | Begin 后追加最后一条记录时崩溃 | 严格读取失败。人工确认后只修复残尾，原件副本可核验，实例、pending 和预留不变，仍需核对 |
| PR 2 | 中段损坏、空文件、头损坏、Goal 损坏、实例变化、确认后文件变化或备份失败 | 不截断、不重建、不清预留。修复后回包丢失时先重读，不重复截断 |
| PR 3 | 槽登记前、执行中、封槽后分别取消，再发旧 attempt 的取消 | 登记前已提交的取消阻止模型和工具执行；执行中能收到业务终态及正常关闭；旧请求不影响新 Run。对照组在流仍阻塞时取消 RPC，按传输错误处理 |
| PR 3–4 | 首轮未提交失败、已提交后失败、提交回包不明 | 分别验证显式恢复后使用原文、仅使用合成输入、未核对前不启动。检查实际历史中的真实输入次数 |
| PR 4 | Begin 回包丢失、重复成功回调、NotRequired 放槽后重复调度 | 丢失时不派发，已确认的 attempt 最多发一次受控 RPC。分别统计 RPC、模型调用、工具副作用和结算次数 |
| PR 4 | Pause 与 Settle 竞争、下一次 Begin 抢先、旧 Cancel 晚于 Ready 重新启动或显式恢复 | 同一 Drive 能落下停止请求，已受理后无新增 Begin；旧控制不得命中新 Drive。已受理 Cancel 遇到可核清的版本冲突时只记账并取消 |
| PR 4 | CAS 冲突重算、结算回包延迟或断开 | 不重复扣费，不为最后一次 CAS 耗时另写目标。未能确认的结果先读回，禁止再次派发 |
| PR 5 | 构建脚本派生进程、测试超时、撤权和检查器中止 | 验证写入边界、进程树回收及无残留写者。无法验证则禁止通过或继续；不得新增未登记的生产进程启动点 |
| PR 2–3 | 截断残尾后留下缺失结果，另测无文件损坏的缺失、逆序完整、重复或外来结果 | 只有一一配对可通过。其余不触发模型、工具或自动修复；未决项保留。断言诊断前后文件字节相同 |
| PR 1–4 | A 的 Cancel 在 B 启动后才首次进入 handler；另测缺失 ID、装载代次变化、无 Drive 时的旧 revision | 全部拒绝，B 的 token、目标和预留不变。同一 A 内的 Settle 竞争可按 §5.3 有界重试 |
| PR 1、3 | 三态分别与历史 true / false 组合，另测字段缺失、非法枚举和矛盾收据 | 已确认值不回退，未知不能转成 false 后重发。合成轮 NotSubmitted 不清除 true |
| PR 4 | 下游保持连接但不读取，填满通道；另测收尾超时、通知失败和真实 Drop | 在配置的时限内退出。尚未结算时，原流完整且事实明确才记账一次，否则保留 pending。无后续 Run、无成功误报、无遗留转发任务 |
| PR 1–2 | 终态后两次替换竞争、旧 Cancel / Settle 晚到、替换回包丢失 | 仅一次替换成功，Journal 不变，新目标不受旧请求影响。非终态、Abandoned 和有 pending 的替换均拒绝 |
| PR 2–3 | 构造追加消息、压缩或目标替换后仍含已配对未知结果的历史；另测无可信标记的旧历史 | 配对可通过，副作用检查仍阻止 Begin。仅有工具文本不能解除阻塞。可信核对后再验两个判据 |
| PR 4 | 下游未读取但事件已入队；分别在下一次 Begin 前取消父调用或提交 Pause | Sent 不记录为用户确认。正常路径不等待 ACK；取消或停止后不派发下一轮，已结算结果不回滚 |
| PR 1 | 用同一决策函数覆盖多条件同时命中 | 正常完成且恰好耗尽额度的 Satisfied 可完成；BudgetExceeded 或保护耗尽则暂停；Hook 曾阻断后正常结束可检查。Satisfied 遇 Cancel 则取消，遇未知副作用则保留 pending，证据过期则暂停 |
| PR 1–2 | 分别在有、无宿主累计限制时恢复 Drive 和替换目标 | 同一目标用量不清零，替换后旧消耗不重复扣除或返还；已有宿主上限继续生效，无此配置时仅验证 Run 和 Goal 限额 |
| PR 2–3 | 核实指定调用后、Goal 结算前崩溃，再次提交同一证据；另测实例、调用或证据不匹配 | 重启后可读回核实结果，pending 和预留仍在。复查后只结算一次，不重跑工具。拒绝错误证据，其他未知项继续阻止恢复 |
| PR 2–3 | 重启后复用相同 run_id、tool_call_id，分别提交两个 attempt 的证据，再做压缩与 Fork | 仅指定来源和 attempt 的标记可被确认。派生实例保留来源，旧证据不能误清另一条记录；无法确认来源时拒绝 Begin |
| PR 2 | pending 期间触发追加内自动 Vacuum，对照外部手动维护、旧 attempt 追加和原子替换失败 | 合法追加只推进一个版本，重载后未核实及已核实记录均保留，pending 和预留不变。外部维护和旧写入被拒，替换失败后原记录可读 |
| PR 2–3 | 使用真实插件身份调用 `confirm_effect`，覆盖合法核实、重复证据、过期版本和越权请求 | 仅授权 Engine 的有效新确认推进一次版本；相同证据重交幂等。过期的新确认及 CLI、Driver、Tools、Eval 直调被拒，记录不变 |
| PR 3–4 | 依次返回 0.03 美元、未知、0.02 美元，通过受控流验证摘要和失败请求的部分用量，另测字段缺失 | 无费用限制且 `blockers` 为空时，Driver 仍传递 `cost_complete=false`，Goal 重载后保留 0.05 美元小计及未知总额。有限额时遇缺口即阻塞，保留预留，不为补齐样本继续派发。迟到的已知用量不能消除缺口，缺字段按协议异常处理 |
| PR 2 | 完整 Fork、截断 Fork、源会话有 pending、已核实或未核实的执行事实 | 有 pending 时拒绝 Fork。未核实或归属不明的派生会话不能 Begin。完整且证据适用时保留确认事实，不复制 Goal，不影响正常 Fork |
| PR 1、3 | Goal 上限 2 Round，单 Run 上限 3 Turn，累计上限 5 Turn；首轮用 3 Turn，次轮用 2 Turn | 次轮可用 2 Turn，不被剩余 1 Round 压成 1 Turn。最终累计 2 Round、5 Turn，不派发第三轮；有效 Run 限额为零时不构造无效请求 |

### 固定检查器的八组样本（PR 0、PR 5）

| 样本 | 必须得到的结果 |
|---|---|
| 全部预期用例实际执行且通过 | Satisfied |
| 完整执行，存在可定位的断言失败 | Incomplete，报告失败用例和范围 |
| 编译失败 | Unknown，不得归入断言失败 |
| 实际执行零例 | Unknown，即使退出码为零 |
| 用例被忽略、删除或过滤 | Unknown，指出覆盖缺口 |
| 程序伪造通过文本或替代报告 | 不采信伪造内容，无独立可信证据时为 Unknown |
| 测试程序异常退出 | Unknown，即使已输出部分通过结果 |
| 超时且有派生进程 | Unknown，确认进程树退出前保留 pending |

**阶段 B 的开放条件。** PR 0 记录上述八组样本的探针证据，PR 5 在实际受管环境中逐项复验。任一分类与预期不符、证据不可核验、进程回收或隔离与权限检查未通过时，只交付阶段 A，不开放可写自动续行。阶段 A 通过不能替代阶段 B。

### 首批现有基线命令（Windows GNU）

```powershell
.\cargo.cmd test --locked -p elfin-integration-tests --test hooks_e2e -- stop_hook
.\cargo.cmd test --locked -p elfin-engine --test provider_done_settlement --test session_tail_recovery
.\cargo.cmd test --locked -p elfin-engine --lib -- tool_stream_requires_one_terminal_output lost_append_reply
.\cargo.cmd test --locked -p elfin-cli -- engine_stream_only_publishes_a_confirmed_terminal
.\cargo.cmd test --locked -p elfin-engine --lib -- stream_bridge:: snapshot_exposes_settling_slot_state
.\cargo.cmd test --locked -p elfin-engine --test p0_lifecycle_and_cancel_regressions p0_terminal_observer_completes_before_next_run_can_acquire_session
.\cargo.cmd test --locked -p elfin-cli --test plugin_dependencies
.\cargo.cmd run --locked -p xtask -- arch
```

这些命令覆盖既有契约，不替代上表新增测试。代码落地后按 [贡献指南](../CONTRIBUTING.md#L49) 执行各 crate 测试、fmt、arch、doc、clippy 及发布前 CI。故障交错使用显式握手，不靠固定 sleep。若首版无法证明自动续行的判据或权限上限，仅保留阶段 A 的隔离夹具。
