# Agent Driver · PR 0 实测记录

环境为 Windows GNU、Elfin 4d0a64b 加本次工作树改动、锁定的 Corin 1.5.0。复现前先执行[第八版 §6 的八条基线](agent-driver-review.md#首批现有基线命令windows-gnu)，本轮均通过。以下命令从 elfin 根目录运行。

## 竞争和故障样本

```powershell
.\cargo.cmd test --locked -p elfin-engine --test p0_lifecycle_and_cancel_regressions -- --nocapture driver_probes
.\cargo.cmd test --locked -p elfin-session --test p2_durability_regressions -- torn
```

[槽位夹具](../crates/engine/tests/driver/probes.rs)用 RunObserver、watch Latch 和生成的 EngineContractClient 工作。超时只用于防止挂起。观察者等待本身受 Engine 时限约束。

- 看到 RunStarted 后通过普通 cancel RPC 取消内部 Run，命中。终态观察者阻塞时再取消未命中，放行后原流交付唯一 RunCancelled 并正常关闭。这还没有验证 PR 3 按实例和 attempt 取消。
- 相同时点取消外层 CallOptions 的 token，连续 10 轮复跑均观察到一个 RunCancelled 和正常 EOF。锁定版 Corin 的 `three_planes_core.rs` 另有等待流得到 StreamErrorKind::Cancelled 的分支。探针分别记录传输中断和 EOF，不依赖取消后一定交付业务终态。缺少唯一终态或正常关闭都不能据此结算。
- 终态观察者尚未返回时同会话重复 Run 被拒。原调用返回后，在模拟检查和结算各自停住时，再次发送相同输入均成功，共得到三个不同的 run_id。普通槽不提供跨 Run 去重。PR 4 必须另测 Begin 丢包和 NotRequired 的单次派发。
- [现有残尾样本](../crates/session/tests/p2_durability_regressions.rs)覆盖截断、残缺多字节 UTF-8、非法中段和损坏头部。普通修复通过不能证明 PR 2 的 pending 保护或受限修复。

## 进程治理与检查结果

```powershell
.\cargo.cmd test --locked -p elfin-tools --test tools_e2e -- t3_shell_execution t5_phase3_shell_env t2_read_edit
.\cargo.cmd test --locked -p elfin-sandbox --test inplace_sandbox -- blocks_secrets
.\cargo.cmd test --locked -p elfin-driver --test checker_probe
```

Tools 三项和 Windows AppContainer 一项通过，分别验证了目录边界、环境、输出截断、超时、主动取消、Job Object 孙进程回收以及沙箱内外文件与网络策略。它们使用各自原有的受管入口。没有放宽进程白名单。

[离线检查夹具](../crates/driver/tests/checker_probe.rs)冻结 parse、render 两个用例，由测试宿主调用固定函数并记录返回值。构建和退出故障由夹具注入，程序输出不进入判定。八组断言均通过。

| 样本 | 观察判定 |
|---|---|
| 全部通过 | Satisfied |
| render 断言失败 | Incomplete，定位到 render 和夹具范围 src/fixture.rs |
| 编译失败 | Unknown |
| 零例 | Unknown |
| 忽略、过滤、删除、重复、额外用例 | Unknown，覆盖不完整时优先于断言失败 |
| 只有伪造报告 | Unknown |
| 输出后崩溃 | Unknown |
| 超时且子进程仍存活 | Unknown，不能解除预留 |

**阶段 B 仍关闭。** 尚未在同一次真实 Cargo 构建、测试发现和执行中证明工作区代码无法冒充逐例结果，也未证明所有构建脚本及子进程都受上述隔离、前台执行和退出检查约束。PR 5 需在真实固定目标上逐项复验。PR 0 不提供生产检查器。
