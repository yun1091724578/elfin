# PR 6 离线夹具与对照评测

[第八版实施指南](agent-driver-review.md)的阶段 B 仅在通过[受管进程探针](agent-driver-pr5.md)的 Windows 原生 Rust 环境中启用。编译特性和专用命令均需显式选择。普通聊天、交互审批、JSON 和原有 Eval 入口不自动启动 Driver。

## 入口

在 elfin 根目录运行。构建时的原生 Cargo 路径必须在执行机上仍然可用。命令不接受额外路径、脚本、模型参数或访问令牌。

```powershell
$env:CORIN_TEST_BLOCK_EXTERNAL_EGRESS = '1'
.\cargo.cmd run --locked --offline -p elfin-cli --features driver-experiment --bin elfin -- --experimental-driver
.\cargo.cmd run --locked --offline -p elfin-eval --features driver-experiment --bin elfin-eval -- --driver-benchmark
.\cargo.cmd test --locked --offline -p elfin-host --features driver-experiment --lib -- driver_eval:: --include-ignored --test-threads=1
.\cargo.cmd test --locked --offline --workspace --features driver-experiment --test plugin_dependencies --test cli_plugin_e2e --test mcp_and_multimodal_e2e
```

CLI 在隔离 App 中使用 elfin-cli 身份和可选 Driver 依赖，执行一次二轮修复，标准输出为单个 JSON 对象。Ctrl+C 先按当前 Drive 身份提交条件取消，继续消费原流。没有控制权时不改用普通 Run。实验使用独立的固定权限，无普通聊天会话的可变访问控制器。准入许可覆盖检查及结算。每次运行使用新会话、工作区和独立构建目录，只有 Released 才允许清理。保留或隔离的目录需按 PR 5 处理。

## 如何读结果

[评测](../crates/host/src/driver_eval.rs)用相同的离线 Provider 回放、真实 Engine、JSONL、固定审批和唯一工具 set_fixture。三个策略各跑三次，每次初始值都是十进制、宽度 3，交付判据是磁盘中的规范输入精确等于十进制、宽度 2。三条轨迹分别在首次请求、第二次请求或永不提出修复。它们用于检查协议行为，不能估计线上模型效果。

- 普通 Engine 只执行一次普通 Run。单轮 Driver 在首次检查后不再续行。有界 Driver 最多两轮。各组总上限均为 120 秒、4 个 Turn、2 次工具调用、1000 微美元。
- 交付率按最终文件计算。误判完成只统计 Goal 为 Completed 而文件不合格的样本。RunCompleted 仅表示普通 Run 已结束。
- 干预需求按仍需人工处理的未交付样本计。重复副作用按每个样本超过一次的已确认写入计。当前回放只有一个修复动作。
- 每次成功成本用该策略全部样本的计量成本除以交付数，零交付返回 null。每次请求回放 20 个输入和 5 个输出 token，单价均为每百万 token 1 美元。结果不含本机编译成本，不产生线上账单。
