# PR 5 隔离宿主验证

本页记录[第八版实施指南](agent-driver-review.md)的执行入口和限制。普通聊天和 CLI 默认装配保持原样。

## 绑定范围

[IsolatedDriver](../crates/host/src/isolated_driver.rs) 创建专用 Corin App。调用方提供受信 Provider、已有 JSONL 会话及其实例、独占的工作区、私有构建目录和受信原生工具链中的 Cargo 绝对路径。三个目录须互不包含。只读模式要求目录已存在，可写夹具要求工作区尚不存在，宿主获得独占权后才创建。会话启用 fsync，禁用自动建目录和自动截尾。同一用户、同一 home 的宿主按规范路径协调普通工具快照、额外写目录、全权限和独占目录。部署方仍须隔离不遵守锁协议的外部写者，禁止共享可写会话、工具链及构建目录。构建目录由调用方管理，须在确认进程退出后再清理。

通过生成的 Eval Client 读取、创建、显式启动及控制目标。单次许可覆盖读取、执行、检查和结算。撤权立即关闭派发并请求停止，不能用取消请求代替排空确认。关闭时调用 `close().await`。只有返回 Released 才允许交接。Retained 保留会话实例绑定，由独立维护身份读取、核实或显式放弃，放弃后仍保留隔离。Quarantined 缺少可靠退出或归属证据，禁止自动解锁或删除目录。读回 pending 不能触发重放。权限、工作区或检查输入变更后须重新核实并绑定。

固定目标 `rust-fixture-v1` 只读取 `src/fixture.rs` 中两行规范化常量，使用 UTF-8、LF 和末尾换行。示例如下。

```rust
pub const RADIX: u32 = 10;
pub const WIDTH: usize = 2;
```

宿主在独立目录内生成固定包、锁文件和 parse、render 两个测试。工作区的 manifest、构建脚本、任意源码和测试报告不能进入判据。检查器需要完整沙箱、网络隔离和可核实的前台退出。每次最多 90 秒，同时受 Drive 剩余预算限制。模型不获得 Shell、进程或文件写入工具。失败记录具体用例并暂停，修复后通过新绑定显式启动同一目标。默认路径不开放可写自动续行。可写探针只允许固定审批的 set_fixture 变更这两个常量。在首轮、检查和下一轮之间保持同一授权和目录独占。每个检查步骤都要核实独立计算的输出、用例清单和 Windows 作业对象的新增进程数及活动进程归零。

## 复验

在 elfin 根目录用 PowerShell 运行。真实进程探针默认标为 ignored，以下命令显式纳入。需要本机已安装的原生 Rust 工具链和支持 Full 的沙箱。

```powershell
$env:CORIN_TEST_BLOCK_EXTERNAL_EGRESS = '1'
.\cargo.cmd test --locked --offline --workspace --test goal_storage -- drive:: --include-ignored --test-threads=1
.\cargo.cmd test --locked --offline -p elfin-host -p elfin-driver --lib --test checker_probe -- --include-ignored --test-threads=1
.\cargo.cmd run --locked --offline -p xtask -- arch
```

[宿主集成测试](../crates/integration-tests/tests/goal_storage/isolated.rs)使用受控 Provider 替身和真实 Engine、Session、Cargo。先令 WIDTH 等于 3，确认断言失败并暂停，再关闭宿主、修复输入、重新绑定并核对原目标和版本。第二次显式执行后才允许完成。另有可写用例在一次 drive_stream 内观察到 Ready、Completed，两轮只有一次真实用户输入和一次工具写入。相同失败达到阈值时禁止第三次派发。

[检查器探针](../crates/host/src/isolated_driver/checker.rs)在测试二进制内构造编译失败、零用例、忽略、伪造、异常退出和携带子进程的超时。另用构建脚本验证越界写入被拒及取消后无延迟写入。未运行真实探针、未确认退出、架构守卫失败或外部写者未隔离时，保留阶段 A 的开放范围。
