# cordis-agent

基于 [`rust-cordis-sdk`](https://crates.io/crates/rust-cordis-sdk) `0.1.9` 的模块化 AI Agent 工程。

## 契约锚点（`provider@1`）

- **方法矩阵**：`complete`、`stream`、`list_models` 均同时支持 `call_iface` 与 `call_iface_stream`（值方法在流面为单元素流；`stream` 在值面委托给 `complete`）。
- **凭证安全**：JSON 面仅接受已注册模型别名，拒绝内联模型；对外摘要、`Debug`、错误消息与 Tape 均脱敏密钥与 URL 凭据；默认禁用 HTTP 自动重定向。
- **归因优先级**：仅两级——**宿主 Cordis 作用域 (`current_correlation_id()`) → `options.correlation_id`**，不读取 `caller_meta`。
- **错误契约（ADR 0004 / `rust-cordis` ADR 0013）**：`ExternService` 在 `call_iface` 与 `call_iface_stream`（通过 `StreamSink::fail_error`）上统一返回 `cordis::core::ErrorPayload`（与 `cordis::abi::ErrorPayload` 严格同一 `TypeId`）：`error` 为人类可读纯文本，结构化字段经 `code` / `category` / `certainty` / `retry` / `detail` 透传，并在 T1 `TraceSink` 中原样保留精确错误码（不再压扁为 `iface_error` / `stream_failed`）。
- **声明式能力与协作取消（`rust-cordis` ADR 0013）**：`EnginePlugin` 通过 `Plugin::optional_inject()` 静态声明 `tools@1`（挂载前可见，挂载后由内核硬封闭）；`provider@1` 与 `engine@1` 在 `ExternService::{call, call_stream}` 中接入 `CallContext::cancel()`，主循环调用 `provider@1::stream` 与 `tools@1::{list, execute}` 统一通过 `CallOptions::with_cancel` 跨 T1/T2 传播运行取消与单工具超时取消。
- **受管并发**：`ProviderService::stream` 全部经 `Ctx::spawn_scoped` 绑定到所属 fiber 生命周期，卸载或 `App::close()` 时自动取消并等待在飞流任务退出；生产源码裸 `spawn` 白名单为 0。
- **流式终态**：已启动的 `stream` 总是以唯一 `Done` 或 `Error`（含 `partial`）事件结算后关闭；调用方以终态事件判定业务成功或失败。

## 构建与门禁

Windows GNU 工具链请统一通过 `.\cargo.cmd` 执行（避免中文路径与缺失独立 MinGW 链接器问题，且勿对 `Cargo.lock` 执行无过滤 `cargo update` 触发 `windows-sys 0.61`）：

```powershell
.\cargo.cmd fmt --all -- --check
.\cargo.cmd run --locked --offline -p xtask -- arch
.\cargo.cmd run --locked --offline -p xtask -- test
.\cargo.cmd clippy --workspace --all-targets --locked --offline -- -D warnings
```

