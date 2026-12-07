# ADR 0004：将上下文管理拆分为 Tier-1 `context@1` 插件（`elfin-context`）

- **状态**：Accepted
- **日期**：2026-12-06
- **关联**：`context@1` 契约、`engine@1` 契约、ADR 0002
- **影响范围**：`crates/agent-ir`、`crates/context`、`crates/engine`、`crates/cli`、`crates/eval`、`xtask`
- **一句话**：将 KV-Cache 友好上下文投影、确定性 `microCompact`、头尾摘要与溢出升级从 `elfin-engine` 抽离为独立的 Tier-1 Cordis 插件 `context@1`（`elfin-context`），保持 `elfin-engine` 零 Cargo 依赖并通过 `optional_inject` 协作。

---

## 1. 背景与动机

1. `elfin-engine` 被定位为 Tier-2 可替换主循环，而上下文压缩与 KV-Cache 稳定策略（`CompactionCheckpoint`、`pruned_until` 水位、`UsageCheckpoint` 校准）是最具复用价值的核心策略资产。
2. 原策略实现内嵌于 `elfin-engine` 且配置项未完整暴露到插件 schema，导致策略无法独立热更新或被其它循环实现复用。
3. `turn.rs` 中同时混杂了上下文溢出重试与 provider 线兼容恢复（`strip_images` / `strip_reasoning`），难以单独单测。

## 2. 核心决策

1. **严格 Tier-1 隔离（与 `session@1` / `approval@1` 同构）**
   - `crates/context`（`elfin-context`）作为 Tier-1 crate 挂载 Cordis `"context@1"` 服务，声明 `optional_inject: ["provider@1"]` 以支持 `ProviderContextSummarizer`。
   - `elfin-engine` 对 `elfin-context` 保持**零 normal Cargo 依赖**（`xtask arch` 强制禁止），通过 `optional_inject: ["context@1"]` 与 `CordisContextPolicy` 桥接。
   - 未挂载 `"context@1"` 时默认退化为 `PassThroughContextPolicy`；支持 `context_backend`（`auto | passthrough | cordis_service`）与 `require_context_service: bool`（`elfin-cli` 默认开启 fail-closed）。
2. **精简 `"context@1"` 契约（`prepare` / `on_overflow` / `estimate`）**
   - Tier-0 `elfin-ir::context` 定义 `CONTEXT_SERVICE_KEY`、`CompactionCheckpoint`、`UsageCheckpoint`（新增 `compaction_level` 匹配字段避免跨级别校准污染）、`CompactionStage`、`CompactionDecision`、线 DTO 与共享 FNV-1a 指纹函数。
   - Provider 线兼容降级（`strip_images` / `strip_reasoning`）留在 `elfin-engine` 的纯状态机 `run/recovery.rs` 中，保证在 pass-through 模式下仍具备基础容错能力。
3. **独立插件配置与热更新**
   - `ContextPlugin` 完整暴露 9 个上下文调优参数（含 `auto_summarize`、`summary_model_alias`、`max_summary_tokens`、`soft_prune_tokens`、`hard_compact_tokens` 等）至 `config_schema()` 与 `volatile_paths()`；移除 `EnginePluginConfig::auto_summarize`。
4. **全链路可观测性**
   - `AgentEvent` 新增 `ContextCompacted` 与 `ContextOverflowRetry`，经 `CordisEventObserver` 路由至 `agent/context_compacted` 与 `agent/context_overflow_retry`，并在 `elfin-cli` 中渲染轻量提示行。
5. **保留纯 Rust 策略面供 `elfin-eval` 直调**
   - `elfin-context` 同时导出 `DefaultContextPolicy`、`ContextPolicyConfig` 与 `estimate_context_tokens`，供 `head_meta` 等微基准零拷贝直调。
