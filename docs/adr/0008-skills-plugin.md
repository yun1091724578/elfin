# ADR 0008：独立 Tier-1 渐进式披露 Agent Skills 插件（`skills@1`）

- **状态**：已采纳（2026-12-21）
- **关联文档**：Corin ADR 0013《阻塞 I/O 与确定性故障模型》、Corin ADR 0015《心智模型与对外契约收敛》、Corin ADR 0016《配置 Schema 与易变热更新》、[Elfin ADR 0004](0004-context-plugin-extraction.md)、[Elfin ADR 0005](0005-permission-plugin.md)、[Elfin ADR 0007](0007-web-plugin.md)

## 背景与目标

Elfin 需要在不膨胀常驻系统提示词、不破坏多轮 Provider KV-Cache 前缀命中、不引发长程上下文压缩后技能失忆、不引入任何新外部 crate 膨胀 `Cargo.lock`、且严格守住仓库供应链防投毒与防路径逃逸边界的前提下，原生支持 **L1（目录索引）→ L2（按需正文加载）→ L3（按需附属资源钻取）** 三级渐进式披露 Agent Skills（`SKILL.md`）。

核心设计先在隔离 worktree 中完成了离线不变量（O-1..O-5）与 `deepseek-flash` 真机 A/B 消融实证（41 轮标准实验 + 6 轮严格无提示 HardCompact 消融），经对抗审计并全部加固后再正式合入主干。

## 核心架构决策

1. **独立 Tier-1 零出站 RPC 叶子插件 `elfin-skills` 与强类型契约 `skills@1`**：
   - 在 Tier-0 `elfin-ir` 定义纯数据 DTO（`SkillScope`、`SkillCapabilities`、`SkillCatalogResponse`、`SkillLoadResponse`、`SkillResourceResponse`、`SkillSearchResponse`、`SkillStatusReport`、`SkillTrustOutcome`、`SkillLoadReceipt`、`CheckpointOverlay`）与 `ToolResultDetails::SkillLoaded` / `SkillResourceRead` / `SkillSearched`。
   - `ToolResultMessage.skill` 采用 `Option<Box<SkillLoadReceipt>>` 装箱存储，使 `size_of::<ToolResultMessage>()` 保持 120B（+8B），`size_of::<Message>()` 保持 248B（**+0B 增量**）。
   - 在 Tier-0 `elfin-contracts` 以 `#[corin::service(name = "skills", version = 1, envelope = "object")]` 声明 `SkillsContract`（`capabilities`、`catalog`、`search`、`load`、`read_resource`、`status`、`reload`、`trust_project`、`revoke_project`），统一返回结构化 `ErrorPayload`。
   - `SkillsService` 严格为**无每会话可变状态**的只读叶子服务（零出站 RPC，零 `SKILL.md`/L3 正文常驻 RAM，仅缓存约 57 KiB / 100 技能的轻量元数据快照）；会话权威历史中的 `ToolResultMessage.skill` 为激活技能单一事实源（SSOT），天然无损跨越 `/resume`、`/fork` 与 `Fiber::update`。
   - 纯数值旋钮（`max_catalog_entries`、`max_catalog_bytes`、`max_body_bytes`、`max_resource_bytes`）经 `volatile_paths` 零重启热更新；涉及根目录或信任库路径的变更触发 Corin `Fiber::update` 重载并在 `ctx.try_effect` 注册 LIFO `shutdown()` 排空。
   - 所有磁盘操作严格经 `run_tracked_blocking_io` 离异步工作线程执行并传播 `CancelToken`（`BlockingError::Failed` 映射为 `Internal`，落盘后取消遵循 ADR 0013 标注 `certainty = "unknown"` / `retry = "never"`）。

2. **单聚合只读 `skill` 工具 + T1/T3 对等桥接 + 最小权限 L1 RBAC**：
   - `elfin-tools` 通过 `optional_inject("skills@1")` 与 `SkillsToolsDelegate` 经 `SkillsContractClient::new(&ctx)` 暴露单个聚合工具 `skill(action="load"|"read_resource"|"search")`（零 `elfin-skills` 编译依赖，静态冻结避免工具列表抖动，在 T1 进程内与 `--isolate-tools` T3 子进程宿主侧表现完全等价）。
   - `RemoteToolsService` 与 `permission@1` 严格拦截远程 worker 伪造 `annotations.source = "skills"`；`permission@1` 将 `skills` 命名空间从用户自定义工具通配规则隔离，并在 root 只读白名单显式放行 `skill`（`read_only = true, parallel_safe = true, open_world = false`）。
   - L1 `MethodAllowList` 严格最小权限：
     - `elfin-composite-tools -> skills@1::{capabilities, search, load, read_resource}`（禁止 `trust_project`/`revoke_project`/`reload`）
     - `elfin-engine -> skills@1::{capabilities, catalog, load}`
     - `elfin-cli -> skills@1::{capabilities, status, catalog, search, trust_project, revoke_project, reload}`（禁止 `load`/`read_resource`，确保 `/skill` 显式调用仍经 `tools@1` 落账）
     - `elfin-context`、`elfin-session` 与 `elfin-skills` 之间零边（`xtask arch` 强制禁止 `elfin-context`/`elfin-session`/`elfin-tools` 依赖 `elfin-skills`）。

3. **KV-Cache 零失效渐进披露与 `context@1` 统一 `CheckpointOverlay` 压缩防失忆**：
   - **L1 冻结注入**：仅当 `skill` 工具真实暴露且 `skills@1` 存在可信技能时，`engine@1` 在会话首次出现处一次性注入合成非系统用户消息 `<available_skills>`（`system_prompt` 保持纯规则且 `tools[]` 静态不变）；后续 L2/L3 仅作为 `ToolResult` 追加在尾部，正常多轮 **0 次前缀失效**。若中途运行 `/skills trust` 使可用技能从 0 变为 >0，则在下一轮自动补发一次 `<available_skills>`。
   - **Stage 1 `MicroPrune`**：`context@1` 仅扫描 Tier-0 `ToolResultMessage.skill`，在独立保活预算（16 KiB，`compaction_level < 2`）内保护每个激活技能的最新一次加载免被折叠，旧重复加载正常折叠；通过将 `pruned_until` 固定为 `cutoff_idx + 1` 且持久化 `preserved_skills_frozen`，彻底杜绝重复技能在相邻轮次间交替折叠/复活导致的 KV-Cache 抖动。
   - **Stage 2 `HardCompact`**：`context@1` 纯确定性产出 `<active-skills>` 账本，并接受来自 `engine@1` 的纯 Tier-0 `CheckpointOverlay { text, fingerprint }` 统一内聚在 `context@1` 内完成 token 预算、`UsageCheckpoint.overlay_fingerprint` 精确校准、Cache-Safe Fork 前缀对齐以及 `compaction_level >= 2` 紧急丢弃。
   - `engine@1` 在检查点边界按 `(covered_until, generation)` 缓存已脱敏与 XML 转义的恢复载荷（默认最多 4 个最近激活技能、上限 16 KiB）；对已恢复的 `Project` 技能每轮仅执行 **1 次**（`project_probe`）实时全树 SHA-256 校验，既无 TTL 盲窗（直接改盘无需 `/skills reload` 即刻驱逐并注入吊销提示），又避免 `K` 倍磁盘哈希放大。

4. **纵深安全边界与 OS 级渐进发现**：
   - **高信任优先防劫持**：`Extra > Builtin > User > Project`；同名冲突默认高信任胜出并在 `/skills status` 显式告警，支持 `scope:name` 显式消歧；同根内目录名与 frontmatter `name` 一致者优先于错名欺骗目录。
   - **全树 fail-closed 项目信任门禁**：信任库默认 `~/.elfin/skill_trust.json`（强制校验在 `workspace_root` 之外，`FileLockGuard` + `atomic_write_bytes`）；对项目 `.elfin/skills` 与 `.agents/skills` 逐级拒绝 POSIX symlink 与 Windows NTFS junction（`is_reparse_link`），对深度（`MAX_WALK_DEPTH=8`）、文件数（`4096`）、单文件（`10 MiB`）、总字节（`64 MiB`）与任何 `stat`/`read_dir` 失败严格 fail-closed，并以长度前缀编码路径组件消除跨平台分隔符碰撞；`load()`/`read_resource()` 单句柄打开（`read_confined_file_once`）并逐文件复核 `file_hashes` 封堵 TOCTOU 替换。
   - **L1 磁盘按需优化**：非项目级可信技能（`User`/`Builtin`/`Extra`）冷启动直接复用单句柄 `SKILL.md` 的 SHA-256，绝不在启动期打开或哈希 L3 资源文件。
   - **提示注入与密文防护**：纯 Rust 零外部依赖解析 YAML frontmatter（拒绝重复键、ANSI ESC、Unicode Bidi/Tag 不可见字符）；全部 L1/L2/L3 与压缩恢复正文统一经过 `redact_high_confidence_secrets` 与 `escape_skill_xml_tags` / `escape_xml_attr`；`SkillLoadReceipt` 在通用 JSON 字符串脱敏之前提取，防止 `sk-*`/`npm_*`/`hf_*` 前缀技能名损坏；`skills@1` 永不派生子进程，`allowed-tools` 仅作只读告警不扩权。

5. **宿主默认零侵入与 CLI 控制面**：
   - `HostStackConfig.skills_config` 默认 `None`，确保 `elfin-eval`（`--head-bench` / `--bench-iters`）与嵌入式宿主在零配置下无额外 RPC、无 token 税、无性能退化。
   - `elfin-cli` 启用工具且未传入 `--no-skills` / `--require-offline-tools` 时默认挂载 `skills@1`（支持 `~/.elfin/settings.json` 中的 `skills` 字段与启动预检降级），提供 `/skills [status|reload|trust|revoke|search <q>]` 与 `/skill <name> [prompt]` 交互控制面。
