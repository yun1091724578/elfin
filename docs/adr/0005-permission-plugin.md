# ADR 0005：独立 Tier-1 权限治理插件 `permission@1`（`elfin-permission`）与宿主双层强执

- **状态**：Accepted
- **日期**：2026-12-10
- **关联**：`permission@1` 契约、`approval@1` 契约、`tools@1` 契约、ADR 0002、Corin `MethodAllowList` / `CallInterceptor`
- **影响范围**：`crates/agent-ir`、`crates/contracts`、`crates/permission`、`crates/engine`、`crates/cli`、`xtask`
- **一句话**：将工具调用的权限策略核、三模式治理（`Auto` / `AcceptEdits` / `BypassPermissions`）、L1 语义风险分类器、会话规则与单次决策令牌收口到独立 Tier-1 插件 `permission@1`（`elfin-permission`），并由宿主通过 Corin `MethodAllowList`（L1）与异步 `PermissionCallInterceptor`（L2）强制兜底，使 `approval@1` 退化为纯无状态交互 UI 通道。

---

## 1. 背景与动机

1. 早期权限逻辑仅依赖 `engine` 内嵌的粗粒度 `SessionApprovalService`（仅按 `tool_name` 放行），缺少路径/命令前缀/来源等最小权限维度，也无法阻止旁路直连 `tools@1`。
2. 权限策略与交互式 UI（终端弹窗、CLI 快捷键）耦合时，容易出现侧通道闭包、双套会话状态和模式漂移。
3. Corin 1.2.0 已原生提供宿主级 `MethodAllowList`（默认拒绝服务/方法 RBAC）与异步 `CallInterceptor`（可校验 `args` 与 `caller_meta`、支持 `CancelToken`、panic 自动 fail-closed）。

## 2. 核心决策

1. **职责单一的 Tier-1 插件边界（`crates/permission`）**
   - `elfin-permission` 作为 Tier-1 crate 提供 `"permission@1"` 契约服务（`evaluate` / `grant_rule` / `list_rules` / `clear_session_rules` / `get_mode` / `set_mode` / `cycle_mode`），严格禁止 `elfin-engine` 直接依赖 `elfin-permission`（`xtask arch` 强制守卫）。
   - 通过 `optional_inject: ["approval@1", "provider@1"]` 消费交互式审批 UI 与 L1 模型风险分类器；支持 `volatile_paths()` / `apply_volatile()` 热更新。
2. **精简三模式统一纯函数决策核**
   - **`Auto`（默认）**：L0 确定性放行只读工具、工作区内非破坏性编辑与已验证只读命令（含复合管道/链接）；硬底线规则无条件拒绝敏感凭据路径与极端系统销毁命令；灰区调用经 L1 模型风险分类器（`provider@1::complete`，无工具、不强制 `temperature`、带超时与取消）判别，异常或高风险均 fail-closed 降级到 `approval@1`。
   - **`AcceptEdits`**：放行只读工具与工作区内文件编辑，其余删除/命令/外部调用一律弹 `approval@1`。
   - **`BypassPermissions`**：跳过人工审批，但**始终保留**极端系统销毁与敏感凭据路径硬拒绝底线。
3. **宿主双层强执与防重放令牌**
   - **L1（`MethodAllowList`）**：宿主在 `&App` 上按不可伪造的 `CallerIdentity` 限制谁能调用 `tools@1`、`session@1`、`provider@1` 与 `permission@1`。
   - **L2（`PermissionCallInterceptor`）**：拦截所有 `tools@1::{execute, execute_stream}`，要求调用携带由 `permission@1::evaluate` 签发、绑定 `(session_id, tool_name, canonical_args_hash)` 且带 TTL 的单次消费决策令牌；缺失、过期、篡改或重放均 fail-closed 拒绝。
4. **Tier-1 无状态 `approval@1` UI 通道（`elfin-permission::ApprovalPlugin`）**
   - `StatelessApprovalService` 与 `ApprovalPlugin`（插件 ID `"elfin-approval"`，提供 `approval@1`）落位在 Tier-1 `elfin-permission` 内，直接委托给 Tier-0 `elfin_contracts::ApprovalProvider`（无提供方时默认 fail-closed 拒绝），彻底消除此前将 `SessionApprovalService` 嵌在 Tier-2 `elfin-engine` 导致的层级倒置。
   - `StatelessApprovalService` 与 `TerminalApprovalProvider` 均不维护会话规则表。旧规则 RPC 返回 `APPROVAL_RULES_MOVED`。宿主 CLI 只接受一次同意、展示过的限定会话授权、拒绝或取消。模式和全访问切换通过独立的 `/permissions` 流程执行。旧嵌入式适配器保持结构化回包兼容，所有回包均由 `permission@1` 复核。
   - [审批策略和 Codex 对照](../approval-alignment.md) 补充本决策。显式审批策略独立于访问档位。风险判断和授权核对共用 Corin 调用预算，禁止审核调用携带工具。
