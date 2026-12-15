# ADR 0005 (Draft): Tier-1 `permission@1` Service & Dual-Layer Host Enforcement

## Status
Superseded by [ADR 0005: `0005-permission-plugin.md`](../0005-permission-plugin.md)

> **Note**: This was an early Phase 3 English draft referencing superseded modes (`ReadOnly` / `AutoApprove`) and the legacy `elfin-engine` `SessionApprovalService` fallback. The single authoritative, accepted ADR 0005 is [`0005-permission-plugin.md`](../0005-permission-plugin.md), which reflects the implemented 3-mode policy engine (`Auto` / `AcceptEdits` / `BypassPermissions`), L1 semantic classifier, and stateless Tier-1 `ApprovalPlugin` (`StatelessApprovalService`) in `elfin-permission`.

## Context
Previously, `elfin` enforced tool write permissions through a coarse `SessionApprovalService` (`approval@1`) embedded inside `elfin-engine`, a hand-written `CallAuthHook` in `elfin-cli/src/app.rs`, and an out-of-band `Arc<AtomicBool>` (`auto_approve`) shared between `CliService` and `TerminalApprovalProvider`.

This created three architectural gaps:
1. Policy evaluation (modes, hard-deny paths, shell lexical inspection, rule scopes, audit) was coupled to interactive user confirmation (`approval@1`).
2. `CallAuthHook` is synchronous and cannot inspect tool arguments or rewrite them; meanwhile `corin 1.2.0` already provides `MethodAllowList` (L1 default-deny RBAC) and async `CallInterceptor` (L2 argument-aware enforcement).
3. `auto_approve: Arc<AtomicBool>` bypassed Corin's volatile config lifecycle (`apply_volatile`).

## Decision
1. **Tier-0 Contract (`elfin-ir` + `elfin-contracts`)**:
   - Define `permission@1` (`PermissionContract`) with `evaluate`, `grant_rule`, `clear_session_rules`, and `list_rules` using `envelope = "object"`, `CallContext`, and structured `ErrorPayload`.
   - Reuse Tier-0 `ToolAnnotations` (`#[serde(flatten)]`) across `ToolSpec`, `ApprovalRequest`, `ToolCallContext`, and `PermissionCheckRequest`.
2. **Tier-1 Plugin (`crates/permission`, `elfin-permission`)**:
   - Strictly Tier-1: depends only on `elfin-ir`, `elfin-contracts`, `corin`, `serde`, `serde_json`, and minimal `tokio` (`sync`/`time`). `elfin-engine` has **zero** normal Cargo dependency on `elfin-permission`.
   - Declares `provision: ["permission@1"]`, `optional_inject: ["approval@1"]`, and `volatile_paths: ["mode"]`.
   - Evaluates in strict order: Hard Deny (sensitive paths + lexical shell compound-command inspection) → `ReadOnly` mode → explicit Deny rules → `read_only` tools → `AutoApprove` mode → session/static Allow rules → interactive `approval@1::decide` (fail-closed if unmounted).
   - Uses true LRU eviction for per-session rules and issues bounded, single-use, argument-bound `decision_token`s on `Allow` / `AllowWithArgs`.
3. **Dual-Layer Host Enforcement (`elfin-cli` / Host Bootstrap)**:
   - **L1 (`MethodAllowList`)**: Default-deny service/method RBAC keyed on unforgeable `CallerIdentity`. Only `elfin-engine` (and root) may call `tools@1::{execute, execute_stream}`; `elfin-context` may only call `provider@1::complete`; `elfin-permission` may only call `approval@1::*`.
   - **L2 (`PermissionCallInterceptor`)**: Intercepts `tools@1::{execute, execute_stream}` only (zero reentrancy on `permission@1`/`approval@1`). Re-verifies unforgeable `CallerIdentity`, always runs non-interactive Hard Deny on wire arguments, and validates+consumes the single-use `decision_token` bound to `(session_id, tool_name, canonical_args_hash)` — preventing `caller_meta` spoofing and eliminating double prompts.
4. **Converge Permission Mode onto `apply_volatile`**:
   - Remove the `auto_approve: Arc<AtomicBool>` side channel from `CliPlugin`, `CliService`, and `TerminalApprovalProvider`; `Shift+Tab` updates `permission@1`'s `mode` via Corin `Plugin::apply_volatile`.

## Consequences
- `elfin-engine` remains decoupled from concrete permission implementations and falls back cleanly to `approval@1` when `permission@1` is not mounted.
- Hard Deny rules and L1/L2 enforcement cannot be bypassed even by `AutoApprove` or rogue plugins.
