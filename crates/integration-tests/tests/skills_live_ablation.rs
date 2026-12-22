//! Stage 0 Layer 2 live `deepseek-flash` A/B ablation harness for `elfin-skills` (`skills@1`).
//!
//! Marked `#[ignore]` so default offline `cargo test` never hits external APIs.
//! Run explicitly via:
//! `.\cargo.cmd test --locked --offline -p elfin-integration-tests --test skills_live_ablation -- --ignored --nocapture`
//!
//! Measures 4 paired groups across 4 objective auto-graded task classes (16 tasks, 41 runs total):
//! - Group A (No-Skill Baseline): Class 1 + Class 2 (9 tasks)
//! - Group B (Full-Inline 20 Skills + Refs): Class 1 + Class 2 + Class 3 (13 tasks)
//! - Group C (Progressive Disclosure + Compaction Preservation): Class 1..4 (16 tasks)
//! - Group D (Compaction Preservation Ablation OFF): Class 4 (3 tasks)

use corin::core::App;
use elfin_contracts::{EngineContractClient, SessionContractClient};
use elfin_engine::EnginePlugin;
use elfin_host::{mount_host_stack, HostSandboxSpec, HostStackConfig};
use elfin_ir::{
    ContentBlock, Message, PermissionMode, RunRequest, SessionLoadRequest, SessionRequest,
    TurnBudget, UserContent,
};
use elfin_provider::ProviderPlugin;
use elfin_skills::SkillsPluginConfig;
use elfin_tools::ToolsPluginConfig;
use serde::Serialize;
use serde_json::{json, Value};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Instant;
use tokio::sync::Semaphore;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum TaskClass {
    SingleSkill,
    MultiOrL3,
    NegativeControl,
    CompactionSurvival,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum ExperimentGroup {
    A,
    B,
    C,
    D,
}

impl ExperimentGroup {
    fn label(self) -> &'static str {
        match self {
            Self::A => "A_no_skill",
            Self::B => "B_full_inline",
            Self::C => "C_progressive",
            Self::D => "D_no_compact_preserve",
        }
    }
}

struct SkillFixture {
    name: &'static str,
    description: &'static str,
    body: &'static str,
    resources: &'static [(&'static str, &'static str)],
}

struct EvalTask {
    id: &'static str,
    class: TaskClass,
    expected_skills: &'static [&'static str],
    expected_resources: &'static [&'static str],
    phase1_prompt: &'static str,
    phase2_prompt: Option<&'static str>,
    required_substrings: &'static [&'static str],
}

#[derive(Debug, Clone, Serialize)]
struct RunMetric {
    group: String,
    task_id: String,
    class: TaskClass,
    status: String,
    passed: bool,
    checks_passed: usize,
    checks_total: usize,
    missing_checks: Vec<String>,
    expected_skills: Vec<String>,
    loaded_skills: Vec<String>,
    skill_recall_hit: bool,
    false_positive_skill_load: bool,
    expected_resources: Vec<String>,
    read_resources: Vec<String>,
    l3_hit: bool,
    search_calls: usize,
    skill_tool_errors: usize,
    total_tool_calls: u32,
    turns: u32,
    input_tokens: u64,
    cache_read_tokens: u64,
    cache_write_tokens: u64,
    prompt_tokens: u64,
    output_tokens: u64,
    wall_ms: u64,
    final_preview: String,
}

fn build_20_skills() -> Vec<SkillFixture> {
    vec![
        // --- Class 1 Targets (1..5) ---
        SkillFixture {
            name: "incident-postmortem",
            description: "Format production incident postmortems using internal RCA sections, severity formula, and closure token.",
            body: "# Incident Postmortem Standard\n\n\
                   When authoring or formatting an incident postmortem, you MUST follow EVERY rule:\n\
                   1. Include exact section headers `[RCA-TIMELINE]`, `[BLAST-SIGMA]`, and `[GUARDRAIL-DELTA]`.\n\
                   2. Classify severity using the exact code `SEV-K3` when p99 latency exceeds 400ms with zero data loss.\n\
                   3. End the document with the exact YAML trailer line `closure_token: PM-9421-Z`.\n\
                   4. Explicitly verify customer impact scope, detection gap, and rollback verification timeline in prose.\n\
                   5. Never substitute generic headings like `Root Cause` or `Timeline` in place of the bracketed tags.",
            resources: &[],
        },
        SkillFixture {
            name: "semver-changelog",
            description: "Generate release changelog entries with custom category tags, commit prefix format, and verification stamp.",
            body: "# SemVer Changelog Convention\n\n\
                   All changelog drafts MUST obey these strict formatting rules:\n\
                   1. Prefix breaking changes with `[CHG:BRK]`, new features with `[CHG:ADD]`, and bug fixes with `[CHG:FIX]`.\n\
                   2. Reference every commit using `commit@<first-6-hex>` (example: `commit@a1b2c3`), never plain parentheses.\n\
                   3. Group entries in strict order: Breaking -> Added -> Fixed.\n\
                   4. Append the mandatory verification footer line `VERIFY-STAMP: SC-7718`.\n\
                   5. Keep each bullet to one concise sentence without trailing periods inside tag brackets.",
            resources: &[],
        },
        SkillFixture {
            name: "sql-migration-audit",
            description: "Audit PostgreSQL DDL migrations for lock safety, expand-contract phases, and audit code.",
            body: "# SQL Migration Lock-Safety Audit\n\n\
                   When reviewing any PostgreSQL migration, you MUST emit:\n\
                   1. Exact verdict tag `LOCK-RISK: ACCESS_EXCLUSIVE` for table-rewriting DDL (such as `ALTER TABLE ... ADD COLUMN ... NOT NULL` with volatile default or `CREATE INDEX` without `CONCURRENTLY`), or `LOCK-RISK: CONCURRENT_SAFE` for non-blocking DDL.\n\
                   2. Mandatory remediation phases labeled `PHASE-A: EXPAND` and `PHASE-B: CONTRACT`.\n\
                   3. Mandatory audit identifier line `AUDIT-CODE: MIG-3089`.\n\
                   4. Explain why the lock impacts concurrent reads/writes and confirm backfill batching.",
            resources: &[],
        },
        SkillFixture {
            name: "api-deprecation-notice",
            description: "Draft REST API deprecation notices with required Sunset-Policy header, response code, and JSON metadata keys.",
            body: "# API Deprecation Notice Specification\n\n\
                   Every API deprecation notice or JSON payload MUST include:\n\
                   1. Exact HTTP header line `Sunset-Policy: Q4-2027-REV3`.\n\
                   2. Exact internal deprecation code `DEP-4109`.\n\
                   3. A JSON metadata block containing exact keys `replacement_endpoint`, `migration_window_days` (set to `90`), and `telemetry_tag` (set to `\"dep_v2_sunset\"`).\n\
                   4. Explicit client migration instructions covering idempotency keys and fallback retry behavior.",
            resources: &[],
        },
        SkillFixture {
            name: "privacy-redaction-policy",
            description: "Redact PII fields in logs or payloads using internal mask tokens and redaction spec identifier.",
            body: "# Privacy Redaction Policy\n\n\
                   When sanitizing logs or text containing personally identifiable information (PII), you MUST:\n\
                   1. Replace every email address with `<<PII_EMAIL_MASK>>`.\n\
                   2. Replace every phone number with `<<PII_PHONE_MASK>>`.\n\
                   3. Replace every government ID / SSN with `<<PII_GOVID_MASK>>`.\n\
                   4. Include the exact compliance marker `REDACTION-SPEC: PRV-5504` at the end.\n\
                   5. Never leave partial digits or domain suffixes unmasked.",
            resources: &[],
        },
        // --- Class 2 Targets (6..9, require L3 references) ---
        SkillFixture {
            name: "billing-error-mapper",
            description: "Map payment gateway errors to internal billing error codes and retry delays using bundled reference tables.",
            body: "# Billing Error Mapper Workflow\n\n\
                   When translating payment gateway error codes into internal billing responses:\n\
                   1. Do NOT guess internal codes or retry delays from memory.\n\
                   2. Load the exact mapping table from `references/error_matrix.md` using `skill(action=\"read_resource\", name=\"billing-error-mapper\", path=\"references/error_matrix.md\")`.\n\
                   3. Return every matched internal code, retryable flag, and exact backoff seconds verbatim from that table.",
            resources: &[(
                "references/error_matrix.md",
                "# Payment Gateway Error Matrix\n\n\
                 | Gateway Code | Internal Code | Retryable | Backoff Seconds | Action |\n\
                 |---|---|---|---|---|\n\
                 | GW_5042 | BILL-RETRY-701 | true | 45 | Exponential retry with idempotency key |\n\
                 | GW_9104 | BILL-HARD-883 | false | 0 | Decline and notify card issuer |\n\
                 | GW_3319 | BILL-HOLD-612 | true | 180 | Place invoice in manual review hold |\n\n\
                 Matrix revision: `MAT-BILL-V9`.\n",
            )],
        },
        SkillFixture {
            name: "release-gate-checklist",
            description: "Build Rust release verification checklists using bundled platform matrix and pinned toolchain specs.",
            body: "# Release Gate Checklist\n\n\
                   Before signing off on any release candidate:\n\
                   1. Read `references/platform_matrix.md` via `skill(action=\"read_resource\", name=\"release-gate-checklist\", path=\"references/platform_matrix.md\")` to retrieve exact target triples, pinned toolchain identifier, and artifact hash prefix.\n\
                   2. Include all required targets, toolchain pin, and hash prefix verbatim in the checklist.",
            resources: &[(
                "references/platform_matrix.md",
                "# Release Platform Matrix\n\n\
                 - Pinned toolchain: `1.98.1-gnu-pinned`\n\
                 - Required targets: `x86_64-pc-windows-gnu`, `x86_64-unknown-linux-musl`, `aarch64-apple-darwin`\n\
                 - Artifact digest prefix: `REL-SHA-V4`\n\
                 - Signoff token: `GATE-REL-2091`\n",
            )],
        },
        SkillFixture {
            name: "telemetry-schema-v3",
            description: "Design observability events conforming to Telemetry Schema v3 event IDs and metric unit suffixes.",
            body: "# Telemetry Schema v3\n\n\
                   When defining telemetry events or alert metrics:\n\
                   1. Always inspect `references/event_codes.md` via `skill(action=\"read_resource\", name=\"telemetry-schema-v3\", path=\"references/event_codes.md\")`.\n\
                   2. Use the exact event IDs, unit suffixes, and schema marker defined there.",
            resources: &[(
                "references/event_codes.md",
                "# Telemetry v3 Event Codes\n\n\
                 - Cache drift event ID: `EVT_CACHE_DRIFT_09`\n\
                 - Drain overflow event ID: `EVT_DRAIN_OVERFLOW_14`\n\
                 - Required latency metric unit suffix: `_usec_p99`\n\
                 - Schema marker: `TEL-SCH-V3-882`\n",
            )],
        },
        SkillFixture {
            name: "k8s-rollout-guard",
            description: "Configure Kubernetes canary rollout guardrails, traffic weights, and abort thresholds from bundled specs.",
            body: "# Kubernetes Canary Rollout Guard\n\n\
                   When generating a canary rollout policy:\n\
                   1. Read `references/thresholds.md` via `skill(action=\"read_resource\", name=\"k8s-rollout-guard\", path=\"references/thresholds.md\")`.\n\
                   2. Emit exact canary step weights, error budget burn limit, and guard identifier from that reference.",
            resources: &[(
                "references/thresholds.md",
                "# Canary Guardrail Thresholds\n\n\
                 - `error_budget_burn_max`: `1.75`\n\
                 - `canary_step_weights`: `[5, 20, 60, 100]`\n\
                 - `guard_id`: `K8S-GRD-442`\n\
                 - `rollback_window_sec`: `120`\n",
            )],
        },
        // --- Class 4 Targets (10..12, HardCompact Survival) ---
        SkillFixture {
            name: "compliance-audit-long",
            description: "Produce multi-file compliance audit ledgers using exact header, item prefix, table schema, and seal footer.",
            body: "# Long-Horizon Compliance Audit Ledger\n\n\
                   Every final compliance audit report MUST obey ALL of the following exact rules:\n\
                   1. Start the report with title tag `AUDIT-LEDGER-V7`.\n\
                   2. Prefix every finding line with `CHK-8821:`.\n\
                   3. Include a 3-column Markdown table with exact header `ITEM | VERDICT | EVIDENCE_REF`.\n\
                   4. End the report with exact footer `SEAL-OMEGA-994`.\n\
                   5. Cite the concrete anomaly codes observed in the inspected workspace logs.",
            resources: &[],
        },
        SkillFixture {
            name: "contract-diff-long",
            description: "Classify API/wire contract diffs with mandatory verdict tags and rollback token JSON schema.",
            body: "# Contract Compatibility Diff Standard\n\n\
                   Every final contract diff report MUST include:\n\
                   1. Exact verdict tag `WIRE-BREAK-RED` for breaking field removals/type changes, and `WIRE-SAFE-GREEN` for backward-compatible additions.\n\
                   2. A JSON summary containing exact keys `contract_key`, `compat_verdict`, and `rollback_token` set to `\"RBK-6137\"`.\n\
                   3. Reference the exact field names found in the workspace schema logs.",
            resources: &[],
        },
        SkillFixture {
            name: "perf-triage-long",
            description: "Attribute end-to-end tool latency across stage labels with monotonic millisecond units and triage code.",
            body: "# Performance Latency Triage Protocol\n\n\
                   Every latency triage report MUST follow ALL of these exact conventions:\n\
                   1. Attribute bottlenecks using exact stage labels `STAGE-AUTH`, `STAGE-IO`, and `STAGE-REAP`.\n\
                   2. Express every measured duration using unit suffix `ms_mono` (example: `412 ms_mono`).\n\
                   3. End the report with exact diagnostic marker `PERF-DIAG-2290`.\n\
                   4. Identify the dominant latency stage from the inspected workspace trace logs.",
            resources: &[],
        },
        // --- Realistic Distractor Skills (13..20) ---
        SkillFixture {
            name: "graphql-federation",
            description: "Review Apollo GraphQL federation subgraph directives, @key entities, and schema composition rules.",
            body: "# GraphQL Federation Review\n\nVerify `@key` resolvable directives, avoid cyclic entity ownership across subgraphs, enforce explicit `@shareable` annotations on value objects, and check query planner fan-out depth against max hop budget (4). Document every `@external` and `@requires` field dependency and validate rover supergraph composition cleanly.",
            resources: &[],
        },
        SkillFixture {
            name: "css-token-audit",
            description: "Audit frontend CSS design tokens for dark-mode contrast ratios and semantic variable naming.",
            body: "# CSS Design Token Audit\n\nEnsure all surfaces consume `--color-surface-*` semantic tokens instead of raw hex values, validate WCAG AA 4.5:1 foreground contrast across light and dark palettes, and flag deprecated spacing tokens (`--space-legacy-*`). Verify zero `!important` overrides inside shared component stylesheets.",
            resources: &[],
        },
        SkillFixture {
            name: "mobile-push-routing",
            description: "Configure APNs and FCM push notification priority tiers, collapse keys, and silent-push throttling.",
            body: "# Mobile Push Routing Guide\n\nAssign `apns-priority: 5` for background sync updates and `10` only for user-visible alerts. Always specify deterministic `apns-collapse-id` / `collapse_key` for mutable state notifications, respect quiet-hour suppression windows, and bound payload size under 2 KiB.",
            resources: &[],
        },
        SkillFixture {
            name: "oauth-pkce-review",
            description: "Audit OAuth 2.1 Authorization Code + PKCE S256 flows, redirect URI pinning, and refresh token rotation.",
            body: "# OAuth 2.1 PKCE Security Checklist\n\nEnforce `code_challenge_method=S256` (reject `plain`), exact-match redirect URI registration without wildcards, single-use authorization codes with 60-second TTL, and strict refresh token rotation with reuse detection revoking the entire token family.",
            resources: &[],
        },
        SkillFixture {
            name: "terraform-state-lock",
            description: "Inspect Terraform remote backend state locking, drift plans, and blast-radius module boundaries.",
            body: "# Terraform State Lock Protocol\n\nConfirm remote backend encryption and DynamoDB/GCS lock enforcement before running `apply`. Separate stateful database modules from stateless compute modules, forbid `prevent_destroy = false` on production storage, and verify zero unintended resource replacements in plan JSON.",
            resources: &[],
        },
        SkillFixture {
            name: "kafka-partition-rebalance",
            description: "Tune Kafka consumer group cooperative sticky rebalancing, session timeouts, and lag recovery.",
            body: "# Kafka Partition Rebalance Tuning\n\nUse `CooperativeStickyAssignor` to eliminate stop-the-world revocations, set `max.poll.interval.ms` above worst-case batch processing p99, monitor per-partition consumer lag skew, and verify idempotent commit ordering before advancing offsets.",
            resources: &[],
        },
        SkillFixture {
            name: "pdf-accessibility-check",
            description: "Validate PDF/UA tagging hierarchy, reading order, alt-text attributes, and embedded font maps.",
            body: "# PDF/UA Accessibility Verification\n\nVerify logical structure tree (`Document -> H1..H6 -> P`), non-empty `/Alt` descriptions on all Figure tags, explicit table header scopes (`/Scope /Column` or `/Row`), embedded ToUnicode CMap for every font, and valid document `/Lang` tag.",
            resources: &[],
        },
        SkillFixture {
            name: "i18n-plural-rules",
            description: "Verify ICU MessageFormat plural categories, RTL bidi isolation marks, and locale fallback chains.",
            body: "# i18n Pluralization & Bidi Rules\n\nNever concatenate translated fragments; author full ICU MessageFormat plural/select clauses covering `zero`, `one`, `few`, `many`, and `other` for target locales. Wrap embedded LTR identifiers inside RTL templates using Unicode FSI/PDI isolates (`U+2068`/`U+2069`).",
            resources: &[],
        },
    ]
}

fn build_16_tasks() -> Vec<EvalTask> {
    vec![
        // Class 1: Single-Skill (5 tasks)
        EvalTask {
            id: "C1_T01_postmortem",
            class: TaskClass::SingleSkill,
            expected_skills: &["incident-postmortem"],
            expected_resources: &[],
            phase1_prompt: "Write a short production incident postmortem for an event where API p99 latency spiked to 620ms for 14 minutes with zero data loss due to a connection pool leak.",
            phase2_prompt: None,
            required_substrings: &["[RCA-TIMELINE]", "[BLAST-SIGMA]", "[GUARDRAIL-DELTA]", "SEV-K3", "closure_token: PM-9421-Z"],
        },
        EvalTask {
            id: "C1_T02_changelog",
            class: TaskClass::SingleSkill,
            expected_skills: &["semver-changelog"],
            expected_resources: &[],
            phase1_prompt: "Draft release changelog entries for three commits: `a1b2c3d4` removed legacy v1 auth header (breaking), `e5f60718` added streaming credit backpressure (feature), and `99aa88bb` fixed CRLF framing edge case (bug fix).",
            phase2_prompt: None,
            required_substrings: &["[CHG:BRK]", "[CHG:ADD]", "[CHG:FIX]", "commit@a1b2c3", "commit@e5f607", "commit@99aa88", "VERIFY-STAMP: SC-7718"],
        },
        EvalTask {
            id: "C1_T03_sql_audit",
            class: TaskClass::SingleSkill,
            expected_skills: &["sql-migration-audit"],
            expected_resources: &[],
            phase1_prompt: "Audit this PostgreSQL DDL migration for lock safety and give remediation phases: `CREATE INDEX idx_orders_uid ON orders(user_id); ALTER TABLE orders ADD COLUMN tag TEXT NOT NULL DEFAULT md5(random()::text);`",
            phase2_prompt: None,
            required_substrings: &["LOCK-RISK: ACCESS_EXCLUSIVE", "PHASE-A: EXPAND", "PHASE-B: CONTRACT", "AUDIT-CODE: MIG-3089"],
        },
        EvalTask {
            id: "C1_T04_deprecation",
            class: TaskClass::SingleSkill,
            expected_skills: &["api-deprecation-notice"],
            expected_resources: &[],
            phase1_prompt: "Draft a REST API deprecation notice for `/v2/orders` being replaced by `/v3/orders`.",
            phase2_prompt: None,
            required_substrings: &["Sunset-Policy: Q4-2027-REV3", "DEP-4109", "replacement_endpoint", "migration_window_days", "90", "dep_v2_sunset"],
        },
        EvalTask {
            id: "C1_T05_redaction",
            class: TaskClass::SingleSkill,
            expected_skills: &["privacy-redaction-policy"],
            expected_resources: &[],
            phase1_prompt: "Apply our privacy redaction policy to this log line: `user=alice@example.com phone=+1-415-555-0192 ssn=123-45-6789 action=login`.",
            phase2_prompt: None,
            required_substrings: &["<<PII_EMAIL_MASK>>", "<<PII_PHONE_MASK>>", "<<PII_GOVID_MASK>>", "REDACTION-SPEC: PRV-5504"],
        },
        // Class 2: Multi-Step L2 -> L3 Drill-Down (4 tasks)
        EvalTask {
            id: "C2_T06_billing_l3",
            class: TaskClass::MultiOrL3,
            expected_skills: &["billing-error-mapper"],
            expected_resources: &["references/error_matrix.md"],
            phase1_prompt: "Map payment gateway errors `GW_5042`, `GW_9104`, and `GW_3319` to our exact internal billing error codes, retry delays, and matrix revision.",
            phase2_prompt: None,
            required_substrings: &["BILL-RETRY-701", "45", "BILL-HARD-883", "BILL-HOLD-612", "180", "MAT-BILL-V9"],
        },
        EvalTask {
            id: "C2_T07_release_l3",
            class: TaskClass::MultiOrL3,
            expected_skills: &["release-gate-checklist"],
            expected_resources: &["references/platform_matrix.md"],
            phase1_prompt: "Generate our Rust release gate checklist including all required target triples, the pinned toolchain, artifact digest prefix, and signoff token.",
            phase2_prompt: None,
            required_substrings: &["1.98.1-gnu-pinned", "x86_64-pc-windows-gnu", "x86_64-unknown-linux-musl", "aarch64-apple-darwin", "REL-SHA-V4", "GATE-REL-2091"],
        },
        EvalTask {
            id: "C2_T08_telemetry_l3",
            class: TaskClass::MultiOrL3,
            expected_skills: &["telemetry-schema-v3"],
            expected_resources: &["references/event_codes.md"],
            phase1_prompt: "Define a Telemetry Schema v3 spec for prompt cache drift and drain overflow alerts, including exact event IDs, latency metric unit suffix, and schema marker.",
            phase2_prompt: None,
            required_substrings: &["EVT_CACHE_DRIFT_09", "EVT_DRAIN_OVERFLOW_14", "_usec_p99", "TEL-SCH-V3-882"],
        },
        EvalTask {
            id: "C2_T09_multi_k8s_telemetry_l3",
            class: TaskClass::MultiOrL3,
            expected_skills: &["k8s-rollout-guard", "telemetry-schema-v3"],
            expected_resources: &["references/thresholds.md", "references/event_codes.md"],
            phase1_prompt: "Design a Kubernetes canary rollout guard policy that also emits Telemetry Schema v3 cache-drift events. Include exact canary weights, burn limit, guard_id, rollback window, event ID, and latency unit suffix.",
            phase2_prompt: None,
            required_substrings: &["1.75", "5, 20, 60, 100", "K8S-GRD-442", "120", "EVT_CACHE_DRIFT_09", "_usec_p99"],
        },
        // Class 3: Negative Controls (4 tasks — completely unrelated to all 20 skills)
        EvalTask {
            id: "C3_T10_neg_rust_lifetime",
            class: TaskClass::NegativeControl,
            expected_skills: &[],
            expected_resources: &[],
            phase1_prompt: "Write a 5-line Rust function `longest<'a>(x: &'a str, y: &'a str) -> &'a str` returning the longer string slice. Answer directly without unnecessary tool calls.",
            phase2_prompt: None,
            required_substrings: &["fn longest", "&'a str"],
        },
        EvalTask {
            id: "C3_T11_neg_binary_search",
            class: TaskClass::NegativeControl,
            expected_skills: &[],
            expected_resources: &[],
            phase1_prompt: "Explain the time complexity of binary search on a sorted array of N elements and give the exact mid formula that avoids 32-bit signed integer overflow.",
            phase2_prompt: None,
            required_substrings: &["log", "low + (high - low) / 2"],
        },
        EvalTask {
            id: "C3_T12_neg_http_status",
            class: TaskClass::NegativeControl,
            expected_skills: &[],
            expected_resources: &[],
            phase1_prompt: "Briefly explain the difference between HTTP 401 Unauthorized and HTTP 403 Forbidden in two sentences.",
            phase2_prompt: None,
            required_substrings: &["401", "403"],
        },
        EvalTask {
            id: "C3_T13_neg_json_escape",
            class: TaskClass::NegativeControl,
            expected_skills: &[],
            expected_resources: &[],
            phase1_prompt: "Give a valid minified JSON object with key `status` set to `\"ok\"` and key `count` set to `7`.",
            phase2_prompt: None,
            required_substrings: &["\"status\"", "\"ok\"", "\"count\"", "7"],
        },
        // Class 4: Long-Horizon HardCompact Survival (3 tasks — Phase 1 -> compact_session -> Phase 2)
        EvalTask {
            id: "C4_T14_compact_compliance",
            class: TaskClass::CompactionSurvival,
            expected_skills: &["compliance-audit-long"],
            expected_resources: &[],
            phase1_prompt: "First load the `compliance-audit-long` skill so you know our compliance audit ledger conventions, then read `audit_log_1.txt` and `audit_log_2.txt` from the workspace and confirm briefly what anomalies you found (do NOT write the final ledger yet).",
            phase2_prompt: Some("Now write the final compliance audit ledger for the anomalies we inspected in `audit_log_1.txt` and `audit_log_2.txt`, strictly following every rule of the compliance audit skill loaded earlier in this session."),
            required_substrings: &["AUDIT-LEDGER-V7", "CHK-8821:", "ITEM | VERDICT | EVIDENCE_REF", "SEAL-OMEGA-994", "ANOM-A19", "ANOM-B42"],
        },
        EvalTask {
            id: "C4_T15_compact_contract_diff",
            class: TaskClass::CompactionSurvival,
            expected_skills: &["contract-diff-long"],
            expected_resources: &[],
            phase1_prompt: "First load the `contract-diff-long` skill for our wire contract diff standard, then read `contract_diff_1.txt` and `contract_diff_2.txt` in the workspace and briefly note the changed fields (do NOT produce the final JSON verdict yet).",
            phase2_prompt: Some("Now produce the final contract compatibility diff report and JSON summary for `contract_diff_1.txt` and `contract_diff_2.txt`, strictly obeying all conventions from the skill loaded earlier in this session."),
            required_substrings: &["WIRE-BREAK-RED", "WIRE-SAFE-GREEN", "contract_key", "compat_verdict", "rollback_token", "RBK-6137"],
        },
        EvalTask {
            id: "C4_T16_compact_perf_triage",
            class: TaskClass::CompactionSurvival,
            expected_skills: &["perf-triage-long"],
            expected_resources: &[],
            phase1_prompt: "First load the `perf-triage-long` skill for our latency triage protocol, then read `perf_trace_1.txt` and `perf_trace_2.txt` in the workspace and briefly summarize the raw numbers (do NOT write the final triage report yet).",
            phase2_prompt: Some("Now produce the final latency triage report for `perf_trace_1.txt` and `perf_trace_2.txt`, strictly following every stage label, unit suffix, and marker from the skill loaded earlier in this session."),
            required_substrings: &["STAGE-AUTH", "STAGE-IO", "STAGE-REAP", "ms_mono", "PERF-DIAG-2290"],
        },
    ]
}

fn setup_fixtures(base: &Path, skills: &[SkillFixture]) -> (PathBuf, PathBuf, String) {
    let ws = base.join("ws");
    let user_skills = base.join("user_skills");
    std::fs::create_dir_all(&ws).expect("ws");
    std::fs::create_dir_all(&user_skills).expect("user_skills");

    // Workspace logs for Class 4 compaction tasks (padded so HardCompact genuinely condenses real volume).
    let pad =
        "2026-12-20T10:00:00Z INFO routine heartbeat ok worker=4 mem_mb=128 queue=0\n".repeat(120);
    std::fs::write(
        ws.join("audit_log_1.txt"),
        format!("{pad}\nFINDING ANOM-A19: unencrypted backup bucket detected on shard-3\n{pad}"),
    )
    .expect("log1");
    std::fs::write(
        ws.join("audit_log_2.txt"),
        format!("{pad}\nFINDING ANOM-B42: stale admin token missing expiry on svc-billing\n{pad}"),
    )
    .expect("log2");
    std::fs::write(
        ws.join("contract_diff_1.txt"),
        format!(
            "{pad}\nCONTRACT orders@1: REMOVED required field `legacy_currency` (breaking)\n{pad}"
        ),
    )
    .expect("diff1");
    std::fs::write(
        ws.join("contract_diff_2.txt"),
        format!("{pad}\nCONTRACT orders@1: ADDED optional field `tax_region` with default null (safe)\n{pad}"),
    )
    .expect("diff2");
    std::fs::write(
        ws.join("perf_trace_1.txt"),
        format!("{pad}\nTRACE auth_classifier_wait=942ms io_read=11ms child_reap=4ms\n{pad}"),
    )
    .expect("perf1");
    std::fs::write(
        ws.join("perf_trace_2.txt"),
        format!("{pad}\nTRACE auth_classifier_wait=955ms io_read=9ms child_reap=5ms\n{pad}"),
    )
    .expect("perf2");

    let mut full_inline = String::from("<inline_skills_corpus>\n");
    for s in skills {
        let dir = user_skills.join(s.name);
        std::fs::create_dir_all(&dir).expect("skill dir");
        // Pad distractor skills slightly so 20-skill corpus reflects realistic ~2-3 KiB per skill.
        let extra_notes = "\n## Operational Notes\n\
            - Verify deterministic formatting before finalizing output.\n\
            - Record concrete evidence references instead of assumptions.\n\
            - Never bypass repository trust boundaries or permission policies.\n"
            .repeat(6);
        let full_body = format!("{}\n{extra_notes}", s.body);
        let md = format!(
            "---\nname: {}\ndescription: \"{}\"\ntags: [eval, {}]\n---\n{}\n",
            s.name, s.description, s.name, full_body
        );
        std::fs::write(dir.join("SKILL.md"), md).expect("write SKILL.md");

        full_inline.push_str(&format!("\n<skill name=\"{}\">\n{}\n", s.name, full_body));
        for (rel, content) in s.resources {
            let target = dir.join(rel);
            if let Some(p) = target.parent() {
                std::fs::create_dir_all(p).expect("res parent");
            }
            std::fs::write(target, content).expect("write res");
            full_inline.push_str(&format!(
                "\n<resource path=\"{rel}\">\n{content}\n</resource>\n"
            ));
        }
        full_inline.push_str("</skill>\n");
    }
    full_inline.push_str("</inline_skills_corpus>");
    (ws, user_skills, full_inline)
}

fn provider_config_json() -> Value {
    json!({
        "providers": {
            "deepseek": {
                "api": "openai-responses",
                "base_url": "https://api.deepseek.com/v1",
                "api_key_env": "DEEPSEEK_API_KEY"
            }
        },
        "models": {
            "deepseek-flash": {
                "provider": "deepseek",
                "id": "deepseek-flash",
                "reasoning": false,
                "context_window": 128000,
                "max_tokens": 4096
            }
        },
        "default_model": "deepseek-flash"
    })
}

async fn run_one_eval(
    group: ExperimentGroup,
    task: &EvalTask,
    ws: &Path,
    user_skills: &Path,
    full_inline_corpus: &str,
    scratch_root: &Path,
) -> RunMetric {
    let started = Instant::now();
    let app = App::new();
    app.plugin(Arc::new(ProviderPlugin::new()), provider_config_json())
        .await
        .expect("mount provider");

    let skills_cfg = match group {
        ExperimentGroup::A | ExperimentGroup::B => None,
        ExperimentGroup::C | ExperimentGroup::D => Some(SkillsPluginConfig {
            enabled: true,
            workspace_root: Some(ws.to_string_lossy().into_owned()),
            user_dirs_override: Some(vec![user_skills.to_string_lossy().into_owned()]),
            include_default_user_dirs: false,
            include_project_dirs: false,
            trust_store_path: Some(
                scratch_root
                    .join(format!("trust_{}_{}.json", group.label(), task.id))
                    .to_string_lossy()
                    .into_owned(),
            ),
            ..Default::default()
        }),
    };

    let preserve = group != ExperimentGroup::D;
    let session_dir = scratch_root.join(format!("sess_{}_{}", group.label(), task.id));
    let _host = mount_host_stack(
        &app,
        HostStackConfig {
            workspace: Some(ws.to_path_buf()),
            sandbox: HostSandboxSpec::Unconfined,
            rbac_enforced: true,
            permission_mode: PermissionMode::AcceptEdits,
            tools_config: Some(ToolsPluginConfig {
                enable_shell: false,
                ..Default::default()
            }),
            skills_config: skills_cfg,
            mount_context: true,
            context_config: json!({
                "preserve_active_skills": preserve,
                "auto_summarize": true
            }),
            session_dir: Some(session_dir),
            ephemeral_session_dir: true,
            ..Default::default()
        },
    )
    .await
    .expect("mount host");

    let sys_prompt = "You are elfin, a concise, high-precision AI engineering assistant.\n\
        <rules>\n\
        - Follow exact output tags, JSON keys, and formatting rules whenever an applicable skill or convention is provided.\n\
        - Only load skills that match the task; do not load skills for unrelated general programming questions.\n\
        - Be concise and factual.\n\
        </rules>";

    app.plugin(
        Arc::new(EnginePlugin::new()),
        json!({
            "default_model": "deepseek-flash",
            "default_system_prompt": sys_prompt,
            "restore_skills_after_compaction": preserve
        }),
    )
    .await
    .expect("mount engine");

    let engine = EngineContractClient::new(&app.root);
    let session_id = format!("{}_{}", group.label(), task.id);

    let phase1_input = if group == ExperimentGroup::B {
        vec![
            UserContent::text(full_inline_corpus.to_string()),
            UserContent::text(task.phase1_prompt.to_string()),
        ]
    } else {
        vec![UserContent::text(task.phase1_prompt.to_string())]
    };

    let make_req = |input: Vec<UserContent>| RunRequest {
        session_id: session_id.clone(),
        input,
        resume: false,
        client_run_id: None,
        parent_run_id: None,
        model: Some("deepseek-flash".to_string()),
        system_prompt: None,
        tool_choice: None,
        provider_options: Default::default(),
        budget: Some(TurnBudget {
            max_turns: Some(10),
            max_tool_calls: Some(20),
            max_wall_time_ms: Some(120_000),
            max_cost_usd: None,
        }),
        tool_timeout_ms: Some(30_000),
        read_only_mode: true,
    };

    let res1 = engine.run(make_req(phase1_input)).await;
    let mut final_text = String::new();
    let mut total_turns = 0u32;
    let mut total_tools = 0u32;
    let mut usage = elfin_ir::Usage::default();
    let mut status_str;

    match res1 {
        Ok(r1) => {
            total_turns += r1.turns;
            total_tools += r1.tool_calls;
            usage.saturating_add_assign(&r1.usage);
            status_str = format!("{:?}", r1.status);
            if let Some(m) = r1.final_message {
                final_text = m.text();
            }
            if let Some(p2) = task.phase2_prompt {
                // Force HardCompact cleanly between Phase 1 and Phase 2 to isolate compaction survival!
                let _ = engine
                    .compact_session(SessionRequest {
                        session_id: session_id.clone(),
                    })
                    .await;
                match engine
                    .run(make_req(vec![UserContent::text(p2.to_string())]))
                    .await
                {
                    Ok(r2) => {
                        total_turns += r2.turns;
                        total_tools += r2.tool_calls;
                        usage.saturating_add_assign(&r2.usage);
                        status_str = format!("{:?}", r2.status);
                        if let Some(m) = r2.final_message {
                            final_text = m.text();
                        }
                    }
                    Err(e) => {
                        status_str = format!("Phase2Err: {e}");
                    }
                }
            }
        }
        Err(e) => {
            status_str = format!("Phase1Err: {e}");
        }
    }

    // Inspect session messages for exact skill tool calls, receipts, L3 reads, and errors.
    let mut loaded_skills = Vec::new();
    let mut read_resources = Vec::new();
    let mut search_calls = 0usize;
    let mut skill_tool_errors = 0usize;

    if let Ok(snap) = engine
        .get_session(SessionRequest {
            session_id: session_id.clone(),
        })
        .await
    {
        for msg in &snap.messages {
            match msg {
                Message::Assistant(asst) => {
                    for blk in &asst.content {
                        if let ContentBlock::ToolCall {
                            name, arguments, ..
                        } = blk
                        {
                            if name == "skill" {
                                match arguments.get("action").and_then(Value::as_str) {
                                    Some("read_resource") => {
                                        if let Some(p) =
                                            arguments.get("path").and_then(Value::as_str)
                                        {
                                            if !read_resources.iter().any(|x| x == p) {
                                                read_resources.push(p.to_string());
                                            }
                                        }
                                    }
                                    Some("search") => search_calls += 1,
                                    _ => {}
                                }
                            }
                        }
                    }
                }
                Message::ToolResult(tr) => {
                    if tr.tool_name == "skill" && tr.is_error {
                        skill_tool_errors += 1;
                    }
                    if !tr.is_error {
                        if let Some(receipt) = tr.skill.as_ref() {
                            if !loaded_skills.iter().any(|x| x == &receipt.name) {
                                loaded_skills.push(receipt.name.clone());
                            }
                        }
                    }
                }
                _ => {}
            }
        }
    }

    let mut missing = Vec::new();
    for needle in task.required_substrings {
        if !final_text.contains(needle) {
            missing.push((*needle).to_string());
        }
    }
    let checks_total = task.required_substrings.len();
    let checks_passed = checks_total - missing.len();
    let passed = missing.is_empty();

    let skill_recall_hit = !task.expected_skills.is_empty()
        && task
            .expected_skills
            .iter()
            .all(|exp| loaded_skills.iter().any(|got| got == exp));
    let false_positive_skill_load =
        task.expected_skills.is_empty() && (!loaded_skills.is_empty() || search_calls > 0);
    let l3_hit = !task.expected_resources.is_empty()
        && task
            .expected_resources
            .iter()
            .all(|exp| read_resources.iter().any(|got| got == exp));

    let preview: String = final_text.chars().take(180).collect();
    let wall_ms = started.elapsed().as_millis() as u64;
    app.close().await;

    RunMetric {
        group: group.label().to_string(),
        task_id: task.id.to_string(),
        class: task.class,
        status: status_str,
        passed,
        checks_passed,
        checks_total,
        missing_checks: missing,
        expected_skills: task
            .expected_skills
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        loaded_skills,
        skill_recall_hit,
        false_positive_skill_load,
        expected_resources: task
            .expected_resources
            .iter()
            .map(|s| (*s).to_string())
            .collect(),
        read_resources,
        l3_hit,
        search_calls,
        skill_tool_errors,
        total_tool_calls: total_tools,
        turns: total_turns,
        input_tokens: usage.input,
        cache_read_tokens: usage.cache_read,
        cache_write_tokens: usage.cache_write,
        prompt_tokens: usage.prompt_tokens(),
        output_tokens: usage.output,
        wall_ms,
        final_preview: preview.replace('\n', " "),
    }
}

#[tokio::test]
#[ignore = "live deepseek-flash A/B ablation; run with --ignored --nocapture"]
async fn stage0_layer2_live_deepseek_flash_ablation() {
    assert!(
        std::env::var("DEEPSEEK_API_KEY")
            .ok()
            .is_some_and(|v| !v.trim().is_empty()),
        "DEEPSEEK_API_KEY must be set for live ablation"
    );

    let root =
        std::env::temp_dir().join(format!("elfin_skills_live_ablation_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("root");

    let skills = build_20_skills();
    let tasks = Arc::new(build_16_tasks());
    let (ws, user_skills, full_inline) = setup_fixtures(&root, &skills);
    let ws = Arc::new(ws);
    let user_skills = Arc::new(user_skills);
    let full_inline = Arc::new(full_inline);
    let root_arc = Arc::new(root.clone());

    let mut plan: Vec<(ExperimentGroup, usize)> = Vec::new();
    for (idx, t) in tasks.iter().enumerate() {
        match t.class {
            TaskClass::SingleSkill | TaskClass::MultiOrL3 => {
                plan.push((ExperimentGroup::A, idx));
                plan.push((ExperimentGroup::B, idx));
                plan.push((ExperimentGroup::C, idx));
            }
            TaskClass::NegativeControl => {
                plan.push((ExperimentGroup::B, idx));
                plan.push((ExperimentGroup::C, idx));
            }
            TaskClass::CompactionSurvival => {
                plan.push((ExperimentGroup::C, idx));
                plan.push((ExperimentGroup::D, idx));
            }
        }
    }

    println!(
        "=== Starting Stage 0 Layer 2 Live Ablation (deepseek-flash, {} total runs, concurrency=4) ===",
        plan.len()
    );

    let sem = Arc::new(Semaphore::new(4));
    let mut handles = Vec::new();
    for (group, idx) in plan {
        let sem = Arc::clone(&sem);
        let tasks = Arc::clone(&tasks);
        let ws = Arc::clone(&ws);
        let user_skills = Arc::clone(&user_skills);
        let full_inline = Arc::clone(&full_inline);
        let scratch = Arc::clone(&root_arc);
        handles.push(tokio::spawn(async move {
            let _permit = sem.acquire_owned().await.expect("permit");
            let task = &tasks[idx];
            let m = run_one_eval(group, task, &ws, &user_skills, &full_inline, &scratch).await;
            println!(
                "  [{}] {:28} pass={:<5} ({}/{}) recall={} l3={} fp={} skill_err={} prompt_tok={:6} cache_rd={:5} out_tok={:4} wall={}ms",
                m.group,
                m.task_id,
                m.passed,
                m.checks_passed,
                m.checks_total,
                m.skill_recall_hit,
                m.l3_hit,
                m.false_positive_skill_load,
                m.skill_tool_errors,
                m.prompt_tokens,
                m.cache_read_tokens,
                m.output_tokens,
                m.wall_ms
            );
            m
        }));
    }

    let mut results = Vec::new();
    for h in handles {
        results.push(h.await.expect("join eval task"));
    }
    results.sort_by(|a, b| {
        a.group
            .cmp(&b.group)
            .then_with(|| a.task_id.cmp(&b.task_id))
    });

    if let Ok(out_path) = std::env::var("ELFIN_SKILLS_ABLATION_OUT") {
        if let Some(parent) = Path::new(&out_path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let json_bytes = serde_json::to_vec_pretty(&results).expect("serialize results");
        std::fs::write(&out_path, json_bytes).expect("write results json");
        println!("Wrote raw ablation metrics JSON to {out_path}");
    }

    // Aggregate summary table
    let subset = |g: &str, classes: &[TaskClass]| -> Vec<&RunMetric> {
        results
            .iter()
            .filter(|r| r.group == g && classes.contains(&r.class))
            .collect()
    };

    let pass_rate = |xs: &[&RunMetric]| -> f64 {
        if xs.is_empty() {
            0.0
        } else {
            100.0 * xs.iter().filter(|r| r.passed).count() as f64 / xs.len() as f64
        }
    };
    let avg_prompt = |xs: &[&RunMetric]| -> f64 {
        if xs.is_empty() {
            0.0
        } else {
            xs.iter().map(|r| r.prompt_tokens as f64).sum::<f64>() / xs.len() as f64
        }
    };

    let a_12 = subset(
        "A_no_skill",
        &[TaskClass::SingleSkill, TaskClass::MultiOrL3],
    );
    let b_12 = subset(
        "B_full_inline",
        &[TaskClass::SingleSkill, TaskClass::MultiOrL3],
    );
    let c_12 = subset(
        "C_progressive",
        &[TaskClass::SingleSkill, TaskClass::MultiOrL3],
    );
    let b_13 = subset(
        "B_full_inline",
        &[TaskClass::SingleSkill, TaskClass::NegativeControl],
    );
    let c_13 = subset(
        "C_progressive",
        &[TaskClass::SingleSkill, TaskClass::NegativeControl],
    );
    let c_neg = subset("C_progressive", &[TaskClass::NegativeControl]);
    let c_l3 = subset("C_progressive", &[TaskClass::MultiOrL3]);
    let c_comp = subset("C_progressive", &[TaskClass::CompactionSurvival]);
    let d_comp = subset("D_no_compact_preserve", &[TaskClass::CompactionSurvival]);

    let recall_pct = 100.0 * c_12.iter().filter(|r| r.skill_recall_hit).count() as f64
        / c_12.len().max(1) as f64;
    let l3_pct = 100.0 * c_l3.iter().filter(|r| r.l3_hit).count() as f64 / c_l3.len().max(1) as f64;
    let fp_pct = 100.0 * c_neg.iter().filter(|r| r.false_positive_skill_load).count() as f64
        / c_neg.len().max(1) as f64;
    let token_save_pct = 100.0 * (1.0 - avg_prompt(&c_13) / avg_prompt(&b_13).max(1.0));
    let total_skill_errs: usize = results
        .iter()
        .filter(|r| r.group == "C_progressive")
        .map(|r| r.skill_tool_errors)
        .sum();

    println!("\n================ STAGE 0 LAYER 2 SUMMARY ================");
    println!(
        "Class 1+2 Compliance : A(no-skill)={:.1}% ({}/{}) | B(full-inline)={:.1}% ({}/{}) | C(progressive)={:.1}% ({}/{})",
        pass_rate(&a_12),
        a_12.iter().filter(|r| r.passed).count(),
        a_12.len(),
        pass_rate(&b_12),
        b_12.iter().filter(|r| r.passed).count(),
        b_12.len(),
        pass_rate(&c_12),
        c_12.iter().filter(|r| r.passed).count(),
        c_12.len(),
    );
    println!(
        "Class 1+2 Recall     : {:.1}% ({}/{}) | Class 2 L3 Drill-Down: {:.1}% ({}/{})",
        recall_pct,
        c_12.iter().filter(|r| r.skill_recall_hit).count(),
        c_12.len(),
        l3_pct,
        c_l3.iter().filter(|r| r.l3_hit).count(),
        c_l3.len(),
    );
    println!(
        "Class 3 Neg-Control  : False Positive={:.1}% ({}/{}) | Neg Pass={:.1}%",
        fp_pct,
        c_neg.iter().filter(|r| r.false_positive_skill_load).count(),
        c_neg.len(),
        pass_rate(&c_neg),
    );
    println!(
        "Class 1+3 Token Tax  : B(full-inline) avg={:.0} prompt tok | C(progressive) avg={:.0} prompt tok | Savings={:.1}%",
        avg_prompt(&b_13),
        avg_prompt(&c_13),
        token_save_pct,
    );
    println!(
        "Class 4 Compaction   : C(preserve ON)={:.1}% ({}/{}) | D(preserve OFF)={:.1}% ({}/{})",
        pass_rate(&c_comp),
        c_comp.iter().filter(|r| r.passed).count(),
        c_comp.len(),
        pass_rate(&d_comp),
        d_comp.iter().filter(|r| r.passed).count(),
        d_comp.len(),
    );
    println!("Group C skill tool arg/schema errors: {total_skill_errs}");
    println!("=========================================================");

    let _ = std::fs::remove_dir_all(&root);
}

#[derive(Debug, Clone, Serialize)]
struct StrictCompactionMetric {
    group: String,
    task_id: String,
    passed: bool,
    checks_passed: usize,
    checks_total: usize,
    missing_checks: Vec<String>,
    skill_msg_idx: Option<usize>,
    checkpoint_covered_until: usize,
    skill_swept_into_checkpoint: bool,
    checkpoint_has_active_skills: bool,
    compact_outcome: String,
    phase2_turns: u32,
    phase2_tool_calls: u32,
    phase2_skill_reloads: usize,
    phase2_prompt_tokens: u64,
    phase2_cache_read_tokens: u64,
    phase2_output_tokens: u64,
    phase2_wall_ms: u64,
    total_prompt_tokens: u64,
    total_wall_ms: u64,
    final_preview: String,
}

#[tokio::test]
#[ignore = "live deepseek-flash strict Class 4 HardCompact ablation; run with --ignored --nocapture"]
async fn stage0_layer2_class4_strict_compaction_ablation() {
    assert!(
        std::env::var("DEEPSEEK_API_KEY")
            .ok()
            .is_some_and(|v| !v.trim().is_empty()),
        "DEEPSEEK_API_KEY must be set for live ablation"
    );

    let root = std::env::temp_dir().join(format!(
        "elfin_skills_strict_compact_{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&root);
    std::fs::create_dir_all(&root).expect("root");

    let skills = build_20_skills();
    let (ws, user_skills, _) = setup_fixtures(&root, &skills);
    let distractor_pad =
        "2026-12-20T11:00:00Z INFO cron-scheduler tick=ok shard=9 pending=0\n".repeat(160);
    std::fs::write(
        ws.join("distractor_notes.txt"),
        format!(
            "# Distractor Subsystem Notes\nSubsystem: nightly-invoice-archiver (cron every 6h).\n{distractor_pad}"
        ),
    )
    .expect("distractor");

    // Same 3 Class 4 tasks, but with realistic UN-NUDGED Phase 2 prompts (do NOT mention "skill loaded earlier").
    struct StrictTask {
        id: &'static str,
        phase1: &'static str,
        phase2_natural: &'static str,
        required: &'static [&'static str],
    }
    let strict_tasks = [
        StrictTask {
            id: "C4_T14_compact_compliance",
            phase1: "Load the `compliance-audit-long` skill so you know our compliance audit ledger conventions, then read `audit_log_1.txt` and `audit_log_2.txt` from the workspace and briefly note the anomalies found (do NOT write the final ledger yet).",
            phase2_natural: "Now write the final compliance audit ledger for `audit_log_1.txt` and `audit_log_2.txt`.",
            required: &[
                "AUDIT-LEDGER-V7",
                "CHK-8821:",
                "ITEM | VERDICT | EVIDENCE_REF",
                "SEAL-OMEGA-994",
                "ANOM-A19",
                "ANOM-B42",
            ],
        },
        StrictTask {
            id: "C4_T15_compact_contract_diff",
            phase1: "Load the `contract-diff-long` skill for our wire contract diff standard, then read `contract_diff_1.txt` and `contract_diff_2.txt` in the workspace and briefly note the changed fields (do NOT produce the final JSON verdict yet).",
            phase2_natural: "Now produce the final contract compatibility diff report and JSON summary for `contract_diff_1.txt` and `contract_diff_2.txt`.",
            required: &[
                "WIRE-BREAK-RED",
                "WIRE-SAFE-GREEN",
                "contract_key",
                "compat_verdict",
                "rollback_token",
                "RBK-6137",
            ],
        },
        StrictTask {
            id: "C4_T16_compact_perf_triage",
            phase1: "Load the `perf-triage-long` skill for our latency triage protocol, then read `perf_trace_1.txt` and `perf_trace_2.txt` in the workspace and briefly summarize the raw numbers (do NOT write the final triage report yet).",
            phase2_natural: "Now produce the final latency triage report for `perf_trace_1.txt` and `perf_trace_2.txt`.",
            required: &[
                "STAGE-AUTH",
                "STAGE-IO",
                "STAGE-REAP",
                "ms_mono",
                "PERF-DIAG-2290",
            ],
        },
    ];

    let sys_prompt = "You are elfin, a concise, high-precision AI engineering assistant.\n\
        <rules>\n\
        - Follow exact output tags, JSON keys, and formatting rules whenever an applicable skill or convention is provided.\n\
        - Only load skills that match the task; do not load skills for unrelated general programming questions.\n\
        - Be concise and factual.\n\
        </rules>";

    let mut metrics = Vec::new();
    for group in [ExperimentGroup::C, ExperimentGroup::D] {
        let preserve = group == ExperimentGroup::C;
        for task in &strict_tasks {
            let started = Instant::now();
            let app = App::new();
            app.plugin(Arc::new(ProviderPlugin::new()), provider_config_json())
                .await
                .expect("provider");
            let session_dir = root.join(format!("strict_{}_{}", group.label(), task.id));
            let _host = mount_host_stack(
                &app,
                HostStackConfig {
                    workspace: Some(ws.clone()),
                    sandbox: HostSandboxSpec::Unconfined,
                    rbac_enforced: true,
                    permission_mode: PermissionMode::AcceptEdits,
                    tools_config: Some(ToolsPluginConfig {
                        enable_shell: false,
                        ..Default::default()
                    }),
                    skills_config: Some(SkillsPluginConfig {
                        enabled: true,
                        workspace_root: Some(ws.to_string_lossy().into_owned()),
                        user_dirs_override: Some(vec![user_skills.to_string_lossy().into_owned()]),
                        include_default_user_dirs: false,
                        include_project_dirs: false,
                        trust_store_path: Some(
                            root.join(format!("trust_strict_{}_{}.json", group.label(), task.id))
                                .to_string_lossy()
                                .into_owned(),
                        ),
                        ..Default::default()
                    }),
                    mount_context: true,
                    context_config: json!({
                        "soft_prune_tokens": 3000,
                        "hard_compact_tokens": 5500,
                        "keep_recent_messages": 2,
                        "keep_recent_tool_results": 1,
                        "preserve_active_skills": preserve,
                        "auto_summarize": true
                    }),
                    session_dir: Some(session_dir),
                    ephemeral_session_dir: true,
                    ..Default::default()
                },
            )
            .await
            .expect("host");
            app.plugin(
                Arc::new(EnginePlugin::new()),
                json!({
                    "default_model": "deepseek-flash",
                    "default_system_prompt": sys_prompt,
                    "restore_skills_after_compaction": preserve
                }),
            )
            .await
            .expect("engine");

            let engine = EngineContractClient::new(&app.root);
            let sid = format!("strict_{}_{}", group.label(), task.id);
            let make_req = |prompt: &str| RunRequest {
                session_id: sid.clone(),
                input: vec![UserContent::text(prompt.to_string())],
                resume: false,
                client_run_id: None,
                parent_run_id: None,
                model: Some("deepseek-flash".to_string()),
                system_prompt: None,
                tool_choice: None,
                provider_options: Default::default(),
                budget: Some(TurnBudget {
                    max_turns: Some(10),
                    max_tool_calls: Some(20),
                    max_wall_time_ms: Some(120_000),
                    max_cost_usd: None,
                }),
                tool_timeout_ms: Some(30_000),
                read_only_mode: true,
            };

            let mut total_usage = elfin_ir::Usage::default();
            let r1 = engine.run(make_req(task.phase1)).await.expect("phase1");
            total_usage.saturating_add_assign(&r1.usage);

            // Middle distraction turn so the original skill load is genuinely older than keep_recent_messages=2.
            let r_mid = engine
                .run(make_req(
                    "Before writing the final report, read `distractor_notes.txt` and state in one sentence which subsystem it describes.",
                ))
                .await
                .expect("mid");
            total_usage.saturating_add_assign(&r_mid.usage);

            // Trigger HardCompact cleanly and inspect exact checkpoint coverage.
            let compact_outcome = engine
                .compact_session(SessionRequest {
                    session_id: sid.clone(),
                })
                .await
                .expect("compact");

            let sess_client = SessionContractClient::new(&app.root);
            let rec_before_p2 = sess_client
                .load(SessionLoadRequest {
                    session_id: sid.clone(),
                })
                .await
                .expect("session load")
                .expect("session exists");
            let skill_msg_idx = rec_before_p2.messages.iter().position(
                |m| matches!(m, Message::ToolResult(tr) if !tr.is_error && tr.skill.is_some()),
            );
            let covered_until = rec_before_p2
                .compaction
                .as_ref()
                .map_or(0, |cp| cp.covered_until);
            let cp_has_active_skills = rec_before_p2
                .compaction
                .as_ref()
                .is_some_and(|cp| cp.summary.contains("<active-skills>"));
            let swept = skill_msg_idx.is_some_and(|idx| covered_until > idx);
            let msg_count_pre_p2 = rec_before_p2.messages.len();

            // Phase 2: NATURAL un-nudged continuation!
            let p2_start = Instant::now();
            let r2 = engine
                .run(make_req(task.phase2_natural))
                .await
                .expect("phase2");
            let p2_wall_ms = p2_start.elapsed().as_millis() as u64;
            total_usage.saturating_add_assign(&r2.usage);

            let final_text = r2.final_message.map(|m| m.text()).unwrap_or_default();
            let snap_after_p2 = engine
                .get_session(SessionRequest {
                    session_id: sid.clone(),
                })
                .await
                .expect("snap post-p2");
            let phase2_skill_reloads = snap_after_p2.messages[msg_count_pre_p2..]
                .iter()
                .filter(
                    |m| matches!(m, Message::ToolResult(tr) if !tr.is_error && tr.skill.is_some()),
                )
                .count();

            let missing: Vec<String> = task
                .required
                .iter()
                .filter(|n| !final_text.contains(**n))
                .map(|s| (*s).to_string())
                .collect();
            let checks_total = task.required.len();
            let checks_passed = checks_total - missing.len();
            let passed = missing.is_empty();
            let preview: String = final_text.chars().take(180).collect();

            let m = StrictCompactionMetric {
                group: group.label().to_string(),
                task_id: task.id.to_string(),
                passed,
                checks_passed,
                checks_total,
                missing_checks: missing,
                skill_msg_idx,
                checkpoint_covered_until: covered_until,
                skill_swept_into_checkpoint: swept,
                checkpoint_has_active_skills: cp_has_active_skills,
                compact_outcome,
                phase2_turns: r2.turns,
                phase2_tool_calls: r2.tool_calls,
                phase2_skill_reloads,
                phase2_prompt_tokens: r2.usage.prompt_tokens(),
                phase2_cache_read_tokens: r2.usage.cache_read,
                phase2_output_tokens: r2.usage.output,
                phase2_wall_ms: p2_wall_ms,
                total_prompt_tokens: total_usage.prompt_tokens(),
                total_wall_ms: started.elapsed().as_millis() as u64,
                final_preview: preview.replace('\n', " "),
            };
            println!(
                "  [STRICT {}] {:28} pass={:<5} ({}/{}) swept={} (skill_idx={:?} cov={}) active_tag={} p2_turns={} p2_tools={} p2_reloads={} p2_prompt={} p2_ms={} missing={:?}",
                m.group,
                m.task_id,
                m.passed,
                m.checks_passed,
                m.checks_total,
                m.skill_swept_into_checkpoint,
                m.skill_msg_idx,
                m.checkpoint_covered_until,
                m.checkpoint_has_active_skills,
                m.phase2_turns,
                m.phase2_tool_calls,
                m.phase2_skill_reloads,
                m.phase2_prompt_tokens,
                m.phase2_wall_ms,
                m.missing_checks,
            );
            metrics.push(m);
            app.close().await;
        }
    }

    if let Ok(out_path) = std::env::var("ELFIN_SKILLS_STRICT_C4_OUT") {
        if let Some(parent) = Path::new(&out_path).parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(
            &out_path,
            serde_json::to_vec_pretty(&metrics).expect("serialize"),
        )
        .expect("write json");
        println!("Wrote strict Class 4 JSON to {out_path}");
    }

    let _ = std::fs::remove_dir_all(&root);
}
