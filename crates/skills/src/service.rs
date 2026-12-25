//! Corin Tier-1 `"skills@1"` service implementing [`elfin_contracts::SkillsContract`].
//!
//! Strictly adheres to Corin ADR 0013 / ADR 0015 / ADR 0016 & Theorem 63:
//! - Zero outbound RPC calls (leaf service);
//! - Zero per-session mutable state (session history is SSOT);
//! - Zero synchronous filesystem syscalls on Tokio async workers or while holding locks;
//! - All filesystem access offloaded via audited `run_tracked_io` (`run_tracked_blocking_io`)
//!   with cooperative `&CancelToken` propagation;
//! - Single-handle live SHA-256 verification on project skill `load` / `read_resource` closing
//!   TOCTOU swaps between tree verification and file read;
//! - Monotonic generation + shutdown guard preventing concurrent `reload`/`trust`/`revoke` races.

use crate::config::{validate_config, SkillsPluginConfig};
use crate::discovery::{
    build_skill_snapshot, IndexedSkill, SkillSnapshot, MAX_SKILL_MD_FILE_BYTES,
};
use crate::error::{run_tracked_io, SkillsError, SkillsResult};
use crate::frontmatter::parse_skill_markdown;
use crate::security::{
    floor_utf8_boundary, read_confined_file_once, resolve_confined_resource,
    MAX_SKILL_HASH_FILE_BYTES,
};
use crate::trust::{
    check_project_trust, compute_project_tree_sha256, grant_project_trust, normalize_file_key,
    revoke_project_trust, ProjectTreeDigest,
};
use corin::core::sync::RwLock;
use corin::core::{CallContext, CancelToken, ErrorPayload};
use elfin_contracts::SkillsContract;
pub use elfin_ir::SKILLS_SERVICE_KEY;
use elfin_ir::{
    escape_skill_xml_tags, SkillCapabilities, SkillCatalogEntry, SkillCatalogResponse,
    SkillLoadRequest, SkillLoadResponse, SkillResourceRequest, SkillResourceResponse, SkillScope,
    SkillSearchRequest, SkillSearchResponse, SkillStatusReport, SkillTrustOutcome,
};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;

struct ServiceState {
    config: SkillsPluginConfig,
    snapshot: Arc<SkillSnapshot>,
}

/// Pure read-only Tier-1 Corin service providing progressive-disclosure skill indexing and
/// confined L2/L3 reading on `"skills@1"`.
pub struct SkillsService {
    state: RwLock<ServiceState>,
    next_generation: AtomicU64,
    shutdown: AtomicBool,
}

impl SkillsService {
    /// Build the service, verify `trust_store_path` outside workspace off-executor, and load the
    /// initial skill snapshot via tracked blocking I/O.
    pub async fn build(
        config: SkillsPluginConfig,
        cancel: CancelToken,
    ) -> std::result::Result<Self, Box<ErrorPayload>> {
        validate_config(&config).map_err(|issues| {
            Box::new(SkillsError::Config(issues.join("; ")).to_error_payload())
        })?;
        let cfg_for_io = config.clone();
        let snapshot = run_tracked_io(cancel, false, move |tok| {
            // Fail-closed filesystem containment check strictly off Tokio workers.
            cfg_for_io
                .validated_trust_store_path_blocking()
                .map_err(SkillsError::Config)?;
            build_skill_snapshot(&cfg_for_io, 1, tok).map_err(|err| {
                if tok.is_cancelled() {
                    SkillsError::Cancelled(err)
                } else {
                    SkillsError::Io(err)
                }
            })
        })
        .await?;
        Ok(Self {
            state: RwLock::new(ServiceState {
                config,
                snapshot: Arc::new(snapshot),
            }),
            next_generation: AtomicU64::new(2),
            shutdown: AtomicBool::new(false),
        })
    }

    pub fn config(&self) -> SkillsPluginConfig {
        self.state.read().config.clone()
    }

    pub fn snapshot(&self) -> Arc<SkillSnapshot> {
        Arc::clone(&self.state.read().snapshot)
    }

    /// Atomically update numeric volatile configuration fields (pure in-memory validation; zero
    /// filesystem syscalls while holding `RwLock::write()`).
    pub fn update_config(
        &self,
        f: impl FnOnce(&mut SkillsPluginConfig) -> SkillsResult<()>,
    ) -> SkillsResult<()> {
        let mut guard = self.state.write();
        let mut candidate = guard.config.clone();
        f(&mut candidate)?;
        validate_config(&candidate).map_err(|issues| SkillsError::Config(issues.join("; ")))?;
        guard.config = candidate;
        Ok(())
    }

    /// Mark service shutting down and clear cached snapshot references during Corin `Fiber` LIFO
    /// `effect` teardown.
    pub fn shutdown(&self) {
        self.shutdown.store(true, Ordering::Release);
        let mut guard = self.state.write();
        guard.snapshot = Arc::new(SkillSnapshot::default());
    }

    fn resolve_skill_from_snapshot<'a>(
        snap: &'a SkillSnapshot,
        raw_name: &str,
    ) -> SkillsResult<&'a IndexedSkill> {
        let trimmed = raw_name.trim();
        if trimmed.is_empty() {
            return Err(SkillsError::InvalidInput(
                "skill `name` must not be empty".to_string(),
            ));
        }

        // Qualified form `<scope>:<name>`
        if let Some((scope_raw, name_raw)) = trimmed.split_once(':') {
            let Some(scope) = SkillScope::parse_scope(scope_raw) else {
                return Err(SkillsError::InvalidInput(format!(
                    "unknown skill scope `{scope_raw}` in `{trimmed}` (expected extra|builtin|user|project)"
                )));
            };
            let id = scope.qualified_id(name_raw.trim());
            let Some(skill) = snap.by_id.get(&id) else {
                return Err(SkillsError::NotFound(format!("skill `{id}` not found")));
            };
            if !skill.trusted {
                return Err(SkillsError::UntrustedProject(format!(
                    "project skill `{id}` requires explicit trust (`/skills trust`)"
                )));
            }
            return Ok(skill);
        }

        // Unqualified form `<name>`: high-trust-wins among trusted skills.
        if let Some(winner_id) = snap.unqualified_index.get(trimmed) {
            if let Some(skill) = snap.by_id.get(winner_id) {
                return Ok(skill);
            }
        }

        // Check if it exists only as an untrusted project skill to provide an actionable error.
        let proj_id = SkillScope::Project.qualified_id(trimmed);
        if snap.by_id.get(&proj_id).is_some_and(|s| !s.trusted) {
            return Err(SkillsError::UntrustedProject(format!(
                "project skill `{proj_id}` is untrusted; run `/skills trust` to pin its SHA-256"
            )));
        }

        Err(SkillsError::NotFound(format!(
            "skill `{trimmed}` not found"
        )))
    }

    fn build_catalog_response(
        cfg: &SkillsPluginConfig,
        snap: &SkillSnapshot,
    ) -> SkillCatalogResponse {
        if !cfg.enabled {
            return SkillCatalogResponse {
                generation: snap.generation,
                entries: Vec::new(),
                total_available: 0,
                truncated_count: 0,
                untrusted_project_skills: 0,
                warnings: Vec::new(),
            };
        }

        let mut entries = Vec::new();
        let mut used_bytes = 0usize;
        // `ordered_active_ids` strictly holds trusted, non-shadowed skills, so
        // `total_available == entries.len() + truncated_count` always holds.
        let total_available = snap.ordered_active_ids.len();

        for id in &snap.ordered_active_ids {
            if entries.len() >= cfg.max_catalog_entries {
                break;
            }
            let Some(skill) = snap.by_id.get(id) else {
                continue;
            };
            let approx_bytes = skill.catalog_approx_bytes;
            if !entries.is_empty()
                && used_bytes.saturating_add(approx_bytes) > cfg.max_catalog_bytes
            {
                break;
            }
            used_bytes = used_bytes.saturating_add(approx_bytes);
            entries.push(skill.to_catalog_entry());
        }

        let truncated_count = total_available.saturating_sub(entries.len());

        SkillCatalogResponse {
            generation: snap.generation,
            entries,
            total_available,
            truncated_count,
            untrusted_project_skills: snap.untrusted_project_skills,
            warnings: snap.warnings.clone(),
        }
    }

    /// Zero-allocation `(total_available, overflowed)` computation for the hot `capabilities()` RPC.
    fn compute_catalog_bounds(cfg: &SkillsPluginConfig, snap: &SkillSnapshot) -> (usize, bool) {
        if !cfg.enabled {
            return (0, false);
        }
        let total_available = snap.ordered_active_ids.len();
        let mut shown = 0usize;
        let mut used_bytes = 0usize;
        for id in &snap.ordered_active_ids {
            if shown >= cfg.max_catalog_entries {
                break;
            }
            let Some(skill) = snap.by_id.get(id) else {
                continue;
            };
            let approx_bytes = skill.catalog_approx_bytes;
            if shown > 0 && used_bytes.saturating_add(approx_bytes) > cfg.max_catalog_bytes {
                break;
            }
            used_bytes = used_bytes.saturating_add(approx_bytes);
            shown += 1;
        }
        (total_available, total_available > shown)
    }

    fn build_status_report(cfg: &SkillsPluginConfig, snap: &SkillSnapshot) -> SkillStatusReport {
        let skills = snap
            .all_status_ids
            .iter()
            .filter_map(|id| snap.by_id.get(id).map(IndexedSkill::to_status_entry))
            .collect();
        SkillStatusReport {
            enabled: cfg.enabled,
            generation: snap.generation,
            project_root: snap.project_root.clone(),
            project_sha256: snap.project_sha256.clone(),
            project_trusted: snap.project_trusted,
            skills,
            warnings: snap.warnings.clone(),
        }
    }

    async fn reload_snapshot(
        &self,
        cancel: CancelToken,
        after_disk_side_effect: bool,
    ) -> std::result::Result<SkillStatusReport, Box<ErrorPayload>> {
        if self.shutdown.load(Ordering::Acquire) {
            return Err(Box::new(
                SkillsError::Cancelled("skills@1 service is shutting down".to_string())
                    .to_error_payload_with_certainty(if after_disk_side_effect {
                        "unknown"
                    } else {
                        "not_executed"
                    }),
            ));
        }
        let cfg = self.config();
        let next_gen = self.next_generation.fetch_add(1, Ordering::AcqRel);
        let cfg_for_io = cfg.clone();
        let snap = run_tracked_io(cancel, after_disk_side_effect, move |tok| {
            build_skill_snapshot(&cfg_for_io, next_gen, tok).map_err(|err| {
                if tok.is_cancelled() {
                    SkillsError::Cancelled(err)
                } else {
                    SkillsError::Io(err)
                }
            })
        })
        .await?;

        let snap_arc = Arc::new(snap);
        let mut guard = self.state.write();
        if self.shutdown.load(Ordering::Acquire) {
            return Err(Box::new(
                SkillsError::Cancelled("skills@1 service is shutting down".to_string())
                    .to_error_payload_with_certainty(if after_disk_side_effect {
                        "unknown"
                    } else {
                        "not_executed"
                    }),
            ));
        }
        // Monotonic generation gate: an older slower reload must NEVER overwrite a newer committed
        // snapshot (e.g. a concurrent `revoke_project` that already landed with a higher gen).
        if snap_arc.generation > guard.snapshot.generation {
            guard.snapshot = snap_arc;
        }
        Ok(Self::build_status_report(&guard.config, &guard.snapshot))
    }
}

/// Live-verify that a project skill's repository tree still matches the external SHA-256 trust
/// store at read time and return the verified per-file hash map for single-handle TOCTOU checks.
fn verify_live_project_trust(
    cfg: &SkillsPluginConfig,
    cancel: &CancelToken,
) -> SkillsResult<ProjectTreeDigest> {
    let project_dirs = cfg.resolved_project_dirs();
    let Some(ws_raw) = cfg
        .workspace_root
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err(SkillsError::UntrustedProject(
            "workspace_root is not configured".to_string(),
        ));
    };
    let ws = PathBuf::from(ws_raw);
    let store_path = cfg
        .validated_trust_store_path_blocking()
        .map_err(SkillsError::Config)?
        .ok_or_else(|| {
            SkillsError::UntrustedProject("no trust store path available".to_string())
        })?;
    let digest = compute_project_tree_sha256(&ws, &project_dirs, cancel).map_err(|err| {
        if cancel.is_cancelled() {
            SkillsError::Cancelled(err)
        } else {
            SkillsError::UntrustedProject(err)
        }
    })?;
    let Some(sha) = digest.sha256.as_deref() else {
        return Err(SkillsError::NotFound(
            "project skills directory no longer contains files".to_string(),
        ));
    };
    let (trusted, warn) = check_project_trust(store_path.as_path(), &ws, sha);
    if !trusted {
        let extra = warn.map(|w| format!(" ({w})")).unwrap_or_default();
        return Err(SkillsError::UntrustedProject(format!(
            "project skill tree digest `{sha}` is not trusted or changed on disk; re-run `/skills trust`{extra}"
        )));
    }
    Ok(digest)
}

fn verify_project_file_digest_matches(
    digest: &ProjectTreeDigest,
    file_path: &Path,
    read_sha256: &str,
) -> SkillsResult<()> {
    let key = normalize_file_key(file_path);
    match digest.file_hashes.get(&key) {
        Some(expected) if expected == read_sha256 => Ok(()),
        _ => Err(SkillsError::UntrustedProject(format!(
            "project skill file `{}` changed concurrently after trust verification; re-run `/skills trust`",
            file_path.display()
        ))),
    }
}

/// Truncate an already-sanitized text strictly within `max_bytes` UTF-8 budget, reserving room for
/// `truncation_notice` when truncated so `out.len() <= max_bytes` always holds.
fn truncate_within_budget(
    text: String,
    max_bytes: usize,
    truncation_notice: &str,
) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text, false);
    }
    let prefix_budget = max_bytes.saturating_sub(truncation_notice.len());
    let end = floor_utf8_boundary(&text, prefix_budget);
    let mut out = String::with_capacity(end + truncation_notice.len());
    out.push_str(&text[..end]);
    if max_bytes >= truncation_notice.len() {
        out.push_str(truncation_notice);
    }
    (out, true)
}

fn score_search_match(skill: &IndexedSkill, tokens: &[String], full_query: &str) -> Option<u32> {
    if tokens.is_empty() {
        return None;
    }
    let name_lc = skill.name.to_lowercase();
    let id_lc = skill.skill_id.to_lowercase();
    let desc_lc = skill.description.to_lowercase();
    let tags_lc: Vec<String> = skill.tags.iter().map(|t| t.to_lowercase()).collect();

    let mut score = 0u32;
    if name_lc == full_query || id_lc == full_query {
        score += 100;
    } else if name_lc.contains(full_query) {
        score += 60;
    }

    let mut matched_tokens = 0usize;
    for tok in tokens {
        let mut tok_score = 0u32;
        if name_lc.contains(tok) {
            tok_score += 30;
        }
        if tags_lc.iter().any(|t| t == tok) {
            tok_score += 25;
        } else if tags_lc.iter().any(|t| t.contains(tok)) {
            tok_score += 15;
        }
        if desc_lc.contains(tok) {
            tok_score += 10;
        }
        if tok_score > 0 {
            matched_tokens += 1;
            score += tok_score;
        }
    }

    if matched_tokens == 0 {
        None
    } else {
        Some(score + u32::from(skill.scope.trust_rank()))
    }
}

#[corin::service_impl]
impl SkillsContract for SkillsService {
    async fn capabilities(
        &self,
        _ctx: CallContext,
    ) -> std::result::Result<SkillCapabilities, ErrorPayload> {
        let guard = self.state.read();
        let (total_available, overflowed) =
            Self::compute_catalog_bounds(&guard.config, &guard.snapshot);
        Ok(SkillCapabilities {
            enabled: guard.config.enabled,
            generation: guard.snapshot.generation,
            total_available,
            catalog_limit: guard.config.max_catalog_entries,
            overflowed,
            max_body_bytes: guard.config.max_body_bytes,
            max_resource_bytes: guard.config.max_resource_bytes,
        })
    }

    async fn catalog(
        &self,
        _ctx: CallContext,
    ) -> std::result::Result<SkillCatalogResponse, ErrorPayload> {
        let guard = self.state.read();
        Ok(Self::build_catalog_response(&guard.config, &guard.snapshot))
    }

    async fn search(
        &self,
        _ctx: CallContext,
        req: SkillSearchRequest,
    ) -> std::result::Result<SkillSearchResponse, ErrorPayload> {
        let query = req.query.trim().to_string();
        if query.is_empty() {
            return Err(
                SkillsError::InvalidInput("search `query` must not be empty".to_string())
                    .to_error_payload(),
            );
        }
        let limit = req.limit.unwrap_or(10).clamp(1, 32);
        let query_lc = query.to_lowercase();
        let tokens: Vec<String> = query_lc
            .split(|c: char| !c.is_alphanumeric() && c != '-' && c != '_')
            .filter(|t| !t.is_empty())
            .map(str::to_string)
            .collect();

        let guard = self.state.read();
        if !guard.config.enabled {
            return Ok(SkillSearchResponse {
                query,
                hits: Vec::new(),
                total_available: 0,
            });
        }
        let snap = &guard.snapshot;
        let mut scored: Vec<(u32, SkillCatalogEntry)> = Vec::new();
        for id in &snap.ordered_active_ids {
            let Some(skill) = snap.by_id.get(id) else {
                continue;
            };
            if let Some(score) = score_search_match(skill, &tokens, &query_lc) {
                scored.push((score, skill.to_catalog_entry()));
            }
        }
        // If query explicitly uses qualified `scope:name`, also check trusted shadowed entries.
        if query_lc.contains(':') {
            for skill in snap.by_id.values() {
                if !skill.trusted || skill.shadowed_by.is_none() {
                    continue;
                }
                if skill.skill_id.to_lowercase() == query_lc {
                    scored.push((120, skill.to_catalog_entry()));
                }
            }
        }
        scored.sort_by(|a, b| {
            b.0.cmp(&a.0)
                .then_with(|| a.1.name.cmp(&b.1.name))
                .then_with(|| a.1.skill_id.cmp(&b.1.skill_id))
        });
        let hits = scored.into_iter().take(limit).map(|(_, e)| e).collect();
        Ok(SkillSearchResponse {
            query,
            hits,
            total_available: snap.ordered_active_ids.len(),
        })
    }

    async fn load(
        &self,
        ctx: CallContext,
        req: SkillLoadRequest,
    ) -> std::result::Result<SkillLoadResponse, ErrorPayload> {
        let (cfg, snap) = {
            let guard = self.state.read();
            (guard.config.clone(), Arc::clone(&guard.snapshot))
        };
        if !cfg.enabled {
            return Err(SkillsError::Config("skills@1 is disabled".to_string()).to_error_payload());
        }
        let skill = Self::resolve_skill_from_snapshot(&snap, &req.name)
            .map_err(|e| e.to_error_payload())?
            .clone();

        run_tracked_io(ctx.cancel().clone(), false, move |tok| {
            let project_digest = if skill.scope == SkillScope::Project {
                Some(verify_live_project_trust(&cfg, tok)?)
            } else {
                None
            };
            let (raw, _, md_truncated, file_sha256) = read_confined_file_once(
                &skill.skill_md_path,
                MAX_SKILL_MD_FILE_BYTES as usize,
                MAX_SKILL_HASH_FILE_BYTES,
                tok,
            )?;
            if md_truncated {
                return Err(SkillsError::Parse(format!(
                    "skill `{}` SKILL.md exceeds maximum file size ({MAX_SKILL_MD_FILE_BYTES} bytes)",
                    skill.skill_id
                )));
            }
            if let Some(ref digest) = project_digest {
                verify_project_file_digest_matches(digest, &skill.skill_md_path, &file_sha256)?;
            }

            let parsed = parse_skill_markdown(&raw)
                .map_err(|e| SkillsError::Parse(format!("re-parse skill `{}`: {e}", skill.skill_id)))?;
            if parsed.name != skill.name {
                return Err(SkillsError::Parse(format!(
                    "skill `{}` frontmatter name changed on disk (`{}` != `{}`); reload skills",
                    skill.skill_id, parsed.name, skill.name
                )));
            }

            let sanitized_body = escape_skill_xml_tags(&parsed.body);
            let notice = format!("\n\n[skill body truncated at {} bytes]", cfg.max_body_bytes);
            let (body, truncated) = truncate_within_budget(sanitized_body, cfg.max_body_bytes, &notice);
            let body_bytes = body.len();

            Ok(SkillLoadResponse {
                skill_id: skill.skill_id,
                name: skill.name,
                scope: skill.scope,
                description: escape_skill_xml_tags(&parsed.description),
                body,
                body_bytes,
                truncated,
                content_sha256: file_sha256,
                resources: skill.resources,
                resources_truncated: skill.resources_truncated,
                warnings: skill.warnings,
            })
        })
        .await
        .map_err(|e| *e)
    }

    async fn read_resource(
        &self,
        ctx: CallContext,
        req: SkillResourceRequest,
    ) -> std::result::Result<SkillResourceResponse, ErrorPayload> {
        let (cfg, snap) = {
            let guard = self.state.read();
            (guard.config.clone(), Arc::clone(&guard.snapshot))
        };
        if !cfg.enabled {
            return Err(SkillsError::Config("skills@1 is disabled".to_string()).to_error_payload());
        }
        let skill = Self::resolve_skill_from_snapshot(&snap, &req.name)
            .map_err(|e| e.to_error_payload())?
            .clone();
        let raw_path = req.path;

        run_tracked_io(ctx.cancel().clone(), false, move |tok| {
            let project_digest = if skill.scope == SkillScope::Project {
                Some(verify_live_project_trust(&cfg, tok)?)
            } else {
                None
            };
            let (abs_path, rel_display) =
                resolve_confined_resource(&skill.canonical_root, &raw_path)?;
            let (raw_text, _orig_bytes, read_truncated, sha256) = read_confined_file_once(
                &abs_path,
                cfg.max_resource_bytes,
                MAX_SKILL_HASH_FILE_BYTES,
                tok,
            )?;
            if let Some(ref digest) = project_digest {
                verify_project_file_digest_matches(digest, &abs_path, &sha256)?;
            }
            let escaped = escape_skill_xml_tags(&raw_text);
            let (content, escape_truncated) =
                truncate_within_budget(escaped, cfg.max_resource_bytes, "");
            let truncated = read_truncated || escape_truncated;
            let bytes = content.len();
            Ok(SkillResourceResponse {
                skill_id: skill.skill_id,
                name: skill.name,
                scope: skill.scope,
                relative_path: rel_display,
                content,
                bytes,
                truncated,
                content_sha256: sha256,
            })
        })
        .await
        .map_err(|e| *e)
    }

    async fn status(
        &self,
        _ctx: CallContext,
    ) -> std::result::Result<SkillStatusReport, ErrorPayload> {
        let guard = self.state.read();
        Ok(Self::build_status_report(&guard.config, &guard.snapshot))
    }

    async fn trust_project(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<SkillTrustOutcome, ErrorPayload> {
        let cfg = self.config();
        if !cfg.enabled {
            return Err(SkillsError::Config("skills@1 is disabled".to_string()).to_error_payload());
        }
        if !cfg.include_project_dirs {
            return Err(SkillsError::Config(
                "project skill discovery is disabled (`include_project_dirs = false`)".to_string(),
            )
            .to_error_payload());
        }

        let cfg_for_io = cfg.clone();
        let (wrote_trust, project_root, sha256_opt, file_count) =
            run_tracked_io(ctx.cancel().clone(), true, move |tok| {
                let Some(ws_raw) = cfg_for_io
                    .workspace_root
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                else {
                    return Err(SkillsError::Config(
                        "workspace_root is not configured".to_string(),
                    ));
                };
                let ws = PathBuf::from(ws_raw);
                let store_path = cfg_for_io
                    .validated_trust_store_path_blocking()
                    .map_err(SkillsError::Config)?
                    .ok_or_else(|| {
                        SkillsError::Config("cannot resolve skill trust store path".to_string())
                    })?;
                let project_dirs = cfg_for_io.resolved_project_dirs();
                let digest = compute_project_tree_sha256(&ws, &project_dirs, tok).map_err(|e| {
                    if tok.is_cancelled() {
                        SkillsError::Cancelled(e)
                    } else {
                        SkillsError::Io(e)
                    }
                })?;
                let Some(sha) = digest.sha256 else {
                    return Ok((false, ws_raw.to_string(), None, 0usize));
                };
                grant_project_trust(store_path.as_path(), &ws, &sha, tok).map_err(|e| {
                    if tok.is_cancelled() {
                        SkillsError::Cancelled(e)
                    } else {
                        SkillsError::Io(e)
                    }
                })?;
                Ok((true, ws_raw.to_string(), Some(sha), digest.file_count))
            })
            .await
            .map_err(|e| *e)?;

        if !wrote_trust {
            return Ok(SkillTrustOutcome {
                trusted: false,
                project_root: Some(project_root),
                sha256: None,
                skill_count: 0,
                message: "no project skill files found under .elfin/skills or .agents/skills"
                    .to_string(),
            });
        }

        // Refresh snapshot monotonically; any error after writing disk carries certainty="unknown".
        let report = self
            .reload_snapshot(ctx.cancel().clone(), true)
            .await
            .map_err(|e| *e)?;
        let discovered_project_skills = report
            .skills
            .iter()
            .filter(|s| s.scope == SkillScope::Project)
            .count();
        let trusted_now = report.project_trusted;
        let message = if trusted_now {
            format!(
                "trusted project skill tree ({discovered_project_skills} skill(s), {file_count} file(s), sha256={})",
                sha256_opt.as_deref().unwrap_or("")
            )
        } else {
            "project skill tree changed concurrently after trust write; re-run `/skills trust`"
                .to_string()
        };
        Ok(SkillTrustOutcome {
            trusted: trusted_now,
            project_root: Some(project_root),
            sha256: if trusted_now { sha256_opt } else { None },
            skill_count: discovered_project_skills,
            message,
        })
    }

    async fn revoke_project(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<SkillTrustOutcome, ErrorPayload> {
        let cfg = self.config();
        let cfg_for_io = cfg.clone();
        let (removed, project_root) = run_tracked_io(ctx.cancel().clone(), true, move |tok| {
            let Some(ws_raw) = cfg_for_io
                .workspace_root
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            else {
                return Err(SkillsError::Config(
                    "workspace_root is not configured".to_string(),
                ));
            };
            let ws = PathBuf::from(ws_raw);
            let store_path = cfg_for_io
                .validated_trust_store_path_blocking()
                .map_err(SkillsError::Config)?
                .ok_or_else(|| {
                    SkillsError::Config("cannot resolve skill trust store path".to_string())
                })?;
            let removed = revoke_project_trust(store_path.as_path(), &ws, tok).map_err(|e| {
                if tok.is_cancelled() {
                    SkillsError::Cancelled(e)
                } else {
                    SkillsError::Io(e)
                }
            })?;
            Ok((removed, ws_raw.to_string()))
        })
        .await
        .map_err(|e| *e)?;

        let _ = self
            .reload_snapshot(ctx.cancel().clone(), removed)
            .await
            .map_err(|e| *e)?;
        Ok(SkillTrustOutcome {
            trusted: false,
            project_root: Some(project_root),
            sha256: None,
            skill_count: 0,
            message: if removed {
                "revoked project skill trust".to_string()
            } else {
                "project skill tree was not trusted".to_string()
            },
        })
    }

    async fn reload(
        &self,
        ctx: CallContext,
    ) -> std::result::Result<SkillStatusReport, ErrorPayload> {
        self.reload_snapshot(ctx.cancel().clone(), false)
            .await
            .map_err(|e| *e)
    }
}
