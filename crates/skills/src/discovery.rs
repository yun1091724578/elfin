//! Skill discovery, high-trust-wins anti-hijacking resolution, L3 resource indexing, and
//! immutable [`SkillSnapshot`] construction (blocking I/O; always invoked via `run_tracked_io`).

use crate::config::SkillsPluginConfig;
use crate::frontmatter::parse_skill_markdown;
use crate::security::{
    is_safe_discoverable_resource, read_confined_file_once, DISCOVERABLE_RESOURCE_DIRS,
    MAX_SKILL_HASH_FILE_BYTES,
};
use crate::trust::{
    check_project_trust, compute_project_tree_sha256, compute_skill_dir_sha256_from_map,
    validate_project_root_no_reparse,
};
use corin::core::CancelToken;
use elfin_fs::{
    canonical_stays_within_root, is_reparse_link, strip_prefix_platform, strip_verbatim_prefix,
};
use elfin_ir::{escape_skill_xml_tags, SkillCatalogEntry, SkillScope, SkillStatusEntry};
use std::collections::{BTreeMap, HashMap};
use std::path::{Path, PathBuf};

pub const MAX_SKILL_MD_FILE_BYTES: u64 = 256 * 1024;
const MAX_RESOURCE_WALK_DEPTH: usize = 4;
const MAX_SKILL_DIRS_PER_ROOT: usize = 512;
const MAX_SNAPSHOT_WARNINGS: usize = 64;

/// One validated skill entry indexed in memory.
#[derive(Debug, Clone)]
pub struct IndexedSkill {
    pub skill_id: String,
    pub name: String,
    pub scope: SkillScope,
    pub description: String,
    pub tags: Vec<String>,
    pub trusted: bool,
    pub shadowed_by: Option<SkillScope>,
    pub content_sha256: String,
    pub canonical_root: PathBuf,
    pub skill_md_path: PathBuf,
    pub resources: Vec<String>,
    pub resources_truncated: bool,
    pub warnings: Vec<String>,
    /// Internal tracking for same-root canonical directory tie-breaking (`dir_name == name`).
    pub(crate) source_root_rank: usize,
    pub(crate) dir_name_matches: bool,
    /// Pre-computed escaped L1 XML footprint used by both `catalog()` and zero-alloc `capabilities()`.
    pub(crate) catalog_approx_bytes: usize,
}

impl IndexedSkill {
    /// Convert to L1/search catalog DTO with centrally XML-escaped `description`.
    pub fn to_catalog_entry(&self) -> SkillCatalogEntry {
        SkillCatalogEntry {
            skill_id: self.skill_id.clone(),
            name: self.name.clone(),
            scope: self.scope,
            description: escape_skill_xml_tags(&self.description),
            tags: self.tags.clone(),
            content_sha256: self.content_sha256.clone(),
            resource_count: self.resources.len(),
        }
    }

    pub fn to_status_entry(&self) -> SkillStatusEntry {
        SkillStatusEntry {
            skill_id: self.skill_id.clone(),
            name: self.name.clone(),
            scope: self.scope,
            description: self.description.clone(),
            trusted: self.trusted,
            shadowed_by: self.shadowed_by,
            content_sha256: self.content_sha256.clone(),
            resource_count: self.resources.len(),
            source_dir: self.canonical_root.to_string_lossy().replace('\\', "/"),
        }
    }
}

/// Immutable, atomically-swapped snapshot of discovered skills and project trust state.
#[derive(Debug, Clone, Default)]
pub struct SkillSnapshot {
    pub generation: u64,
    pub by_id: HashMap<String, IndexedSkill>,
    /// Unqualified `<name>` -> winning `skill_id` (strictly high-trust-wins among trusted skills).
    pub unqualified_index: HashMap<String, String>,
    /// Canonically sorted list of **trusted, non-shadowed** skill IDs eligible for L1 catalog.
    pub ordered_active_ids: Vec<String>,
    /// All discovered skill IDs (including untrusted project skills & shadowed duplicates) for `status`.
    pub all_status_ids: Vec<String>,
    pub project_root: Option<String>,
    pub project_sha256: Option<String>,
    pub project_trusted: bool,
    pub untrusted_project_skills: usize,
    pub warnings: Vec<String>,
}

fn push_bounded_warning(warnings: &mut Vec<String>, msg: String) {
    if warnings.len() < MAX_SNAPSHOT_WARNINGS {
        warnings.push(msg);
    }
}

/// Discover all configured roots, enforce fail-closed full-tree project SHA-256 trust, and
/// resolve collisions using high-trust-wins anti-hijacking (`Extra > Builtin > User > Project`).
pub fn build_skill_snapshot(
    cfg: &SkillsPluginConfig,
    generation: u64,
    cancel: &CancelToken,
) -> Result<SkillSnapshot, String> {
    if cancel.is_cancelled() {
        return Err("skill discovery cancelled".to_string());
    }
    let mut snapshot = SkillSnapshot {
        generation,
        ..SkillSnapshot::default()
    };
    if !cfg.enabled {
        return Ok(snapshot);
    }

    let project_dirs = cfg.resolved_project_dirs();
    let project_root = cfg
        .workspace_root
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(PathBuf::from);
    snapshot.project_root = project_root.as_ref().map(|p| {
        let canon = std::fs::canonicalize(p).unwrap_or_else(|_| p.clone());
        strip_verbatim_prefix(&canon)
            .to_string_lossy()
            .replace('\\', "/")
    });

    let mut project_trusted = false;
    let mut project_file_hashes: Option<BTreeMap<String, String>> = None;
    if let Some(ws) = project_root.as_deref() {
        if !project_dirs.is_empty() {
            match compute_project_tree_sha256(ws, &project_dirs, cancel) {
                Ok(digest) => {
                    for w in digest.warnings {
                        push_bounded_warning(&mut snapshot.warnings, w);
                    }
                    snapshot.project_sha256 = digest.sha256.clone();
                    if let Some(sha) = digest.sha256.as_deref() {
                        match cfg.validated_trust_store_path_blocking() {
                            Ok(Some(store_path)) => {
                                let (trusted, warn) =
                                    check_project_trust(store_path.as_path(), ws, sha);
                                project_trusted = trusted;
                                if let Some(w) = warn {
                                    push_bounded_warning(&mut snapshot.warnings, w);
                                }
                            }
                            Ok(None) => {}
                            Err(err) => push_bounded_warning(&mut snapshot.warnings, err),
                        }
                    }
                    project_file_hashes = Some(digest.file_hashes);
                }
                Err(err) => {
                    if cancel.is_cancelled() {
                        return Err(err);
                    }
                    push_bounded_warning(&mut snapshot.warnings, err);
                }
            }
        }
    }
    snapshot.project_trusted = project_trusted;

    // Ordered from highest trust rank to lowest trust rank.
    let mut scan_roots: Vec<(SkillScope, PathBuf)> = Vec::new();
    for dir in cfg.resolved_extra_dirs() {
        scan_roots.push((SkillScope::Extra, dir));
    }
    for dir in cfg.resolved_user_dirs() {
        scan_roots.push((SkillScope::User, dir));
    }
    for dir in project_dirs {
        scan_roots.push((SkillScope::Project, dir));
    }

    let mut discovered_by_id: BTreeMap<String, IndexedSkill> = BTreeMap::new();
    for (root_rank, (scope, root)) in scan_roots.into_iter().enumerate() {
        if cancel.is_cancelled() {
            return Err("skill discovery cancelled".to_string());
        }
        let trusted = match scope {
            SkillScope::Project => project_trusted,
            SkillScope::Extra | SkillScope::Builtin | SkillScope::User => true,
        };
        let hashes_ref = if scope == SkillScope::Project {
            project_file_hashes.as_ref()
        } else {
            None
        };
        scan_single_root(
            ScanRootParams {
                scope,
                root_rank,
                root: &root,
                workspace_root: project_root.as_deref(),
                trusted,
                max_resources_listed: cfg.max_resources_listed,
                project_file_hashes: hashes_ref,
                cancel,
            },
            &mut discovered_by_id,
            &mut snapshot.warnings,
        )?;
    }

    // High-trust-wins resolution for unqualified names among trusted skills.
    let mut winners: HashMap<String, (SkillScope, String)> = HashMap::new();
    for skill in discovered_by_id.values() {
        if !skill.trusted {
            continue;
        }
        match winners.get(&skill.name) {
            Some((existing_scope, _))
                if existing_scope.trust_rank() >= skill.scope.trust_rank() => {}
            _ => {
                winners.insert(skill.name.clone(), (skill.scope, skill.skill_id.clone()));
            }
        }
    }

    let mut untrusted_project_count = 0usize;
    for skill in discovered_by_id.values_mut() {
        if skill.scope == SkillScope::Project && !skill.trusted {
            untrusted_project_count += 1;
        }
        if let Some((winner_scope, winner_id)) = winners.get(&skill.name) {
            if winner_id != &skill.skill_id {
                skill.shadowed_by = Some(*winner_scope);
                push_bounded_warning(
                    &mut snapshot.warnings,
                    format!(
                        "skill `{}` is shadowed by higher-trust `{}` (anti-hijacking); use explicit `{}` to reference it",
                        skill.skill_id, winner_id, skill.skill_id
                    ),
                );
            }
        }
        // Surface per-skill advisory/integrity warnings (e.g. `allowed-tools`, dir mismatch) into
        // `snapshot.warnings` so `/skills status` always reports them visibly.
        for w in &skill.warnings {
            push_bounded_warning(&mut snapshot.warnings, format!("[{}] {w}", skill.skill_id));
        }
    }
    snapshot.untrusted_project_skills = untrusted_project_count;

    // Canonical deterministic ordering for KV-cache stability:
    // ONLY trusted, non-shadowed skills enter `ordered_active_ids` so `total_available` ==
    // `entries.len() + truncated_count` always holds.
    let mut active_entries: Vec<&IndexedSkill> = discovered_by_id
        .values()
        .filter(|s| s.trusted && s.shadowed_by.is_none())
        .collect();
    active_entries.sort_by(|a, b| {
        b.scope
            .trust_rank()
            .cmp(&a.scope.trust_rank())
            .then_with(|| a.name.cmp(&b.name))
            .then_with(|| a.skill_id.cmp(&b.skill_id))
    });

    snapshot.ordered_active_ids = active_entries.iter().map(|s| s.skill_id.clone()).collect();
    snapshot.unqualified_index = winners
        .into_iter()
        .map(|(name, (_, id))| (name, id))
        .collect();

    let mut all_ids: Vec<String> = discovered_by_id.keys().cloned().collect();
    all_ids.sort();
    snapshot.all_status_ids = all_ids;
    snapshot.by_id = discovered_by_id.into_iter().collect();
    Ok(snapshot)
}

struct ScanRootParams<'a> {
    scope: SkillScope,
    root_rank: usize,
    root: &'a Path,
    workspace_root: Option<&'a Path>,
    trusted: bool,
    max_resources_listed: usize,
    project_file_hashes: Option<&'a BTreeMap<String, String>>,
    cancel: &'a CancelToken,
}

fn scan_single_root(
    params: ScanRootParams<'_>,
    discovered: &mut BTreeMap<String, IndexedSkill>,
    warnings: &mut Vec<String>,
) -> Result<(), String> {
    let ScanRootParams {
        scope,
        root_rank,
        root,
        workspace_root,
        trusted,
        max_resources_listed,
        project_file_hashes,
        cancel,
    } = params;
    let canon_root = if scope == SkillScope::Project {
        let Some(ws) = workspace_root else {
            return Ok(());
        };
        match validate_project_root_no_reparse(ws, root) {
            Ok(Some(c)) => c,
            Ok(None) => return Ok(()),
            Err(err) => {
                push_bounded_warning(warnings, err);
                return Ok(());
            }
        }
    } else {
        let root_meta = match std::fs::symlink_metadata(root) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(e) => {
                push_bounded_warning(
                    warnings,
                    format!("cannot inspect skill root `{}`: {e}", root.display()),
                );
                return Ok(());
            }
        };
        if is_reparse_link(root, &root_meta) {
            push_bounded_warning(
                warnings,
                format!(
                    "refused symlink or junction skill root `{}`",
                    root.display()
                ),
            );
            return Ok(());
        }
        if !root_meta.is_dir() {
            return Ok(());
        }
        match std::fs::canonicalize(root) {
            Ok(p) => strip_verbatim_prefix(&p),
            Err(e) => {
                push_bounded_warning(
                    warnings,
                    format!("cannot canonicalize skill root `{}`: {e}", root.display()),
                );
                return Ok(());
            }
        }
    };

    let Ok(read_dir) = std::fs::read_dir(&canon_root) else {
        push_bounded_warning(
            warnings,
            format!("failed to read skill root `{}`", canon_root.display()),
        );
        return Ok(());
    };
    let mut children: Vec<PathBuf> = read_dir.filter_map(Result::ok).map(|e| e.path()).collect();
    children.sort();
    if children.len() > MAX_SKILL_DIRS_PER_ROOT {
        push_bounded_warning(
            warnings,
            format!(
                "skill root `{}` has {} entries (cap {MAX_SKILL_DIRS_PER_ROOT}); extra entries skipped",
                canon_root.display(),
                children.len()
            ),
        );
        children.truncate(MAX_SKILL_DIRS_PER_ROOT);
    }

    for child in children {
        if cancel.is_cancelled() {
            return Err("skill discovery cancelled".to_string());
        }
        let Ok(child_meta) = std::fs::symlink_metadata(&child) else {
            continue;
        };
        if is_reparse_link(&child, &child_meta) {
            push_bounded_warning(
                warnings,
                format!(
                    "ignored symlink or junction skill directory `{}`",
                    child.display()
                ),
            );
            continue;
        }
        if !child_meta.is_dir() {
            continue;
        }
        let canonical_root = match std::fs::canonicalize(&child) {
            Ok(p) => strip_verbatim_prefix(&p),
            Err(e) => {
                push_bounded_warning(
                    warnings,
                    format!(
                        "failed to canonicalize skill dir `{}`: {e}",
                        child.display()
                    ),
                );
                continue;
            }
        };
        if !canonical_stays_within_root(&canon_root, &canonical_root) {
            push_bounded_warning(
                warnings,
                format!(
                    "refused skill directory `{}` escaping root `{}`",
                    canonical_root.display(),
                    canon_root.display()
                ),
            );
            continue;
        }
        if scope == SkillScope::Project {
            if let Some(ws) = workspace_root {
                if !canonical_stays_within_root(ws, &canonical_root) {
                    push_bounded_warning(
                        warnings,
                        format!(
                            "refused project skill directory `{}` escaping workspace",
                            canonical_root.display()
                        ),
                    );
                    continue;
                }
            }
        }

        let canonical_md = canonical_root.join("SKILL.md");
        let md_meta = match std::fs::symlink_metadata(&canonical_md) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => continue,
            Err(e) => {
                push_bounded_warning(
                    warnings,
                    format!("cannot stat `{}`: {e}", canonical_md.display()),
                );
                continue;
            }
        };
        if is_reparse_link(&canonical_md, &md_meta) || !md_meta.is_file() {
            push_bounded_warning(
                warnings,
                format!(
                    "ignored non-regular or symlinked `{}`",
                    canonical_md.display()
                ),
            );
            continue;
        }
        if md_meta.len() > MAX_SKILL_MD_FILE_BYTES {
            push_bounded_warning(
                warnings,
                format!(
                    "skipped oversized `{}` (> {MAX_SKILL_MD_FILE_BYTES} bytes)",
                    canonical_md.display()
                ),
            );
            continue;
        }
        let (raw_md, _, truncated, md_sha256) = match read_confined_file_once(
            &canonical_md,
            MAX_SKILL_MD_FILE_BYTES as usize,
            MAX_SKILL_HASH_FILE_BYTES,
            cancel,
        ) {
            Ok(v) => v,
            Err(e) => {
                if cancel.is_cancelled() {
                    return Err(e.to_string());
                }
                push_bounded_warning(
                    warnings,
                    format!("failed to read `{}`: {e}", canonical_md.display()),
                );
                continue;
            }
        };
        if truncated {
            push_bounded_warning(
                warnings,
                format!(
                    "skipped oversized `{}` (> {MAX_SKILL_MD_FILE_BYTES} bytes)",
                    canonical_md.display()
                ),
            );
            continue;
        }
        let parsed = match parse_skill_markdown(&raw_md) {
            Ok(doc) => doc,
            Err(err) => {
                push_bounded_warning(
                    warnings,
                    format!("skipped invalid `{}`: {err}", canonical_md.display()),
                );
                continue;
            }
        };

        // Project skills use the fail-closed full-tree verified per-file hash map; implicitly
        // trusted non-project skills (User/Builtin/Extra) reuse the `SKILL.md` SHA-256 already
        // computed by `read_confined_file_once` so L3 resources are never opened or hashed at
        // L1 startup (true OS-level progressive disclosure).
        let (content_sha256, tree_warnings) = if let Some(file_hashes) = project_file_hashes {
            match compute_skill_dir_sha256_from_map(&canonical_root, file_hashes, cancel) {
                Ok(pair) => pair,
                Err(err) => {
                    if cancel.is_cancelled() {
                        return Err(err);
                    }
                    push_bounded_warning(warnings, err);
                    continue;
                }
            }
        } else {
            (md_sha256, Vec::new())
        };

        let (resources, resources_truncated) =
            list_discoverable_resources(&canonical_root, max_resources_listed, cancel);

        let dir_name = child.file_name().and_then(|s| s.to_str());
        let dir_name_matches = dir_name == Some(parsed.name.as_str());
        let skill_id = scope.qualified_id(&parsed.name);

        if let Some(existing) = discovered.get(&skill_id) {
            // Within the same root, prefer the directory whose name matches `parsed.name` over an
            // alphabetically earlier mismatched spoof directory (e.g. `aaa-spoof/`).
            let replace_same_root_spoof = existing.source_root_rank == root_rank
                && !existing.dir_name_matches
                && dir_name_matches;
            if !replace_same_root_spoof {
                push_bounded_warning(
                    warnings,
                    format!(
                        "duplicate same-scope skill `{skill_id}` at `{}` ignored (earlier/canonical directory won)",
                        canonical_root.display()
                    ),
                );
                continue;
            }
            push_bounded_warning(
                warnings,
                format!(
                    "duplicate same-root skill `{skill_id}` at mismatched dir `{}` replaced by canonical `{}`",
                    existing.canonical_root.display(),
                    canonical_root.display()
                ),
            );
        }

        let mut skill_warnings = parsed.warnings;
        skill_warnings.extend(tree_warnings);
        if let Some(dn) = dir_name {
            if dn != parsed.name {
                skill_warnings.push(format!(
                    "directory name `{dn}` differs from frontmatter name `{}`",
                    parsed.name
                ));
            }
        }

        let catalog_approx_bytes = skill_id.len()
            + parsed.name.len()
            + escape_skill_xml_tags(&parsed.description).len()
            + 112;
        discovered.insert(
            skill_id.clone(),
            IndexedSkill {
                skill_id,
                name: parsed.name,
                scope,
                description: parsed.description,
                tags: parsed.tags,
                trusted,
                shadowed_by: None,
                content_sha256,
                canonical_root,
                skill_md_path: canonical_md,
                resources,
                resources_truncated,
                warnings: skill_warnings,
                source_root_rank: root_rank,
                dir_name_matches,
                catalog_approx_bytes,
            },
        );
    }
    Ok(())
}

fn list_discoverable_resources(
    skill_root: &Path,
    limit: usize,
    cancel: &CancelToken,
) -> (Vec<String>, bool) {
    let mut found = Vec::new();
    let mut truncated = false;

    for subdir in DISCOVERABLE_RESOURCE_DIRS {
        if truncated || cancel.is_cancelled() {
            break;
        }
        let dir = skill_root.join(subdir);
        let Ok(meta) = std::fs::symlink_metadata(&dir) else {
            continue;
        };
        if is_reparse_link(&dir, &meta) || !meta.is_dir() {
            continue;
        }
        walk_resources(
            skill_root,
            &dir,
            0,
            limit,
            cancel,
            &mut found,
            &mut truncated,
        );
    }

    found.sort();
    (found, truncated)
}

fn walk_resources(
    skill_root: &Path,
    dir: &Path,
    depth: usize,
    limit: usize,
    cancel: &CancelToken,
    found: &mut Vec<String>,
    truncated: &mut bool,
) {
    if *truncated || cancel.is_cancelled() || depth > MAX_RESOURCE_WALK_DEPTH {
        return;
    }
    let Ok(rd) = std::fs::read_dir(dir) else {
        return;
    };
    let mut paths: Vec<PathBuf> = rd.filter_map(Result::ok).map(|e| e.path()).collect();
    paths.sort();

    for path in paths {
        if *truncated || cancel.is_cancelled() {
            return;
        }
        let Ok(meta) = std::fs::symlink_metadata(&path) else {
            continue;
        };
        if is_reparse_link(&path, &meta) {
            continue;
        }
        if meta.is_dir() {
            walk_resources(
                skill_root,
                &path,
                depth + 1,
                limit,
                cancel,
                found,
                truncated,
            );
        } else if meta.is_file() {
            let Some(rel) = strip_prefix_platform(&path, skill_root) else {
                continue;
            };
            let rel_posix = rel.to_string_lossy().replace('\\', "/");
            if !is_safe_discoverable_resource(&rel_posix) {
                continue;
            }
            if found.len() >= limit {
                *truncated = true;
                return;
            }
            found.push(rel_posix);
        }
    }
}
