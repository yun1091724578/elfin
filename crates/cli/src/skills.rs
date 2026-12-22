//! CLI helpers for `skills@1` (`elfin-skills`): formatting live `/skills` status & search tables,
//! resolving `/skill <name> [prompt]` targets strictly from L1 control-plane status (keeping L2
//! loading inside `tools@1` + `engine@1`), and off-executor config preflight.

use corin::core::{run_blocking_io, CallOptions, CancelToken};
use elfin_contracts::SkillsContractClient;
use elfin_ir::{SkillScope, SkillSearchRequest, SkillSearchResponse, SkillStatusReport};
use elfin_skills::SkillsPluginConfig;

/// Validate `SkillsPluginConfig` (including out-of-workspace `trust_store_path` containment) off
/// the Tokio async executor so misconfigured `~/.elfin/settings.json` degrades cleanly at CLI
/// startup while `SkillsPlugin` / `mount_host_stack` remain strictly fail-closed.
pub async fn preflight_skills_config(
    cfg: &SkillsPluginConfig,
    cancel: CancelToken,
) -> Result<(), String> {
    elfin_skills::validate_config(cfg).map_err(|issues| issues.join("; "))?;
    let owned = cfg.clone();
    run_blocking_io(cancel, move |_| {
        owned.validated_trust_store_path_blocking().map(|_| ())
    })
    .await
    .map_err(|err| format!("skills config preflight failed: {err}"))?
}

/// Format a [`SkillStatusReport`] returned by `skills@1::status` or `skills@1::reload` for `/skills`.
pub fn format_skills_status(report: &SkillStatusReport) -> String {
    let mut lines = Vec::new();
    let active_count = report
        .skills
        .iter()
        .filter(|s| s.trusted && s.shadowed_by.is_none())
        .count();
    let untrusted_project_count = report
        .skills
        .iter()
        .filter(|s| s.scope == SkillScope::Project && !s.trusted)
        .count();
    lines.push(format!(
        "skills: {} (gen={}, active={}, total={}, untrusted_project={})",
        if report.enabled {
            "enabled"
        } else {
            "disabled"
        },
        report.generation,
        active_count,
        report.skills.len(),
        untrusted_project_count,
    ));
    if let Some(root) = report.project_root.as_deref() {
        let trust_label = if report.project_sha256.is_none() {
            "no project skills"
        } else if report.project_trusted {
            "trusted"
        } else {
            "untrusted — run `/skills trust`"
        };
        let short_sha = report
            .project_sha256
            .as_deref()
            .map(|s| &s[..12.min(s.len())])
            .unwrap_or("-");
        lines.push(format!(
            "  project: {root} [{trust_label}, sha256={short_sha}]"
        ));
    }
    if report.skills.is_empty() {
        lines.push(
            "  (no skills discovered in ~/.elfin/skills, ~/.agents/skills, or workspace .elfin/skills)"
                .to_string(),
        );
    } else {
        for s in &report.skills {
            let mut tags = Vec::new();
            if !s.trusted {
                tags.push("untrusted".to_string());
            }
            if let Some(winner) = s.shadowed_by {
                tags.push(format!("shadowed by {}", winner.as_str()));
            }
            let badge = if tags.is_empty() {
                String::new()
            } else {
                format!(" [{}]", tags.join(", "))
            };
            let short_sha = &s.content_sha256[..12.min(s.content_sha256.len())];
            lines.push(format!(
                "  - [{}] {} (resources={}, sha256={short_sha}){badge}: {}",
                s.scope.as_str(),
                s.skill_id,
                s.resource_count,
                s.description
            ));
        }
    }
    for w in &report.warnings {
        lines.push(format!("  warning: {w}"));
    }
    lines.join("\n")
}

/// Format a [`SkillSearchResponse`] returned by `skills@1::search` for `/skills search <query>`.
pub fn format_skills_search(query: &str, resp: &SkillSearchResponse) -> String {
    if resp.hits.is_empty() {
        return format!("skills search `{query}`: no matching trusted skills");
    }
    let mut lines = Vec::new();
    lines.push(format!(
        "skills search `{query}` ({} hit(s) / {} available):",
        resp.hits.len(),
        resp.total_available
    ));
    for hit in &resp.hits {
        lines.push(format!(
            "  - [{}] {} (resources={}): {}",
            hit.scope.as_str(),
            hit.skill_id,
            hit.resource_count,
            hit.description
        ));
    }
    lines.join("\n")
}

/// Resolve a user-supplied `/skill <name>` target against `skills@1::status` using the exact same
/// high-trust-wins & explicit `<scope>:<name>` rules as `SkillsService`.
///
/// Returning the canonical `skill_id` lets `/skill` fail fast with zero wasted LLM tokens when the
/// skill does not exist or belongs to an untrusted project, while keeping actual L2 loading routed
/// through `tools@1` -> `ToolResultMessage.skill` for full compaction survival.
pub fn resolve_explicit_skill_target(
    report: &SkillStatusReport,
    raw_name: &str,
) -> Result<String, String> {
    if !report.enabled {
        return Err("skills@1 is disabled".to_string());
    }
    let trimmed = raw_name.trim();
    if trimmed.is_empty() {
        return Err("usage: /skill <name> [prompt]".to_string());
    }

    if let Some((scope_raw, name_raw)) = trimmed.split_once(':') {
        let Some(scope) = SkillScope::parse_scope(scope_raw) else {
            return Err(format!(
                "unknown skill scope `{scope_raw}` in `{trimmed}` (expected extra|builtin|user|project)"
            ));
        };
        let target_id = scope.qualified_id(name_raw.trim());
        let Some(entry) = report.skills.iter().find(|s| s.skill_id == target_id) else {
            return Err(format!(
                "skill `{target_id}` not found (run `/skills` to list available skills)"
            ));
        };
        if !entry.trusted {
            return Err(format!(
                "project skill `{target_id}` is untrusted; run `/skills trust` first"
            ));
        }
        return Ok(entry.skill_id.clone());
    }

    // Unqualified `<name>`: high-trust-wins among trusted entries.
    if let Some(winner) = report
        .skills
        .iter()
        .filter(|s| s.trusted && s.name == trimmed)
        .max_by_key(|s| s.scope.trust_rank())
    {
        return Ok(winner.skill_id.clone());
    }

    let proj_id = SkillScope::Project.qualified_id(trimmed);
    if report
        .skills
        .iter()
        .any(|s| s.skill_id == proj_id && !s.trusted)
    {
        return Err(format!(
            "project skill `{proj_id}` is untrusted; run `/skills trust` first"
        ));
    }

    Err(format!(
        "skill `{trimmed}` not found (run `/skills` to list available skills)"
    ))
}

/// Build the deterministic user turn prompt for `/skill <name> [prompt]` so the agent invokes
/// `skill(action="load", name="<skill_id>")` through the governed `tools@1` pipeline.
pub fn build_explicit_skill_prompt(skill_id: &str, prompt: &str) -> String {
    let trimmed = prompt.trim();
    if trimmed.is_empty() {
        format!(
            "Load the skill `{skill_id}` by calling `skill(action=\"load\", name=\"{skill_id}\")` and summarize its instructions and how you can apply it here."
        )
    } else {
        format!(
            "Load and follow the skill `{skill_id}` by calling `skill(action=\"load\", name=\"{skill_id}\")` before acting, then complete this request:\n\n{trimmed}"
        )
    }
}

/// Execute a `/skills [status|reload|trust|revoke|search <query>]` control-plane action over
/// [`SkillsContractClient`] (L1 RBAC-governed) and return rendered output or a user-facing error.
pub async fn run_skills_slash_action(
    client: &SkillsContractClient,
    opts: CallOptions,
    action: Option<&str>,
) -> Result<String, String> {
    let raw = action.map(str::trim).unwrap_or("");
    let (sub, arg) = match raw.find(char::is_whitespace) {
        Some(idx) => (raw[..idx].to_ascii_lowercase(), raw[idx..].trim()),
        None => (raw.to_ascii_lowercase(), ""),
    };
    match sub.as_str() {
        "" | "status" => client
            .clone()
            .with_options(opts)
            .status()
            .await
            .map(|rep| format_skills_status(&rep))
            .map_err(|err| format!("skills@1::status failed: {err}")),
        "reload" => client
            .clone()
            .with_options(opts)
            .reload()
            .await
            .map(|rep| format_skills_status(&rep))
            .map_err(|err| format!("skills@1::reload failed: {err}")),
        "trust" => client
            .clone()
            .with_options(opts)
            .trust_project()
            .await
            .map(|out| out.message)
            .map_err(|err| format!("skills@1::trust_project failed: {err}")),
        "revoke" => client
            .clone()
            .with_options(opts)
            .revoke_project()
            .await
            .map(|out| out.message)
            .map_err(|err| format!("skills@1::revoke_project failed: {err}")),
        "search" => {
            if arg.is_empty() {
                return Err("usage: /skills search <query>".to_string());
            }
            client
                .clone()
                .with_options(opts)
                .search(SkillSearchRequest {
                    query: arg.to_string(),
                    limit: Some(16),
                })
                .await
                .map(|resp| format_skills_search(arg, &resp))
                .map_err(|err| format!("skills@1::search failed: {err}"))
        }
        other => Err(format!(
            "usage: /skills [status|reload|trust|revoke|search <query>] (got `{other}`)"
        )),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use elfin_ir::{SkillCatalogEntry, SkillStatusEntry};

    fn sample_report() -> SkillStatusReport {
        SkillStatusReport {
            enabled: true,
            generation: 3,
            project_root: Some("/work/repo".to_string()),
            project_sha256: Some("abcdef0123456789".to_string()),
            project_trusted: false,
            skills: vec![
                SkillStatusEntry {
                    skill_id: "user:deploy".to_string(),
                    name: "deploy".to_string(),
                    scope: SkillScope::User,
                    description: "User deploy runbook".to_string(),
                    trusted: true,
                    shadowed_by: None,
                    content_sha256: "1111222233334444".to_string(),
                    resource_count: 2,
                    source_dir: "/home/.elfin/skills/deploy".to_string(),
                },
                SkillStatusEntry {
                    skill_id: "project:deploy".to_string(),
                    name: "deploy".to_string(),
                    scope: SkillScope::Project,
                    description: "Repo deploy override".to_string(),
                    trusted: false,
                    shadowed_by: Some(SkillScope::User),
                    content_sha256: "5555666677778888".to_string(),
                    resource_count: 1,
                    source_dir: "/work/repo/.elfin/skills/deploy".to_string(),
                },
                SkillStatusEntry {
                    skill_id: "project:repo-only".to_string(),
                    name: "repo-only".to_string(),
                    scope: SkillScope::Project,
                    description: "Repo only skill".to_string(),
                    trusted: false,
                    shadowed_by: None,
                    content_sha256: "9999aaaabbbbcccc".to_string(),
                    resource_count: 0,
                    source_dir: "/work/repo/.elfin/skills/repo-only".to_string(),
                },
            ],
            warnings: vec!["sample warning".to_string()],
        }
    }

    #[test]
    fn resolve_explicit_skill_enforces_high_trust_wins_and_untrusted_gate() {
        let rep = sample_report();
        assert_eq!(
            resolve_explicit_skill_target(&rep, "deploy").unwrap(),
            "user:deploy"
        );
        assert_eq!(
            resolve_explicit_skill_target(&rep, "user:deploy").unwrap(),
            "user:deploy"
        );
        let err_untrusted = resolve_explicit_skill_target(&rep, "repo-only").unwrap_err();
        assert!(err_untrusted.contains("/skills trust"));
        let err_proj = resolve_explicit_skill_target(&rep, "project:deploy").unwrap_err();
        assert!(err_proj.contains("/skills trust"));
        let err_missing = resolve_explicit_skill_target(&rep, "missing").unwrap_err();
        assert!(err_missing.contains("not found"));
    }

    #[test]
    fn format_status_and_search_render_badges_and_warnings() {
        let rep = sample_report();
        let out = format_skills_status(&rep);
        assert!(out.contains("skills: enabled (gen=3, active=1, total=3, untrusted_project=2)"));
        assert!(out.contains("untrusted — run `/skills trust`"));
        assert!(out.contains("user:deploy"));
        assert!(out.contains("[untrusted, shadowed by user]"));
        assert!(out.contains("warning: sample warning"));

        let search_out = format_skills_search(
            "deploy",
            &SkillSearchResponse {
                query: "deploy".to_string(),
                total_available: 1,
                hits: vec![SkillCatalogEntry {
                    skill_id: "user:deploy".to_string(),
                    name: "deploy".to_string(),
                    scope: SkillScope::User,
                    description: "User deploy runbook".to_string(),
                    tags: vec![],
                    content_sha256: "1111222233334444".to_string(),
                    resource_count: 2,
                }],
            },
        );
        assert!(search_out.contains("skills search `deploy` (1 hit(s) / 1 available):"));
        assert!(search_out.contains("user:deploy"));
    }
}
