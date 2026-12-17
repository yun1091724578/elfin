//! Freeze what was evaluated, independently of agent output and optional traces.
use super::types::RunInputs;
use super::types::{SweEvalConfig, SweEvalReport, SweTaskSpec};
use corin_process::sha256_file_hex;
use std::{collections::BTreeMap, path::Path};

fn tag(data: &str) -> String {
    format!(
        "fnv64-{:016x}",
        elfin_ir::ToolExecutionScope::fingerprint(data)
    )
}

pub(super) fn capture(cfg: &SweEvalConfig, binary_sha256: String) -> RunInputs {
    // Only identities are retained. URLs and custom guidance can be sensitive.
    RunInputs {
        concurrency: cfg.concurrency.max(1),
        full_manifest: cfg.full_manifest,
        strategy_id: tag(&serde_json::json!(cfg.strategy).to_string()),
        environment_id: tag(&serde_json::json!([cfg.prod_stack, cfg.base_url]).to_string()),
        verifier_id: tag(concat!(
            include_str!("verify.rs"),
            include_str!("junit.py"),
            include_str!("observation.rs")
        )),
        binary_sha256,
    }
}

/// Called on the cache-preparation blocking thread. Include resolved distribution
/// names/versions as well as the declared installation recipe.
pub(super) fn task_inputs(spec: &SweTaskSpec, root: &Path, env: &Path) -> Result<String, String> {
    let task = root.join(spec.task_id);
    let digest = |file: &str| sha256_file_hex(&task.join(file)).map_err(|e| format!("{file}: {e}"));
    let mut parts = vec![
        format!("{spec:?}"),
        digest("instruction.md")?,
        digest("tests/test.patch")?,
    ];
    if spec.language == "python" {
        parts.push(digest("tests/config.json")?);
        let lib = env.join(if cfg!(windows) { "Lib" } else { "lib" });
        let mut sites = vec![lib.join("site-packages")];
        if !cfg!(windows) {
            for item in std::fs::read_dir(lib).map_err(|e| e.to_string())? {
                sites.push(
                    item.map_err(|e| e.to_string())?
                        .path()
                        .join("site-packages"),
                );
            }
        }
        let mut packages = Vec::new();
        for site in sites.into_iter().filter(|s| s.is_dir()) {
            for path in std::fs::read_dir(site).map_err(|e| e.to_string())? {
                let file = path
                    .map_err(|e| e.to_string())?
                    .file_name()
                    .to_string_lossy()
                    .into_owned();
                if file.ends_with(".dist-info") {
                    packages.push(file);
                }
            }
        }
        if packages.is_empty() {
            return Err("no environment distribution metadata".into());
        }
        packages.sort();
        parts.extend(packages);
    }
    Ok(tag(&serde_json::json!(parts).to_string()))
}

/// Binary and agent revision may differ by design. Every other input, including
/// actual collected test identities (not just their counts), must match.
pub fn comparable(a: &SweEvalReport, b: &SweEvalReport) -> Result<(), String> {
    let (Some(x), Some(y)) = (&a.inputs, &b.inputs) else {
        return Err("missing evaluation provenance".into());
    };
    if x.concurrency != y.concurrency
        || x.full_manifest != y.full_manifest
        || x.strategy_id != y.strategy_id
        || x.environment_id != y.environment_id
        || x.verifier_id != y.verifier_id
        || a.agent != b.agent
        || a.model != b.model
        || a.reasoning_effort != b.reasoning_effort
        || a.patch_source != b.patch_source
        || a.host_os != b.host_os
        || a.approval_mode != b.approval_mode
        || a.max_turns != b.max_turns
        || a.max_tool_calls != b.max_tool_calls
        || a.max_wall_time_ms != b.max_wall_time_ms
    {
        return Err("incomparable SWE evaluator configuration or budget".into());
    }
    let scopes = |r: &SweEvalReport| -> Result<BTreeMap<String, _>, String> {
        let inputs = r.inputs.as_ref().ok_or("missing run inputs")?;
        if inputs.concurrency == 0
            || inputs.strategy_id.is_empty()
            || inputs.environment_id.is_empty()
            || inputs.verifier_id.is_empty()
            || inputs.binary_sha256.len() != 64
            || !inputs.binary_sha256.bytes().all(|b| b.is_ascii_hexdigit())
            || r.tasks.is_empty()
            || r.tasks.len() != r.tasks_total
        {
            return Err("incomplete evaluation inputs or cohort".into());
        }
        let mut scopes = BTreeMap::new();
        for t in &r.tasks {
            let Some(obs) = &t.attribution else {
                return Err(format!("{}: missing sample provenance", t.task_id));
            };
            if t.task_id.is_empty()
                || t.verification.is_empty()
                || t.verification == "unknown"
                || t.error.is_some()
                || obs.task_inputs.is_empty()
                || obs.f2p_selection.is_empty()
                || obs.p2p_selection.is_empty()
            {
                return Err(format!("{}: incomplete verification provenance", t.task_id));
            }
            let sample = (
                (t.split.clone(), t.language.clone()),
                obs.task_inputs.clone(),
                obs.f2p_selection.clone(),
                obs.p2p_selection.clone(),
                t.f2p_total,
                t.p2p_total,
                t.f2p_expected,
                t.p2p_expected,
                t.verification.clone(),
            );
            if scopes.insert(t.task_id.clone(), sample).is_some() {
                return Err("duplicate task in evaluation".into());
            }
        }
        Ok(scopes)
    };
    if scopes(a)? != scopes(b)? {
        return Err("different task inputs or test identities".into());
    }
    Ok(())
}
