//! Cache-stable workspace system prompt construction for `elfin-cli`.
//!
//! Assembles the `<environment>`, `<rules>`, and deduplicated single-file `<project_context>`
//! (`AGENTS.override.md > AGENTS.md > CLAUDE.md`) sections without embedding volatile Git HEAD
//! hashes or Windows `\\?\` verbatim prefixes so provider KV-cache prefix hits remain stable.

fn workspace_has_git(root: &std::path::Path) -> bool {
    root.ancestors().any(|dir| dir.join(".git").exists())
}

fn format_clean_workspace_path(path: &std::path::Path) -> String {
    let raw = path.to_string_lossy();
    let stripped = if let Some(rest) = raw.strip_prefix(r"\\?\UNC\") {
        format!(r"\\{rest}")
    } else if let Some(rest) = raw.strip_prefix(r"\\?\") {
        rest.to_string()
    } else {
        raw.into_owned()
    };
    stripped.replace('\\', "/")
}

pub fn build_dynamic_workspace_system_prompt(
    workspace: &str,
    enable_shell: bool,
    read_only: bool,
) -> String {
    build_dynamic_workspace_system_prompt_with_read_dirs(workspace, &[], enable_shell, read_only)
}

pub fn build_dynamic_workspace_system_prompt_with_read_dirs(
    workspace: &str,
    extra_read_dirs: &[String],
    enable_shell: bool,
    read_only: bool,
) -> String {
    build_dynamic_workspace_system_prompt_with_hints(
        workspace,
        extra_read_dirs,
        &[],
        enable_shell,
        read_only,
    )
}

pub fn build_dynamic_workspace_system_prompt_with_hints(
    workspace: &str,
    extra_read_dirs: &[String],
    tool_hints: &[String],
    enable_shell: bool,
    read_only: bool,
) -> String {
    let root =
        std::fs::canonicalize(workspace).unwrap_or_else(|_| std::path::PathBuf::from(workspace));
    let clean_ws = format_clean_workspace_path(&root);
    let clean_extras: Vec<String> = extra_read_dirs
        .iter()
        .filter_map(|d| {
            let trimmed = d.trim();
            if trimmed.is_empty() {
                return None;
            }
            let p = std::fs::canonicalize(trimmed)
                .unwrap_or_else(|_| std::path::PathBuf::from(trimmed));
            Some(format_clean_workspace_path(&p))
        })
        .collect();
    let os = std::env::consts::OS;
    let arch = std::env::consts::ARCH;
    let enable_shell = enable_shell && !read_only;
    let shell_note = if cfg!(windows) {
        if enable_shell {
            "cmd.exe (enabled)"
        } else {
            "disabled (use file/search tools)"
        }
    } else if enable_shell {
        "sh (enabled)"
    } else {
        "disabled (use file/search tools)"
    };
    let mode_note = if read_only { "read-only" } else { "read-write" };

    let mut rules: Vec<String> = Vec::new();
    let mut push_unique = |rule: &str| {
        let trimmed = rule.trim();
        if !trimmed.is_empty() && !rules.iter().any(|r| r == trimmed) {
            rules.push(trimmed.to_string());
        }
    };
    push_unique("Base claims about workspace contents on relevant observations.");
    push_unique(
        "Prefer dedicated file/search tools over shell for listing, searching, and reading files.",
    );
    push_unique(
        "Use workspace-relative paths for all tool calls and cite file paths clearly in responses.",
    );
    push_unique("Trace unfamiliar behavior through definitions, consumers and tests. Batch independent lookups and use search_files with max_per_file for widespread symbols.");
    if !tool_hints.is_empty() {
        for hint in tool_hints {
            push_unique(hint);
        }
    } else if !read_only {
        push_unique(
            "Choose the right edit tool: use edit_file (batching multiple changes to one file in edits[]) for targeted edits, apply_patch for preflighted multi-file changes, and write_file for creating or replacing a whole file.",
        );
    }
    if !read_only {
        push_unique(
            "Keep edits minimal and scoped to the user's request without touching unrelated code.",
        );
        if enable_shell {
            push_unique(
                "For one process use shell with argv and optional stdin. A shell command line reports only the shell exit code.",
            );
            push_unique("For behavior changes, derive the expected result from the request and existing callers. Where interpretations differ, try a small counterexample through the public interface before broad regression checks.");
            if workspace_has_git(&root) {
                push_unique(elfin_tools::GIT_CHECK_GUIDANCE);
            }
            push_unique("Recheck affected behavior after changes. State what was actually verified and what remains uncertain. If a commit was requested, confirm the final diff, branch, HEAD and outstanding changes.");
        }
    }
    push_unique("Be concise and factual; report blockers or verification failures directly.");

    let rules_block = rules
        .into_iter()
        .map(|r| format!("- {r}"))
        .collect::<Vec<_>>()
        .join("\n");

    let extra_env_line = if clean_extras.is_empty() {
        String::new()
    } else {
        format!("\nextra_read_dirs={}", clean_extras.join(", "))
    };

    let mut prompt = format!(
        "You are elfin, a concise, high-precision AI coding agent.\n\n\
         <environment>\n\
         os={os}/{arch}\n\
         shell={shell_note}\n\
         mode={mode_note}\n\
         workspace={clean_ws}{extra_env_line}\n\
         </environment>\n\n\
         <rules>\n\
         {rules_block}\n\
         </rules>"
    );

    if let Some((name, doc)) = elfin_tools::project_guidance(&root, 32 * 1024) {
        prompt.push_str(&format!(
            "\n\n<project_context>\n<project_instructions path=\"{name}\">\n{doc}\n</project_instructions>\n</project_context>"
        ));
    }
    prompt
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dynamic_workspace_system_prompt_is_structured_cache_stable_and_deduplicates_instructions() {
        let dir = std::env::temp_dir().join(format!("elfin_cli_dyn_prompt_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(dir.join(".git")).expect("create .git");
        std::fs::write(dir.join(".git/HEAD"), "ref: refs/heads/feat/batch4\n").expect("write HEAD");
        std::fs::write(dir.join("AGENTS.md"), "Always run xtask test.").expect("write AGENTS");
        std::fs::write(dir.join("CLAUDE.md"), "Keep edits minimal.").expect("write CLAUDE");

        let prompt = build_dynamic_workspace_system_prompt(&dir.to_string_lossy(), true, false);
        assert!(prompt.contains("<environment>"), "{prompt}");
        assert!(prompt.contains("mode=read-write"), "{prompt}");
        assert!(prompt.contains("<rules>"), "{prompt}");
        assert!(prompt.contains("apply_patch"), "{prompt}");
        // Prefix cache stability: never embed volatile Git HEAD or Windows `\\?\` verbatim prefix.
        assert!(!prompt.contains("Git HEAD"), "{prompt}");
        assert!(!prompt.contains(r"\\?\"), "{prompt}");
        assert!(
            prompt.contains("baseline_commit"),
            "Git workspace should include GIT_CHECK_GUIDANCE: {prompt}"
        );

        let non_git_dir =
            std::env::temp_dir().join(format!("elfin_cli_nongit_prompt_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&non_git_dir);
        std::fs::create_dir_all(&non_git_dir).expect("create non-git dir");
        let non_git_prompt =
            build_dynamic_workspace_system_prompt(&non_git_dir.to_string_lossy(), true, false);
        assert!(
            !non_git_prompt.contains("baseline_commit"),
            "non-Git workspace should omit GIT_CHECK_GUIDANCE: {non_git_prompt}"
        );
        let _ = std::fs::remove_dir_all(&non_git_dir);
        // Priority deduplication: AGENTS.md shadows CLAUDE.md (never inject both).
        assert!(
            prompt.contains("<project_instructions path=\"AGENTS.md\">\nAlways run xtask test."),
            "{prompt}"
        );
        assert!(!prompt.contains("CLAUDE.md"), "{prompt}");

        // AGENTS.override.md shadows AGENTS.md.
        std::fs::write(dir.join("AGENTS.override.md"), "Local override rule.")
            .expect("write override");
        let overridden = build_dynamic_workspace_system_prompt(&dir.to_string_lossy(), false, true);
        assert!(overridden.contains("mode=read-only"), "{overridden}");
        assert!(
            overridden.contains(
                "<project_instructions path=\"AGENTS.override.md\">\nLocal override rule."
            ),
            "{overridden}"
        );
        assert!(!overridden.contains("AGENTS.md"), "{overridden}");

        // Dynamic tool hints aggregate and deduplicate cleanly into `<rules>`.
        let hints = vec![
            "Use custom_lint before committing.".to_string(),
            "Use custom_lint before committing.".to_string(),
            "Use apply_patch for multi-file edits.".to_string(),
        ];
        let with_hints = build_dynamic_workspace_system_prompt_with_hints(
            &dir.to_string_lossy(),
            &[],
            &hints,
            true,
            false,
        );
        assert_eq!(
            with_hints
                .matches("Use custom_lint before committing.")
                .count(),
            1,
            "{with_hints}"
        );
        assert!(
            with_hints.contains("- Use apply_patch for multi-file edits."),
            "{with_hints}"
        );

        let _ = std::fs::remove_dir_all(&dir);
    }
}
