//! Cache-stable workspace system prompt construction for `elfin-cli`.
//!
//! Assembles the `<environment>`, `<rules>`, and deduplicated single-file `<project_context>`
//! (`AGENTS.override.md > AGENTS.md > CLAUDE.md`) sections without embedding volatile Git HEAD
//! hashes or Windows `\\?\` verbatim prefixes so provider KV-cache prefix hits remain stable.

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
    push_unique(
        "Inspect relevant files with search_files, read_file, or list_dir before answering or editing; never guess file contents.",
    );
    push_unique(
        "Prefer dedicated file/search tools over shell for listing, searching, and reading files.",
    );
    push_unique(
        "Use workspace-relative paths for all tool calls and cite file paths clearly in responses.",
    );
    if !tool_hints.is_empty() {
        for hint in tool_hints {
            push_unique(hint);
        }
    } else if !read_only {
        push_unique(
            "Choose the right edit tool: use edit_file (batching multiple changes to one file in edits[]) for targeted edits, apply_patch for atomic multi-file changes, and write_file for creating or replacing a whole file.",
        );
    }
    if !read_only {
        push_unique(
            "Keep edits minimal and scoped to the user's request without touching unrelated code.",
        );
        if enable_shell {
            push_unique(
                "After making code changes, run the narrowest relevant check or test to verify your edits before concluding.",
            );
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

    // Load at most ONE project instruction file per workspace root in strict priority order
    // (`AGENTS.override.md > AGENTS.md > CLAUDE.md`) to avoid duplicating mirrored instructions.
    for name in ["AGENTS.override.md", "AGENTS.md", "CLAUDE.md"] {
        if let Some(doc) = read_bounded_instruction_file(&root.join(name), 4096) {
            prompt.push_str(&format!(
                "\n\n<project_context>\n<project_instructions path=\"{name}\">\n{doc}\n</project_instructions>\n</project_context>"
            ));
            break;
        }
    }
    prompt
}

fn read_bounded_instruction_file(path: &std::path::Path, max_bytes: usize) -> Option<String> {
    let raw = std::fs::read_to_string(path).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if trimmed.len() <= max_bytes {
        return Some(trimmed.to_string());
    }
    let mut end = max_bytes;
    while end > 0 && !trimmed.is_char_boundary(end) {
        end -= 1;
    }
    Some(format!("{}\n[truncated]", &trimmed[..end]))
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
