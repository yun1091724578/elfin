//! Bounded human-readable approval prompt previews for write, patch, delete, and shell tools.

use crate::markdown::sanitize_terminal_text;

pub fn format_approval_preview(tool_name: &str, args: &serde_json::Value) -> Option<String> {
    fn preview_line(prefix: &str, line: &str) -> String {
        let clean = sanitize_terminal_text(line);
        if clean.chars().count() <= 120 {
            format!("    {prefix} {clean}")
        } else {
            let head: String = clean.chars().take(117).collect();
            format!("    {prefix} {head}...")
        }
    }

    let mut out = Vec::new();
    match tool_name {
        "edit_file" => {
            if let Some(path) = args.get("path").and_then(|v| v.as_str()) {
                out.push(format!("  [diff] {}", sanitize_terminal_text(path)));
            }
            if let Some(edits) = args.get("edits").and_then(|v| v.as_array()) {
                for edit in edits.iter().take(3) {
                    if let Some(old) = edit.get("old_text").and_then(|v| v.as_str()) {
                        for line in old.lines().take(4) {
                            out.push(preview_line("-", line));
                        }
                    }
                    if let Some(new_t) = edit.get("new_text").and_then(|v| v.as_str()) {
                        for line in new_t.lines().take(4) {
                            out.push(preview_line("+", line));
                        }
                    }
                }
            } else {
                if let Some(old) = args.get("old_text").and_then(|v| v.as_str()) {
                    for line in old.lines().take(6) {
                        out.push(preview_line("-", line));
                    }
                }
                if let Some(new_t) = args.get("new_text").and_then(|v| v.as_str()) {
                    for line in new_t.lines().take(6) {
                        out.push(preview_line("+", line));
                    }
                }
            }
        }
        "write_file" => {
            if let Some(path) = args.get("path").and_then(|v| v.as_str()) {
                out.push(format!("  [write] {}", sanitize_terminal_text(path)));
            }
            if let Some(content) = args.get("content").and_then(|v| v.as_str()) {
                let total = content.lines().count();
                for line in content.lines().take(10) {
                    out.push(preview_line("+", line));
                }
                if total > 10 {
                    out.push(format!("    ... (+{} more lines)", total - 10));
                }
            }
        }
        "delete_file" => {
            if let Some(path) = args.get("path").and_then(|v| v.as_str()) {
                out.push(format!("  [delete] - {}", sanitize_terminal_text(path)));
            }
        }
        "apply_patch" => {
            if let Ok(body) = elfin_ir::select_apply_patch_body(
                args.get("patch").and_then(|v| v.as_str()),
                args.get("input").and_then(|v| v.as_str()),
            ) {
                let lines: Vec<&str> = body.lines().collect();
                let mut shown = 0usize;
                for line in &lines {
                    let is_header = line.starts_with("*** Add File:")
                        || line.starts_with("*** Update File:")
                        || line.starts_with("*** Delete File:")
                        || line.starts_with("*** Move to:");
                    if is_header || shown < 10 {
                        let prefix = if is_header { "patch" } else { " " };
                        out.push(preview_line(prefix, line));
                        shown += 1;
                    }
                    if shown >= 14 {
                        break;
                    }
                }
                if lines.len() > shown {
                    out.push(format!("    ... (+{} more lines)", lines.len() - shown));
                }
            }
        }
        "shell" => {
            if let Some(hash) = args.get("compare_commit") {
                out.push(format!(
                    "  [runs twice] disposable Git checkout {} then live workspace",
                    sanitize_terminal_text(&hash.to_string())
                ));
            }
            if let Some(cmd) = args.get("command").and_then(|v| v.as_str()) {
                if let Some(argv) = args.get("argv") {
                    out.push(format!(
                        "  [direct] {} {}",
                        sanitize_terminal_text(&serde_json::json!(cmd).to_string()),
                        sanitize_terminal_text(&argv.to_string())
                    ));
                } else {
                    out.push(preview_line("$", cmd));
                }
            }
        }
        _ => {}
    }
    (!out.is_empty()).then(|| out.join("\n"))
}

#[cfg(test)]
mod tests {
    use super::format_approval_preview;
    use serde_json::json;

    #[test]
    fn format_approval_preview_renders_bounded_diff_write_delete_and_shell() {
        let edit_preview = format_approval_preview(
            "edit_file",
            &json!({ "path": "src/lib.rs", "old_text": "before", "new_text": "after" }),
        )
        .expect("edit preview");
        assert!(edit_preview.contains("[diff] src/lib.rs"), "{edit_preview}");
        assert!(edit_preview.contains("- before"), "{edit_preview}");
        assert!(edit_preview.contains("+ after"), "{edit_preview}");

        let write_preview = format_approval_preview(
            "write_file",
            &json!({ "path": "a.txt", "content": "l1\nl2" }),
        )
        .expect("write preview");
        assert!(write_preview.contains("[write] a.txt"), "{write_preview}");
        assert!(write_preview.contains("+ l1"), "{write_preview}");

        let del_preview = format_approval_preview("delete_file", &json!({ "path": "tmp.txt" }))
            .expect("delete preview");
        assert!(del_preview.contains("[delete] - tmp.txt"), "{del_preview}");

        let sh_preview = format_approval_preview("shell", &json!({ "command": "cargo test" }))
            .expect("shell preview");
        assert!(sh_preview.contains("$ cargo test"), "{sh_preview}");
        let compare = format_approval_preview(
            "shell",
            &json!({
                 "command":"python","argv":["-"],"compare_commit":"a".repeat(40)
            }),
        )
        .unwrap();
        assert!(
            compare.contains("runs twice")
                && compare.contains("live workspace")
                && compare.contains("[direct]")
        );

        let patch_preview = format_approval_preview(
            "apply_patch",
            &json!({ "patch": "*** Begin Patch\n*** Update File: src/main.rs\n@@\n-old\n+new\n*** End Patch" }),
        )
        .expect("apply_patch preview");
        assert!(
            patch_preview.contains("patch *** Update File: src/main.rs"),
            "{patch_preview}"
        );
    }
}
