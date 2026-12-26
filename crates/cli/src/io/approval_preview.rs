//! Bounded human-readable approval prompt previews for write, patch, delete, and shell tools.

use crate::markdown::sanitize_terminal_text;

use crate::editor::clamp_banner_line;
use serde_json::Value;

#[derive(Default)]
pub(super) struct ApprovalPreviewMeta {
    raw_stdin_bytes: Option<usize>,
    raw_stdin_lines: Option<usize>,
}
impl ApprovalPreviewMeta {
    pub(super) fn from_raw(tool: &str, args: &Value) -> Self {
        if tool == "shell" {
            if let Some(stdin) = args.get("stdin").and_then(Value::as_str) {
                return Self {
                    raw_stdin_bytes: Some(stdin.len()),
                    raw_stdin_lines: Some(stdin.lines().count().max(1)),
                };
            }
        }
        Self::default()
    }
}
fn bounded(s: &str, width: usize) -> String {
    let clean = crate::tool_display::sanitize_line(&elfin_ir::redact_secrets_in_text(s));
    clamp_banner_line(&elfin_ir::redact_secrets_in_text(&clean), width)
}
fn preview_line(prefix: &str, line: &str) -> String {
    format!("    {prefix} {}", bounded(line, 100))
}
fn preview_lines(out: &mut Vec<String>, text: &str, first: &str, limit: usize) {
    let text = elfin_ir::redact_secrets_in_text(text);
    for (i, line) in text.lines().take(limit).enumerate() {
        out.push(preview_line(if i == 0 { first } else { "|" }, line));
    }
    let more = text.lines().count().saturating_sub(limit);
    if more > 0 {
        out.push(format!("    ... (+{more} more lines)"));
    }
}
pub fn format_approval_preview(tool_name: &str, args: &Value) -> Option<String> {
    format_approval_preview_with_meta(tool_name, args, ApprovalPreviewMeta::default())
}
pub(super) fn format_approval_preview_with_meta(
    tool_name: &str,
    args: &Value,
    meta: ApprovalPreviewMeta,
) -> Option<String> {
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
        "shell" | "proc_start" => {
            let shell = tool_name == "shell";
            if let Some(hash) = args.get("compare_commit").filter(|v| shell && !v.is_null()) {
                out.push(format!(
                    "  [runs twice] disposable Git checkout {} then live workspace",
                    bounded(&hash.to_string(), 100)
                ));
            }
            let command = args
                .get("command")
                .and_then(Value::as_str)
                .filter(|s| !s.trim().is_empty());
            if let Some(argv) = args.get("argv").filter(|v| !v.is_null()) {
                let argv = argv.as_array()?;
                if !argv.iter().all(Value::is_string) {
                    return None;
                }
                let (exe, params) = match command {
                    Some(cmd) => (cmd, argv.as_slice()),
                    None => (
                        argv.first()?.as_str().filter(|s| !s.trim().is_empty())?,
                        &argv[1..],
                    ),
                };
                let exe = serde_json::to_string(exe).ok()?;
                let params = serde_json::to_string(params).ok()?;
                out.push(format!(
                    "  [direct] {} {}",
                    bounded(&exe, 240),
                    bounded(&params, 240)
                ));
            } else {
                preview_lines(&mut out, command?, "$", 8);
            }
            if let Some(env) = args.get("env").and_then(Value::as_object) {
                let mut fields: Vec<_> = env.iter().collect();
                fields.sort_by_key(|(k, _)| *k);
                for (k, v) in fields.into_iter().take(6) {
                    let value = if super::review::sensitive_key(k) {
                        "[redacted]".to_owned()
                    } else {
                        bounded(v.as_str().unwrap_or_default(), 48)
                    };
                    out.push(format!("  [env] {}={value}", bounded(k, 100)));
                }
                if env.len() > 6 {
                    out.push(format!("    (+{} more)", env.len() - 6));
                }
            }
            if shell {
                if let Some(stdin) = args.get("stdin").and_then(Value::as_str) {
                    let bytes = meta.raw_stdin_bytes.unwrap_or(stdin.len());
                    let lines = meta
                        .raw_stdin_lines
                        .unwrap_or_else(|| stdin.lines().count().max(1));
                    out.push(format!("  [stdin] ({bytes}B, {lines} line(s))"));
                    preview_lines(&mut out, stdin, "|", 10);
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

    #[test]
    fn direct_and_shell_protocols_preserve_executable_and_raw_counts() {
        let args = json!({"argv":["node","中 文"],"command":" ","cwd":"here","env":{"z":"ok","API-KEY":"hidden"},"compare_commit":"abc","stdin":"short"});
        let meta = super::ApprovalPreviewMeta::from_raw("shell", &json!({"stdin":"中文\nabc"}));
        let preview = super::format_approval_preview_with_meta("shell", &args, meta).unwrap();
        assert!(
            preview.contains(r#"[direct] "node" ["中 文"]"#)
                && preview.contains("10B, 2 line(s)")
                && preview.contains("API-KEY=[redacted]")
        );
        assert!(!preview.contains("hidden") && !preview.contains("[cwd]"));
        let proc = format_approval_preview("proc_start", &args).unwrap();
        assert!(!proc.contains("stdin") && !proc.contains("runs twice"));
        assert!(format_approval_preview("shell", &json!({"env":{"A":"B"},"stdin":"x"})).is_none());
        let lines=format_approval_preview("shell",&json!({"command":"中".repeat(80)+"\n1\n2\n3\n4\n5\n6\n7\n8","stdin":"line\n".repeat(12)})).unwrap();
        assert!(lines.contains("+1 more lines") && lines.contains("+2 more lines"));
        assert!(crate::editor::display_width(lines.lines().next().unwrap()) <= 106);
    }

    #[test]
    fn env_and_stdin_redaction_use_raw_lengths_and_bounded_output() {
        let raw = json!({"command":"run","stdin":"Authorization: Bearer abcdefghijklmnopqrstuvwxyz\n中文","env":{"COOKIE":"do-not-print","A":"1","C":"3","B":"2","D":"4","E":"5","F":"6"}});
        let meta = super::ApprovalPreviewMeta::from_raw("shell", &raw);
        let args = crate::io::redact_args_for_display(&raw);
        let preview = super::format_approval_preview_with_meta("shell", &args, meta).unwrap();
        assert!(preview.contains(&format!(
            "{}B, 2 line(s)",
            raw["stdin"].as_str().unwrap().len()
        )));
        assert!(
            !preview.contains("abcdefghijklmnopqrstuvwxyz") && !preview.contains("do-not-print"),
            "{preview}"
        );
        assert!(preview.contains("(+1 more)") && preview.find("A=1") < preview.find("B=2"));
        assert_eq!(preview.matches("[env]").count(), 6);
    }
}
