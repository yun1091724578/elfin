/// Maximum output bytes attached to the next prompt from a `!cmd` local quick shell run (32 KiB).
pub(crate) const MAX_LOCAL_SHELL_ATTACH_BYTES: usize = 32 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalShellAttachment {
    pub(crate) text: String,
    pub(crate) secrets_redacted: bool,
    pub(crate) truncated: bool,
}

fn floor_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i > 0 && !s.is_char_boundary(i) {
        i -= 1;
    }
    i
}

fn ceil_char_boundary(s: &str, idx: usize) -> usize {
    let mut i = idx.min(s.len());
    while i < s.len() && !s.is_char_boundary(i) {
        i += 1;
    }
    i
}

fn cap_head_tail_utf8(text: &str, max_bytes: usize) -> (String, bool) {
    if text.len() <= max_bytes {
        return (text.to_string(), false);
    }
    if max_bytes < 64 {
        let end = floor_char_boundary(text, max_bytes);
        return (text[..end].to_string(), true);
    }
    let marker_reserve = 64usize;
    let budget = max_bytes.saturating_sub(marker_reserve);
    let head_budget = budget / 2;
    let tail_budget = budget - head_budget;
    let head_end = floor_char_boundary(text, head_budget);
    let tail_start = ceil_char_boundary(text, text.len().saturating_sub(tail_budget));
    let omitted = tail_start.saturating_sub(head_end);
    (
        format!(
            "{}\n... [truncated {omitted} bytes] ...\n{}",
            &text[..head_end],
            &text[tail_start..]
        ),
        true,
    )
}

/// Redact secrets from both `cmd` and `output` and cap attached output bytes before injecting
/// local `!cmd` shell context into the next LLM turn.
pub(crate) fn format_local_shell_attachment(
    cmd: &str,
    output: &str,
    max_output_bytes: usize,
) -> LocalShellAttachment {
    let redacted_cmd = elfin_ir::redact_secrets_in_text(cmd);
    let redacted_output = elfin_ir::redact_secrets_in_text(output);
    let secrets_redacted = redacted_cmd != cmd || redacted_output != output;
    let (capped_output, truncated) = cap_head_tail_utf8(&redacted_output, max_output_bytes);
    LocalShellAttachment {
        text: format!("$ {redacted_cmd}\n{capped_output}"),
        secrets_redacted,
        truncated,
    }
}
