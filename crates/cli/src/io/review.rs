use crate::markdown::sanitize_terminal_text;
use elfin_contracts::approval_cancelled_error;
use elfin_ir::ApprovalRequest;
use serde_json::Value;

/// A local display copy only. The dispatcher and token issuer retain the original arguments.
pub(super) fn display_args(input: &Value) -> Value {
    match input {
        Value::Object(fields) => Value::Object(
            fields
                .iter()
                .map(|(key, value)| {
                    let name = key.to_ascii_lowercase().replace('-', "_");
                    let protected = [
                        "authorization",
                        "cookie",
                        "password",
                        "passwd",
                        "token",
                        "api_key",
                        "apikey",
                        "secret",
                        "private_key",
                    ]
                    .iter()
                    .any(|pattern| name.contains(pattern));
                    (
                        key.clone(),
                        if protected {
                            Value::String("[redacted]".into())
                        } else {
                            display_args(value)
                        },
                    )
                })
                .collect(),
        ),
        Value::Array(values) => Value::Array(values.iter().map(display_args).collect()),
        Value::String(s) => Value::String(elfin_ir::redact_secrets_in_text(s)),
        other => other.clone(),
    }
}

pub(super) fn clean(s: &str) -> String {
    sanitize_terminal_text(&elfin_ir::redact_secrets_in_text(s)).replace(['\n', '\r'], " ")
}

pub(super) fn heading(req: &ApprovalRequest, workspace: Option<&str>) -> String {
    let source = clean(req.annotations.source.as_deref().unwrap_or("unknown"));
    let call = clean(&req.tool_call_id);
    let run = clean(&req.run_id);
    let cwd = clean(
        req.arguments
            .get("cwd")
            .and_then(Value::as_str)
            .unwrap_or("."),
    );
    let root = workspace.map(clean).unwrap_or_else(|| "host".into());
    let mut hazards = Vec::new();
    if req.annotations.destructive {
        hazards.push("destructive");
    }
    if req.annotations.open_world {
        hazards.push("external");
    }
    if req.sandbox_escalation.is_some() {
        hazards.push("sandbox retry");
    }
    format!("\n  [review] run={run} turn={} call={call} source={source} {}\n  [workspace] {root}  [cwd] {cwd}",req.turn,hazards.join(", "))
}

pub(super) fn cancel_turn() -> corin::core::ErrorPayload {
    approval_cancelled_error("user cancelled this run during approval")
        .with_code(elfin_contracts::APPROVAL_TURN_CANCELLED)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn review_masking_is_recursive_without_changing_dispatch() {
        let input = serde_json::json!({"headers":{"Authorization":"hidden"},"nested":[{"api-key":"private"}],"path":"src/lib.rs"});
        let display = display_args(&input);
        assert_eq!(display["path"], "src/lib.rs");
        assert!(!display.to_string().contains("hidden"));
        assert!(!display.to_string().contains("private"));
        assert_eq!(input["headers"]["Authorization"], "hidden");
    }
}
