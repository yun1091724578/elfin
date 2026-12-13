//! Bounded NDJSON JSON-RPC 2.0 wire helpers for stdio MCP servers.

use crate::error::{ToolsError, ToolsResult};
use corin_process::{read_bounded_line, BoundedLine};
use serde_json::{json, Value};

pub(crate) fn send_jsonrpc_line<W: std::io::Write>(
    stdin: &mut W,
    msg: &Value,
    server_name: &str,
) -> ToolsResult<()> {
    let encoded = serde_json::to_string(msg).map_err(|e| {
        ToolsError::Protocol(format!(
            "failed to encode JSON-RPC message for MCP `{server_name}`: {e}"
        ))
    })?;
    stdin
        .write_all(encoded.as_bytes())
        .and_then(|_| stdin.write_all(b"\n"))
        .and_then(|_| stdin.flush())
        .map_err(|e| {
            ToolsError::Io(format!(
                "failed to write to MCP server `{server_name}` stdin: {e}"
            ))
        })
}

#[derive(Debug, PartialEq)]
pub(crate) enum JsonRpcReply {
    Result(Value),
    RpcError { code: i64, message: String },
}

pub(crate) fn read_jsonrpc_response<R: std::io::BufRead, W: std::io::Write>(
    stdout: &mut R,
    stdin: &mut W,
    expected_id: u64,
    max_frame_bytes: usize,
    server_name: &str,
) -> ToolsResult<JsonRpcReply> {
    loop {
        let line_bytes = match read_bounded_line(stdout, max_frame_bytes).map_err(|e| {
            ToolsError::Io(format!(
                "failed reading from MCP server `{server_name}` stdout: {e}"
            ))
        })? {
            BoundedLine::Line(bytes) => bytes,
            BoundedLine::TruncatedEof(_) | BoundedLine::Eof => {
                return Err(ToolsError::Io(format!(
                    "MCP server `{server_name}` closed stdout before responding to id={expected_id}"
                )));
            }
            BoundedLine::TooLong(limit) => {
                return Err(ToolsError::Protocol(format!(
                    "MCP server `{server_name}` exceeded max_frame_bytes ({limit})"
                )));
            }
        };
        let text = String::from_utf8(line_bytes).map_err(|e| {
            ToolsError::Protocol(format!(
                "MCP server `{server_name}` emitted non-UTF-8 JSON-RPC frame: {e}"
            ))
        })?;
        let trimmed = text.trim();
        if trimmed.is_empty() {
            continue;
        }
        let val: Value = serde_json::from_str(trimmed).map_err(|e| {
            ToolsError::Protocol(format!(
                "MCP server `{server_name}` emitted invalid JSON-RPC frame: {e}"
            ))
        })?;
        if let (Some(req_method), Some(req_id)) = (
            val.get("method").and_then(Value::as_str),
            val.get("id").filter(|id| !id.is_null()),
        ) {
            let reply = if req_method == "ping" {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {}
                })
            } else {
                json!({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {
                        "code": -32601,
                        "message": format!("client does not support server request `{req_method}`")
                    }
                })
            };
            send_jsonrpc_line(stdin, &reply, server_name)?;
            continue;
        }
        let Some(resp_id) = val.get("id").and_then(Value::as_u64) else {
            // Skip JSON-RPC notifications / logs without an `id`.
            continue;
        };
        if resp_id != expected_id {
            continue;
        }
        if let Some(err_obj) = val.get("error").filter(|v| !v.is_null()) {
            let msg = err_obj
                .get("message")
                .and_then(Value::as_str)
                .unwrap_or("unknown MCP JSON-RPC error");
            let code = err_obj
                .get("code")
                .and_then(Value::as_i64)
                .unwrap_or(-32000);
            return Ok(JsonRpcReply::RpcError {
                code,
                message: msg.to_string(),
            });
        }
        return Ok(JsonRpcReply::Result(
            val.get("result").cloned().unwrap_or(Value::Null),
        ));
    }
}
