#![no_main]

use elfin_tools::mcp::wire::{
    cap_mcp_tool_description, parse_mcp_call_tool_result, read_jsonrpc_response,
    resolve_mcp_tool_annotations, validate_mcp_image, validate_mcp_tool_name,
    MAX_MCP_TOOL_DESCRIPTION_BYTES,
};
use libfuzzer_sys::fuzz_target;
use std::io::BufReader;

fuzz_target!(|data: &[u8]| {
    if data.is_empty() {
        return;
    }
    let max_frame = (usize::from(data[0]) % 512).max(16);
    let payload = &data[1..];

    let mut reader = BufReader::new(payload);
    let mut replies = Vec::new();
    let _ = read_jsonrpc_response(&mut reader, &mut replies, 1, max_frame, "fuzz");

    if let Ok(val) = serde_json::from_slice::<serde_json::Value>(payload) {
        let out = parse_mcp_call_tool_result(&val);
        assert!(out.content.len() <= 66);
        let (ro, ann) = resolve_mcp_tool_annotations(&val, "fuzz", false);
        assert!(!ro && ann.destructive);
    }

    let text = String::from_utf8_lossy(payload);
    let capped = cap_mcp_tool_description(&text);
    assert!(capped.len() <= MAX_MCP_TOOL_DESCRIPTION_BYTES);
    let _ = validate_mcp_tool_name("fuzz", &text);
    let _ = validate_mcp_image("image/png", &text, 4096);
});
