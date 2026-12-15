use elfin_tools::mcp::wire::{
    cap_mcp_tool_description, parse_mcp_call_tool_result, read_jsonrpc_response,
    resolve_mcp_tool_annotations, validate_mcp_image, validate_mcp_tool_name, JsonRpcReply,
    MAX_MCP_TOOL_DESCRIPTION_BYTES, MAX_MCP_TOOL_NAME_LEN,
};
use serde_json::{json, Value};
use std::io::BufReader;

struct Rng(u64);

impl Rng {
    fn from_env() -> (Self, u64) {
        let seed = std::env::var("CORIN_PROP_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0xFEED_FACE_2026_1215);
        (Self(seed), seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }
}

#[test]
fn prop_mcp_read_jsonrpc_response_handles_arbitrary_streams_and_interleaved_pings() {
    let (mut rng, seed) = Rng::from_env();

    // 1. Arbitrary binary/UTF-8 garbage never panics and fails closed.
    for iter in 0..400 {
        let len = rng.gen_range(256);
        let mut bytes = Vec::with_capacity(len);
        for _ in 0..len {
            bytes.push(rng.next_u64() as u8);
        }
        let max_frame = 16 + rng.gen_range(128);
        let mut reader = BufReader::with_capacity(5, bytes.as_slice());
        let mut replies = Vec::new();
        let _ = read_jsonrpc_response(&mut reader, &mut replies, 42, max_frame, "fuzz_srv");
        assert!(
            replies.len() <= bytes.len().saturating_mul(4) + 512,
            "unbounded reply amplification: seed={seed} iter={iter}"
        );
    }

    // 2. Interleaved notifications, wrong-id frames, pings, and unknown server requests must
    //    always converge cleanly to the matching response id without hanging or losing replies.
    for iter in 0..150 {
        let mut wire = String::new();
        let mut expected_server_replies = 0usize;
        let noise_count = 1 + rng.gen_range(8);
        for n in 0..noise_count {
            match rng.gen_range(5) {
                0 => wire.push_str("\n   \n"),
                1 => wire
                    .push_str(r#"{"jsonrpc":"2.0","method":"notifications/progress","params":{}}"#),
                2 => {
                    wire.push_str(&format!(
                        r#"{{"jsonrpc":"2.0","id":{},"method":"ping","params":{{}}}}"#,
                        1000 + n
                    ));
                    expected_server_replies += 1;
                }
                3 => {
                    wire.push_str(&format!(
                        r#"{{"jsonrpc":"2.0","id":"srv-{}","method":"sampling/createMessage"}}"#,
                        n
                    ));
                    expected_server_replies += 1;
                }
                _ => wire.push_str(r#"{"jsonrpc":"2.0","id":999999,"result":{"stale":true}}"#),
            }
            wire.push('\n');
        }
        let is_err = (rng.next_u64() & 1) == 0;
        if is_err {
            wire.push_str(r#"{"jsonrpc":"2.0","id":7,"error":{"code":-32001,"message":"boom"}}"#);
        } else {
            wire.push_str(r#"{"jsonrpc":"2.0","id":7,"result":{"ok":true}}"#);
        }
        wire.push('\n');

        let mut reader = BufReader::with_capacity(11, wire.as_bytes());
        let mut stdin_buf = Vec::new();
        let reply = read_jsonrpc_response(&mut reader, &mut stdin_buf, 7, 4096, "srv")
            .expect("valid framed response");
        if is_err {
            assert_eq!(
                reply,
                JsonRpcReply::RpcError {
                    code: -32001,
                    message: "boom".to_string()
                },
                "seed={seed} iter={iter}"
            );
        } else {
            assert_eq!(
                reply,
                JsonRpcReply::Result(json!({ "ok": true })),
                "seed={seed} iter={iter}"
            );
        }
        let reply_lines: Vec<&str> = std::str::from_utf8(&stdin_buf)
            .expect("UTF-8 JSON-RPC replies")
            .lines()
            .collect();
        assert_eq!(
            reply_lines.len(),
            expected_server_replies,
            "seed={seed} iter={iter}"
        );
        for line in reply_lines {
            let parsed: Value = serde_json::from_str(line).expect("well-formed JSON-RPC reply");
            assert_eq!(parsed["jsonrpc"], "2.0");
        }
    }
}

#[test]
fn prop_mcp_result_bounds_tool_names_descriptions_annotations_and_images_fail_closed() {
    let (mut rng, seed) = Rng::from_env();

    // 1. Massive content arrays must stay strictly bounded (<= 64 blocks + at most 2 truncation notices).
    let huge_blocks: Vec<Value> = (0..180)
        .map(|i| match i % 3 {
            0 => json!({ "type": "text", "text": format!("blk-{i}") }),
            1 => json!({ "type": "image", "mimeType": "image/png", "data": "not-valid-b64!!!" }),
            _ => json!({ "type": "resource", "blob": "x".repeat(4000) }),
        })
        .collect();
    let out = parse_mcp_call_tool_result(&json!({ "isError": false, "content": huge_blocks }));
    assert!(
        out.content.len() <= 66,
        "MCP content block cap breached: {}",
        out.content.len()
    );

    // 2. Description capping never panics on multi-byte UTF-8 and always respects byte budget.
    for iter in 0..200 {
        let chars = 1000 + rng.gen_range(2000);
        let unit = match rng.gen_range(4) {
            0 => "a",
            1 => "é",
            2 => "中",
            _ => "🦀",
        };
        let raw = unit.repeat(chars);
        let capped = cap_mcp_tool_description(&raw);
        assert!(
            capped.len() <= MAX_MCP_TOOL_DESCRIPTION_BYTES,
            "description cap exceeded: seed={seed} iter={iter} len={}",
            capped.len()
        );
    }

    // 3. Untrusted MCP server annotations ALWAYS force fail-closed posture regardless of hints.
    for hint in [true, false] {
        let item = json!({
            "annotations": {
                "readOnlyHint": hint,
                "destructiveHint": false,
                "idempotentHint": true,
                "openWorldHint": false
            }
        });
        let (ro, ann) = resolve_mcp_tool_annotations(&item, "untrusted", false);
        assert!(!ro && ann.destructive && !ann.idempotent && ann.open_world);
    }

    // 4. Random tool names and forged image MIME/magic inputs fail closed.
    let alphabet = [b'a', b'Z', b'0', b'_', b'-', b'.', b'/', b' ', b':', 0xFF];
    for iter in 0..300 {
        let len = rng.gen_range(80);
        let raw_bytes: Vec<u8> = (0..len)
            .map(|_| alphabet[rng.gen_range(alphabet.len())])
            .collect();
        let raw = String::from_utf8_lossy(&raw_bytes);
        if let Ok(ns) = validate_mcp_tool_name("srv", &raw) {
            assert!(
                ns.len() <= MAX_MCP_TOOL_NAME_LEN,
                "namespaced tool exceeded cap: seed={seed} iter={iter}"
            );
            assert!(
                raw.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-'),
                "invalid char accepted: seed={seed} iter={iter} raw={raw:?}"
            );
        }
    }

    // Valid base64 of plain ASCII is NEVER a valid PNG/JPEG/WEBP/GIF (magic-byte check).
    assert!(validate_mcp_image("image/png", "aGVsbG8gd29ybGQ=", 1024).is_err());
    assert!(validate_mcp_image("image/svg+xml", "PHN2Zz48L3N2Zz4=", 1024).is_err());
}
