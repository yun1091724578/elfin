use cordis_agent_provider::partial_json::{
    maybe_parse_partial_json, parse_final_tool_args, parse_partial_json,
};
use cordis_agent_provider::sse::SseParser;
use serde_json::{json, Value};

struct Rng(u64);

impl Rng {
    fn from_env() -> (Self, u64) {
        let seed = std::env::var("CORDIS_PROP_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0xA5A5_5A5A_1234_5678);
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

    fn gen_bool(&mut self) -> bool {
        (self.next_u64() & 1) == 1
    }

    fn gen_text(&mut self, max_len: usize) -> String {
        const CHARS: &[char] = &[
            'a', 'b', 'c', '1', '2', ' ', '_', '-', '"', '\\', '{', '}', '[', ']', ':', ',', '中',
            '文', '🚀',
        ];
        let n = self.gen_range(max_len + 1);
        (0..n).map(|_| CHARS[self.gen_range(CHARS.len())]).collect()
    }

    fn gen_json_object(&mut self, depth: usize) -> Value {
        let mut map = serde_json::Map::new();
        let fields = 1 + self.gen_range(4);
        for i in 0..fields {
            let v = if depth == 0 {
                match self.gen_range(4) {
                    0 => Value::Null,
                    1 => Value::Bool(self.gen_bool()),
                    2 => json!((self.next_u64() % 10_000) as i64),
                    _ => Value::String(self.gen_text(16)),
                }
            } else {
                match self.gen_range(5) {
                    0 => Value::Bool(self.gen_bool()),
                    1 => json!((self.next_u64() % 10_000) as i64),
                    2 => Value::String(self.gen_text(16)),
                    3 => Value::Array(
                        (0..self.gen_range(4))
                            .map(|_| Value::String(self.gen_text(10)))
                            .collect(),
                    ),
                    _ => self.gen_json_object(depth - 1),
                }
            };
            map.insert(format!("k{i}"), v);
        }
        Value::Object(map)
    }
}

fn iters(default_iters: usize) -> usize {
    std::env::var("CORDIS_PROP_ITERS")
        .ok()
        .and_then(|s| s.parse::<usize>().ok())
        .filter(|&n| n > 0)
        .unwrap_or(default_iters)
}

#[test]
fn prop_sse_chunk_boundary_invariance() {
    let (mut rng, seed) = Rng::from_env();
    let n = iters(300);

    for iter in 0..n {
        let mut stream = String::new();
        let events = 1 + rng.gen_range(8);
        for idx in 0..events {
            let eol = match rng.gen_range(3) {
                0 => "\n",
                1 => "\r\n",
                _ => "\r",
            };
            if rng.gen_bool() {
                stream.push_str(&format!(": comment {idx}{eol}"));
            }
            if rng.gen_bool() {
                stream.push_str(&format!("event: msg_{idx}{eol}"));
            }
            if rng.gen_bool() {
                stream.push_str(&format!("id: id-{idx}{eol}"));
            }
            if rng.gen_bool() {
                stream.push_str(&format!("retry: {}{eol}", 100 + idx));
            }
            let data_lines = 1 + rng.gen_range(3);
            for _ in 0..data_lines {
                let payload = rng.gen_text(24);
                stream.push_str(&format!("data: {payload}{eol}"));
            }
            stream.push_str(eol);
        }
        stream.push_str("data: [DONE]\n\n");

        let bytes = stream.as_bytes();
        let mut oracle_parser = SseParser::new();
        let mut oracle = oracle_parser.push_checked(bytes).expect("oracle push");
        oracle.extend(oracle_parser.finish_checked().expect("oracle finish"));

        let mut chunked_parser = SseParser::new();
        let mut chunked = Vec::new();
        let mut pos = 0usize;
        while pos < bytes.len() {
            let step = (1 + rng.gen_range(17)).min(bytes.len() - pos);
            chunked.extend(
                chunked_parser
                    .push_checked(&bytes[pos..pos + step])
                    .expect("chunked push"),
            );
            pos += step;
        }
        chunked.extend(chunked_parser.finish_checked().expect("chunked finish"));

        assert_eq!(chunked, oracle, "seed={seed} iter={iter}");
    }
}

#[test]
fn fuzz_sse_adversarial_bytes_and_limits() {
    let (mut rng, _seed) = Rng::from_env();
    let n = iters(400);

    for _ in 0..n {
        let len = rng.gen_range(768);
        let bytes: Vec<u8> = (0..len)
            .map(|_| match rng.gen_range(8) {
                0 => b'\n',
                1 => b'\r',
                2 => b':',
                3 => 0,
                4 => 0xFF,
                _ => rng.next_u64() as u8,
            })
            .collect();

        let mut parser = SseParser::with_limits(256, 512);
        let mut pos = 0usize;
        let mut failed = false;
        while pos < bytes.len() {
            let step = (1 + rng.gen_range(19)).min(bytes.len() - pos);
            if parser.push_checked(&bytes[pos..pos + step]).is_err() {
                failed = true;
                break;
            }
            pos += step;
        }
        if !failed {
            let _ = parser.finish_checked();
        }
    }
}

#[test]
fn prop_partial_json_all_utf8_prefixes_and_adversarial_nesting() {
    let (mut rng, seed) = Rng::from_env();
    let n = iters(150);

    for iter in 0..n {
        let obj = rng.gen_json_object(2);
        let full = serde_json::to_string(&obj).expect("serialize obj");

        for (idx, _) in full.char_indices() {
            let prefix = &full[..idx];
            let _ = parse_partial_json(prefix);
            let _ = maybe_parse_partial_json(prefix, "{");
        }
        assert_eq!(
            parse_partial_json(&full),
            Some(obj.clone()),
            "seed={seed} iter={iter}"
        );
        let (final_val, err) = parse_final_tool_args(&full);
        assert!(err.is_none(), "seed={seed} iter={iter}: {err:?}");
        assert_eq!(final_val, obj, "seed={seed} iter={iter}");
    }

    // Adversarial nesting, broken escapes, and mutated truncated strings must never panic or overflow.
    let deep_open = "{".repeat(512);
    let _ = parse_partial_json(&deep_open);
    let _ = parse_final_tool_args(&deep_open);

    let deep_arr = "[".repeat(512);
    let _ = parse_partial_json(&deep_arr);
    let _ = parse_final_tool_args(&deep_arr);

    for _ in 0..iters(400) {
        let mut raw = rng.gen_text(64);
        match rng.gen_range(4) {
            0 => raw.push('\\'),
            1 => raw.push_str(r#"{"a":"unterminated\u12"#),
            2 => raw.push_str(r#"{"a":[1,2,"#),
            _ => {}
        }
        let _ = parse_partial_json(&raw);
        let _ = parse_final_tool_args(&raw);
    }
}
