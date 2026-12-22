use serde_json::Value;

/// Find the last byte offset of `target` in `s` that lies OUTSIDE JSON string literals
/// and strictly INSIDE the currently open innermost container at `target_depth`.
fn rfind_in_innermost_container(s: &str, target_depth: usize, target: char) -> Option<usize> {
    let mut in_string = false;
    let mut escaped = false;
    let mut depth = 0usize;
    let mut last = None;
    for (idx, ch) in s.char_indices() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' | '[' => {
                depth += 1;
                if depth == target_depth {
                    last = if ch == target { Some(idx) } else { None };
                }
            }
            '}' | ']' => {
                if depth == target_depth {
                    last = None;
                }
                depth = depth.saturating_sub(1);
            }
            _ if ch == target && depth == target_depth => {
                last = Some(idx);
            }
            _ => {}
        }
    }
    last
}

/// Best-effort incremental parser for partial JSON strings streamed in tool call deltas.
///
/// Returns `Some(Value)` whenever the prefix can be safely closed into valid JSON,
/// or `None` if not enough structure has arrived yet.
pub fn parse_partial_json(input: &str) -> Option<Value> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(v) = serde_json::from_str::<Value>(trimmed) {
        return Some(v);
    }

    let mut stack: Vec<char> = Vec::new();
    let mut in_string = false;
    let mut escaped = false;

    for ch in trimmed.chars() {
        if in_string {
            if escaped {
                escaped = false;
            } else if ch == '\\' {
                escaped = true;
            } else if ch == '"' {
                in_string = false;
            }
            continue;
        }
        match ch {
            '"' => in_string = true,
            '{' => stack.push('}'),
            '[' => stack.push(']'),
            '}' | ']' if stack.last() == Some(&ch) => {
                stack.pop();
            }
            _ => {}
        }
    }

    let mut candidate = trimmed.to_string();
    if in_string {
        if escaped {
            candidate.pop();
        }
        // Strip incomplete `\u`, `\uX`, `\uXX`, `\uXXX` escape at the end of an open string.
        // Inspect raw bytes so multi-byte UTF-8 characters near the end never panic on slicing.
        let bytes = candidate.as_bytes();
        let mut strip_start = None;
        for back in 2..=5 {
            if bytes.len() >= back {
                let start = bytes.len() - back;
                let tail = &bytes[start..];
                if let Some(hex) = tail.strip_prefix(b"\\u") {
                    if hex.iter().all(u8::is_ascii_hexdigit) {
                        // Ensure the `\` itself isn't escaped (`\\u...`).
                        let slashes = bytes[..start]
                            .iter()
                            .rev()
                            .take_while(|&&b| b == b'\\')
                            .count();
                        if slashes % 2 == 0 {
                            strip_start = Some(start);
                        }
                        break;
                    }
                }
            }
        }
        if let Some(start) = strip_start {
            candidate.truncate(start);
        }
        candidate.push('"');
    }

    // Try closing directly, then with trailing punctuation trimmed if needed.
    for _ in 0..4 {
        let mut attempt = candidate.clone();
        for &closer in stack.iter().rev() {
            attempt.push(closer);
        }
        if let Ok(v) = serde_json::from_str::<Value>(&attempt) {
            return Some(v);
        }

        // Trim trailing incomplete separator / colon / dangling key.
        let t = candidate.trim_end();
        if let Some(stripped) = t.strip_suffix(',') {
            candidate = stripped.to_string();
        } else if let Some(stripped) = t.strip_suffix(':') {
            // Append `null` for an incomplete object value, e.g. `{"a":` -> `{"a":null}`
            let mut with_null = stripped.to_string();
            with_null.push_str(":null");
            for &closer in stack.iter().rev() {
                with_null.push(closer);
            }
            if let Ok(v) = serde_json::from_str::<Value>(&with_null) {
                return Some(v);
            }
            // Otherwise strip the dangling key before the colon within the innermost open object.
            let depth = stack.len();
            if let Some(last_comma) = rfind_in_innermost_container(stripped, depth, ',') {
                candidate = stripped[..last_comma].to_string();
            } else if let Some(last_brace) = rfind_in_innermost_container(stripped, depth, '{') {
                candidate = stripped[..=last_brace].to_string();
            } else {
                break;
            }
        } else if t.ends_with('"') && stack.last() == Some(&'}') {
            // Possibly a dangling key or invalid value in an object like `{"a":1,"b"` -> strip `,"b"`.
            let depth = stack.len();
            if let Some(last_comma) = rfind_in_innermost_container(t, depth, ',') {
                candidate = t[..last_comma].to_string();
            } else if let Some(last_brace) = rfind_in_innermost_container(t, depth, '{') {
                candidate = t[..=last_brace].to_string();
            } else {
                break;
            }
        } else {
            break;
        }
    }

    None
}

/// Capped wrapper around [`parse_partial_json`] to guarantee O(1)-bounded work per chunk
/// and avoid quadratic blowup / oversized queue snapshots on large tool arguments.
///
/// Parses incrementally while `raw.len() <= 4096`; above that cap returns `None` and
/// defers full parsing until `ToolCallEnd`.
pub fn maybe_parse_partial_json(raw: &str, _delta: &str) -> Option<Value> {
    if raw.len() <= 4096 {
        parse_partial_json(raw)
    } else {
        None
    }
}

struct UniqueKeyValue;

impl<'de> serde::de::DeserializeSeed<'de> for UniqueKeyValue {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        struct UniqueKeyVisitor;

        impl<'de> serde::de::Visitor<'de> for UniqueKeyVisitor {
            type Value = Value;

            fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
                f.write_str("any valid JSON value with unique object keys")
            }

            fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
                Ok(Value::Bool(v))
            }

            fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
                Ok(Value::Number(v.into()))
            }

            fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
                Ok(Value::Number(v.into()))
            }

            fn visit_f64<E>(self, v: f64) -> Result<Self::Value, E> {
                Ok(serde_json::Number::from_f64(v)
                    .map(Value::Number)
                    .unwrap_or(Value::Null))
            }

            fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
                Ok(Value::String(v.to_owned()))
            }

            fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
                Ok(Value::String(v))
            }

            fn visit_none<E>(self) -> Result<Self::Value, E> {
                Ok(Value::Null)
            }

            fn visit_unit<E>(self) -> Result<Self::Value, E> {
                Ok(Value::Null)
            }

            fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::SeqAccess<'de>,
            {
                let mut vec = Vec::new();
                while let Some(elem) = seq.next_element_seed(UniqueKeyValue)? {
                    vec.push(elem);
                }
                Ok(Value::Array(vec))
            }

            fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
            where
                A: serde::de::MapAccess<'de>,
            {
                let mut obj = serde_json::Map::new();
                while let Some(key) = map.next_key::<String>()? {
                    if obj.contains_key(&key) {
                        return Err(serde::de::Error::custom(format!(
                            "duplicate JSON key `{key}` in tool arguments; each parameter may appear only once"
                        )));
                    }
                    let val = map.next_value_seed(UniqueKeyValue)?;
                    obj.insert(key, val);
                }
                Ok(Value::Object(obj))
            }
        }

        deserializer.deserialize_any(UniqueKeyVisitor)
    }
}

/// Parse the finalized raw tool call argument string.
///
/// - Empty / whitespace-only string -> `{}` (valid 0-argument tool call, `parse_error = None`).
/// - Valid JSON with unique object keys -> `(value, None)`.
/// - Malformed / truncated JSON or duplicate object keys -> `(Value::Null, Some(err_msg))`
///   while caller preserves `raw_arguments`.
pub fn parse_final_tool_args(raw: &str) -> (Value, Option<String>) {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return (Value::Object(serde_json::Map::new()), None);
    }
    let mut de = serde_json::Deserializer::from_str(trimmed);
    match serde::de::DeserializeSeed::deserialize(UniqueKeyValue, &mut de) {
        Ok(value) => match de.end() {
            Ok(()) => (value, None),
            Err(err) => (Value::Null, Some(err.to_string())),
        },
        Err(err) => (Value::Null, Some(err.to_string())),
    }
}
