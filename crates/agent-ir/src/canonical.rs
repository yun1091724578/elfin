//! Deterministic sorted-key JSON canonicalization (zero-copy streaming serializer).
//!
//! Shared as the Single Source of Truth across `elfin-permission` (decision-token args hashing),
//! `elfin-tools`, `elfin-engine` (doom-loop deduplication), and `elfin-provider`.

use serde::ser::{Serialize, SerializeMap, SerializeSeq, Serializer};
use serde_json::{Map, Value};

const SMALL_MAP_STACK_CAP: usize = 16;

#[inline]
fn is_map_sorted(map: &Map<String, Value>) -> bool {
    let mut iter = map.keys();
    let Some(mut prev) = iter.next() else {
        return true;
    };
    for next in iter {
        if prev.as_str() > next.as_str() {
            return false;
        }
        prev = next;
    }
    true
}

fn json_capacity_hint(value: &Value, depth: u8) -> usize {
    const MAX_HINT: usize = 512 * 1024;
    match value {
        Value::String(s) => s.len().saturating_add(2),
        Value::Array(arr) => {
            if depth == 0 {
                arr.len().saturating_mul(64).min(MAX_HINT)
            } else {
                let mut total = 2usize;
                for item in arr {
                    total = total.saturating_add(json_capacity_hint(item, depth - 1));
                    if total >= MAX_HINT {
                        return MAX_HINT;
                    }
                }
                total
            }
        }
        Value::Object(map) => {
            if depth == 0 {
                map.len().saturating_mul(48).min(MAX_HINT)
            } else {
                let mut total = 2usize;
                for (k, v) in map {
                    total = total
                        .saturating_add(k.len().saturating_add(4))
                        .saturating_add(json_capacity_hint(v, depth - 1));
                    if total >= MAX_HINT {
                        return MAX_HINT;
                    }
                }
                total
            }
        }
        _ => 16,
    }
}

/// Zero-copy streaming serializer wrapper that emits any `serde_json::Value` with all nested
/// object keys sorted deterministically in lexicographical order without cloning the DOM tree.
pub struct CanonicalJson<'a>(pub &'a Value);

impl Serialize for CanonicalJson<'_> {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        match self.0 {
            Value::Object(map) => {
                let len = map.len();
                let mut m = serializer.serialize_map(Some(len))?;
                if len <= 1 || is_map_sorted(map) {
                    for (k, v) in map {
                        m.serialize_entry(k.as_str(), &CanonicalJson(v))?;
                    }
                } else if len <= SMALL_MAP_STACK_CAP {
                    let mut stack: [(&str, &Value); SMALL_MAP_STACK_CAP] =
                        [("", &Value::Null); SMALL_MAP_STACK_CAP];
                    for (slot, (k, v)) in stack.iter_mut().zip(map.iter()) {
                        *slot = (k.as_str(), v);
                    }
                    let slice = &mut stack[..len];
                    slice.sort_unstable_by_key(|(k, _)| *k);
                    for (k, v) in slice {
                        m.serialize_entry(*k, &CanonicalJson(v))?;
                    }
                } else {
                    let mut entries: Vec<(&str, &Value)> = Vec::with_capacity(len);
                    entries.extend(map.iter().map(|(k, v)| (k.as_str(), v)));
                    entries.sort_unstable_by_key(|(k, _)| *k);
                    for (k, v) in entries {
                        m.serialize_entry(k, &CanonicalJson(v))?;
                    }
                }
                m.end()
            }
            Value::Array(arr) => {
                let mut seq = serializer.serialize_seq(Some(arr.len()))?;
                for item in arr {
                    seq.serialize_element(&CanonicalJson(item))?;
                }
                seq.end()
            }
            other => other.serialize(serializer),
        }
    }
}

/// Serialize a `serde_json::Value` into canonical key-sorted JSON bytes without cloning the DOM.
pub fn to_canonical_json_vec(value: &Value) -> serde_json::Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(json_capacity_hint(value, 2).max(64));
    serde_json::to_writer(&mut buf, &CanonicalJson(value))?;
    Ok(buf)
}

/// Single authoritative deterministic sorted-key JSON serializer shared across `elfin-permission`,
/// `elfin-tools`, `elfin-engine`, and `elfin-provider`.
pub fn canonical_json_string(value: &Value) -> String {
    to_canonical_json_vec(value)
        .ok()
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .unwrap_or_else(|| value.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn canonical_json_string_is_deterministic_across_nested_key_orders() {
        let a = json!({
            "z": 1,
            "a": { "d": true, "b": [ { "y": 2, "x": 1 }, "s" ] },
            "m": null
        });
        let b = json!({
            "m": null,
            "a": { "b": [ { "x": 1, "y": 2 }, "s" ], "d": true },
            "z": 1
        });
        let sa = canonical_json_string(&a);
        let sb = canonical_json_string(&b);
        assert_eq!(sa, sb);
        assert_eq!(
            sa,
            r#"{"a":{"b":[{"x":1,"y":2},"s"],"d":true},"m":null,"z":1}"#
        );

        let mut large_a = serde_json::Map::new();
        let mut large_b = serde_json::Map::new();
        for i in 0..24 {
            large_a.insert(format!("k{:02}", 23 - i), json!(i));
            large_b.insert(format!("k{:02}", i), json!(23 - i));
        }
        assert_eq!(
            canonical_json_string(&Value::Object(large_a)),
            canonical_json_string(&Value::Object(large_b))
        );
    }
}
