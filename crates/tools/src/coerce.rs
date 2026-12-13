//! Schema-aware, deterministic argument coercion for `tools@1` invocations.
//!
//! Models frequently emit minor JSON type quirks (e.g. `"42"` for an integer parameter, `"true"`
//! for a boolean, `null` for an omitted optional field, a stringified JSON array, or a single
//! object instead of a 1-element array). Rather than patching each tool ad-hoc, this module
//! coerces incoming JSON arguments once at the unified `tools@1` dispatch boundary against the
//! tool's declared JSON Schema — zero-copy on already-well-typed payloads, and strictly leaving
//! unparseable values untouched so normal serde validation reports exact errors.

use serde_json::{Number, Value};

/// Coerce `args` in-place against a JSON Schema `schema` (`type: "object"`).
///
/// Never invents missing required fields and never silently swallows unparseable values: if a
/// string cannot be coerced to the declared type, it is left as-is so the tool's typed
/// deserializer produces its normal validation error.
pub fn coerce_arguments_against_schema(schema: &Value, args: Value) -> Value {
    coerce_value(schema, args)
}

fn schema_allows_type(schema: &Value, target: &str) -> bool {
    match schema.get("type") {
        Some(Value::String(s)) => s == target,
        Some(Value::Array(arr)) => arr.iter().any(|v| v.as_str() == Some(target)),
        _ => false,
    }
}

fn coerce_value(schema: &Value, val: Value) -> Value {
    if schema_allows_type(schema, "object") && val.is_object() {
        if let Value::Object(mut map) = val {
            if let Some(props) = schema.get("properties").and_then(Value::as_object) {
                let required: Vec<&str> = schema
                    .get("required")
                    .and_then(Value::as_array)
                    .map(|arr| arr.iter().filter_map(Value::as_str).collect())
                    .unwrap_or_default();

                // Strip `null` on optional properties whose schema does not accept `null`.
                let keys_to_strip: Vec<String> = map
                    .iter()
                    .filter_map(|(k, v)| {
                        if v.is_null() && !required.contains(&k.as_str()) {
                            let allows_null = props
                                .get(k)
                                .is_some_and(|ps| schema_allows_type(ps, "null"));
                            if !allows_null {
                                return Some(k.clone());
                            }
                        }
                        None
                    })
                    .collect();
                for k in keys_to_strip {
                    map.remove(&k);
                }

                // Coerce each present property that has a declared subschema.
                let present_keys: Vec<String> = map
                    .keys()
                    .filter(|k| props.contains_key(*k))
                    .cloned()
                    .collect();
                for k in present_keys {
                    if let (Some(prop_schema), Some(cur)) = (props.get(&k), map.remove(&k)) {
                        map.insert(k, coerce_value(prop_schema, cur));
                    }
                }
            }
            return Value::Object(map);
        }
        return val;
    }

    // Preserve valid strings untouched whenever the schema itself accepts `"string"` (union types).
    if val.is_string() && schema_allows_type(schema, "string") {
        return val;
    }

    if schema_allows_type(schema, "array") {
        let items_schema = schema.get("items");
        let normalized = match val {
            Value::Array(arr) => Value::Array(arr),
            Value::String(s) => match serde_json::from_str::<Value>(&s) {
                Ok(Value::Array(arr)) => Value::Array(arr),
                Ok(single)
                    if items_schema.is_some_and(|is| value_matches_declared_kind(is, &single)) =>
                {
                    Value::Array(vec![single])
                }
                _ if items_schema.is_some_and(|is| schema_allows_type(is, "string")) => {
                    Value::Array(vec![Value::String(s)])
                }
                _ => return Value::String(s),
            },
            other
                if !other.is_null()
                    && items_schema.is_some_and(|is| value_matches_declared_kind(is, &other)) =>
            {
                Value::Array(vec![other])
            }
            other => return other,
        };
        return match (normalized, items_schema) {
            (Value::Array(arr), Some(item_sch)) => Value::Array(
                arr.into_iter()
                    .map(|el| coerce_value(item_sch, el))
                    .collect(),
            ),
            (other, _) => other,
        };
    }

    if schema_allows_type(schema, "integer") {
        if let Value::String(ref s) = val {
            let trimmed = s.trim();
            if let Ok(n) = trimmed.parse::<i64>() {
                return Value::Number(Number::from(n));
            }
            if let Ok(n) = trimmed.parse::<u64>() {
                return Value::Number(Number::from(n));
            }
        }
        return val;
    }

    if schema_allows_type(schema, "number") {
        if let Value::String(ref s) = val {
            let trimmed = s.trim();
            if let Ok(n) = trimmed.parse::<i64>() {
                return Value::Number(Number::from(n));
            }
            if let Ok(f) = trimmed.parse::<f64>() {
                if let Some(num) = Number::from_f64(f) {
                    return Value::Number(num);
                }
            }
        }
        return val;
    }

    if schema_allows_type(schema, "boolean") {
        if let Value::String(ref s) = val {
            let lower = s.trim().to_ascii_lowercase();
            if lower == "true" {
                return Value::Bool(true);
            }
            if lower == "false" {
                return Value::Bool(false);
            }
        }
        return val;
    }

    val
}

fn value_matches_declared_kind(schema: &Value, val: &Value) -> bool {
    match val {
        Value::Object(_) => schema_allows_type(schema, "object"),
        Value::String(_) => schema_allows_type(schema, "string"),
        Value::Bool(_) => schema_allows_type(schema, "boolean"),
        Value::Number(n) => {
            schema_allows_type(schema, "number")
                || ((n.is_i64() || n.is_u64()) && schema_allows_type(schema, "integer"))
        }
        Value::Array(_) => schema_allows_type(schema, "array"),
        Value::Null => schema_allows_type(schema, "null"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn coerces_strings_booleans_nulls_and_single_or_stringified_arrays() {
        let schema = json!({
            "type": "object",
            "required": ["path"],
            "properties": {
                "path": { "type": "string" },
                "offset": { "type": "integer" },
                "limit": { "type": "integer" },
                "outline": { "type": "boolean" },
                "glob": { "type": "string" },
                "edits": {
                    "type": "array",
                    "items": {
                        "type": "object",
                        "properties": {
                            "old_text": { "type": "string" },
                            "new_text": { "type": "string" },
                            "replace_all": { "type": "boolean" }
                        }
                    }
                }
            }
        });

        let coerced = coerce_arguments_against_schema(
            &schema,
            json!({
                "path": "src/lib.rs",
                "offset": "10",
                "limit": "25",
                "outline": "TRUE",
                "glob": null,
                "edits": r#"{"old_text":"a","new_text":"b","replace_all":"false"}"#
            }),
        );
        assert_eq!(coerced["offset"], json!(10));
        assert_eq!(coerced["limit"], json!(25));
        assert_eq!(coerced["outline"], json!(true));
        assert!(coerced.get("glob").is_none());
        assert_eq!(
            coerced["edits"],
            json!([{ "old_text": "a", "new_text": "b", "replace_all": false }])
        );

        // Unparseable integer stays a string so typed deserialization still fails cleanly.
        let bad = coerce_arguments_against_schema(&schema, json!({ "path": "a", "offset": "abc" }));
        assert_eq!(bad["offset"], json!("abc"));
    }
}
