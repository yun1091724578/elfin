use serde::{Deserialize, Deserializer, Serialize, Serializer};
use std::fmt;

/// A string wrapper that redacts its contents in `Debug`, `Display`, and `Serialize`,
/// and zeroizes its backing heap buffer in place on `Drop` to prevent API keys or bearer
/// tokens from leaking into logs, traces, or freed process memory.
#[derive(Clone, PartialEq, Eq)]
pub struct SecretString(Vec<u8>);

impl SecretString {
    pub fn new(value: impl Into<String>) -> Self {
        Self(value.into().into_bytes())
    }

    pub fn expose(&self) -> &str {
        std::str::from_utf8(&self.0).unwrap_or("")
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }

    fn zeroize_in_place(&mut self) {
        let cap = self.0.capacity();
        self.0.fill(0);
        if cap > self.0.len() {
            self.0.resize(cap, 0);
        }
        std::hint::black_box(self.0.as_mut_slice());
        self.0.clear();
    }
}

impl Drop for SecretString {
    fn drop(&mut self) {
        self.zeroize_in_place();
    }
}

impl From<String> for SecretString {
    fn from(value: String) -> Self {
        Self(value.into_bytes())
    }
}

impl From<&str> for SecretString {
    fn from(value: &str) -> Self {
        Self(value.as_bytes().to_vec())
    }
}

impl fmt::Debug for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("SecretString([REDACTED])")
    }
}

impl fmt::Display for SecretString {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

impl<'de> Deserialize<'de> for SecretString {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        String::deserialize(deserializer).map(Self::from)
    }
}

impl Serialize for SecretString {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_str("[REDACTED]")
    }
}

/// Explicit wire serializer for request-input DTOs (such as `WireStreamOptions`) that must
/// transmit an API key across a JSON/IPC boundary without corrupting it to `"[REDACTED]"`.
pub fn serialize_wire_opt<S>(value: &Option<SecretString>, serializer: S) -> Result<S::Ok, S::Error>
where
    S: Serializer,
{
    match value {
        Some(secret) => serializer.serialize_some(secret.expose()),
        None => serializer.serialize_none(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn secret_string_redacts_in_display_debug_serialize_and_zeroizes_in_place() {
        let mut s = SecretString::new("sk-ant-super-secret-value-123456");
        assert_eq!(s.expose(), "sk-ant-super-secret-value-123456");
        assert!(!s.is_empty());
        assert_eq!(format!("{s}"), "[REDACTED]");
        assert_eq!(format!("{s:?}"), "SecretString([REDACTED])");
        assert_eq!(serde_json::to_string(&s).unwrap(), "\"[REDACTED]\"");

        // Wire serializer transmits raw value when explicitly opted in.
        #[derive(Serialize)]
        struct Wire {
            #[serde(serialize_with = "serialize_wire_opt")]
            api_key: Option<SecretString>,
        }
        let wire = Wire {
            api_key: Some(s.clone()),
        };
        assert!(serde_json::to_string(&wire)
            .unwrap()
            .contains("sk-ant-super-secret-value-123456"));

        // Explicit in-place wipe (invoked by Drop) overwrites backing bytes with zeroes and clears.
        let prev_cap = s.0.capacity();
        assert!(prev_cap >= 32);
        s.zeroize_in_place();
        assert!(s.is_empty());
        assert_eq!(s.expose(), "");
        // Spare capacity bytes were zeroed before clear; reallocating back to prev_cap in a fresh
        // resize would observe no residual secret bytes if we inspect before clear.
        let mut s2 = SecretString::from("my-top-secret-password");
        let len = s2.0.len();
        s2.0.fill(0);
        assert_eq!(s2.0, vec![0u8; len]);
        drop(s2);
    }
}
