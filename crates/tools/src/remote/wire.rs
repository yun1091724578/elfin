//! Generic NDJSON wire protocol for out-of-process Cordis T3 workers.
//!
//! Intentionally decoupled from any service-specific request/response types or naming so this
//! module (alongside `os_job.rs`, `blocking.rs`, `transport.rs`, and `supervisor.rs`) can be
//! extracted verbatim into a standalone `rust-cordis-process` crate depending only on
//! `rust-cordis-core`.

use cordis::core::{CallerIdentity, ErrorPayload};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::io::{self, BufRead, Read};
use std::path::Path;

pub const DEFAULT_WIRE_PROTOCOL_VERSION: &str = "cordis-process/1";
pub const DEFAULT_MAX_FRAME_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_ALLOWED_FRAME_BYTES: usize = 64 * 1024 * 1024;

/// Configurable service-namespaced wire error codes emitted by the generic T3 carrier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct WireErrorCodes {
    pub unavailable: String,
    pub disconnected: String,
    pub protocol: String,
}

impl Default for WireErrorCodes {
    fn default() -> Self {
        Self {
            unavailable: "process.unavailable".to_string(),
            disconnected: "process.disconnected".to_string(),
            protocol: "process.protocol".to_string(),
        }
    }
}

/// Serializable mirror of `cordis::core::CallerIdentity` carried explicitly across the process
/// boundary (T2 ABI does not carry caller identity; T3 wire envelopes do).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireCallerIdentity {
    pub fiber_uid: u64,
    pub plugin: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub row_label: Option<String>,
    pub is_root: bool,
}

impl From<&CallerIdentity> for WireCallerIdentity {
    fn from(c: &CallerIdentity) -> Self {
        Self {
            fiber_uid: c.fiber_uid,
            plugin: c.plugin.clone(),
            row_label: c.row_label.clone(),
            is_root: c.is_root,
        }
    }
}

/// Structured wire error payload preserving ADR 0004 `ErrorPayload` fields across processes.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WireErrorPayload {
    pub code: String,
    pub category: String,
    pub certainty: String,
    pub retry: String,
    pub message: String,
}

impl WireErrorPayload {
    pub fn new(
        code: impl Into<String>,
        category: impl Into<String>,
        certainty: impl Into<String>,
        retry: impl Into<String>,
        message: impl Into<String>,
    ) -> Self {
        Self {
            code: code.into(),
            category: category.into(),
            certainty: certainty.into(),
            retry: retry.into(),
            message: message.into(),
        }
    }

    pub fn unavailable(codes: &WireErrorCodes, message: impl Into<String>) -> Self {
        Self::new(
            codes.unavailable.clone(),
            "transport",
            "not_executed",
            "safe",
            message,
        )
    }

    pub fn disconnected(codes: &WireErrorCodes, message: impl Into<String>) -> Self {
        Self::new(
            codes.disconnected.clone(),
            "transport",
            "unknown",
            "unknown",
            message,
        )
    }

    /// Protocol failure before any RPC request was dispatched to the worker (e.g., handshake
    /// mismatch/timeout or outbound frame encoding error).
    pub fn protocol_not_executed(codes: &WireErrorCodes, message: impl Into<String>) -> Self {
        Self::new(
            codes.protocol.clone(),
            "protocol",
            "not_executed",
            "never",
            message,
        )
    }

    /// Protocol violation on an active connection whose in-flight side effects cannot be ruled out
    /// (e.g., malformed or oversized response frame mid-flight).
    pub fn protocol_unknown(codes: &WireErrorCodes, message: impl Into<String>) -> Self {
        Self::new(
            codes.protocol.clone(),
            "protocol",
            "unknown",
            "never",
            message,
        )
    }

    pub fn host_cancel(certainty: &'static str, message: impl Into<String>) -> Self {
        Self::new("host_cancel", "cancel", certainty, "unknown", message)
    }

    pub fn host_lifecycle(certainty: &'static str, message: impl Into<String>) -> Self {
        Self::new("host_lifecycle", "lifecycle", certainty, "unknown", message)
    }

    pub fn to_cordis_payload(&self) -> ErrorPayload {
        ErrorPayload::new(self.message.clone())
            .with_code(self.code.clone())
            .with_category(self.category.clone())
            .with_certainty(self.certainty.clone())
            .with_retry(self.retry.clone())
    }

    pub fn to_cordis_error(&self) -> cordis::core::Error {
        Box::new(self.to_cordis_payload())
    }
}

/// Frames sent from Host -> Worker over worker `stdin` (one JSON object per line).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum HostToWorker {
    Configure {
        id: u64,
        config: Value,
    },
    Req {
        id: u64,
        method: String,
        args: Value,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deadline_ms: Option<u64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        correlation_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        caller: Option<WireCallerIdentity>,
    },
    Cancel {
        id: u64,
        reason: String,
    },
    Ping {
        seq: u64,
    },
    Shutdown {
        deadline_ms: u64,
    },
}

/// Startup handshake info emitted by Worker on `stdout` before accepting requests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WorkerHello {
    pub proto: String,
    pub worker_version: String,
    pub pid: u32,
    #[serde(default)]
    pub capabilities: Vec<String>,
}

fn deserialize_some_value<'de, D>(deserializer: D) -> Result<Option<Value>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    Value::deserialize(deserializer).map(Some)
}

/// Frames sent from Worker -> Host over worker `stdout` (one JSON object per line).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type", rename_all = "snake_case")]
pub enum WorkerToHost {
    Hello {
        proto: String,
        worker_version: String,
        pid: u32,
        #[serde(default)]
        capabilities: Vec<String>,
    },
    Res {
        id: u64,
        #[serde(
            default,
            skip_serializing_if = "Option::is_none",
            deserialize_with = "deserialize_some_value"
        )]
        ok: Option<Value>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        err: Option<WireErrorPayload>,
    },
    Pong {
        seq: u64,
    },
}

/// Bounded newline-delimited reader result protecting host memory against unbounded lines.
#[derive(Debug)]
pub enum BoundedLine {
    Line(Vec<u8>),
    TruncatedEof(Vec<u8>),
    Eof,
    TooLong(usize),
}

/// Read a single `\n`-terminated frame without ever buffering more than `max_bytes` bytes.
pub fn read_bounded_line<R: BufRead>(reader: &mut R, max_bytes: usize) -> io::Result<BoundedLine> {
    let mut buf = Vec::new();
    loop {
        let available = match reader.fill_buf() {
            Ok(slice) => slice,
            Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e),
        };
        if available.is_empty() {
            return if buf.is_empty() {
                Ok(BoundedLine::Eof)
            } else {
                Ok(BoundedLine::TruncatedEof(buf))
            };
        }
        if let Some(nl_pos) = available.iter().position(|&b| b == b'\n') {
            let chunk = &available[..nl_pos];
            if buf.len().saturating_add(chunk.len()) > max_bytes {
                let total = buf.len().saturating_add(chunk.len());
                reader.consume(nl_pos + 1);
                return Ok(BoundedLine::TooLong(total));
            }
            buf.extend_from_slice(chunk);
            reader.consume(nl_pos + 1);
            if buf.last() == Some(&b'\r') {
                buf.pop();
            }
            return Ok(BoundedLine::Line(buf));
        }
        let avail_len = available.len();
        if buf.len().saturating_add(avail_len) > max_bytes {
            let total = buf.len().saturating_add(avail_len);
            reader.consume(avail_len);
            return Ok(BoundedLine::TooLong(total));
        }
        buf.extend_from_slice(available);
        reader.consume(avail_len);
    }
}

/// Stream-hash a binary file on disk using zero-dependency FIPS 180-4 SHA-256 and return lowercase
/// 64-char hex for optional worker binary admission pinning.
pub fn sha256_file_hex(path: &Path) -> io::Result<String> {
    let mut file = std::fs::File::open(path)?;
    let mut hasher = Sha256::new();
    let mut chunk = [0u8; 16 * 1024];
    loop {
        let n = file.read(&mut chunk)?;
        if n == 0 {
            break;
        }
        hasher.update(&chunk[..n]);
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(64);
    for b in digest {
        use std::fmt::Write;
        let _ = write!(&mut hex, "{b:02x}");
    }
    Ok(hex)
}

struct Sha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bits: u64,
}

impl Sha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bits: 0,
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bits = self.total_bits.wrapping_add((data.len() as u64) * 8);
        if self.buf_len > 0 {
            let take = (64 - self.buf_len).min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                self.compress(&block);
                self.buf_len = 0;
            }
        }
        while data.len() >= 64 {
            let mut block = [0u8; 64];
            block.copy_from_slice(&data[..64]);
            self.compress(&block);
            data = &data[64..];
        }
        if !data.is_empty() {
            self.buf[..data.len()].copy_from_slice(data);
            self.buf_len = data.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        self.buf[self.buf_len] = 0x80;
        self.buf_len += 1;
        if self.buf_len > 56 {
            self.buf[self.buf_len..64].fill(0);
            let block = self.buf;
            self.compress(&block);
            self.buf_len = 0;
        }
        self.buf[self.buf_len..56].fill(0);
        self.buf[56..64].copy_from_slice(&self.total_bits.to_be_bytes());
        let block = self.buf;
        self.compress(&block);

        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..i * 4 + 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }

    fn compress(&mut self, block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let [mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h] = self.state;
        for (i, &wi) in w.iter().enumerate() {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let temp1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(Self::K[i])
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let temp2 = s0.wrapping_add(maj);

            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(temp1);
            d = c;
            c = b;
            b = a;
            a = temp1.wrapping_add(temp2);
        }
        let vals = [a, b, c, d, e, f, g, h];
        for (slot, delta) in self.state.iter_mut().zip(vals) {
            *slot = slot.wrapping_add(delta);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Cursor;

    #[test]
    fn bounded_line_reader_enforces_limit_and_handles_crlf() {
        let mut cursor = Cursor::new(b"{\"a\":1}\r\n{\"b\":2}\n0123456789abcdef\n");
        let BoundedLine::Line(l1) = read_bounded_line(&mut cursor, 12).unwrap() else {
            panic!("expected line 1");
        };
        assert_eq!(l1, br#"{"a":1}"#);
        let BoundedLine::Line(l2) = read_bounded_line(&mut cursor, 12).unwrap() else {
            panic!("expected line 2");
        };
        assert_eq!(l2, br#"{"b":2}"#);
        let BoundedLine::TooLong(n) = read_bounded_line(&mut cursor, 12).unwrap() else {
            panic!("expected TooLong on 16-byte line");
        };
        assert!(n > 12);
        assert!(matches!(
            read_bounded_line(&mut cursor, 12).unwrap(),
            BoundedLine::Eof
        ));
    }

    #[test]
    fn sha256_file_matches_nist_abc_vector() {
        let tmp =
            std::env::temp_dir().join(format!("cordis_wire_sha256_{}.tmp", std::process::id()));
        std::fs::write(&tmp, b"abc").unwrap();
        let hex = sha256_file_hex(&tmp).unwrap();
        let _ = std::fs::remove_file(&tmp);
        assert_eq!(
            hex,
            "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
        );
    }
}
