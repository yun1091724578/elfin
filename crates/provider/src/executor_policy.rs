//! Pure request/config validation rules and retry/timeout scheduling helpers for the
//! provider streaming executor.

use crate::error::{ProviderError, ProviderErrorKind, Result, TimeoutPhase};
use crate::stream::CancelGroup;
use crate::types::{RetryConfig, StreamLimits, TimeoutConfig};
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// Upper bound on any single timeout duration (1 year) so `Instant::now() + duration` and
/// Tokio timer wheel registrations never overflow or panic on any platform.
const MAX_SAFE_TIMEOUT: Duration = Duration::from_secs(365 * 24 * 3600);

/// Upper bound on pre-first-chunk retry count so a misconfigured or untrusted JSON caller cannot
/// trigger an unbounded retry loop.
pub(crate) const MAX_SAFE_RETRIES: u32 = 16;

/// Protocol-owned top-level JSON request keys that `StreamOptions::extra_body` may never
/// overwrite (prevents callers/T2 JSON requests from hijacking the model ID, disabling SSE
/// streaming, or replacing prompt messages/tools). Trusted T1 Rust callers who genuinely need
/// low-level mutation still have `StreamOptions::on_payload`.
pub(crate) const RESERVED_EXTRA_BODY_KEYS: &[&str] = &[
    "model",
    "stream",
    "messages",
    "input",
    "instructions",
    "system",
    "tools",
    "tool_choice",
    "stream_options",
];

pub(crate) fn validate_extra_body(extra_body: &BTreeMap<String, Value>) -> Result<()> {
    for key in extra_body.keys() {
        if RESERVED_EXTRA_BODY_KEYS.contains(&key.as_str()) {
            return Err(ProviderError::new(
                ProviderErrorKind::BadRequest,
                format!("options.extra_body cannot overwrite protocol-reserved field `{key}`"),
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_limits(limits: StreamLimits) -> Result<()> {
    validate_limits_with_kind(limits, ProviderErrorKind::Config)
}

pub(crate) fn validate_limits_for_request(limits: StreamLimits) -> Result<()> {
    validate_limits_with_kind(limits, ProviderErrorKind::BadRequest)
}

fn validate_limits_with_kind(limits: StreamLimits, kind: ProviderErrorKind) -> Result<()> {
    for (name, val) in [
        ("max_sse_line_bytes", limits.max_sse_line_bytes),
        ("max_sse_event_bytes", limits.max_sse_event_bytes),
        ("max_sse_meta_bytes", limits.max_sse_meta_bytes),
        ("max_pending_events", limits.max_pending_events),
        ("max_pending_bytes", limits.max_pending_bytes),
        ("max_total_message_bytes", limits.max_total_message_bytes),
        ("max_content_blocks", limits.max_content_blocks),
    ] {
        if val == 0 {
            return Err(ProviderError::new(
                kind.clone(),
                format!("stream limit `{name}` must be > 0"),
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_timeouts(timeouts: TimeoutConfig) -> Result<()> {
    let now = Instant::now();
    for (name, dur) in [
        ("total", timeouts.total),
        ("first_chunk", timeouts.first_chunk),
        ("idle", timeouts.idle),
    ] {
        if dur.is_zero() {
            return Err(ProviderError::new(
                ProviderErrorKind::BadRequest,
                format!("timeout `{name}` must be greater than zero"),
            ));
        }
        if dur > MAX_SAFE_TIMEOUT || now.checked_add(dur).is_none() {
            return Err(ProviderError::new(
                ProviderErrorKind::BadRequest,
                format!("timeout `{name}` exceeds maximum supported duration"),
            ));
        }
    }
    Ok(())
}

pub(crate) fn validate_retry(retry: RetryConfig) -> Result<()> {
    validate_retry_with_kind(retry, ProviderErrorKind::Config)
}

pub(crate) fn validate_retry_for_request(retry: RetryConfig) -> Result<()> {
    validate_retry_with_kind(retry, ProviderErrorKind::BadRequest)
}

fn validate_retry_with_kind(retry: RetryConfig, kind: ProviderErrorKind) -> Result<()> {
    if retry.max_retries > MAX_SAFE_RETRIES {
        return Err(ProviderError::new(
            kind,
            format!("max_retries: must be <= {MAX_SAFE_RETRIES}"),
        ));
    }
    let now = Instant::now();
    for (name, dur) in [
        ("initial_backoff", retry.initial_backoff),
        ("max_backoff", retry.max_backoff),
    ] {
        if dur > MAX_SAFE_TIMEOUT || now.checked_add(dur).is_none() {
            return Err(ProviderError::new(
                kind.clone(),
                format!("{name}: exceeds maximum supported duration"),
            ));
        }
    }
    if retry.max_retries > 0 && retry.initial_backoff.is_zero() {
        return Err(ProviderError::new(
            kind,
            "initial_backoff: must be greater than zero when max_retries > 0",
        ));
    }
    if retry.initial_backoff > retry.max_backoff {
        return Err(ProviderError::new(
            kind,
            "initial_backoff: must be less than or equal to max_backoff",
        ));
    }
    Ok(())
}

pub(crate) fn remaining_until(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

pub(crate) async fn race_timeout_cancel<F, T>(
    fut: F,
    timeout: Duration,
    phase: TimeoutPhase,
    cancel: &CancelGroup,
) -> Result<T>
where
    F: std::future::Future<Output = T>,
{
    tokio::select! {
        biased;
        _ = cancel.cancelled() => Err(ProviderError::cancelled("request cancelled")),
        res = tokio::time::timeout(timeout, fut) => {
            res.map_err(|_| ProviderError::timeout(phase, format!("provider timeout during {phase:?} ({timeout:?})")))
        }
    }
}

pub(crate) async fn sleep_cancellable(duration: Duration, cancel: &CancelGroup) -> bool {
    if duration.is_zero() {
        return !cancel.is_cancelled();
    }
    tokio::select! {
        biased;
        _ = cancel.cancelled() => false,
        _ = tokio::time::sleep(duration) => true,
    }
}

static JITTER_SEQ: AtomicU64 = AtomicU64::new(0);

/// SplitMix64 mixer producing a fast, dependency-free jitter byte in `0..=255`.
fn jitter_sample(attempt: u32) -> u64 {
    let seq = JITTER_SEQ.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.subsec_nanos() as u64 ^ d.as_secs())
        .unwrap_or(0);
    let mut x = seq
        .wrapping_add(nanos.rotate_left(17))
        .wrapping_add(u64::from(attempt).wrapping_mul(0x9e37_79b9_7f4a_7c15));
    x ^= x >> 30;
    x = x.wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x ^= x >> 27;
    x = x.wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}

/// Compute retry wait duration. Returns `None` if a server-mandated `Retry-After` exceeds
/// our wait budget (`max_backoff` or `timeouts.total`), so we never retry earlier than
/// the server instructed. When no server `Retry-After` is present, applies bounded
/// `[75%, 100%]` jitter to exponential backoff to prevent synchronized thundering herds
/// without exceeding `max_backoff`.
pub(crate) fn compute_backoff(
    attempt: u32,
    retry_after: Option<Duration>,
    retry: RetryConfig,
    timeouts: TimeoutConfig,
) -> Option<Duration> {
    if let Some(ra) = retry_after {
        if ra > retry.max_backoff || ra > timeouts.total {
            return None;
        }
        return Some(ra);
    }
    let factor = 1u32.checked_shl(attempt).unwrap_or(u32::MAX);
    let base = retry
        .initial_backoff
        .saturating_mul(factor)
        .min(retry.max_backoff);
    if base.is_zero() {
        return Some(Duration::ZERO);
    }
    // Scale in [75%, 100%] of `base` (using u128 nanos to avoid overflow).
    let base_nanos = base.as_nanos();
    let quarter = base_nanos / 4;
    let rand_part = quarter.saturating_mul(u128::from(jitter_sample(attempt) & 0xff)) / 255;
    let jittered_nanos = base_nanos - quarter + rand_part;
    let secs = (jittered_nanos / 1_000_000_000) as u64;
    let sub_nanos = (jittered_nanos % 1_000_000_000) as u32;
    Some(Duration::new(secs, sub_nanos).min(retry.max_backoff))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a6_compute_backoff_jitter_bounds_and_retry_after_preservation() {
        let retry = RetryConfig {
            max_retries: 5,
            initial_backoff: Duration::from_millis(100),
            max_backoff: Duration::from_millis(500),
            retry_on_empty_response: false,
        };
        let timeouts = TimeoutConfig {
            total: Duration::from_secs(10),
            first_chunk: Duration::from_secs(5),
            idle: Duration::from_secs(5),
        };

        // 1. Exponential base & bounded [75%, 100%] jitter never exceeds max_backoff.
        for (attempt, expected_base_ms) in [(0, 100u128), (1, 200), (2, 400), (3, 500), (100, 500)]
        {
            let base_nanos = expected_base_ms * 1_000_000;
            let min_nanos = base_nanos - base_nanos / 4;
            let mut seen = std::collections::BTreeSet::new();
            for _ in 0..64 {
                let d = compute_backoff(attempt, None, retry, timeouts)
                    .expect("without Retry-After, backoff must be Some");
                assert!(
                    d <= retry.max_backoff,
                    "attempt={attempt}: {d:?} exceeded max_backoff {:?}",
                    retry.max_backoff
                );
                let nanos = d.as_nanos();
                assert!(
                    (min_nanos..=base_nanos).contains(&nanos),
                    "attempt={attempt}: {nanos}ns outside [{min_nanos}ns, {base_nanos}ns]"
                );
                seen.insert(nanos);
            }
            assert!(
                seen.len() > 1,
                "attempt={attempt}: expected jitter variation across 64 samples"
            );
        }

        // 2. Zero initial backoff produces Duration::ZERO.
        let zero_retry = RetryConfig {
            initial_backoff: Duration::ZERO,
            max_backoff: Duration::from_millis(100),
            ..retry
        };
        assert_eq!(
            compute_backoff(0, None, zero_retry, timeouts),
            Some(Duration::ZERO)
        );

        // 3. Server Retry-After is honored verbatim (no jitter, no truncation) within budget.
        let exact_ra = Duration::from_millis(321);
        assert_eq!(
            compute_backoff(0, Some(exact_ra), retry, timeouts),
            Some(exact_ra)
        );
        assert_eq!(
            compute_backoff(0, Some(retry.max_backoff), retry, timeouts),
            Some(retry.max_backoff)
        );

        // 4. Server Retry-After exceeding max_backoff or timeouts.total returns None (fail fast).
        assert_eq!(
            compute_backoff(0, Some(Duration::from_millis(501)), retry, timeouts),
            None
        );
        let tight_timeouts = TimeoutConfig {
            total: Duration::from_millis(200),
            ..timeouts
        };
        assert_eq!(
            compute_backoff(0, Some(Duration::from_millis(250)), retry, tight_timeouts),
            None
        );
    }
}
