use std::collections::BTreeMap;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

/// Parse retry delay from standard HTTP `Retry-After-Ms` / `Retry-After` headers and, when
/// `status == 429`, vendor-specific rate-limit reset headers.
///
/// Precedence:
/// 1. `retry-after-ms` (sub-second millisecond precision, e.g. OpenAI / Azure) — honored on any
///    retryable response (including `429` and `503`).
/// 2. `retry-after` (RFC 9110 delay-seconds or IMF-fixdate HTTP-date) — honored on any retryable
///    response (including `429` and `503`).
/// 3. **HTTP `429` only** — OpenAI `x-ratelimit-reset-requests` / `x-ratelimit-reset-tokens`
///    (duration syntax like `500ms`, `1.5s`, `2m3s`, `1h2m3s`).
/// 4. **HTTP `429` only** — Anthropic `anthropic-ratelimit-requests-reset` /
///    `anthropic-ratelimit-tokens-reset` / `anthropic-ratelimit-input-tokens-reset` /
///    `anthropic-ratelimit-output-tokens-reset` (RFC 3339 timestamp delta from `now`).
///
/// Vendor reset bucket selection:
/// - Buckets whose matching `*-remaining` header is `0` are treated as exhausted; if any bucket is
///   exhausted, ONLY exhausted buckets are considered (ignoring healthy buckets).
/// - Buckets whose matching `*-remaining` header is `> 0` are healthy and ignored.
/// - When no `*-remaining` header identifies an exhausted bucket, takes the `.min()` among
///   unknown-remaining buckets with strictly positive durations (never blindly `.max()`).
/// - `Duration::ZERO` from `Retry-After`, `Retry-After-Ms`, or vendor reset headers (e.g. `"0"`,
///   `"0.0"`, `"0s"`) is treated as `None` so callers fall back to normal exponential backoff
///   instead of 0ms hot-spinning.
pub fn parse_retry_after_headers_for_status(
    status: u16,
    headers: &BTreeMap<String, String>,
    now: SystemTime,
) -> Option<Duration> {
    if let Some(raw) = find_header_ci(headers, "retry-after-ms") {
        if let Some(dur) = parse_retry_after_ms(raw) {
            return Some(dur);
        }
    }
    if let Some(raw) = find_header_ci(headers, "retry-after") {
        if let Some(dur) = parse_retry_after(raw, now) {
            return Some(dur);
        }
    }
    if status != 429 {
        return None;
    }
    parse_vendor_rate_limit_headers(headers, now)
}

/// Parse retry delay assuming HTTP `429` (standard `Retry-After-*` + vendor rate-limit headers).
pub fn parse_retry_after_headers(
    headers: &BTreeMap<String, String>,
    now: SystemTime,
) -> Option<Duration> {
    parse_retry_after_headers_for_status(429, headers, now)
}

fn select_vendor_reset_duration(
    buckets: &[(&str, &str)],
    headers: &BTreeMap<String, String>,
    parse_reset: impl Fn(&str) -> Option<Duration>,
) -> Option<Duration> {
    let mut saw_exhausted = false;
    let mut exhausted_max: Option<Duration> = None;
    let mut unknown_min: Option<Duration> = None;

    for &(reset_hdr, remaining_hdr) in buckets {
        let remaining =
            find_header_ci(headers, remaining_hdr).and_then(|v| v.trim().parse::<u64>().ok());
        let reset_dur = find_header_ci(headers, reset_hdr)
            .and_then(&parse_reset)
            .filter(|d| !d.is_zero());
        match remaining {
            Some(0) => {
                saw_exhausted = true;
                if let Some(dur) = reset_dur {
                    exhausted_max = Some(exhausted_max.map_or(dur, |cur| cur.max(dur)));
                }
            }
            Some(_) => {
                // Healthy bucket (`remaining > 0`): never use its reset window as retry delay.
            }
            None => {
                if let Some(dur) = reset_dur {
                    unknown_min = Some(unknown_min.map_or(dur, |cur| cur.min(dur)));
                }
            }
        }
    }

    if saw_exhausted {
        exhausted_max
    } else {
        unknown_min
    }
}

fn parse_vendor_rate_limit_headers(
    headers: &BTreeMap<String, String>,
    now: SystemTime,
) -> Option<Duration> {
    const OPENAI_BUCKETS: &[(&str, &str)] = &[
        (
            "x-ratelimit-reset-requests",
            "x-ratelimit-remaining-requests",
        ),
        ("x-ratelimit-reset-tokens", "x-ratelimit-remaining-tokens"),
    ];
    const ANTHROPIC_BUCKETS: &[(&str, &str)] = &[
        (
            "anthropic-ratelimit-requests-reset",
            "anthropic-ratelimit-requests-remaining",
        ),
        (
            "anthropic-ratelimit-tokens-reset",
            "anthropic-ratelimit-tokens-remaining",
        ),
        (
            "anthropic-ratelimit-input-tokens-reset",
            "anthropic-ratelimit-input-tokens-remaining",
        ),
        (
            "anthropic-ratelimit-output-tokens-reset",
            "anthropic-ratelimit-output-tokens-remaining",
        ),
    ];

    if let Some(dur) = select_vendor_reset_duration(OPENAI_BUCKETS, headers, parse_vendor_duration)
    {
        return Some(dur);
    }
    select_vendor_reset_duration(ANTHROPIC_BUCKETS, headers, |raw| {
        parse_rfc3339_timestamp(raw).and_then(|target| target.duration_since(now).ok())
    })
}

fn find_header_ci<'a>(headers: &'a BTreeMap<String, String>, name: &str) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k.eq_ignore_ascii_case(name))
        .map(|(_, v)| v.as_str())
}

/// Parse `Retry-After-Ms` header value (strictly positive integer or floating-point milliseconds).
pub fn parse_retry_after_ms(raw: &str) -> Option<Duration> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    if let Ok(ms) = trimmed.parse::<u64>() {
        return (ms > 0).then(|| Duration::from_millis(ms));
    }
    let ms_f = trimmed.parse::<f64>().ok()?;
    if !ms_f.is_finite() || ms_f <= 0.0 {
        return None;
    }
    Duration::try_from_secs_f64(ms_f / 1_000.0)
        .ok()
        .filter(|d| !d.is_zero())
}

/// Parse RFC 9110 §10.2.3 `Retry-After` value (strictly positive delay-seconds or future IMF-fixdate HTTP-date).
pub fn parse_retry_after(raw: &str, now: SystemTime) -> Option<Duration> {
    let trimmed = raw.trim();
    if let Ok(secs) = trimmed.parse::<u64>() {
        return (secs > 0).then(|| Duration::from_secs(secs));
    }
    if let Ok(secs_f) = trimmed.parse::<f64>() {
        if secs_f.is_finite() && secs_f > 0.0 {
            return Duration::try_from_secs_f64(secs_f)
                .ok()
                .filter(|d| !d.is_zero());
        }
        return None;
    }
    let target = parse_http_date(trimmed)?;
    target.duration_since(now).ok().filter(|d| !d.is_zero())
}

/// Parse OpenAI-style compound rate-limit reset duration strings such as `500ms`, `1.5s`,
/// `2m3s`, `1h2m3s`, or `250us`.
pub fn parse_vendor_duration(raw: &str) -> Option<Duration> {
    let mut rest = raw.trim();
    if rest.is_empty() {
        return None;
    }
    let mut total = Duration::ZERO;
    let mut parsed_any = false;
    while !rest.is_empty() {
        let mut num_end = 0usize;
        let mut saw_digit = false;
        let mut saw_dot = false;
        for (i, b) in rest.bytes().enumerate() {
            if b.is_ascii_digit() {
                saw_digit = true;
                num_end = i + 1;
            } else if b == b'.' && !saw_dot {
                saw_dot = true;
                num_end = i + 1;
            } else {
                break;
            }
        }
        if !saw_digit || num_end == 0 {
            return None;
        }
        let num_str = &rest[..num_end];
        let val: f64 = num_str.parse().ok()?;
        if !val.is_finite() || val < 0.0 {
            return None;
        }
        rest = &rest[num_end..];

        let unit_end = rest
            .char_indices()
            .find(|&(_, ch)| ch.is_ascii_digit() || ch == '.')
            .map_or(rest.len(), |(i, _)| i);
        let unit = &rest[..unit_end];
        let secs_multiplier = match unit {
            "ns" => 1e-9,
            "us" | "µs" | "μs" => 1e-6,
            "ms" => 1e-3,
            "s" => 1.0,
            "m" => 60.0,
            "h" => 3_600.0,
            "d" => 86_400.0,
            _ => return None,
        };
        let seg_secs = val * secs_multiplier;
        if !seg_secs.is_finite() || seg_secs < 0.0 {
            return None;
        }
        let seg = Duration::try_from_secs_f64(seg_secs).ok()?;
        total = total.checked_add(seg)?;
        rest = &rest[unit_end..];
        parsed_any = true;
    }
    parsed_any.then_some(total)
}

/// Parse an RFC 3339 timestamp (e.g. `2026-04-12T10:15:30Z`, `2026-04-12T10:15:30.250Z`,
/// or `2026-04-12T12:15:30+02:00`) into `SystemTime` using pure `std`.
pub fn parse_rfc3339_timestamp(raw: &str) -> Option<SystemTime> {
    let s = raw.trim();
    if !s.is_ascii() {
        return None;
    }
    let bytes = s.as_bytes();
    if bytes.len() < 20 {
        return None;
    }
    if bytes[4] != b'-'
        || bytes[7] != b'-'
        || !matches!(bytes[10], b'T' | b't' | b' ')
        || bytes[13] != b':'
        || bytes[16] != b':'
    {
        return None;
    }
    let year = parse_ascii_digits(&s[0..4])?;
    let month = parse_ascii_digits(&s[5..7])?;
    let day = parse_ascii_digits(&s[8..10])?;
    let hour = parse_ascii_digits(&s[11..13])?;
    let min = parse_ascii_digits(&s[14..16])?;
    let sec = parse_ascii_digits(&s[17..19])?;

    let max_day = days_in_month(year, month)?;
    if !(1..=max_day).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }

    let mut rest = &s[19..];
    let mut nanos: u32 = 0;
    if let Some(after_dot) = rest.strip_prefix('.') {
        let frac_end = after_dot
            .bytes()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(after_dot.len());
        if frac_end == 0 {
            return None;
        }
        let frac = &after_dot[..frac_end];
        let mut scale = 100_000_000u32;
        for b in frac.bytes().take(9) {
            nanos = nanos.checked_add(u32::from(b - b'0').checked_mul(scale)?)?;
            scale /= 10;
        }
        rest = &after_dot[frac_end..];
    }

    let tz_offset_secs: i64 = if rest.eq_ignore_ascii_case("z") {
        0
    } else {
        let (sign, tz_body) = if let Some(b) = rest.strip_prefix('+') {
            (1i64, b)
        } else {
            (-1i64, rest.strip_prefix('-')?)
        };
        if tz_body.len() != 5 || tz_body.as_bytes()[2] != b':' {
            return None;
        }
        let tz_h = parse_ascii_digits(&tz_body[0..2])?;
        let tz_m = parse_ascii_digits(&tz_body[3..5])?;
        if !(0..=23).contains(&tz_h) || !(0..=59).contains(&tz_m) {
            return None;
        }
        sign.checked_mul(
            tz_h.checked_mul(3_600)?
                .checked_add(tz_m.checked_mul(60)?)?,
        )?
    };

    let days = days_from_civil(year, month, day)?;
    let local_secs = days
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(min.checked_mul(60)?)?
        .checked_add(sec)?;
    let utc_secs = local_secs.checked_sub(tz_offset_secs)?;
    let secs_u64 = u64::try_from(utc_secs).ok()?;
    UNIX_EPOCH.checked_add(Duration::new(secs_u64, nanos))
}

fn parse_ascii_digits(s: &str) -> Option<i64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse::<i64>().ok()
}

/// Parse IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`, RFC 9110 §5.6.7) into `SystemTime`.
fn parse_http_date(s: &str) -> Option<SystemTime> {
    let parts: Vec<&str> = s.split_whitespace().collect();
    if parts.len() != 6 || parts[5] != "GMT" {
        return None;
    }
    if !matches!(
        parts[0],
        "Mon," | "Tue," | "Wed," | "Thu," | "Fri," | "Sat," | "Sun,"
    ) {
        return None;
    }
    if parts[1].len() != 2 || !parts[1].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    if parts[3].len() != 4 || !parts[3].bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    let day: i64 = parts[1].parse().ok()?;
    let month: i64 = match parts[2] {
        "Jan" => 1,
        "Feb" => 2,
        "Mar" => 3,
        "Apr" => 4,
        "May" => 5,
        "Jun" => 6,
        "Jul" => 7,
        "Aug" => 8,
        "Sep" => 9,
        "Oct" => 10,
        "Nov" => 11,
        "Dec" => 12,
        _ => return None,
    };
    let year: i64 = parts[3].parse().ok()?;
    let hms: Vec<&str> = parts[4].split(':').collect();
    if hms.len() != 3
        || hms
            .iter()
            .any(|seg| seg.len() != 2 || !seg.bytes().all(|b| b.is_ascii_digit()))
    {
        return None;
    }
    let hour: i64 = hms[0].parse().ok()?;
    let min: i64 = hms[1].parse().ok()?;
    let sec: i64 = hms[2].parse().ok()?;
    let max_day = days_in_month(year, month)?;
    if !(1..=max_day).contains(&day)
        || !(0..=23).contains(&hour)
        || !(0..=59).contains(&min)
        || !(0..=60).contains(&sec)
    {
        return None;
    }
    let days = days_from_civil(year, month, day)?;
    let total_secs = days
        .checked_mul(86_400)?
        .checked_add(hour.checked_mul(3_600)?)?
        .checked_add(min.checked_mul(60)?)?
        .checked_add(sec)?;
    let secs_u64 = u64::try_from(total_secs).ok()?;
    UNIX_EPOCH.checked_add(Duration::from_secs(secs_u64))
}

fn days_in_month(year: i64, month: i64) -> Option<i64> {
    let is_leap = (year % 4 == 0 && year % 100 != 0) || (year % 400 == 0);
    match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => Some(31),
        4 | 6 | 9 | 11 => Some(30),
        2 => Some(if is_leap { 29 } else { 28 }),
        _ => None,
    }
}

/// Howard Hinnant's civil-from-days inverse: days since 1970-01-01 (checked arithmetic).
fn days_from_civil(year: i64, month: i64, day: i64) -> Option<i64> {
    if !(1970..=9999).contains(&year) {
        return None;
    }
    let y = if month <= 2 {
        year.checked_sub(1)?
    } else {
        year
    };
    let era = y.div_euclid(400);
    let yoe = y.checked_sub(era.checked_mul(400)?)?;
    let m = month;
    let doy = (153i64.checked_mul(if m > 2 { m - 3 } else { m + 9 })? + 2) / 5 + day - 1;
    let doe = yoe
        .checked_mul(365)?
        .checked_add(yoe / 4)?
        .checked_sub(yoe / 100)?
        .checked_add(doy)?;
    era.checked_mul(146_097)?
        .checked_add(doe)?
        .checked_sub(719_468)
}
