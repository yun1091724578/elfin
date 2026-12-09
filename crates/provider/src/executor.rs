use crate::adapters::{ApiAdapter, DecoderSink};
use crate::error::{EmptyResponseReason, ProviderError, ProviderErrorKind, Result, TimeoutPhase};
use crate::secret::SecretString;
use crate::sse::{SseItem, SseParser};
pub use crate::stream::CancelGroup;
use crate::stream::EventStreamProducer;
use crate::transform::to_canonical_json_vec;
use crate::transport::{HttpRequest, HttpTransport};
pub use crate::types::StreamLimits;
use crate::types::{
    AssistantMessage, AssistantMessageEvent, Context, Model, RetryConfig, StopReason,
    StreamOptions, TimeoutConfig,
};
use futures_util::StreamExt;
use serde_json::Value;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

const ERROR_BODY_READ_CAP: Duration = Duration::from_secs(5);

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

fn set_abort_reason(slot: &Mutex<Option<ProviderError>>, err: ProviderError) {
    *slot.lock().unwrap_or_else(|e| e.into_inner()) = Some(err);
}

fn event_approx_bytes(ev: &AssistantMessageEvent) -> usize {
    match ev {
        AssistantMessageEvent::Start { partial } => {
            crate::adapters::message_content_bytes(partial).saturating_add(64)
        }
        AssistantMessageEvent::TextStart { .. } | AssistantMessageEvent::ThinkingStart { .. } => 32,
        AssistantMessageEvent::TextDelta { delta, .. }
        | AssistantMessageEvent::ThinkingDelta { delta, .. } => delta.len().saturating_add(32),
        AssistantMessageEvent::TextEnd { content, .. } => content.len().saturating_add(32),
        AssistantMessageEvent::ThinkingEnd {
            content, signature, ..
        } => content
            .len()
            .saturating_add(signature.as_ref().map_or(0, String::len))
            .saturating_add(32),
        AssistantMessageEvent::ToolCallStart { id, name, .. } => {
            id.len().saturating_add(name.len()).saturating_add(32)
        }
        AssistantMessageEvent::ToolCallDelta { delta, .. } => delta.len().saturating_add(64),
        AssistantMessageEvent::ToolCallEnd {
            id,
            name,
            raw_arguments,
            parse_error,
            ..
        } => id
            .len()
            .saturating_add(name.len())
            .saturating_add(raw_arguments.len())
            .saturating_add(parse_error.as_ref().map_or(0, String::len))
            .saturating_add(64),
        AssistantMessageEvent::Done { message, .. } => {
            crate::adapters::message_content_bytes(message).saturating_add(64)
        }
        AssistantMessageEvent::Error {
            message, partial, ..
        } => message
            .len()
            .saturating_add(crate::adapters::message_content_bytes(partial))
            .saturating_add(64),
    }
}

fn check_decoder_limits(
    decoder: &dyn crate::adapters::SseDecoder,
    limits: StreamLimits,
) -> Result<()> {
    let blocks = decoder.block_count();
    if blocks > limits.max_content_blocks {
        return Err(ProviderError::new(
            ProviderErrorKind::Protocol,
            format!(
                "stream content blocks ({blocks}) exceeded maximum allowed limit of {}",
                limits.max_content_blocks
            ),
        ));
    }
    let bytes = decoder.accumulated_bytes();
    if bytes > limits.max_total_message_bytes {
        return Err(ProviderError::new(
            ProviderErrorKind::Protocol,
            format!(
                "accumulated response size ({bytes} bytes) exceeded maximum allowed limit of {} bytes",
                limits.max_total_message_bytes
            ),
        ));
    }
    Ok(())
}

pub struct RunStreamParams {
    pub transport: Arc<dyn HttpTransport>,
    pub adapter: Arc<dyn ApiAdapter>,
    pub model: Model,
    pub context: Context,
    pub options: StreamOptions,
    pub timeouts: TimeoutConfig,
    pub retry: RetryConfig,
    pub limits: StreamLimits,
    pub api_key: Option<SecretString>,
    pub cancel_group: CancelGroup,
    pub producer: EventStreamProducer,
}

pub async fn run_stream(params: RunStreamParams) {
    let RunStreamParams {
        transport,
        adapter,
        model,
        context,
        options,
        timeouts,
        retry,
        limits,
        api_key,
        cancel_group,
        mut producer,
    } = params;
    if let Err(err) = validate_extra_body(&options.extra_body) {
        producer
            .finish_err(err, AssistantMessage::empty_for(&model))
            .await;
        return;
    }
    let built = match adapter.build_request(&model, &context, &options, api_key.as_ref()) {
        Ok(b) => b,
        Err(err) => {
            producer
                .finish_err(err, AssistantMessage::empty_for(&model))
                .await;
            return;
        }
    };

    let mut payload = built.payload;
    if !options.extra_body.is_empty() {
        if let Some(obj) = payload.as_object_mut() {
            for (k, v) in &options.extra_body {
                obj.insert(k.clone(), v.clone());
            }
        }
    }
    if let Some(hook) = &options.on_payload {
        hook(&model, &mut payload);
    }
    let body_bytes = match to_canonical_json_vec(&payload) {
        Ok(b) => b,
        Err(e) => {
            producer
                .finish_err(
                    ProviderError::new(
                        ProviderErrorKind::Protocol,
                        format!("failed to serialize request payload: {e}"),
                    ),
                    AssistantMessage::empty_for(&model),
                )
                .await;
            return;
        }
    };

    let mut request = HttpRequest {
        url: built.url,
        headers: built.headers,
        body: bytes::Bytes::from(body_bytes),
    };

    let max_retries = retry.max_retries;
    let mut attempt: u32 = 0;
    let mut stripped_stream_options = false;

    loop {
        if cancel_group.is_cancelled() {
            producer
                .finish_err(
                    ProviderError::cancelled("request cancelled before attempt"),
                    AssistantMessage::empty_for(&model),
                )
                .await;
            return;
        }

        let outcome = run_single_attempt(
            AttemptParams {
                transport: &transport,
                adapter: &adapter,
                model: &model,
                request: &request,
                timeouts,
                limits,
                cancel: &cancel_group,
            },
            &mut producer,
        )
        .await;

        match outcome {
            Ok(final_msg) => {
                producer.finish_ok(final_msg).await;
                return;
            }
            Err((err, partial)) => {
                if !producer.has_emitted_content()
                    && !cancel_group.is_cancelled()
                    && !stripped_stream_options
                    && err.is_stream_options_rejected()
                    && payload
                        .as_object_mut()
                        .and_then(|obj| obj.remove("stream_options"))
                        .is_some()
                {
                    stripped_stream_options = true;
                    match to_canonical_json_vec(&payload) {
                        Ok(b) => {
                            request.body = bytes::Bytes::from(b);
                            continue;
                        }
                        Err(e) => {
                            producer
                                .finish_err(
                                    ProviderError::new(
                                        ProviderErrorKind::Protocol,
                                        format!("failed to serialize request payload: {e}"),
                                    ),
                                    partial,
                                )
                                .await;
                            return;
                        }
                    }
                }

                let can_retry = !producer.has_emitted_content()
                    && !cancel_group.is_cancelled()
                    && attempt < max_retries
                    && err.is_retryable_before_first_chunk(retry.retry_on_empty_response);

                if !can_retry {
                    producer.finish_err(err, partial).await;
                    return;
                }

                // Honor server-mandated Retry-After strictly: never truncate to retry early.
                // If Retry-After exceeds our retry wait budget (max_backoff or total timeout),
                // surface the RateLimited error immediately with retry_after intact.
                let Some(delay) = compute_backoff(attempt, err.retry_after, retry, timeouts) else {
                    producer.finish_err(err, partial).await;
                    return;
                };
                attempt += 1;
                if !sleep_cancellable(delay, &cancel_group).await {
                    producer
                        .finish_err(
                            ProviderError::cancelled("request cancelled during retry backoff"),
                            partial,
                        )
                        .await;
                    return;
                }
            }
        }
    }
}

/// Upper bound on any single timeout duration (1 year) so `Instant::now() + duration` and
/// Tokio timer wheel registrations never overflow or panic on any platform.
const MAX_SAFE_TIMEOUT: Duration = Duration::from_secs(365 * 24 * 3600);

/// Upper bound on pre-first-chunk retry count so a misconfigured or untrusted JSON caller cannot
/// trigger an unbounded retry loop.
pub(crate) const MAX_SAFE_RETRIES: u32 = 16;

/// Upper bound on error response bodies buffered into memory (256 KiB).
const MAX_ERROR_BODY_BYTES: usize = 256 * 1024;

async fn read_stream_to_text(body: &mut crate::transport::ByteStream) -> Result<String> {
    let mut buf = Vec::new();
    while let Some(chunk) = body.next().await {
        let chunk = chunk?;
        let remaining = MAX_ERROR_BODY_BYTES.saturating_sub(buf.len());
        if remaining == 0 {
            break;
        }
        let take = chunk.len().min(remaining);
        buf.extend_from_slice(&chunk[..take]);
        if buf.len() >= MAX_ERROR_BODY_BYTES {
            break;
        }
    }
    Ok(String::from_utf8_lossy(&buf).into_owned())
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

struct AttemptParams<'a> {
    transport: &'a Arc<dyn HttpTransport>,
    adapter: &'a Arc<dyn ApiAdapter>,
    model: &'a Model,
    request: &'a HttpRequest,
    timeouts: TimeoutConfig,
    limits: StreamLimits,
    cancel: &'a CancelGroup,
}

#[allow(clippy::result_large_err)]
async fn run_single_attempt(
    params: AttemptParams<'_>,
    producer: &mut EventStreamProducer,
) -> std::result::Result<AssistantMessage, (ProviderError, AssistantMessage)> {
    let AttemptParams {
        transport,
        adapter,
        model,
        request,
        timeouts,
        limits,
        cancel,
    } = params;
    let started = Instant::now();
    let total_deadline = started.checked_add(timeouts.total).ok_or_else(|| {
        (
            ProviderError::new(
                ProviderErrorKind::BadRequest,
                "timeout `total` exceeds Instant range",
            ),
            AssistantMessage::empty_for(model),
        )
    })?;
    let raw_first_deadline = started.checked_add(timeouts.first_chunk).ok_or_else(|| {
        (
            ProviderError::new(
                ProviderErrorKind::BadRequest,
                "timeout `first_chunk` exceeds Instant range",
            ),
            AssistantMessage::empty_for(model),
        )
    })?;
    let (send_budget, send_phase) = if total_deadline <= raw_first_deadline {
        (remaining_until(total_deadline), TimeoutPhase::Total)
    } else {
        (
            remaining_until(raw_first_deadline),
            TimeoutPhase::FirstChunk,
        )
    };

    let abort_reason: Arc<Mutex<Option<ProviderError>>> = Arc::new(Mutex::new(None));
    let resp = {
        let send_fut = transport.send_with_abort_reason(request.clone(), Arc::clone(&abort_reason));
        tokio::pin!(send_fut);
        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                let err = ProviderError::new(ProviderErrorKind::Cancelled, "stream cancelled");
                set_abort_reason(&abort_reason, err.clone());
                Err(err)
            }
            res = &mut send_fut => res,
            _ = tokio::time::sleep(send_budget) => {
                let err = ProviderError::timeout(
                    send_phase,
                    format!("stream timed out during {send_phase:?} phase"),
                );
                set_abort_reason(&abort_reason, err.clone());
                Err(err)
            }
        };
        // `send_fut` drops here strictly AFTER `abort_reason` has been populated for this request.
        outcome
    }
    .map_err(|e| (e, AssistantMessage::empty_for(model)))?;

    if !(200..300).contains(&resp.status) {
        let status = resp.status;
        let retry_after = resp.retry_after();
        // Bounded read of the error body; if reading times out or errors (non-cancel),
        // preserve the already-received HTTP status and Retry-After header!
        let read_budget = timeouts
            .idle
            .min(ERROR_BODY_READ_CAP)
            .min(remaining_until(total_deadline));
        let mut err_body = resp.body;
        let body_text = match race_timeout_cancel(
            read_stream_to_text(&mut err_body),
            read_budget,
            TimeoutPhase::Idle,
            cancel,
        )
        .await
        {
            Ok(Ok(text)) => text,
            Ok(Err(err)) if matches!(err.kind, ProviderErrorKind::Cancelled) => {
                set_abort_reason(&abort_reason, err.clone());
                drop(err_body);
                return Err((err, AssistantMessage::empty_for(model)));
            }
            Ok(Err(_)) => String::new(),
            Err(err) if matches!(err.kind, ProviderErrorKind::Cancelled) => {
                set_abort_reason(&abort_reason, err.clone());
                drop(err_body);
                return Err((err, AssistantMessage::empty_for(model)));
            }
            Err(err) => {
                set_abort_reason(&abort_reason, err);
                drop(err_body);
                String::new()
            }
        };
        return Err((
            ProviderError::from_http_status(status, &body_text, retry_after),
            AssistantMessage::empty_for(model),
        ));
    }

    // Handle any explicit non-SSE HTTP 2xx content-type fail-closed:
    // - `application/json` / `*+json` (e.g. `application/problem+json`): parse structured error
    //   envelope if present, otherwise return non-retryable `Protocol`.
    // - Any other explicit non-SSE media type (e.g. `text/html` WAF/login page, `text/plain`,
    //   `application/xml`): check for embedded JSON error envelope, otherwise fail closed with
    //   non-retryable `Protocol` (never fall into `SseParser` -> retryable `EmptyResponse`).
    // - Missing/empty `content-type` header remains tolerated as SSE for legacy/minimal endpoints.
    let explicit_media_type = resp.header("content-type").and_then(|ct| {
        let media = ct.split(';').next().unwrap_or("").trim();
        if media.is_empty() {
            None
        } else {
            Some(media.to_ascii_lowercase())
        }
    });
    if !resp.is_sse() {
        if let Some(media_type) = explicit_media_type {
            let retry_after = resp.retry_after();
            let rem_total = remaining_until(total_deadline);
            let idle_cap = timeouts.idle.min(ERROR_BODY_READ_CAP);
            let (read_budget, phase) = if rem_total <= idle_cap {
                (rem_total, TimeoutPhase::Total)
            } else {
                (idle_cap, TimeoutPhase::Idle)
            };
            let mut non_sse_body = resp.body;
            let body_text = match race_timeout_cancel(
                read_stream_to_text(&mut non_sse_body),
                read_budget,
                phase,
                cancel,
            )
            .await
            {
                Ok(res) => res.map_err(|e| (e, AssistantMessage::empty_for(model)))?,
                Err(err) => {
                    set_abort_reason(&abort_reason, err.clone());
                    drop(non_sse_body);
                    return Err((err, AssistantMessage::empty_for(model)));
                }
            };

            if let Ok(v) = serde_json::from_str::<Value>(&body_text) {
                let has_error = v.get("error").is_some_and(|e| {
                    !e.is_null()
                        && !matches!(e, Value::Bool(false))
                        && !matches!(e, Value::String(s) if s.trim().is_empty())
                });
                if has_error {
                    let snippet = elfin_ir::redact_secrets_in_text(
                        &body_text.chars().take(256).collect::<String>(),
                    );
                    let fallback_msg = format!("HTTP {} error payload: {snippet}", resp.status);
                    let err = ProviderError::from_sse_error_object(&v, &fallback_msg)
                        .with_retry_after(retry_after);
                    return Err((err, AssistantMessage::empty_for(model)));
                }
            }
            let snippet =
                elfin_ir::redact_secrets_in_text(&body_text.chars().take(256).collect::<String>());
            return Err((
                ProviderError::new(
                    ProviderErrorKind::Protocol,
                    format!("expected text/event-stream response, got {media_type}: {snippet}"),
                ),
                AssistantMessage::empty_for(model),
            ));
        }
    }

    let mut body = resp.body;
    let mut parser = SseParser::with_all_limits(
        limits.max_sse_line_bytes,
        limits.max_sse_event_bytes,
        limits.max_sse_meta_bytes,
    );
    let mut decoder = adapter.new_decoder(model);
    let mut sink = DecoderSink::with_max_content_blocks(limits.max_content_blocks);
    let mut pending_events: Vec<AssistantMessageEvent> = Vec::new();
    let mut sse_items_buf: Vec<SseItem> = Vec::new();
    let mut pending_bytes: usize = 0;
    let mut emitted_start = false;
    let mut saw_any_chunk = false;

    'stream_loop: loop {
        let rem_total = remaining_until(total_deadline);
        if rem_total.is_zero() {
            let err = ProviderError::timeout(
                TimeoutPhase::Total,
                format!(
                    "provider timeout during Total (total limit {:?} exceeded)",
                    timeouts.total
                ),
            );
            set_abort_reason(&abort_reason, err.clone());
            return Err((err, decoder.partial_message()));
        }
        let (step_budget, phase) = if saw_any_chunk {
            if rem_total <= timeouts.idle {
                (rem_total, TimeoutPhase::Total)
            } else {
                (timeouts.idle, TimeoutPhase::Idle)
            }
        } else if total_deadline <= raw_first_deadline {
            (rem_total, TimeoutPhase::Total)
        } else {
            let rem_first = remaining_until(raw_first_deadline);
            if rem_first.is_zero() {
                let err = ProviderError::timeout(
                    TimeoutPhase::FirstChunk,
                    "first chunk timeout exceeded",
                );
                set_abort_reason(&abort_reason, err.clone());
                return Err((err, decoder.partial_message()));
            } else {
                (rem_first, TimeoutPhase::FirstChunk)
            }
        };

        let next_item = race_timeout_cancel(body.next(), step_budget, phase, cancel)
            .await
            .map_err(|mut e| {
                if matches!(
                    e.kind,
                    ProviderErrorKind::Timeout {
                        phase: TimeoutPhase::Total
                    }
                ) {
                    e.message = format!(
                        "provider timeout during Total (total limit {:?} exceeded)",
                        timeouts.total
                    );
                }
                set_abort_reason(&abort_reason, e.clone());
                (e, decoder.partial_message())
            })?;

        match next_item {
            Some(Ok(bytes)) => {
                if bytes.is_empty() {
                    continue;
                }
                saw_any_chunk = true;
                // Step in bounded 4 KiB slices reusing a single `sse_items_buf` via
                // `push_checked_each` so a huge HTTP chunk packed with tiny `data:\n\n` frames
                // cannot amplify peak memory or allocate per slice before limits/backpressure run.
                const PARSE_SLICE_BYTES: usize = 4 * 1024;
                for slice in bytes.chunks(PARSE_SLICE_BYTES) {
                    sse_items_buf.clear();
                    parser
                        .push_checked_each(slice, |item| {
                            sse_items_buf.push(item);
                            Ok(true)
                        })
                        .map_err(|err| {
                            set_abort_reason(&abort_reason, err.clone());
                            (err, decoder.partial_message())
                        })?;
                    for item in sse_items_buf.drain(..) {
                        match item {
                            SseItem::Comment(_) => {
                                // Heartbeat received; loop iteration naturally resets idle timer.
                            }
                            SseItem::Event(ev) => {
                                if let Err(err) = decoder.on_event(&ev, &mut sink) {
                                    set_abort_reason(&abort_reason, err.clone());
                                    return Err((err, decoder.partial_message()));
                                }
                                if let Err(err) = check_decoder_limits(decoder.as_ref(), limits) {
                                    set_abort_reason(&abort_reason, err.clone());
                                    return Err((err, decoder.partial_message()));
                                }
                                let new_has_substantive = sink
                                    .events
                                    .iter()
                                    .any(AssistantMessageEvent::is_substantive);
                                let start_partial = if !emitted_start && new_has_substantive {
                                    Some(decoder.partial_message())
                                } else {
                                    None
                                };
                                if let Err(err) = flush_buffered_events(
                                    &mut sink,
                                    &mut FlushBufferState {
                                        pending_events: &mut pending_events,
                                        pending_bytes: &mut pending_bytes,
                                        emitted_start: &mut emitted_start,
                                    },
                                    FlushEventMeta {
                                        limits,
                                        new_has_substantive,
                                        start_partial,
                                        total_deadline,
                                    },
                                    producer,
                                    cancel,
                                )
                                .await
                                {
                                    set_abort_reason(&abort_reason, err.clone());
                                    return Err((err, decoder.partial_message()));
                                }
                                if decoder.is_done() {
                                    // Protocol terminal frame received; complete immediately without
                                    // waiting for HTTP keep-alive EOF.
                                    break 'stream_loop;
                                }
                            }
                        }
                    }
                }
            }
            Some(Err(err)) => {
                return Err((err, decoder.partial_message()));
            }
            None => {
                // Stream reached HTTP EOF. Process any trailing buffered SSE event directly via
                // `finish_checked_each` without allocating an intermediate `Vec<SseItem>`.
                parser
                    .finish_checked_each(|item| {
                        if let SseItem::Event(ev) = item {
                            decoder.on_event(&ev, &mut sink)?;
                            check_decoder_limits(decoder.as_ref(), limits)?;
                        }
                        Ok(true)
                    })
                    .map_err(|err| {
                        set_abort_reason(&abort_reason, err.clone());
                        (err, decoder.partial_message())
                    })?;
                // Only close remaining open blocks on EOF if a protocol terminal frame was
                // received; on premature truncated EOF, keep incomplete tool calls open so
                // we never emit a bogus `ToolCallEnd` before `Error(Protocol)`.
                if decoder.is_done() {
                    if let Err(err) = decoder.on_eof(&mut sink) {
                        set_abort_reason(&abort_reason, err.clone());
                        return Err((err, decoder.partial_message()));
                    }
                }
                // Always flush valid stream events parsed at EOF (e.g. a compatible endpoint
                // sending text + `finish_reason: "stop"` in the final frame without `[DONE]`).
                // Placeholder-only frames remain buffered and are discarded if the response is empty.
                if !sink.events.is_empty() {
                    let new_has_substantive = sink
                        .events
                        .iter()
                        .any(AssistantMessageEvent::is_substantive);
                    let start_partial = if !emitted_start && new_has_substantive {
                        Some(decoder.partial_message())
                    } else {
                        None
                    };
                    if let Err(err) = flush_buffered_events(
                        &mut sink,
                        &mut FlushBufferState {
                            pending_events: &mut pending_events,
                            pending_bytes: &mut pending_bytes,
                            emitted_start: &mut emitted_start,
                        },
                        FlushEventMeta {
                            limits,
                            new_has_substantive,
                            start_partial,
                            total_deadline,
                        },
                        producer,
                        cancel,
                    )
                    .await
                    {
                        set_abort_reason(&abort_reason, err.clone());
                        return Err((err, decoder.partial_message()));
                    }
                }
                break;
            }
        }
    }

    // Explicitly drop the HTTP response body stream before finalizing so the connection
    // is released promptly even if downstream consumers are slow.
    drop(body);

    let (final_msg, saw_terminal) = decoder.finish();

    // 1. Empty Response precision handling:
    //    - Completely empty & not an explicit refusal/content_filter -> EmptyResponse error
    //      (PrematureEof if no terminal event, NoContent if terminal event arrived with 0 content).
    //      Any buffered placeholder events (`TextStart`/`TextEnd`) are dropped without leaking!
    //    - Thinking-only (has Thinking block + usage, no visible text/tool) -> NOT empty; returns Done.
    if final_msg.is_completely_empty() {
        if saw_terminal
            && (matches!(
                final_msg.stop_reason,
                StopReason::Refusal | StopReason::ContentFilter
            ) || (final_msg.stop_reason == StopReason::Length && final_msg.usage.output > 0))
        {
            if let Err(err) = flush_final_pending(
                &mut pending_events,
                &mut emitted_start,
                &final_msg,
                producer,
                cancel,
                total_deadline,
            )
            .await
            {
                return Err((err, final_msg));
            }
            return Ok(final_msg);
        }

        let (reason, msg) = if !saw_terminal {
            (
                EmptyResponseReason::PrematureEof,
                "upstream stream ended (EOF) with empty response and no terminal event",
            )
        } else {
            (
                EmptyResponseReason::NoContent,
                "upstream completed with zero content blocks",
            )
        };
        return Err((ProviderError::empty_response(reason, msg), final_msg));
    }

    // 2. Non-empty truncated EOF (no protocol terminal event) MUST fail with Error preserving partial,
    //    never masquerading as a successful Stop.
    if !saw_terminal {
        return Err((
            ProviderError::new(
                ProviderErrorKind::Protocol,
                "upstream stream ended (EOF) before protocol terminal event; partial output preserved",
            ),
            final_msg,
        ));
    }

    // 3. Flush any remaining buffered events (e.g. encrypted-only Thinking block) before Done.
    if let Err(err) = flush_final_pending(
        &mut pending_events,
        &mut emitted_start,
        &final_msg,
        producer,
        cancel,
        total_deadline,
    )
    .await
    {
        return Err((err, final_msg));
    }

    Ok(final_msg)
}

struct FlushBufferState<'a> {
    pending_events: &'a mut Vec<AssistantMessageEvent>,
    pending_bytes: &'a mut usize,
    emitted_start: &'a mut bool,
}

struct FlushEventMeta {
    limits: StreamLimits,
    new_has_substantive: bool,
    start_partial: Option<AssistantMessage>,
    total_deadline: Instant,
}

async fn flush_buffered_events(
    sink: &mut DecoderSink,
    buf: &mut FlushBufferState<'_>,
    meta: FlushEventMeta,
    producer: &mut EventStreamProducer,
    cancel: &CancelGroup,
) -> Result<()> {
    let pending_events = &mut *buf.pending_events;
    let pending_bytes = &mut *buf.pending_bytes;
    let emitted_start = &mut *buf.emitted_start;
    let FlushEventMeta {
        limits,
        new_has_substantive,
        start_partial,
        total_deadline,
    } = meta;
    if sink.events.is_empty() {
        return Ok(());
    }
    if !*emitted_start && !new_has_substantive {
        for ev in sink.events.drain(..) {
            let approx = event_approx_bytes(&ev);
            *pending_bytes = pending_bytes.saturating_add(approx);
            pending_events.push(ev);
            if pending_events.len() > limits.max_pending_events
                || *pending_bytes > limits.max_pending_bytes
            {
                pending_events.clear();
                *pending_bytes = 0;
                return Err(ProviderError::new(
                    ProviderErrorKind::Protocol,
                    format!(
                        "pre-start pending event buffer exceeded limit (max_events={}, max_bytes={})",
                        limits.max_pending_events, limits.max_pending_bytes
                    ),
                ));
            }
        }
        return Ok(());
    }
    pending_events.append(&mut sink.events);
    *pending_bytes = 0;

    if let Some(partial) = start_partial {
        *emitted_start = true;
        producer
            .emit_cancellable(
                AssistantMessageEvent::Start { partial },
                cancel,
                total_deadline,
            )
            .await?;
    }
    for ev in pending_events.drain(..) {
        producer
            .emit_cancellable(ev, cancel, total_deadline)
            .await?;
    }
    Ok(())
}

async fn flush_final_pending(
    pending_events: &mut Vec<AssistantMessageEvent>,
    emitted_start: &mut bool,
    final_msg: &AssistantMessage,
    producer: &mut EventStreamProducer,
    cancel: &CancelGroup,
    total_deadline: Instant,
) -> Result<()> {
    if !*emitted_start {
        *emitted_start = true;
        producer
            .emit_cancellable(
                AssistantMessageEvent::Start {
                    partial: final_msg.clone(),
                },
                cancel,
                total_deadline,
            )
            .await?;
    }
    for ev in pending_events.drain(..) {
        producer
            .emit_cancellable(ev, cancel, total_deadline)
            .await?;
    }
    Ok(())
}

fn remaining_until(deadline: Instant) -> Duration {
    deadline.saturating_duration_since(Instant::now())
}

async fn race_timeout_cancel<F, T>(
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

async fn sleep_cancellable(duration: Duration, cancel: &CancelGroup) -> bool {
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
fn compute_backoff(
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
