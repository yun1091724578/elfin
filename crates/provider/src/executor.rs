use crate::adapters::{ApiAdapter, DecoderSink};
use crate::error::{EmptyResponseReason, ProviderError, ProviderErrorKind, Result, TimeoutPhase};
use crate::secret::SecretString;
use crate::sse::{SseItem, SseParser};
use crate::stream::EventStreamProducer;
use crate::transform::canonicalize_json;
use crate::transport::{HttpRequest, HttpTransport};
use crate::types::{
    AssistantMessage, AssistantMessageEvent, Context, Model, RetryConfig, StopReason,
    StreamOptions, TimeoutConfig,
};
use cordis::core::CancelToken;
use futures_util::StreamExt;
use serde_json::Value;
use std::sync::Arc;
use std::time::{Duration, Instant};

const ERROR_BODY_READ_CAP: Duration = Duration::from_secs(5);

/// Unified memory and framing limits enforced fail-closed (`ProviderErrorKind::Protocol`)
/// across SSE parsing, pre-`Start` event buffering, and cumulative decoded message size.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StreamLimits {
    pub max_sse_line_bytes: usize,
    pub max_sse_event_bytes: usize,
    pub max_sse_meta_bytes: usize,
    pub max_pending_events: usize,
    pub max_pending_bytes: usize,
    pub max_total_message_bytes: usize,
    pub max_content_blocks: usize,
}

impl Default for StreamLimits {
    fn default() -> Self {
        Self {
            max_sse_line_bytes: crate::sse::MAX_SSE_LINE_BYTES,
            max_sse_event_bytes: crate::sse::MAX_SSE_EVENT_BYTES,
            max_sse_meta_bytes: crate::sse::MAX_SSE_META_BYTES,
            max_pending_events: 64,
            max_pending_bytes: 2 * 1024 * 1024,
            max_total_message_bytes: 32 * 1024 * 1024,
            max_content_blocks: crate::adapters::DEFAULT_MAX_CONTENT_BLOCKS,
        }
    }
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

/// Combines caller cancellation, stream-drop cancellation, and Cordis fiber lifecycle cancellation.
#[derive(Clone, Default)]
pub struct CancelGroup {
    tokens: Vec<CancelToken>,
}

impl CancelGroup {
    pub fn new(tokens: impl IntoIterator<Item = CancelToken>) -> Self {
        Self {
            tokens: tokens.into_iter().collect(),
        }
    }

    pub fn is_cancelled(&self) -> bool {
        self.tokens.iter().any(|t| t.is_cancelled())
    }

    pub async fn cancelled(&self) {
        if self.is_cancelled() {
            return;
        }
        if self.tokens.is_empty() {
            std::future::pending::<()>().await;
            return;
        }
        let futs: Vec<_> = self
            .tokens
            .iter()
            .map(|t| Box::pin(t.cancelled()))
            .collect();
        let _ = futures_util::future::select_all(futs).await;
    }
}

#[allow(clippy::too_many_arguments)]
pub async fn run_stream(
    transport: Arc<dyn HttpTransport>,
    adapter: Arc<dyn ApiAdapter>,
    model: Model,
    context: Context,
    options: StreamOptions,
    timeouts: TimeoutConfig,
    retry: RetryConfig,
    api_key: Option<SecretString>,
    cancel_group: CancelGroup,
    mut producer: EventStreamProducer,
) {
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
    let canonical = canonicalize_json(&payload);
    let body_bytes = match serde_json::to_vec(&canonical) {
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

    let request = HttpRequest {
        url: built.url,
        headers: built.headers,
        body: body_bytes,
    };

    let max_retries = retry.max_retries;
    let mut attempt: u32 = 0;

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
            &transport,
            &adapter,
            &model,
            &request,
            timeouts,
            &cancel_group,
            &mut producer,
        )
        .await;

        match outcome {
            Ok(final_msg) => {
                producer.finish_ok(final_msg).await;
                return;
            }
            Err((err, partial)) => {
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
    let now = Instant::now();
    for (name, dur) in [
        ("initial_backoff", retry.initial_backoff),
        ("max_backoff", retry.max_backoff),
    ] {
        if dur > MAX_SAFE_TIMEOUT || now.checked_add(dur).is_none() {
            return Err(ProviderError::new(
                ProviderErrorKind::Config,
                format!("{name}: exceeds maximum supported duration"),
            ));
        }
    }
    if retry.initial_backoff > retry.max_backoff {
        return Err(ProviderError::new(
            ProviderErrorKind::Config,
            "initial_backoff: must be less than or equal to max_backoff",
        ));
    }
    Ok(())
}

#[allow(clippy::result_large_err)]
async fn run_single_attempt(
    transport: &Arc<dyn HttpTransport>,
    adapter: &Arc<dyn ApiAdapter>,
    model: &Model,
    request: &HttpRequest,
    timeouts: TimeoutConfig,
    cancel: &CancelGroup,
    producer: &mut EventStreamProducer,
) -> std::result::Result<AssistantMessage, (ProviderError, AssistantMessage)> {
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

    let abort_reason: Arc<std::sync::Mutex<Option<ProviderError>>> =
        Arc::new(std::sync::Mutex::new(None));
    let resp = {
        let send_fut = transport.send_with_abort_reason(request.clone(), Arc::clone(&abort_reason));
        tokio::pin!(send_fut);
        let outcome = tokio::select! {
            biased;
            _ = cancel.cancelled() => {
                let err = ProviderError::new(ProviderErrorKind::Cancelled, "stream cancelled");
                *abort_reason.lock().unwrap() = Some(err.clone());
                Err(err)
            }
            res = &mut send_fut => res,
            _ = tokio::time::sleep(send_budget) => {
                let err = ProviderError::timeout(
                    send_phase,
                    format!("stream timed out during {send_phase:?} phase"),
                );
                *abort_reason.lock().unwrap() = Some(err.clone());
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
                *abort_reason.lock().unwrap() = Some(err.clone());
                drop(err_body);
                return Err((err, AssistantMessage::empty_for(model)));
            }
            Ok(Err(_)) => String::new(),
            Err(err) if matches!(err.kind, ProviderErrorKind::Cancelled) => {
                *abort_reason.lock().unwrap() = Some(err.clone());
                drop(err_body);
                return Err((err, AssistantMessage::empty_for(model)));
            }
            Err(err) => {
                *abort_reason.lock().unwrap() = Some(err);
                drop(err_body);
                String::new()
            }
        };
        return Err((
            ProviderError::from_http_status(status, &body_text, retry_after),
            AssistantMessage::empty_for(model),
        ));
    }

    // Some proxies return HTTP 200 with `application/json` containing an error object.
    if !resp.is_sse()
        && resp
            .header("content-type")
            .map(|ct| ct.to_ascii_lowercase().contains("application/json"))
            .unwrap_or(false)
    {
        let retry_after = resp.retry_after();
        let rem_total = remaining_until(total_deadline);
        let idle_cap = timeouts.idle.min(ERROR_BODY_READ_CAP);
        let (read_budget, phase) = if rem_total <= idle_cap {
            (rem_total, TimeoutPhase::Total)
        } else {
            (idle_cap, TimeoutPhase::Idle)
        };
        let mut json_body = resp.body;
        let body_text = match race_timeout_cancel(
            read_stream_to_text(&mut json_body),
            read_budget,
            phase,
            cancel,
        )
        .await
        {
            Ok(res) => res.map_err(|e| (e, AssistantMessage::empty_for(model)))?,
            Err(err) => {
                *abort_reason.lock().unwrap() = Some(err.clone());
                drop(json_body);
                return Err((err, AssistantMessage::empty_for(model)));
            }
        };

        if let Ok(v) = serde_json::from_str::<Value>(&body_text) {
            if v.get("error").filter(|e| !e.is_null()).is_some() {
                let fallback_msg = format!(
                    "HTTP 200 error payload: {}",
                    body_text.chars().take(256).collect::<String>()
                );
                let err = ProviderError::from_sse_error_object(&v, &fallback_msg)
                    .with_retry_after(retry_after);
                return Err((err, AssistantMessage::empty_for(model)));
            }
        }
        return Err((
            ProviderError::new(
                ProviderErrorKind::Protocol,
                format!(
                    "expected text/event-stream response, got application/json: {}",
                    body_text.chars().take(256).collect::<String>()
                ),
            ),
            AssistantMessage::empty_for(model),
        ));
    }

    let mut body = resp.body;
    let limits = StreamLimits::default();
    let mut parser = SseParser::with_all_limits(
        limits.max_sse_line_bytes,
        limits.max_sse_event_bytes,
        limits.max_sse_meta_bytes,
    );
    let mut decoder = adapter.new_decoder(model);
    let mut sink = DecoderSink::with_max_content_blocks(limits.max_content_blocks);
    let mut pending_events: Vec<AssistantMessageEvent> = Vec::new();
    let mut pending_bytes: usize = 0;
    let mut emitted_start = false;
    let mut saw_any_chunk = false;

    'stream_loop: loop {
        let rem_total = remaining_until(total_deadline);
        if rem_total.is_zero() {
            let err = ProviderError::timeout(TimeoutPhase::Total, "total stream timeout exceeded");
            *abort_reason.lock().unwrap() = Some(err.clone());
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
                *abort_reason.lock().unwrap() = Some(err.clone());
                return Err((err, decoder.partial_message()));
            } else {
                (rem_first, TimeoutPhase::FirstChunk)
            }
        };

        let next_item = race_timeout_cancel(body.next(), step_budget, phase, cancel)
            .await
            .map_err(|e| {
                *abort_reason.lock().unwrap() = Some(e.clone());
                (e, decoder.partial_message())
            })?;

        match next_item {
            Some(Ok(bytes)) => {
                if bytes.is_empty() {
                    continue;
                }
                saw_any_chunk = true;
                // Step in bounded 4 KiB slices so a huge HTTP chunk packed with tiny `data:\n\n`
                // frames cannot amplify peak `Vec<SseItem>` memory before limits/backpressure run.
                const PARSE_SLICE_BYTES: usize = 4 * 1024;
                for slice in bytes.chunks(PARSE_SLICE_BYTES) {
                    let sse_items = parser.push_checked(slice).map_err(|err| {
                        *abort_reason.lock().unwrap() = Some(err.clone());
                        (err, decoder.partial_message())
                    })?;
                    for item in sse_items {
                        match item {
                            SseItem::Comment(_) => {
                                // Heartbeat received; loop iteration naturally resets idle timer.
                            }
                            SseItem::Event(ev) => {
                                if let Err(err) = decoder.on_event(&ev, &mut sink) {
                                    *abort_reason.lock().unwrap() = Some(err.clone());
                                    return Err((err, decoder.partial_message()));
                                }
                                if let Err(err) = check_decoder_limits(decoder.as_ref(), limits) {
                                    *abort_reason.lock().unwrap() = Some(err.clone());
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
                                    &mut pending_events,
                                    &mut pending_bytes,
                                    limits,
                                    &mut emitted_start,
                                    new_has_substantive,
                                    start_partial,
                                    producer,
                                    cancel,
                                    total_deadline,
                                )
                                .await
                                {
                                    *abort_reason.lock().unwrap() = Some(err.clone());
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
                // Stream reached HTTP EOF. Process any trailing buffered SSE event first.
                let trailing = parser.finish_checked().map_err(|err| {
                    *abort_reason.lock().unwrap() = Some(err.clone());
                    (err, decoder.partial_message())
                })?;
                for item in trailing {
                    if let SseItem::Event(ev) = item {
                        if let Err(err) = decoder.on_event(&ev, &mut sink) {
                            *abort_reason.lock().unwrap() = Some(err.clone());
                            return Err((err, decoder.partial_message()));
                        }
                        if let Err(err) = check_decoder_limits(decoder.as_ref(), limits) {
                            *abort_reason.lock().unwrap() = Some(err.clone());
                            return Err((err, decoder.partial_message()));
                        }
                    }
                }
                // Only close remaining open blocks on EOF if a protocol terminal frame was
                // received; on premature truncated EOF, keep incomplete tool calls open so
                // we never emit a bogus `ToolCallEnd` before `Error(Protocol)`.
                if decoder.is_done() {
                    if let Err(err) = decoder.on_eof(&mut sink) {
                        *abort_reason.lock().unwrap() = Some(err.clone());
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
                        &mut pending_events,
                        &mut pending_bytes,
                        limits,
                        &mut emitted_start,
                        new_has_substantive,
                        start_partial,
                        producer,
                        cancel,
                        total_deadline,
                    )
                    .await
                    {
                        *abort_reason.lock().unwrap() = Some(err.clone());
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
        if matches!(
            final_msg.stop_reason,
            StopReason::Refusal | StopReason::ContentFilter
        ) {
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

#[allow(clippy::too_many_arguments)]
async fn flush_buffered_events(
    sink: &mut DecoderSink,
    pending_events: &mut Vec<AssistantMessageEvent>,
    pending_bytes: &mut usize,
    limits: StreamLimits,
    emitted_start: &mut bool,
    new_has_substantive: bool,
    start_partial: Option<AssistantMessage>,
    producer: &mut EventStreamProducer,
    cancel: &CancelGroup,
    total_deadline: Instant,
) -> Result<()> {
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

/// Compute retry wait duration. Returns `None` if a server-mandated `Retry-After` exceeds
/// our wait budget (`max_backoff` or `timeouts.total`), so we never retry earlier than
/// the server instructed.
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
    Some(
        retry
            .initial_backoff
            .saturating_mul(factor)
            .min(retry.max_backoff),
    )
}
