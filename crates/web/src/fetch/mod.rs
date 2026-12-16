//! Credential-free web fetch coordinator with independent origin authorization, manual same-site
//! redirects, session-scoped single-flight LRU caching, and token-budgeted conversion.

pub mod cache;

use crate::config::{WebFetchConfig, WebFetchMode};
use crate::convert::{convert_fetched_body, is_supported_fetch_mime, parse_content_type};
use crate::egress::{is_redirect_status, WebEgressRuntime, WebHttpRequest};
use crate::error::{WebError, WebResult};
use crate::fetch::cache::{FetchedPage, SessionFetchCache};
use crate::policy::DestinationPolicy;
use crate::text::{render_fetched_page, PageRenderInput};
use crate::url_norm::{normalize_url, resolve_redirect_url, same_site, DEFAULT_URL_LIMIT};
use corin::core::{run_blocking_io, CancelToken};
use elfin_ir::{WebFetchRequest, WebFetchResponse};
use std::collections::BTreeMap;
use std::time::{Duration, Instant};

const MAX_SAME_SITE_REDIRECTS: usize = 2;
const DEFAULT_RETRY_DELAY: Duration = Duration::from_millis(250);
const MAX_RETRY_AFTER_DELAY: Duration = Duration::from_secs(5);

/// Build-owned fetch coordinator with independent `DestinationPolicy` and session-scoped cache.
pub struct WebFetchCoordinator {
    policy: DestinationPolicy,
    cache: SessionFetchCache,
}

impl WebFetchCoordinator {
    pub fn build(cfg: &WebFetchConfig) -> WebResult<Option<Self>> {
        if cfg.mode == WebFetchMode::Off {
            return Ok(None);
        }
        let policy = DestinationPolicy::from_raw(
            &cfg.private_origins,
            &cfg.http_origins,
            &cfg.allowed_origins,
            &cfg.denied_origins,
        )?;
        Ok(Some(Self {
            policy,
            cache: SessionFetchCache::new(),
        }))
    }

    pub fn release_session(&self, session_id: &str) {
        self.cache.release_session(session_id);
    }

    pub fn clear_all(&self) {
        self.cache.clear_all();
    }

    pub async fn execute(
        &self,
        req: WebFetchRequest,
        runtime: &WebEgressRuntime,
        configured_max_tokens: usize,
        timeout_seconds: u64,
        cancel: &CancelToken,
    ) -> WebResult<WebFetchResponse> {
        let norm_url = normalize_url(&req.url, DEFAULT_URL_LIMIT, false)?;
        let focus = req.prompt.trim().to_string();
        if focus.is_empty() || focus.chars().count() > 2000 {
            return Err(WebError::invalid_input(
                "prompt must contain 1-2000 characters",
            ));
        }
        if req.max_tokens > configured_max_tokens {
            return Err(WebError::invalid_input(format!(
                "max_tokens must be an integer from 0 to {configured_max_tokens}"
            )));
        }
        let budget = if req.max_tokens == 0 {
            configured_max_tokens
        } else {
            req.max_tokens
        };
        self.policy.check(&norm_url)?;

        let session_key = req.session_id.as_deref().unwrap_or("__default__");
        let total_timeout = Duration::from_secs(timeout_seconds.max(1));
        let deadline = Instant::now() + total_timeout;
        let tokio_deadline = tokio::time::Instant::from_std(deadline);

        let _flight = match tokio::time::timeout_at(
            tokio_deadline,
            self.cache.acquire_flight(session_key, &norm_url, cancel),
        )
        .await
        {
            Ok(Some(guard)) => guard,
            Ok(None) => return Err(WebError::cancelled("web fetch cancelled")),
            Err(_) => {
                return Err(WebError::new("queue_timeout")
                    .with_retryable(false)
                    .with_hint("Web fetch deadline exceeded"));
            }
        };

        let (page, cache_hit) = if let Some(cached) = self.cache.get(session_key, &norm_url) {
            (cached, true)
        } else {
            let _permit =
                match tokio::time::timeout_at(tokio_deadline, runtime.acquire_permit(cancel)).await
                {
                    Ok(Ok(p)) => p,
                    Ok(Err(e)) => return Err(e),
                    Err(_) => {
                        return Err(WebError::new("queue_timeout")
                            .with_retryable(false)
                            .with_hint("Web fetch deadline exceeded"));
                    }
                };
            let fetch_fut = self.fetch_network(&norm_url, runtime, total_timeout, cancel);
            let fetched = match tokio::time::timeout_at(tokio_deadline, fetch_fut).await {
                Ok(Ok(page)) => page,
                Ok(Err(err)) => return Err(err),
                Err(_) => {
                    return Err(WebError::new("fetch_timeout")
                        .with_retryable(true)
                        .with_hint("Web fetch deadline exceeded"));
                }
            };
            self.cache.put(session_key, &norm_url, fetched.clone());
            (fetched, false)
        };

        let page_for_render = page.clone();
        let url_for_render = norm_url.clone();
        let render_fut = run_blocking_io(cancel.clone(), move |_| {
            render_fetched_page(&PageRenderInput {
                requested_url: &url_for_render,
                final_url: &page_for_render.final_url,
                status: page_for_render.status,
                content_type: &page_for_render.content_type,
                text: &page_for_render.text,
                redirect_to: page_for_render.redirect_to.as_deref(),
                focus: &focus,
                budget,
                cache_hit,
            })
        });
        let (rendered_text, truncated) =
            match tokio::time::timeout_at(tokio_deadline, render_fut).await {
                Ok(Ok(Ok(pair))) => pair,
                Ok(Ok(Err(err))) => return Err(err),
                Ok(Err(_)) => return Err(WebError::cancelled("web fetch render cancelled")),
                Err(_) => {
                    return Err(WebError::new("fetch_timeout")
                        .with_retryable(true)
                        .with_hint("Web fetch deadline exceeded"));
                }
            };

        let (mime, _) = parse_content_type(&page.content_type);
        Ok(WebFetchResponse {
            url: norm_url,
            final_url: page.final_url,
            status: page.status,
            content_type: mime,
            bytes: page.byte_count,
            truncated,
            cache_hit,
            redirect_to: page.redirect_to,
            rendered_text,
        })
    }

    async fn fetch_network(
        &self,
        requested_url: &str,
        runtime: &WebEgressRuntime,
        total_timeout: Duration,
        cancel: &CancelToken,
    ) -> WebResult<FetchedPage> {
        let hop_timeout = (total_timeout / 2).max(Duration::from_secs(1));
        let mut current = requested_url.to_string();
        let mut redirects = 0usize;
        let mut retries = 0usize;

        loop {
            self.policy.check(&current)?;
            let mut headers = BTreeMap::new();
            headers.insert(
                "Accept".to_string(),
                "text/markdown, text/html, text/plain, application/json, application/xml;q=0.9"
                    .to_string(),
            );
            headers.insert("Accept-Encoding".to_string(), "gzip".to_string());

            let req = WebHttpRequest {
                method: reqwest::Method::GET,
                url: current.clone(),
                headers,
                body: None,
                operation_timeout: hop_timeout,
                decompress_gzip: true,
                allow_redirect_status: true,
            };

            let failure = match runtime.send(&self.policy, &req, cancel).await {
                Ok(resp) => {
                    if is_redirect_status(resp.status) {
                        let location = resp
                            .location
                            .as_deref()
                            .ok_or_else(|| WebError::new("protocol_error"))?;
                        let target = resolve_redirect_url(&current, location)?;
                        if !same_site(&current, &target) {
                            return Ok(FetchedPage {
                                url: requested_url.to_string(),
                                final_url: current,
                                status: resp.status,
                                content_type: resp.content_type,
                                byte_count: 0,
                                text: String::new(),
                                redirect_to: Some(target),
                            });
                        }
                        if redirects >= MAX_SAME_SITE_REDIRECTS {
                            return Err(WebError::new("too_many_redirects"));
                        }
                        redirects += 1;
                        current = target;
                        continue;
                    }
                    let (mime, _) = parse_content_type(&resp.content_type);
                    if !is_supported_fetch_mime(&mime) {
                        return Err(WebError::new("unsupported_content_type"));
                    }
                    let byte_count = resp.body.len();
                    let ct_for_convert = resp.content_type.clone();
                    let raw = resp.body;
                    let text = run_blocking_io(cancel.clone(), move |_| {
                        convert_fetched_body(&raw, &ct_for_convert)
                    })
                    .await
                    .map_err(|_| WebError::cancelled("web fetch convert cancelled"))??;
                    return Ok(FetchedPage {
                        url: requested_url.to_string(),
                        final_url: current,
                        status: resp.status,
                        content_type: resp.content_type,
                        byte_count,
                        text,
                        redirect_to: None,
                    });
                }
                Err(err) if err.category == "cancel" => return Err(err),
                Err(err) => err,
            };

            if retries > 0 || !failure.retryable {
                return Err(failure);
            }
            retries += 1;
            let delay = retry_delay_from_ms(failure.retry_after_ms);
            tokio::select! {
                biased;
                _ = cancel.cancelled() => return Err(WebError::cancelled("web fetch retry cancelled")),
                _ = tokio::time::sleep(delay) => {}
            }
        }
    }
}

fn retry_delay_from_ms(ms_opt: Option<u64>) -> Duration {
    match ms_opt {
        Some(ms) => Duration::from_millis(ms).min(MAX_RETRY_AFTER_DELAY),
        None => DEFAULT_RETRY_DELAY,
    }
}
