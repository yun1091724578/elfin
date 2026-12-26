//! Search coordinator: per-pass call budget, fallback deadline slicing, transient retries,
//! authoritative domain filtering, and offloaded token-bounded rendering.

pub mod exa_mcp;
pub mod json_api;
pub mod providers;

use crate::config::{
    resolve_selected_search_chain, SearchProviderConfig, WebSearchConfig, WebSearchMode,
    MAX_SEARCH_NUM_RESULTS,
};
use crate::credentials::{EnvLookup, ResolvedSearchCredentials};
use crate::egress::WebEgressRuntime;
use crate::error::{WebError, WebResult};
use crate::policy::DestinationPolicy;
use crate::search::exa_mcp::ExaMcpProvider;
use crate::search::json_api::JsonApiProvider;
use crate::search::providers::{SearchProvider, SearchQuery, SearchResultSet};
use crate::text::render_search_output;
use crate::url_norm::{
    host_matches_any, normalize_domain_filters, url_host_unbracketed, url_origin,
};
use corin::core::sync::Mutex;
use corin::core::{run_blocking_io, CancelToken};
use elfin_ir::{WebProviderSummary, WebSearchRequest, WebSearchResponse};
use std::collections::{BTreeMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

const MAX_CALLS_PER_PASS: usize = 20;
const MAX_TRACKED_BUDGET_BUCKETS: usize = 512;
const RETRY_BACKOFF: Duration = Duration::from_millis(250);

struct BudgetTracker {
    counts: BTreeMap<(String, String), usize>,
    order: VecDeque<(String, String)>,
}

impl BudgetTracker {
    fn new() -> Self {
        Self {
            counts: BTreeMap::new(),
            order: VecDeque::new(),
        }
    }

    fn consume(&mut self, session_key: &str, run_key: &str) -> WebResult<()> {
        let key = (session_key.to_string(), run_key.to_string());
        if let Some(count) = self.counts.get_mut(&key) {
            if *count >= MAX_CALLS_PER_PASS {
                return Err(WebError::new("call_budget_exceeded")
                    .with_hint("Web search call limit reached for this pass"));
            }
            *count += 1;
            return Ok(());
        }
        while self.counts.len() >= MAX_TRACKED_BUDGET_BUCKETS {
            if let Some(oldest) = self.order.pop_front() {
                self.counts.remove(&oldest);
            } else {
                break;
            }
        }
        self.order.push_back(key.clone());
        self.counts.insert(key, 1);
        Ok(())
    }

    fn release_session(&mut self, session_id: &str) {
        self.counts.retain(|(s, _), _| s != session_id);
        self.order.retain(|(s, _)| s != session_id);
    }

    fn clear_all(&mut self) {
        self.counts.clear();
        self.order.clear();
    }
}

/// Build-owned search coordinator (no shared provider clients or query cache).
pub struct WebSearchCoordinator {
    providers: Vec<Arc<dyn SearchProvider>>,
    policy: DestinationPolicy,
    budget: Mutex<BudgetTracker>,
}

impl WebSearchCoordinator {
    /// Authorize every selected provider endpoint and credential name FIRST, then resolve secret
    /// values from `env`.
    pub fn build(cfg: &WebSearchConfig, env: &dyn EnvLookup) -> WebResult<Option<Self>> {
        if cfg.mode == WebSearchMode::Off {
            return Ok(None);
        }
        let policy =
            DestinationPolicy::from_raw(&cfg.private_origins, &cfg.http_origins, &[], &[])?;
        let selected = resolve_selected_search_chain(cfg)?;
        let mut providers: Vec<Arc<dyn SearchProvider>> = Vec::with_capacity(selected.len());
        for (id, p_cfg) in selected {
            let names = p_cfg.credential_names()?;
            let creds = if names.is_empty() {
                ResolvedSearchCredentials::empty()
            } else {
                ResolvedSearchCredentials::resolve(&names, env)?
            };
            let adapter: Arc<dyn SearchProvider> = match p_cfg {
                SearchProviderConfig::ExaMcp => Arc::new(ExaMcpProvider::new(id)),
                other => Arc::new(JsonApiProvider::new(id, other, creds)),
            };
            providers.push(adapter);
        }
        Ok(Some(Self {
            providers,
            policy,
            budget: Mutex::new(BudgetTracker::new()),
        }))
    }

    pub fn provider_summaries(&self) -> Vec<WebProviderSummary> {
        self.providers
            .iter()
            .map(|p| WebProviderSummary {
                id: p.id().to_string(),
                kind: p.kind().to_string(),
                origin: url_origin(p.endpoint()).unwrap_or_else(|_| p.endpoint().to_string()),
            })
            .collect()
    }

    pub fn release_session(&self, session_id: &str) {
        self.budget.lock().release_session(session_id);
    }

    pub fn clear_all(&self) {
        self.budget.lock().clear_all();
    }

    pub async fn execute(
        &self,
        req: WebSearchRequest,
        runtime: &WebEgressRuntime,
        default_num_results: usize,
        timeout_seconds: u64,
        cancel: &CancelToken,
    ) -> WebResult<WebSearchResponse> {
        let trimmed_query = req.query.trim().to_string();
        if trimmed_query.is_empty() || trimmed_query.chars().count() > 2000 {
            return Err(WebError::invalid_input(
                "Query must contain 1-2000 characters after trimming",
            ));
        }
        let allowed = normalize_domain_filters(req.allowed_domains.as_deref())?;
        let blocked = normalize_domain_filters(req.blocked_domains.as_deref())?;
        if !allowed.is_empty() && !blocked.is_empty() {
            return Err(WebError::invalid_input(
                "Use either allowed_domains or blocked_domains, not both",
            ));
        }
        let limit = req.num_results.unwrap_or(default_num_results);
        if !(1..=MAX_SEARCH_NUM_RESULTS).contains(&limit) {
            return Err(WebError::invalid_input(format!(
                "num_results must be an integer from 1 to {MAX_SEARCH_NUM_RESULTS}"
            )));
        }

        let session_key = req.session_id.as_deref().unwrap_or("__default__");
        let run_key = req.run_id.as_deref().unwrap_or(session_key);
        self.budget.lock().consume(session_key, run_key)?;

        let total_timeout = Duration::from_secs(timeout_seconds.max(1));
        let deadline = Instant::now() + total_timeout;

        let _permit = match tokio::time::timeout_at(
            tokio::time::Instant::from_std(deadline),
            runtime.acquire_permit(cancel),
        )
        .await
        {
            Ok(Ok(p)) => p,
            Ok(Err(e)) => return Err(e),
            Err(_) => {
                return Err(WebError::new("queue_timeout")
                    .with_retryable(false)
                    .with_hint("Web search deadline exceeded"));
            }
        };

        let query = SearchQuery {
            query: trimmed_query,
            allowed_domains: allowed.clone(),
            blocked_domains: blocked.clone(),
            limit,
        };
        let answer = self.first_answer(&query, runtime, deadline, cancel).await?;

        let mut filtered_hits = Vec::new();
        let mut filtered_out = 0usize;
        for hit in answer.hits {
            let host = url_host_unbracketed(&hit.url).unwrap_or_default();
            if (!allowed.is_empty() && !host_matches_any(&host, &allowed))
                || (!blocked.is_empty() && host_matches_any(&host, &blocked))
            {
                filtered_out += 1;
                continue;
            }
            filtered_hits.push(hit);
            if filtered_hits.len() == limit {
                break;
            }
        }

        let q_for_render = query.query.clone();
        let provider_for_render = answer.provider_id.clone();
        let (rendered_text, final_hits, truncated) = run_blocking_io(cancel.clone(), move |_| {
            render_search_output(
                &q_for_render,
                &provider_for_render,
                filtered_hits,
                filtered_out,
            )
        })
        .await
        .map_err(|_| WebError::cancelled("web search render cancelled"))?;

        Ok(WebSearchResponse {
            query: query.query,
            provider: answer.provider_id,
            results: final_hits,
            filtered_out,
            truncated,
            rendered_text,
        })
    }

    async fn first_answer(
        &self,
        query: &SearchQuery,
        runtime: &WebEgressRuntime,
        deadline: Instant,
        cancel: &CancelToken,
    ) -> WebResult<SearchResultSet> {
        let mut last_failure = WebError::new("search_timeout")
            .with_retryable(true)
            .with_hint("Web search deadline exceeded");
        let total = self.providers.len();

        for (index, provider) in self.providers.iter().enumerate() {
            if cancel.is_cancelled() {
                return Err(WebError::cancelled("web search cancelled"));
            }
            let now = Instant::now();
            if now >= deadline {
                return Err(WebError::new("search_timeout")
                    .with_retryable(true)
                    .with_hint("Web search deadline exceeded"));
            }
            let is_last = index + 1 == total;
            let remaining = deadline.saturating_duration_since(now);
            let share = if is_last {
                remaining
            } else {
                let slices = (total - index) as u32;
                remaining / slices.max(1)
            };
            let share_deadline = now + share;

            for attempt in 0..2 {
                let left = share_deadline.saturating_duration_since(Instant::now());
                if left.is_zero() {
                    last_failure = WebError::new("search_timeout")
                        .with_retryable(true)
                        .with_hint("Web search deadline exceeded");
                    break;
                }
                let fut = provider.search(query, runtime, &self.policy, left, cancel);
                match tokio::time::timeout(left, fut).await {
                    Ok(Ok(result)) => return Ok(result),
                    Ok(Err(err)) if err.category == "cancel" => return Err(err),
                    Ok(Err(err)) => {
                        last_failure = err;
                    }
                    Err(_) => {
                        last_failure = WebError::new("search_timeout")
                            .with_retryable(true)
                            .with_hint("Web search deadline exceeded");
                        break;
                    }
                }
                if !last_failure.retryable {
                    if is_last || !provider.falls_through(&last_failure) {
                        return Err(last_failure);
                    }
                    break;
                }
                if attempt == 0 {
                    let remaining = share_deadline.saturating_duration_since(Instant::now());
                    let Some(sleep_for) =
                        search_retry_delay(last_failure.retry_after_ms, remaining)
                    else {
                        // Retryable throttling falls through even for authenticated providers.
                        break;
                    };
                    if sleep_for.is_zero() {
                        continue;
                    }
                    tokio::select! {
                        biased;
                        _ = cancel.cancelled() => return Err(WebError::cancelled("web search cancelled")),
                        _ = tokio::time::sleep(sleep_for) => {}
                    }
                }
            }
        }
        Err(last_failure)
    }
}

const MAX_SEARCH_RETRY_AFTER_WAIT_MS: u64 = 10_000;
fn search_retry_delay(ms: Option<u64>, remaining: Duration) -> Option<Duration> {
    let Some(ms) = ms else {
        return Some(RETRY_BACKOFF.min(remaining));
    };
    let wait = Duration::from_millis(ms);
    (ms == 0
        || (ms <= MAX_SEARCH_RETRY_AFTER_WAIT_MS
            && wait.saturating_add(Duration::from_millis(500)) <= remaining))
        .then_some(wait)
}
#[test]
fn search_can_retry_immediately_or_skip_to_next_provider() {
    assert_eq!(
        search_retry_delay(Some(0), Duration::from_millis(1)),
        Some(Duration::ZERO)
    );
    assert!(search_retry_delay(Some(10001), Duration::from_secs(30)).is_none());
    assert!(search_retry_delay(Some(10000), Duration::from_millis(10500)).is_some());
    assert!(search_retry_delay(Some(10000), Duration::from_millis(10499)).is_none());
}
