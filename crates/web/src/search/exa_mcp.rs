//! Anonymous Exa search over bounded, stateless MCP HTTP JSON-RPC / SSE requests.

use crate::config::EXA_MCP_ENDPOINT;
use crate::egress::{WebEgressRuntime, WebHttpRequest};
use crate::error::{WebError, WebResult};
use crate::policy::DestinationPolicy;
use crate::search::providers::{
    is_environment_failure, SearchProvider, SearchQuery, SearchResultSet,
};
use crate::url_norm::{normalize_url, DEFAULT_URL_LIMIT};
use async_trait::async_trait;
use corin::core::CancelToken;
use elfin_ir::WebSearchHit;
use serde_json::{json, Value};
use std::collections::BTreeMap;
use std::time::Duration;

const OBJECTIVE: &str = "Find original pages relevant to the full query. Respect any dates and constraints in the query. Extract relevant facts and publication dates; prefer primary sources.";
const EMPTY_EXA_RESULT_MARKER: &str = "No search results found. Please try a different query.";

pub struct ExaMcpProvider {
    id: String,
    endpoint: String,
}

impl ExaMcpProvider {
    pub fn new(id: impl Into<String>) -> Self {
        Self {
            id: id.into(),
            endpoint: EXA_MCP_ENDPOINT.to_string(),
        }
    }
}

#[async_trait]
impl SearchProvider for ExaMcpProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> &'static str {
        "exa_mcp"
    }

    fn endpoint(&self) -> &str {
        &self.endpoint
    }

    fn falls_through(&self, failure: &WebError) -> bool {
        is_environment_failure(&failure.code)
            || matches!(
                failure.code.as_str(),
                "http_4xx" | "exa_rpc_error" | "exa_search_failed" | "exa_rate_limited"
            )
    }

    async fn search(
        &self,
        req: &SearchQuery,
        runtime: &WebEgressRuntime,
        policy: &DestinationPolicy,
        timeout: Duration,
        cancel: &CancelToken,
    ) -> WebResult<SearchResultSet> {
        let mut objective = OBJECTIVE.to_string();
        let filters = if !req.allowed_domains.is_empty() {
            format!(
                " Only include these domains and their subdomains: {}",
                req.allowed_domains.join(", ")
            )
        } else if !req.blocked_domains.is_empty() {
            format!(
                " Exclude these domains and their subdomains: {}",
                req.blocked_domains.join(", ")
            )
        } else {
            String::new()
        };
        if !filters.is_empty() && objective.len() + filters.len() <= 4096 {
            objective.push_str(&filters);
        }
        let limit = if filters.is_empty() {
            req.limit
        } else {
            req.limit.saturating_mul(3).min(20)
        };
        let payload = json!({
            "jsonrpc": "2.0",
            "id": 1,
            "method": "tools/call",
            "params": {
                "name": "web_search_exa",
                "arguments": {
                    "query": req.query,
                    "numResults": limit,
                    "objective": objective,
                }
            }
        });
        let body = serde_json::to_vec(&payload).map_err(|_| WebError::new("invalid_request"))?;
        let mut headers = BTreeMap::new();
        headers.insert(
            "Accept".to_string(),
            "application/json, text/event-stream".to_string(),
        );
        headers.insert("Accept-Encoding".to_string(), "identity".to_string());
        headers.insert("Content-Type".to_string(), "application/json".to_string());

        let resp = runtime
            .send(
                policy,
                &WebHttpRequest {
                    method: reqwest::Method::POST,
                    url: self.endpoint.clone(),
                    headers,
                    body: Some(body),
                    operation_timeout: timeout,
                    decompress_gzip: false,
                    allow_redirect_status: false,
                },
                cancel,
            )
            .await?;

        let mime = resp
            .content_type
            .split(';')
            .next()
            .unwrap_or("")
            .trim()
            .to_ascii_lowercase();
        let result = parse_rpc_result(&resp.body, &mime)?;
        let hits = parse_exa_results(&result)?;
        Ok(SearchResultSet {
            provider_id: self.id.clone(),
            hits,
        })
    }
}

pub fn parse_rpc_result(raw: &[u8], mime: &str) -> WebResult<Value> {
    let text_raw = std::str::from_utf8(raw).map_err(|_| WebError::new("protocol_error"))?;
    let text = text_raw
        .strip_prefix('\u{FEFF}')
        .unwrap_or(text_raw)
        .replace("\r\n", "\n")
        .replace('\r', "\n");

    let messages: Vec<Value> = if mime == "text/event-stream" {
        let mut list = Vec::new();
        for frame in text.split("\n\n") {
            let mut data_lines = Vec::new();
            for line in frame.split('\n') {
                if let Some(after) = line.strip_prefix("data:") {
                    data_lines.push(after.strip_prefix(' ').unwrap_or(after));
                }
            }
            if data_lines.iter().any(|s| !s.is_empty()) {
                let joined = data_lines.join("\n");
                let parsed: Value =
                    serde_json::from_str(&joined).map_err(|_| WebError::new("protocol_error"))?;
                list.push(parsed);
            }
        }
        list
    } else if mime == "application/json" || mime.ends_with("+json") {
        let parsed: Value =
            serde_json::from_str(&text).map_err(|_| WebError::new("protocol_error"))?;
        vec![parsed]
    } else {
        return Err(WebError::new("protocol_error"));
    };

    let mut replies = Vec::new();
    for msg in messages {
        let Some(obj) = msg.as_object() else {
            return Err(WebError::new("protocol_error"));
        };
        if obj.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
            return Err(WebError::new("protocol_error"));
        }
        // Skip unrelated MCP progress notifications.
        if !obj.contains_key("id") && obj.get("method").and_then(Value::as_str).is_some() {
            continue;
        }
        if obj.get("id").and_then(Value::as_i64) != Some(1) {
            return Err(WebError::new("protocol_error"));
        }
        replies.push(msg);
    }
    if replies.len() != 1 {
        return Err(WebError::new("protocol_error"));
    }
    let reply = replies
        .into_iter()
        .next()
        .ok_or_else(|| WebError::new("protocol_error"))?;
    if reply.get("error").is_some() {
        return Err(WebError::new("exa_rpc_error"));
    }
    let result = reply
        .get("result")
        .filter(|v| v.is_object())
        .cloned()
        .ok_or_else(|| WebError::new("protocol_error"))?;
    if result
        .get("_meta")
        .and_then(|m| m.get("ai.exa/rateLimited"))
        .and_then(Value::as_bool)
        == Some(true)
    {
        return Err(WebError::new("exa_rate_limited")
            .with_retryable(false)
            .with_hint(
                "Exa's anonymous search rate limit was reached. Try again later or configure a search provider with an API key.",
            ));
    }
    if result
        .get("isError")
        .and_then(Value::as_bool)
        .unwrap_or(false)
        || result.get("isError").is_some_and(|v| !v.is_boolean())
    {
        return Err(WebError::new("exa_search_failed"));
    }
    Ok(result)
}

pub fn parse_exa_results(result: &Value) -> WebResult<Vec<WebSearchHit>> {
    let content = result
        .get("content")
        .and_then(Value::as_array)
        .ok_or_else(|| WebError::new("protocol_error"))?;

    let mut hits = Vec::new();
    for block in content {
        let Some(obj) = block.as_object() else {
            return Err(WebError::new("protocol_error"));
        };
        if obj.get("type").and_then(Value::as_str) != Some("text") {
            return Err(WebError::new("protocol_error"));
        }
        let Some(raw_text) = obj.get("text").and_then(Value::as_str) else {
            return Err(WebError::new("protocol_error"));
        };
        if content.len() == 1 && raw_text == EMPTY_EXA_RESULT_MARKER {
            return Ok(Vec::new());
        }
        let text = format!("{}\n", raw_text.replace("\r\n", "\n").trim());
        let headers = find_exa_headers(&text);
        if headers.is_empty() || headers[0].start != 0 {
            return Err(WebError::new("search_parse_failed"));
        }
        for (idx, h) in headers.iter().enumerate() {
            let Ok(url) = normalize_url(h.url.trim(), DEFAULT_URL_LIMIT, false) else {
                continue;
            };
            let body_end = headers.get(idx + 1).map_or(text.len(), |next| next.start);
            let snippet = text[h.body_start..body_end].trim().to_string();
            let title: String = h.title.trim().chars().take(1000).collect();
            hits.push(WebSearchHit {
                title,
                url,
                snippet,
            });
        }
        if hits.is_empty() {
            return Err(WebError::new("search_parse_failed"));
        }
    }
    Ok(hits)
}

struct ExaHeaderMatch<'a> {
    start: usize,
    body_start: usize,
    title: &'a str,
    url: &'a str,
}

fn find_exa_headers(text: &str) -> Vec<ExaHeaderMatch<'_>> {
    let mut matches = Vec::new();
    let mut pos = 0usize;
    let bytes = text.as_bytes();
    while pos < bytes.len() {
        let candidate = if pos == 0 {
            if text.starts_with("Title: ") {
                Some((0, 0))
            } else {
                None
            }
        } else if text[pos..].starts_with("\n---\n") {
            let mut after = pos + 5;
            while bytes.get(after) == Some(&b'\n') {
                after += 1;
            }
            if text[after..].starts_with("Title: ") {
                Some((pos, after))
            } else {
                None
            }
        } else {
            None
        };

        if let Some((sep_start, title_line_start)) = candidate {
            if let Some(title_nl_rel) = text[title_line_start..].find('\n') {
                let title_line_end = title_line_start + title_nl_rel;
                let url_line_start = title_line_end + 1;
                if text[url_line_start..].starts_with("URL: ") {
                    if let Some(url_nl_rel) = text[url_line_start..].find('\n') {
                        let url_line_end = url_line_start + url_nl_rel;
                        let title = &text[title_line_start + 7..title_line_end];
                        let url = &text[url_line_start + 5..url_line_end];
                        if !title.is_empty() && !url.is_empty() {
                            matches.push(ExaHeaderMatch {
                                start: sep_start,
                                body_start: url_line_end + 1,
                                title,
                                url,
                            });
                            pos = url_line_end;
                            continue;
                        }
                    }
                }
            }
        }
        // Advance to next newline to remain strictly O(N).
        if let Some(nl_rel) = text[pos + 1..].find('\n') {
            pos = pos + 1 + nl_rel;
        } else {
            break;
        }
    }
    matches
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_sse_and_json_exa_responses_and_rate_limit() {
        let sse = b"event: message\ndata: {\"jsonrpc\":\"2.0\",\"method\":\"notifications/progress\",\"params\":{}}\n\ndata: {\"jsonrpc\":\"2.0\",\"id\":1,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"Title: Rust Docs\\nURL: https://doc.rust-lang.org/\\nOfficial Rust documentation.\\n---\\nTitle: Corin\\nURL: https://example.org/corin\\nDeterministic runtime.\"}]}}\n\n";
        let res = parse_rpc_result(sse, "text/event-stream").unwrap();
        let hits = parse_exa_results(&res).unwrap();
        assert_eq!(hits.len(), 2);
        assert_eq!(hits[0].title, "Rust Docs");
        assert_eq!(hits[0].url, "https://doc.rust-lang.org/");
        assert_eq!(hits[1].title, "Corin");

        let limited = br#"{"jsonrpc":"2.0","id":1,"result":{"_meta":{"ai.exa/rateLimited":true},"content":[]}}"#;
        let err = parse_rpc_result(limited, "application/json").unwrap_err();
        assert_eq!(err.code, "exa_rate_limited");
        assert!(!err.retryable);
    }
}
