//! JSON search API adapters: official `tavily`, `brave`, `exa`, keyless `keenable`, and generic
//! declarative `custom_http` (no built-in paid/self-hosted presets).

use crate::config::{
    CustomAuthLocation, CustomHttpMethod, CustomHttpResponseMapping, SearchProviderConfig,
};
use crate::credentials::ResolvedSearchCredentials;
use crate::egress::{WebEgressRuntime, WebHttpRequest};
use crate::error::{WebError, WebResult};
use crate::policy::DestinationPolicy;
use crate::search::providers::{
    is_environment_failure, site_filtered_query, SearchProvider, SearchQuery, SearchResultSet,
};
use crate::url_norm::{normalize_url, DEFAULT_URL_LIMIT, WIRE_URL_LIMIT};
use async_trait::async_trait;
use corin::core::CancelToken;
use elfin_ir::WebSearchHit;
use serde_json::{json, Map, Value};
use std::collections::BTreeMap;
use std::time::Duration;
use url::Url;

const APP_DISPLAY_NAME: &str = "Elfin";

pub struct JsonApiProvider {
    id: String,
    config: SearchProviderConfig,
    credentials: ResolvedSearchCredentials,
}

impl JsonApiProvider {
    pub fn new(
        id: impl Into<String>,
        config: SearchProviderConfig,
        credentials: ResolvedSearchCredentials,
    ) -> Self {
        Self {
            id: id.into(),
            config,
            credentials,
        }
    }
}

struct WireRequest {
    method: reqwest::Method,
    headers: BTreeMap<String, String>,
    params: BTreeMap<String, Value>,
    body: Option<Value>,
    send_body: bool,
    mapping: CustomHttpResponseMapping,
}

#[async_trait]
impl SearchProvider for JsonApiProvider {
    fn id(&self) -> &str {
        &self.id
    }

    fn kind(&self) -> &'static str {
        self.config.kind()
    }

    fn endpoint(&self) -> &str {
        self.config.url()
    }

    fn falls_through(&self, failure: &WebError) -> bool {
        if failure.code == "http_4xx" && self.config.is_anonymous() {
            return true;
        }
        is_environment_failure(&failure.code)
    }

    async fn search(
        &self,
        req: &SearchQuery,
        runtime: &WebEgressRuntime,
        policy: &DestinationPolicy,
        timeout: Duration,
        cancel: &CancelToken,
    ) -> WebResult<SearchResultSet> {
        let wire = self.build_wire_request(req)?;
        let mut headers = BTreeMap::new();
        headers.insert("Accept".to_string(), "application/json".to_string());
        headers.insert("Accept-Encoding".to_string(), "identity".to_string());
        for (k, v) in wire.headers {
            headers.insert(k, v);
        }
        for val in headers.values() {
            if val.contains(['\r', '\n']) {
                return Err(WebError::new("invalid_request"));
            }
            if !val.is_ascii() {
                return Err(WebError::new("non_ascii_header"));
            }
        }
        let body_bytes = if wire.body.is_some() || wire.send_body {
            let val = wire.body.unwrap_or(Value::Null);
            let encoded = serde_json::to_vec(&val).map_err(|_| WebError::new("invalid_request"))?;
            headers.insert("Content-Type".to_string(), "application/json".to_string());
            Some(encoded)
        } else {
            None
        };

        let mut url = Url::parse(self.endpoint()).map_err(|_| WebError::new("invalid_url"))?;
        let pairs = query_pairs(&wire.params)?;
        if !pairs.is_empty() {
            let mut qp = url.query_pairs_mut();
            for (k, v) in pairs {
                qp.append_pair(&k, &v);
            }
        }
        let url_str = url.to_string();
        let headers_size = serde_json::to_vec(&headers)
            .map(|b| b.len())
            .unwrap_or(usize::MAX);
        if url_str.len() > WIRE_URL_LIMIT
            || headers_size > 16 * 1024
            || body_bytes.as_ref().is_some_and(|b| b.len() > 300 * 1024)
        {
            return Err(WebError::new("request_too_large"));
        }

        let resp = runtime
            .send(
                policy,
                &WebHttpRequest {
                    method: wire.method,
                    url: url_str,
                    headers,
                    body: body_bytes,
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
        if mime != "application/json" && !mime.ends_with("+json") {
            return Err(WebError::new("protocol_error"));
        }
        let parsed: Value =
            serde_json::from_slice(&resp.body).map_err(|_| WebError::new("protocol_error"))?;

        // Brave omits or nulls `web` on an empty search result; `{}` remains a protocol error.
        if matches!(self.config, SearchProviderConfig::Brave { .. })
            && parsed.get("type").and_then(Value::as_str) == Some("search")
            && parsed.get("web").is_none_or(Value::is_null)
        {
            return Ok(SearchResultSet {
                provider_id: self.id.clone(),
                hits: Vec::new(),
            });
        }

        let highlights = matches!(self.config, SearchProviderConfig::Exa { .. });
        let hits = parse_hits(&parsed, &wire.mapping, highlights)?;
        Ok(SearchResultSet {
            provider_id: self.id.clone(),
            hits,
        })
    }
}

impl JsonApiProvider {
    fn secret(&self, env_name: &str) -> WebResult<&str> {
        self.credentials
            .get(env_name)
            .ok_or_else(|| WebError::config(format!("Missing credential `{env_name}`")))
    }

    fn build_wire_request(&self, req: &SearchQuery) -> WebResult<WireRequest> {
        let default_mapping = CustomHttpResponseMapping {
            results_pointer: "/results".to_string(),
            url_pointer: "/url".to_string(),
            title_pointer: Some("/title".to_string()),
            snippet_pointer: Some("/content".to_string()),
        };
        match &self.config {
            SearchProviderConfig::Tavily { api_key_env } => {
                let mut body = Map::new();
                body.insert("query".to_string(), json!(req.query));
                body.insert("max_results".to_string(), json!(req.limit));
                body.insert("search_depth".to_string(), json!("basic"));
                if !req.allowed_domains.is_empty() {
                    body.insert("include_domains".to_string(), json!(req.allowed_domains));
                    body.insert("include_domains_mode".to_string(), json!("restrict"));
                }
                if !req.blocked_domains.is_empty() {
                    body.insert("exclude_domains".to_string(), json!(req.blocked_domains));
                }
                let mut headers = BTreeMap::new();
                headers.insert(
                    "Authorization".to_string(),
                    format!("Bearer {}", self.secret(api_key_env)?),
                );
                Ok(WireRequest {
                    method: reqwest::Method::POST,
                    headers,
                    params: BTreeMap::new(),
                    body: Some(Value::Object(body)),
                    send_body: true,
                    mapping: default_mapping,
                })
            }
            SearchProviderConfig::Exa { api_key_env } => {
                let mut body = Map::new();
                body.insert("query".to_string(), json!(req.query));
                body.insert("numResults".to_string(), json!(req.limit));
                body.insert("type".to_string(), json!("auto"));
                body.insert("contents".to_string(), json!({ "highlights": true }));
                if !req.allowed_domains.is_empty() {
                    body.insert("includeDomains".to_string(), json!(req.allowed_domains));
                }
                if !req.blocked_domains.is_empty() {
                    body.insert("excludeDomains".to_string(), json!(req.blocked_domains));
                }
                let mut headers = BTreeMap::new();
                headers.insert(
                    "x-api-key".to_string(),
                    self.secret(api_key_env)?.to_string(),
                );
                Ok(WireRequest {
                    method: reqwest::Method::POST,
                    headers,
                    params: BTreeMap::new(),
                    body: Some(Value::Object(body)),
                    send_body: true,
                    mapping: CustomHttpResponseMapping {
                        snippet_pointer: Some("/highlights".to_string()),
                        ..default_mapping
                    },
                })
            }
            SearchProviderConfig::Brave { api_key_env } => {
                let filtered = site_filtered_query(req);
                let mut headers = BTreeMap::new();
                headers.insert(
                    "X-Subscription-Token".to_string(),
                    self.secret(api_key_env)?.to_string(),
                );
                let mut params = BTreeMap::new();
                params.insert("q".to_string(), json!(filtered));
                params.insert("count".to_string(), json!(req.limit));
                Ok(WireRequest {
                    method: reqwest::Method::GET,
                    headers,
                    params,
                    body: None,
                    send_body: false,
                    mapping: CustomHttpResponseMapping {
                        results_pointer: "/web/results".to_string(),
                        snippet_pointer: Some("/description".to_string()),
                        ..default_mapping
                    },
                })
            }
            SearchProviderConfig::Keenable => {
                let filtered = site_filtered_query(req);
                let mut headers = BTreeMap::new();
                headers.insert("X-Keenable-Title".to_string(), APP_DISPLAY_NAME.to_string());
                Ok(WireRequest {
                    method: reqwest::Method::POST,
                    headers,
                    params: BTreeMap::new(),
                    body: Some(json!({
                        "query": filtered,
                        "max_results": req.limit,
                    })),
                    send_body: true,
                    mapping: CustomHttpResponseMapping {
                        snippet_pointer: Some("/snippet".to_string()),
                        ..default_mapping
                    },
                })
            }
            SearchProviderConfig::CustomHttp(custom) => {
                let crate::config::CustomHttpProviderConfig {
                    method,
                    auth,
                    headers: cfg_headers,
                    request,
                    response,
                    ..
                } = custom.as_ref();
                let filtered = site_filtered_query(req);
                let inputs = TemplateInputs {
                    query: &filtered,
                    limit: req.limit,
                    allowed_domains: &req.allowed_domains,
                    blocked_domains: &req.blocked_domains,
                };
                let mut headers = cfg_headers.clone();
                let mut params = BTreeMap::new();
                for (k, v) in &request.query_params {
                    params.insert(k.clone(), expand_template(v, &inputs, &self.credentials)?);
                }
                let (body, send_body) = match &request.json {
                    Some(raw_body) => (
                        Some(expand_template(raw_body, &inputs, &self.credentials)?),
                        true,
                    ),
                    None => (None, false),
                };
                if auth.location != CustomAuthLocation::None {
                    let key_env = auth
                        .key_env
                        .as_deref()
                        .ok_or_else(|| WebError::new("invalid_request"))?;
                    let field = auth
                        .name
                        .as_deref()
                        .ok_or_else(|| WebError::new("invalid_request"))?;
                    let val = format!("{}{}", auth.prefix, self.secret(key_env)?);
                    match auth.location {
                        CustomAuthLocation::Header => {
                            headers.insert(field.to_string(), val);
                        }
                        CustomAuthLocation::Query => {
                            params.insert(field.to_string(), Value::String(val));
                        }
                        CustomAuthLocation::None => {}
                    }
                }
                Ok(WireRequest {
                    method: match method {
                        CustomHttpMethod::Get => reqwest::Method::GET,
                        CustomHttpMethod::Post => reqwest::Method::POST,
                    },
                    headers,
                    params,
                    body,
                    send_body,
                    mapping: response.clone(),
                })
            }
            SearchProviderConfig::ExaMcp => Err(WebError::new("invalid_request")),
        }
    }
}

struct TemplateInputs<'a> {
    query: &'a str,
    limit: usize,
    allowed_domains: &'a [String],
    blocked_domains: &'a [String],
}

fn expand_template(
    value: &Value,
    inputs: &TemplateInputs<'_>,
    creds: &ResolvedSearchCredentials,
) -> WebResult<Value> {
    match value {
        Value::Object(map) => {
            if let Some(marker) = map.get("$input").and_then(Value::as_str) {
                return Ok(match marker {
                    "query" => json!(inputs.query),
                    "limit" => json!(inputs.limit),
                    "allowed_domains" => json!(inputs.allowed_domains),
                    "blocked_domains" => json!(inputs.blocked_domains),
                    _ => return Err(WebError::new("invalid_request")),
                });
            }
            if let Some(env_name) = map.get("$env").and_then(Value::as_str) {
                let secret = creds
                    .get(env_name)
                    .ok_or_else(|| WebError::config(format!("Missing credential `{env_name}`")))?;
                return Ok(Value::String(secret.to_string()));
            }
            let mut out = Map::new();
            for (k, v) in map {
                out.insert(k.clone(), expand_template(v, inputs, creds)?);
            }
            Ok(Value::Object(out))
        }
        Value::Array(items) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                out.push(expand_template(item, inputs, creds)?);
            }
            Ok(Value::Array(out))
        }
        other => Ok(other.clone()),
    }
}

fn query_pairs(params: &BTreeMap<String, Value>) -> WebResult<Vec<(String, String)>> {
    let mut pairs = Vec::new();
    for (k, v) in params {
        match v {
            Value::Array(items) => {
                for item in items {
                    pairs.push((k.clone(), scalar_query_value(item)?));
                }
            }
            other => pairs.push((k.clone(), scalar_query_value(other)?)),
        }
    }
    Ok(pairs)
}

fn scalar_query_value(v: &Value) -> WebResult<String> {
    match v {
        Value::String(s) => Ok(s.clone()),
        Value::Number(n) => Ok(n.to_string()),
        Value::Bool(b) => Ok(if *b { "true" } else { "false" }.to_string()),
        Value::Null | Value::Array(_) | Value::Object(_) => Err(WebError::new("invalid_request")),
    }
}

/// Resolve an RFC 6901 JSON Pointer strictly without coercion.
pub fn at_pointer<'a>(mut data: &'a Value, path: &str) -> Option<&'a Value> {
    if path.is_empty() {
        return Some(data);
    }
    for raw_token in path.split('/').skip(1) {
        let token = raw_token.replace("~1", "/").replace("~0", "~");
        match data {
            Value::Object(map) => {
                data = map.get(&token)?;
            }
            Value::Array(arr) => {
                if token != "0" && token.starts_with('0') {
                    return None;
                }
                let idx: usize = token.parse().ok()?;
                data = arr.get(idx)?;
            }
            _ => return None,
        }
    }
    Some(data)
}

pub fn parse_hits(
    data: &Value,
    mapping: &CustomHttpResponseMapping,
    highlights: bool,
) -> WebResult<Vec<WebSearchHit>> {
    let items = at_pointer(data, &mapping.results_pointer)
        .and_then(Value::as_array)
        .ok_or_else(|| WebError::new("protocol_error"))?;

    let mut hits = Vec::new();
    for item in items {
        let Some(raw_url) = at_pointer(item, &mapping.url_pointer).and_then(Value::as_str) else {
            continue;
        };
        let Ok(url) = normalize_url(raw_url, DEFAULT_URL_LIMIT, false) else {
            continue;
        };
        let title = mapping
            .title_pointer
            .as_deref()
            .and_then(|ptr| at_pointer(item, ptr))
            .and_then(Value::as_str)
            .map(|s| s.chars().take(1000).collect::<String>())
            .unwrap_or_else(|| url.clone());
        let snippet = mapping
            .snippet_pointer
            .as_deref()
            .and_then(|ptr| at_pointer(item, ptr))
            .and_then(|val| {
                if highlights {
                    if let Some(arr) = val.as_array() {
                        let strs: Option<Vec<&str>> = arr.iter().map(Value::as_str).collect();
                        if let Some(lines) = strs {
                            return Some(lines.join("\n"));
                        }
                    }
                }
                val.as_str().map(str::to_string)
            })
            .unwrap_or_default();
        hits.push(WebSearchHit {
            title,
            url,
            snippet,
        });
    }
    if !items.is_empty() && hits.is_empty() {
        return Err(WebError::new("protocol_error"));
    }
    Ok(hits)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn resolves_rfc6901_pointers_and_parses_exa_highlights() {
        let payload = json!({
            "results": [
                {
                    "title": "Elfin Runtime",
                    "url": "https://example.com/elfin",
                    "highlights": ["Line one", "Line two"]
                }
            ]
        });
        let mapping = CustomHttpResponseMapping {
            results_pointer: "/results".to_string(),
            url_pointer: "/url".to_string(),
            title_pointer: Some("/title".to_string()),
            snippet_pointer: Some("/highlights".to_string()),
        };
        let hits = parse_hits(&payload, &mapping, true).unwrap();
        assert_eq!(hits.len(), 1);
        assert_eq!(hits[0].snippet, "Line one\nLine two");
    }
}
