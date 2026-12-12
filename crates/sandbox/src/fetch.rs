//! Explicit host-only HTTPS artifact import. No listener or generic worker networking.
use super::files::{create, digest, reject, relative, resolve, LIMIT};
use corin_sandbox::WorkspaceLease;
use reqwest::{Client, Url};
use serde_json::{json, Value};
use std::{
    fs::OpenOptions,
    io::{self, Write},
    net::{IpAddr, SocketAddr},
    time::{Duration, SystemTime, UNIX_EPOCH},
};

fn public(ip: IpAddr) -> bool {
    let IpAddr::V4(ip) = ip else { return false };
    let [a, b, c, _] = ip.octets();
    !matches!(
        (a, b, c),
        (0 | 10 | 127, _, _)
            | (100, 64..=127, _)
            | (169, 254, _)
            | (172, 16..=31, _)
            | (192, 0, 0 | 2)
            | (192, 88, 99)
            | (192, 168, _)
            | (198, 18 | 19, _)
            | (198, 51, 100)
            | (203, 0, 113)
            | (224.., _, _)
    )
}

fn parse(raw: &str) -> io::Result<Url> {
    let url = Url::parse(raw).map_err(|_| reject("invalid artifact URL"))?;
    if url.scheme() != "https"
        || url.port_or_known_default() != Some(443)
        || url
            .domain()
            .is_none_or(|d| !d.contains('.') || d.ends_with('.'))
        || !url.username().is_empty()
        || url.password().is_some()
        || url.query().is_some()
        || url.fragment().is_some()
    {
        return Err(reject(
            "expected HTTPS domain on port 443 without credentials, query or fragment",
        ));
    }
    Ok(url)
}
async fn download(url: Url) -> io::Result<Vec<u8>> {
    let domain = url.domain().ok_or_else(|| reject("missing domain"))?;
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain, 443))
        .await?
        .filter(SocketAddr::is_ipv4)
        .collect();
    if addrs.is_empty() || addrs.iter().any(|addr| !public(addr.ip())) {
        return Err(reject("expected exclusively public IPv4 destinations"));
    }
    let client = Client::builder()
        .no_proxy()
        .https_only(true)
        .redirect(reqwest::redirect::Policy::none())
        .resolve_to_addrs(domain, &addrs)
        .build()
        .map_err(|_| reject("HTTPS initialization failed"))?;
    let mut result = client
        .get(url)
        .send()
        .await
        .map_err(|_| reject("HTTPS download failed"))?;
    if result.status() != reqwest::StatusCode::OK
        || result.content_length().is_some_and(|n| n > LIMIT as u64)
    {
        return Err(reject("unexpected HTTP status or artifact size"));
    }
    let mut bytes = Vec::new();
    while let Some(chunk) = result
        .chunk()
        .await
        .map_err(|_| reject("artifact read failed"))?
    {
        if bytes.len() + chunk.len() > LIMIT {
            return Err(reject("artifact exceeds 8 MiB"));
        }
        bytes.extend_from_slice(&chunk);
    }
    Ok(bytes)
}

pub(super) struct Request {
    home: WorkspaceLease,
    url: Url,
    expected: String,
    name: String,
    audit: std::fs::File,
    event: Value,
}

impl Request {
    pub(super) fn prepare(
        home: WorkspaceLease,
        raw: String,
        expected: String,
        name: String,
    ) -> io::Result<Self> {
        let root = home.root();
        let mut audit = OpenOptions::new()
            .append(true)
            .create(true)
            .open(root.join("fetch.jsonl"))?;
        let mut event = json!({"time":SystemTime::now().duration_since(UNIX_EPOCH).unwrap_or_default().as_secs(),"url_sha256":digest(raw.as_bytes())?,"target":name});
        let validated = (|| {
            relative(&name)?;
            if expected.len() != 64 || !expected.bytes().all(|c| c.is_ascii_hexdigit()) {
                return Err(reject("require SHA-256 digest"));
            }
            let url = parse(&raw)?;
            event["host"] = json!(url.domain());
            event["sha256"] = json!(expected);
            if resolve(home.workspace(), &name, true)?
                .symlink_metadata()
                .is_ok()
            {
                return Err(reject("target must be new"));
            }
            Ok(url)
        })();
        if validated.is_err() {
            event["ok"] = json!(false);
        }
        writeln!(audit, "{event}")?;
        audit.sync_data()?;
        Ok(Self {
            home,
            url: validated?,
            name,
            expected,
            audit,
            event,
        })
    }
    pub(super) async fn download(&self) -> io::Result<Vec<u8>> {
        tokio::time::timeout(Duration::from_secs(30), download(self.url.clone()))
            .await
            .map_err(|_| reject("download timed out"))?
    }
    pub(super) fn finish(mut self, downloaded: io::Result<Vec<u8>>) -> io::Result<Value> {
        let result = downloaded.and_then(|bytes| {
            if !digest(&bytes)?.eq_ignore_ascii_case(&self.expected) {
                return Err(reject("artifact SHA-256 mismatch"));
            }
            create(&resolve(self.home.workspace(), &self.name, false)?, &bytes)?;
            Ok(bytes.len())
        });
        self.event["ok"] = json!(result.is_ok());
        writeln!(self.audit, "{}", self.event)?;
        self.audit.sync_data()?;
        result.map(|size| json!({"imported":self.name,"bytes":size,"sha256":self.expected}))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn rejects_internal_networks_and_alternate_origins() {
        for ip in [
            "0.0.0.0",
            "10.0.0.1",
            "100.64.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.30.0.1",
            "192.168.0.1",
            "198.18.0.2",
            "224.0.0.1",
            "::1",
            "::ffff:127.0.0.1",
        ] {
            assert!(!public(ip.parse().unwrap()));
        }
        assert!(public("8.8.8.8".parse().unwrap()));
        for url in [
            "file:///bad",
            "http://example.org",
            "https://127.1",
            "https://example.org:444",
            "https://a:b@example.org",
            "https://example.org/path?secret=1",
            "https://localhost/",
        ] {
            assert!(parse(url).is_err(), "{url}");
        }
        parse("https://example.org/release").unwrap();
    }
}
