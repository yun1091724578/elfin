//! Linux/Unix loopback-to-UDS proxy bridge executed inside `bwrap --unshare-net` namespaces.
//!
//! Inside an unshared network namespace, the host's `127.0.0.1` loopback listener is unreachable by
//! design, while a bind-mounted host Unix domain socket (`/tmp/elfin-proxy.sock`) remains reachable
//! across network namespaces. [`run_unix_proxy_bridge`] binds a local `127.0.0.1:0` listener inside
//! the isolated namespace, rewrites child proxy and broker URLs to point to that local port, spawns
//! the target command via Corin's `launch_managed` (zero raw `.spawn()`), and relays TCP <-> UDS
//! traffic via fiber-scoped cooperative tasks.

use std::ffi::{OsStr, OsString};
use std::io;
use std::path::Path;

const PROXY_ENV_KEYS: &[&str] = &[
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "ALL_PROXY",
    "http_proxy",
    "https_proxy",
    "all_proxy",
];

const NO_PROXY_ENV_KEYS: &[&str] = &["NO_PROXY", "no_proxy"];
const DEFAULT_NO_PROXY: &str = "localhost,127.0.0.1,::1";

/// Rewrite the TCP port of a loopback `http://` URL (`127.0.0.1`, `localhost`, or `[::1]`) to
/// `new_port`, preserving any path and query string verbatim.
///
/// Returns `None` if `raw` is not a loopback `http://` URL with an explicit port.
pub fn rewrite_loopback_url_port(raw: &str, new_port: u16) -> Option<String> {
    let rest = raw.strip_prefix("http://")?;
    let authority_end = rest.find(['/', '?', '#']).unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let suffix = &rest[authority_end..];

    if authority.contains('@') {
        return None;
    }

    let is_loopback_with_port = if let Some(after_v6) = authority.strip_prefix("[::1]:") {
        after_v6.parse::<u16>().is_ok()
    } else if let Some((host, port_str)) = authority.split_once(':') {
        let lower = host.to_ascii_lowercase();
        (lower == "127.0.0.1" || lower == "localhost") && port_str.parse::<u16>().is_ok()
    } else {
        false
    };

    if !is_loopback_with_port {
        return None;
    }
    Some(format!("http://127.0.0.1:{new_port}{suffix}"))
}

/// Build the child environment for a process running behind the in-namespace loopback bridge.
///
/// - Forces `HTTP_PROXY`, `HTTPS_PROXY`, `ALL_PROXY` (and lowercase variants) to
///   `http://127.0.0.1:<local_port>`.
/// - Ensures `NO_PROXY` / `no_proxy` is populated.
/// - Rewrites every `ELFIN_BROKER_URL_*` variable (and any other env var pointing at a loopback
///   `/broker/` endpoint) so its port targets `<local_port>`.
pub fn build_bridge_child_env(
    current_env: &[(OsString, OsString)],
    local_port: u16,
) -> Vec<(OsString, OsString)> {
    let proxy_url = format!("http://127.0.0.1:{local_port}");
    let mut out: Vec<(OsString, OsString)> = Vec::with_capacity(current_env.len() + 8);

    for (k, v) in current_env {
        if let Some(key_str) = k.to_str() {
            if PROXY_ENV_KEYS.contains(&key_str) {
                continue;
            }
            if let Some(val_str) = v.to_str() {
                let is_broker_url_var = key_str.starts_with("ELFIN_BROKER_URL_");
                let looks_like_loopback_broker = val_str.contains("/broker/");
                if is_broker_url_var || looks_like_loopback_broker {
                    if let Some(rewritten) = rewrite_loopback_url_port(val_str, local_port) {
                        out.push((k.clone(), OsString::from(rewritten)));
                        continue;
                    }
                }
            }
        }
        out.push((k.clone(), v.clone()));
    }

    for &key in PROXY_ENV_KEYS {
        out.push((OsString::from(key), OsString::from(&proxy_url)));
    }
    for &key in NO_PROXY_ENV_KEYS {
        if !out.iter().any(|(k, _)| k.to_str() == Some(key)) {
            out.push((OsString::from(key), OsString::from(DEFAULT_NO_PROXY)));
        }
    }

    out
}

/// Run the loopback-to-Unix-socket proxy bridge inside an isolated Unix network namespace.
///
/// Binds `127.0.0.1:0`, rewrites proxy and broker URLs to the bound port, launches `program` with
/// `args` via `corin_process::sandbox::launch_managed`, relays TCP connections to `unix_socket`
/// over fiber-scoped tasks, and returns the child's exit code.
#[cfg(unix)]
pub async fn run_unix_proxy_bridge(
    unix_socket: &Path,
    program: &OsStr,
    args: &[OsString],
) -> io::Result<i32> {
    use corin::core::{run_blocking_io, App, CancelToken};
    use corin_process::sandbox::{launch_managed, DefaultProcessLauncher, SandboxPolicy};
    use corin_process::JobLimits;
    use std::os::unix::process::ExitStatusExt;
    use std::process::{Command, Stdio};
    use std::sync::Arc;
    use std::time::Duration;
    use tokio::net::{TcpListener, UnixStream};
    use tokio::sync::Semaphore;

    const BRIDGE_MAX_CONCURRENCY: usize = 64;

    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let local_port = listener.local_addr()?.port();

    let current_env: Vec<(OsString, OsString)> = std::env::vars_os().collect();
    let child_env = build_bridge_child_env(&current_env, local_port);
    let program_owned = program.to_os_string();
    let args_owned: Vec<OsString> = args.to_vec();

    let app = App::new();
    let root_fiber = app.root_fiber();
    let relay_fiber = Arc::clone(&root_fiber);
    let socket_path = unix_socket.to_path_buf();
    let semaphore = Arc::new(Semaphore::new(BRIDGE_MAX_CONCURRENCY));

    let accept_cancel = root_fiber
        .spawn_scoped(move |cancel| async move {
            loop {
                let accepted = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    res = listener.accept() => res,
                };
                let (mut tcp, _) = match accepted {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let permit = tokio::select! {
                    biased;
                    () = cancel.cancelled() => break,
                    res = Arc::clone(&semaphore).acquire_owned() => match res {
                        Ok(p) => p,
                        Err(_) => break,
                    },
                };
                let sock = socket_path.clone();
                let _ = relay_fiber.spawn_scoped(move |conn_cancel| async move {
                    let _permit = permit;
                    let uds = tokio::select! {
                        biased;
                        () = conn_cancel.cancelled() => return,
                        res = UnixStream::connect(&sock) => match res {
                            Ok(s) => s,
                            Err(_) => return,
                        },
                    };
                    let mut uds = uds;
                    tokio::select! {
                        biased;
                        () = conn_cancel.cancelled() => {}
                        _ = tokio::io::copy_bidirectional(&mut tcp, &mut uds) => {}
                    }
                });
            }
        })
        .map_err(|e| io::Error::other(format!("failed to start unix proxy bridge fiber: {e}")))?;

    let launch_res = run_blocking_io(CancelToken::new(), move |_| -> io::Result<_> {
        let mut cmd = Command::new(&program_owned);
        cmd.env_clear()
            .args(&args_owned)
            .stdin(Stdio::inherit())
            .stdout(Stdio::inherit())
            .stderr(Stdio::inherit());
        for (k, v) in child_env {
            cmd.env(k, v);
        }
        let (child, _) = launch_managed(
            &mut cmd,
            &DefaultProcessLauncher,
            &SandboxPolicy::default(),
            JobLimits::default(),
        )?;
        Ok(child)
    })
    .await
    .map_err(|e| io::Error::other(e.to_string()))?;

    let mut child = match launch_res {
        Ok(c) => c,
        Err(err) => {
            accept_cancel.cancel();
            app.close().await;
            return Err(err);
        }
    };

    let exit_code = loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                let code = status
                    .code()
                    .unwrap_or_else(|| status.signal().map(|sig| 128 + sig).unwrap_or(1));
                break code;
            }
            Ok(None) => {
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            Err(err) => {
                child.terminate_and_reap();
                accept_cancel.cancel();
                app.close().await;
                return Err(err);
            }
        }
    };

    accept_cancel.cancel();
    app.close().await;
    Ok(exit_code)
}

/// Non-Unix stub returning [`io::ErrorKind::Unsupported`].
#[cfg(not(unix))]
pub async fn run_unix_proxy_bridge(
    _unix_socket: &Path,
    _program: &OsStr,
    _args: &[OsString],
) -> io::Result<i32> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "run_unix_proxy_bridge is only supported on Unix platforms",
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rewrites_loopback_urls_and_ignores_non_loopback_urls() {
        assert_eq!(
            rewrite_loopback_url_port("http://127.0.0.1:41234/broker/github/user?a=1", 55555),
            Some("http://127.0.0.1:55555/broker/github/user?a=1".to_string())
        );
        assert_eq!(
            rewrite_loopback_url_port("http://localhost:8080/broker/npm", 40001),
            Some("http://127.0.0.1:40001/broker/npm".to_string())
        );
        assert_eq!(
            rewrite_loopback_url_port("http://[::1]:8080/broker/openai/v1", 40002),
            Some("http://127.0.0.1:40002/broker/openai/v1".to_string())
        );
        assert_eq!(
            rewrite_loopback_url_port("https://api.github.com/user", 55555),
            None
        );
        assert_eq!(
            rewrite_loopback_url_port("http://10.0.0.1:8080/broker/a", 55555),
            None
        );
        assert_eq!(
            rewrite_loopback_url_port("http://user:pass@127.0.0.1:8080/broker/a", 55555),
            None
        );
    }

    #[test]
    fn bridge_env_rewrites_proxy_and_broker_urls_without_touching_tokens() {
        let initial = vec![
            (
                OsString::from("HTTP_PROXY"),
                OsString::from("http://127.0.0.1:9999"),
            ),
            (
                OsString::from("ELFIN_BROKER_URL_GITHUB"),
                OsString::from("http://127.0.0.1:9999/broker/github"),
            ),
            (
                OsString::from("ELFIN_BROKER_TOKEN_GITHUB"),
                OsString::from("elfin_broker_0123456789abcdef0123456789abcdef"),
            ),
            (
                OsString::from("NPM_CONFIG_REGISTRY"),
                OsString::from("http://127.0.0.1:9999/broker/npm"),
            ),
            (
                OsString::from("UNRELATED"),
                OsString::from("http://127.0.0.1:9999/other"),
            ),
        ];
        let out = build_bridge_child_env(&initial, 45678);
        let find = |k: &str| {
            out.iter()
                .find(|(ek, _)| ek.to_str() == Some(k))
                .map(|(_, v)| v.to_string_lossy().into_owned())
        };
        assert_eq!(
            find("HTTP_PROXY").as_deref(),
            Some("http://127.0.0.1:45678")
        );
        assert_eq!(
            find("HTTPS_PROXY").as_deref(),
            Some("http://127.0.0.1:45678")
        );
        assert_eq!(find("ALL_PROXY").as_deref(), Some("http://127.0.0.1:45678"));
        assert_eq!(
            find("ELFIN_BROKER_URL_GITHUB").as_deref(),
            Some("http://127.0.0.1:45678/broker/github")
        );
        assert_eq!(
            find("NPM_CONFIG_REGISTRY").as_deref(),
            Some("http://127.0.0.1:45678/broker/npm")
        );
        assert_eq!(
            find("ELFIN_BROKER_TOKEN_GITHUB").as_deref(),
            Some("elfin_broker_0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            find("UNRELATED").as_deref(),
            Some("http://127.0.0.1:9999/other")
        );
    }
}
