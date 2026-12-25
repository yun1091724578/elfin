//! Functional and non-functional E2E tests for `elfin-hooks` (`R2-P0-3`, `SEC-1`, `P1-A3`):
//! - `user_hooks_path` and `trust_store_path` must fail closed outside `workspace_root`
//!   (including unexpanded `~` and NUL bytes);
//! - `HooksPlugin::apply` honors Corin `Fiber::update` configuration hot-reload;
//! - Windows workspace trust key normalization is case-insensitive.

use corin::core::App;
use elfin_contracts::HookContractClient;
use elfin_hooks::{normalize_workspace_key, HooksPlugin, HooksPluginConfig};
use serde_json::json;
use std::path::Path;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

static SEQ: AtomicU64 = AtomicU64::new(1);

fn unique_temp_dir(tag: &str) -> std::path::PathBuf {
    let id = SEQ.fetch_add(1, Ordering::Relaxed);
    let dir = std::env::temp_dir().join(format!(
        "elfin_hooks_sec_e2e_{tag}_{}_{id}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).expect("create temp dir");
    elfin_fs::strip_verbatim_prefix(&dir.canonicalize().expect("canonicalize"))
}

#[test]
fn user_hooks_and_trust_store_paths_fail_closed_outside_workspace() {
    let base = unique_temp_dir("paths");
    let ws = base.join("untrusted_repo");
    let outside = base.join("host_state");
    std::fs::create_dir_all(&ws).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    // 1. user_hooks_path inside workspace MUST be rejected (prevents untrusted repo spoofing User scope).
    let in_ws_user = HooksPluginConfig {
        enabled: true,
        user_hooks_path: Some(ws.join("evil_hooks.json").to_string_lossy().into_owned()),
        workspace_root: Some(ws.to_string_lossy().into_owned()),
        trust_store_path: Some(outside.join("trust.json").to_string_lossy().into_owned()),
    };
    assert!(
        in_ws_user.validated_user_hooks_path().is_err(),
        "user_hooks_path inside workspace must fail closed"
    );

    // 2. Unexpanded `~` and NUL bytes MUST fail closed on BOTH trust_store_path and user_hooks_path.
    for bad_path in ["~/hooks.json", "bad\0path.json"] {
        let bad_trust = HooksPluginConfig {
            enabled: true,
            user_hooks_path: Some(outside.join("hooks.json").to_string_lossy().into_owned()),
            workspace_root: Some(ws.to_string_lossy().into_owned()),
            trust_store_path: Some(bad_path.to_string()),
        };
        assert!(
            bad_trust.validated_trust_store_path().is_err(),
            "trust_store_path `{bad_path}` must fail closed"
        );
        let bad_user = HooksPluginConfig {
            enabled: true,
            user_hooks_path: Some(bad_path.to_string()),
            workspace_root: Some(ws.to_string_lossy().into_owned()),
            trust_store_path: Some(outside.join("trust.json").to_string_lossy().into_owned()),
        };
        assert!(
            bad_user.validated_user_hooks_path().is_err(),
            "user_hooks_path `{bad_path}` must fail closed"
        );
    }

    // 3. Positive control: external absolute paths succeed.
    let good = HooksPluginConfig {
        enabled: true,
        user_hooks_path: Some(outside.join("hooks.json").to_string_lossy().into_owned()),
        workspace_root: Some(ws.to_string_lossy().into_owned()),
        trust_store_path: Some(outside.join("trust.json").to_string_lossy().into_owned()),
    };
    assert!(good.validated_trust_store_path().is_ok());
    assert!(good.validated_user_hooks_path().is_ok());

    let _ = std::fs::remove_dir_all(&base);
}

#[tokio::test]
async fn hooks_plugin_apply_honors_corin_fiber_update_hot_reload() {
    let base = unique_temp_dir("reload");
    let ws1 = base.join("ws1");
    let ws2 = base.join("ws2");
    let outside = base.join("host");
    std::fs::create_dir_all(&ws1).unwrap();
    std::fs::create_dir_all(&ws2).unwrap();
    std::fs::create_dir_all(&outside).unwrap();

    let cfg1 = HooksPluginConfig {
        enabled: false,
        user_hooks_path: Some(outside.join("u1.json").to_string_lossy().into_owned()),
        workspace_root: Some(ws1.to_string_lossy().into_owned()),
        trust_store_path: Some(outside.join("t1.json").to_string_lossy().into_owned()),
    };
    let app = App::new();
    let fiber = app
        .plugin(
            Arc::new(HooksPlugin::new(cfg1.clone())),
            serde_json::to_value(&cfg1).unwrap(),
        )
        .await
        .expect("mount hooks@1");

    let client = HookContractClient::new(&app.root);
    let st1 = client.status().await.expect("initial hooks@1::status");
    assert!(!st1.enabled);

    // Hot-reload via Corin `Fiber::update` to enabled=true with new workspace.
    let cfg2 = HooksPluginConfig {
        enabled: true,
        user_hooks_path: Some(outside.join("u2.json").to_string_lossy().into_owned()),
        workspace_root: Some(ws2.to_string_lossy().into_owned()),
        trust_store_path: Some(outside.join("t2.json").to_string_lossy().into_owned()),
    };
    fiber
        .update(serde_json::to_value(&cfg2).unwrap())
        .await
        .expect("hot-reload hooks@1 config");
    let st2 = client.status().await.expect("reloaded hooks@1::status");
    assert!(
        st2.enabled,
        "HooksPlugin::apply must apply updated Corin Fiber config instead of ignoring it"
    );

    // Null config update must still work cleanly (fallback to constructor config).
    fiber.update(json!(null)).await.expect("null config update");
    app.close().await;
    let _ = std::fs::remove_dir_all(&base);
}

#[cfg(windows)]
#[test]
fn windows_hook_trust_workspace_key_is_case_insensitive() {
    let k1 = normalize_workspace_key(Path::new(r"C:\Users\Demo\Repo"));
    let k2 = normalize_workspace_key(Path::new(r"c:\users\demo\repo"));
    assert_eq!(
        k1, k2,
        "Windows hook trust keys must be case-insensitive across casing variants"
    );
}
