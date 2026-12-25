//! Negative counter-example tests for Corin ADR 0015 mental-model guards:
//! - `#[corin::service(envelope = "object")]` & structured `ErrorPayload` contracts;
//! - Unregistered and stale raw Corin call / bypass API allowlists (including macro-hidden calls).

use crate::arch_hygiene::mental_model::{
    check_corin_mental_model_bypasses_with, check_corin_service_contracts_in_ast,
    MentalModelAllowEntry,
};
use crate::arch_hygiene::model::{ParsedCrateSources, ParsedSrcFile};
use crate::rules::WorkspaceCrateSpec;

#[test]
fn corin_service_contract_guard_enforces_object_envelope_and_error_payload() {
    let bad_svc = syn::parse_file(
        "#[corin::service(name = \"demo\", version = 1)]\n\
         pub trait Demo {\n\
             async fn ping(&self) -> Result<String, String>;\n\
         }\n",
    )
    .expect("parse");
    let v = check_corin_service_contracts_in_ast("crates/contracts/src/demo.rs", &bad_svc);
    assert!(
        v.iter().any(|m| m.contains("envelope = \"object\"")),
        "missing object envelope must fail: {v:?}"
    );
    assert!(
        v.iter().any(|m| m.contains("ErrorPayload")),
        "raw String error return must fail: {v:?}"
    );

    let good_svc = syn::parse_file(
        "#[corin::service(name = \"demo\", version = 1, envelope = \"object\")]\n\
         pub trait Demo {\n\
             async fn ping(&self) -> std::result::Result<String, corin::ErrorPayload>;\n\
         }\n",
    )
    .expect("parse");
    let ok = check_corin_service_contracts_in_ast("crates/contracts/src/demo.rs", &good_svc);
    assert!(
        ok.is_empty(),
        "valid ADR 0015 service contract must pass: {ok:?}"
    );
}

#[test]
fn corin_mental_model_bypass_guard_catches_unregistered_and_stale_bypasses() {
    let bad_file = ParsedSrcFile {
        rel_posix: "crates/demo/src/a.rs".to_string(),
        module_id: "a".to_string(),
        module_parts: vec!["a".to_string()],
        is_bin: false,
        is_lib_rs: false,
        ast: syn::parse_file(
            "pub async fn f(ctx: &Ctx) {\n\
                 let _ = DemoService::local_direct(ctx);\n\
                 let _ = ctx.call_iface(\"x@1\", 1, \"m\", serde_json::Value::Null).await;\n\
                 let _ = ctx.emit(\"ev\", vec![]).await;\n\
                 let _ = ctx.hook_get(\"x\", |_| None);\n\
             }\n\
             #[tokio::test]\n\
             async fn test_bypass(ctx: &Ctx) {\n\
                 let _ = DemoService::local_direct(ctx);\n\
                 let _ = ctx.emit(\"ev\", vec![]).await;\n\
             }\n",
        )
        .expect("parse"),
    };
    let crates = vec![ParsedCrateSources {
        spec: WorkspaceCrateSpec {
            dir_name: "demo",
            crate_ident: "demo",
        },
        files: vec![bad_file],
    }];

    let v = check_corin_mental_model_bypasses_with(
        &crates,
        &[MentalModelAllowEntry {
            file: "crates/demo/src/stale.rs",
            count: 1,
            reason: "stale",
        }],
        &[],
    );
    assert!(
        v.iter()
            .any(|m| m.contains("crates/demo/src/a.rs") && m.contains("RAW_CORIN_CALL_ALLOWLIST")),
        "unregistered raw call / local_direct must fail: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("crates/demo/src/a.rs")
                && m.contains("ADVANCED_CORIN_API_ALLOWLIST")),
        "unregistered ctx.emit / hook_get must fail: {v:?}"
    );
    assert!(
        v.iter()
            .any(|m| m.contains("crates/demo/src/stale.rs") && m.contains("已过期")),
        "stale allowlist entry must fail: {v:?}"
    );

    let ok = check_corin_mental_model_bypasses_with(
        &crates,
        &[MentalModelAllowEntry {
            file: "crates/demo/src/a.rs",
            count: 2,
            reason: "explicitly audited raw call",
        }],
        &[MentalModelAllowEntry {
            file: "crates/demo/src/a.rs",
            count: 2,
            reason: "explicitly audited broadcast/hook",
        }],
    );
    assert!(
        ok.is_empty(),
        "exact liveness-pinned counts must pass: {ok:?}"
    );
}

#[test]
fn corin_mental_model_bypass_guard_catches_macro_hidden_calls() {
    let macro_file = ParsedSrcFile {
        rel_posix: "crates/demo/src/macro_bypass.rs".to_string(),
        module_id: "macro_bypass".to_string(),
        module_parts: vec!["macro_bypass".to_string()],
        is_bin: false,
        is_lib_rs: false,
        ast: syn::parse_file(
            "pub async fn f(ctx: &Ctx) {\n\
                 let _ = tokio::join!(\n\
                     ctx.call_iface(\"echo@1\", 1, \"echo\", serde_json::Value::Null),\n\
                     ctx.require_as::<Foo>(\"foo@1\"),\n\
                 );\n\
                 tokio::select! {\n\
                     _ = ctx.emit(\"ev\", vec![]) => {}\n\
                 }\n\
             }\n",
        )
        .expect("parse"),
    };
    let crates = vec![ParsedCrateSources {
        spec: WorkspaceCrateSpec {
            dir_name: "demo",
            crate_ident: "demo",
        },
        files: vec![macro_file],
    }];

    let v = check_corin_mental_model_bypasses_with(&crates, &[], &[]);
    assert!(
        v.iter().any(|m| m.contains("macro_bypass.rs")
            && m.contains("RAW_CORIN_CALL_ALLOWLIST")
            && m.contains("2 处")),
        "macro-hidden call_iface + require_as must be counted: {v:?}"
    );
    assert!(
        v.iter().any(|m| m.contains("macro_bypass.rs")
            && m.contains("ADVANCED_CORIN_API_ALLOWLIST")
            && m.contains("1 处")),
        "macro-hidden ctx.emit must be counted: {v:?}"
    );
}
