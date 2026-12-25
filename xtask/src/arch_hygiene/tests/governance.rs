//! Negative counter-example tests for audited FFI soundness, lint suppression bypasses
//! (`#[expect(...)]`, `#[cfg_attr(..., allow(...))]`, `unwrap_used` suppression), and `unsafe`
//! construct count ratchets (`R2-P0-5`).

use super::synthetic_crate;
use crate::arch_hygiene::docs_lints::check_root_unwrap_deny_lint;
use crate::arch_hygiene::ffi_policy::{
    check_unsafe_item_ratchet_with, check_windows_ffi_soundness_boundaries_with, UnsafeItemRatchet,
};
use crate::arch_hygiene::governance::{
    check_too_many_arguments_ratchet_with, check_unsafe_code_policy_with, UnsafeAllowEntry,
};

#[test]
fn windows_ffi_soundness_guard_rejects_pub_crate_aliases_nested_mods_and_enums() {
    let audited = &["crates/sandbox/src/inplace/windows_acl.rs"];
    let bad = vec![synthetic_crate(
        "sandbox",
        "elfin_sandbox",
        &[(
            "inplace/windows_acl.rs",
            r#"
            type SidAlias = PSID;
            type ChainedAlias = SidAlias;
            pub struct LocalBuffer(pub *mut std::ffi::c_void);
            pub(crate) struct CrateBuf(pub(crate) *const u8);
            pub enum RawEnum { Ptr(HANDLE) }
            pub fn revoke_sid_aces(_sid: PSID) {}
            pub(crate) fn alias_bypass(_sid: ChainedAlias) {}
            mod nested {
                pub(super) fn leaked_handle(_h: HANDLE) {}
            }
            pub struct Guard;
            impl Guard {
                pub fn attach(&self, _ptr: *const u8) {}
            }
            "#,
        )],
    )];
    let v = check_windows_ffi_soundness_boundaries_with(&bad, audited);
    assert_eq!(
        v.len(),
        7,
        "must catch all 7 FFI soundness breaches (pub, pub(crate), enum, type alias, nested mod, impl): {v:?}"
    );
    assert!(v.iter().any(|m| m.contains("LocalBuffer")));
    assert!(v.iter().any(|m| m.contains("CrateBuf")));
    assert!(v.iter().any(|m| m.contains("RawEnum::Ptr")));
    assert!(v.iter().any(|m| m.contains("revoke_sid_aces")));
    assert!(v.iter().any(|m| m.contains("alias_bypass")));
    assert!(v.iter().any(|m| m.contains("leaked_handle")));
    assert!(v.iter().any(|m| m.contains("attach")));

    let good = vec![synthetic_crate(
        "sandbox",
        "elfin_sandbox",
        &[(
            "inplace/windows_acl.rs",
            r#"
            pub struct LocalBuffer(*mut std::ffi::c_void);
            pub struct OwnedSid(PSID);
            impl OwnedSid {
                pub fn as_psid(&self) -> PSID { self.0 }
            }
            impl LocalBuffer {
                pub(crate) unsafe fn from_raw(p: *mut std::ffi::c_void) -> Self { Self(p) }
            }
            pub fn revoke_sid_aces(_sid: &OwnedSid) {}
            "#,
        )],
    )];
    let v_ok = check_windows_ffi_soundness_boundaries_with(&good, audited);
    assert!(
        v_ok.is_empty(),
        "private raw ptr fields, unsafe constructors, and &OwnedSid APIs must pass: {v_ok:?}"
    );
}

#[test]
fn governance_guards_block_expect_cfg_attr_unwrap_allow_and_file_level_unsafe_growth() {
    let bad_unsafe = vec![synthetic_crate(
        "sandbox",
        "elfin_sandbox",
        &[
            (
                "lib.rs",
                "#![deny(unsafe_code)]\n#![cfg_attr(not(test), deny(clippy::unwrap_used, clippy::expect_used))]\n",
            ),
            (
                "inplace/windows.rs",
                r#"
                #![allow(unsafe_code)]
                #[expect(unsafe_code)]
                fn sneaky_expect() { unsafe {} }
                #[cfg_attr(windows, allow(unsafe_code))]
                fn sneaky_cfg_attr() { unsafe {} }
                #[expect(clippy::too_many_arguments)]
                fn too_many(a: u8, b: u8, c: u8, d: u8, e: u8, f: u8, g: u8, h: u8) {}
                #[allow(clippy::unwrap_used)]
                fn sneaky_unwrap() { Some(1).unwrap(); }
                "#,
            ),
        ],
    )];

    // 1. #[expect(unsafe_code)] and #[cfg_attr(windows, allow(unsafe_code))] are counted!
    let v_unsafe = check_unsafe_code_policy_with(
        &bad_unsafe,
        &["elfin-sandbox"],
        &[UnsafeAllowEntry {
            file: "crates/sandbox/src/inplace/windows.rs",
            count: 1,
            reason: "audited",
        }],
    );
    assert!(
        v_unsafe.iter().any(|m| m.contains("实际数量为 3")),
        "must count allow + expect + cfg_attr(allow) as 3, got: {v_unsafe:?}"
    );

    // 2. Adding an extra `unsafe {}` block under file-level `#![allow(unsafe_code)]` trips ratchet!
    let v_ratchet = check_unsafe_item_ratchet_with(
        &bad_unsafe,
        &[UnsafeItemRatchet {
            file: "crates/sandbox/src/inplace/windows.rs",
            count: 1,
        }],
    );
    assert!(
        v_ratchet
            .iter()
            .any(|m| m.contains("增至 2 处") && m.contains("上限 1")),
        "extra unsafe block under file-level allow must fail ratchet: {v_ratchet:?}"
    );

    // 3. #[expect(clippy::too_many_arguments)] is caught!
    let v_args = check_too_many_arguments_ratchet_with(&bad_unsafe, &[]);
    assert!(
        v_args.iter().any(|m| m.contains("too_many_arguments")),
        "#[expect(clippy::too_many_arguments)] must fail ratchet: {v_args:?}"
    );

    // 4. Local #[allow(clippy::unwrap_used)] in submodule is caught!
    let v_unwrap = check_root_unwrap_deny_lint(&crate::workspace_root(), &bad_unsafe);
    assert!(
        v_unwrap.iter().any(|m| m.contains("clippy::unwrap_used")),
        "local #[allow(clippy::unwrap_used)] must fail lint guard: {v_unwrap:?}"
    );
}
