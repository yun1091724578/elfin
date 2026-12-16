use elfin_ir::SandboxNetworkMode;
use elfin_sandbox::{
    build_bwrap_args, is_public_ip, is_public_ipv4, is_public_ipv6, normalize_allow_domain,
    parse_allow_preset, parse_credential_spec, parse_loopback_listen_addr, redact_secret_variants,
    render_sbpl_profile, BwrapLaunchSpec, SeatbeltPolicySpec, WorkspaceGitKind,
};
use std::ffi::OsString;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::path::PathBuf;

struct Rng(u64);

impl Rng {
    fn from_env() -> (Self, u64) {
        let seed = std::env::var("CORIN_PROP_SEED")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0x5A1D_B0C5_2026_1215);
        (Self(seed), seed)
    }

    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_range(&mut self, upper: usize) -> usize {
        if upper == 0 {
            0
        } else {
            (self.next_u64() as usize) % upper
        }
    }
}

#[test]
fn prop_sandbox_proxy_parsers_never_panic_and_reject_private_ips() {
    let (mut rng, seed) = Rng::from_env();

    // 1. Private, loopback, link-local, CGNAT, multicast, and IPv4-mapped private IPv6
    //    addresses MUST NEVER be classified as public egress destinations.
    let forbidden_v4 = [
        Ipv4Addr::new(0, 0, 0, 0),
        Ipv4Addr::new(10, 0, 0, 1),
        Ipv4Addr::new(10, 255, 255, 254),
        Ipv4Addr::new(100, 64, 0, 1),
        Ipv4Addr::new(100, 127, 255, 254),
        Ipv4Addr::new(127, 0, 0, 1),
        Ipv4Addr::new(127, 1, 2, 3),
        Ipv4Addr::new(169, 254, 169, 254), // Cloud IMDS
        Ipv4Addr::new(172, 16, 0, 1),
        Ipv4Addr::new(172, 31, 255, 254),
        Ipv4Addr::new(192, 168, 1, 1),
        Ipv4Addr::new(224, 0, 0, 1),
        Ipv4Addr::new(255, 255, 255, 255),
    ];
    for ip in forbidden_v4 {
        assert!(!is_public_ipv4(ip), "non-public IPv4 accepted: {ip}");
        assert!(!is_public_ip(IpAddr::V4(ip)));
        let mapped = ip.to_ipv6_mapped();
        assert!(
            !is_public_ipv6(mapped),
            "IPv4-mapped non-public IPv6 accepted: {mapped}"
        );
        assert!(!is_public_ip(IpAddr::V6(mapped)));
    }
    for ip6 in [
        Ipv6Addr::UNSPECIFIED,
        Ipv6Addr::LOCALHOST,
        Ipv6Addr::new(0xfc00, 0, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0xfd12, 0x3456, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1),
        Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 0, 1),
    ] {
        assert!(!is_public_ipv6(ip6), "non-public IPv6 accepted: {ip6}");
    }

    // 2. Fuzz domain allowlist, preset, credential spec, and loopback URL parsers on arbitrary strings.
    let chars = [
        'a', 'Z', '0', '.', '*', '-', '_', ':', '/', '@', '=', '?', '#', ' ', '\\', '\0', '\n',
        '(', ')', '"',
    ];
    for iter in 0..600 {
        let len = rng.gen_range(64);
        let raw: String = (0..len)
            .map(|_| chars[rng.gen_range(chars.len())])
            .collect();
        if let Ok(dom) = normalize_allow_domain(&raw) {
            assert!(
                !dom.contains('/') && !dom.contains('@') && !dom.contains(' '),
                "unsafe domain accepted: seed={seed} iter={iter} raw={raw:?} dom={dom:?}"
            );
        }
        let _ = parse_allow_preset(&raw);
        let _ = parse_credential_spec(&raw);
        let _ = parse_loopback_listen_addr(&raw);
    }
}

#[test]
fn prop_sandbox_policy_renderers_and_secret_redaction_handle_adversarial_inputs() {
    let (mut rng, seed) = Rng::from_env();
    let tricky_segments = [
        "normal",
        "with spaces",
        r#"quote"here"#,
        "paren(open)close",
        "semi;colon",
        "line\nbreak",
        "back\\slash",
    ];

    for iter in 0..100 {
        let seg = tricky_segments[rng.gen_range(tricky_segments.len())];
        let ws = PathBuf::from(format!("/tmp/ws-{iter}/{seg}"));
        let tmp = PathBuf::from(format!("/tmp/priv-{iter}"));

        // Seatbelt SBPL renderer must fail closed on control chars (\n/\r/\0) and succeed cleanly otherwise.
        let sbpl_res = render_sbpl_profile(&SeatbeltPolicySpec {
            workspace_root: ws.clone(),
            workspace_git: WorkspaceGitKind::Directory,
            private_tmp: tmp.clone(),
            home_dir: Some(PathBuf::from("/Users/test")),
            toolchain_dirs: vec![],
            extra_read_dirs: vec![PathBuf::from(format!("/opt/{seg}"))],
            extra_write_dirs: vec![],
            sensitive_targets: vec![],
            network_mode: if (rng.next_u64() & 1) == 0 {
                SandboxNetworkMode::Disabled
            } else {
                SandboxNetworkMode::LoopbackProxy {
                    listen_addr: "127.0.0.1:18080".to_string(),
                }
            },
        });
        if seg.contains('\n') || seg.contains('\r') || seg.contains('\0') {
            assert!(
                sbpl_res.is_err(),
                "SBPL renderer must reject control chars: seed={seed} iter={iter} seg={seg:?}"
            );
        } else {
            let sbpl = sbpl_res.expect("valid SBPL profile");
            assert!(sbpl.contains("(version 1)"), "seed={seed} iter={iter}");
        }

        // Bubblewrap arg builder must never panic and must keep `--` separator before argv.
        let bwrap = build_bwrap_args(&BwrapLaunchSpec {
            workspace_root: ws,
            workspace_git: WorkspaceGitKind::Directory,
            private_tmp: tmp,
            denied_file_sentinel: PathBuf::from("/tmp/deny-file"),
            denied_dir_sentinel: PathBuf::from("/tmp/deny-dir"),
            home_dir: Some(PathBuf::from("/home/test")),
            toolchain_dirs: vec![],
            extra_read_dirs: vec![],
            extra_write_dirs: vec![],
            sensitive_targets: vec![],
            network_mode: SandboxNetworkMode::Disabled,
            proxy_unix_socket: None,
            proxy_bridge_binary: None,
            env: vec![],
            cwd: PathBuf::from("/tmp"),
            program: OsString::from("/bin/echo"),
            args: vec![OsString::from(seg)],
        });
        assert!(
            bwrap.iter().any(|a| a == "--"),
            "bwrap missing argv terminator: seed={seed} iter={iter}"
        );
    }

    // Secret redaction must strip raw, base64, and URL-encoded variants completely.
    let secret = "ghp_SuperSecretToken_2026+=/";
    let body = format!("Authorization: Bearer {secret} and raw={secret}");
    let (redacted_bytes, count) = redact_secret_variants(body.as_bytes(), secret);
    let redacted = String::from_utf8_lossy(&redacted_bytes);
    assert!(count >= 2, "expected >=2 redactions, got {count}");
    assert!(
        !redacted.contains(secret),
        "secret leaked through redact_secret_variants: {redacted}"
    );
}
