use super::common::*;
use crate::gitignore::glob_segment_match;
#[test]
fn wildcard_matcher_handles_stars_and_questions() {
    assert!(glob_segment_match("*.rs", "main.rs"));
    assert!(glob_segment_match(
        "crates/*/src/*.rs",
        "crates/tools/src/lib.rs"
    ));
    assert!(glob_segment_match("a?c.txt", "abc.txt"));
    assert!(!glob_segment_match("*.rs", "README.md"));
    assert!(!glob_segment_match("a?c.txt", "ac.txt"));
}

#[test]
fn base64_and_image_magic_bytes_match_rfc4648_and_formats() {
    assert_eq!(encode_base64(b""), "");
    assert_eq!(encode_base64(b"f"), "Zg==");
    assert_eq!(encode_base64(b"fo"), "Zm8=");
    assert_eq!(encode_base64(b"foo"), "Zm9v");
    assert_eq!(encode_base64(b"foob"), "Zm9vYg==");
    assert_eq!(encode_base64(b"fooba"), "Zm9vYmE=");
    assert_eq!(encode_base64(b"foobar"), "Zm9vYmFy");

    assert_eq!(detect_image_mime(b"\x89PNG\r\n\x1a\n"), Some("image/png"));
    assert_eq!(
        detect_image_mime(&[0xFF, 0xD8, 0xFF, 0xE0]),
        Some("image/jpeg")
    );
    assert_eq!(detect_image_mime(b"GIF87a..."), Some("image/gif"));
    assert_eq!(detect_image_mime(b"GIF89a..."), Some("image/gif"));
    assert_eq!(
        detect_image_mime(b"RIFF\x00\x00\x00\x00WEBP"),
        Some("image/webp")
    );
    assert_eq!(detect_image_mime(b"plain text"), None);
    assert_eq!(detect_image_mime(b"RIFF1234"), None);
}

#[test]
fn mixed_eol_splice_preserves_untouched_lf_and_crlf_lines() {
    let mut orig = "line1_crlf\r\nline2_lf\nline3_crlf\r\n".to_string();
    assert!(matches!(detect_file_eol(&orig), FileEol::Mixed { .. }));
    splice_mixed_eol(&mut orig, "line2_lf", "line2_edited", false, true, None);
    assert_eq!(orig, "line1_crlf\r\nline2_edited\nline3_crlf\r\n");
}

#[test]
fn create_new_file_atomically_never_overwrites_existing_target() {
    let dir =
        std::env::temp_dir().join(format!("elfin_create_new_{}_{}", std::process::id(), 8842));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    let target = dir.join("exclusive.txt");

    create_new_file_atomically(&target, b"first-winner").expect("initial create");
    assert_eq!(std::fs::read(&target).unwrap(), b"first-winner");

    let err = create_new_file_atomically(&target, b"second-loser")
        .expect_err("must reject existing target");
    assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
    assert_eq!(std::fs::read(&target).unwrap(), b"first-winner");
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn required_literal_soundness_and_regex_features_work_accurately() {
    use super::regex_engine::{NfaScratch, Prefilter, RegexExecState, SimpleRegex};

    let alt = SimpleRegex::compile("alpha|beta", true).expect("compile");
    assert!(matches!(alt.prefilter, Prefilter::None));

    let star = SimpleRegex::compile("(NEEDLE)*", true).expect("compile");
    assert!(matches!(star.prefilter, Prefilter::None));

    let plus = SimpleRegex::compile("(alpha|beta).*NEEDLE_TOKEN_[0-9]+", true).expect("compile");
    assert!(matches!(plus.prefilter, Prefilter::Bytes(_)));
    assert!(!plus.prefilter.may_match(b"alpha beta gamma"));
    assert!(plus.prefilter.may_match(b"xx NEEDLE_TOKEN_99"));

    let re_cap = SimpleRegex::compile("([a-z0-9_]+|alpha|beta)+_[0-9]+", true).expect("compile");
    let mut tiny_exec = RegexExecState::new(re_cap.num_states(), 2);
    for s in ["alpha_beta_gamma_123", "no_match_here", "xyz_999", "___0"] {
        let expected = re_cap.is_match_nfa(s, &mut NfaScratch::new(re_cap.num_states()));
        assert_eq!(re_cap.is_match(s, &mut tiny_exec), expected);
    }

    let re_rare = SimpleRegex::compile(
        r"([a-z0-9_]+|alpha|beta|gamma|delta)+_[0-9]+@[a-z]+\.(rs|toml|md)",
        true,
    )
    .expect("compile");
    assert!(matches!(re_rare.prefilter, Prefilter::SingleByte(b'@')));

    // Word boundaries, counted quantifiers, non-capturing groups, inline (?i), lazy *?, and fail-closed \x.
    let wb = SimpleRegex::compile(r"\bfn\b", true).expect("word boundary");
    let mut wb_exec = wb.new_exec_state();
    assert!(wb.is_match("pub fn main()", &mut wb_exec));
    assert!(!wb.is_match("pub my_fn_2()", &mut wb_exec));
    assert!(!wb.is_match("bfnb", &mut wb_exec));

    let rep = SimpleRegex::compile(r"(?:foo|bar){2,3}", true).expect("counted rep");
    let mut rep_exec = rep.new_exec_state();
    assert!(rep.is_match("foobar", &mut rep_exec));
    assert!(!rep.is_match("foo", &mut rep_exec));

    let ci = SimpleRegex::compile(r"(?i)hello", true).expect("inline ci");
    let mut ci_exec = ci.new_exec_state();
    assert!(ci.is_match("HeLLo world", &mut ci_exec));

    let lazy = SimpleRegex::compile(r"a+?b", true).expect("lazy");
    let mut lazy_exec = lazy.new_exec_state();
    assert!(lazy.is_match("aaab", &mut lazy_exec));

    assert!(SimpleRegex::compile(r"\x41", true).is_err());

    // Case-insensitive character class ranges & escaped endpoints.
    let z_a = SimpleRegex::compile(r"(?i)^[Z-a]$", true).expect("Z-a");
    let mut e1 = z_a.new_exec_state();
    assert!(z_a.is_match("a", &mut e1));
    assert!(z_a.is_match("A", &mut e1));
    assert!(z_a.is_match("z", &mut e1));
    assert!(z_a.is_match("_", &mut e1));
    assert!(!z_a.is_match("b", &mut e1));

    let neg = SimpleRegex::compile(r"(?i)^[^0-Z]$", true).expect("^0-Z");
    let mut e2 = neg.new_exec_state();
    assert!(neg.is_match("_", &mut e2));
    assert!(!neg.is_match("a", &mut e2));

    let hex = SimpleRegex::compile(r"(?i)^[0-F]$", true).expect("0-F");
    let mut e3 = hex.new_exec_state();
    assert!(hex.is_match("f", &mut e3));
    assert!(!hex.is_match("g", &mut e3));
    assert!(!hex.is_match("_", &mut e3));

    let umlaut = SimpleRegex::compile(r"(?i)^[ä]$", true).expect("ä");
    let mut e4 = umlaut.new_exec_state();
    assert!(umlaut.is_match("Ä", &mut e4));

    let esc_lo = SimpleRegex::compile(r"^[\t-\r]$", true).expect("esc lo");
    let mut e5 = esc_lo.new_exec_state();
    assert!(esc_lo.is_match("\n", &mut e5));
    assert!(!esc_lo.is_match("-", &mut e5));

    let esc_hi = SimpleRegex::compile(r"^[a-\]]$", true);
    assert!(esc_hi.is_err()); // ']' (93) < 'a' (97) -> invalid range, not unclosed/panic
    let esc_hi_ok = SimpleRegex::compile(r"^[ -\\]$", true).expect("space to backslash");
    let mut e6 = esc_hi_ok.new_exec_state();
    assert!(esc_hi_ok.is_match("A", &mut e6));
    assert!(esc_hi_ok.is_match("\\", &mut e6));
}

#[test]
fn fuzzy_edit_exact_span_avoids_earlier_collision_phantom_eof_and_preserves_python_indent() {
    // 1. Substring collision: line 1 contains `fn init() {`, line 3 is `fn init() {`.
    let hay = "pub fn init() {\n    let x = 1;\nfn init() {\n    let y = 2;\n}\n";
    let (s, e, adj) = find_unique_fuzzy_text_span(hay, "fn init() {   ").expect("match line 3");
    assert_eq!(&hay[s..e], "fn init() {");
    assert_eq!(adj, IndentAdjustment::None);
    assert!(s > 20, "must point to line 3, not inside line 1");
    let mut updated = hay.to_string();
    updated.replace_range(s..e, &adj.apply_to_text("fn init_v2() {"));
    assert!(updated.starts_with("pub fn init() {\n"));
    assert!(updated.contains("\nfn init_v2() {\n"));

    // 2. Phantom trailing empty line after `\n` must never match whitespace-only needle.
    let single = "fn main() {}\n";
    assert_eq!(
        find_unique_fuzzy_text_span(single, "   "),
        Err(FuzzyMatchError::NotFound)
    );

    // 3. Python indentation preservation on unindented single-line and uniformly shifted multi-line edits.
    let py = "def f(self):\n    if True:\n        return self.x\n";
    let (s2, e2, adj2) =
        find_unique_fuzzy_text_span(py, "return self.x ").expect("fuzzy indent match");
    assert_eq!(adj2, IndentAdjustment::AddPrefix("        ".to_string()));
    let mut py_out = py.to_string();
    py_out.replace_range(s2..e2, &adj2.apply_to_text("return self.y"));
    assert_eq!(
        py_out,
        "def f(self):\n    if True:\n        return self.y\n"
    );

    // 4. Union schema preserves valid strings in coerce_arguments_against_schema.
    let schema = serde_json::json!({
        "type": "object",
        "properties": {
            "id": { "type": ["string", "integer"] },
            "flag": { "type": ["string", "boolean"] }
        }
    });
    let coerced = crate::coerce::coerce_arguments_against_schema(
        &schema,
        serde_json::json!({"id": "007", "flag": "true"}),
    );
    assert_eq!(coerced["id"], serde_json::json!("007"));
    assert_eq!(coerced["flag"], serde_json::json!("true"));
}

#[test]
fn search_deep_directory_does_not_abort_sibling_walk_and_preserves_query_spaces() {
    use crate::config::ToolsPluginConfig;
    use crate::sandbox::WorkspaceSandbox;
    use corin::core::CancelToken;

    let root = std::env::temp_dir().join(format!("elfin_deep_search_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&root);
    // Create a 70-level directory sorted alphabetically before `z_src/`!
    let mut deep = root.join("a_deep");
    for i in 0..70 {
        deep.push(format!("d{i}"));
    }
    std::fs::create_dir_all(&deep).unwrap();
    let src_dir = root.join("z_src");
    std::fs::create_dir_all(&src_dir).unwrap();
    std::fs::write(src_dir.join("lib.rs"), "fn foo () {}\nfn foo_bar() {}\n").unwrap();

    let sandbox = WorkspaceSandbox::new(&root).unwrap();
    let cfg = ToolsPluginConfig {
        workspace_root: Some(root.to_string_lossy().to_string()),
        ..ToolsPluginConfig::default()
    };
    let res = super::exec_search_files(
        &sandbox,
        &cfg,
        serde_json::json!({"query": "fn foo "}),
        &CancelToken::new(),
    );
    let out = match res {
        crate::error::ToolExecOutcome::Completed(o) => o,
        other => panic!("unexpected outcome: {other:?}"),
    };
    let text: String = out
        .content
        .iter()
        .filter_map(|c| match c {
            elfin_ir::UserContent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect();
    assert!(
        text.contains("z_src/lib.rs:1: fn foo () {}"),
        "deep sibling dir must not abort walk and trailing space in query must be preserved: {text}"
    );
    assert!(
        !text.contains("fn foo_bar"),
        "trailing space in query must exclude fn foo_bar: {text}"
    );
    let _ = std::fs::remove_dir_all(&root);
}

#[test]
fn read_file_supports_end_line_and_limit_precedence() {
    use crate::fs_tools::ReadLedger;
    use crate::{ToolsPluginConfig, WorkspaceSandbox};
    use corin::core::CancelToken;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let sample = (1..=10)
        .map(|i| format!("line-{i}"))
        .collect::<Vec<_>>()
        .join("\n");
    std::fs::write(root.join("sample.txt"), sample).unwrap();

    let sandbox = WorkspaceSandbox::new(root).unwrap();
    let cfg = ToolsPluginConfig {
        workspace_root: Some(root.to_string_lossy().to_string()),
        ..ToolsPluginConfig::default()
    };
    let ledger = ReadLedger::default();
    let scoped = ledger.for_session(Some("s-read"));

    let extract = |args: serde_json::Value| -> String {
        let res = super::exec_read_file(&sandbox, &cfg, scoped, args, &CancelToken::new());
        let out = match res {
            crate::error::ToolExecOutcome::Completed(o) => o,
            other => panic!("unexpected outcome: {other:?}"),
        };
        assert!(!out.is_error, "read_file failed: {out:?}");
        out.content
            .iter()
            .filter_map(|c| match c {
                elfin_ir::UserContent::Text { text } => Some(text.as_str()),
                _ => None,
            })
            .collect()
    };

    let range = extract(serde_json::json!({
        "path": "sample.txt",
        "start_line": 3,
        "end_line": 5
    }));
    assert!(range.contains("3: line-3"), "{range}");
    assert!(range.contains("5: line-5"), "{range}");
    assert!(!range.contains("2: line-2"), "{range}");
    assert!(!range.contains("6: line-6"), "{range}");

    // Explicit `limit` takes precedence over `end_line`.
    let limited = extract(serde_json::json!({
        "path": "sample.txt",
        "start_line": 3,
        "end_line": 8,
        "limit": 2
    }));
    assert!(limited.contains("3: line-3"), "{limited}");
    assert!(limited.contains("4: line-4"), "{limited}");
    assert!(!limited.contains("5: line-5"), "{limited}");
}

#[test]
fn scoped_read_ledger_tombstone_blocks_stale_scope_fallback_even_if_file_recreated() {
    use crate::fs_tools::ReadLedger;
    use crate::WorkspaceSandbox;

    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let file = root.join("doc.txt");
    let raw = b"same bytes\n";
    std::fs::write(&file, raw).unwrap();
    let sandbox = WorkspaceSandbox::new(root).unwrap();
    let canon = sandbox.resolve_existing("doc.txt").unwrap();
    let meta = std::fs::metadata(&canon).unwrap();

    // Seed an initial stamp to capture its fingerprint, then simulate a cold restarted ledger.
    let prior_ledger = ReadLedger::default();
    let stamp = prior_ledger
        .for_session(Some("s1"))
        .record(canon.clone(), &meta, raw);
    let scope = elfin_ir::ToolExecutionScope {
        instance: Some(1),
        visible: Default::default(),
        read_fingerprints: vec![stamp.to_ir_fingerprint("doc.txt".to_string())],
    };

    let cold_ledger = ReadLedger::default();
    let scoped = cold_ledger.for_session_with_scope(Some("s1"), &scope, &sandbox);
    // 1. Cold miss resolves cleanly from projected scope.
    let from_scope = scoped.get(&canon).expect("cold lookup hits scope");
    assert!(from_scope.matches_bytes(raw));

    // 2. Same-turn deletion writes a Deleted tombstone; even though doc.txt still exists on disk
    //    with identical bytes and `scope` still contains the old fingerprint, `get` returns None.
    scoped.remove(&canon);
    assert!(
        scoped.get(&canon).is_none(),
        "Deleted tombstone must prevent falling back to stale turn-start scope"
    );

    // 3. A subsequent fresh read overwrites the tombstone cleanly.
    let refreshed = scoped.record(canon.clone(), &meta, raw);
    assert!(refreshed.matches_bytes(raw));
    assert!(scoped.get(&canon).is_some());
}
