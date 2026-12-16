#![forbid(unsafe_code)]

//! Differential correctness suite and reproducible release microbenchmark for `search_files`.
//!
//! Run unit/differential tests:
//!   `.\cargo.cmd test --locked -p elfin-tools --test search_perf_and_diff`
//! Run release microbenchmark:
//!   `.\cargo.cmd test --release --locked -p elfin-tools --test search_perf_and_diff -- --ignored --nocapture`

use corin::core::CancelToken;
use elfin_ir::ToolExecutionRequest;
use elfin_tools::{ToolsPluginConfig, ToolsService};
use serde_json::json;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Instant;

static TEST_DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempWorkspace {
    root: PathBuf,
}

impl TempWorkspace {
    fn new(tag: &str) -> Self {
        let seq = TEST_DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let root =
            elfin_fs::strip_verbatim_prefix(&std::env::temp_dir().canonicalize().unwrap()).join(
                format!("elfin_search_diff_{tag}_{}_{}", std::process::id(), seq),
            );
        let _ = std::fs::remove_dir_all(&root);
        std::fs::create_dir_all(&root).expect("create temp workspace");
        Self { root }
    }

    fn write(&self, rel: &str, bytes: &[u8]) {
        let full = self.root.join(rel);
        if let Some(parent) = full.parent() {
            std::fs::create_dir_all(parent).expect("create parent dirs");
        }
        std::fs::write(full, bytes).expect("write fixture file");
    }

    fn path(&self) -> &Path {
        &self.root
    }
}

impl Drop for TempWorkspace {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.root);
    }
}

fn fnv1a_64(bytes: &[u8]) -> u64 {
    let mut h: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        h ^= b as u64;
        h = h.wrapping_mul(0x0100_0000_01b3);
    }
    h
}

fn make_tools_service(
    root: &Path,
    max_file_bytes: usize,
    max_search_results: usize,
) -> ToolsService {
    let cfg: ToolsPluginConfig = serde_json::from_value(json!({
        "workspace_root": root.to_string_lossy(),
        "max_file_bytes": max_file_bytes,
        "max_search_results": max_search_results,
        "enable_shell": false
    }))
    .expect("parse ToolsPluginConfig");
    ToolsService::new(cfg).expect("init ToolsService")
}

async fn run_search(
    svc: &ToolsService,
    args: serde_json::Value,
    cancel: CancelToken,
) -> (bool, String) {
    let req = ToolExecutionRequest {
        scope: None,
        tool_call_id: "c1".to_string(),
        name: "search_files".to_string(),
        arguments: args,
        timeout_ms: None,
        session_id: None,
        run_id: None,
    };
    let out = svc.execute(req, cancel).await;
    let text = out
        .content
        .iter()
        .filter_map(|c| match c {
            elfin_ir::UserContent::Text { text } => Some(text.as_str()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .join("");
    (out.is_error, text)
}

// ============================================================================
// Frozen Pre-Optimization Reference Regex Matcher (Immutable Ground Truth)
// ============================================================================

mod ref_nfa {
    const MAX_NFA_STATES: usize = 512;

    #[derive(Clone)]
    enum Matcher {
        Any,
        Literal(char),
        Class {
            negated: bool,
            ranges: Vec<(char, char)>,
            shorthands: Vec<Matcher>,
        },
        Digit,
        NonDigit,
        Word,
        NonWord,
        Space,
        NonSpace,
    }

    impl Matcher {
        fn matches(&self, ch: char, case_sensitive: bool) -> bool {
            match self {
                Self::Any => ch != '\n' && ch != '\r',
                Self::Literal(c) => {
                    if case_sensitive {
                        ch == *c
                    } else {
                        ch.to_lowercase().eq(c.to_lowercase())
                    }
                }
                Self::Digit => ch.is_ascii_digit(),
                Self::NonDigit => !ch.is_ascii_digit(),
                Self::Word => ch.is_ascii_alphanumeric() || ch == '_',
                Self::NonWord => !(ch.is_ascii_alphanumeric() || ch == '_'),
                Self::Space => ch.is_whitespace(),
                Self::NonSpace => !ch.is_whitespace(),
                Self::Class {
                    negated,
                    ranges,
                    shorthands,
                } => {
                    let mut hit = shorthands.iter().any(|s| s.matches(ch, case_sensitive));
                    if !hit {
                        for &(lo, hi) in ranges {
                            if case_sensitive {
                                if ch >= lo && ch <= hi {
                                    hit = true;
                                    break;
                                }
                            } else {
                                let cl = ch.to_ascii_lowercase();
                                let cu = ch.to_ascii_uppercase();
                                let lo_l = lo.to_ascii_lowercase();
                                let hi_l = hi.to_ascii_lowercase();
                                if (cl >= lo_l && cl <= hi_l) || (cu >= lo && cu <= hi) {
                                    hit = true;
                                    break;
                                }
                            }
                        }
                    }
                    if *negated {
                        !hit
                    } else {
                        hit
                    }
                }
            }
        }
    }

    enum State {
        Match,
        Split(usize, usize),
        Step(Matcher, usize),
        AnchorStart(usize),
        AnchorEnd(usize),
    }

    struct Frag {
        start: usize,
        out: Vec<usize>,
    }

    pub struct RefRegex {
        states: Vec<State>,
        start: usize,
        match_state: usize,
        case_sensitive: bool,
    }

    impl RefRegex {
        pub fn compile(pattern: &str, case_sensitive: bool) -> Result<Self, String> {
            let chars: Vec<char> = pattern.chars().collect();
            let mut b = Builder {
                chars: &chars,
                pos: 0,
                states: Vec::new(),
            };
            let frag = b.parse_alt()?;
            if b.pos != chars.len() {
                return Err(format!("unexpected `{}`", chars[b.pos]));
            }
            let match_state = b.push(State::Match)?;
            b.patch(&frag.out, match_state);
            Ok(Self {
                states: b.states,
                start: frag.start,
                match_state,
                case_sensitive,
            })
        }

        fn eps(&self, active: &mut [bool], pos: usize, text_len: usize) {
            let mut stack: Vec<usize> = active
                .iter()
                .enumerate()
                .filter_map(|(i, &on)| on.then_some(i))
                .collect();
            while let Some(idx) = stack.pop() {
                match self.states[idx] {
                    State::Split(a, b) => {
                        for t in [a, b] {
                            if !active[t] {
                                active[t] = true;
                                stack.push(t);
                            }
                        }
                    }
                    State::AnchorStart(t) if pos == 0 && !active[t] => {
                        active[t] = true;
                        stack.push(t);
                    }
                    State::AnchorEnd(t) if pos == text_len && !active[t] => {
                        active[t] = true;
                        stack.push(t);
                    }
                    _ => {}
                }
            }
        }

        pub fn is_match(&self, text: &str) -> bool {
            let chars: Vec<char> = text.chars().collect();
            let n = self.states.len();
            let mut curr = vec![false; n];
            let mut next = vec![false; n];
            for pos in 0..=chars.len() {
                curr[self.start] = true;
                self.eps(&mut curr, pos, chars.len());
                if curr[self.match_state] {
                    return true;
                }
                if pos == chars.len() {
                    break;
                }
                let ch = chars[pos];
                next.fill(false);
                for (idx, &on) in curr.iter().enumerate() {
                    if on {
                        if let State::Step(ref m, target) = self.states[idx] {
                            if m.matches(ch, self.case_sensitive) {
                                next[target] = true;
                            }
                        }
                    }
                }
                std::mem::swap(&mut curr, &mut next);
            }
            false
        }
    }

    struct Builder<'a> {
        chars: &'a [char],
        pos: usize,
        states: Vec<State>,
    }

    impl<'a> Builder<'a> {
        fn push(&mut self, s: State) -> Result<usize, String> {
            if self.states.len() >= MAX_NFA_STATES {
                return Err("too complex".into());
            }
            let idx = self.states.len();
            self.states.push(s);
            Ok(idx)
        }

        fn patch(&mut self, outs: &[usize], target: usize) {
            for &idx in outs {
                match &mut self.states[idx] {
                    State::Step(_, t) | State::AnchorStart(t) | State::AnchorEnd(t) => *t = target,
                    State::Split(a, b) => {
                        if *a == usize::MAX {
                            *a = target;
                        }
                        if *b == usize::MAX {
                            *b = target;
                        }
                    }
                    State::Match => {}
                }
            }
        }

        fn empty(&mut self) -> Result<Frag, String> {
            let s = self.push(State::Split(usize::MAX, usize::MAX))?;
            Ok(Frag {
                start: s,
                out: vec![s],
            })
        }

        fn parse_alt(&mut self) -> Result<Frag, String> {
            let mut left = self.parse_concat()?;
            while self.pos < self.chars.len() && self.chars[self.pos] == '|' {
                self.pos += 1;
                let right = self.parse_concat()?;
                let split = self.push(State::Split(left.start, right.start))?;
                let mut out = left.out;
                out.extend(right.out);
                left = Frag { start: split, out };
            }
            Ok(left)
        }

        fn parse_concat(&mut self) -> Result<Frag, String> {
            let mut acc: Option<Frag> = None;
            while self.pos < self.chars.len() {
                let ch = self.chars[self.pos];
                if ch == '|' || ch == ')' {
                    break;
                }
                let atom = self.parse_quant()?;
                acc = Some(match acc {
                    None => atom,
                    Some(prev) => {
                        self.patch(&prev.out, atom.start);
                        Frag {
                            start: prev.start,
                            out: atom.out,
                        }
                    }
                });
            }
            match acc {
                Some(f) => Ok(f),
                None => self.empty(),
            }
        }

        fn parse_quant(&mut self) -> Result<Frag, String> {
            let mut frag = self.parse_atom()?;
            while self.pos < self.chars.len() {
                match self.chars[self.pos] {
                    '*' => {
                        self.pos += 1;
                        let s = self.push(State::Split(frag.start, usize::MAX))?;
                        self.patch(&frag.out, s);
                        frag = Frag {
                            start: s,
                            out: vec![s],
                        };
                    }
                    '+' => {
                        self.pos += 1;
                        let s = self.push(State::Split(frag.start, usize::MAX))?;
                        self.patch(&frag.out, s);
                        frag = Frag {
                            start: frag.start,
                            out: vec![s],
                        };
                    }
                    '?' => {
                        self.pos += 1;
                        let s = self.push(State::Split(frag.start, usize::MAX))?;
                        let mut out = frag.out;
                        out.push(s);
                        frag = Frag { start: s, out };
                    }
                    _ => break,
                }
            }
            Ok(frag)
        }

        fn parse_atom(&mut self) -> Result<Frag, String> {
            let ch = self.chars[self.pos];
            self.pos += 1;
            match ch {
                '^' => {
                    let s = self.push(State::AnchorStart(usize::MAX))?;
                    Ok(Frag {
                        start: s,
                        out: vec![s],
                    })
                }
                '$' => {
                    let s = self.push(State::AnchorEnd(usize::MAX))?;
                    Ok(Frag {
                        start: s,
                        out: vec![s],
                    })
                }
                '.' => {
                    let s = self.push(State::Step(Matcher::Any, usize::MAX))?;
                    Ok(Frag {
                        start: s,
                        out: vec![s],
                    })
                }
                '(' => {
                    let inner = self.parse_alt()?;
                    if self.pos >= self.chars.len() || self.chars[self.pos] != ')' {
                        return Err("unclosed `(`".into());
                    }
                    self.pos += 1;
                    Ok(inner)
                }
                '[' => {
                    let m = self.parse_class()?;
                    let s = self.push(State::Step(m, usize::MAX))?;
                    Ok(Frag {
                        start: s,
                        out: vec![s],
                    })
                }
                '\\' => {
                    let m = self.parse_escape()?;
                    let s = self.push(State::Step(m, usize::MAX))?;
                    Ok(Frag {
                        start: s,
                        out: vec![s],
                    })
                }
                other => {
                    let s = self.push(State::Step(Matcher::Literal(other), usize::MAX))?;
                    Ok(Frag {
                        start: s,
                        out: vec![s],
                    })
                }
            }
        }

        fn parse_escape(&mut self) -> Result<Matcher, String> {
            if self.pos >= self.chars.len() {
                return Err("trailing `\\`".into());
            }
            let ch = self.chars[self.pos];
            self.pos += 1;
            Ok(match ch {
                'd' => Matcher::Digit,
                'D' => Matcher::NonDigit,
                'w' => Matcher::Word,
                'W' => Matcher::NonWord,
                's' => Matcher::Space,
                'S' => Matcher::NonSpace,
                'n' => Matcher::Literal('\n'),
                'r' => Matcher::Literal('\r'),
                't' => Matcher::Literal('\t'),
                other => Matcher::Literal(other),
            })
        }

        fn parse_class(&mut self) -> Result<Matcher, String> {
            let mut negated = false;
            if self.pos < self.chars.len() && self.chars[self.pos] == '^' {
                negated = true;
                self.pos += 1;
            }
            let mut ranges = Vec::new();
            let mut shorthands = Vec::new();
            let mut first = true;
            while self.pos < self.chars.len() {
                let ch = self.chars[self.pos];
                if ch == ']' && !first {
                    self.pos += 1;
                    return Ok(Matcher::Class {
                        negated,
                        ranges,
                        shorthands,
                    });
                }
                first = false;
                if ch == '\\' {
                    self.pos += 1;
                    match self.parse_escape()? {
                        Matcher::Literal(lit) => ranges.push((lit, lit)),
                        other => shorthands.push(other),
                    }
                    continue;
                }
                self.pos += 1;
                if self.pos + 1 < self.chars.len()
                    && self.chars[self.pos] == '-'
                    && self.chars[self.pos + 1] != ']'
                {
                    let hi = self.chars[self.pos + 1];
                    if hi < ch {
                        return Err("invalid range".into());
                    }
                    self.pos += 2;
                    ranges.push((ch, hi));
                } else {
                    ranges.push((ch, ch));
                }
            }
            Err("unclosed `[`".into())
        }
    }
}

#[tokio::test]
async fn diff_regex_and_literal_match_reference_across_edge_cases() {
    let ws = TempWorkspace::new("diff");
    let lines = [
        "",
        "alpha beta gamma",
        "ALPHA BETA GAMMA",
        "foo_123@example.rs",
        "bar_999@test.toml",
        "café latte",
        "CAFÉ LATTE",
        "  leading spaces\tand tabs  ",
        "exact",
        "not_exact_line",
        "aaaaabbbbbccccc_42@host.md",
        "prefix_NEEDLE_TOKEN_77_suffix",
        "no-digits-here",
        "line_with_crlf",
    ];
    let mut text = String::new();
    for (i, line) in lines.iter().enumerate() {
        text.push_str(line);
        if i % 2 == 0 {
            text.push_str("\r\n");
        } else {
            text.push('\n');
        }
    }
    ws.write("corpus.txt", text.as_bytes());
    ws.write("binary.bin", b"foo_123\x00bar_456\n");
    ws.write(
        "invalid_utf8.txt",
        &[0xff, 0xfe, b'a', b'l', b'p', b'h', b'a'],
    );

    let svc = make_tools_service(ws.path(), 2 * 1024 * 1024, 200);

    let regex_cases: &[(&str, bool)] = &[
        ("^$", true),
        ("^exact$", true),
        ("^alpha", true),
        ("gamma$", true),
        ("gamma$", false),
        ("a*", true),
        ("(foo|bar)_[0-9]+@[a-z]+\\.(rs|toml)", true),
        ("(FOO|BAR)_[0-9]+@[A-Z]+\\.(RS|TOML)", false),
        (
            "([a-z0-9_]+|alpha|beta|gamma)+_[0-9]+@[a-z]+\\.(rs|toml|md)",
            true,
        ),
        (
            "([a-z0-9_]+|alpha|beta|gamma)+_[0-9]+@[a-z]+\\.(rs|toml|md)",
            false,
        ),
        ("[^0-9]+", true),
        ("\\s+leading\\s+spaces\\t+and\\s+tabs\\s+", true),
        ("\\d+", true),
        ("café", false),
        ("CAFÉ", false),
        ("prefix_NEEDLE_TOKEN_\\d+_suffix", true),
        ("prefix_needle_token_\\d+_suffix", false),
        ("nonexistent_pattern_xyz", true),
    ];

    for &(pat, cs) in regex_cases {
        let ref_re = ref_nfa::RefRegex::compile(pat, cs).expect("ref compile");
        let expected_lines: Vec<String> = text
            .lines()
            .enumerate()
            .filter(|(_, l)| ref_re.is_match(l))
            .map(|(idx, l)| format!("corpus.txt:{}: {}", idx + 1, l.trim()))
            .collect();

        let (is_err, actual) = run_search(
            &svc,
            json!({
                "query": pat,
                "regex": true,
                "case_sensitive": cs,
                "max_results": 200
            }),
            CancelToken::new(),
        )
        .await;
        assert!(!is_err, "pattern `{pat}` (cs={cs}) errored: {actual}");
        if expected_lines.is_empty() {
            assert!(
                actual.starts_with("[search_files: 0 matches]"),
                "pattern `{pat}` (cs={cs}) got: {actual}"
            );
        } else {
            assert_eq!(
                actual,
                expected_lines.join("\n"),
                "differential mismatch for regex `{pat}` (cs={cs})"
            );
        }
    }

    // Literal case-sensitive & case-insensitive (ASCII + Unicode).
    for &(needle, cs) in &[
        ("NEEDLE_TOKEN", true),
        ("needle_token", false),
        ("café", false),
        ("CAFÉ", false),
        ("exact", true),
    ] {
        let needle_lower = needle.to_lowercase();
        let expected_lines: Vec<String> = text
            .lines()
            .enumerate()
            .filter(|(_, l)| {
                if cs {
                    l.contains(needle)
                } else {
                    l.to_lowercase().contains(&needle_lower)
                }
            })
            .map(|(idx, l)| format!("corpus.txt:{}: {}", idx + 1, l.trim()))
            .collect();
        let (is_err, actual) = run_search(
            &svc,
            json!({
                "query": needle,
                "regex": false,
                "case_sensitive": cs,
                "max_results": 200
            }),
            CancelToken::new(),
        )
        .await;
        assert!(!is_err, "literal `{needle}` (cs={cs}) errored: {actual}");
        assert_eq!(
            actual,
            expected_lines.join("\n"),
            "differential mismatch for literal `{needle}` (cs={cs})"
        );
    }
}

#[tokio::test]
async fn search_files_global_max_results_and_cancel_contract() {
    let ws = TempWorkspace::new("trunc");
    for i in 0..30 {
        let content = format!("hit_line_a_{i}\nother_{i}\nhit_line_b_{i}\n");
        ws.write(&format!("f_{i:02}.txt"), content.as_bytes());
    }
    let svc = make_tools_service(ws.path(), 2 * 1024 * 1024, 50);

    let (is_err, out) = run_search(
        &svc,
        json!({
            "query": "hit_line",
            "max_results": 7
        }),
        CancelToken::new(),
    )
    .await;
    assert!(!is_err);
    assert!(out.contains("[truncated at max_results=7]"), "got: {out}");
    let hit_lines: Vec<&str> = out.lines().filter(|l| l.contains("hit_line")).collect();
    assert_eq!(hit_lines.len(), 7);

    // Pre-cancelled token must fail fast as cancelled.
    let cancel = CancelToken::new();
    cancel.cancel();
    let (cancel_err, cancel_msg) = run_search(&svc, json!({ "query": "hit_line" }), cancel).await;
    assert!(
        cancel_err,
        "pre-cancelled search_files must return error: {cancel_msg}"
    );
    assert!(
        cancel_msg.to_ascii_lowercase().contains("cancel"),
        "expected cancel message, got: {cancel_msg}"
    );
}

#[tokio::test]
async fn search_files_skips_large_binary_and_preserves_nested_walk_order() {
    let ws = TempWorkspace::new("walk_bin");
    // 128 KiB binary file with NUL inside the 8 KiB probe window and a decoy match afterwards.
    let mut big_bin = vec![b'a'; 128 * 1024];
    big_bin[100] = 0;
    big_bin[64 * 1024..64 * 1024 + 12].copy_from_slice(b"TARGET_MATCH");
    ws.write("assets/blob.bin", &big_bin);

    // Text files in nested directories + .gitignore filtering.
    ws.write(".gitignore", b"ignored_dir/\n*.log\n");
    ws.write("ignored_dir/secret.txt", b"TARGET_MATCH\n");
    ws.write("debug.log", b"TARGET_MATCH\n");
    ws.write("a/first.rs", b"fn first() { /* TARGET_MATCH */ }\n");
    ws.write("b/sub/second.rs", b"fn second() { /* TARGET_MATCH */ }\n");

    let svc = make_tools_service(ws.path(), 2 * 1024 * 1024, 50);
    let (is_err, out) = run_search(
        &svc,
        json!({ "query": "TARGET_MATCH", "max_results": 50 }),
        CancelToken::new(),
    )
    .await;
    assert!(!is_err, "unexpected error: {out}");
    assert_eq!(
        out,
        "a/first.rs:1: fn first() { /* TARGET_MATCH */ }\nb/sub/second.rs:1: fn second() { /* TARGET_MATCH */ }"
    );
}

#[tokio::test]
#[ignore = "Release microbenchmark; run with --release -- --ignored --nocapture"]
async fn bench_search_files_release_matrix() {
    let ws = TempWorkspace::new("bench");

    // 1. Large single file (~1.5 MB, 20,000 lines of repetitive near-match text).
    let mut big = String::with_capacity(1_600_000);
    for i in 0..20_000usize {
        if i == 19_990 {
            big.push_str("alpha_beta_gamma_delta_9999@service.rs NEEDLE_TOKEN_42\n");
        } else {
            big.push_str(
                "alpha_beta_gamma_delta_epsilon_zeta_eta_theta_iota_kappa_lambda_mu_nu_xi_0000\n",
            );
        }
    }
    ws.write("big.txt", big.as_bytes());

    // 2. Multi-file corpus (200 files).
    for i in 0..200usize {
        let mut s = String::new();
        for j in 0..50usize {
            if j == 25 {
                s.push_str(&format!(
                    "fn handler_{i}_{j}() {{ /* target_symbol_{i} */ }}\n"
                ));
            } else {
                s.push_str("let value = compute_ordinary_work(x, y, z);\n");
            }
        }
        ws.write(&format!("multi/file_{i:03}.rs"), s.as_bytes());
    }

    // 3. Mixed binary + text directory (20 large 512 KiB binaries + 20 text files).
    let mut bin_blob = vec![b'x'; 512 * 1024];
    bin_blob[64] = 0;
    for i in 0..20usize {
        ws.write(&format!("mixed/blob_{i:02}.bin"), &bin_blob);
        ws.write(
            &format!("mixed/src_{i:02}.rs"),
            format!("fn item_{i}() {{ /* mixed_needle_{i} */ }}\n").as_bytes(),
        );
    }

    let svc = make_tools_service(ws.path(), 4 * 1024 * 1024, 200);

    let cases: &[(&str, serde_json::Value, usize)] = &[
        (
            "literal_cs_large",
            json!({ "path": "big.txt", "query": "NEEDLE_TOKEN_42", "regex": false, "case_sensitive": true }),
            30,
        ),
        (
            "literal_ci_ascii_large",
            json!({ "path": "big.txt", "query": "needle_token_42", "regex": false, "case_sensitive": false }),
            30,
        ),
        (
            "regex_prefilter_large",
            json!({ "path": "big.txt", "query": "(alpha|beta).*NEEDLE_TOKEN_[0-9]+", "regex": true, "case_sensitive": true }),
            15,
        ),
        (
            "regex_complex_worst_case",
            json!({
                "path": "big.txt",
                "query": "([a-z0-9_]+|alpha|beta|gamma|delta)+_[0-9]+@[a-z]+\\.(rs|toml|md)",
                "regex": true,
                "case_sensitive": true
            }),
            5,
        ),
        (
            "regex_ci_complex",
            json!({
                "path": "big.txt",
                "query": "([a-z0-9_]+|alpha|beta|gamma|delta)+_[0-9]+@[a-z]+\\.(rs|toml|md)",
                "regex": true,
                "case_sensitive": false
            }),
            5,
        ),
        (
            "regex_complex_no_literal",
            json!({
                "path": "big.txt",
                "query": "([a-z0-9_]+|alpha|beta|gamma|delta)+[0-9]+[a-z]+(rs|toml|md)",
                "regex": true,
                "case_sensitive": true
            }),
            10,
        ),
        (
            "multi_file_max_results",
            json!({ "path": "multi", "query": "target_symbol_", "regex": false, "max_results": 20 }),
            30,
        ),
        (
            "multi_file_full_walk",
            json!({ "path": "multi", "query": "nonexistent_needle_xyz", "regex": false, "max_results": 20 }),
            20,
        ),
        (
            "mixed_large_binaries",
            json!({ "path": "mixed", "query": "mixed_needle_19", "regex": false, "max_results": 20 }),
            20,
        ),
    ];

    println!("=== search_files release microbenchmark ===");
    for (name, args, iters) in cases {
        // Warmup
        let (is_err, first_out) = run_search(&svc, args.clone(), CancelToken::new()).await;
        assert!(!is_err, "{name} failed: {first_out}");
        let digest = fnv1a_64(first_out.as_bytes());
        let hit_lines = first_out.lines().count();

        let mut samples_us = Vec::with_capacity(*iters);
        for _ in 0..*iters {
            let t0 = Instant::now();
            let (err, out) = run_search(&svc, args.clone(), CancelToken::new()).await;
            let elapsed_us = t0.elapsed().as_micros() as u64;
            assert!(!err);
            assert_eq!(fnv1a_64(out.as_bytes()), digest, "{name} output drifted");
            samples_us.push(elapsed_us);
        }
        samples_us.sort_unstable();
        let p50 = samples_us[samples_us.len() / 2];
        let p95 = samples_us[((samples_us.len() - 1) * 95) / 100];
        println!(
            "{name:26} | p50={p50:>8} us | p95={p95:>8} us | lines={hit_lines:>3} | fnv1a={digest:#018x}"
        );
    }
}

#[tokio::test]
async fn fuzzy_edit_patch_move_to_and_extra_read_roots_gitignore_work_accurately() {
    use elfin_ir::ToolExecutionRequest;

    let ws = TempWorkspace::new("fuzzy_and_extra");
    let extra = TempWorkspace::new("extra_root");
    std::fs::write(extra.path().join(".gitignore"), "ignored_extra.txt\n").unwrap();
    std::fs::write(extra.path().join("ignored_extra.txt"), "secret_needle\n").unwrap();
    std::fs::write(extra.path().join("visible_extra.txt"), "secret_needle\n").unwrap();

    // File with trailing whitespace & smart quotes, plus two identical blocks under different anchors.
    std::fs::write(
        ws.path().join("demo.txt"),
        "fn alpha() {\n    let x = 1;  \n}\nfn beta() {\n    let x = 1;  \n}\nlet msg = \u{201C}hi\u{201D};\n",
    )
    .unwrap();

    let svc = ToolsService::new(ToolsPluginConfig {
        workspace_root: Some(ws.path().to_string_lossy().into_owned()),
        extra_read_roots: vec![extra.path().to_string_lossy().into_owned()],
        require_read_before_edit: false,
        ..ToolsPluginConfig::default()
    })
    .unwrap();

    // 1. extra_read_roots respects .gitignore
    let search_out = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "s1".into(),
                name: "search_files".into(),
                arguments: json!({
                    "path": extra.path().to_string_lossy(),
                    "query": "secret_needle",
                    "regex": false
                }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(!search_out.is_error);
    let txt = match &search_out.content[0] {
        elfin_ir::UserContent::Text { text } => text.clone(),
        _ => panic!("expected text"),
    };
    assert!(txt.contains("visible_extra.txt"), "{txt}");
    assert!(!txt.contains("ignored_extra.txt"), "{txt}");

    // 2. edit_file fuzzy Unicode punctuation fallback
    let edit_out = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "e1".into(),
                name: "edit_file".into(),
                arguments: json!({
                    "path": "demo.txt",
                    "edits": [{ "old_text": "let msg = \"hi\";", "new_text": "let msg = \"bye\";" }]
                }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(!edit_out.is_error, "{:?}", edit_out.content);
    let after_edit = std::fs::read_to_string(ws.path().join("demo.txt")).unwrap();
    assert!(after_edit.contains("let msg = \"bye\";"), "{after_edit}");

    // 3. apply_patch @@ anchor disambiguation + *** Move to:
    let patch = "\
*** Begin Patch
*** Update File: demo.txt
*** Move to: moved_demo.txt
@@ fn beta()
-    let x = 1;
+    let x = 42;
*** End Patch";
    let patch_out = svc
        .execute(
            ToolExecutionRequest {
                scope: None,
                tool_call_id: "p1".into(),
                name: "apply_patch".into(),
                arguments: json!({ "patch": patch }),
                timeout_ms: None,
                session_id: None,
                run_id: None,
            },
            CancelToken::new(),
        )
        .await;
    assert!(!patch_out.is_error, "{:?}", patch_out.content);
    assert!(!ws.path().join("demo.txt").exists());
    let moved = std::fs::read_to_string(ws.path().join("moved_demo.txt")).unwrap();
    assert!(moved.contains("fn alpha() {\n    let x = 1;"), "{moved}");
    assert!(moved.contains("fn beta() {\n    let x = 42;"), "{moved}");
}
