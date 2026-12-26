use super::*;
use crate::error::ToolExecOutcome;

fn extract_text(out: ToolExecOutcome) -> (bool, String) {
    match out {
        ToolExecOutcome::Completed(res) => {
            let text = res
                .content
                .iter()
                .filter_map(|c| match c {
                    elfin_ir::UserContent::Text { text } => Some(text.as_str()),
                    _ => None,
                })
                .collect::<Vec<_>>()
                .join("\n");
            (res.is_error, text)
        }
        ToolExecOutcome::Cancelled { message, .. } => (true, message),
    }
}

#[test]
#[cfg(windows)]
fn junction_outside_workspace_is_never_listed_or_searched() {
    let base = tempfile::tempdir().unwrap();
    let root = base.path().join("workspace");
    let outside = base.path().join("outside");
    std::fs::create_dir(&root).unwrap();
    std::fs::create_dir(&outside).unwrap();
    std::fs::write(root.join("inside.txt"), "needle inside").unwrap();
    std::fs::write(outside.join("hidden.txt"), "needle outside").unwrap();
    let output = std::process::Command::new("cmd")
        .current_dir(&root)
        .args(["/D", "/C", "mklink", "/J", "link", r"..\outside"])
        .output()
        .unwrap();
    assert!(output.status.success(), "{output:?}");
    assert_eq!(
        std::fs::read_to_string(root.join("link/hidden.txt")).unwrap(),
        "needle outside"
    );

    let sandbox = WorkspaceSandbox::new(&root).unwrap();
    for (args, expected) in [
        (json!({}), "inside.txt"),
        (json!({"query": "needle"}), "inside.txt:1: needle inside"),
    ] {
        let (error, text) = extract_text(exec_search_files(
            &sandbox,
            &ToolsPluginConfig::default(),
            args,
            &CancelToken::new(),
        ));
        assert!(!error, "{text}");
        assert_eq!(text, expected);
    }
}

#[test]
fn streamed_search_keeps_context_caps_and_discloses_incomplete_scans() {
    let root = tempfile::tempdir().unwrap();
    let sandbox = WorkspaceSandbox::new(root.path()).unwrap();
    let cfg = ToolsPluginConfig {
        max_file_bytes: 8,
        ..Default::default()
    };
    let path = root.path().join("example.txt");
    let search = |args| exec_search_files_inner(&sandbox, &cfg, args, &CancelToken::new()).unwrap();
    std::fs::write(&path, "before\nhit\nmiddle\nhit\nafter\nx\ny\nz\nhit\n").unwrap();
    let out = search(json!({"query":"hit","context_lines":1,"max_per_file":2}));
    let text = out.all_text_blocks().collect::<String>();
    assert!(text.contains("example.txt:1- before\nexample.txt:2: hit\nexample.txt:3- middle\nexample.txt:4: hit\nexample.txt:5- after"),"{text}");
    assert!(!text.contains(":9:") && text.contains("per-file limit"));
    std::fs::write(
        &path,
        format!("{}TAILmore\nTAIL\n", "x".repeat(LINE_LIMIT - 4)),
    )
    .unwrap();
    let out = search(json!({"query":"TAIL$","regex":true}));
    let text = out.all_text_blocks().collect::<String>();
    assert!(
        text.contains(":2: TAIL") && !text.contains(":1:") && text.contains("truncated"),
        "{text}"
    );
    std::fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .unwrap()
        .set_len(STREAM_LIMIT + 1)
        .unwrap();
    for arg in [
        json!({"query":"hit","path":"example.txt"}),
        json!({"query":"hit"}),
    ] {
        let out = search(arg);
        let text = out.all_text_blocks().collect::<String>();
        assert!(
            text.contains("skipped_too_large=1")
                && text.contains("example.txt")
                && !text.contains("0 matches")
                && !text.contains("no line contains"),
            "{text}"
        );
        assert_eq!(out.metadata.unwrap()["truncated"], true);
    }
}

#[test]
fn literal_fast_path_matches_lines_and_reference_output() {
    let root = tempfile::tempdir().unwrap();
    let sandbox = WorkspaceSandbox::new(root.path()).unwrap();
    let cfg = ToolsPluginConfig::default();
    let cancel = CancelToken::new();
    let finder = memchr::memmem::Finder::new("hit");
    for raw in [
        "\u{feff}hit hit hit\r\nmissing\r\n中文 hit\r\n",
        "no\rhit\rtail\n\nhit\r",
        "skip\nhit hit hit\nmiss\n",
        "\u{feff}skip\r\n\r\nhit hit\nhit\nhit",
        "hit\r\r\nhit\n",
        "miss\n",
    ] {
        let body = raw.strip_prefix('\u{feff}').unwrap_or(raw);
        let expected: Vec<_> = body
            .lines()
            .enumerate()
            .filter(|(_, l)| l.contains("hit"))
            .collect();
        let actual: Vec<_> =
            literal_matching_lines(body, &finder, finder.find(body.as_bytes()), &cancel)
                .map(|(i, l, _)| (i, l))
                .collect();
        assert_eq!(actual, expected, "{raw:?}");

        std::fs::write(root.path().join("a.txt"), raw).unwrap();
        for (max, per_file) in [(1, None), (10, Some(1)), (1, Some(1)), (10, None)] {
            let search = |regex| {
                extract_text(exec_search_files(
                    &sandbox,
                    &cfg,
                    json!({"query":"hit", "regex":regex, "max_results":max, "max_per_file":per_file}),
                    &cancel,
                ))
            };
            let fast = search(false);
            assert!(!fast.0, "{fast:?}");
            // The regex path always uses body.lines(), including limit diagnostics.
            assert_eq!(
                fast,
                search(true),
                "{raw:?}, max={max}, per_file={per_file:?}"
            );
        }
    }
    std::fs::write(root.path().join("a.txt"), "\u{feff}hit\n\u{feff}hit").unwrap();
    let result = extract_text(exec_search_files(
        &sandbox,
        &cfg,
        json!({"query":"\u{feff}hit"}),
        &cancel,
    ));
    assert_eq!(result, (false, "a.txt:2: \u{feff}hit".into()));
}

#[test]
fn regex_file_filter_preserves_unicode_line_matches() {
    let root = tempfile::tempdir().unwrap();
    let sandbox = WorkspaceSandbox::new(root.path()).unwrap();
    for pattern in ["(?i)k", "(?i)kelvin", "^K", "missing", "a|K"] {
        let re = SimpleRegex::compile(pattern, true).unwrap();
        let mut scratch = super::super::regex_engine::NfaScratch::new(re.num_states());
        for body in ["other\nKelvin\n", "ASCII only\n", "Kelvin\nK\n", ""] {
            let expected: Vec<_> = body
                .lines()
                .enumerate()
                .filter(|(_, line)| re.is_match_nfa(line, &mut scratch))
                .map(|(i, line)| format!("a.txt:{}: {line}", i + 1))
                .collect();
            if pattern == "(?i)k" && body.starts_with("other") {
                assert_eq!(expected, ["a.txt:2: Kelvin"]);
            }
            std::fs::write(root.path().join("a.txt"), body).unwrap();
            let (err, output) = extract_text(exec_search_files(
                &sandbox,
                &ToolsPluginConfig::default(),
                json!({"query":pattern,"regex":true}),
                &CancelToken::new(),
            ));
            assert!(!err, "{output}");
            if expected.is_empty() {
                assert!(output.starts_with("[search_files: 0 matches]"), "{output}");
            } else {
                assert_eq!(output, expected.join("\n"), "{pattern} {body:?}");
            }
        }
    }
}

#[test]
fn scoped_globs_keep_owner_start_and_display_paths_distinct() {
    let root = tempfile::tempdir().unwrap();
    let dir = root.path().join("pkg/src");
    std::fs::create_dir_all(&dir).unwrap();
    std::fs::write(root.path().join(".gitignore"), "pkg/src/ignored.rs\n").unwrap();
    for name in ["中.rs", "ignored.rs", ".env", "private.rs"] {
        std::fs::write(dir.join(name), "test").unwrap();
    }
    let sandbox = WorkspaceSandbox::new(root.path())
        .unwrap()
        .with_extra_deny_paths(vec!["pkg/src/private.rs".to_owned()]);
    assert_eq!(sandbox.rel_to_owning_root(sandbox.root()), "");
    assert_eq!(sandbox.display_rel(sandbox.root()), ".");
    let cfg = ToolsPluginConfig {
        respect_gitignore: true,
        ..Default::default()
    };
    for glob in ["pkg/src/*.rs", "src/*.rs", "**/*"] {
        let (err, text) = extract_text(exec_search_files(
            &sandbox,
            &cfg,
            json!({"path": "pkg", "glob": glob}),
            &CancelToken::new(),
        ));
        assert!(!err, "{text}");
        assert_eq!(text, "pkg/src/中.rs");
    }
}

#[test]
fn external_roots_enforce_absolute_denies_and_display_absolute_paths() {
    let root = tempfile::tempdir().unwrap();
    let external = tempfile::tempdir().unwrap();
    let dir = external.path().join("nested");
    std::fs::create_dir(&dir).unwrap();
    for name in ["keep.rs", "secret.rs"] {
        std::fs::write(dir.join(name), "test").unwrap();
    }
    let extra = [external.path().to_string_lossy().into_owned()];
    for (read, write, host) in [
        (extra.as_slice(), &[][..], false),
        (&[][..], extra.as_slice(), false),
        (&[][..], &[][..], true),
    ] {
        let sandbox = WorkspaceSandbox::with_roots(root.path(), read, write, host).unwrap();
        let denied =
            sandbox.display_rel(&crate::sandbox::canonicalize(dir.join("secret.rs")).unwrap());
        let expected =
            sandbox.display_rel(&crate::sandbox::canonicalize(dir.join("keep.rs")).unwrap());
        let sandbox = sandbox.with_extra_deny_paths(vec![denied]);
        let (err, text) = extract_text(exec_search_files(
            &sandbox,
            &ToolsPluginConfig::default(),
            json!({"path": extra[0], "glob": "nested/*.rs"}),
            &CancelToken::new(),
        ));
        assert!(!err, "{text}");
        assert_eq!(text, expected);
    }
}

#[test]
fn search_files_supports_multiple_paths_dedups_overlaps_and_rejects_path_conflict() {
    let base = std::env::temp_dir().join(format!("elfin_search_multi_{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&base);
    std::fs::create_dir_all(base.join("a/sub")).unwrap();
    std::fs::create_dir_all(base.join("b")).unwrap();
    std::fs::create_dir_all(base.join("c")).unwrap();
    std::fs::write(base.join("a/one.ts"), "export const needle = 1;\n").unwrap();
    std::fs::write(base.join("a/sub/two.ts"), "export const needle = 2;\n").unwrap();
    std::fs::write(base.join("b/three.ts"), "export const needle = 3;\n").unwrap();
    std::fs::write(base.join("c/ignored.ts"), "export const needle = 4;\n").unwrap();

    let sbx = WorkspaceSandbox::new(&base).unwrap();
    let cfg = ToolsPluginConfig::default();
    let cancel = CancelToken::new();

    // Search `a`, `a/sub` (overlap), and `b`, excluding `c`.
    let (is_err, text) = extract_text(exec_search_files(
        &sbx,
        &cfg,
        json!({ "query": "needle", "paths": ["a", "a/sub", "b"] }),
        &cancel,
    ));
    assert!(!is_err, "{text}");
    assert!(text.contains("a/one.ts:1:"), "{text}");
    assert_eq!(text.matches("a/sub/two.ts:1:").count(), 1, "{text}");
    assert!(text.contains("b/three.ts:1:"), "{text}");
    assert!(!text.contains("c/ignored.ts"), "{text}");

    // Reject simultaneous `path` and `paths`.
    let (conflict_err, conflict_msg) = extract_text(exec_search_files(
        &sbx,
        &cfg,
        json!({ "query": "needle", "path": "a", "paths": ["b"] }),
        &cancel,
    ));
    assert!(conflict_err);
    assert!(conflict_msg.contains("not both"), "{conflict_msg}");

    // Reject empty `paths`.
    let (empty_err, empty_msg) = extract_text(exec_search_files(
        &sbx,
        &cfg,
        json!({ "query": "needle", "paths": [] }),
        &cancel,
    ));
    assert!(empty_err);
    assert!(empty_msg.contains("must not be empty"), "{empty_msg}");

    let _ = std::fs::remove_dir_all(&base);
}

#[test]
fn completion_scan_honors_layers_denies_breadth_and_cancellation() {
    let root = std::env::temp_dir().join(format!(
        "elfin-completion-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    for dir in ["a/b", "extra", "target", "restricted"] {
        std::fs::create_dir_all(root.join(dir)).unwrap();
    }
    for name in [
        "README.md",
        ".env",
        "a/skip.log",
        "a/keep.log",
        "a/b/deep.rs",
        "a/hidden.rs",
        "extra/no",
        "target/no",
        "restricted/private.txt",
        "absolute-deny.txt",
    ] {
        std::fs::write(root.join(name), "").unwrap();
    }
    std::fs::write(root.join(".gitignore"), "*.log\n").unwrap();
    std::fs::write(root.join("a/.gitignore"), "!keep.log\nhidden.rs\n").unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(root.join("a"), root.join("alias")).unwrap();
    #[cfg(windows)]
    assert!(std::process::Command::new("cmd.exe")
        .current_dir(&root)
        .args(["/D", "/C", "mklink", "/J", "alias", "a"])
        .output()
        .unwrap()
        .status
        .success());
    let cancel = CancelToken::new();
    let scan = |limit| {
        list_workspace_files_cancellable(
            &root,
            limit,
            &["extra"],
            &[
                "restricted".into(),
                root.join("absolute-deny.txt")
                    .to_string_lossy()
                    .into_owned(),
            ],
            &cancel,
        )
    };
    assert!(scan(0).is_empty());
    assert!(scan(2).contains(&"README.md".into()));
    let all = scan(100);
    assert!(
        all.contains(&"a/keep.log".into()) && all.contains(&"a/b/deep.rs".into()),
        "{all:?}"
    );
    assert!(
        all.iter().all(|s| matches!(
            s.as_str(),
            ".gitignore" | "README.md" | "a/.gitignore" | "a/keep.log" | "a/b/deep.rs"
        )),
        "{all:?}"
    );
    cancel.cancel();
    assert!(scan(100).is_empty());
    std::fs::remove_dir_all(&root).unwrap();
}

#[test]
fn long_matches_survive_fast_context_ci_regex_and_streaming() {
    let dir = tempfile::tempdir().unwrap();
    let sandbox = WorkspaceSandbox::new(dir.path()).unwrap();
    let body = format!("   {}  Needle中  {}\n", "İ字".repeat(150), "尾".repeat(120));
    std::fs::write(dir.path().join("a.txt"), body).unwrap();
    for cap in [8, 8192] {
        let cfg = ToolsPluginConfig {
            max_file_bytes: cap,
            ..Default::default()
        };
        for (q, cs, regex) in [
            ("Needle", true, false),
            ("needle", false, false),
            ("needle中", false, false),
            (r"\bN[e]+dle中", true, true),
        ] {
            for ctx in [0, 1] {
                let (error, text) = extract_text(exec_search_files(
                    &sandbox,
                    &cfg,
                    json!({"query":q,"case_sensitive":cs,"regex":regex,"context_lines":ctx}),
                    &CancelToken::new(),
                ));
                let snippet = text.strip_prefix("a.txt:1: ").unwrap_or(&text);
                assert!(
                    !error
                        && snippet.len() <= 240
                        && snippet.contains("Needle中")
                        && snippet.starts_with('…')
                        && snippet.ends_with('…'),
                    "{text}"
                );
            }
        }
    }
    let re = SimpleRegex::compile("a.*z|b", true).unwrap();
    assert_eq!(
        re.find_first_match_range("中abcz", &mut re.new_exec_state()),
        Some(3..7)
    );
    let tail = format!("{}end", "x".repeat(300));
    assert_eq!(format_search_snippet(&tail, Some(300..303), 240).len(), 240);
}
