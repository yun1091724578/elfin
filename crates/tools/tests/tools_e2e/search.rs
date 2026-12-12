use super::{exec_req, json, text_of, CancelToken, TempWorkspace, ToolsPluginConfig, ToolsService};

#[tokio::test]
async fn t9_search_files_context_lines_and_sorted_listing() {
    let ws = TempWorkspace::new("search_ctx");
    std::fs::write(ws.path().join("z.txt"), "one\n").unwrap();
    std::fs::write(ws.path().join("a.txt"), "two\n").unwrap();
    std::fs::write(
        ws.path().join("code.rs"),
        "fn a() {}\n// hit 1\nlet x = 1;\n// hit 2\nlet y = 2;\nfn mid1() {}\nfn mid2() {}\nfn mid3() {}\n// hit 3\nfn b() {}\n",
    )
    .unwrap();

    let svc = ToolsService::new(ToolsPluginConfig::default().with_workspace_root(ws.path_str()))
        .expect("create tools service");

    // Deterministic sorted listing when query is omitted.
    let list_out = svc
        .execute(exec_req("search_files", json!({})), CancelToken::new())
        .await;
    assert!(!list_out.is_error);
    let list_text = text_of(&list_out);
    let listed: Vec<&str> = list_text.lines().collect();
    assert_eq!(listed, vec!["a.txt", "code.rs", "z.txt"]);

    let capped = svc
        .execute(
            exec_req(
                "search_files",
                json!({"query":"hit","context_lines":1,"max_results":1}),
            ),
            CancelToken::new(),
        )
        .await;
    let capped_text = text_of(&capped);
    assert!(
        capped_text.contains("code.rs:2: // hit 1") && capped_text.contains("[truncated"),
        "{capped_text}"
    );
    std::fs::write(ws.path().join("test.rs"), "// hit from consumer\n").unwrap();
    let sampled = svc
        .execute(
            exec_req(
                "search_files",
                json!({"query":"hit","context_lines":1,"max_per_file":1,"max_results":2}),
            ),
            CancelToken::new(),
        )
        .await;
    let sampled_text = text_of(&sampled);
    assert!(
        sampled_text.contains("code.rs:2: // hit 1")
            && sampled_text.contains("test.rs:1: // hit from consumer")
            && sampled_text.contains("per-file limit"),
        "{sampled_text}"
    );
    assert!(!sampled_text.contains("hit 3"));
    assert_eq!(sampled.metadata.as_ref().unwrap()["hits"], 2);
    assert_eq!(sampled.metadata.as_ref().unwrap()["truncated"], true);

    // Context lines merge adjacent hits (lines 2 and 4 with ctx=1) and separate disjoint hit (line 9) with `--`.
    let ctx_out = svc
        .execute(
            exec_req(
                "search_files",
                json!({ "query": "hit", "glob": "*.rs", "context_lines": 1 }),
            ),
            CancelToken::new(),
        )
        .await;
    assert!(!ctx_out.is_error);
    let txt = text_of(&ctx_out);
    assert!(txt.contains("code.rs:1- fn a() {}"), "{txt}");
    assert!(txt.contains("code.rs:2: // hit 1"), "{txt}");
    assert!(txt.contains("code.rs:3- let x = 1;"), "{txt}");
    assert!(txt.contains("code.rs:4: // hit 2"), "{txt}");
    assert!(txt.contains("\n--\n"), "{txt}");
    assert!(txt.contains("code.rs:9: // hit 3"), "{txt}");
}

#[tokio::test]
async fn test_symbols_ranks_distinct_uses_inside_approved_test_paths() {
    let ws = TempWorkspace::new("test_symbols");
    let dir = ws.path().join("tests");
    std::fs::create_dir(&dir).unwrap();
    for (name, body) in [
        ("a.py", "from service import connect, close"),
        ("b.py", "connect()\nconnect()\nconnect()"),
        ("c.py", "reconnect()\n# connect()\nclose_all()"),
        (
            "z.py",
            "from service import connect\nconnect()\nassert close(connect())",
        ),
        ("private.py", "close(connect())"),
    ] {
        std::fs::write(dir.join(name), body).unwrap();
    }
    std::fs::write(ws.path().join(".gitignore"), "tests/private.py\n").unwrap();
    std::fs::write(ws.path().join("service.py"), "close(connect())").unwrap();
    std::fs::write(
        ws.path().join("service.spec.ts"),
        "expect(close()).toBe(true)",
    )
    .unwrap();
    let svc =
        ToolsService::new(ToolsPluginConfig::default().with_workspace_root(ws.path_str())).unwrap();
    let run = |args| svc.execute(exec_req("search_files", args), CancelToken::new());
    let result = run(json!({"test_symbols":["close","connect","close"],"max_results":2})).await;
    let text = text_of(&result);
    assert!(
        text.lines()
            .nth(1)
            .unwrap()
            .contains("z.py:3: assert close(connect())"),
        "{text}"
    );
    assert!(text.contains("file references: close, connect"));
    assert!(!text.contains("private.py") && !text.contains("a.py"));
    let meta = result.metadata.unwrap();
    assert_eq!(meta["hits"], 2);
    assert_eq!(meta["truncated"], true);
    let minimum = run(json!({"test_symbols":["connect"],"max_results":0})).await;
    assert_eq!(minimum.metadata.unwrap()["hits"], 1);
    let missing = run(json!({"test_symbols":["new_function"]})).await;
    assert!(text_of(&missing).contains("No test file references"));
    assert_eq!(missing.metadata.unwrap()["hits"], 0);
    let filename = run(json!({"path":"tests","pattern":"b.py"})).await;
    assert!(text_of(&filename).contains("use glob alone"));
    assert!(text_of(&filename).contains("test_symbols"));
    let ordinary = run(json!({"query":"new_function"})).await;
    assert!(!text_of(&ordinary).contains("test_symbols"));
    let filtered = run(json!({"test_symbols":["connect"],"glob":"*.py","path":"tests"})).await;
    assert_eq!(filtered.metadata.unwrap()["hits"], 3);
    assert!(
        text_of(&run(json!({"test_symbols":["close"],"glob":"*.ts"})).await)
            .contains("service.spec.ts")
    );
    std::fs::write(dir.join("z_connect_timeout.py"), "connect()").unwrap();
    std::fs::write(dir.join("a_reconnect.py"), "connect()").unwrap();
    let tied = run(json!({"test_symbols":["connect"],"max_results":1})).await;
    assert!(text_of(&tied).contains("z_connect_timeout.py"));
    for bad in [
        json!({"test_symbols":[]}),
        json!({"test_symbols":["123"]}),
        json!({"test_symbols":["a.b"]}),
        json!({"test_symbols":["a"],"query":"b"}),
        json!({"test_symbols":["a"],"path":"../outside"}),
    ] {
        assert!(run(bad).await.is_error);
    }
}
