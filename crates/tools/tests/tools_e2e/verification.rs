use super::{exec_req, json, text_of, CancelToken, TempWorkspace, ToolsPluginConfig, ToolsService};
use std::{fs, process::Command};

#[tokio::test]
async fn baseline_and_delivery_preserve_staged_unstaged_and_untracked_state() {
    let ws = TempWorkspace::new("verification");
    let git = |args: &[&str]| {
        let out = Command::new("git")
            .current_dir(ws.path())
            .args([
                "-c",
                "user.name=Test",
                "-c",
                "user.email=test@example.invalid",
                "-c",
                "commit.gpgsign=false",
            ])
            .args(args)
            .output()
            .unwrap();
        assert!(out.status.success(), "{:?}", out);
        String::from_utf8(out.stdout).unwrap().trim().to_owned()
    };
    git(&["init", "-b", "main"]);
    let tracked = ws.path().join("tracked");
    fs::write(&tracked, "base").unwrap();
    git(&["add", "tracked"]);
    git(&["commit", "-m", "initial"]);
    let base = git(&["rev-parse", "HEAD"]);
    git(&["switch", "-c", "topic"]);
    fs::write(&tracked, "index").unwrap();
    git(&["add", "tracked"]);
    fs::write(&tracked, "user").unwrap();
    fs::write(ws.path().join("untracked"), "keep").unwrap();
    let mut config = ToolsPluginConfig::default().with_workspace_root(ws.path_str());
    config.enable_shell = true;
    config.default_shell_timeout_ms = 30_000;
    let svc = ToolsService::new(config).unwrap();
    let call = |args| svc.execute(exec_req("shell", args), CancelToken::new());
    let status = || call(json!({"command":"git","argv":["rev-parse","HEAD"],"delivery_base":base}));
    let paired =
        call(json!({"command":"git","argv":["hash-object","tracked"],"compare_commit":base})).await;
    assert!(!paired.is_error, "{paired:?}");
    let diff = &paired.metadata.as_ref().unwrap()["comparison"];
    assert_eq!(diff["same_display"], false);
    assert_eq!(diff["baseline_exit"], 0);
    assert_eq!(diff["working_exit"], 0);
    assert_eq!(diff["verdict"], "contract_preserved");
    assert!(text_of(&paired).contains(&git(&["rev-parse", "HEAD:tracked"])));
    assert!(text_of(&paired).contains(&git(&["hash-object", "tracked"])));
    let same = call(json!({
        "command":"git", "argv":["hash-object","--stdin"],
        "stdin":"repeatable","compare_commit":base
    }))
    .await;
    assert_eq!(
        same.metadata.as_ref().unwrap()["comparison"]["same_display"],
        true
    );
    assert_eq!(
        same.metadata.as_ref().unwrap()["comparison"]["verdict"],
        "contract_preserved"
    );
    let newly_available =
        call(json!({"command":"git","argv":["hash-object","untracked"],"compare_commit":base}))
            .await;
    assert!(!newly_available.is_error);
    assert_ne!(
        newly_available.metadata.as_ref().unwrap()["comparison"]["baseline_exit"],
        0
    );
    assert_eq!(
        newly_available.metadata.as_ref().unwrap()["comparison"]["verdict"],
        "discriminating_pass"
    );
    let invalid =
        call(json!({"command":"git","argv":["rm","-f","tracked"],"compare_commit":"0".repeat(40)}))
            .await;
    assert!(invalid.is_error);
    assert!(text_of(&invalid).contains("working tree command not run"));
    assert_eq!(invalid.metadata.unwrap()["baseline_commit"], "0".repeat(40));
    assert_eq!(fs::read_to_string(&tracked).unwrap(), "user");
    let misleading = ws.path().join("bytes omitted --- stderr ---");
    fs::write(&misleading, "keep").unwrap();
    let dirty = status().await;
    fs::remove_file(misleading).unwrap();
    let data = &dirty.metadata.as_ref().unwrap()["delivery"];
    assert_eq!(data["clean"], false, "{dirty:?}");
    assert_eq!(data["head_changed"], false);
    assert_eq!(data["branch"], "topic");
    let out =
        call(json!({"command":"git","argv":["status","--short"],"baseline_commit":base})).await;
    assert!(!out.is_error, "{out:?}");
    assert_eq!(out.metadata.as_ref().unwrap()["baseline_commit"], base);
    assert!(!text_of(&out).contains("untracked"));
    let out = call(json!({"command":"git","argv":["rm","tracked"],"baseline_commit":base})).await;
    assert!(!out.is_error, "{out:?}");
    for bad in [
        json!({"command":"git","argv":["status"],"compare_commit":base,"baseline_commit":base}),
        json!({"command":"git","argv":["status"],"compare_commit":base,"delivery_base":base}),
        json!({"command":"git status","compare_commit":base}),
        json!({"command":"git","argv":["rm","untracked"],"baseline_commit":"HEAD"}),
        json!({"command":"git","argv":["status"],"baseline_commit":base,"delivery_base":base}),
        json!({"command":"git status","baseline_commit":base}),
        json!({"command":"git","argv":["status"],"baseline_commit":"0".repeat(40)}),
    ] {
        assert!(call(bad).await.is_error);
    }
    let redirected = call(
        json!({"command":"git","argv":["status"],"baseline_commit":base,"env":{"GIT_DIR":"."}}),
    )
    .await;
    assert!(redirected.is_error);
    let cancel = CancelToken::new();
    cancel.cancel();
    let stopped = svc
        .execute(
            exec_req(
                "shell",
                json!({"command":"git","argv":["rm","tracked"],"baseline_commit":base}),
            ),
            cancel,
        )
        .await;
    assert!(stopped.is_error);
    assert_eq!(git(&["show", ":tracked"]), "index");
    assert_eq!(fs::read_to_string(&tracked).unwrap(), "user");
    assert_eq!(
        fs::read_to_string(ws.path().join("untracked")).unwrap(),
        "keep"
    );
    git(&["add", "tracked", "untracked"]);
    git(&["commit", "-m", "candidate"]);
    let clean = status().await;
    let data = &clean.metadata.as_ref().unwrap()["delivery"];
    assert_eq!(data["head_changed"], true);
    assert_eq!(data["clean"], true);
    assert_eq!(data["head"], git(&["rev-parse", "HEAD"]));
    let out =
        call(json!({"command":"git","argv":["show","HEAD:tracked"],"baseline_commit":base})).await;
    assert!(text_of(&out).contains("\nbase"), "{out:?}");
    fs::write(tracked, "later").unwrap();
    assert_eq!(status().await.metadata.unwrap()["delivery"]["clean"], false);
}
