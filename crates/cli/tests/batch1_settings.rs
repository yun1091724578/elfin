use corin::core::{BoxFuture, CancelToken};
use elfin_cli::{
    apply_settings_to_args, base_url_origin_changed, bootstrap_app_with_trust,
    build_live_provider_config_with_options, build_provider_config_with_options,
    load_settings_sync, required_api_key_env, save_settings_sync, update_settings_sync, CliArgs,
    CliParseOutcome, CliService, CliSettings, ModelProfile, ProjectAccessSettings, ProviderPreset,
    SettingsPatch, TerminalIo,
};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::{
    atomic::{AtomicUsize, Ordering},
    Arc, Mutex,
};

struct Fixture(PathBuf);
impl Fixture {
    fn new(settings: &CliSettings) -> Self {
        static SEQ: AtomicUsize = AtomicUsize::new(0);
        let dir = std::env::temp_dir().join(format!(
            "elfin-batch-settings-{}-{}",
            std::process::id(),
            SEQ.fetch_add(1, Ordering::Relaxed)
        ));
        let file = dir.join("settings.json");
        save_settings_sync(&file, settings).unwrap();
        Self(file)
    }
    fn disk(&self) -> CliSettings {
        load_settings_sync(&self.0).unwrap()
    }
    async fn run(&self, flags: &[&str], lines: &[&str], menus: &[usize]) -> String {
        let io = Arc::new(MockTerminalIo {
            lines: Mutex::new(lines.iter().map(|s| s.to_string()).collect()),
            menu: Mutex::new(menus.iter().copied().collect()),
            output: Mutex::new(String::new()),
        });
        let CliParseOutcome::Run(mut args) = CliArgs::parse_from(
            [
                "--no-tools",
                "--no-hooks",
                "--no-web",
                "--no-skills",
                "--no-color",
                "--no-audit-log",
                "--ephemeral",
                "--cli",
            ]
            .into_iter()
            .chain(flags.iter().copied())
            .map(str::to_owned),
        )
        .unwrap() else {
            panic!()
        };
        args.settings_path = Some(self.0.to_string_lossy().into_owned());
        args.interactive_startup = Some(true);
        apply_settings_to_args(&mut args, &self.disk()).unwrap();
        if args.skills_config.is_some() {
            args.no_skills = false;
            args.home_chat = true;
        }
        let app = bootstrap_app_with_trust(&args, io.clone(), None)
            .await
            .unwrap();
        let cli = CliService::of(&app.root).unwrap();
        cli.run_interactive(args.resume).await;
        app.close().await;
        let text = io.output.lock().unwrap().clone();
        text
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(self.0.parent().unwrap());
    }
}

struct MockTerminalIo {
    lines: Mutex<VecDeque<String>>,
    menu: Mutex<VecDeque<usize>>,
    output: Mutex<String>,
}
impl TerminalIo for MockTerminalIo {
    fn is_tty(&self) -> bool {
        false
    }
    fn write_out(&self, s: &str) {
        self.output.lock().unwrap().push_str(s);
    }
    fn write_err(&self, s: &str) {
        self.write_out(s);
    }
    fn flush(&self) {}
    fn read_line(&self, _: CancelToken) -> BoxFuture<Result<Option<String>, String>> {
        let line = self.lines.lock().unwrap().pop_front();
        Box::pin(async move { Ok(line) })
    }
    fn select_menu(
        &self,
        _: &str,
        _: &[String],
        _: CancelToken,
    ) -> BoxFuture<Result<Option<usize>, String>> {
        let index = self.menu.lock().unwrap().pop_front();
        Box::pin(async move { Ok(index) })
    }
}

fn relay() -> CliSettings {
    CliSettings {
        provider: Some("deepseek".into()),
        api: Some("openai-completions".into()),
        base_url: Some("https://relay.example/v1".into()),
        api_key: Some("disk-secret-1111".into()),
        model: Some("custom-model".into()),
        ..Default::default()
    }
}
fn bound() -> CliSettings {
    let mut settings = relay();
    settings.active_profile = Some("work".into());
    settings
        .profiles
        .insert("work".into(), settings.current_as_profile());
    settings
}

#[test]
fn locked_updates_preserve_unrelated_writes_and_reject_late_collisions() {
    let f = Fixture::new(&relay());
    let stale = f.disk();
    assert_eq!(
        stale.suggest_new_profile_name("deepseek", "m"),
        "deepseek-m"
    );
    std::thread::scope(|scope| {
        for n in 0..6 {
            let path = &f.0;
            scope.spawn(move || {
                update_settings_sync(path, |disk| {
                    disk.apply_patch(&SettingsPatch::SaveProjectAccess {
                        workspace: format!("project-{n}"),
                        entry: ProjectAccessSettings::default(),
                    })
                })
                .unwrap();
            });
        }
    });
    let upsert = |name: &str, allow_overwrite| SettingsPatch::UpsertProfile {
        name: name.into(),
        profile: ModelProfile::default(),
        activate: true,
        allow_overwrite,
    };
    assert!(update_settings_sync(&f.0, |s| s.apply_patch(&upsert("deepseek", false))).is_err());
    let disk = update_settings_sync(&f.0, |s| s.apply_patch(&upsert("deepseek-m", false))).unwrap();
    assert_eq!(disk.projects.len(), 6);
    assert_eq!(disk.profiles["deepseek"], stale.current_as_profile());
    assert!(update_settings_sync(&f.0, |s| s.apply_patch(&upsert("deepseek-m", false))).is_err());
    assert!(
        update_settings_sync(&f.0, |s| s.apply_patch(&SettingsPatch::SetModel {
            expected_active_profile: None,
            model: "stale".into()
        }))
        .is_err()
    );
    assert_eq!(f.disk(), disk);
    update_settings_sync(&f.0, |s| s.apply_patch(&upsert("deepseek-m", true))).unwrap();
}

#[test]
fn canonical_origin_ignores_path_case_of_host_and_default_port_only() {
    let old = "HTTPS://Example.COM/v1";
    assert!(!base_url_origin_changed(
        old,
        "https://example.com:443/v2?q=x"
    ));
    for new in [
        "http://example.com/v1",
        "https://example.com:444/v1",
        "https://evil.example",
        "https:///example.com",
        "broken",
    ] {
        assert!(base_url_origin_changed(old, new), "{new}");
    }
    let mut s = CliSettings {
        api_key: Some("k".into()),
        ..Default::default()
    };
    s.apply_patch(&SettingsPatch::SetBaseUrl {
        expected_active_profile: None,
        base_url: format!("{}/v2", ProviderPreset::DeepSeek.default_base_url()),
        clear_credentials: false,
    })
    .unwrap();
    assert_eq!(s.api_key.as_deref(), Some("k"));
}

#[test]
fn missing_explicit_credentials_never_fall_back_and_syntax_stays_strict() {
    let missing = "ELFIN_BATCH1_UNSET_E6D34F";
    let placeholder = format!("${{{missing}}}");
    for (key, env) in [
        (Some(placeholder.clone()), None),
        (None, Some(missing.to_owned())),
    ] {
        let args = CliArgs {
            api_key: key.clone(),
            api_key_env: env.clone(),
            ..Default::default()
        };
        assert_eq!(required_api_key_env(&args).as_deref(), Some(missing));
        assert!(build_provider_config_with_options(&args, false).is_err());
        let cfg = build_provider_config_with_options(&args, true).unwrap();
        let p = &cfg["providers"]["deepseek"];
        assert!(p.get("api_key").is_none() && p.get("api_key_env").is_none());
        let settings = CliSettings {
            api_key: key,
            api_key_env: env,
            ..Default::default()
        };
        let live = build_live_provider_config_with_options(&settings, &[], None, true).unwrap();
        let p = &live.providers["deepseek"];
        assert!(p.api_key.is_none() && p.api_key_env.is_none());
    }
    for key in ["${}", "${OPEN", "prefix-${MISSING}-${}"] {
        let args = CliArgs {
            api_key: Some(key.into()),
            ..Default::default()
        };
        assert!(build_provider_config_with_options(&args, true).is_err());
    }
    let cfg = build_provider_config_with_options(&CliArgs::default(), true).unwrap();
    assert_eq!(
        cfg["providers"]["deepseek"]["api_key_env"],
        "DEEPSEEK_API_KEY"
    );
}

#[tokio::test]
async fn reasoning_and_permission_changes_do_not_persist_temporary_connection() {
    let f = Fixture::new(&bound());
    let output = f
        .run(
            &["--model", "temporary", "--api-key", "cli-only-2222"],
            &[
                "/reasoning high",
                "/settings permission_mode auto",
                "/settings show",
                "/exit",
            ],
            &[],
        )
        .await;
    assert!(
        output.contains("session-only: launched with temporary CLI override")
            && output.contains("temporary"),
        "{output}"
    );
    let mut expected = bound();
    expected.permission_mode = Some(elfin_ir::PermissionMode::Auto);
    assert_eq!(f.disk(), expected);
    let output = f
        .run(
            &["--base-url", "https://other.example/v1"],
            &["/model work", "/reasoning high", "/exit"],
            &[],
        )
        .await;
    let disk = f.disk();
    assert!(disk.reasoning.is_some(), "{output}");
    assert_eq!(disk.reasoning, disk.profiles["work"].reasoning);
    assert_eq!(disk.api_key, expected.api_key);
}

#[tokio::test]
async fn setup_restores_reasoning_persistence_after_provider_override() {
    let f = Fixture::new(&CliSettings::default());
    let output = f
        .run(
            &["--provider", "openai"],
            &[
                "/reasoning high",
                "/settings setup",
                "",
                "",
                "",
                "",
                "",
                "/reasoning high",
                "/exit",
            ],
            &[],
        )
        .await;
    let (_, after_override) = output
        .split_once("reasoning effort -> high (session-only: launched with temporary CLI override)")
        .unwrap_or_else(|| panic!("{output}"));
    assert!(
        after_override.contains("reasoning effort -> high (saved)"),
        "{output}"
    );
    let disk = f.disk();
    assert_eq!(disk.provider.as_deref(), Some("openai"));
    assert!(disk.active_profile.is_none());
    assert_eq!(disk.reasoning, Some(elfin_ir::ReasoningSetting::High));
}

#[tokio::test]
async fn all_url_editors_clear_bound_credentials_only_across_origins() {
    for lines in [
        vec!["/settings base_url https://other.example/v1", "/exit"],
        vec!["/settings base_url", "https://other.example/v1", "/exit"],
        vec![
            "/settings setup",
            "",
            "",
            "https://other.example/v1",
            "",
            "",
            "/exit",
        ],
    ] {
        let f = Fixture::new(&bound());
        let out = f.run(&[], &lines, &[]).await;
        let disk = f.disk();
        assert!(
            out.contains("origin changed") && disk.api_key.is_none(),
            "{out}"
        );
        assert_eq!(disk.profiles["work"], disk.current_as_profile());
        assert_eq!(disk.base_url.as_deref(), Some("https://other.example/v1"));
    }
    let f = Fixture::new(&relay());
    let out = f
        .run(
            &["--api-key", "runtime-key-2222"],
            &[
                "/settings base_url https://relay.example/v2",
                "/settings show",
                "/settings base_url https://other.example",
                "/settings show",
                "/exit",
            ],
            &[],
        )
        .await;
    let (before, after) = out.split_once("origin changed").unwrap();
    assert!(
        before.contains("****2222") && !after.contains("****2222"),
        "{out}"
    );
    assert!(f.disk().api_key.is_none());
}

#[tokio::test]
async fn setup_commits_once_preserves_custom_values_and_archives_only_disk_key() {
    let f = Fixture::new(&relay());
    let out = f
        .run(&[], &["/settings setup", "", "", "", "", "", "/exit"], &[])
        .await;
    for step in [
        "1/5 provider",
        "2/5 api",
        "3/5 base_url",
        "4/5 api_key",
        "5/5 model",
    ] {
        assert!(out.contains(step), "{out}");
    }
    assert_eq!(f.disk(), relay());
    f.run(
        &[],
        &["/settings setup", "openai", "", "", "new-secret"],
        &[],
    )
    .await;
    assert_eq!(f.disk(), relay());
    let out = f
        .run(
            &["--api-key", "runtime-key-2222"],
            &["/settings setup", "openai", "", "", "", "", "/exit"],
            &[],
        )
        .await;
    let s = f.disk();
    assert_eq!(
        s.profiles.get("deepseek"),
        Some(&relay().current_as_profile()),
        "{out}"
    );
    let p = ProviderPreset::OpenAi;
    assert_eq!(s.api.as_deref(), Some(p.default_api()));
    assert_eq!(s.base_url.as_deref(), Some(p.default_base_url()));
    assert_eq!(s.model.as_deref(), Some(p.default_model()));
    assert!(s.api_key.is_none() && s.api_key_env.is_none() && s.active_profile.is_none());
    assert!(!std::fs::read_to_string(&f.0)
        .unwrap()
        .contains("runtime-key"));
}

#[tokio::test]
async fn profile_overwrite_requires_yes_and_deletion_preserves_runtime_key() {
    let f = Fixture::new(&relay());
    let lines = ["/settings profile", "", "", "", "deepseek", "", "/exit"];
    let confirmed = Fixture::new(&relay());
    let yes = [
        "/settings profile",
        "",
        "",
        "new-model",
        "deepseek",
        "yes",
        "/exit",
    ];
    let out = confirmed.run(&[], &yes, &[0, 0, 0]).await;
    assert_eq!(confirmed.disk().profiles.len(), 1, "{out}");
    assert_eq!(
        confirmed.disk().profiles["deepseek"].model.as_deref(),
        Some("new-model")
    );
    let out = f.run(&[], &lines, &[0, 0, 0]).await;
    assert!(out.contains("Overwrite?"), "{out}");
    assert_eq!(f.disk(), relay());
    let out = f
        .run(
            &[],
            &["/settings profile", "", "", "", "", "/exit"],
            &[0, 0, 0],
        )
        .await;
    assert_eq!(f.disk().profiles.len(), 2, "{out}");
    let out = f
        .run(
            &["--api-key", "runtime-key-2222"],
            &["/settings profile", "/settings show", "/exit"],
            &[3, 0],
        )
        .await;
    assert!(out.contains("****2222"), "{out}");
    assert_eq!(f.disk().profiles.len(), 1);
}

#[tokio::test]
async fn setup_replaces_key_on_new_origin_and_rejects_invalid_api_without_writing() {
    let f = Fixture::new(&bound());
    f.run(&[], &["/settings setup", "", "invalid-wire", "/exit"], &[])
        .await;
    assert_eq!(f.disk(), bound());
    let output = f
        .run(
            &[],
            &[
                "/settings setup",
                "",
                "",
                "https://fresh.example",
                "replacement-secret",
                "new-model",
                "/exit",
            ],
            &[],
        )
        .await;
    let disk = f.disk();
    assert_eq!(
        disk.api_key.as_deref(),
        Some("replacement-secret"),
        "{output}"
    );
    assert_eq!(disk.profiles["work"], disk.current_as_profile());
    assert!(!output.contains("replacement-secret"));
}

#[tokio::test]
async fn missing_explicit_env_blocks_initial_resume_skill_and_image_in_home_chat() {
    use elfin_session::{JsonlSessionStore, SessionAppend, SessionPluginConfig};
    let f = Fixture::new(&relay());
    let root = f.0.parent().unwrap();
    let user = root.join("user-skills");
    std::fs::create_dir_all(user.join("check")).unwrap();
    std::fs::write(
        user.join("check/SKILL.md"),
        "---\nname: check\ndescription: Check the fixture.\n---\nInspect the fixture.\n",
    )
    .unwrap();
    update_settings_sync(&f.0, |s| {
        s.skills = Some(elfin_skills::SkillsPluginConfig {
            enabled: true,
            user_dirs_override: Some(vec![user.to_string_lossy().into_owned()]),
            include_default_user_dirs: false,
            include_project_dirs: false,
            trust_store_path: Some(root.join("trust.json").to_string_lossy().into_owned()),
            ..Default::default()
        });
        Ok(())
    })
    .unwrap();
    let sessions = root.join("sessions");
    let chat = elfin_session::workspace::workspace_directory(&sessions, None).unwrap();
    let store = JsonlSessionStore::open(&SessionPluginConfig::new(chat.to_string_lossy())).unwrap();
    store
        .append(
            "pending",
            0,
            SessionAppend {
                messages: vec![elfin_ir::Message::user_text("hello")],
                ..Default::default()
            },
        )
        .unwrap();
    drop(store);
    let image = root.join("input.png");
    std::fs::write(&image, b"\x89PNG\r\n\x1a\n").unwrap();
    let command = format!("/image \"{}\" inspect", image.display());
    let output = f
        .run(
            &[
                "--api-key-env",
                "ELFIN_BATCH1_UNSET_E6D34F",
                "--resume=pending",
                "--session-dir",
                sessions.to_str().unwrap(),
            ],
            &["/skill check fixture", &command, "/exit"],
            &[],
        )
        .await;
    assert!(output.contains("resuming session"), "{output}");
    // One banner, then one rejection for each attempted request.
    assert_eq!(
        output
            .matches("Missing environment variable ${ELFIN_BATCH1_UNSET_E6D34F}")
            .count(),
        4,
        "{output}"
    );
}

#[tokio::test]
async fn missing_profile_key_allows_repl_but_blocks_turn() {
    let mut s = bound();
    s.api_key = None;
    s.profiles.get_mut("work").unwrap().api_key = Some("${ELFIN_BATCH1_UNSET_E6D34F}".into());
    let f = Fixture::new(&s);
    let out = f.run(&[], &["hello", "/settings show", "/exit"], &[]).await;
    assert!(
        out.matches("Missing environment variable ${ELFIN_BATCH1_UNSET_E6D34F}")
            .count()
            >= 2,
        "{out}"
    );
    assert!(
        out.contains("settings (") && !out.contains("transport error"),
        "{out}"
    );
}
