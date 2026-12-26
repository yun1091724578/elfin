//! Exercise the actual Windows batch parser with isolated build and executable stubs.
#![cfg(windows)]
use std::{fs, os::windows::process::CommandExt, path::PathBuf, process::Command};
struct Fixture(PathBuf);
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
#[test]
fn launcher_worker_offline_quoting_and_exit_code_matrix() {
    let root = std::env::temp_dir().join(format!(
        "elfin launcher {} {}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::create_dir(&root).unwrap();
    let _guard = Fixture(root.clone());
    fs::create_dir_all(root.join("home/registry/cache")).unwrap();
    fs::create_dir_all(root.join("target/debug")).unwrap();
    fs::copy(
        PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../elfin.cmd"),
        root.join("elfin.cmd"),
    )
    .unwrap();
    fs::write(
        root.join("cargo.cmd"),
        "@echo off\r\n>build.log echo %*\r\nexit /b %STUB_RC%\r\n",
    )
    .unwrap();
    fs::write(root.join("stub.rs"),r#"fn main(){std::fs::write("run.log",std::env::args().skip(1).collect::<Vec<_>>().join("\n")).unwrap();}"#).unwrap();
    let mut rustc = Command::new("rustc");
    rustc
        .current_dir(&root)
        .args(["stub.rs", "-o", "target/debug/elfin.exe"]);
    if cfg!(target_env = "gnu") {
        rustc.arg("-Clink-self-contained=yes");
    }
    let built = rustc.output().unwrap();
    assert!(
        built.status.success(),
        "{}",
        String::from_utf8_lossy(&built.stderr)
    );
    let run = |args: &str, rc: i32, online: bool, reuse: bool| {
        for file in ["build.log", "run.log"] {
            let _ = fs::remove_file(root.join(file));
        }
        let mut cmd = Command::new("cmd.exe");
        cmd.current_dir(&root)
            .args(["/D", "/V:OFF", "/S", "/C"])
            .raw_arg(format!("elfin.cmd {args}"))
            .env("CARGO_HOME", root.join("home"))
            .env("CARGO_TARGET_DIR", root.join("target"))
            .env("STUB_RC", rc.to_string())
            .env("ELFIN_BUILD_PROFILE", "debug")
            .env("ELFIN_NO_BUILD", if reuse { "1" } else { "0" })
            .env_remove("ELFIN_BUILD_WORKER")
            .env_remove("ELFIN_ONLINE");
        if online {
            cmd.env("ELFIN_ONLINE", "1");
        }
        let out = cmd.output().unwrap();
        assert_eq!(
            out.status.code(),
            Some(rc),
            "{args}: {} {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        );
        assert_eq!(root.join("run.log").is_file(), rc == 0, "{args}");
        let log = fs::read_to_string(root.join("build.log")).unwrap_or_default();
        if !log.is_empty() {
            assert_eq!(log.contains("--offline"), !online, "{args} {log}");
        }
        log
    };
    assert!(run("-p old", 101, false, false).contains("--offline"));
    for arg in [
        "--init-sandbox dir",
        "sandbox init dir",
        "--sandbox dir",
        "--isolate-tools",
        "--prompt text --isolate-tools",
    ] {
        assert!(
            run(arg, 0, true, false).contains("elfin-tools-worker"),
            "{arg}"
        );
    }
    for arg in [
        r#"-p "explain --sandbox & !important""#,
        r#"--prompt "--sandbox""#,
        r#"-p "quoted ""text"" (a) & !x""#,
        "-- --sandbox",
        "--sandbox-root dir",
        "--sandbox=dir",
        r#""--sandbox=dir""#,
    ] {
        let log = run(arg, 0, false, false);
        assert!(
            !log.is_empty() && !log.contains("elfin-tools-worker"),
            "{arg}: {log}"
        );
        if arg.contains("important") {
            assert_eq!(
                fs::read_to_string(root.join("run.log")).unwrap(),
                "-p\nexplain --sandbox & !important"
            );
        }
    }
    assert!(run("-p test", 0, false, true).is_empty());
    assert!(run("--init-sandbox dir", 0, false, true).contains("elfin-tools-worker"));
    fs::write(root.join("target/debug/elfin-tools-worker.exe"), "").unwrap();
    assert!(run("--isolate-tools", 0, false, true).is_empty());
}
