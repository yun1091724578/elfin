/// Emit the greeting immediately, then one response per complete JSONL request.
/// Keep Corin's default handshake budget for these fixtures. Starting several
/// Windows PowerShell processes can take longer than the operation under test.
/// Windows cmd's set /p splits long Configure frames, acknowledging later
/// requests before the host has even sent them.
pub fn command(
    prefix: &str,
    stages: usize,
    wait_for_exit: bool,
    sleep_secs: u32,
) -> (String, Vec<String>) {
    assert!(prefix
        .bytes()
        .all(|c| c.is_ascii_alphanumeric() || c == b'_'));
    let read = if cfg!(windows) {
        "if ($null -eq [Console]::ReadLine()) { exit 1 }"
    } else {
        "IFS= read -r _in || exit 1"
    };
    let mut parts = Vec::new();
    for idx in 0..stages {
        if idx > 0 {
            parts.push(read.to_owned());
        }
        let file = format!("{prefix}_{idx}.jsonl");
        parts.push(if cfg!(windows) {
            format!("[Console]::Write([IO.File]::ReadAllText('{file}'))")
        } else {
            format!("cat {file}")
        });
    }
    if wait_for_exit {
        parts.push(read.to_owned());
        parts.push("exit 1".into());
    }
    if sleep_secs > 0 {
        parts.push(if cfg!(windows) {
            format!("[Threading.Thread]::Sleep({sleep_secs}000)")
        } else {
            format!("sleep {sleep_secs}")
        });
    }
    if cfg!(windows) {
        let exe = std::path::PathBuf::from(std::env::var_os("SystemRoot").unwrap())
            .join(r"System32\WindowsPowerShell\v1.0\powershell.exe");
        // Ignore any worker-specific flags appended after the command.
        parts.push("#".into());
        (
            exe.to_string_lossy().into_owned(),
            vec![
                "-NoLogo".into(),
                "-NoProfile".into(),
                "-NonInteractive".into(),
                "-Command".into(),
                parts.join("; "),
            ],
        )
    } else {
        ("/bin/sh".into(), vec!["-c".into(), parts.join("; ")])
    }
}
