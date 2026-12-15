#![no_main]

use elfin_permission::rules::{
    check_hard_deny, check_hard_deny_with_workspace, extract_shell_redirect_targets,
    extract_target_paths, is_safe_readonly_shell_command, normalize_path_for_match,
    split_shell_subcommands,
};
use libfuzzer_sys::fuzz_target;
use serde_json::json;

fuzz_target!(|data: &[u8]| {
    let cmd = String::from_utf8_lossy(data);
    let _ = split_shell_subcommands(&cmd);
    let _ = extract_shell_redirect_targets(&cmd);
    let _ = normalize_path_for_match(&cmd);

    let args = json!({ "command": cmd, "cwd": "/tmp/ws" });
    let _ = extract_target_paths("shell", &args);
    let denied = check_hard_deny("shell", &args, &[])
        .or_else(|| check_hard_deny_with_workspace("shell", &args, &[], Some("/tmp/ws")));
    let ro = is_safe_readonly_shell_command(&args, &[]);
    if denied.is_some() {
        assert!(!ro, "hard-denied shell command must never be safe read-only");
    }
});
