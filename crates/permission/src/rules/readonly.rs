//! Verified L0 read-only shell command classification — strictly direct `argv` ONLY with
//! per-binary positive flag allowlists, `cwd` composition, and `workspace_root` canonicalization.
//!
//! Security boundary:
//! - String shell commands (`cmd /D /S /C`, `pwsh -Command`, `sh -c`) NEVER qualify for L0.
//! - Unrecognized flags, attached file-reading/writing flags (`rg --file=`, `sort -ro`, `tree -o`,
//!   `file --files-from=`, `git grep -O`, `git --paginate`), symlink-following flags (`-L`/`--follow`),
//!   and `baseline_commit`/`compare_commit`/`delivery_base` git-clone triggers are rejected fail-closed.

use super::path::{
    canonical_stays_in_workspace, match_sensitive_path_with_workspace, normalize_path_for_match,
};
use super::readonly_git::{is_readonly_cargo, is_readonly_git};
use super::readonly_search::{
    is_readonly_cut, is_readonly_find, is_readonly_findstr, is_readonly_grep, is_readonly_rg,
    is_readonly_sort, is_readonly_tr, is_readonly_uniq,
};
use super::shell::{
    is_ascii_digits, is_color_value, is_safe_workspace_relative_arg, match_sensitive_arg_token,
    short_cluster_allowed, ReadOnlyCtx,
};
use super::shell_lex::extract_shell_argv;
use serde_json::Value;

/// Returns `true` if a `shell` invocation is a direct `argv` execution (no OS shell interpreter)
/// of a strictly read-only, workspace-confined command safe to auto-allow at L0 (0ms, 0 tokens).
pub fn is_safe_readonly_shell_command(arguments: &Value, extra_deny_paths: &[String]) -> bool {
    is_safe_readonly_shell_command_with_workspace(arguments, extra_deny_paths, None)
}

/// Workspace-aware variant of [`is_safe_readonly_shell_command`] that composes `cwd` with every
/// path argument and verifies canonical symlink targets stay inside `workspace_root` and outside
/// sensitive paths.
pub fn is_safe_readonly_shell_command_with_workspace(
    arguments: &Value,
    extra_deny_paths: &[String],
    workspace_root: Option<&str>,
) -> bool {
    if arguments
        .get("env")
        .and_then(Value::as_object)
        .is_some_and(|m| !m.is_empty())
    {
        return false;
    }
    // Git verification modes trigger `git clone --local` / `git checkout`; never auto-allow at L0.
    for git_mode_key in ["baseline_commit", "compare_commit", "delivery_base"] {
        if arguments.get(git_mode_key).is_some_and(|v| !v.is_null()) {
            return false;
        }
    }
    let cwd_norm: Option<String> = match arguments.get("cwd") {
        None | Some(Value::Null) => None,
        Some(Value::String(raw_cwd)) => {
            let trimmed = raw_cwd.trim();
            if trimmed.is_empty() {
                None
            } else {
                if !is_safe_workspace_relative_arg(trimmed) {
                    return false;
                }
                let norm = normalize_path_for_match(trimmed);
                if norm.is_empty() {
                    None
                } else if norm.split('/').any(|seg| seg == "..")
                    || match_sensitive_path_with_workspace(&norm, extra_deny_paths, workspace_root)
                        .is_some()
                    || !canonical_stays_in_workspace(&norm, workspace_root)
                {
                    return false;
                } else {
                    Some(norm)
                }
            }
        }
        Some(_) => return false,
    };

    let Some(cmd) = arguments.get("command").and_then(Value::as_str) else {
        return false;
    };
    let Some(Ok(argv)) = extract_shell_argv(arguments) else {
        return false;
    };
    let trimmed = cmd.trim();
    if trimmed.is_empty()
        || cmd != trimmed
        || cmd.contains(['\0', '\n', '\r', '"', '\''])
        || argv.iter().any(|a| a.contains('\0'))
    {
        return false;
    }
    let lower_cmd = cmd.trim_end_matches([' ', '.']).to_ascii_lowercase();
    if lower_cmd.ends_with(".bat") || lower_cmd.ends_with(".cmd") {
        return false;
    }

    let ctx = ReadOnlyCtx {
        cwd: cwd_norm.as_deref(),
        extra_deny_paths,
        workspace_root,
    };
    let mut tokens: Vec<&str> = Vec::with_capacity(1 + argv.len());
    tokens.push(cmd);
    tokens.extend(argv.iter().map(String::as_str));
    is_single_readonly_tokens(&tokens, &ctx)
}

fn is_count_spec(s: &str) -> bool {
    let body = s.strip_prefix(['+', '-']).unwrap_or(s);
    if body.is_empty() {
        return false;
    }
    let trimmed = body.trim_end_matches(['b', 'k', 'K', 'm', 'M', 'g', 'G']);
    is_ascii_digits(trimmed)
}

fn is_single_readonly_tokens(tokens: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    let Some(&raw_cmd) = tokens.first() else {
        return false;
    };
    let rest = &tokens[1..];
    for &tok in rest {
        if match_sensitive_arg_token(tok, ctx.cwd, ctx.extra_deny_paths, ctx.workspace_root)
            .is_some()
        {
            return false;
        }
    }
    let base = raw_cmd
        .trim_matches(['"', '\''])
        .rsplit(['/', '\\'])
        .next()
        .unwrap_or(raw_cmd)
        .to_ascii_lowercase();
    let base = base
        .strip_suffix(".exe")
        .or_else(|| base.strip_suffix(".cmd"))
        .or_else(|| base.strip_suffix(".bat"))
        .unwrap_or(&base);

    match base {
        "ls" => is_readonly_ls(rest, ctx),
        "tree" => is_readonly_tree(rest, ctx),
        "cat" => check_simple_file_tool(
            rest,
            ctx,
            &['n', 'b', 's', 'E', 'T', 'v', 'e', 't', 'A', 'u'],
            &[
                "--number",
                "--number-nonblank",
                "--squeeze-blank",
                "--show-ends",
                "--show-tabs",
                "--show-nonprinting",
                "--show-all",
            ],
        ),
        "head" | "tail" => is_readonly_head_tail(rest, ctx),
        "wc" => check_simple_file_tool(
            rest,
            ctx,
            &['l', 'w', 'c', 'm', 'L'],
            &[
                "--lines",
                "--words",
                "--bytes",
                "--chars",
                "--max-line-length",
            ],
        ),
        "stat" => is_readonly_stat(rest, ctx),
        // Explicitly omits `-f`, `--files-from`, `-m`, `--magic-file`, `-L`, `--dereference`.
        "file" => check_simple_file_tool(
            rest,
            ctx,
            &['b', 'i', 'I', 'E', 'N', 'n', '0', 's'],
            &[
                "--brief",
                "--mime",
                "--mime-type",
                "--mime-encoding",
                "--no-pad",
                "--print0",
            ],
        ),
        "nl" => is_readonly_nl(rest, ctx),
        "sort" => is_readonly_sort(rest, ctx),
        "uniq" => is_readonly_uniq(rest, ctx),
        "cut" => is_readonly_cut(rest, ctx),
        "tr" => is_readonly_tr(rest),
        "rg" => is_readonly_rg(rest, ctx),
        "grep" => is_readonly_grep(rest, ctx),
        "findstr" => is_readonly_findstr(rest, ctx),
        "find" => is_readonly_find(rest, ctx),
        "git" => is_readonly_git(rest, ctx),
        "cargo" => is_readonly_cargo(rest, ctx),
        "pwd" => rest.iter().all(|a| matches!(*a, "-L" | "-P")),
        "true" | "false" | "whoami" => rest.is_empty(),
        "hostname" => rest.iter().all(|a| matches!(*a, "-s" | "-f" | "-a")),
        "uname" => rest.iter().all(|a| {
            short_cluster_allowed(a, &['a', 's', 'n', 'r', 'v', 'm', 'p', 'i', 'o'])
                || matches!(
                    *a,
                    "--all" | "--kernel-name" | "--machine" | "--operating-system"
                )
        }),
        "date" => rest.iter().all(|t| {
            matches!(*t, "-u" | "--utc" | "--universal" | "--iso-8601")
                || t.starts_with("--iso-8601=")
                || t.starts_with("--rfc-3339=")
                || t.starts_with('+')
        }),
        "echo" | "printf" => true,
        "which" | "where" => rest.iter().all(|t| {
            *t == "-a" || (!t.starts_with('-') && !t.contains(['/', '\\']) && !t.contains(".."))
        }),
        "basename" | "dirname" => is_readonly_basename_dirname(rest),
        "realpath" | "readlink" => check_simple_file_tool(
            rest,
            ctx,
            &['e', 'f', 'm', 'n', 'q', 's', 'z'],
            &[
                "--canonicalize",
                "--canonicalize-existing",
                "--canonicalize-missing",
                "--no-symlinks",
                "--quiet",
                "--strip",
            ],
        ),
        "test" | "[" => is_readonly_test(base == "[", rest, ctx),
        "rustc" | "rustup" | "node" | "npm" | "pnpm" | "yarn" | "python" | "python3" | "pip"
        | "go" | "java" | "javac" | "dotnet" | "gcc" | "clang" | "make" | "cmake" => {
            rest.len() == 1 && matches!(rest[0], "--version" | "-V" | "-v" | "version")
        }
        _ => false,
    }
}

fn check_simple_file_tool(
    args: &[&str],
    ctx: &ReadOnlyCtx<'_>,
    short: &[char],
    long: &[&str],
) -> bool {
    let mut end_flags = false;
    for &t in args {
        if !end_flags && t == "--" {
            end_flags = true;
            continue;
        }
        if !end_flags && t.starts_with('-') {
            if short_cluster_allowed(t, short) || long.contains(&t) {
                continue;
            }
            return false;
        }
        if !ctx.is_safe_path(t) {
            return false;
        }
    }
    true
}

fn is_readonly_ls(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    const SHORT: &[char] = &[
        'a', 'A', 'l', 'h', '1', 'r', 't', 'S', 'd', 'F', 'R', 'i', 'n', 's', 'p', 'G', 'C', 'm',
        'U', 'c', 'u', 'v', 'X', 'k', 'g',
    ];
    const LONG: &[&str] = &[
        "--all",
        "--almost-all",
        "--human-readable",
        "--reverse",
        "--directory",
        "--classify",
        "--recursive",
        "--size",
        "--inode",
        "--numeric-uid-gid",
        "--group-directories-first",
        "--no-group",
        "--full-time",
        "--color=never",
        "--color=auto",
        "--color=always",
        "--indicator-style=slash",
        "--time-style=long-iso",
        "--time-style=iso",
        "--time-style=full-iso",
    ];
    let mut i = 0;
    let mut end_flags = false;
    while i < args.len() {
        let t = args[i];
        if !end_flags && t == "--" {
            end_flags = true;
            i += 1;
            continue;
        }
        if !end_flags && t.starts_with('-') {
            if short_cluster_allowed(t, SHORT) || LONG.contains(&t) {
                i += 1;
                continue;
            }
            if t == "--color" && args.get(i + 1).is_some_and(|v| is_color_value(v)) {
                i += 2;
                continue;
            }
            if t == "--sort"
                && args.get(i + 1).is_some_and(|v| {
                    matches!(*v, "none" | "size" | "time" | "version" | "extension")
                })
            {
                i += 2;
                continue;
            }
            return false;
        }
        if !ctx.is_safe_path(t) {
            return false;
        }
        i += 1;
    }
    true
}

fn is_readonly_tree(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    // Explicitly omits `-o` (file write) and `-l` (symlink following).
    const SHORT: &[char] = &[
        'a', 'd', 'f', 'i', 'p', 's', 'h', 'u', 'g', 'D', 'F', 'n', 'C', 'Q', 'r', 't', 'v', 'x',
        'c', 'N',
    ];
    const LONG: &[&str] = &[
        "--dirsfirst",
        "--noreport",
        "--gitignore",
        "--prune",
        "--full-path",
        "--du",
    ];
    let mut i = 0;
    let mut end_flags = false;
    while i < args.len() {
        let t = args[i];
        if !end_flags && t == "--" {
            end_flags = true;
            i += 1;
            continue;
        }
        if !end_flags && t.starts_with('-') {
            if short_cluster_allowed(t, SHORT) || LONG.contains(&t) {
                i += 1;
                continue;
            }
            if matches!(t, "-L" | "--filelimit")
                && args.get(i + 1).is_some_and(|v| is_ascii_digits(v))
            {
                i += 2;
                continue;
            }
            if matches!(t, "-I" | "-P") && args.get(i + 1).is_some() {
                i += 2;
                continue;
            }
            return false;
        }
        if !ctx.is_safe_path(t) {
            return false;
        }
        i += 1;
    }
    true
}

fn is_readonly_head_tail(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    const SHORT: &[char] = &['q', 'v', 'z'];
    let mut i = 0;
    let mut end_flags = false;
    while i < args.len() {
        let t = args[i];
        if !end_flags && t == "--" {
            end_flags = true;
            i += 1;
            continue;
        }
        if !end_flags && t.starts_with('-') {
            if short_cluster_allowed(t, SHORT)
                || matches!(
                    t,
                    "--quiet" | "--silent" | "--verbose" | "--zero-terminated"
                )
                || t.strip_prefix('-').is_some_and(is_ascii_digits)
                || t.strip_prefix("-n").is_some_and(is_count_spec)
                || t.strip_prefix("-c").is_some_and(is_count_spec)
                || t.strip_prefix("--lines=").is_some_and(is_count_spec)
                || t.strip_prefix("--bytes=").is_some_and(is_count_spec)
            {
                i += 1;
                continue;
            }
            if matches!(t, "-n" | "--lines" | "-c" | "--bytes")
                && args.get(i + 1).is_some_and(|v| is_count_spec(v))
            {
                i += 2;
                continue;
            }
            return false;
        }
        if !ctx.is_safe_path(t) {
            return false;
        }
        i += 1;
    }
    true
}

fn is_readonly_stat(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    // Explicitly omits `-L` / `--dereference`.
    const SHORT: &[char] = &['t', 'f', 'x'];
    let mut i = 0;
    let mut end_flags = false;
    while i < args.len() {
        let t = args[i];
        if !end_flags && t == "--" {
            end_flags = true;
            i += 1;
            continue;
        }
        if !end_flags && t.starts_with('-') {
            if short_cluster_allowed(t, SHORT)
                || matches!(t, "--terse" | "--file-system")
                || t.starts_with("--format=")
                || t.starts_with("--printf=")
            {
                i += 1;
                continue;
            }
            if matches!(t, "-c" | "--format" | "--printf") && args.get(i + 1).is_some() {
                i += 2;
                continue;
            }
            return false;
        }
        if !ctx.is_safe_path(t) {
            return false;
        }
        i += 1;
    }
    true
}

fn is_readonly_nl(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    const VAL_FLAGS: &[&str] = &[
        "-b",
        "-n",
        "-s",
        "-w",
        "-v",
        "-i",
        "-l",
        "--body-numbering",
        "--number-format",
        "--number-separator",
        "--number-width",
    ];
    let mut i = 0;
    let mut end_flags = false;
    while i < args.len() {
        let t = args[i];
        if !end_flags && t == "--" {
            end_flags = true;
            i += 1;
            continue;
        }
        if !end_flags && t.starts_with('-') {
            if t == "-p" {
                i += 1;
                continue;
            }
            if VAL_FLAGS.contains(&t) && args.get(i + 1).is_some() {
                i += 2;
                continue;
            }
            if let Some((flag, _)) = t.split_once('=') {
                if VAL_FLAGS.contains(&flag) {
                    i += 1;
                    continue;
                }
            }
            return false;
        }
        if !ctx.is_safe_path(t) {
            return false;
        }
        i += 1;
    }
    true
}

fn is_readonly_basename_dirname(args: &[&str]) -> bool {
    let mut i = 0;
    let mut end_flags = false;
    while i < args.len() {
        let t = args[i];
        if !end_flags && t == "--" {
            end_flags = true;
            i += 1;
            continue;
        }
        if !end_flags && t.starts_with('-') {
            if matches!(t, "-a" | "-z" | "--multiple" | "--zero") {
                i += 1;
                continue;
            }
            if matches!(t, "-s" | "--suffix") && args.get(i + 1).is_some() {
                i += 2;
                continue;
            }
            return false;
        }
        i += 1;
    }
    true
}

fn is_readonly_test(is_bracket: bool, args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    let slice = if is_bracket {
        match args.split_last() {
            Some((&"]", head)) => head,
            _ => return false,
        }
    } else {
        args
    };
    let mut i = 0;
    while i < slice.len() {
        let t = slice[i];
        if matches!(
            t,
            "-e" | "-f" | "-d" | "-r" | "-w" | "-x" | "-s" | "-L" | "-h"
        ) {
            let Some(&p) = slice.get(i + 1) else {
                return false;
            };
            if !ctx.is_safe_path(p) {
                return false;
            }
            i += 2;
            continue;
        }
        if matches!(t, "-z" | "-n") {
            if slice.get(i + 1).is_none() {
                return false;
            }
            i += 2;
            continue;
        }
        if matches!(
            t,
            "!" | "-a" | "-o" | "=" | "!=" | "-eq" | "-ne" | "-lt" | "-le" | "-gt" | "-ge"
        ) {
            i += 1;
            continue;
        }
        if t.starts_with('-') {
            return false;
        }
        i += 1;
    }
    true
}
