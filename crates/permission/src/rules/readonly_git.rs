//! Strict positive flag allowlists for read-only `git` and `cargo` L0 direct-`argv` commands.

use super::shell::{is_ascii_digits, is_color_value, short_cluster_allowed, ReadOnlyCtx};

/// Strictly verify read-only `cargo` invocations with positive flag allowlists.
pub(super) fn is_readonly_cargo(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    let mut idx = 0usize;
    while idx < args.len() {
        let tok = args[idx];
        let valid_toolchain = tok.strip_prefix('+').is_some_and(|tc| {
            !tc.is_empty()
                && tc
                    .chars()
                    .all(|c| c.is_ascii_alphanumeric() || matches!(c, '-' | '_' | '.'))
        });
        if valid_toolchain
            || matches!(
                tok,
                "--locked" | "--offline" | "--frozen" | "-q" | "--quiet" | "-v" | "-vv"
            )
            || tok.strip_prefix("--color=").is_some_and(is_color_value)
        {
            idx += 1;
            continue;
        }
        break;
    }
    let Some(&sub) = args.get(idx) else {
        return false;
    };
    let sub_args = &args[idx + 1..];
    match sub {
        "--version" | "-V" | "version" => sub_args.is_empty(),
        "fmt" => {
            if !sub_args.contains(&"--check") {
                return false;
            }
            check_cargo_flags(
                sub_args,
                ctx,
                &["--all", "--check", "--", "-q", "--quiet", "-v", "--verbose"],
                &["-p", "--package", "--message-format", "--edition"],
                &[],
                false,
            )
        }
        "metadata" => check_cargo_flags(
            sub_args,
            ctx,
            &[
                "--no-deps",
                "--all-features",
                "--no-default-features",
                "--locked",
                "--offline",
                "--frozen",
                "-q",
                "--quiet",
            ],
            &["--filter-platform", "--features", "-F"],
            &["--format-version"],
            false,
        ),
        "tree" => check_cargo_flags(
            sub_args,
            ctx,
            &[
                "--workspace",
                "--all-features",
                "--no-default-features",
                "--duplicates",
                "-d",
                "--no-dedupe",
                "--locked",
                "--offline",
                "--frozen",
                "-q",
                "--quiet",
                "--invert",
            ],
            &[
                "-e",
                "--edges",
                "-i",
                "--invert",
                "-p",
                "--package",
                "-F",
                "--features",
                "--target",
                "--prefix",
                "--charset",
                "-f",
                "--format",
            ],
            &["--depth"],
            false,
        ),
        "pkgid" | "locate-project" | "read-manifest" => check_cargo_flags(
            sub_args,
            ctx,
            &[
                "--workspace",
                "--locked",
                "--offline",
                "--frozen",
                "-q",
                "--quiet",
            ],
            &["-p", "--package", "--message-format"],
            &[],
            sub == "pkgid",
        ),
        _ => false,
    }
}

fn check_cargo_flags(
    args: &[&str],
    ctx: &ReadOnlyCtx<'_>,
    bool_flags: &[&str],
    val_flags: &[&str],
    num_flags: &[&str],
    allow_one_positional: bool,
) -> bool {
    let mut i = 0;
    let mut positional = 0usize;
    while i < args.len() {
        let t = args[i];
        if bool_flags.contains(&t) || t.strip_prefix("--color=").is_some_and(is_color_value) {
            i += 1;
            continue;
        }
        if let Some(mp) = t.strip_prefix("--manifest-path=") {
            if !ctx.is_safe_path(mp) {
                return false;
            }
            i += 1;
            continue;
        }
        if t == "--manifest-path" && args.get(i + 1).is_some_and(|p| ctx.is_safe_path(p)) {
            i += 2;
            continue;
        }
        if t == "--color" && args.get(i + 1).is_some_and(|v| is_color_value(v)) {
            i += 2;
            continue;
        }
        if num_flags.contains(&t) && args.get(i + 1).is_some_and(|v| is_ascii_digits(v)) {
            i += 2;
            continue;
        }
        if val_flags.contains(&t) && args.get(i + 1).is_some() {
            i += 2;
            continue;
        }
        if let Some((flag, val)) = t.split_once('=') {
            if num_flags.contains(&flag) && is_ascii_digits(val) {
                i += 1;
                continue;
            }
            if val_flags.contains(&flag) {
                i += 1;
                continue;
            }
            return false;
        }
        if !t.starts_with('-') && allow_one_positional && positional == 0 {
            positional += 1;
            i += 1;
            continue;
        }
        return false;
    }
    true
}

/// Strictly verify read-only `git` invocations with positive flag allowlists.
pub(super) fn is_readonly_git(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    // Only `--no-pager` and `-P` are allowed as global git flags (explicitly rejects `--paginate`,
    // `-p`, `-c`, `-C`, `--config`, `--git-dir`, `--work-tree`, `--exec-path`, etc.).
    let mut idx = 0usize;
    while idx < args.len() {
        let tok = args[idx];
        if matches!(tok, "--no-pager" | "-P") {
            idx += 1;
            continue;
        }
        if tok.starts_with('-') && tok != "--version" {
            return false;
        }
        break;
    }
    let Some(&sub) = args.get(idx) else {
        return false;
    };
    let sub_args = &args[idx + 1..];
    match sub {
        "--version" | "version" => sub_args.is_empty(),
        "status" => is_readonly_git_status(sub_args, ctx),
        "diff" => is_readonly_git_diff(sub_args, ctx),
        "log" => is_readonly_git_log(sub_args, ctx),
        "show" => is_readonly_git_show(sub_args, ctx),
        "rev-parse" => is_readonly_git_rev_parse(sub_args, ctx),
        "ls-files" => is_readonly_git_ls_files(sub_args, ctx),
        "ls-tree" => is_readonly_git_ls_tree(sub_args, ctx),
        "describe" => is_readonly_git_describe(sub_args, ctx),
        "blame" => is_readonly_git_blame(sub_args, ctx),
        "shortlog" => is_readonly_git_shortlog(sub_args, ctx),
        "grep" => is_readonly_git_grep(sub_args, ctx),
        "branch" => is_readonly_git_branch(sub_args),
        "tag" => {
            sub_args.is_empty()
                || sub_args
                    .iter()
                    .all(|a| matches!(*a, "-l" | "--list" | "-n"))
        }
        "remote" => {
            sub_args.is_empty() || sub_args.iter().all(|a| matches!(*a, "-v" | "--verbose"))
        }
        _ => false,
    }
}

fn is_readonly_git_status(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    const BOOL_FLAGS: &[&str] = &[
        "-s",
        "--short",
        "-b",
        "--branch",
        "-v",
        "--verbose",
        "--porcelain",
        "--porcelain=v1",
        "--porcelain=v2",
        "-z",
        "--long",
        "--no-renames",
        "--ahead-behind",
        "--no-ahead-behind",
        "--show-stash",
        "-uno",
        "-unormal",
        "-uall",
        "--untracked-files=no",
        "--untracked-files=normal",
        "--untracked-files=all",
        "--ignored=no",
        "--ignored=traditional",
        "--ignored=matching",
        "--no-column",
        "--ignore-submodules=none",
        "--ignore-submodules=untracked",
        "--ignore-submodules=dirty",
        "--ignore-submodules=all",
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
            if BOOL_FLAGS.contains(&t) {
                i += 1;
                continue;
            }
            if t == "--untracked-files"
                && args
                    .get(i + 1)
                    .is_some_and(|v| matches!(*v, "no" | "normal" | "all"))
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

fn is_readonly_git_diff(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    const BOOL_FLAGS: &[&str] = &[
        "--stat",
        "--numstat",
        "--shortstat",
        "--summary",
        "--name-only",
        "--name-status",
        "--cached",
        "--staged",
        "--no-ext-diff",
        "--no-textconv",
        "--check",
        "--raw",
        "--patch",
        "-p",
        "-u",
        "-w",
        "--ignore-all-space",
        "-b",
        "--ignore-space-change",
        "--ignore-space-at-eol",
        "--ignore-blank-lines",
        "--no-color",
        "--compact-summary",
        "--dirstat",
        "--histogram",
        "--patience",
        "--minimal",
        "-M",
        "--find-renames",
        "-C",
        "--find-copies",
        "--word-diff",
        "--quiet",
        "--exit-code",
        "-R",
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
            if BOOL_FLAGS.contains(&t)
                || t.strip_prefix("-U").is_some_and(is_ascii_digits)
                || t.strip_prefix("--unified=").is_some_and(is_ascii_digits)
                || t.strip_prefix("--color=").is_some_and(is_color_value)
                || t.starts_with("--diff-filter=")
                || t.strip_prefix("--abbrev=").is_some_and(is_ascii_digits)
            {
                i += 1;
                continue;
            }
            if matches!(t, "-U" | "--unified")
                && args.get(i + 1).is_some_and(|v| is_ascii_digits(v))
            {
                i += 2;
                continue;
            }
            if t == "--color" && args.get(i + 1).is_some_and(|v| is_color_value(v)) {
                i += 2;
                continue;
            }
            if matches!(t, "--diff-filter" | "-S" | "-G") && args.get(i + 1).is_some() {
                i += 2;
                continue;
            }
            return false;
        }
        if !ctx.is_safe_git_arg(t) {
            return false;
        }
        i += 1;
    }
    true
}

fn is_readonly_git_log(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    const BOOL_FLAGS: &[&str] = &[
        "--oneline",
        "--stat",
        "--numstat",
        "--shortstat",
        "--name-only",
        "--name-status",
        "--graph",
        "--decorate",
        "--no-decorate",
        "--all",
        "--branches",
        "--tags",
        "--remotes",
        "--first-parent",
        "--merges",
        "--no-merges",
        "--reverse",
        "--patch",
        "-p",
        "--no-patch",
        "-s",
        "--abbrev-commit",
        "--no-abbrev-commit",
        "--follow",
        "--parents",
        "--left-right",
        "--cherry-pick",
        "--cherry-mark",
        "--topo-order",
        "--date-order",
        "--author-date-order",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "-w",
        "-b",
        "--source",
        "--full-history",
        "--simplify-by-decoration",
    ];
    const VAL_FLAGS: &[&str] = &[
        "--format",
        "--pretty",
        "--date",
        "--author",
        "--committer",
        "--grep",
        "--since",
        "--after",
        "--until",
        "--before",
        "-S",
        "-G",
        "--diff-filter",
        "--decorate",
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
            if BOOL_FLAGS.contains(&t)
                || t.strip_prefix('-').is_some_and(is_ascii_digits)
                || t.strip_prefix("-n").is_some_and(is_ascii_digits)
                || t.strip_prefix("--max-count=").is_some_and(is_ascii_digits)
                || t.strip_prefix("--skip=").is_some_and(is_ascii_digits)
                || t.strip_prefix("--color=").is_some_and(is_color_value)
            {
                i += 1;
                continue;
            }
            if matches!(t, "-n" | "--max-count" | "--skip")
                && args.get(i + 1).is_some_and(|v| is_ascii_digits(v))
            {
                i += 2;
                continue;
            }
            if t == "--color" && args.get(i + 1).is_some_and(|v| is_color_value(v)) {
                i += 2;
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
        if !ctx.is_safe_git_arg(t) {
            return false;
        }
        i += 1;
    }
    true
}

fn is_readonly_git_show(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    const BOOL_FLAGS: &[&str] = &[
        "--stat",
        "--numstat",
        "--shortstat",
        "--name-only",
        "--name-status",
        "--oneline",
        "--no-patch",
        "-s",
        "--patch",
        "-p",
        "--quiet",
        "-q",
        "--no-color",
        "--no-ext-diff",
        "--no-textconv",
        "--abbrev-commit",
        "-w",
        "-b",
        "--raw",
    ];
    const VAL_FLAGS: &[&str] = &["--format", "--pretty", "--date"];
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
            if BOOL_FLAGS.contains(&t)
                || t.strip_prefix("-U").is_some_and(is_ascii_digits)
                || t.strip_prefix("--unified=").is_some_and(is_ascii_digits)
                || t.strip_prefix("--color=").is_some_and(is_color_value)
            {
                i += 1;
                continue;
            }
            if matches!(t, "-U" | "--unified")
                && args.get(i + 1).is_some_and(|v| is_ascii_digits(v))
            {
                i += 2;
                continue;
            }
            if t == "--color" && args.get(i + 1).is_some_and(|v| is_color_value(v)) {
                i += 2;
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
        if !ctx.is_safe_git_arg(t) {
            return false;
        }
        i += 1;
    }
    true
}

fn is_readonly_git_rev_parse(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    const BOOL_FLAGS: &[&str] = &[
        "--short",
        "--verify",
        "--abbrev-ref",
        "--show-toplevel",
        "--show-prefix",
        "--show-cdup",
        "--is-inside-work-tree",
        "--is-inside-git-dir",
        "--is-bare-repository",
        "--symbolic",
        "--symbolic-full-name",
        "--quiet",
        "-q",
        "--branches",
        "--tags",
        "--remotes",
        "--all",
        "--abbrev-ref=strict",
        "--abbrev-ref=loose",
    ];
    for &t in args {
        if t.starts_with('-') {
            if BOOL_FLAGS.contains(&t) || t.strip_prefix("--short=").is_some_and(is_ascii_digits) {
                continue;
            }
            return false;
        }
        if !ctx.is_safe_git_arg(t) {
            return false;
        }
    }
    true
}

fn is_readonly_git_ls_files(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    const SHORT: &[char] = &['c', 'd', 'm', 'o', 'i', 's', 'u', 'k', 'z'];
    const BOOL_FLAGS: &[&str] = &[
        "--cached",
        "--deleted",
        "--modified",
        "--others",
        "--ignored",
        "--stage",
        "--unmerged",
        "--killed",
        "--full-name",
        "--exclude-standard",
        "--error-unmatch",
        "--directory",
        "--no-empty-directory",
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
            if short_cluster_allowed(t, SHORT)
                || BOOL_FLAGS.contains(&t)
                || t.starts_with("--exclude=")
            {
                i += 1;
                continue;
            }
            if matches!(t, "-x" | "--exclude") && args.get(i + 1).is_some() {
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

fn is_readonly_git_ls_tree(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    const SHORT: &[char] = &['d', 'r', 't', 'l', 'z'];
    const BOOL_FLAGS: &[&str] = &[
        "--long",
        "--name-only",
        "--name-status",
        "--full-name",
        "--full-tree",
        "--object-only",
        "--abbrev",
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
            if short_cluster_allowed(t, SHORT)
                || BOOL_FLAGS.contains(&t)
                || t.strip_prefix("--abbrev=").is_some_and(is_ascii_digits)
                || t.starts_with("--format=")
            {
                i += 1;
                continue;
            }
            if t == "--format" && args.get(i + 1).is_some() {
                i += 2;
                continue;
            }
            return false;
        }
        if !ctx.is_safe_git_arg(t) {
            return false;
        }
        i += 1;
    }
    true
}

fn is_readonly_git_describe(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    const BOOL_FLAGS: &[&str] = &[
        "--tags",
        "--all",
        "--long",
        "--always",
        "--dirty",
        "--broken",
        "--exact-match",
        "--contains",
        "--first-parent",
    ];
    let mut i = 0;
    while i < args.len() {
        let t = args[i];
        if t.starts_with('-') {
            if BOOL_FLAGS.contains(&t)
                || t.strip_prefix("--abbrev=").is_some_and(is_ascii_digits)
                || t.strip_prefix("--candidates=").is_some_and(is_ascii_digits)
                || t.starts_with("--match=")
                || t.starts_with("--exclude=")
            {
                i += 1;
                continue;
            }
            if matches!(t, "--abbrev" | "--candidates")
                && args.get(i + 1).is_some_and(|v| is_ascii_digits(v))
            {
                i += 2;
                continue;
            }
            if matches!(t, "--match" | "--exclude") && args.get(i + 1).is_some() {
                i += 2;
                continue;
            }
            return false;
        }
        if !ctx.is_safe_git_arg(t) {
            return false;
        }
        i += 1;
    }
    true
}

fn is_readonly_git_blame(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    // Explicitly omits `--contents` (reads arbitrary external files).
    const SHORT: &[char] = &['l', 't', 'f', 'n', 'e', 's', 'w', 'M', 'C'];
    const BOOL_FLAGS: &[&str] = &[
        "--show-name",
        "--show-number",
        "--show-email",
        "--porcelain",
        "--line-porcelain",
        "--incremental",
        "--root",
        "--show-stats",
        "--first-parent",
        "--color-lines",
        "--color-by-age",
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
            if short_cluster_allowed(t, SHORT)
                || BOOL_FLAGS.contains(&t)
                || t.starts_with("--date=")
                || t.strip_prefix("--abbrev=").is_some_and(is_ascii_digits)
            {
                i += 1;
                continue;
            }
            if matches!(t, "-L" | "--date") && args.get(i + 1).is_some() {
                i += 2;
                continue;
            }
            return false;
        }
        if !ctx.is_safe_git_arg(t) {
            return false;
        }
        i += 1;
    }
    true
}

fn is_readonly_git_shortlog(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    const SHORT: &[char] = &['n', 's', 'e', 'c'];
    const BOOL_FLAGS: &[&str] = &[
        "--numbered",
        "--summary",
        "--email",
        "--committer",
        "--all",
        "--no-merges",
    ];
    const VAL_FLAGS: &[&str] = &["--since", "--until", "--format", "--group"];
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
            if short_cluster_allowed(t, SHORT) || BOOL_FLAGS.contains(&t) {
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
        if !ctx.is_safe_git_arg(t) {
            return false;
        }
        i += 1;
    }
    true
}

fn is_readonly_git_grep(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    // Strictly positive allowlist: omits `-O`, `--open-files-in-pager`, `-f`, `--file`,
    // `--untracked`, `--no-index`, `--exclude-standard`, `--recurse-submodules`.
    const SHORT: &[char] = &[
        'i', 'n', 'c', 'l', 'L', 'w', 'v', 'F', 'E', 'G', 'P', 'h', 'H', 'I', 'o', 'q', 'p', 'W',
    ];
    const BOOL_FLAGS: &[&str] = &[
        "--ignore-case",
        "--line-number",
        "--count",
        "--files-with-matches",
        "--name-only",
        "--files-without-match",
        "--word-regexp",
        "--invert-match",
        "--fixed-strings",
        "--extended-regexp",
        "--basic-regexp",
        "--perl-regexp",
        "--only-matching",
        "--quiet",
        "--show-function",
        "--function-context",
        "--cached",
        "--heading",
        "--break",
        "--column",
        "--no-color",
        "--all-match",
        "--and",
        "--or",
        "--not",
    ];
    const NUM_FLAGS: &[&str] = &[
        "-C",
        "-A",
        "-B",
        "-m",
        "--context",
        "--after-context",
        "--before-context",
        "--max-depth",
        "--max-count",
    ];
    let mut saw_pattern = false;
    let mut end_flags = false;
    let mut i = 0;
    while i < args.len() {
        let t = args[i];
        if !end_flags && t == "--" {
            end_flags = true;
            i += 1;
            continue;
        }
        if !end_flags && t.starts_with('-') {
            if t == "-e" && args.get(i + 1).is_some() {
                saw_pattern = true;
                i += 2;
                continue;
            }
            if short_cluster_allowed(t, SHORT)
                || BOOL_FLAGS.contains(&t)
                || t.strip_prefix("--color=").is_some_and(is_color_value)
            {
                i += 1;
                continue;
            }
            if NUM_FLAGS.contains(&t) && args.get(i + 1).is_some_and(|v| is_ascii_digits(v)) {
                i += 2;
                continue;
            }
            if let Some((flag, val)) = t.split_once('=') {
                if NUM_FLAGS.contains(&flag) && is_ascii_digits(val) {
                    i += 1;
                    continue;
                }
            }
            if t == "--color" && args.get(i + 1).is_some_and(|v| is_color_value(v)) {
                i += 2;
                continue;
            }
            return false;
        }
        if !saw_pattern && !end_flags {
            saw_pattern = true;
            i += 1;
            continue;
        }
        if !ctx.is_safe_git_arg(t) {
            return false;
        }
        i += 1;
    }
    true
}

fn is_readonly_git_branch(args: &[&str]) -> bool {
    const BOOL_FLAGS: &[&str] = &[
        "-a",
        "--all",
        "-r",
        "--remotes",
        "-v",
        "-vv",
        "--verbose",
        "-l",
        "--list",
        "--show-current",
        "--no-color",
        "--merged",
        "--no-merged",
    ];
    for &t in args {
        if BOOL_FLAGS.contains(&t)
            || t.strip_prefix("--color=").is_some_and(is_color_value)
            || t.starts_with("--sort=")
            || t.starts_with("--format=")
        {
            continue;
        }
        return false;
    }
    true
}
