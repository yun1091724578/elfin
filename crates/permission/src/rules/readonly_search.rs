//! Strict positive flag allowlists for read-only search and text-processing L0 direct-`argv`
//! commands (`sort`, `uniq`, `cut`, `tr`, `rg`, `grep`, `findstr`, `find`).

use super::shell::{is_ascii_digits, is_color_value, short_cluster_allowed, ReadOnlyCtx};

pub(super) fn is_readonly_sort(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    // Explicitly omits `-o` (so `-o` AND clustered `-ro` fail!), `--output`, `--files0-from`,
    // `--compress-program`, `-T`/`--temporary-directory`.
    const SHORT: &[char] = &[
        'r', 'n', 'u', 'f', 'b', 'd', 'g', 'h', 'i', 'M', 'R', 'V', 'c', 'C', 's', 'z',
    ];
    const LONG: &[&str] = &[
        "--reverse",
        "--numeric-sort",
        "--unique",
        "--ignore-case",
        "--ignore-leading-blanks",
        "--dictionary-order",
        "--general-numeric-sort",
        "--human-numeric-sort",
        "--ignore-nonprinting",
        "--month-sort",
        "--random-sort",
        "--version-sort",
        "--check",
        "--stable",
        "--zero-terminated",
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
                || LONG.contains(&t)
                || t.starts_with("--key=")
                || t.starts_with("--field-separator=")
            {
                i += 1;
                continue;
            }
            if matches!(t, "-k" | "--key" | "-t" | "--field-separator") && args.get(i + 1).is_some()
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

pub(super) fn is_readonly_uniq(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    const SHORT: &[char] = &['c', 'd', 'D', 'i', 'u', 'z'];
    const LONG: &[&str] = &[
        "--count",
        "--repeated",
        "--all-repeated",
        "--ignore-case",
        "--unique",
        "--zero-terminated",
    ];
    const NUM_FLAGS: &[&str] = &[
        "-f",
        "-s",
        "-w",
        "--skip-fields",
        "--skip-chars",
        "--check-chars",
    ];
    let mut i = 0;
    let mut end_flags = false;
    let mut positional = 0usize;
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
            return false;
        }
        if !ctx.is_safe_path(t) {
            return false;
        }
        positional += 1;
        if positional > 1 {
            return false;
        }
        i += 1;
    }
    true
}

pub(super) fn is_readonly_cut(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    const SHORT: &[char] = &['s', 'n', 'z'];
    const VAL_FLAGS: &[&str] = &[
        "-d",
        "-f",
        "-c",
        "-b",
        "--delimiter",
        "--fields",
        "--characters",
        "--bytes",
        "--output-delimiter",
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
                || matches!(t, "--only-delimited" | "--complement" | "--zero-terminated")
            {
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

pub(super) fn is_readonly_tr(args: &[&str]) -> bool {
    const SHORT: &[char] = &['c', 'C', 'd', 's', 't'];
    let mut end_flags = false;
    let mut positional = 0usize;
    for &t in args {
        if !end_flags && t == "--" {
            end_flags = true;
            continue;
        }
        if !end_flags && t.starts_with('-') {
            if short_cluster_allowed(t, SHORT)
                || matches!(
                    t,
                    "--complement" | "--delete" | "--squeeze-repeats" | "--truncate-set1"
                )
            {
                continue;
            }
            return false;
        }
        positional += 1;
        if positional > 2 {
            return false;
        }
    }
    true
}

pub(super) fn is_readonly_rg(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    // Custom non-dotfile hard-deny globs (e.g. `secrets.json`) would be searched recursively
    // by `rg` even without `--hidden`; escalate to approval when configured.
    if !ctx.extra_deny_paths.is_empty() {
        return false;
    }
    // Strictly positive allowlist: omits `.`, `u`, `L`, `f`, `--file`, `--follow`, `--hidden`,
    // `--unrestricted`, `--no-ignore`, `--pre`, `--pre-glob`, `--ignore-file`, etc.
    const SHORT: &[char] = &[
        'i', 's', 'S', 'F', 'w', 'x', 'v', 'c', 'l', 'n', 'N', 'H', 'I', 'o', 'q', 'U', 'p', 'a',
        '0', 'b',
    ];
    const BOOL_FLAGS: &[&str] = &[
        "--ignore-case",
        "--case-sensitive",
        "--smart-case",
        "--fixed-strings",
        "--word-regexp",
        "--line-regexp",
        "--invert-match",
        "--count",
        "--count-matches",
        "--files-with-matches",
        "--files-without-match",
        "--line-number",
        "--no-line-number",
        "--with-filename",
        "--no-filename",
        "--no-heading",
        "--heading",
        "--column",
        "--vimgrep",
        "--json",
        "--only-matching",
        "--quiet",
        "--multiline",
        "--multiline-dotall",
        "--stats",
        "--trim",
        "--passthru",
        "--pcre2",
        "--text",
        "--null",
        "--byte-offset",
        "--pretty",
    ];
    const NUM_FLAGS: &[&str] = &[
        "-C",
        "-A",
        "-B",
        "-m",
        "-j",
        "--context",
        "--after-context",
        "--before-context",
        "--max-count",
        "--max-depth",
        "--max-columns",
        "--threads",
    ];
    const VAL_FLAGS: &[&str] = &[
        "-g",
        "--glob",
        "--iglob",
        "-t",
        "--type",
        "-T",
        "--type-not",
        "--sort",
        "--sortr",
        "--max-filesize",
    ];
    let mut saw_pattern = false;
    let mut end_flags = false;
    let mut i = 0usize;
    while i < args.len() {
        let t = args[i];
        if !end_flags && t == "--" {
            end_flags = true;
            i += 1;
            continue;
        }
        if !end_flags && t.starts_with('-') {
            if t == "--files" || t == "--type-list" {
                saw_pattern = true;
                i += 1;
                continue;
            }
            if matches!(t, "-e" | "--regexp") && args.get(i + 1).is_some() {
                saw_pattern = true;
                i += 2;
                continue;
            }
            if t.starts_with("--regexp=") {
                saw_pattern = true;
                i += 1;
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
            if VAL_FLAGS.contains(&t) && args.get(i + 1).is_some() {
                i += 2;
                continue;
            }
            if t == "--color" && args.get(i + 1).is_some_and(|v| is_color_value(v)) {
                i += 2;
                continue;
            }
            if let Some((flag, val)) = t.split_once('=') {
                if (NUM_FLAGS.contains(&flag) && is_ascii_digits(val)) || VAL_FLAGS.contains(&flag)
                {
                    i += 1;
                    continue;
                }
            }
            return false;
        }
        if !saw_pattern {
            saw_pattern = true;
            i += 1;
            continue;
        }
        if !ctx.is_safe_path(t) {
            return false;
        }
        i += 1;
    }
    true
}

pub(super) fn is_readonly_grep(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    // Strictly positive allowlist: omits `-r`, `-R`, `--recursive`, `-f`, `--file`, `-d`.
    const SHORT: &[char] = &[
        'E', 'F', 'G', 'P', 'i', 'v', 'w', 'x', 'c', 'l', 'L', 'n', 'H', 'h', 'o', 'q', 's', 'b',
        'I', 'a', 'u', 'Z',
    ];
    const BOOL_FLAGS: &[&str] = &[
        "--extended-regexp",
        "--fixed-strings",
        "--basic-regexp",
        "--perl-regexp",
        "--ignore-case",
        "--invert-match",
        "--word-regexp",
        "--line-regexp",
        "--count",
        "--files-with-matches",
        "--files-without-match",
        "--line-number",
        "--with-filename",
        "--no-filename",
        "--only-matching",
        "--quiet",
        "--silent",
        "--no-messages",
        "--byte-offset",
        "--text",
        "--null",
    ];
    const NUM_FLAGS: &[&str] = &[
        "-C",
        "-A",
        "-B",
        "-m",
        "--context",
        "--after-context",
        "--before-context",
        "--max-count",
    ];
    let mut saw_pattern = false;
    let mut end_flags = false;
    let mut i = 0usize;
    while i < args.len() {
        let t = args[i];
        if !end_flags && t == "--" {
            end_flags = true;
            i += 1;
            continue;
        }
        if !end_flags && t.starts_with('-') {
            if matches!(t, "-e" | "--regexp") && args.get(i + 1).is_some() {
                saw_pattern = true;
                i += 2;
                continue;
            }
            if t.starts_with("--regexp=") {
                saw_pattern = true;
                i += 1;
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
            if t == "--color" && args.get(i + 1).is_some_and(|v| is_color_value(v)) {
                i += 2;
                continue;
            }
            if let Some((flag, val)) = t.split_once('=') {
                if NUM_FLAGS.contains(&flag) && is_ascii_digits(val) {
                    i += 1;
                    continue;
                }
            }
            return false;
        }
        if !saw_pattern {
            saw_pattern = true;
            i += 1;
            continue;
        }
        if !ctx.is_safe_path(t) {
            return false;
        }
        i += 1;
    }
    true
}

pub(super) fn is_readonly_findstr(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    let mut saw_pattern = false;
    for &t in args {
        if t.starts_with('/') || t.starts_with('-') {
            let lower = t.to_ascii_lowercase();
            if matches!(
                lower.as_str(),
                "/i" | "/n" | "/l" | "/r" | "/v" | "/x" | "/b" | "/e" | "/m" | "/p" | "/o"
            ) {
                continue;
            }
            if lower.starts_with("/c:") {
                saw_pattern = true;
                continue;
            }
            return false;
        }
        if !saw_pattern {
            saw_pattern = true;
            continue;
        }
        if !ctx.is_safe_path(t) {
            return false;
        }
    }
    true
}

pub(super) fn is_readonly_find(args: &[&str], ctx: &ReadOnlyCtx<'_>) -> bool {
    // Strictly positive allowlist: omits `-exec`, `-execdir`, `-ok`, `-okdir`, `-delete`,
    // `-fprint*`, `-fls`, `-L`, `-H`.
    const UNARY: &[&str] = &[
        "-print",
        "-print0",
        "-ls",
        "-depth",
        "-empty",
        "-not",
        "!",
        "-and",
        "-a",
        "-or",
        "-o",
        "(",
        ")",
        "-prune",
        "-readable",
        "-writable",
        "-executable",
        "-xdev",
        "-mount",
    ];
    const VAL_PREDS: &[&str] = &[
        "-name",
        "-iname",
        "-path",
        "-ipath",
        "-wholename",
        "-iwholename",
        "-regex",
        "-iregex",
        "-size",
        "-mtime",
        "-mmin",
        "-ctime",
        "-atime",
        "-perm",
    ];
    let mut i = 0usize;
    if args.get(i) == Some(&"-P") {
        i += 1;
    }
    while i < args.len() {
        let t = args[i];
        if t.starts_with('-') || matches!(t, "(" | ")" | "!") {
            break;
        }
        if !ctx.is_safe_path(t) {
            return false;
        }
        i += 1;
    }
    while i < args.len() {
        let t = args[i];
        if UNARY.contains(&t) {
            i += 1;
            continue;
        }
        if matches!(t, "-maxdepth" | "-mindepth")
            && args.get(i + 1).is_some_and(|v| is_ascii_digits(v))
        {
            i += 2;
            continue;
        }
        if t == "-type"
            && args
                .get(i + 1)
                .is_some_and(|v| matches!(*v, "f" | "d" | "l" | "b" | "c" | "p" | "s"))
        {
            i += 2;
            continue;
        }
        if t == "-newer" && args.get(i + 1).is_some_and(|v| ctx.is_safe_path(v)) {
            i += 2;
            continue;
        }
        if VAL_PREDS.contains(&t) && args.get(i + 1).is_some() {
            i += 2;
            continue;
        }
        return false;
    }
    true
}
