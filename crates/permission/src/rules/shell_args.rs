//! Command-specific argument roles. The caller owns path normalization, cwd and symlink policy.

pub(super) fn audit_command_sensitive_args<F>(
    stem: &str,
    args: &[&str],
    allow_cmd_single_quote_unwrap: bool,
    audit: &mut F,
) -> Option<(String, String)>
where
    F: FnMut(&str) -> Option<(String, String)>,
{
    if stem == "git" {
        let mut sub_idx = 0usize;
        while sub_idx < args.len() && args[sub_idx].starts_with('-') {
            if matches!(
                args[sub_idx],
                "-C" | "-c"
                    | "--config"
                    | "--config-env"
                    | "--exec-path"
                    | "--git-dir"
                    | "--work-tree"
            ) {
                if let Some(&val) = args.get(sub_idx + 1) {
                    if let Some(hit) = audit(val) {
                        return Some(hit);
                    }
                }
                sub_idx += 2;
            } else {
                if let Some(hit) = audit(args[sub_idx]) {
                    return Some(hit);
                }
                sub_idx += 1;
            }
        }
        let is_commit = args.get(sub_idx).is_some_and(|s| *s == "commit");
        let mut i = sub_idx;
        while i < args.len() {
            let tok = args[i];
            if is_commit && matches!(tok, "-m" | "--message") {
                i += 2;
                continue;
            }
            if is_commit && tok.starts_with("--message=") {
                i += 1;
                continue;
            }
            if let Some(hit) = audit(tok) {
                return Some(hit);
            }
            i += 1;
        }
        return None;
    }
    match stem {
        "grep" | "egrep" | "fgrep" | "rg" => {
            audit_search(args, stem == "rg", allow_cmd_single_quote_unwrap, audit)
        }
        "findstr" => audit_findstr(args, audit),
        "find" => audit_find(args, audit),
        "curl" => args.iter().enumerate().find_map(|(i, &tok)| {
            audit(tok).or_else(|| audit(curl_file_operand(tok, args.get(i + 1).copied())?))
        }),
        _ => args.iter().copied().find_map(audit),
    }
}

// A separate form value is also visited as a normal argument on the next iteration.
fn curl_file_operand<'a>(tok: &'a str, next: Option<&'a str>) -> Option<&'a str> {
    let form = if tok == "--form" {
        next?
    } else if let Some(value) = tok.strip_prefix("--form=") {
        value
    } else {
        let flags = tok.strip_prefix('-')?;
        let (i, flag) = flags
            .char_indices()
            .take_while(|(_, ch)| ch.is_ascii_alphanumeric())
            .find(|(_, ch)| "FdHwbKTEcD".contains(*ch))?;
        let rest = &flags[i + 1..];
        if flag != 'F' {
            return (!rest.is_empty()).then(|| rest.strip_prefix('@').unwrap_or(rest));
        }
        if rest.is_empty() {
            next?
        } else {
            rest
        }
    };
    let (_, value) = form.split_once('=')?;
    let file = value.strip_prefix(['@', '<'])?;
    file.split(';').next()
}

#[derive(Clone, Copy)]
enum SearchValue {
    Pattern,
    PatternFile,
    Exclusion,
    Glob,
    Other,
}

fn search_long_flag(flag: &str, rg: bool) -> Option<SearchValue> {
    match flag {
        "--regexp" => Some(SearchValue::Pattern),
        "--file" => Some(SearchValue::PatternFile),
        "--glob" | "--iglob" if rg => Some(SearchValue::Glob),
        "--exclude" | "--exclude-dir" if !rg => Some(SearchValue::Exclusion),
        "--max-count" | "--after-context" | "--before-context" | "--context" | "--color" => {
            Some(SearchValue::Other)
        }
        "--exclude-from" | "--devices" | "--directories" | "--label" | "--binary-files"
        | "--colour"
            if !rg =>
        {
            Some(SearchValue::Other)
        }
        "--ignore-file"
        | "--pre"
        | "--pre-glob"
        | "--path-separator"
        | "--type"
        | "--type-not"
        | "--type-add"
        | "--type-clear"
        | "--max-depth"
        | "--threads"
        | "--max-columns"
        | "--replace"
        | "--encoding"
        | "--colors"
        | "--sort"
        | "--sortr"
        | "--context-separator"
        | "--field-context-separator"
        | "--field-match-separator"
            if rg =>
        {
            Some(SearchValue::Other)
        }
        _ => None,
    }
}

fn search_short_flag(ch: char, rg: bool) -> Option<SearchValue> {
    match ch {
        'e' => Some(SearchValue::Pattern),
        'f' => Some(SearchValue::PatternFile),
        'g' if rg => Some(SearchValue::Glob),
        'm' | 'A' | 'B' | 'C' | 'd' => Some(SearchValue::Other),
        'D' if !rg => Some(SearchValue::Other),
        't' | 'T' | 'j' | 'M' | 'r' | 'E' if rg => Some(SearchValue::Other),
        _ => None,
    }
}

fn is_negated_glob(val: &str, allow_cmd_single_quote_unwrap: bool) -> bool {
    let unwrapped = if allow_cmd_single_quote_unwrap {
        val.strip_prefix('\'')
            .and_then(|s| s.strip_suffix('\''))
            .unwrap_or(val)
    } else {
        val
    };
    unwrapped.starts_with('!')
}

fn audit_search(
    args: &[&str],
    rg: bool,
    allow_cmd_single_quote_unwrap: bool,
    audit: &mut impl FnMut(&str) -> Option<(String, String)>,
) -> Option<(String, String)> {
    // An explicit pattern or --files can follow the first positional argument.
    // Keep that operand until we know whether it is a pattern or an input path.
    let mut implicit_pattern = None;
    let mut saw_pattern = false;
    let mut end_of_flags = false;
    let mut args = args.iter().copied();
    while let Some(tok) = args.next() {
        if !end_of_flags && tok == "--" {
            end_of_flags = true;
            continue;
        }
        if !end_of_flags && rg && matches!(tok, "--files" | "--type-list") {
            saw_pattern = true;
            continue;
        }
        let kind_and_value = if end_of_flags || !tok.starts_with('-') || tok == "-" {
            if !saw_pattern && implicit_pattern.is_none() {
                implicit_pattern = Some(tok);
                continue;
            }
            None
        } else if tok.starts_with("--") {
            let (name, attached) = tok
                .split_once('=')
                .map_or((tok, None), |(name, val)| (name, Some(val)));
            search_long_flag(name, rg).map(|kind| (kind, attached))
        } else {
            tok.char_indices().skip(1).find_map(|(i, ch)| {
                let kind = search_short_flag(ch, rg)?;
                let rest = &tok[i + ch.len_utf8()..];
                Some((kind, (!rest.is_empty()).then_some(rest)))
            })
        };
        let Some((kind, value)) = kind_and_value else {
            if let Some(deny) = audit(tok) {
                return Some(deny);
            }
            continue;
        };
        let Some(value) = value.or_else(|| args.next()) else {
            break;
        };
        match kind {
            SearchValue::Pattern => {
                saw_pattern = true;
                continue;
            }
            SearchValue::PatternFile => saw_pattern = true,
            SearchValue::Exclusion => continue,
            SearchValue::Glob if is_negated_glob(value, allow_cmd_single_quote_unwrap) => continue,
            _ => {}
        }
        // In a short glob, '=' is part of the value. Only a real leading '!' negates it.
        // Still check the path behind an ambiguous '=!' prefix conservatively.
        if let Some(deny) = audit(value).or_else(|| {
            let operand = value.strip_prefix('=')?;
            let path = match kind {
                SearchValue::Glob => operand.strip_prefix('!').unwrap_or(operand),
                _ => operand,
            };
            audit(path)
        }) {
            return Some(deny);
        }
    }
    if saw_pattern {
        implicit_pattern.and_then(audit)
    } else {
        None
    }
}

fn audit_findstr(
    args: &[&str],
    audit: &mut impl FnMut(&str) -> Option<(String, String)>,
) -> Option<(String, String)> {
    let mut saw_pattern = false;
    for &tok in args {
        if let Some((flag, value)) = tok.split_once(':') {
            if flag.eq_ignore_ascii_case("/C") {
                saw_pattern = true;
                continue;
            }
            if flag.eq_ignore_ascii_case("/G") {
                saw_pattern = true;
                if let Some(deny) = audit(value) {
                    return Some(deny);
                }
                continue;
            }
        }
        if !saw_pattern && !tok.starts_with('/') {
            saw_pattern = true;
        } else if let Some(deny) = audit(tok) {
            return Some(deny);
        }
    }
    None
}

fn is_find_exclusion(tok: &str) -> bool {
    matches!(
        tok,
        "-path" | "-ipath" | "-wholename" | "-iwholename" | "-name" | "-iname"
    )
}

// Both passes must agree on predicate boundaries. In particular, literal operands
// such as "-o", "!" or "-not" never change the surrounding expression.
fn find_term_len(args: &[&str]) -> usize {
    let len = match args[0] {
        "-exec" | "-execdir" | "-ok" | "-okdir" => (1..args.len())
            .find(|&pos| {
                args[pos] == ";" || (pos >= 2 && args[pos - 1] == "{}" && args[pos] == "+")
            })
            .map_or(args.len(), |end| end + 1),
        "-fprintf" => 3,
        pred if is_find_exclusion(pred) => 2,
        "-regex" | "-iregex" | "-type" | "-xtype" | "-maxdepth" | "-mindepth" | "-perm"
        | "-user" | "-group" | "-uid" | "-gid" | "-size" | "-mtime" | "-mmin" | "-ctime"
        | "-cmin" | "-atime" | "-amin" | "-newer" | "-anewer" | "-cnewer" | "-printf"
        | "-fprint" | "-fprint0" | "-fls" | "-inum" | "-links" | "-lname" | "-ilname"
        | "-fstype" | "-samefile" | "-regextype" | "-context" | "-files0-from" => 2,
        pred if pred.starts_with("-newer") && pred.len() == 8 => 2,
        _ => 1,
    };
    len.min(args.len())
}

fn audit_find(
    args: &[&str],
    audit: &mut impl FnMut(&str) -> Option<(String, String)>,
) -> Option<(String, String)> {
    let mut paren_depth = 0usize;
    let mut has_top_level_or = false;
    let mut i = 0;
    while i < args.len() {
        match args[i] {
            "(" => paren_depth += 1,
            ")" if paren_depth > 0 => paren_depth -= 1,
            ")" | "-depth" | "-d" | "-exec" | "-execdir" | "-ok" | "-okdir" => {
                return args.iter().copied().find_map(audit);
            }
            "-o" | "-or" if paren_depth == 0 => has_top_level_or = true,
            _ => {}
        }
        i += find_term_len(&args[i..]);
    }
    if paren_depth != 0 {
        return args.iter().copied().find_map(audit);
    }

    let mut in_leading_prune_zone = true;
    let mut start_paths = true;
    let mut negation_count = 0;
    let mut i = 0;
    while i < args.len() {
        let tok = args[i];
        if start_paths
            && (matches!(tok, "-H" | "-L" | "-P")
                || (!tok.starts_with('-') && !matches!(tok, "!" | "(" | ")")))
        {
            if let Some(deny) = audit(tok) {
                return Some(deny);
            }
            i += 1;
            continue;
        }
        start_paths = false;
        if paren_depth == 0 && is_find_exclusion(tok) && args.get(i + 1).is_some() {
            if !has_top_level_or && negation_count == 1 {
                negation_count = 0;
                i += 2;
                continue;
            }
            if in_leading_prune_zone
                && negation_count == 0
                && args.get(i + 2) == Some(&"-prune")
                && matches!(args.get(i + 3), Some(&"-o" | &"-or"))
            {
                i += 4;
                continue;
            }
        }
        if !matches!(tok, "-maxdepth" | "-mindepth") {
            in_leading_prune_zone = false;
        }
        match tok {
            "!" | "-not" if paren_depth == 0 => negation_count += 1,
            _ => negation_count = 0,
        }
        match tok {
            "(" => paren_depth += 1,
            ")" => paren_depth -= 1,
            _ => {}
        }
        let end = i + find_term_len(&args[i..]);
        if let Some(deny) = args[i..end].iter().copied().find_map(&mut *audit) {
            return Some(deny);
        }
        i = end;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::find_term_len;

    #[test]
    fn find_actions_only_end_at_a_semicolon_or_braces_followed_by_plus() {
        for action in ["-exec", "-execdir", "-ok", "-okdir"] {
            assert_eq!(
                find_term_len(&[action, "cat", "+", ".env", ";", "-print"]),
                5
            );
            assert_eq!(find_term_len(&[action, "cat", "+", "{}", "+", "-print"]), 5);
            assert_eq!(find_term_len(&[action, "+", "file"]), 3);
        }
    }
}
