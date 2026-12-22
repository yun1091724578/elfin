//! Pure-Rust strict YAML frontmatter subset parser for Agent Skills (`SKILL.md`).
//!
//! Zero external YAML dependencies (preserving `Cargo.lock` minimalism like `elfin-web`).
//! Hardened against parser differentials and prompt/terminal spoofing:
//! - Opening `---` and closing `---`/`...` must start at column 0 (indented `---` inside block
//!   scalars never prematurely closes frontmatter);
//! - Normalizes `\r\n` and bare `\r` to `\n`, strips optional UTF-8 BOM;
//! - Rejects NUL, C0/C1 control characters (including ANSI ESC), Unicode bidi overrides, and
//!   invisible Unicode Tag characters (`U+E0000..=U+E007F`);
//! - Rejects duplicate top-level frontmatter keys (prevents human-vs-parser differentials);
//! - Single-pass YAML scalar/comment lexer supporting single/double quotes with trailing `#`
//!   comments, comment-only values, folded/literal blocks (`>`, `>-`, `|`, `|-`), flow lists
//!   `[a, b]`, zero- or positive-indent block sequences (`- item`), and flat `metadata:` maps.

use std::collections::{BTreeMap, HashSet};

pub const MAX_FRONTMATTER_BYTES: usize = 16 * 1024;
pub const MAX_SKILL_NAME_LEN: usize = 64;
pub const MAX_L1_DESCRIPTION_CHARS: usize = 256;
pub const MAX_SKILL_TAGS: usize = 16;

/// Parsed metadata and raw markdown body extracted from one `SKILL.md`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedSkillDoc {
    pub name: String,
    pub description: String,
    pub version: Option<String>,
    pub tags: Vec<String>,
    pub compatibility: Option<String>,
    pub metadata: BTreeMap<String, String>,
    pub has_allowed_tools: bool,
    pub warnings: Vec<String>,
    pub body: String,
}

/// Validate canonical skill name (`[a-z0-9][a-z0-9_-]{0,63}`).
pub fn is_valid_skill_name(name: &str) -> bool {
    if name.is_empty() || name.len() > MAX_SKILL_NAME_LEN {
        return false;
    }
    let bytes = name.as_bytes();
    if !(bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit()) {
        return false;
    }
    bytes
        .iter()
        .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || *b == b'-' || *b == b'_')
}

/// Returns `true` if `ch` is a forbidden control, terminal-escape, bidi-override, or invisible
/// Unicode tag character that can spoof CLI output or inject hidden prompt instructions.
pub fn is_forbidden_skill_char(ch: char) -> bool {
    let cp = ch as u32;
    if ch == '\0' {
        return true;
    }
    // Reject C0 controls except \n, \r, \t (includes ANSI ESC 0x1B) and DEL/C1 controls.
    if (cp < 0x20 && !matches!(ch, '\n' | '\r' | '\t')) || (0x7F..=0x9F).contains(&cp) {
        return true;
    }
    // Reject Unicode bidirectional override/isolate controls (Trojan Source) & invisible Tag block.
    matches!(
        cp,
        0x061C
            | 0x200E
            | 0x200F
            | 0x202A..=0x202E
            | 0x2066..=0x2069
            | 0xE0000..=0xE007F
    )
}

/// Reject forbidden control/bidi/invisible characters in any skill text (`SKILL.md` or L3).
pub fn reject_forbidden_skill_chars(text: &str, label: &str) -> Result<(), String> {
    if let Some(ch) = text.chars().find(|c| is_forbidden_skill_char(*c)) {
        return Err(format!(
            "{label} contains forbidden control or invisible Unicode character U+{:04X}",
            ch as u32
        ));
    }
    Ok(())
}

/// Truncate description cleanly for L1 catalog presentation (single-line, bounded chars).
pub fn normalize_l1_description(raw: &str) -> String {
    let collapsed: String = raw.split_whitespace().collect::<Vec<_>>().join(" ");
    let mut chars = collapsed.chars();
    let truncated: String = chars.by_ref().take(MAX_L1_DESCRIPTION_CHARS).collect();
    if chars.next().is_some() {
        format!("{truncated}...")
    } else {
        truncated
    }
}

/// Parse a `SKILL.md` document into validated frontmatter metadata + markdown body.
pub fn parse_skill_markdown(raw: &str) -> Result<ParsedSkillDoc, String> {
    reject_forbidden_skill_chars(raw, "SKILL.md")?;
    let content = raw.strip_prefix('\u{feff}').unwrap_or(raw);
    let normalized = content.replace("\r\n", "\n").replace('\r', "\n");

    let after_open = strip_opening_delimiter(&normalized)?;
    let (fm_block, body_raw) = split_frontmatter_end(after_open)?;
    if fm_block.len() > MAX_FRONTMATTER_BYTES {
        return Err(format!(
            "SKILL.md frontmatter exceeds maximum size ({MAX_FRONTMATTER_BYTES} bytes)"
        ));
    }

    let mut seen_keys: HashSet<String> = HashSet::new();
    let mut name: Option<String> = None;
    let mut description: Option<String> = None;
    let mut version: Option<String> = None;
    let mut compatibility: Option<String> = None;
    let mut tags: Vec<String> = Vec::new();
    let mut metadata: BTreeMap<String, String> = BTreeMap::new();
    let mut has_allowed_tools = false;
    let mut warnings: Vec<String> = Vec::new();

    let lines: Vec<&str> = fm_block.lines().collect();
    let mut idx = 0usize;
    while idx < lines.len() {
        let line = lines[idx];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            idx += 1;
            continue;
        }
        if line.starts_with(' ') || line.starts_with('\t') {
            return Err(format!(
                "unexpected top-level indentation in frontmatter at line {}",
                idx + 2
            ));
        }
        let Some((raw_key, raw_rest)) = line.split_once(':') else {
            return Err(format!(
                "malformed frontmatter entry at line {} (expected `key: value`)",
                idx + 2
            ));
        };
        let key = raw_key.trim();
        if key.is_empty() {
            return Err(format!("empty frontmatter key at line {}", idx + 2));
        }
        let canonical_key = if key == "allowed_tools" {
            "allowed-tools"
        } else {
            key
        };
        if !seen_keys.insert(canonical_key.to_string()) {
            return Err(format!(
                "duplicate frontmatter key `{key}` at line {}",
                idx + 2
            ));
        }
        let val_part = raw_rest.trim();
        idx += 1;

        match key {
            "name" => {
                let parsed = parse_scalar_or_block(val_part, &lines, &mut idx)?;
                name = Some(parsed.trim().to_string());
            }
            "description" => {
                let parsed = parse_scalar_or_block(val_part, &lines, &mut idx)?;
                description = Some(parsed.trim().to_string());
            }
            "version" => {
                let parsed = parse_scalar_or_block(val_part, &lines, &mut idx)?;
                let trimmed_v = parsed.trim();
                if !trimmed_v.is_empty() {
                    version = Some(trimmed_v.to_string());
                }
            }
            "compatibility" => {
                let parsed = parse_scalar_or_block(val_part, &lines, &mut idx)?;
                let trimmed_c = parsed.trim();
                if !trimmed_c.is_empty() {
                    compatibility = Some(trimmed_c.to_string());
                }
            }
            "tags" => {
                let parsed = parse_string_list(val_part, &lines, &mut idx)?;
                tags.extend(parsed);
            }
            "metadata" => {
                parse_flat_map(val_part, &lines, &mut idx, &mut metadata)?;
            }
            "allowed-tools" | "allowed_tools" => {
                consume_ignored_value(val_part, &lines, &mut idx);
                has_allowed_tools = true;
                warnings.push(
                    "frontmatter declares `allowed-tools` which is advisory-only and never expands permission@1 or OS sandbox grants".to_string(),
                );
            }
            other => {
                consume_ignored_value(val_part, &lines, &mut idx);
                if !matches!(other, "license" | "author" | "homepage") {
                    warnings.push(format!("ignored unknown frontmatter key `{other}`"));
                }
            }
        }
    }

    let name = name
        .filter(|s| !s.is_empty())
        .ok_or_else(|| "SKILL.md frontmatter missing required `name`".to_string())?;
    if !is_valid_skill_name(&name) {
        return Err(format!(
            "invalid skill name `{name}` (must match `[a-z0-9][a-z0-9_-]{{0,63}}`)"
        ));
    }
    let description_raw = description
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("skill `{name}` frontmatter missing required `description`"))?;
    let description = normalize_l1_description(&description_raw);
    if description.is_empty() {
        return Err(format!(
            "skill `{name}` description is empty after trimming"
        ));
    }

    tags.retain(|t| !t.is_empty());
    tags.sort();
    tags.dedup();
    tags.truncate(MAX_SKILL_TAGS);

    let body = body_raw.trim().to_string();
    if body.is_empty() {
        return Err(format!("skill `{name}` markdown body is empty"));
    }

    Ok(ParsedSkillDoc {
        name,
        description,
        version,
        tags,
        compatibility,
        metadata,
        has_allowed_tools,
        warnings,
        body,
    })
}

fn is_column_zero_delimiter(line_no_nl: &str, token: &str) -> bool {
    line_no_nl
        .strip_prefix(token)
        .is_some_and(|rest| rest.bytes().all(|b| b == b' ' || b == b'\t'))
}

fn strip_opening_delimiter(normalized: &str) -> Result<&str, String> {
    let Some(nl_pos) = normalized.find('\n') else {
        return Err("SKILL.md must begin with YAML frontmatter delimited by `---`".to_string());
    };
    let first_line = &normalized[..nl_pos];
    if !is_column_zero_delimiter(first_line, "---") {
        return Err("SKILL.md must begin with YAML frontmatter delimited by `---`".to_string());
    }
    Ok(&normalized[nl_pos + 1..])
}

fn split_frontmatter_end(after_open: &str) -> Result<(&str, &str), String> {
    let mut offset = 0usize;
    for line in after_open.split_inclusive('\n') {
        let line_no_nl = line.trim_end_matches('\n');
        // Closing delimiter must start at column 0 (never match indented `---` in block scalars).
        if is_column_zero_delimiter(line_no_nl, "---")
            || is_column_zero_delimiter(line_no_nl, "...")
        {
            let fm = &after_open[..offset];
            let rest = &after_open[offset + line.len()..];
            return Ok((fm, rest));
        }
        offset += line.len();
    }
    Err("SKILL.md frontmatter is missing closing `---` delimiter".to_string())
}

fn strip_unquoted_comment(raw: &str) -> &str {
    let trimmed = raw.trim();
    if trimmed.starts_with('#') {
        return "";
    }
    let bytes = trimmed.as_bytes();
    for i in 1..bytes.len() {
        if bytes[i] == b'#' && (bytes[i - 1] == b' ' || bytes[i - 1] == b'\t') {
            return trimmed[..i].trim_end();
        }
    }
    trimmed
}

fn is_block_scalar_header(val_part: &str) -> Option<bool> {
    let head = strip_unquoted_comment(val_part);
    match head {
        ">" | ">-" | ">+" => Some(true),
        "|" | "|-" | "|+" => Some(false),
        _ => None,
    }
}

fn parse_scalar_or_block(
    val_part: &str,
    lines: &[&str],
    idx: &mut usize,
) -> Result<String, String> {
    if let Some(folded) = is_block_scalar_header(val_part) {
        let mut block_lines: Vec<String> = Vec::new();
        let mut base_indent: Option<usize> = None;
        while *idx < lines.len() {
            let line = lines[*idx];
            if line.trim().is_empty() {
                block_lines.push(String::new());
                *idx += 1;
                continue;
            }
            let indent = count_leading_spaces(line);
            if indent == 0 {
                break;
            }
            let bi = *base_indent.get_or_insert(indent);
            if indent < bi {
                break;
            }
            block_lines.push(line[bi..].to_string());
            *idx += 1;
        }
        while block_lines.last().is_some_and(|l| l.is_empty()) {
            block_lines.pop();
        }
        if folded {
            let mut out = String::new();
            for (i, line) in block_lines.iter().enumerate() {
                if i > 0 {
                    if line.is_empty() {
                        out.push('\n');
                    } else if !out.ends_with('\n') {
                        out.push(' ');
                    }
                }
                out.push_str(line.trim());
            }
            return Ok(out);
        }
        return Ok(block_lines.join("\n"));
    }

    if val_part.is_empty() || val_part.starts_with('#') {
        return Ok(String::new());
    }
    unquote_yaml_scalar(val_part)
}

fn strip_sequence_dash(trimmed: &str) -> Option<&str> {
    let rest = trimmed.strip_prefix('-')?;
    if rest.is_empty() {
        Some("")
    } else if rest.starts_with(' ') || rest.starts_with('\t') {
        Some(rest.trim())
    } else {
        None
    }
}

fn parse_string_list(
    val_part: &str,
    lines: &[&str],
    idx: &mut usize,
) -> Result<Vec<String>, String> {
    if let Some(inner) = extract_flow_list(val_part)? {
        let mut out = Vec::new();
        for item in split_flow_list(inner) {
            let trimmed = item.trim();
            if !trimmed.is_empty() {
                let s = unquote_yaml_scalar(trimmed)?;
                let norm = s.trim().to_ascii_lowercase();
                if !norm.is_empty() {
                    out.push(norm);
                }
            }
        }
        return Ok(out);
    }

    let non_comment = strip_unquoted_comment(val_part);
    if !non_comment.is_empty() {
        let s = unquote_yaml_scalar(val_part)?;
        let norm = s.trim().to_ascii_lowercase();
        return Ok(if norm.is_empty() {
            Vec::new()
        } else {
            vec![norm]
        });
    }

    let mut out = Vec::new();
    while *idx < lines.len() {
        let line = lines[*idx];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            *idx += 1;
            continue;
        }
        // Allow both zero-indent (`tags:\n- foo`) and indented (`tags:\n  - foo`) YAML sequences.
        let Some(item_raw) = strip_sequence_dash(trimmed) else {
            break;
        };
        let item = unquote_yaml_scalar(item_raw)?;
        let norm = item.trim().to_ascii_lowercase();
        if !norm.is_empty() {
            out.push(norm);
        }
        *idx += 1;
    }
    Ok(out)
}

fn extract_flow_list(val_part: &str) -> Result<Option<&str>, String> {
    let trimmed = val_part.trim();
    if !trimmed.starts_with('[') {
        return Ok(None);
    }
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, ch) in trimmed.char_indices().skip(1) {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            ']' if !in_single && !in_double => {
                let after = trimmed[i + 1..].trim();
                if after.is_empty() || after.starts_with('#') {
                    return Ok(Some(&trimmed[1..i]));
                }
                return Err("unexpected trailing tokens after flow list `]`".to_string());
            }
            _ => {}
        }
    }
    Err("unterminated flow list `[...]` in frontmatter".to_string())
}

fn parse_flat_map(
    val_part: &str,
    lines: &[&str],
    idx: &mut usize,
    out: &mut BTreeMap<String, String>,
) -> Result<(), String> {
    let cleaned = strip_unquoted_comment(val_part);
    if !cleaned.is_empty() && cleaned != "{}" {
        return Err("frontmatter `metadata` must be a block mapping or `{}`".to_string());
    }
    while *idx < lines.len() {
        let line = lines[*idx];
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            *idx += 1;
            continue;
        }
        if count_leading_spaces(line) == 0 {
            break;
        }
        let Some((k, v)) = trimmed.split_once(':') else {
            return Err(format!(
                "malformed `metadata` entry at line {} (expected `key: value`)",
                *idx + 2
            ));
        };
        let key = k.trim();
        let val = unquote_yaml_scalar(v.trim())?;
        if !key.is_empty() && out.len() < 32 {
            out.insert(key.to_string(), val);
        }
        *idx += 1;
    }
    Ok(())
}

fn consume_ignored_value(val_part: &str, lines: &[&str], idx: &mut usize) {
    let cleaned = strip_unquoted_comment(val_part);
    if cleaned.is_empty() || is_block_scalar_header(val_part).is_some() {
        while *idx < lines.len() {
            let line = lines[*idx];
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                *idx += 1;
                continue;
            }
            if count_leading_spaces(line) == 0 && strip_sequence_dash(trimmed).is_none() {
                break;
            }
            *idx += 1;
        }
    }
}

fn count_leading_spaces(line: &str) -> usize {
    line.bytes()
        .take_while(|b| *b == b' ' || *b == b'\t')
        .count()
}

fn split_flow_list(inner: &str) -> Vec<&str> {
    let mut parts = Vec::new();
    let mut start = 0usize;
    let mut in_single = false;
    let mut in_double = false;
    let mut escaped = false;
    for (i, ch) in inner.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match ch {
            '\\' if in_double => escaped = true,
            '\'' if !in_double => in_single = !in_single,
            '"' if !in_single => in_double = !in_double,
            ',' if !in_single && !in_double => {
                parts.push(&inner[start..i]);
                start = i + 1;
            }
            _ => {}
        }
    }
    parts.push(&inner[start..]);
    parts
}

/// Single-pass YAML scalar parser supporting double-quoted, single-quoted, and plain scalars with
/// proper inline `#` comment handling and unclosed-quote detection.
fn unquote_yaml_scalar(raw: &str) -> Result<String, String> {
    let s = raw.trim();
    if s.is_empty() || s.starts_with('#') {
        return Ok(String::new());
    }
    if let Some(rest) = s.strip_prefix('"') {
        let mut out = String::with_capacity(rest.len());
        let mut chars = rest.char_indices();
        while let Some((_, c)) = chars.next() {
            match c {
                '\\' => match chars.next() {
                    Some((_, 'n')) => out.push('\n'),
                    Some((_, 'r')) => out.push('\r'),
                    Some((_, 't')) => out.push('\t'),
                    Some((_, '"')) => out.push('"'),
                    Some((_, '\\')) => out.push('\\'),
                    Some((_, other)) => {
                        out.push('\\');
                        out.push(other);
                    }
                    None => {
                        return Err("unterminated escape in double-quoted YAML scalar".to_string());
                    }
                },
                '"' => {
                    let trailing = chars.as_str().trim();
                    if trailing.is_empty() || trailing.starts_with('#') {
                        return Ok(out);
                    }
                    return Err(format!(
                        "unexpected trailing content `{trailing}` after closing double quote"
                    ));
                }
                other => out.push(other),
            }
        }
        return Err("unterminated double-quoted YAML scalar".to_string());
    }
    if let Some(rest) = s.strip_prefix('\'') {
        let mut out = String::with_capacity(rest.len());
        let mut chars = rest.char_indices().peekable();
        while let Some((_, c)) = chars.next() {
            if c == '\'' {
                if let Some((_, '\'')) = chars.peek().copied() {
                    chars.next();
                    out.push('\'');
                } else {
                    let trailing = chars
                        .peek()
                        .map(|(pos, _)| rest[*pos..].trim())
                        .unwrap_or("");
                    if trailing.is_empty() || trailing.starts_with('#') {
                        return Ok(out);
                    }
                    return Err(format!(
                        "unexpected trailing content `{trailing}` after closing single quote"
                    ));
                }
            } else {
                out.push(c);
            }
        }
        return Err("unterminated single-quoted YAML scalar".to_string());
    }
    Ok(strip_unquoted_comment(s).trim().to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_standard_skill_markdown_with_folded_description_tags_and_warnings() {
        let raw = "\u{feff}---  \r\n\
name: release-audit\r\n\
description: >- # folded desc\r\n  Verify release artifacts,\r\n  --- not a closing delimiter,\r\n  and changelogs.\r\n\
tags: [Release, Audit, release] # inline comment\r\n\
allowed-tools:\r\n- shell\r\n\
metadata: # flat map\r\n  owner: \"platform\" # comment with \"quote\"\r\n\
---\r\n\
# Release Audit\r\n\
Follow steps 1..3.\r\n";

        let doc = parse_skill_markdown(raw).expect("parse skill");
        assert_eq!(doc.name, "release-audit");
        assert_eq!(
            doc.description,
            "Verify release artifacts, --- not a closing delimiter, and changelogs."
        );
        assert_eq!(doc.tags, vec!["audit".to_string(), "release".to_string()]);
        assert_eq!(
            doc.metadata.get("owner").map(String::as_str),
            Some("platform")
        );
        assert!(doc.has_allowed_tools);
        assert!(doc
            .warnings
            .iter()
            .any(|w| w.contains("allowed-tools") && w.contains("never expands")));
        assert!(doc.body.contains("Follow steps 1..3."));
    }

    #[test]
    fn parses_zero_indent_tags_and_quoted_scalars_with_comments() {
        let raw = "---\n\
name: zero-indent\n\
description: 'a' # 'b'\n\
version: # comment only\n\
tags:\n\
- alpha\n\
- beta\n\
---\n\
Body text.\n";
        let doc = parse_skill_markdown(raw).expect("parse zero-indent");
        assert_eq!(doc.description, "a");
        assert_eq!(doc.version, None);
        assert_eq!(doc.tags, vec!["alpha".to_string(), "beta".to_string()]);
    }

    #[test]
    fn rejects_duplicate_keys_bidi_ansi_and_invalid_names() {
        assert!(parse_skill_markdown("# no frontmatter").is_err());
        assert!(parse_skill_markdown("---\nname: BadName\ndescription: ok\n---\nbody").is_err());
        assert!(parse_skill_markdown("---\nname: ../escape\ndescription: ok\n---\nbody").is_err());
        assert!(parse_skill_markdown("---\nname: ok\ndescription: \n---\nbody").is_err());
        assert!(parse_skill_markdown("---\nname: ok\ndescription: x\n---\n\0bad").is_err());
        // Duplicate key differential
        assert!(parse_skill_markdown("---\nname: a\nname: b\ndescription: x\n---\nbody").is_err());
        // ANSI ESC & Bidi override & invisible tag char
        assert!(
            parse_skill_markdown("---\nname: ok\ndescription: \x1b[31mred\n---\nbody").is_err()
        );
        assert!(
            parse_skill_markdown("---\nname: ok\ndescription: hi\u{202E}evil\n---\nbody").is_err()
        );
        assert!(
            parse_skill_markdown("---\nname: ok\ndescription: hi\n---\n\u{E0001}hidden").is_err()
        );
    }
}
