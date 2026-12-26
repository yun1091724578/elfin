//! A bounded projection of a single run. It cannot read the workspace or run tools.
//! A proposed edit never becomes a change until the matching tool reports success.

use crate::{editor::clamp_banner_line, tool_display::sanitize_line, ui_text::tr};
use elfin_engine::{AgentEvent, AssistantMessageEvent};
use elfin_ir::{ContentBlock, ToolResultDetails as D, ToolResultMessage};
use serde_json::Value;
use std::collections::{HashMap, HashSet, VecDeque};

const KEEP_EDITS: usize = 48;
const MAX_LINES: usize = 60;

#[derive(Default)]
pub(super) struct Review {
    drafts: HashMap<String, Vec<String>>,
    edits: VecDeque<Edit>,
    omitted: usize,
    uncertain: usize,
    turns_ago: usize,
    in_flight_writes: HashSet<String>,
    turn_incomplete: bool,
    read: usize,
    ran: usize,
    failed: usize,
    checks: Option<String>,
}

struct Edit {
    paths: Vec<String>,
    label: String,
    lines: Vec<String>,
}

fn clean(raw: &str) -> String {
    let text = sanitize_line(raw).replace('\r', " ");
    clamp_banner_line(&elfin_ir::redact_secrets_in_text(&text), 240)
}

fn preview<'a>(lines: impl Iterator<Item = &'a str>) -> Vec<String> {
    let mut rows = lines.take(MAX_LINES + 1).map(clean).collect::<Vec<_>>();
    if rows.len() > MAX_LINES {
        rows.truncate(MAX_LINES);
        rows.push(tr("… preview clipped", "… 仅显示部分内容").into());
    }
    rows
}

/// Sanitized snapshot of a confirmed file edit for live preview rendering in `LiveRegion`.
#[derive(Debug, Clone)]
pub(super) struct EditPreview {
    pub(super) edit_index: Option<usize>,
    pub(super) paths: String,
    pub(super) label: String,
    pub(super) lines: Vec<String>,
}

fn is_write(name: &str) -> bool {
    matches!(
        name,
        "edit_file" | "write_file" | "delete_file" | "apply_patch"
    )
}

fn definitely_not_executed(result: &ToolResultMessage, metadata: Option<&Value>) -> bool {
    if result.error_kind == Some(elfin_ir::ToolErrorKind::OutcomeUnknown) {
        return false;
    }
    if result.is_invalid_arguments_error()
        || matches!(
            D::from_metadata(metadata),
            Some(D::BudgetRejected | D::ContextRequired | D::InvalidArguments)
        )
    {
        return true;
    }
    if matches!(
        metadata.and_then(|m| m.get("kind")).and_then(Value::as_str),
        Some(
            "approval_denied"
                | "policy_denied"
                | "invalid_input"
                | "budget_rejected"
                | "context_required"
        )
    ) {
        return true;
    }
    result.all_text_blocks().any(|text| {
        if text.starts_with("[TOOL_DENIED]") {
            return true;
        }
        let lower = text.to_ascii_lowercase();
        [
            "zero files modified",
            "not executed",
            "denied by approval@1",
            "approval denied",
            "policy denied",
        ]
        .iter()
        .any(|needle| lower.contains(needle))
    })
}

impl Review {
    fn draft(&mut self, id: &str, name: &str, args: &Value) {
        if self.drafts.len() >= KEEP_EDITS || self.drafts.contains_key(id) || id.len() > 512 {
            return;
        }
        let body = match name {
            "write_file" => args.get("content"),
            "edit_file" => args.get("new_text").or_else(|| args.get("new_string")),
            "apply_patch" => args.get("patch"),
            _ => None,
        };
        if let Some(text) = body.and_then(Value::as_str) {
            self.drafts.insert(id.to_owned(), preview(text.lines()));
        }
    }

    pub(super) fn observe(&mut self, event: &AgentEvent) {
        match event {
            AgentEvent::ToolCallStarted {
                tool_call_id, name, ..
            } if is_write(name) => {
                self.in_flight_writes.insert(tool_call_id.clone());
            }
            AgentEvent::TurnStarted { .. } | AgentEvent::TurnWithdrawn { .. } => {
                self.drafts.clear()
            }
            AgentEvent::ModelEvent { event, .. } => match event {
                AssistantMessageEvent::ToolCallEnd {
                    id,
                    name,
                    arguments,
                    parse_error: None,
                    ..
                } => self.draft(id, name, arguments),
                AssistantMessageEvent::Done { message, .. } => {
                    // Final arguments take precedence over tentative streamed arguments.
                    self.drafts.clear();
                    for block in &message.content {
                        if let ContentBlock::ToolCall {
                            id,
                            name,
                            arguments,
                            incomplete: false,
                            ..
                        } = block
                        {
                            self.draft(id, name, arguments);
                        }
                    }
                }
                _ => {}
            },
            _ => {}
        }
    }

    pub(super) fn record(&mut self, result: &ToolResultMessage, metadata: Option<&Value>) -> bool {
        self.in_flight_writes.remove(&result.tool_call_id);
        let name = result.tool_name.as_str();
        let proposed = self.drafts.remove(&result.tool_call_id).unwrap_or_default();
        self.failed += usize::from(result.is_error);
        self.read += usize::from(
            matches!(name, "read_file" | "search_files" | "list_dir") && !result.is_error,
        );
        self.ran += usize::from(matches!(name, "shell" | "proc_start"));
        if !is_write(name) {
            return false;
        }
        if result.is_error {
            if !definitely_not_executed(result, metadata) {
                self.uncertain += 1
            }
            return false;
        }
        let add = tr("Created", "新建");
        let update = tr("Edited", "修改");
        let overwrite = tr("Replaced", "覆盖");
        let delete = tr("Deleted", "删除");
        let (paths, label, lines) = match (name, D::from_metadata(metadata)) {
            (
                "edit_file",
                Some(D::EditFile {
                    path,
                    created,
                    overwrote,
                    old_lines,
                    new_lines,
                    diff_lines,
                    ..
                }),
            ) => {
                let kind = if created {
                    add
                } else if overwrote {
                    overwrite
                } else {
                    update
                };
                let lines = if created || overwrote {
                    body_lines(proposed, created)
                } else {
                    preview(diff_lines.iter().map(String::as_str))
                };
                (
                    vec![clean(&path)],
                    format!("{kind}  {old_lines} → {new_lines} {}", tr("lines", "行")),
                    lines,
                )
            }
            (
                "write_file",
                Some(D::WriteFile {
                    path,
                    created,
                    bytes,
                    ..
                }),
            ) => {
                let kind = if created { add } else { overwrite };
                (
                    vec![clean(&path)],
                    format!("{kind}  {bytes} B"),
                    body_lines(proposed, created),
                )
            }
            ("delete_file", Some(D::DeleteFile { path, .. })) => {
                (vec![clean(&path)], delete.into(), Vec::new())
            }
            (
                "apply_patch",
                Some(D::ApplyPatch {
                    affected_paths,
                    files_added,
                    files_updated,
                    files_deleted,
                    ..
                }),
            ) if !affected_paths.is_empty() => {
                let paths = affected_paths.iter().take(64).map(|p| clean(p)).collect();
                (
                    paths,
                    format!(
                        "{}  +{files_added} ~{files_updated} -{files_deleted} {}",
                        tr("Patch", "补丁"),
                        tr("files", "文件")
                    ),
                    proposed,
                )
            }
            (_, Some(D::BudgetRejected | D::ContextRequired)) => return false,
            _ => {
                self.uncertain += 1;
                return false;
            }
        };
        if self.edits.len() == KEEP_EDITS {
            self.edits.pop_front();
            self.omitted += 1;
        }
        self.edits.push_back(Edit {
            paths,
            label,
            lines,
        });
        true
    }

    pub(super) fn latest_edit_snapshot(&self) -> Option<EditPreview> {
        self.edits.back().map(|edit| EditPreview {
            edit_index: Some(self.omitted + self.edits.len()),
            paths: edit.paths.join(", "),
            label: edit.label.clone(),
            lines: edit.lines.clone(),
        })
    }

    fn files(&self) -> usize {
        self.edits
            .iter()
            .flat_map(|e| &e.paths)
            .collect::<HashSet<_>>()
            .len()
    }

    fn summary(&self) -> String {
        let mut parts = Vec::new();
        if self.read > 0 {
            parts.push(format!("{} {}", tr("explored", "查阅"), self.read));
        }
        if self.ran > 0 {
            parts.push(format!("{} {}", tr("commands", "命令"), self.ran));
        }
        if self.failed > 0 {
            parts.push(format!(
                "{} {}",
                tr("failed calls", "失败调用"),
                self.failed
            ));
        }
        if !self.edits.is_empty() {
            parts.push(format!(
                "{} {}  /diff",
                tr("file edits", "文件操作"),
                self.edits.len() + self.omitted
            ));
        }
        if self.uncertain > 0 {
            parts.push(format!(
                "{} {}",
                tr("unconfirmed edits", "未确认写入"),
                self.uncertain
            ));
        }
        parts.join("  ·  ")
    }

    pub(super) fn has_edits(&self) -> bool {
        !self.edits.is_empty()
    }

    pub(super) fn should_replace_last_review(&self) -> bool {
        self.has_edits() || self.has_uncertain_writes()
    }
    pub(super) fn has_uncertain_writes(&self) -> bool {
        self.uncertain > 0
    }
    pub(super) fn turns_ago(&self) -> usize {
        self.turns_ago
    }
    pub(super) fn bump_turns_ago(&mut self) {
        self.turns_ago = self.turns_ago.saturating_add(1)
    }
    pub(super) fn finish(&mut self, evidence: Option<String>, incomplete: bool) -> Option<String> {
        self.turn_incomplete = incomplete;
        self.uncertain += self.in_flight_writes.len();
        self.in_flight_writes.clear();
        self.drafts.clear();
        self.checks = evidence;
        (self.has_edits() || self.uncertain > 0 || self.failed > 0 || self.read + self.ran >= 5)
            .then(|| format!("  {}\n", self.summary()))
    }
}

fn body_lines(lines: Vec<String>, created: bool) -> Vec<String> {
    let prefix = if created { "+" } else { "│ " };
    lines
        .into_iter()
        .map(|line| format!("{prefix}{line}"))
        .collect()
}

impl Edit {
    fn render(
        &self,
        style: &dyn Fn(&str, &str) -> String,
        out: &mut String,
        index: usize,
        max: usize,
    ) {
        let width = crossterm::terminal::size()
            .map_or(80, |(w, _)| usize::from(w))
            .saturating_sub(5);
        let heading = format!("{index}  {}  ·  {}", self.paths.join(", "), self.label);
        out.push_str(&style(
            "1;36",
            &format!("    {}\n", clamp_banner_line(&heading, width)),
        ));
        if max == MAX_LINES && crate::editor::display_width(&heading) > width {
            for path in &self.paths {
                out.push_str(&format!("    {path}\n"));
            }
        }
        for row in self.lines.iter().take(max) {
            let code = if row.starts_with('+') {
                "32"
            } else if row.starts_with('-') {
                "31"
            } else {
                "90"
            };
            let mut rest = row.as_str();
            loop {
                let text = clamp_banner_line(rest, width);
                if max != MAX_LINES || width < 4 || crate::editor::display_width(rest) <= width {
                    out.push_str(&style(code, &format!("    {text}\n")));
                    break;
                }
                let head = text.strip_suffix('…').unwrap_or(&text);
                if head.is_empty() {
                    break;
                }
                out.push_str(&style(code, &format!("    {head}\n")));
                rest = &rest[head.len()..];
            }
        }
        if self.lines.len() > max {
            out.push_str(&style("90", &format!("    …  /diff {index}\n")));
        } else if max == MAX_LINES && self.lines.is_empty() {
            out.push_str(tr(
                "    No line preview available\n",
                "    没有可用的逐行预览\n",
            ));
        }
    }
}

impl Review {
    pub(super) fn display(
        &self,
        index: Option<usize>,
        style: &dyn Fn(&str, &str) -> String,
    ) -> Result<String, &'static str> {
        let mut out = format!(
            "\n  {}  ·  {} {}  ·  {}\n",
            if self.has_edits() {
                tr(
                    "Most recent confirmed edits",
                    "最近一次含已确认文件修改的任务",
                )
            } else {
                tr("File changes", "文件修改")
            },
            self.files(),
            tr("files listed", "个文件"),
            tr("tool previews", "工具预览")
        );
        let n = self.turns_ago();
        if n > 0 {
            out.push_str(tr(
                &format!("  From {n} turn(s) ago\n"),
                &format!("  来自 {n} 轮前的修改\n"),
            ));
        }
        if self.turn_incomplete {
            out.push_str(tr("  ! Task incomplete\n", "  ! 任务未完成\n"));
        }
        if let Some(i) = index {
            let Some(edit) = i
                .checked_sub(self.omitted + 1)
                .and_then(|n| self.edits.get(n))
            else {
                return Err(tr(
                    "No such edit. Use /diff to list entries.",
                    "没有此项，请用 /diff 查看编号。",
                ));
            };
            edit.render(style, &mut out, i, MAX_LINES);
        } else {
            if self.edits.is_empty() {
                out.push_str(tr(
                    "  No confirmed file edits\n",
                    "  没有已确认的文件修改\n",
                ));
            }
            if self.omitted > 0 {
                out.push_str(&format!(
                    "  … {} {}\n",
                    self.omitted,
                    tr("older edits omitted", "项较早操作已省略")
                ));
            }
            let limit = if self.edits.len() > 4 { 0 } else { 4 };
            for (n, edit) in self.edits.iter().enumerate() {
                edit.render(style, &mut out, self.omitted + n + 1, limit);
            }
        }
        if self.uncertain > 0 {
            out.push_str(&format!(
                "  ! {} {}\n",
                self.uncertain,
                tr("unconfirmed writes", "项写入未确认")
            ));
        }
        if let Some(note) = &self.checks {
            out.push_str(&format!("  {note}\n"));
        }
        out.push_str(tr(
            "  Excludes shell and external edits.\n",
            "  不含 Shell 和外部改动。\n",
        ));
        if !self.edits.is_empty() {
            out.push_str(tr(
                "  /diff N  details    /undo  draft a request\n",
                "  /diff 编号  详情    /undo  起草撤销请求\n",
            ));
        }
        Ok(out)
    }
}

pub(super) fn is_exploration(name: &str) -> bool {
    matches!(name, "read_file" | "search_files" | "list_dir")
}

/// Consecutive lookups occupy one scrollback row. Individual entries remain in Ctrl+O.
#[derive(Debug, Default, Clone)]
pub(super) struct Exploration {
    reads: usize,
    searches: usize,
    lists: usize,
    latest: String,
}
impl Exploration {
    pub(super) fn is_empty(&self) -> bool {
        self.reads + self.searches + self.lists == 0
    }
    pub(super) fn push(&mut self, name: &str, preview: &str) {
        match name {
            "read_file" => self.reads += 1,
            "search_files" => self.searches += 1,
            "list_dir" => self.lists += 1,
            _ => return,
        }
        if let Some(path) = preview.strip_prefix("path=") {
            let leaf = path
                .trim_end_matches(['/', '\\'])
                .rsplit(['/', '\\'])
                .next()
                .unwrap_or("");
            if name == "read_file" || self.latest.is_empty() {
                self.latest = clean(leaf);
            }
        }
    }
    #[cfg(test)]
    pub(super) fn take_line(&mut self) -> Option<String> {
        let width = crossterm::terminal::size()
            .map_or(80, |(w, _)| usize::from(w))
            .saturating_sub(1);
        self.take_line_with_width(width)
    }

    pub(super) fn take_line_with_width(&mut self, width: usize) -> Option<String> {
        if self.is_empty() {
            return None;
        }
        let group = std::mem::take(self);
        let mut parts = Vec::new();
        for (name, n) in [
            ("read_file", group.reads),
            ("search_files", group.searches),
            ("list_dir", group.lists),
        ] {
            if n > 0 {
                parts.push(format!("{} {n}", crate::ui_text::action(name)));
            }
        }
        if !group.latest.is_empty() {
            parts.push(group.latest);
        }
        let mut line = format!("  ✓ {}", parts.join(" · "));
        if crate::editor::display_width(&line) + 9 <= width {
            line.push_str("   Ctrl+O");
        }
        Some(format!("{}\n", clamp_banner_line(&line, width)))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn msg(name: &str) -> ToolResultMessage {
        ToolResultMessage {
            tool_name: name.into(),
            tool_call_id: "t".into(),
            is_error: false,
            check: None,
            error_kind: None,
            content: vec![],
            context_blocks: vec![],
            skill: None,
            file_reads: vec![],
            timestamp: 1,
        }
    }
    fn plain(_: &str, s: &str) -> String {
        s.into()
    }
    #[test]
    fn denied_writes_preserve_review_but_lost_finishes_block_undo() {
        let mut r = Review::default();
        let start = AgentEvent::ToolCallStarted {
            turn: 1,
            tool_call_id: "t".into(),
            name: "edit_file".into(),
        };
        let mut m = msg("edit_file");
        m.is_error = true;
        for data in [D::BudgetRejected, D::ContextRequired, D::InvalidArguments] {
            r.observe(&start);
            r.record(&m, Some(&data.to_value()));
            r.finish(None, false);
            assert!(!r.should_replace_last_review());
        }
        m.content = vec![elfin_ir::UserContent::text("[TOOL_DENIED] blocked")];
        r.record(&m, None);
        assert!(!r.should_replace_last_review());
        m.content = vec![elfin_ir::UserContent::text("zero files modified")];
        r.record(&m, None);
        assert!(!r.should_replace_last_review());
        m.error_kind = Some(elfin_ir::ToolErrorKind::OutcomeUnknown);
        r.record(&m, None);
        assert!(r.should_replace_last_review());
        r.observe(&start);
        r.finish(None, true);
        assert_eq!(r.uncertain, 2);
        assert!(r.in_flight_writes.is_empty());
        assert!(r.display(None, &plain).unwrap().contains("incomplete"));
    }
    #[test]
    fn proposals_errors_and_mismatched_metadata_cannot_create_edits() {
        let mut r = Review::default();
        r.draft(
            "t",
            "write_file",
            &serde_json::json!({"content":"never show"}),
        );
        assert!(!r.has_edits());
        let mut m = msg("write_file");
        m.is_error = true;
        let data = D::WriteFile {
            path: "test".into(),
            created: true,
            bytes: 2,
            lines: Some(1),
        }
        .to_value();
        assert!(!r.record(&m, Some(&data)));
        assert!(!r.record(&msg("delete_file"), Some(&data)));
        assert!(!r.record(&msg("write_file"), None));
        assert!(!r.has_edits());
        assert!(r.record(&msg("write_file"), Some(&data)));
        let shown = r.display(None, &plain).unwrap();
        assert!(shown.contains("test") && !shown.contains("never show"));
        assert!(r.display(Some(0), &plain).is_err());
    }
    #[test]
    fn typed_edit_preview_is_sanitized_bounded_and_numbered_across_eviction() {
        let mut r = Review::default();
        let data = D::EditFile {
            path: "src/é.rs".into(),
            hunks_applied: 1,
            created: false,
            overwrote: false,
            old_lines: 1,
            new_lines: 1,
            diff_lines: vec!["-old".into(), "+\x1b]52;c;evil\x07safe".into()],
        }
        .to_value();
        for _ in 0..=KEEP_EDITS {
            assert!(r.record(&msg("edit_file"), Some(&data)));
        }
        assert_eq!(r.files(), 1);
        assert_eq!(r.edits.len(), KEEP_EDITS);
        assert!(r.display(Some(1), &plain).is_err());
        let t = r.display(Some(2), &plain).unwrap();
        assert!(
            t.contains("-old") && t.contains("+safe") && !t.contains("evil") && !t.contains('\x1b'),
            "{t}"
        );
    }
    #[test]
    fn write_patch_and_delete_have_distinct_previews() {
        let mut r = Review::default();
        r.draft("t", "write_file", &serde_json::json!({"content":"a\nb"}));
        let data = D::WriteFile {
            path: "file".into(),
            created: true,
            bytes: 3,
            lines: Some(2),
        }
        .to_value();
        assert!(r.record(&msg("write_file"), Some(&data)));
        let t = r.display(Some(1), &plain).unwrap();
        assert!(t.contains("+a") && t.contains("+b"));
        let data = D::ApplyPatch {
            affected_paths: vec!["file".into(), "other".into()],
            files_added: 1,
            files_updated: 1,
            files_deleted: 0,
            total_hunks: 1,
        }
        .to_value();
        r.draft("t","apply_patch",&serde_json::json!({"patch":"*** Begin Patch\n*** Add File: other\n+data\n*** End Patch"}));
        assert!(r.record(&msg("apply_patch"), Some(&data)));
        assert!(r.display(Some(2), &plain).unwrap().contains("+data"));
        let data = D::DeleteFile {
            path: "file".into(),
            deleted_symlink: false,
        }
        .to_value();
        assert!(r.record(&msg("delete_file"), Some(&data)));
        assert_eq!(r.files(), 2);
        let t = r.display(Some(3), &plain).unwrap();
        assert!(t.contains("Deleted") && !t.contains("+data"));
    }
    #[test]
    fn consecutive_lookups_collapse_to_a_single_row() {
        let mut list = Exploration::default();
        list.push("read_file", "path=E:/deep/secret-dir/sample.rs");
        list.push("list_dir", "path=.");
        list.push("search_files", "path=.");
        let text = list.take_line().unwrap();
        assert_eq!(text.lines().count(), 1);
        assert!(!text.contains("secret-dir"));
        assert!(list.take_line().is_none());
    }
}
