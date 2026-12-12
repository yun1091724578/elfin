//! File-level evidence for choosing a focused check. These are lexical
//! references, not a dependency graph or a claim that a test covers a change.
use corin::core::CancelToken;
use std::cmp::Reverse;
use std::collections::BTreeSet;

fn word(c: char) -> bool {
    c == '_' || c.is_alphanumeric()
}

pub(super) fn test_path(path: &str) -> bool {
    let mut parts = path.rsplit(['/', '\\']);
    let file = parts.next().unwrap_or_default();
    let stem = file.rsplit_once('.').map_or(file, |(name, _)| name);
    parts.any(|p| matches!(p, "test" | "tests" | "spec" | "specs" | "__tests__"))
        || stem
            .split(['.', '_', '-'])
            .any(|p| matches!(p, "test" | "tests" | "spec"))
        || stem.ends_with("Test")
        || stem.ends_with("Tests")
        || stem.ends_with("Spec")
}

#[derive(Eq, PartialEq, Ord, PartialOrd)]
struct Candidate {
    uses: Reverse<u32>,
    references: Reverse<u32>,
    filename_matches: Reverse<usize>,
    path: String,
    line: usize,
    evidence: String,
    mask: u8,
}

pub(super) struct Targets<'a> {
    names: Vec<&'a str>,
    best: BTreeSet<Candidate>,
    limit: usize,
    truncated: bool,
}

impl<'a> Targets<'a> {
    pub(super) fn new(input: &'a [String], limit: usize) -> Result<Self, &'static str> {
        if !(1..=8).contains(&input.len())
            || input.iter().any(|s| {
                s.is_empty()
                    || s.starts_with(char::is_numeric)
                    || s.len() > 128
                    || !s.chars().all(word)
            })
        {
            return Err("test_symbols expects 1 to 8 simple identifiers, without module paths or parentheses");
        }
        let mut names: Vec<_> = input.iter().map(String::as_str).collect();
        names.sort_unstable();
        names.dedup();
        Ok(Self {
            names,
            best: BTreeSet::new(),
            limit: limit.min(32),
            truncated: false,
        })
    }

    pub(super) fn consider(&mut self, path: String, body: &str, cancel: &CancelToken) {
        let mut references = 0u8;
        let mut uses = 0u8;
        let mut example = None;
        for (index, line) in body.lines().enumerate() {
            if index % 128 == 0 && cancel.is_cancelled() {
                return;
            }
            let line = line.trim();
            if line.starts_with('#') || line.starts_with("//") {
                continue;
            }
            let mut matched = 0u8;
            for token in line.split(|c| !word(c)).filter(|s| !s.is_empty()) {
                if let Ok(i) = self.names.binary_search(&token) {
                    matched |= 1 << i;
                }
            }
            if matched == 0 {
                continue;
            }
            let usage = !["import ", "from ", "use ", "package "]
                .iter()
                .any(|p| line.starts_with(p));
            references |= matched;
            if usage {
                uses |= matched;
            }
            let rank = (usage, matched.count_ones());
            if example.is_none_or(|(old, _, _)| rank > old) {
                example = Some((rank, index + 1, line));
            }
            if usage && matched.count_ones() as usize == self.names.len() {
                break;
            }
        }
        let Some((_, line, evidence)) = example else {
            return;
        };
        // Common APIs often tie across a suite. Prefer a named regression
        // over incidental references before falling back to path order.
        let filename = path.rsplit(['/', '\\']).next().unwrap_or_default();
        let filename_matches = self
            .names
            .iter()
            .filter(|&&name| {
                filename.match_indices(name).any(|(i, _)| {
                    !filename[..i].ends_with(char::is_alphanumeric)
                        && !filename[i + name.len()..].starts_with(char::is_alphanumeric)
                })
            })
            .count();
        self.best.insert(Candidate {
            uses: Reverse(uses.count_ones()),
            references: Reverse(references.count_ones()),
            filename_matches: Reverse(filename_matches),
            path,
            line,
            evidence: evidence.chars().take(200).collect(),
            mask: references,
        });
        if self.best.len() > self.limit {
            self.best.pop_last();
            self.truncated = true;
        }
    }

    pub(super) fn finish(self) -> (Vec<String>, bool) {
        let hits = self
            .best
            .into_iter()
            .map(|item| {
                let names = self
                    .names
                    .iter()
                    .enumerate()
                    .filter_map(|(i, n)| (item.mask & (1 << i) != 0).then_some(*n))
                    .collect::<Vec<_>>()
                    .join(", ");
                format!(
                    "{}:{}: {}  [file references: {names}]",
                    item.path, item.line, item.evidence
                )
            })
            .collect();
        (hits, self.truncated)
    }
}
