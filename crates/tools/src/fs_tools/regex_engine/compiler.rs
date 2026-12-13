//! Thompson NFA parser & compiler for `SimpleRegex`.

const MAX_NFA_STATES: usize = 2048;

pub(super) enum RegexMatcher {
    Any,
    Literal(char),
    Class {
        negated: bool,
        ranges: Vec<(char, char)>,
        shorthands: Vec<RegexMatcher>,
    },
    Digit,
    NonDigit,
    Word,
    NonWord,
    Space,
    NonSpace,
}

impl RegexMatcher {
    #[inline]
    pub(super) fn matches(&self, ch: char, case_sensitive: bool) -> bool {
        match self {
            Self::Any => ch != '\n' && ch != '\r',
            Self::Literal(c) => {
                if case_sensitive {
                    ch == *c
                } else if ch.is_ascii() && c.is_ascii() {
                    ch.eq_ignore_ascii_case(c)
                } else {
                    ch.to_lowercase().eq(c.to_lowercase())
                }
            }
            Self::Digit => ch.is_ascii_digit(),
            Self::NonDigit => !ch.is_ascii_digit(),
            Self::Word => ch.is_ascii_alphanumeric() || ch == '_',
            Self::NonWord => !(ch.is_ascii_alphanumeric() || ch == '_'),
            Self::Space => ch.is_whitespace(),
            Self::NonSpace => !ch.is_whitespace(),
            Self::Class {
                negated,
                ranges,
                shorthands,
            } => {
                let mut hit = shorthands.iter().any(|s| s.matches(ch, case_sensitive));
                if !hit {
                    for &(lo, hi) in ranges {
                        if case_sensitive {
                            if ch >= lo && ch <= hi {
                                hit = true;
                                break;
                            }
                        } else if (ch >= lo && ch <= hi)
                            || (ch.is_ascii_lowercase() && {
                                let u = ch.to_ascii_uppercase();
                                u >= lo && u <= hi
                            })
                            || (ch.is_ascii_uppercase() && {
                                let l = ch.to_ascii_lowercase();
                                l >= lo && l <= hi
                            })
                            || (lo == hi
                                && !ch.is_ascii()
                                && ch.to_lowercase().eq(lo.to_lowercase()))
                        {
                            hit = true;
                            break;
                        }
                    }
                }
                if *negated {
                    !hit
                } else {
                    hit
                }
            }
        }
    }
}

pub(super) enum NfaState {
    Match,
    Split(usize, usize),
    Step(RegexMatcher, bool, usize),
    AnchorStart(usize),
    AnchorEnd(usize),
    WordBoundary { negated: bool, out: usize },
}

#[derive(Clone, Default)]
pub(super) struct LitSummary {
    pub(super) best: String,
    prefix: String,
    suffix: String,
    is_pure: bool,
}

impl LitSummary {
    fn empty() -> Self {
        Self::default()
    }

    fn literal(ch: char) -> Self {
        let s = ch.to_string();
        Self {
            best: s.clone(),
            prefix: s.clone(),
            suffix: s,
            is_pure: true,
        }
    }

    fn concat(a: Self, b: Self) -> Self {
        let bridged = if !a.suffix.is_empty() && !b.prefix.is_empty() {
            let mut s = String::with_capacity(a.suffix.len() + b.prefix.len());
            s.push_str(&a.suffix);
            s.push_str(&b.prefix);
            s
        } else {
            String::new()
        };
        let mut best = a.best;
        if literal_score(&b.best) > literal_score(&best) {
            best = b.best;
        }
        if literal_score(&bridged) > literal_score(&best) {
            best = bridged;
        }
        let prefix = if a.is_pure {
            let mut s = a.prefix;
            s.push_str(&b.prefix);
            s
        } else {
            a.prefix
        };
        let suffix = if b.is_pure {
            let mut s = a.suffix;
            s.push_str(&b.suffix);
            s
        } else {
            b.suffix
        };
        Self {
            best,
            prefix,
            suffix,
            is_pure: a.is_pure && b.is_pure,
        }
    }

    fn one_or_more(mut self) -> Self {
        self.is_pure = false;
        self
    }
}

/// Heuristic byte rarity for breaking ties among equal-length mandatory literals.
///
/// Higher score means rarer in typical source code and text, so `memchr` prefiltering skips more
/// non-matching lines (e.g. `@` beats `_` and space).
#[inline]
fn byte_rarity(b: u8) -> u32 {
    if b >= 0x80 {
        return 100;
    }
    match b {
        b'@' | b'$' | b'#' | b'%' | b'^' | b'~' | b'`' | b'?' | b'!' | b'|' | b'\\' | b'&' => 90,
        b':' | b';' | b'=' | b'+' | b'*' | b'<' | b'>' | b'[' | b']' | b'{' | b'}' => 70,
        b'.' | b'/' | b'-' | b',' | b'\'' | b'"' | b'(' | b')' => 50,
        b'0'..=b'9' => 40,
        b'_' | b' ' | b'\t' | b'\r' | b'\n' => 5,
        _ => match b.to_ascii_lowercase() {
            b'a' | b'e' | b'i' | b'o' | b'u' | b'r' | b's' | b't' | b'n' | b'l' | b'c' | b'd' => 20,
            b'a'..=b'z' => 30,
            _ => 60,
        },
    }
}

/// Rank candidate mandatory literals: longer literals win first; ties break by aggregate byte rarity.
#[inline]
fn literal_score(s: &str) -> (usize, u32) {
    let rarity: u32 = s.bytes().map(byte_rarity).sum();
    (s.len(), rarity)
}

pub(super) struct NfaFrag {
    pub(super) start: usize,
    pub(super) out: Vec<usize>,
    pub(super) lit: LitSummary,
}

pub(super) struct NfaBuilder<'a> {
    pub(super) chars: &'a [char],
    pub(super) pos: usize,
    pub(super) states: Vec<NfaState>,
    pub(super) case_sensitive: bool,
    pub(super) saw_case_toggle: bool,
    pub(super) has_word_boundary: bool,
}

impl<'a> NfaBuilder<'a> {
    pub(super) fn push_state(&mut self, st: NfaState) -> Result<usize, String> {
        if self.states.len() >= MAX_NFA_STATES {
            return Err("regex pattern too complex".to_string());
        }
        let idx = self.states.len();
        self.states.push(st);
        Ok(idx)
    }

    pub(super) fn patch(&mut self, outs: &[usize], target: usize) {
        for &idx in outs {
            match &mut self.states[idx] {
                NfaState::Step(_, _, t)
                | NfaState::AnchorStart(t)
                | NfaState::AnchorEnd(t)
                | NfaState::WordBoundary { out: t, .. } => *t = target,
                NfaState::Split(_, b) => *b = target,
                NfaState::Match => {}
            }
        }
    }

    pub(super) fn parse_alt(&mut self) -> Result<NfaFrag, String> {
        let mut lhs = self.parse_seq()?;
        while self.pos < self.chars.len() && self.chars[self.pos] == '|' {
            self.pos += 1;
            let rhs = self.parse_seq()?;
            let split = self.push_state(NfaState::Split(lhs.start, rhs.start))?;
            let mut out = lhs.out;
            out.extend(rhs.out);
            lhs = NfaFrag {
                start: split,
                out,
                // Conservatively drop required literal across alternation (zero false negatives).
                lit: LitSummary::empty(),
            };
        }
        Ok(lhs)
    }

    fn parse_seq(&mut self) -> Result<NfaFrag, String> {
        let mut head: Option<NfaFrag> = None;
        while self.pos < self.chars.len() {
            let ch = self.chars[self.pos];
            if ch == ')' || ch == '|' {
                break;
            }
            let frag = self.parse_rep()?;
            head = Some(match head {
                None => frag,
                Some(prev) => {
                    self.patch(&prev.out, frag.start);
                    NfaFrag {
                        start: prev.start,
                        out: frag.out,
                        lit: LitSummary::concat(prev.lit, frag.lit),
                    }
                }
            });
        }
        match head {
            Some(f) => Ok(f),
            None => {
                let s = self.push_state(NfaState::Split(usize::MAX, usize::MAX))?;
                self.states[s] = NfaState::Split(s, s);
                Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                    lit: LitSummary::empty(),
                })
            }
        }
    }

    fn concat_frag(&mut self, acc: Option<NfaFrag>, next: NfaFrag) -> NfaFrag {
        match acc {
            None => next,
            Some(prev) => {
                self.patch(&prev.out, next.start);
                NfaFrag {
                    start: prev.start,
                    out: next.out,
                    lit: LitSummary::concat(prev.lit, next.lit),
                }
            }
        }
    }

    fn make_empty_frag(&mut self) -> Result<NfaFrag, String> {
        let s = self.push_state(NfaState::Split(usize::MAX, usize::MAX))?;
        self.states[s] = NfaState::Split(s, s);
        Ok(NfaFrag {
            start: s,
            out: vec![s],
            lit: LitSummary::empty(),
        })
    }

    fn parse_rep(&mut self) -> Result<NfaFrag, String> {
        let atom_start = self.pos;
        let atom = self.parse_atom()?;
        if self.pos >= self.chars.len() {
            return Ok(atom);
        }
        let op = self.chars[self.pos];
        let frag = match op {
            '*' | '+' | '?' => {
                self.pos += 1;
                if self.pos < self.chars.len() && self.chars[self.pos] == '?' {
                    self.pos += 1;
                }
                let split = self.push_state(NfaState::Split(atom.start, usize::MAX))?;
                match op {
                    '*' => {
                        self.patch(&atom.out, split);
                        NfaFrag {
                            start: split,
                            out: vec![split],
                            lit: LitSummary::empty(),
                        }
                    }
                    '+' => {
                        self.patch(&atom.out, split);
                        NfaFrag {
                            start: atom.start,
                            out: vec![split],
                            lit: atom.lit.one_or_more(),
                        }
                    }
                    _ => {
                        let mut out = atom.out;
                        out.push(split);
                        NfaFrag {
                            start: split,
                            out,
                            lit: LitSummary::empty(),
                        }
                    }
                }
            }
            '{' => {
                let Some((min, max_opt, after_pos)) = self.try_parse_brace_range(self.pos) else {
                    return Ok(atom);
                };
                self.pos = after_pos;
                if self.pos < self.chars.len() && self.chars[self.pos] == '?' {
                    self.pos += 1;
                }
                self.build_counted_rep(atom_start, atom, min, max_opt)?
            }
            _ => atom,
        };
        Ok(frag)
    }

    fn try_parse_brace_range(&self, open: usize) -> Option<(usize, Option<usize>, usize)> {
        let mut p = open + 1;
        let read_num = |idx: &mut usize| -> Option<usize> {
            let start = *idx;
            while *idx < self.chars.len() && self.chars[*idx].is_ascii_digit() {
                *idx += 1;
            }
            (*idx > start)
                .then(|| {
                    self.chars[start..*idx]
                        .iter()
                        .collect::<String>()
                        .parse()
                        .ok()
                })
                .flatten()
        };
        let min = read_num(&mut p)?;
        if p < self.chars.len() && self.chars[p] == '}' {
            return Some((min, Some(min), p + 1));
        }
        if p >= self.chars.len() || self.chars[p] != ',' {
            return None;
        }
        p += 1;
        let max_opt = read_num(&mut p);
        (p < self.chars.len() && self.chars[p] == '}').then_some((min, max_opt, p + 1))
    }

    fn build_counted_rep(
        &mut self,
        atom_start: usize,
        first_atom: NfaFrag,
        min: usize,
        max_opt: Option<usize>,
    ) -> Result<NfaFrag, String> {
        const MAX_REPEAT_BOUND: usize = 64;
        if min > MAX_REPEAT_BOUND || max_opt.is_some_and(|m| m > MAX_REPEAT_BOUND || m < min) {
            return Err("regex repetition count out of bounds".to_string());
        }
        let resume_pos = self.pos;
        if min == 0 && max_opt == Some(0) {
            self.pos = resume_pos;
            return self.make_empty_frag();
        }
        let mut first_slot = Some(first_atom);
        let mut take_atom = |builder: &mut Self| -> Result<NfaFrag, String> {
            if let Some(f) = first_slot.take() {
                return Ok(f);
            }
            let saved = builder.pos;
            builder.pos = atom_start;
            let f = builder.parse_atom()?;
            builder.pos = saved;
            Ok(f)
        };
        let mut acc: Option<NfaFrag> = None;
        for _ in 0..min {
            let f = take_atom(self)?;
            acc = Some(self.concat_frag(acc, f));
        }
        match max_opt {
            None => {
                let star_atom = take_atom(self)?;
                let split = self.push_state(NfaState::Split(star_atom.start, usize::MAX))?;
                self.patch(&star_atom.out, split);
                let tail = NfaFrag {
                    start: split,
                    out: vec![split],
                    lit: LitSummary::empty(),
                };
                acc = Some(self.concat_frag(acc, tail));
            }
            Some(max) => {
                for _ in min..max {
                    let opt_atom = take_atom(self)?;
                    let split = self.push_state(NfaState::Split(opt_atom.start, usize::MAX))?;
                    let mut out = opt_atom.out;
                    out.push(split);
                    let opt_frag = NfaFrag {
                        start: split,
                        out,
                        lit: LitSummary::empty(),
                    };
                    acc = Some(self.concat_frag(acc, opt_frag));
                }
            }
        }
        self.pos = resume_pos;
        match acc {
            Some(frag) => Ok(frag),
            None => self.make_empty_frag(),
        }
    }

    fn parse_atom(&mut self) -> Result<NfaFrag, String> {
        let ch = self.chars[self.pos];
        match ch {
            '*' | '+' | '?' => Err(format!("dangling quantifier `{ch}`")),
            '(' => {
                self.pos += 1;
                let prev_case = self.case_sensitive;
                if self.pos < self.chars.len() && self.chars[self.pos] == '?' {
                    self.pos += 1;
                    if self.pos < self.chars.len()
                        && matches!(self.chars[self.pos], '=' | '!' | '<')
                    {
                        return Err("lookaround assertions are not supported in regex".to_string());
                    }
                    let mut negated = false;
                    while self.pos < self.chars.len() {
                        match self.chars[self.pos] {
                            '-' => {
                                negated = true;
                                self.pos += 1;
                            }
                            'i' => {
                                self.case_sensitive = negated;
                                self.saw_case_toggle = true;
                                self.pos += 1;
                            }
                            ':' => {
                                self.pos += 1;
                                break;
                            }
                            ')' => {
                                self.pos += 1;
                                let s = self.push_state(NfaState::Split(usize::MAX, usize::MAX))?;
                                self.states[s] = NfaState::Split(s, s);
                                return Ok(NfaFrag {
                                    start: s,
                                    out: vec![s],
                                    lit: LitSummary::empty(),
                                });
                            }
                            other => {
                                return Err(format!("unsupported inline regex flag `{other}`"));
                            }
                        }
                    }
                }
                let inner = self.parse_alt()?;
                self.case_sensitive = prev_case;
                if self.pos >= self.chars.len() || self.chars[self.pos] != ')' {
                    return Err("unclosed `(` in regex".to_string());
                }
                self.pos += 1;
                Ok(inner)
            }
            '^' => {
                self.pos += 1;
                let s = self.push_state(NfaState::AnchorStart(usize::MAX))?;
                Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                    lit: LitSummary::empty(),
                })
            }
            '$' => {
                self.pos += 1;
                let s = self.push_state(NfaState::AnchorEnd(usize::MAX))?;
                Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                    lit: LitSummary::empty(),
                })
            }
            '.' => {
                self.pos += 1;
                let s = self.push_state(NfaState::Step(
                    RegexMatcher::Any,
                    self.case_sensitive,
                    usize::MAX,
                ))?;
                Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                    lit: LitSummary::empty(),
                })
            }
            '[' => self.parse_class(),
            '\\' => {
                self.pos += 1;
                if self.pos >= self.chars.len() {
                    return Err("trailing `\\` in regex".to_string());
                }
                let esc = self.chars[self.pos];
                self.pos += 1;
                if matches!(esc, 'b' | 'B') {
                    self.has_word_boundary = true;
                    let s = self.push_state(NfaState::WordBoundary {
                        negated: esc == 'B',
                        out: usize::MAX,
                    })?;
                    return Ok(NfaFrag {
                        start: s,
                        out: vec![s],
                        lit: LitSummary::empty(),
                    });
                }
                let matcher = Self::escape_matcher(esc)?;
                let lit = match matcher {
                    RegexMatcher::Literal(c) => LitSummary::literal(c),
                    _ => LitSummary::empty(),
                };
                let s =
                    self.push_state(NfaState::Step(matcher, self.case_sensitive, usize::MAX))?;
                Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                    lit,
                })
            }
            other => {
                self.pos += 1;
                let s = self.push_state(NfaState::Step(
                    RegexMatcher::Literal(other),
                    self.case_sensitive,
                    usize::MAX,
                ))?;
                Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                    lit: LitSummary::literal(other),
                })
            }
        }
    }

    fn escape_matcher(esc: char) -> Result<RegexMatcher, String> {
        match esc {
            'd' => Ok(RegexMatcher::Digit),
            'D' => Ok(RegexMatcher::NonDigit),
            'w' => Ok(RegexMatcher::Word),
            'W' => Ok(RegexMatcher::NonWord),
            's' => Ok(RegexMatcher::Space),
            'S' => Ok(RegexMatcher::NonSpace),
            't' => Ok(RegexMatcher::Literal('\t')),
            'n' => Ok(RegexMatcher::Literal('\n')),
            'r' => Ok(RegexMatcher::Literal('\r')),
            'x' | 'u' | 'p' | 'P' | 'A' | 'z' | 'Z' | '1'..='9' => {
                Err(format!("unsupported regex escape `\\{esc}`"))
            }
            other => Ok(RegexMatcher::Literal(other)),
        }
    }

    fn parse_class_atom(&mut self) -> Result<RegexMatcher, String> {
        let ch = self.chars[self.pos];
        if ch == '\\' {
            self.pos += 1;
            if self.pos >= self.chars.len() {
                return Err("unclosed `[` in regex".to_string());
            }
            let esc = self.chars[self.pos];
            self.pos += 1;
            Self::escape_matcher(esc)
        } else {
            self.pos += 1;
            Ok(RegexMatcher::Literal(ch))
        }
    }

    fn parse_class(&mut self) -> Result<NfaFrag, String> {
        self.pos += 1;
        let mut negated = false;
        if self.pos < self.chars.len() && self.chars[self.pos] == '^' {
            negated = true;
            self.pos += 1;
        }
        let mut ranges: Vec<(char, char)> = Vec::new();
        let mut shorthands: Vec<RegexMatcher> = Vec::new();
        let mut first = true;
        while self.pos < self.chars.len() {
            let ch = self.chars[self.pos];
            if ch == ']' && !first {
                self.pos += 1;
                let s = self.push_state(NfaState::Step(
                    RegexMatcher::Class {
                        negated,
                        ranges,
                        shorthands,
                    },
                    self.case_sensitive,
                    usize::MAX,
                ))?;
                return Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                    lit: LitSummary::empty(),
                });
            }
            first = false;
            match self.parse_class_atom()? {
                RegexMatcher::Literal(lo) => {
                    if self.pos + 1 < self.chars.len()
                        && self.chars[self.pos] == '-'
                        && self.chars[self.pos + 1] != ']'
                    {
                        self.pos += 1;
                        match self.parse_class_atom()? {
                            RegexMatcher::Literal(hi) => {
                                if hi < lo {
                                    return Err(format!("invalid character range `{lo}-{hi}`"));
                                }
                                ranges.push((lo, hi));
                            }
                            other => {
                                ranges.push((lo, lo));
                                ranges.push(('-', '-'));
                                shorthands.push(other);
                            }
                        }
                    } else {
                        ranges.push((lo, lo));
                    }
                }
                other => shorthands.push(other),
            }
        }
        Err("unclosed `[` in regex".to_string())
    }
}
