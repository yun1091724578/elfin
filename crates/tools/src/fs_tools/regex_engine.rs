//! Zero-allocation Thompson NFA + provably-mandatory literal prefilter + bounded Lazy DFA
//! for `search_files` (`elfin-tools`).
//!
//! Invariants:
//! - Soundness (zero false negatives): `RequiredLiteral` is extracted only when every accepting
//!   path through the regex AST is guaranteed to contain that literal (`Alt`, `*`, `?` clear it).
//! - Memory safety & bounded footprint: `LazyDfa` caps its state table at `MAX_DFA_STATES = 1024`
//!   (~256 KiB max) with deterministic fallback to the zero-allocation Thompson NFA on overflow
//!   or non-ASCII input (zero eviction thrashing).

use std::collections::HashMap;

const MAX_NFA_STATES: usize = 512;
const MAX_DFA_STATES: usize = 1024;
const DFA_UNKNOWN: u16 = u16::MAX;
const DFA_MATCH: u16 = u16::MAX - 1;

#[inline]
pub(crate) fn contains_ascii_ci(
    haystack: &[u8],
    needle_lower: &[u8],
    first_lo: u8,
    first_hi: u8,
) -> bool {
    if needle_lower.is_empty() {
        return true;
    }
    if haystack.len() < needle_lower.len() {
        return false;
    }
    let last_start = haystack.len() - needle_lower.len();
    let mut pos = 0usize;
    while pos <= last_start {
        let Some(rel) = memchr::memchr2(first_lo, first_hi, &haystack[pos..=last_start]) else {
            return false;
        };
        let idx = pos + rel;
        if haystack[idx..idx + needle_lower.len()].eq_ignore_ascii_case(needle_lower) {
            return true;
        }
        pos = idx + 1;
    }
    false
}

#[derive(Clone)]
enum RegexMatcher {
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
    fn matches(&self, ch: char, case_sensitive: bool) -> bool {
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
                        } else {
                            let cl = ch.to_ascii_lowercase();
                            let cu = ch.to_ascii_uppercase();
                            let lo_l = lo.to_ascii_lowercase();
                            let hi_l = hi.to_ascii_lowercase();
                            if (cl >= lo_l && cl <= hi_l) || (cu >= lo && cu <= hi) {
                                hit = true;
                                break;
                            }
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

enum NfaState {
    Match,
    Split(usize, usize),
    Step(RegexMatcher, usize),
    AnchorStart(usize),
    AnchorEnd(usize),
}

#[derive(Clone, Default)]
struct LitSummary {
    best: String,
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

struct NfaFrag {
    start: usize,
    out: Vec<usize>,
    lit: LitSummary,
}

enum Prefilter {
    None,
    SingleByte(u8),
    SingleByteCi(u8, u8),
    Bytes(Box<memchr::memmem::Finder<'static>>),
    AsciiCi {
        lower: Vec<u8>,
        first_lo: u8,
        first_hi: u8,
    },
}

impl Prefilter {
    fn build(required: &str, case_sensitive: bool) -> Self {
        if required.is_empty() {
            return Self::None;
        }
        if case_sensitive {
            let bytes = required.as_bytes();
            if bytes.len() == 1 {
                Self::SingleByte(bytes[0])
            } else {
                Self::Bytes(Box::new(memchr::memmem::Finder::new(bytes).into_owned()))
            }
        } else if required.is_ascii() {
            let lower: Vec<u8> = required.bytes().map(|b| b.to_ascii_lowercase()).collect();
            let first_lo = lower[0];
            let first_hi = first_lo.to_ascii_uppercase();
            if lower.len() == 1 {
                Self::SingleByteCi(first_lo, first_hi)
            } else {
                Self::AsciiCi {
                    lower,
                    first_lo,
                    first_hi,
                }
            }
        } else {
            Self::None
        }
    }

    #[inline]
    fn may_match(&self, haystack: &[u8]) -> bool {
        match self {
            Self::None => true,
            Self::SingleByte(b) => memchr::memchr(*b, haystack).is_some(),
            Self::SingleByteCi(lo, hi) => memchr::memchr2(*lo, *hi, haystack).is_some(),
            Self::Bytes(finder) => finder.find(haystack).is_some(),
            Self::AsciiCi {
                lower,
                first_lo,
                first_hi,
            } => contains_ascii_ci(haystack, lower, *first_lo, *first_hi),
        }
    }
}

pub(crate) struct NfaScratch {
    curr: Vec<usize>,
    next: Vec<usize>,
    stack: Vec<usize>,
    seen: Vec<u32>,
    epoch: u32,
}

impl NfaScratch {
    fn new(num_states: usize) -> Self {
        Self {
            curr: Vec::with_capacity(num_states.min(32)),
            next: Vec::with_capacity(num_states.min(32)),
            stack: Vec::with_capacity(num_states.min(32)),
            seen: vec![0; num_states],
            epoch: 0,
        }
    }

    #[inline]
    fn next_epoch(&mut self) -> u32 {
        if self.epoch == u32::MAX {
            self.seen.fill(0);
            self.epoch = 1;
        } else {
            self.epoch += 1;
        }
        self.epoch
    }
}

struct LazyDfa {
    max_states: usize,
    overflowed: bool,
    start_state: Option<u16>,
    start_matches_immediately: bool,
    state_sets: Vec<Vec<u16>>,
    state_map: HashMap<Vec<u16>, u16>,
    /// Flat transition table: `trans[state * 128 + ascii_byte]`.
    trans: Vec<u16>,
    /// Cached `at_end` match verdict per DFA state (`None` = not yet computed).
    end_match: Vec<Option<bool>>,
}

impl LazyDfa {
    fn new(max_states: usize) -> Self {
        Self {
            max_states: max_states.clamp(2, (u16::MAX - 2) as usize),
            overflowed: false,
            start_state: None,
            start_matches_immediately: false,
            state_sets: Vec::new(),
            state_map: HashMap::new(),
            trans: Vec::new(),
            end_match: Vec::new(),
        }
    }

    fn intern_state(&mut self, nfa_set: Vec<u16>) -> Option<u16> {
        if let Some(&id) = self.state_map.get(&nfa_set) {
            return Some(id);
        }
        if self.state_sets.len() >= self.max_states {
            self.overflowed = true;
            return None;
        }
        let id = self.state_sets.len() as u16;
        self.state_map.insert(nfa_set.clone(), id);
        self.state_sets.push(nfa_set);
        self.trans.resize(self.trans.len() + 128, DFA_UNKNOWN);
        self.end_match.push(None);
        Some(id)
    }
}

pub(crate) struct RegexExecState {
    scratch: NfaScratch,
    dfa: LazyDfa,
}

impl RegexExecState {
    fn new(num_states: usize, max_dfa_states: usize) -> Self {
        Self {
            scratch: NfaScratch::new(num_states),
            dfa: LazyDfa::new(max_dfa_states),
        }
    }
}

pub(crate) struct SimpleRegex {
    states: Vec<NfaState>,
    start: usize,
    match_state: usize,
    case_sensitive: bool,
    prefilter: Prefilter,
}

impl SimpleRegex {
    pub(crate) fn compile(pattern: &str, case_sensitive: bool) -> Result<Self, String> {
        let chars: Vec<char> = pattern.chars().collect();
        let mut builder = NfaBuilder {
            chars: &chars,
            pos: 0,
            states: Vec::new(),
        };
        let frag = builder.parse_alt()?;
        if builder.pos != chars.len() {
            return Err(format!("unexpected `{}` in regex", chars[builder.pos]));
        }
        let match_state = builder.push_state(NfaState::Match)?;
        builder.patch(&frag.out, match_state);
        let prefilter = Prefilter::build(&frag.lit.best, case_sensitive);
        Ok(Self {
            states: builder.states,
            start: frag.start,
            match_state,
            case_sensitive,
            prefilter,
        })
    }

    pub(crate) fn new_exec_state(&self) -> RegexExecState {
        RegexExecState::new(self.states.len(), MAX_DFA_STATES)
    }

    #[inline]
    pub(crate) fn is_match(&self, text: &str, exec: &mut RegexExecState) -> bool {
        if !self.prefilter.may_match(text.as_bytes()) {
            return false;
        }
        if !text.is_empty() && !exec.dfa.overflowed && text.is_ascii() {
            if let Some(hit) = self.try_match_ascii_dfa(text.as_bytes(), exec) {
                return hit;
            }
        }
        self.is_match_nfa(text, &mut exec.scratch)
    }

    fn compute_closure_sorted(
        &self,
        seed: &[u16],
        include_start: bool,
        at_start: bool,
        at_end: bool,
        scratch: &mut NfaScratch,
    ) -> (bool, Vec<u16>) {
        let ep = scratch.next_epoch();
        scratch.curr.clear();
        scratch.stack.clear();
        for &st in seed {
            let idx = st as usize;
            if scratch.seen[idx] != ep {
                scratch.seen[idx] = ep;
                scratch.curr.push(idx);
                scratch.stack.push(idx);
            }
        }
        if include_start && scratch.seen[self.start] != ep {
            scratch.seen[self.start] = ep;
            scratch.curr.push(self.start);
            scratch.stack.push(self.start);
        }
        let mut matched = false;
        while let Some(idx) = scratch.stack.pop() {
            if idx == self.match_state {
                matched = true;
            }
            match self.states[idx] {
                NfaState::Split(a, b) => {
                    for target in [a, b] {
                        if scratch.seen[target] != ep {
                            scratch.seen[target] = ep;
                            scratch.curr.push(target);
                            scratch.stack.push(target);
                        }
                    }
                }
                NfaState::AnchorStart(target) if at_start && scratch.seen[target] != ep => {
                    scratch.seen[target] = ep;
                    scratch.curr.push(target);
                    scratch.stack.push(target);
                }
                NfaState::AnchorEnd(target) if at_end && scratch.seen[target] != ep => {
                    scratch.seen[target] = ep;
                    scratch.curr.push(target);
                    scratch.stack.push(target);
                }
                _ => {}
            }
        }
        let mut out: Vec<u16> = scratch.curr.iter().map(|&i| i as u16).collect();
        out.sort_unstable();
        (matched, out)
    }

    fn try_match_ascii_dfa(&self, bytes: &[u8], exec: &mut RegexExecState) -> Option<bool> {
        let mut cur = match exec.dfa.start_state {
            Some(s) => {
                if exec.dfa.start_matches_immediately {
                    return Some(true);
                }
                s
            }
            None => {
                let (matched, set) =
                    self.compute_closure_sorted(&[], true, true, false, &mut exec.scratch);
                if matched {
                    exec.dfa.start_matches_immediately = true;
                    exec.dfa.start_state = Some(0);
                    return Some(true);
                }
                let id = exec.dfa.intern_state(set)?;
                exec.dfa.start_state = Some(id);
                id
            }
        };

        for &b in bytes {
            let slot = (cur as usize) * 128 + (b as usize);
            let mut next = exec.dfa.trans[slot];
            if next == DFA_UNKNOWN {
                let ch = b as char;
                let ep = exec.scratch.next_epoch();
                exec.scratch.next.clear();
                for &st in &exec.dfa.state_sets[cur as usize] {
                    if let NfaState::Step(ref matcher, target) = self.states[st as usize] {
                        if matcher.matches(ch, self.case_sensitive)
                            && exec.scratch.seen[target] != ep
                        {
                            exec.scratch.seen[target] = ep;
                            exec.scratch.next.push(target);
                        }
                    }
                }
                let seed: Vec<u16> = exec.scratch.next.iter().map(|&i| i as u16).collect();
                let (matched, set) =
                    self.compute_closure_sorted(&seed, true, false, false, &mut exec.scratch);
                next = if matched {
                    DFA_MATCH
                } else {
                    exec.dfa.intern_state(set)?
                };
                exec.dfa.trans[slot] = next;
            }
            if next == DFA_MATCH {
                return Some(true);
            }
            cur = next;
        }

        if let Some(end_hit) = exec.dfa.end_match[cur as usize] {
            return Some(end_hit);
        }
        let seed = exec.dfa.state_sets[cur as usize].clone();
        let (end_hit, _) = self.compute_closure_sorted(&seed, true, false, true, &mut exec.scratch);
        exec.dfa.end_match[cur as usize] = Some(end_hit);
        Some(end_hit)
    }

    #[inline]
    fn epsilon_closure_into_curr(
        &self,
        scratch: &mut NfaScratch,
        at_start: bool,
        at_end: bool,
    ) -> bool {
        let ep = scratch.next_epoch();
        scratch.stack.clear();
        let mut write_idx = 0usize;
        for i in 0..scratch.curr.len() {
            let st = scratch.curr[i];
            if scratch.seen[st] != ep {
                scratch.seen[st] = ep;
                scratch.curr[write_idx] = st;
                write_idx += 1;
                scratch.stack.push(st);
            }
        }
        scratch.curr.truncate(write_idx);
        if scratch.seen[self.start] != ep {
            scratch.seen[self.start] = ep;
            scratch.curr.push(self.start);
            scratch.stack.push(self.start);
        }

        while let Some(idx) = scratch.stack.pop() {
            if idx == self.match_state {
                return true;
            }
            match self.states[idx] {
                NfaState::Split(a, b) => {
                    for target in [a, b] {
                        if scratch.seen[target] != ep {
                            scratch.seen[target] = ep;
                            scratch.curr.push(target);
                            scratch.stack.push(target);
                        }
                    }
                }
                NfaState::AnchorStart(target) if at_start && scratch.seen[target] != ep => {
                    scratch.seen[target] = ep;
                    scratch.curr.push(target);
                    scratch.stack.push(target);
                }
                NfaState::AnchorEnd(target) if at_end && scratch.seen[target] != ep => {
                    scratch.seen[target] = ep;
                    scratch.curr.push(target);
                    scratch.stack.push(target);
                }
                _ => {}
            }
        }
        false
    }

    fn is_match_nfa(&self, text: &str, scratch: &mut NfaScratch) -> bool {
        scratch.curr.clear();
        let mut iter = text.chars();
        let mut at_start = true;
        loop {
            let next_ch = iter.next();
            let at_end = next_ch.is_none();
            if self.epsilon_closure_into_curr(scratch, at_start, at_end) {
                return true;
            }
            let Some(ch) = next_ch else {
                break;
            };
            let ep = scratch.next_epoch();
            scratch.next.clear();
            for &idx in &scratch.curr {
                if let NfaState::Step(ref matcher, target) = self.states[idx] {
                    if matcher.matches(ch, self.case_sensitive) && scratch.seen[target] != ep {
                        scratch.seen[target] = ep;
                        scratch.next.push(target);
                    }
                }
            }
            std::mem::swap(&mut scratch.curr, &mut scratch.next);
            at_start = false;
        }
        false
    }
}

struct NfaBuilder<'a> {
    chars: &'a [char],
    pos: usize,
    states: Vec<NfaState>,
}

impl<'a> NfaBuilder<'a> {
    fn push_state(&mut self, st: NfaState) -> Result<usize, String> {
        if self.states.len() >= MAX_NFA_STATES {
            return Err("regex pattern too complex".to_string());
        }
        let idx = self.states.len();
        self.states.push(st);
        Ok(idx)
    }

    fn patch(&mut self, outs: &[usize], target: usize) {
        for &idx in outs {
            match &mut self.states[idx] {
                NfaState::Step(_, t) | NfaState::AnchorStart(t) | NfaState::AnchorEnd(t) => {
                    *t = target
                }
                NfaState::Split(_, b) => *b = target,
                NfaState::Match => {}
            }
        }
    }

    fn parse_alt(&mut self) -> Result<NfaFrag, String> {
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

    fn parse_rep(&mut self) -> Result<NfaFrag, String> {
        let atom = self.parse_atom()?;
        if self.pos < self.chars.len() {
            match self.chars[self.pos] {
                '*' => {
                    self.pos += 1;
                    let split = self.push_state(NfaState::Split(atom.start, usize::MAX))?;
                    self.patch(&atom.out, split);
                    return Ok(NfaFrag {
                        start: split,
                        out: vec![split],
                        lit: LitSummary::empty(),
                    });
                }
                '+' => {
                    self.pos += 1;
                    let split = self.push_state(NfaState::Split(atom.start, usize::MAX))?;
                    self.patch(&atom.out, split);
                    return Ok(NfaFrag {
                        start: atom.start,
                        out: vec![split],
                        lit: atom.lit.one_or_more(),
                    });
                }
                '?' => {
                    self.pos += 1;
                    let split = self.push_state(NfaState::Split(atom.start, usize::MAX))?;
                    let mut out = atom.out;
                    out.push(split);
                    return Ok(NfaFrag {
                        start: split,
                        out,
                        lit: LitSummary::empty(),
                    });
                }
                _ => {}
            }
        }
        Ok(atom)
    }

    fn parse_atom(&mut self) -> Result<NfaFrag, String> {
        let ch = self.chars[self.pos];
        match ch {
            '*' | '+' | '?' => Err(format!("dangling quantifier `{ch}`")),
            '(' => {
                self.pos += 1;
                let inner = self.parse_alt()?;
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
                let s = self.push_state(NfaState::Step(RegexMatcher::Any, usize::MAX))?;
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
                let matcher = Self::escape_matcher(esc);
                let lit = match matcher {
                    RegexMatcher::Literal(c) => LitSummary::literal(c),
                    _ => LitSummary::empty(),
                };
                let s = self.push_state(NfaState::Step(matcher, usize::MAX))?;
                Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                    lit,
                })
            }
            other => {
                self.pos += 1;
                let s =
                    self.push_state(NfaState::Step(RegexMatcher::Literal(other), usize::MAX))?;
                Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                    lit: LitSummary::literal(other),
                })
            }
        }
    }

    fn escape_matcher(esc: char) -> RegexMatcher {
        match esc {
            'd' => RegexMatcher::Digit,
            'D' => RegexMatcher::NonDigit,
            'w' => RegexMatcher::Word,
            'W' => RegexMatcher::NonWord,
            's' => RegexMatcher::Space,
            'S' => RegexMatcher::NonSpace,
            't' => RegexMatcher::Literal('\t'),
            'n' => RegexMatcher::Literal('\n'),
            'r' => RegexMatcher::Literal('\r'),
            other => RegexMatcher::Literal(other),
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
                    usize::MAX,
                ))?;
                return Ok(NfaFrag {
                    start: s,
                    out: vec![s],
                    lit: LitSummary::empty(),
                });
            }
            first = false;
            if ch == '\\' {
                self.pos += 1;
                if self.pos >= self.chars.len() {
                    return Err("unclosed `[` in regex".to_string());
                }
                let esc = self.chars[self.pos];
                self.pos += 1;
                match Self::escape_matcher(esc) {
                    RegexMatcher::Literal(lit) => ranges.push((lit, lit)),
                    other => shorthands.push(other),
                }
                continue;
            }
            self.pos += 1;
            if self.pos + 1 < self.chars.len()
                && self.chars[self.pos] == '-'
                && self.chars[self.pos + 1] != ']'
            {
                let hi = self.chars[self.pos + 1];
                if hi < ch {
                    return Err(format!("invalid character range `{ch}-{hi}`"));
                }
                self.pos += 2;
                ranges.push((ch, hi));
            } else {
                ranges.push((ch, ch));
            }
        }
        Err("unclosed `[` in regex".to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn required_literal_soundness_respects_alternation_and_quantifiers() {
        let alt = SimpleRegex::compile("alpha|beta", true).expect("compile");
        assert!(matches!(alt.prefilter, Prefilter::None));

        let star = SimpleRegex::compile("(NEEDLE)*", true).expect("compile");
        assert!(matches!(star.prefilter, Prefilter::None));

        let plus =
            SimpleRegex::compile("(alpha|beta).*NEEDLE_TOKEN_[0-9]+", true).expect("compile");
        assert!(matches!(plus.prefilter, Prefilter::Bytes(_)));
        assert!(!plus.prefilter.may_match(b"alpha beta gamma"));
        assert!(plus.prefilter.may_match(b"xx NEEDLE_TOKEN_99"));
    }

    #[test]
    fn lazy_dfa_state_cap_overflow_falls_back_deterministically_to_nfa() {
        let re = SimpleRegex::compile("([a-z0-9_]+|alpha|beta)+_[0-9]+", true).expect("compile");
        let mut tiny_exec = RegexExecState::new(re.states.len(), 2);
        let inputs = [
            "alpha_beta_gamma_123",
            "no_match_here",
            "xyz_999",
            "___0",
            "plain_text",
        ];
        for s in inputs {
            let expected = re.is_match_nfa(s, &mut NfaScratch::new(re.states.len()));
            let actual = re.is_match(s, &mut tiny_exec);
            assert_eq!(actual, expected, "mismatch on `{s}` after DFA cap overflow");
        }
        assert!(
            tiny_exec.dfa.overflowed,
            "tiny DFA cap=2 must overflow and exercise deterministic NFA fallback"
        );
    }

    #[test]
    fn required_literal_tie_breaker_prefers_rarer_byte_over_common_separators() {
        let re = SimpleRegex::compile(
            r"([a-z0-9_]+|alpha|beta|gamma|delta)+_[0-9]+@[a-z]+\.(rs|toml|md)",
            true,
        )
        .expect("compile");
        assert!(
            matches!(re.prefilter, Prefilter::SingleByte(b'@')),
            "expected `@` to win over `_` and `.` among 1-byte mandatory literals"
        );

        let longer = SimpleRegex::compile(r"[a-z]+@[0-9]+_token", true).expect("compile");
        assert!(
            matches!(longer.prefilter, Prefilter::Bytes(_)),
            "longer mandatory literal `_token` must still beat shorter rare byte `@`"
        );
    }
}
