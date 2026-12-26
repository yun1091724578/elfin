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

mod compiler;
use compiler::NfaState;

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
    find_ascii_ci(haystack, needle_lower, first_lo, first_hi).is_some()
}

#[inline]
pub(crate) fn find_ascii_ci(
    haystack: &[u8],
    needle_lower: &[u8],
    first_lo: u8,
    first_hi: u8,
) -> Option<usize> {
    if needle_lower.is_empty() {
        return Some(0);
    }
    let last_start = haystack.len().checked_sub(needle_lower.len())?;
    let mut pos = 0;
    while pos <= last_start {
        let idx = pos + memchr::memchr2(first_lo, first_hi, &haystack[pos..=last_start])?;
        if haystack[idx..idx + needle_lower.len()].eq_ignore_ascii_case(needle_lower) {
            return Some(idx);
        }
        pos = idx + 1;
    }
    None
}

#[derive(Clone)]
pub(super) enum Prefilter {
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
    pub(super) fn may_match(&self, haystack: &[u8]) -> bool {
        match self {
            Self::None => true,
            Self::SingleByte(b) => memchr::memchr(*b, haystack).is_some(),
            // Unicode case folding can map non-ASCII input (e.g. K) to ASCII.
            Self::SingleByteCi(lo, hi) => {
                !haystack.is_ascii() || memchr::memchr2(*lo, *hi, haystack).is_some()
            }
            Self::Bytes(finder) => finder.find(haystack).is_some(),
            Self::AsciiCi {
                lower,
                first_lo,
                first_hi,
            } => !haystack.is_ascii() || contains_ascii_ci(haystack, lower, *first_lo, *first_hi),
        }
    }
}

pub(super) struct NfaScratch {
    curr: Vec<usize>,
    next: Vec<usize>,
    stack: Vec<usize>,
    seen: Vec<u32>,
    epoch: u32,
}

impl NfaScratch {
    pub(super) fn new(num_states: usize) -> Self {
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
    pub(super) fn new(num_states: usize, max_dfa_states: usize) -> Self {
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
    has_word_boundary: bool,
    pub(super) prefilter: Prefilter,
}

impl SimpleRegex {
    pub(crate) fn compile(pattern: &str, case_sensitive: bool) -> Result<Self, String> {
        let chars: Vec<char> = pattern.chars().collect();
        let mut builder = compiler::NfaBuilder {
            chars: &chars,
            pos: 0,
            states: Vec::new(),
            case_sensitive,
            saw_case_toggle: false,
            has_word_boundary: false,
        };
        let frag = builder.parse_alt()?;
        if builder.pos != chars.len() {
            return Err(format!("unexpected `{}` in regex", chars[builder.pos]));
        }
        let match_state = builder.push_state(NfaState::Match)?;
        builder.patch(&frag.out, match_state);
        let prefilter =
            Prefilter::build(&frag.lit.best, case_sensitive && !builder.saw_case_toggle);
        Ok(Self {
            states: builder.states,
            start: frag.start,
            match_state,
            has_word_boundary: builder.has_word_boundary,
            prefilter,
        })
    }

    pub(crate) fn new_exec_state(&self) -> RegexExecState {
        RegexExecState::new(self.states.len(), MAX_DFA_STATES)
    }

    #[cfg(test)]
    pub(super) fn num_states(&self) -> usize {
        self.states.len()
    }

    #[inline]
    pub(crate) fn may_match_bytes(&self, haystack: &[u8]) -> bool {
        self.prefilter.may_match(haystack)
    }

    #[inline]
    pub(crate) fn is_match(&self, text: &str, exec: &mut RegexExecState) -> bool {
        if !self.may_match_bytes(text.as_bytes()) {
            return false;
        }
        if !self.has_word_boundary && !text.is_empty() && !exec.dfa.overflowed && text.is_ascii() {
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
                    if let NfaState::Step(ref matcher, case_sens, target) = self.states[st as usize]
                    {
                        if matcher.matches(ch, case_sens) && exec.scratch.seen[target] != ep {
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
        at_word_boundary: bool,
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
                NfaState::WordBoundary { negated, out }
                    if (at_word_boundary != negated) && scratch.seen[out] != ep =>
                {
                    scratch.seen[out] = ep;
                    scratch.curr.push(out);
                    scratch.stack.push(out);
                }
                _ => {}
            }
        }
        false
    }

    // Seeds stay ordered by starting byte. The first visit to a state at this
    // position dominates every later start, including through epsilon cycles.
    pub(crate) fn find_first_match_range(
        &self,
        line: &str,
        state: &mut RegexExecState,
    ) -> Option<std::ops::Range<usize>> {
        let scratch = &mut state.scratch;
        let (mut seeds, mut next) = (Vec::new(), Vec::new());
        let mut best: Option<std::ops::Range<usize>> = None;
        let mut prev_word = false;
        for (pos, ch) in line
            .char_indices()
            .map(|(i, c)| (i, Some(c)))
            .chain(std::iter::once((line.len(), None)))
        {
            let word = ch.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
            let epoch = scratch.next_epoch();
            scratch.stack.clear();
            if best.is_none() {
                seeds.push((self.start, pos));
            }
            for (seed, start) in seeds.drain(..) {
                if best.as_ref().is_some_and(|r| r.start <= start) {
                    break;
                }
                scratch.stack.push(seed);
                while let Some(idx) = scratch.stack.pop() {
                    if scratch.seen[idx] == epoch {
                        continue;
                    }
                    scratch.seen[idx] = epoch;
                    match self.states[idx] {
                        NfaState::Match => {
                            best = Some(start..pos);
                            scratch.stack.clear();
                            break;
                        }
                        NfaState::Split(a, b) => scratch.stack.extend([a, b]),
                        NfaState::AnchorStart(out) if pos == 0 => scratch.stack.push(out),
                        NfaState::AnchorEnd(out) if ch.is_none() => scratch.stack.push(out),
                        NfaState::WordBoundary { negated, out }
                            if (prev_word != word) != negated =>
                        {
                            scratch.stack.push(out)
                        }
                        NfaState::Step(ref m, cs, out) if ch.is_some_and(|c| m.matches(c, cs)) => {
                            next.push((out, start))
                        }
                        _ => {}
                    }
                }
            }
            if best.is_some() && next.is_empty() {
                break;
            }
            std::mem::swap(&mut seeds, &mut next);
            prev_word = word;
        }
        best
    }

    pub(super) fn is_match_nfa(&self, text: &str, scratch: &mut NfaScratch) -> bool {
        scratch.curr.clear();
        let mut iter = text.chars();
        let mut at_start = true;
        let mut prev_is_word = false;
        loop {
            let next_ch = iter.next();
            let at_end = next_ch.is_none();
            let next_is_word = next_ch.is_some_and(|c| c.is_ascii_alphanumeric() || c == '_');
            let at_word_boundary = prev_is_word != next_is_word;
            if self.epsilon_closure_into_curr(scratch, at_start, at_end, at_word_boundary) {
                return true;
            }
            let Some(ch) = next_ch else {
                break;
            };
            let ep = scratch.next_epoch();
            scratch.next.clear();
            for &idx in &scratch.curr {
                if let NfaState::Step(ref matcher, case_sens, target) = self.states[idx] {
                    if matcher.matches(ch, case_sens) && scratch.seen[target] != ep {
                        scratch.seen[target] = ep;
                        scratch.next.push(target);
                    }
                }
            }
            std::mem::swap(&mut scratch.curr, &mut scratch.next);
            at_start = false;
            prev_is_word = next_is_word;
        }
        false
    }
}
