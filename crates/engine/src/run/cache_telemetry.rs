//! Per-run prompt KV-cache miss attribution and compaction-thrash telemetry.
//!
//! Modeled after iCode's `PromptCacheTelemetry`: between compactions a conversation is strictly
//! append-only, so each request should read the previous request's prefix from provider cache.
//! Attributed misses and compaction thrashing are emitted as strongly typed [`AgentEvent`]
//! lifecycle events through `EventSink` (and bridged onto Corin topics via `CorinEventObserver`).

use elfin_ir::PromptCacheMissCause;
use std::collections::VecDeque;
use tokio::time::{Duration, Instant};

/// Minimum uncached shortfall before classifying a prompt-cache miss (providers cache whole blocks).
pub(crate) const CACHE_MISS_MIN_TOKENS: u64 = 1_024;
/// Minimum idle gap between consecutive requests before attributing a miss to upstream cache TTL.
pub(crate) const CACHE_IDLE_TTL: Duration = Duration::from_secs(300);
/// Number of prefix rewrites within `THRASH_WINDOW_TURNS` that indicates compaction thrashing.
pub(crate) const THRASH_REWRITES: usize = 3;
/// Sliding turn window for compaction-thrash detection.
pub(crate) const THRASH_WINDOW_TURNS: u32 = 10;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct PromptCacheMiss {
    pub(crate) cause: PromptCacheMissCause,
    pub(crate) missed_tokens: u64,
    pub(crate) prompt_tokens: u64,
    pub(crate) previous_prompt_tokens: u64,
    pub(crate) cache_read_tokens: u64,
}

#[derive(Debug, Default)]
pub(crate) struct PromptCacheTelemetry {
    previous_prompt_tokens: Option<u64>,
    previous_sent_at: Option<Instant>,
    prefix_rewritten: bool,
    cache_seen: bool,
    last_rewrite_turn: Option<u32>,
    rewrite_turns: VecDeque<u32>,
}

impl PromptCacheTelemetry {
    /// Record that the next request's prefix changed (due to compaction or recovery stripping).
    /// Returns the triggering turn numbers if `>= THRASH_REWRITES` rewrites occurred within
    /// `THRASH_WINDOW_TURNS` turns.
    pub(crate) fn note_prefix_rewrite(&mut self, turn: u32) -> Option<Vec<u32>> {
        self.prefix_rewritten = true;
        if self.last_rewrite_turn == Some(turn) {
            return None;
        }
        self.last_rewrite_turn = Some(turn);
        if self.rewrite_turns.back().is_some_and(|&last| turn < last) {
            self.rewrite_turns.clear();
        }
        self.rewrite_turns.push_back(turn);
        while self
            .rewrite_turns
            .front()
            .is_some_and(|&oldest| turn.saturating_sub(oldest) >= THRASH_WINDOW_TURNS)
        {
            self.rewrite_turns.pop_front();
        }
        if self.rewrite_turns.len() < THRASH_REWRITES {
            return None;
        }
        let thrash: Vec<u32> = self.rewrite_turns.drain(..).collect();
        Some(thrash)
    }

    /// Observe a completed response's prompt usage against the preceding request.
    /// Returns `Some(PromptCacheMiss)` when the cache shortfall exceeds `CACHE_MISS_MIN_TOKENS`.
    pub(crate) fn observe_response(
        &mut self,
        prompt_tokens: u64,
        cache_read_tokens: u64,
        sent_at: Instant,
    ) -> Option<PromptCacheMiss> {
        if prompt_tokens == 0 {
            return None;
        }
        let previous = self.previous_prompt_tokens.replace(prompt_tokens);
        let previous_sent_at = self.previous_sent_at.replace(sent_at);
        let rewritten = std::mem::take(&mut self.prefix_rewritten);
        if cache_read_tokens > 0 {
            self.cache_seen = true;
        }
        let prev_prompt = previous?;
        if !self.cache_seen {
            return None;
        }
        let missed = prev_prompt
            .min(prompt_tokens)
            .saturating_sub(cache_read_tokens);
        if missed <= CACHE_MISS_MIN_TOKENS {
            return None;
        }
        let cause = if rewritten {
            PromptCacheMissCause::Compaction
        } else if previous_sent_at
            .is_some_and(|prev_at| sent_at.saturating_duration_since(prev_at) > CACHE_IDLE_TTL)
        {
            PromptCacheMissCause::Idle
        } else {
            PromptCacheMissCause::Unknown
        };
        Some(PromptCacheMiss {
            cause,
            missed_tokens: missed,
            prompt_tokens,
            previous_prompt_tokens: prev_prompt,
            cache_read_tokens,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn classifies_compaction_idle_and_unknown_cache_misses_and_detects_thrash() {
        let mut tel = PromptCacheTelemetry::default();
        let t0 = Instant::now();

        // Turn 1: cold request (no prior prompt) -> no miss.
        assert!(tel.observe_response(20_000, 0, t0).is_none());
        // Turn 2: warm cache hit -> activates `cache_seen`, no miss.
        assert!(tel
            .observe_response(25_000, 19_500, t0 + Duration::from_secs(5))
            .is_none());

        // Turn 3: unexplained sudden drop to 0 cache_read -> Unknown alarm.
        let unknown = tel
            .observe_response(30_000, 0, t0 + Duration::from_secs(10))
            .expect("expected unknown cache miss");
        assert_eq!(unknown.cause, PromptCacheMissCause::Unknown);
        assert_eq!(unknown.missed_tokens, 25_000);

        // Turn 4: compaction rewrite -> classified as Compaction.
        assert!(tel.note_prefix_rewrite(4).is_none());
        let comp = tel
            .observe_response(12_000, 0, t0 + Duration::from_secs(15))
            .expect("expected compaction cache miss");
        assert_eq!(comp.cause, PromptCacheMissCause::Compaction);
        assert_eq!(comp.missed_tokens, 12_000);

        // Turn 5: > 300s idle gap -> classified as Idle.
        let idle = tel
            .observe_response(14_000, 0, t0 + Duration::from_secs(330))
            .expect("expected idle cache miss");
        assert_eq!(idle.cause, PromptCacheMissCause::Idle);

        // Thrash detection: 3 rewrites within 10 turns triggers once and drains window.
        assert!(tel.note_prefix_rewrite(6).is_none());
        let thrash = tel
            .note_prefix_rewrite(9)
            .expect("3 rewrites at turns 4,6,9 must trigger thrash");
        assert_eq!(thrash, vec![4, 6, 9]);
        assert!(tel.note_prefix_rewrite(10).is_none());
    }
}
