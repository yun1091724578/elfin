use super::error::Error;

/// The host supplies remaining allowances, never a fresh cumulative host limit.
#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Caps {
    pub turns: Option<u32>,
    pub tools: Option<u32>,
    pub active_ms: Option<u64>,
    pub cost_microusd: Option<u64>,
}

fn tighter<T: Ord>(a: Option<T>, b: Option<T>) -> Option<T> {
    a.into_iter().chain(b).min()
}

impl Caps {
    pub fn intersect(self, other: Self) -> Self {
        Self {
            turns: tighter(self.turns, other.turns),
            tools: tighter(self.tools, other.tools),
            active_ms: tighter(self.active_ms, other.active_ms),
            cost_microusd: tighter(self.cost_microusd, other.cost_microusd),
        }
    }

    pub(super) fn available(self) -> bool {
        self.turns != Some(0)
            && self.tools != Some(0)
            && self.active_ms != Some(0)
            && self.cost_microusd != Some(0)
    }

    /// Recheck immediately before dispatch. The already reserved Round is not a Turn.
    pub fn dispatch(self, current: Self, elapsed_ms: u64, cleanup_ms: u64) -> Result<Self, Error> {
        if cleanup_ms == 0 {
            return Err(Error::Invalid);
        }
        let mut caps = Self {
            active_ms: self.active_ms.map(|v| v.saturating_sub(elapsed_ms)),
            ..self
        }
        .intersect(current);
        caps.active_ms = Some(
            caps.active_ms
                .ok_or(Error::Invalid)?
                .saturating_sub(cleanup_ms),
        );
        caps.available().then_some(caps).ok_or(Error::Exhausted)
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, PartialEq, Eq)]
pub struct Limits {
    pub rounds: u32,
    pub active_ms: u64,
    pub no_progress: u32,
    pub total_turns: Option<u32>,
    pub total_tools: Option<u32>,
    pub total_cost_microusd: Option<u64>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Usage {
    pub turns: u32,
    pub tools: u32,
    /// Increment since the last successful snapshot, including checks and admission.
    pub active_ms: u64,
    pub cost_microusd: u64,
}

impl Usage {
    pub(super) fn add(self, delta: Self) -> Result<Self, Error> {
        Ok(Self {
            turns: self.turns.checked_add(delta.turns).ok_or(Error::Overflow)?,
            tools: self.tools.checked_add(delta.tools).ok_or(Error::Overflow)?,
            active_ms: self
                .active_ms
                .checked_add(delta.active_ms)
                .ok_or(Error::Overflow)?,
            cost_microusd: self
                .cost_microusd
                .checked_add(delta.cost_microusd)
                .ok_or(Error::Overflow)?,
        })
    }
    pub(super) fn covers(self, known: Self) -> bool {
        self.turns >= known.turns
            && self.tools >= known.tools
            && self.active_ms >= known.active_ms
            && self.cost_microusd >= known.cost_microusd
    }
}

impl Limits {
    pub(super) fn remaining(self, used: Usage) -> Caps {
        Caps {
            turns: self.total_turns.map(|n| n.saturating_sub(used.turns)),
            tools: self.total_tools.map(|n| n.saturating_sub(used.tools)),
            active_ms: Some(self.active_ms.saturating_sub(used.active_ms)),
            cost_microusd: self
                .total_cost_microusd
                .map(|n| n.saturating_sub(used.cost_microusd)),
        }
    }
}
