use crate::types::{ReasoningEffort, WireStreamOptions};
use serde::{Deserialize, Serialize};

/// User-facing reasoning control: explicit `off` (suppresses reasoning on the wire)
/// or an explicit effort tier. `Option::None` leaves provider/model defaults intact.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReasoningSetting {
    Off,
    Minimal,
    Low,
    Medium,
    High,
    #[serde(rename = "xhigh", alias = "x_high")]
    XHigh,
    Max,
}

impl ReasoningSetting {
    /// Parse a CLI / slash-command reasoning value.
    ///
    /// - `"default" | "auto" | "reset"` -> `Ok(None)` (leave provider/model default intact)
    /// - `"off" | "none"` -> `Ok(Some(Self::Off))` (explicitly suppress reasoning on the wire)
    /// - `"minimal" | "low" | "medium" | "med" | "high" | "xhigh" | "max"` -> explicit effort tier
    pub fn parse_cli(raw: &str) -> Result<Option<Self>, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "default" | "auto" | "reset" => Ok(None),
            "off" | "none" => Ok(Some(Self::Off)),
            "minimal" => Ok(Some(Self::Minimal)),
            "low" => Ok(Some(Self::Low)),
            "medium" | "med" => Ok(Some(Self::Medium)),
            "high" => Ok(Some(Self::High)),
            "xhigh" => Ok(Some(Self::XHigh)),
            "max" => Ok(Some(Self::Max)),
            other => Err(format!(
                "unknown reasoning level `{other}` (expected default, off, minimal, low, medium, high, xhigh, or max)"
            )),
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Off => "off",
            Self::Minimal => "minimal",
            Self::Low => "low",
            Self::Medium => "medium",
            Self::High => "high",
            Self::XHigh => "xhigh",
            Self::Max => "max",
        }
    }

    pub fn effort(self) -> Option<ReasoningEffort> {
        match self {
            Self::Off => None,
            Self::Minimal => Some(ReasoningEffort::Minimal),
            Self::Low => Some(ReasoningEffort::Low),
            Self::Medium => Some(ReasoningEffort::Medium),
            Self::High => Some(ReasoningEffort::High),
            Self::XHigh => Some(ReasoningEffort::XHigh),
            Self::Max => Some(ReasoningEffort::Max),
        }
    }

    /// Apply this user-facing setting onto provider [`WireStreamOptions`] (SSOT).
    pub fn apply_to(setting: Option<Self>, options: &mut WireStreamOptions) {
        match setting {
            None => {}
            Some(Self::Off) => {
                options.reasoning_effort = None;
                options.disable_reasoning = true;
            }
            Some(tier) => {
                options.reasoning_effort = tier.effort();
                options.disable_reasoning = false;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_cli_distinguishes_default_off_and_effort_tiers() {
        assert_eq!(ReasoningSetting::parse_cli("default").unwrap(), None);
        assert_eq!(ReasoningSetting::parse_cli("auto").unwrap(), None);
        assert_eq!(ReasoningSetting::parse_cli("reset").unwrap(), None);
        assert_eq!(
            ReasoningSetting::parse_cli("off").unwrap(),
            Some(ReasoningSetting::Off)
        );
        assert_eq!(
            ReasoningSetting::parse_cli("none").unwrap(),
            Some(ReasoningSetting::Off)
        );
        assert_eq!(
            ReasoningSetting::parse_cli("med").unwrap(),
            Some(ReasoningSetting::Medium)
        );
        assert_eq!(
            ReasoningSetting::parse_cli("XHIGH").unwrap(),
            Some(ReasoningSetting::XHigh)
        );
        assert_eq!(
            ReasoningSetting::parse_cli("max").unwrap(),
            Some(ReasoningSetting::Max)
        );
        assert!(ReasoningSetting::parse_cli("turbo").is_err());

        assert_eq!(
            serde_json::to_string(&ReasoningSetting::XHigh).unwrap(),
            "\"xhigh\""
        );
        assert_eq!(
            serde_json::from_str::<ReasoningSetting>("\"xhigh\"").unwrap(),
            ReasoningSetting::XHigh
        );
        assert_eq!(
            serde_json::from_str::<ReasoningSetting>("\"x_high\"").unwrap(),
            ReasoningSetting::XHigh
        );
    }

    #[test]
    fn apply_to_maps_default_off_and_effort_onto_wire_options() {
        let mut opts = WireStreamOptions::default();
        ReasoningSetting::apply_to(None, &mut opts);
        assert_eq!(opts.reasoning_effort, None);
        assert!(!opts.disable_reasoning);

        ReasoningSetting::apply_to(Some(ReasoningSetting::High), &mut opts);
        assert_eq!(opts.reasoning_effort, Some(ReasoningEffort::High));
        assert!(!opts.disable_reasoning);

        ReasoningSetting::apply_to(Some(ReasoningSetting::Off), &mut opts);
        assert_eq!(opts.reasoning_effort, None);
        assert!(opts.disable_reasoning);

        ReasoningSetting::apply_to(Some(ReasoningSetting::Low), &mut opts);
        assert_eq!(opts.reasoning_effort, Some(ReasoningEffort::Low));
        assert!(!opts.disable_reasoning);
    }
}
