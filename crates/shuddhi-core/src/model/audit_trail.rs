use serde::{Deserialize, Serialize};

use super::candidate::{ClassificationLabel, DecisionSource, UrlLocation};

/// Human-facing risk tier explaining *why* removing or preserving a token matters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrivacyImpact {
    /// Generic analytics, campaign, or click-attribution parameter.
    #[default]
    StandardTracker,
    /// Personal social-graph or sharer identity token linking sender and recipient accounts.
    IdentityLeak,
    /// Invisible zero-width watermark or security hygiene stripping.
    SecurityHygiene,
    /// Essential functional parameter preserved by guardrails or calibration.
    FunctionalPreserved,
}

/// Explainable per-parameter audit record returned by the intelligence pipeline.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ParamAuditRecord {
    pub key: String,
    pub value_preview: String,
    pub location: UrlLocation,
    pub label: ClassificationLabel,
    /// Probability estimate in [0.0, 1.0] where higher values indicate tracking likelihood.
    pub confidence: f32,
    /// Shannon entropy of the value in bits/char.
    pub entropy_bits: f32,
    pub source: DecisionSource,
    pub reason: String,
    #[serde(default)]
    pub privacy_impact: PrivacyImpact,
}

impl ParamAuditRecord {
    /// Formats a bounded, human-readable preview of a parameter value without allocating unbounded strings.
    ///
    /// Time Complexity:  O(min(|value|, max_chars))
    /// Space Complexity: O(min(|value|, max_chars))
    pub fn preview_value(value: &str, max_chars: usize) -> String {
        let mut out = String::new();
        for (idx, ch) in value.chars().enumerate() {
            if idx >= max_chars {
                out.push_str("...");
                break;
            }
            out.push(ch);
        }
        out
    }
}
