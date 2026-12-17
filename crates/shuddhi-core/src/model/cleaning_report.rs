use serde::{Deserialize, Serialize};

use super::audit_trail::ParamAuditRecord;
use super::candidate::SecurityWarning;

/// Candidate borderline parameter deferred to optional background Clean-Probe verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingProbeTarget {
    pub host: String,
    pub key: String,
    pub stripped_candidate_url: String,
}

/// Complete, explainable result of purifying a single URL.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CleaningOutcome {
    pub original_url: String,
    pub cleaned_url: String,
    pub changed: bool,
    pub removed_params: Vec<ParamAuditRecord>,
    pub kept_params: Vec<ParamAuditRecord>,
    pub unwrapped_hops: Vec<String>,
    pub pending_probe_candidates: Vec<PendingProbeTarget>,
    pub elapsed_micros: u64,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security_warnings: Vec<SecurityWarning>,
}

/// Result of scanning and cleaning an entire clipboard text payload.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct TextCleaningOutcome {
    pub original_text: String,
    pub cleaned_text: String,
    pub changed: bool,
    pub urls_found: usize,
    pub urls_cleaned: usize,
    pub total_params_removed: usize,
    pub reports: Vec<CleaningOutcome>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub security_warnings: Vec<SecurityWarning>,
}
