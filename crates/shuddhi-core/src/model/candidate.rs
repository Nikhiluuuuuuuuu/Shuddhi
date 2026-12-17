use serde::{Deserialize, Serialize};

/// Structural position inside a URL where a candidate token was observed.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UrlLocation {
    QueryParam,
    PathSegment,
    FragmentParam,
    RedirectWrapper,
    AmpPath,
    UnicodeWatermark,
}

/// Tri-state verdict produced by the classification layers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ClassificationLabel {
    /// Essential to resource identity, authentication, cryptography, or user state.
    Functional,
    /// Marketing, analytics, attribution, or cross-site tracking payload.
    Tracking,
    /// Confidence lies within the uncertainty band; eligible for Clean-Probe verification.
    Uncertain,
}

/// Provenance layer responsible for the final decision on a candidate token.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DecisionSource {
    Layer1Guardrail,
    Layer2Unwrapper,
    Layer3Classifier,
    Layer4CanonicalProbe,
    Layer5LearnedMemory,
    Layer5UserUndoOverride,
    StructuralSanitizer,
}

/// Category of security or phishing risk surfaced alongside link cleaning.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecurityWarningKind {
    MixedScriptHomograph,
    PunycodeSpoof,
    VisibleHrefMismatch,
}

/// Actionable security advisory attached when a link contains homographs or deceptive HTML targets.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecurityWarning {
    pub kind: SecurityWarningKind,
    pub host: String,
    pub summary: String,
}

/// Compact context extracted once per parsed URL and shared across candidate evaluations.
#[derive(Debug, Clone)]
pub struct UrlContext {
    pub host: String,
    pub path: String,
    pub has_userinfo: bool,
    pub has_path_confusion: bool,
    pub is_transactional_path: bool,
    pub path_segment_count: usize,
    pub path_has_terminal_id: bool,
    pub is_canonical_entity_path: bool,
    pub is_item_detail_path: bool,
    pub is_redirect_gateway: bool,
    pub total_query_params: usize,
    pub has_auth_context: bool,
    pub has_signed_context: bool,
    pub known_tracking_siblings: usize,
    pub shared_prefix_cohort_max: usize,
    pub active_tracking_stems: Vec<[u8; 3]>,
}
