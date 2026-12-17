use std::io;
use thiserror::Error;

/// Typed domain error hierarchy for Shuddhi.
///
/// Every subsystem boundary translates external failures into explicit,
/// actionable domain errors rather than panicking or raising untyped strings.
#[derive(Debug, Error)]
pub enum ShuddhiError {
    #[error("Invalid runtime configuration for '{field}': {reason}")]
    InvalidConfiguration { field: String, reason: String },

    #[error("Malformed URL '{input}': {reason}")]
    InvalidUrl { input: String, reason: String },

    #[error("Storage I/O error at '{path}': {source}")]
    StorageIo {
        path: String,
        #[source]
        source: io::Error,
    },

    #[error("Corrupted local learning store at '{path}': {reason}")]
    StorageCorruption { path: String, reason: String },

    #[error("Clipboard unavailable: {0}")]
    ClipboardUnavailable(String),

    #[error("Desktop notification dispatch failed: {0}")]
    NotificationFailed(String),

    #[error("Clean-probe blocked for privacy/safety: {reason}")]
    ProbeRejected { reason: String },

    #[error("Clean-probe network operation failed: {0}")]
    ProbeNetwork(String),

    #[error("Unsupported or unavailable OS capability: {0}")]
    PlatformUnsupported(String),

    #[error("Daemon is already running (PID {0})")]
    DaemonAlreadyRunning(u32),
}

pub type Result<T> = std::result::Result<T, ShuddhiError>;
