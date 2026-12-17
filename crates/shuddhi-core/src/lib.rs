#![forbid(unsafe_code)]

#[cfg(feature = "native-fs")]
pub mod atomic_io;
pub mod classifier;
pub mod config;
pub mod error;
pub mod features;
pub mod guardrails;
pub mod model;
pub mod path_and_fragment;
pub mod pipeline;
pub mod priors;
pub mod storage;
pub mod text;
pub mod time_util;
pub mod unwrapper;
