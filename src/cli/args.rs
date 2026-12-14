use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

use crate::core::config::{ClipboardScope, NotificationPolicy, PrivacyMode};

#[derive(Debug, Parser)]
#[command(
    name = "shuddhi",
    version,
    about = "Shuddhi — Zero-config intelligent cross-platform URL purifier & system tray utility"
)]
pub struct CliArgs {
    /// Override the data directory used for learned verdicts, settings, and daemon PID files.
    #[arg(long, global = true)]
    pub data_dir: Option<PathBuf>,

    /// Omit any subcommand to run the background system-tray app directly.
    #[command(subcommand)]
    pub command: Option<CliCommand>,
}

#[derive(Debug, Subcommand)]
pub enum CliCommand {
    /// Start the hidden background daemon detached (zero console window).
    Start,
    /// Stop the running background daemon cleanly.
    Stop,
    /// Show daemon status, autostart registration, settings, and learning stats.
    Status,
    /// Install OS login autostart and start the hidden daemon.
    Install {
        /// Do not start the daemon immediately after installing autostart.
        #[arg(long)]
        no_start: bool,
        /// Add the directory containing `shuddhi` to the user PATH (used by installers).
        #[arg(long)]
        add_to_path: bool,
    },
    /// Stop the daemon and remove OS login autostart integration.
    Uninstall {
        /// Remove the directory containing `shuddhi` from the user PATH (used by uninstallers).
        #[arg(long)]
        remove_from_path: bool,
    },
    /// Run the daemon loop in the current process (used by systemd/launchd/debug).
    Daemon,
    /// Clean a URL or text snippet directly from the terminal.
    Clean {
        input: String,
        #[arg(long)]
        json: bool,
        #[arg(long)]
        offline: bool,
        /// Also perform Layer 4 Clean-Probe canonical verification on borderline parameters/shortlinks.
        #[arg(long)]
        verify: bool,
    },
    /// Show detailed feature/entropy/layer audit for every parameter in a URL.
    Explain {
        url: String,
        #[arg(long)]
        json: bool,
    },
    /// Restore the last cleaned URL back to the clipboard and teach Shuddhi not to strip it.
    Undo,
    /// View or update runtime privacy, scope, and notification settings.
    Config {
        #[arg(long, value_enum)]
        privacy: Option<PrivacyArg>,
        #[arg(long, value_enum)]
        scope: Option<ScopeArg>,
        #[arg(long, value_enum)]
        notify: Option<NotifyArg>,
    },
    /// Inspect or clear on-device self-learned parameter verdicts.
    Memory {
        #[command(subcommand)]
        action: MemoryAction,
    },
}

#[derive(Debug, Subcommand)]
pub enum MemoryAction {
    /// List learned `(host, key)` verdicts.
    List,
    /// Clear all learned verdicts.
    Clear,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum PrivacyArg {
    Hybrid,
    Offline,
}

impl From<PrivacyArg> for PrivacyMode {
    fn from(value: PrivacyArg) -> Self {
        match value {
            PrivacyArg::Hybrid => PrivacyMode::BalancedHybrid,
            PrivacyArg::Offline => PrivacyMode::StrictOffline,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum ScopeArg {
    All,
    Standalone,
}

impl From<ScopeArg> for ClipboardScope {
    fn from(value: ScopeArg) -> Self {
        match value {
            ScopeArg::All => ClipboardScope::StandaloneAndEmbedded,
            ScopeArg::Standalone => ClipboardScope::StandaloneOnly,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum NotifyArg {
    Cleaned,
    Always,
    Silent,
}

impl From<NotifyArg> for NotificationPolicy {
    fn from(value: NotifyArg) -> Self {
        match value {
            NotifyArg::Cleaned => NotificationPolicy::NotifyOnCleaned,
            NotifyArg::Always => NotificationPolicy::NotifyAlwaysForUrls,
            NotifyArg::Silent => NotificationPolicy::Silent,
        }
    }
}
