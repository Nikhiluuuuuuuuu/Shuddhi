use std::path::PathBuf;

use clap::{Parser, Subcommand, ValueEnum};

use crate::core::config::{
    BrowserProfileMode, CleaningPreset, ClipboardScope, NotificationPolicy, PrivacyMode,
};
use crate::priors::RuleSourceFormat;

use super::completions::ShellArg;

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

    /// Opt in to logging raw unredacted URLs in diagnostic logs (defaults to domain hashes & key names only).
    #[arg(long, global = true)]
    pub debug_unsafe_raw: bool,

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
    /// Clean a URL or text snippet directly from the terminal (pass `-` to read stdin).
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
    /// View or update runtime privacy, scope, proxy, OHTTP, and notification settings.
    Config {
        #[arg(long, value_enum)]
        privacy: Option<PrivacyArg>,
        #[arg(long, value_enum)]
        scope: Option<ScopeArg>,
        #[arg(long, value_enum)]
        notify: Option<NotifyArg>,
        #[arg(long, value_enum)]
        preset: Option<PresetArg>,
        #[arg(long)]
        persist_undo: Option<bool>,
        #[arg(long)]
        undo_ttl_secs: Option<u64>,
        #[arg(long)]
        trusted_pack_pubkey: Option<String>,
        /// SOCKS5 / HTTP proxy URL for zero-IP-leak probing (e.g. `socks5h://127.0.0.1:9050`).
        #[arg(long)]
        proxy: Option<String>,
        /// Oblivious HTTP (RFC 9458) relay URL for blind shortlink unwrapping.
        #[arg(long)]
        ohttp_relay: Option<String>,
        /// Route suspicious shortlinks / IDN homographs into ephemeral browser windows.
        #[arg(long)]
        suspicious_ephemeral: Option<bool>,
    },
    /// Inspect or clear on-device self-learned parameter verdicts.
    Memory {
        #[command(subcommand)]
        action: MemoryAction,
    },
    /// Compile, sign, verify, and install Ed25519 binary rule packs (ClearURLs/Brave/AdGuard).
    Pack {
        #[command(subcommand)]
        action: PackAction,
    },
    /// Run offline precision-weighted (F0.25) calibration against a JSON corpus of URL pairs.
    Calibrate {
        /// Path to JSON array of `{ "input": "...", "expected": "..." }` URL pairs.
        corpus: PathBuf,
        #[arg(long, default_value = "20.0")]
        fp_cost: f32,
        #[arg(long, default_value = "120")]
        epochs: usize,
    },
    /// Verify clipboard backend, Wayland data-control, storage/backup integrity, autostart, and signed rule packs.
    Doctor {
        #[arg(long)]
        json: bool,
    },
    /// Generate shell completion scripts for Bash, Zsh, Fish, or PowerShell.
    Completions {
        #[arg(value_enum)]
        shell: ShellArg,
    },
    /// Run Chrome/Firefox WebExtensions stdio Native Messaging host loop (`dev.shuddhi.native`).
    #[command(name = "native-host")]
    NativeHost,
    /// Clean an HTTP/HTTPS URL and open it in your target browser (OS Default-Link Broker handoff).
    Open {
        url: String,
        #[arg(long)]
        browser: Option<String>,
        #[arg(long = "arg")]
        args: Vec<String>,
        #[arg(long)]
        dry_run: bool,
        #[arg(long)]
        json: bool,
    },
    /// Manage OS Default-Link Broker mode (`http`/`https` click interception & browser/profile routing).
    #[command(name = "link-broker")]
    LinkBroker {
        #[command(subcommand)]
        action: LinkBrokerAction,
    },
    /// Export or import local-first portable TOML/JSON rule & profile bundles (Syncthing/iCloud/Git).
    Sync {
        #[command(subcommand)]
        action: SyncAction,
    },
    /// Inspect active Enterprise MDM policy constraints (`/etc/shuddhi/policy.toml`, Registry).
    Policy {
        #[command(subcommand)]
        action: PolicyAction,
    },
    /// Interactive 30-second first-run purification playground (local clipboard test loop).
    Playground,
    /// Check GitHub Releases and directly download, verify, install, and upgrade Shuddhi in-place.
    Update {
        /// Only check if a newer release is available without downloading or installing.
        #[arg(long)]
        check: bool,
        /// Emit machine-readable JSON output.
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum LinkBrokerAction {
    /// Register Shuddhi as an OS HTTP/HTTPS link handler routing cleaned links to `--browser`.
    Enable {
        #[arg(long)]
        browser: Option<String>,
        #[arg(long = "arg")]
        args: Vec<String>,
    },
    /// Unregister OS Default-Link Broker handler cleanly.
    Disable,
    /// Show OS link-broker registration status and discovered local browsers.
    Status {
        #[arg(long)]
        json: bool,
    },
    /// Add or remove a per-domain browser/profile routing rule (e.g., Work vs Personal vs Ephemeral).
    Route {
        #[arg(long)]
        domain: String,
        #[arg(long)]
        browser: Option<String>,
        #[arg(long, value_enum)]
        mode: Option<BrowserModeArg>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        ephemeral: bool,
        #[arg(long = "arg")]
        args: Vec<String>,
        #[arg(long)]
        remove: bool,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum BrowserModeArg {
    Normal,
    Work,
    Personal,
    Ephemeral,
}

impl From<BrowserModeArg> for BrowserProfileMode {
    fn from(value: BrowserModeArg) -> Self {
        match value {
            BrowserModeArg::Normal => BrowserProfileMode::Normal,
            BrowserModeArg::Work => BrowserProfileMode::Work,
            BrowserModeArg::Personal => BrowserProfileMode::Personal,
            BrowserModeArg::Ephemeral => BrowserProfileMode::Ephemeral,
        }
    }
}

#[derive(Debug, Subcommand)]
pub enum SyncAction {
    /// Export portable TOML or JSON rules, overrides, and smart routing profiles.
    Export {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, value_enum, default_value = "toml")]
        format: SyncFormatArg,
    },
    /// Import portable TOML or JSON sync bundle (respecting active Enterprise MDM locks).
    Import {
        #[arg(long)]
        input: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum SyncFormatArg {
    Toml,
    Json,
}

#[derive(Debug, Subcommand)]
pub enum PolicyAction {
    /// Print active Enterprise MDM policy status and enforced constraints.
    Status {
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
pub enum PackAction {
    /// Generate an Ed25519 signing seed & public key pair (hex-encoded).
    Keygen,
    /// Compile ClearURLs, Brave, or AdGuard `$removeparam` rules into a signed binary delta pack.
    Compile {
        #[arg(long)]
        input: PathBuf,
        #[arg(long, value_enum, default_value = "auto")]
        format: PackFormatArg,
        #[arg(long)]
        out: PathBuf,
        #[arg(long)]
        signing_seed_hex: String,
    },
    /// Cryptographically verify a signed binary delta pack file.
    Verify {
        pack: PathBuf,
        #[arg(long)]
        pubkey_hex: Option<String>,
    },
    /// Verify and install a signed binary delta pack into Shuddhi's local data directory.
    Install {
        pack: PathBuf,
        #[arg(long)]
        pubkey_hex: Option<String>,
    },
    /// Export Chrome Manifest V3 `declarativeNetRequest` rules (`rules_dnr.json`).
    ExportDnr {
        /// Optional raw ClearURLs/Brave/AdGuard filter list file. Omit to export built-in curated DNR rules.
        #[arg(long)]
        input: Option<PathBuf>,
        #[arg(long, value_enum, default_value = "auto")]
        format: PackFormatArg,
        /// Optional verified binary `.shuddhi` pack file to convert into MV3 DNR rules.
        #[arg(long)]
        pack: Option<PathBuf>,
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum PresetArg {
    Conservative,
    Balanced,
    Strict,
    ShareReady,
}

impl From<PresetArg> for CleaningPreset {
    fn from(value: PresetArg) -> Self {
        match value {
            PresetArg::Conservative => CleaningPreset::Conservative,
            PresetArg::Balanced => CleaningPreset::Balanced,
            PresetArg::Strict => CleaningPreset::Strict,
            PresetArg::ShareReady => CleaningPreset::ShareReady,
        }
    }
}

#[derive(Debug, Clone, Copy, ValueEnum)]
pub enum PackFormatArg {
    Auto,
    Clearurls,
    Brave,
    Adguard,
}

impl From<PackFormatArg> for RuleSourceFormat {
    fn from(value: PackFormatArg) -> Self {
        match value {
            PackFormatArg::Auto => RuleSourceFormat::Auto,
            PackFormatArg::Clearurls => RuleSourceFormat::ClearUrls,
            PackFormatArg::Brave => RuleSourceFormat::BraveQueryFilter,
            PackFormatArg::Adguard => RuleSourceFormat::AdGuardRemoveParam,
        }
    }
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
