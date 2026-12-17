use std::env;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde::Serialize;
use url::Url;

use crate::core::config::RuntimeConfig;
use crate::core::error::{Result, ShuddhiError};
use crate::core::model::CleaningOutcome;
use crate::intelligence::pipeline::CleaningEngine;
use crate::intelligence::priors::domain_priors::host_is_or_subdomain;

/// Discovered native browser installation eligible as a Link Broker handoff target.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct BrowserCandidate {
    pub name: String,
    pub path: PathBuf,
    pub default_args: Vec<String>,
}

/// Deterministic launch plan returned after cleaning an HTTP/HTTPS URL in Default-Link Broker mode.
#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct LinkBrokerPlan {
    pub original_url: String,
    pub cleaned_url: String,
    pub changed: bool,
    pub browser: PathBuf,
    pub args: Vec<String>,
    pub outcome: CleaningOutcome,
}

/// Current OS link-broker registration and configured browser state.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct LinkBrokerStatus {
    pub os: &'static str,
    pub registered: bool,
    pub registration_detail: String,
    pub configured_browser: Option<String>,
    pub configured_args: Vec<String>,
    pub detected_browsers: Vec<BrowserCandidate>,
}

/// Discovers locally installed web browsers safely without invoking any generic `open` / `xdg-open`
/// OS URL dispatcher (guaranteeing zero self-invocation loops when Shuddhi is default handler).
///
/// Time Complexity:  O(C) bounded constant check across standard OS install locations
/// Space Complexity: O(C)
pub fn discover_system_browsers() -> Vec<BrowserCandidate> {
    let mut found = Vec::new();
    #[cfg(target_os = "windows")]
    {
        let roots: Vec<PathBuf> = [
            env::var_os("PROGRAMFILES").map(PathBuf::from),
            env::var_os("PROGRAMFILES(X86)").map(PathBuf::from),
            env::var_os("LOCALAPPDATA").map(PathBuf::from),
        ]
        .into_iter()
        .flatten()
        .collect();

        let candidates: &[(&str, &str)] = &[
            ("Google Chrome", r"Google\Chrome\Application\chrome.exe"),
            ("Mozilla Firefox", r"Mozilla Firefox\firefox.exe"),
            (
                "Brave",
                r"BraveSoftware\Brave-Browser\Application\brave.exe",
            ),
            ("Microsoft Edge", r"Microsoft\Edge\Application\msedge.exe"),
            ("Vivaldi", r"Vivaldi\Application\vivaldi.exe"),
            ("LibreWolf", r"LibreWolf\librewolf.exe"),
        ];
        for &(name, rel) in candidates {
            for root in &roots {
                let p = root.join(rel);
                if p.is_file() && !found.iter().any(|c: &BrowserCandidate| c.path == p) {
                    found.push(BrowserCandidate {
                        name: name.to_owned(),
                        path: p,
                        default_args: Vec::new(),
                    });
                }
            }
        }
    }

    #[cfg(target_os = "macos")]
    {
        let candidates: &[(&str, &str)] = &[
            (
                "Google Chrome",
                "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            ),
            (
                "Mozilla Firefox",
                "/Applications/Firefox.app/Contents/MacOS/firefox",
            ),
            (
                "Brave",
                "/Applications/Brave Browser.app/Contents/MacOS/Brave Browser",
            ),
            ("Arc", "/Applications/Arc.app/Contents/MacOS/Arc"),
            (
                "Microsoft Edge",
                "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
            ),
            ("Safari", "/Applications/Safari.app/Contents/MacOS/Safari"),
        ];
        for &(name, abs) in candidates {
            let p = PathBuf::from(abs);
            if p.is_file() {
                found.push(BrowserCandidate {
                    name: name.to_owned(),
                    path: p,
                    default_args: Vec::new(),
                });
            }
        }
    }

    #[cfg(target_os = "linux")]
    {
        let candidates: &[(&str, &str)] = &[
            ("Mozilla Firefox", "firefox"),
            ("Google Chrome", "google-chrome"),
            ("Chromium", "chromium"),
            ("Chromium", "chromium-browser"),
            ("Brave", "brave-browser"),
            ("Microsoft Edge", "microsoft-edge"),
            ("LibreWolf", "librewolf"),
            ("Vivaldi", "vivaldi"),
        ];
        for &(name, bin) in candidates {
            if let Some(p) = find_executable_in_path(bin)
                && !found.iter().any(|c: &BrowserCandidate| c.path == p)
            {
                found.push(BrowserCandidate {
                    name: name.to_owned(),
                    path: p,
                    default_args: Vec::new(),
                });
            }
        }
    }

    found
}

/// Validates and plans a cleaned URL handoff to the configured or discovered browser.
///
/// Rejects non-`http`/`https` schemes and refuses any browser target resolving back to `shuddhi`
/// itself so OS Default-Link Broker mode cannot enter an infinite self-launch loop.
///
/// Time Complexity:  O(|U| + P + R_domains)
/// Space Complexity: O(|U| + A)
pub fn plan_cleaned_open(
    raw_url: &str,
    cfg: &RuntimeConfig,
    engine: &CleaningEngine,
    browser_override: Option<&str>,
    extra_args: &[String],
    discovered: &[BrowserCandidate],
) -> Result<LinkBrokerPlan> {
    let trimmed = raw_url.trim();
    let parsed_in = Url::parse(trimmed).map_err(|e| ShuddhiError::InvalidUrl {
        input: raw_url.to_owned(),
        reason: e.to_string(),
    })?;
    if !matches!(parsed_in.scheme(), "http" | "https") || parsed_in.host_str().is_none() {
        return Err(ShuddhiError::InvalidUrl {
            input: raw_url.to_owned(),
            reason: "link broker strictly permits http/https URLs only".to_owned(),
        });
    }

    let outcome = engine.clean_url(trimmed)?;
    let cleaned_parsed =
        Url::parse(&outcome.cleaned_url).map_err(|e| ShuddhiError::InvalidUrl {
            input: outcome.cleaned_url.clone(),
            reason: e.to_string(),
        })?;
    let host = cleaned_parsed.host_str().unwrap_or("");

    let current_exe = env::current_exe().ok();
    let (browser, mut args) = resolve_browser_target(
        host,
        cfg,
        browser_override,
        extra_args,
        current_exe.as_deref(),
        discovered,
    )?;

    if args.is_empty() && !extra_args.is_empty() {
        args.extend(extra_args.iter().cloned());
    }

    Ok(LinkBrokerPlan {
        original_url: trimmed.to_owned(),
        cleaned_url: outcome.cleaned_url.clone(),
        changed: outcome.changed,
        browser,
        args,
        outcome,
    })
}

/// Cleans `raw_url` synchronously (<1 ms) and launches the target browser detached.
pub fn execute_cleaned_open(
    raw_url: &str,
    cfg: &RuntimeConfig,
    engine: &CleaningEngine,
    browser_override: Option<&str>,
    extra_args: &[String],
    dry_run: bool,
) -> Result<LinkBrokerPlan> {
    let discovered = discover_system_browsers();
    let plan = plan_cleaned_open(
        raw_url,
        cfg,
        engine,
        browser_override,
        extra_args,
        &discovered,
    )?;

    if dry_run {
        return Ok(plan);
    }

    Command::new(&plan.browser)
        .args(&plan.args)
        .arg(&plan.cleaned_url)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .map_err(|source| ShuddhiError::StorageIo {
            path: plan.browser.display().to_string(),
            source,
        })?;

    Ok(plan)
}

pub fn resolve_browser_target(
    host: &str,
    cfg: &RuntimeConfig,
    browser_override: Option<&str>,
    extra_args: &[String],
    current_exe: Option<&Path>,
    discovered: &[BrowserCandidate],
) -> Result<(PathBuf, Vec<String>)> {
    let mut selected_spec: Option<String> = browser_override.map(str::to_owned);
    let mut selected_args: Vec<String> = Vec::new();

    if selected_spec.is_none() {
        for rule in &cfg.broker_domain_profiles {
            if !rule.domain.is_empty() && host_is_or_subdomain(host, &rule.domain) {
                selected_spec = rule.browser.clone();
                selected_args = rule.args.clone();
                break;
            }
        }
    }

    if selected_spec.is_none() {
        selected_spec = cfg.broker_browser.clone();
    }
    if selected_args.is_empty() && !cfg.broker_browser_args.is_empty() {
        selected_args = cfg.broker_browser_args.clone();
    }
    if !extra_args.is_empty() {
        selected_args.extend(extra_args.iter().cloned());
    }

    let resolved_path = if let Some(spec) = selected_spec {
        resolve_spec_to_path(&spec, discovered)?
    } else if let Some(first) = discovered.first() {
        first.path.clone()
    } else {
        return Err(ShuddhiError::PlatformUnsupported(
            "no target browser configured or discovered; run `shuddhi link-broker enable --browser <path>`".to_owned(),
        ));
    };

    ensure_not_self_recursion(&resolved_path, current_exe)?;
    Ok((resolved_path, selected_args))
}

fn resolve_spec_to_path(spec: &str, discovered: &[BrowserCandidate]) -> Result<PathBuf> {
    let trimmed = spec.trim();
    if trimmed.is_empty() {
        return Err(ShuddhiError::InvalidConfiguration {
            field: "broker_browser".to_owned(),
            reason: "browser specification cannot be empty".to_owned(),
        });
    }

    let p = Path::new(trimmed);
    if p.is_file() || p.is_absolute() {
        return Ok(p.to_path_buf());
    }

    let low = trimmed.to_ascii_lowercase();
    if let Some(matched) = discovered.iter().find(|c| {
        c.name.to_ascii_lowercase().contains(&low)
            || c.path
                .file_stem()
                .and_then(|s| s.to_str())
                .is_some_and(|s| s.eq_ignore_ascii_case(&low))
    }) {
        return Ok(matched.path.clone());
    }

    if let Some(in_path) = find_executable_in_path(trimmed) {
        return Ok(in_path);
    }

    Ok(PathBuf::from(trimmed))
}

fn ensure_not_self_recursion(candidate: &Path, current_exe: Option<&Path>) -> Result<()> {
    let stem = candidate
        .file_stem()
        .and_then(|s| s.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    if stem == "shuddhi" || matches!(stem.as_str(), "xdg-open" | "open") {
        return Err(ShuddhiError::ProbeRejected {
            reason: format!(
                "refusing browser target '{}' to prevent infinite OS link-broker recursion",
                candidate.display()
            ),
        });
    }
    if let Some(self_exe) = current_exe {
        let same_exact = candidate == self_exe;
        let same_canon = candidate
            .canonicalize()
            .ok()
            .zip(self_exe.canonicalize().ok())
            .is_some_and(|(a, b)| a == b);
        if same_exact || same_canon {
            return Err(ShuddhiError::ProbeRejected {
                reason: "refusing self-invocation of shuddhi as its own browser target".to_owned(),
            });
        }
    }
    Ok(())
}

/// Registers Shuddhi as an eligible per-user HTTP/HTTPS link broker on the host OS.
pub fn enable_link_broker(
    shuddhi_exe: &Path,
    cfg: &mut RuntimeConfig,
    browser: Option<&str>,
    args: &[String],
) -> Result<String> {
    let discovered = discover_system_browsers();
    let (target_browser, resolved_args) =
        resolve_browser_target("", cfg, browser, args, Some(shuddhi_exe), &discovered)?;
    cfg.broker_browser = Some(target_browser.display().to_string());
    if !resolved_args.is_empty() {
        cfg.broker_browser_args = resolved_args;
    }
    cfg.save()?;

    #[cfg(target_os = "windows")]
    {
        windows_broker::register(shuddhi_exe, &target_browser)
    }
    #[cfg(target_os = "linux")]
    {
        linux_broker::register(shuddhi_exe, &target_browser)
    }
    #[cfg(target_os = "macos")]
    {
        let _ = shuddhi_exe;
        Ok(format!(
            "Configured macOS link broker target -> {}. Ensure Shuddhi.app is selected under System Settings > Desktop & Dock > Default web browser.",
            target_browser.display()
        ))
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Err(ShuddhiError::PlatformUnsupported(
            "link broker registration not implemented on this OS".to_owned(),
        ))
    }
}

/// Removes Shuddhi's OS HTTP/HTTPS link-broker registration cleanly.
pub fn disable_link_broker() -> Result<String> {
    #[cfg(target_os = "windows")]
    {
        windows_broker::unregister()
    }
    #[cfg(target_os = "linux")]
    {
        linux_broker::unregister()
    }
    #[cfg(target_os = "macos")]
    {
        Ok("Restore your preferred browser in System Settings > Desktop & Dock > Default web browser.".to_owned())
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        Ok("Link broker not supported on this OS".to_owned())
    }
}

/// Inspects current OS HTTP/HTTPS link-broker registration and available target browsers.
pub fn link_broker_status(cfg: &RuntimeConfig) -> LinkBrokerStatus {
    let detected = discover_system_browsers();
    #[cfg(target_os = "windows")]
    let (registered, detail) = windows_broker::status();
    #[cfg(target_os = "linux")]
    let (registered, detail) = linux_broker::status();
    #[cfg(target_os = "macos")]
    let (registered, detail) = (
        false,
        "Managed via Shuddhi.app bundle CFBundleURLTypes in macOS Default Web Browser setting"
            .to_owned(),
    );
    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    let (registered, detail) = (false, "unsupported OS".to_owned());

    LinkBrokerStatus {
        os: env::consts::OS,
        registered,
        registration_detail: detail,
        configured_browser: cfg.broker_browser.clone(),
        configured_args: cfg.broker_browser_args.clone(),
        detected_browsers: detected,
    }
}

#[allow(dead_code)]
fn find_executable_in_path(bin: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(bin);
        if candidate.is_file() {
            return Some(candidate);
        }
        #[cfg(target_os = "windows")]
        if !bin.to_ascii_lowercase().ends_with(".exe") {
            let exe = dir.join(format!("{bin}.exe"));
            if exe.is_file() {
                return Some(exe);
            }
        }
    }
    None
}

#[cfg(target_os = "windows")]
mod windows_broker {
    use std::path::Path;
    use winreg::RegKey;
    use winreg::enums::{HKEY_CURRENT_USER, KEY_READ};

    use crate::core::error::{Result, ShuddhiError};

    const PROG_ID: &str = "ShuddhiLink";
    const CLASS_KEY: &str = r"Software\Classes\ShuddhiLink";
    const CLIENT_KEY: &str = r"Software\Clients\StartMenuInternet\ShuddhiLink";
    const REGISTERED_APPS: &str = r"Software\RegisteredApplications";

    pub fn register(shuddhi_exe: &Path, target_browser: &Path) -> Result<String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let exe_str = shuddhi_exe.display().to_string();
        let open_cmd = format!("\"{exe_str}\" open \"%1\"");

        let (cls, _) = hkcu
            .create_subkey(CLASS_KEY)
            .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry error: {e}")))?;
        cls.set_value("", &"Shuddhi Clean Link Handler")
            .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry error: {e}")))?;
        let _ = cls.set_value("URL Protocol", &"");

        let (cmd_key, _) = cls
            .create_subkey(r"shell\open\command")
            .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry error: {e}")))?;
        cmd_key
            .set_value("", &open_cmd)
            .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry error: {e}")))?;

        let (client, _) = hkcu
            .create_subkey(CLIENT_KEY)
            .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry error: {e}")))?;
        let _ = client.set_value("", &"Shuddhi Link Broker");

        let (cap, _) = client
            .create_subkey("Capabilities")
            .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry error: {e}")))?;
        let _ = cap.set_value("ApplicationName", &"Shuddhi Link Broker");
        let _ = cap.set_value(
            "ApplicationDescription",
            &"Cleans trackers and wrappers before forwarding clicked HTTP/HTTPS links to your browser.",
        );
        let (assoc, _) = cap
            .create_subkey("URLAssociations")
            .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry error: {e}")))?;
        let _ = assoc.set_value("http", &PROG_ID);
        let _ = assoc.set_value("https", &PROG_ID);

        let (reg_apps, _) = hkcu
            .create_subkey(REGISTERED_APPS)
            .map_err(|e| ShuddhiError::ClipboardUnavailable(format!("registry error: {e}")))?;
        let _ = reg_apps.set_value("ShuddhiLink", &format!(r"{CLIENT_KEY}\Capabilities"));

        Ok(format!(
            "Registered HKCU HTTP/HTTPS browser capability (target -> {}). Set 'Shuddhi Link Broker' as default in Windows Settings > Apps > Default apps to intercept clicks OS-wide.",
            target_browser.display()
        ))
    }

    pub fn unregister() -> Result<String> {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        let _ = hkcu.delete_subkey_all(CLASS_KEY);
        let _ = hkcu.delete_subkey_all(CLIENT_KEY);
        if let Ok(reg_apps) = hkcu.open_subkey_with_flags(REGISTERED_APPS, winreg::enums::KEY_WRITE)
        {
            let _ = reg_apps.delete_value("ShuddhiLink");
        }
        Ok("Removed HKCU ShuddhiLink browser capability registration.".to_owned())
    }

    pub fn status() -> (bool, String) {
        let hkcu = RegKey::predef(HKEY_CURRENT_USER);
        if let Ok(key) =
            hkcu.open_subkey_with_flags(format!(r"{CLASS_KEY}\shell\open\command"), KEY_READ)
            && let Ok(cmd) = key.get_value::<String, _>("")
        {
            return (true, format!("Registered: {cmd}"));
        }
        (false, "Not registered in HKCU".to_owned())
    }
}

#[cfg(target_os = "linux")]
mod linux_broker {
    use std::fs;
    use std::path::{Path, PathBuf};
    use std::process::Command;

    use crate::core::error::{Result, ShuddhiError};

    const DESKTOP_NAME: &str = "shuddhi-link-broker.desktop";

    fn desktop_file_path() -> Result<PathBuf> {
        let data_home = dirs::data_dir().ok_or_else(|| {
            ShuddhiError::PlatformUnsupported("could not resolve XDG data directory".to_owned())
        })?;
        Ok(data_home.join("applications").join(DESKTOP_NAME))
    }

    pub fn register(shuddhi_exe: &Path, target_browser: &Path) -> Result<String> {
        let path = desktop_file_path()?;
        if let Some(parent) = path.parent() {
            fs::create_dir_all(parent).map_err(|source| ShuddhiError::StorageIo {
                path: parent.display().to_string(),
                source,
            })?;
        }
        let body = format!(
            "[Desktop Entry]\nType=Application\nName=Shuddhi Link Broker\nExec=\"{}\" open %u\nIcon=shuddhi\nTerminal=false\nNoDisplay=true\nCategories=Network;WebBrowser;\nMimeType=x-scheme-handler/http;x-scheme-handler/https;\n",
            shuddhi_exe.display()
        );
        fs::write(&path, body).map_err(|source| ShuddhiError::StorageIo {
            path: path.display().to_string(),
            source,
        })?;

        let xdg_ok = Command::new("xdg-settings")
            .args(["set", "default-web-browser", DESKTOP_NAME])
            .status()
            .map(|s| s.success())
            .unwrap_or(false);

        Ok(format!(
            "Wrote {} (target -> {}, xdg-settings applied={xdg_ok}).",
            path.display(),
            target_browser.display()
        ))
    }

    pub fn unregister() -> Result<String> {
        let path = desktop_file_path()?;
        if path.is_file() {
            fs::remove_file(&path).map_err(|source| ShuddhiError::StorageIo {
                path: path.display().to_string(),
                source,
            })?;
            Ok(format!("Removed {}", path.display()))
        } else {
            Ok("Linux link-broker desktop file was not present.".to_owned())
        }
    }

    pub fn status() -> (bool, String) {
        let Ok(path) = desktop_file_path() else {
            return (false, "XDG data dir unavailable".to_owned());
        };
        if path.is_file() {
            (true, format!("Desktop handler at {}", path.display()))
        } else {
            (false, "Not registered".to_owned())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::core::config::DomainBrowserRule;
    use crate::storage::LearningCache;

    #[test]
    fn link_broker_cleans_url_routes_domain_profiles_and_prevents_recursion() {
        let temp_browser = std::env::temp_dir().join("shuddhi_fake_browser_test.bin");
        let mut cfg = RuntimeConfig {
            broker_browser: Some(temp_browser.display().to_string()),
            broker_browser_args: vec!["--profile-directory=Personal".to_owned()],
            broker_domain_profiles: vec![DomainBrowserRule {
                domain: "work.example.com".to_owned(),
                browser: Some(temp_browser.display().to_string()),
                args: vec!["--profile-directory=Work".to_owned()],
            }],
            ..Default::default()
        };
        let discovered = vec![BrowserCandidate {
            name: "Example Browser".to_owned(),
            path: temp_browser.clone(),
            default_args: Vec::new(),
        }];
        let engine = CleaningEngine::new(cfg.clone(), LearningCache::in_memory(16)).unwrap();

        // 1. Default route strips trackers and keeps Personal profile
        let personal = plan_cleaned_open(
            "https://l.facebook.com/l.php?u=https%3A%2F%2Fdocs.example.org%2Fpost%3Futm_source%3Dslack&h=AT1",
            &cfg,
            &engine,
            None,
            &[],
            &discovered,
        )
        .unwrap();
        assert_eq!(personal.cleaned_url, "https://docs.example.org/post");
        assert!(personal.changed);
        assert_eq!(personal.args, vec!["--profile-directory=Personal"]);

        // 2. Domain route switches cleanly to Work profile
        let work = plan_cleaned_open(
            "https://portal.work.example.com/issue?utm_medium=email",
            &cfg,
            &engine,
            None,
            &[],
            &discovered,
        )
        .unwrap();
        assert_eq!(work.cleaned_url, "https://portal.work.example.com/issue");
        assert_eq!(work.args, vec!["--profile-directory=Work"]);

        // 3. Rejects non-HTTP(S) schemes and rejects self-recursion cleanly
        assert!(
            plan_cleaned_open(
                "file:///C:/Windows/System32/calc.exe",
                &cfg,
                &engine,
                None,
                &[],
                &discovered,
            )
            .is_err()
        );
        cfg.broker_browser = Some("shuddhi".to_owned());
        assert!(
            plan_cleaned_open(
                "https://example.org/?utm_source=1",
                &cfg,
                &engine,
                None,
                &[],
                &discovered,
            )
            .is_err()
        );
    }
}
