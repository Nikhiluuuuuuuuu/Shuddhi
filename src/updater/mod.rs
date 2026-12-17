pub mod archive;
pub mod platform;

use std::cmp::Ordering;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{BufReader, BufWriter, Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::core::error::{Result, ShuddhiError};

pub use platform::{
    InstallMethod, InstallOutcome, cleanup_stale_old_binary, detect_install_method,
    install_verified_artifact, select_asset_candidates,
};

/// Canonical GitHub Releases API endpoint for Shuddhi self-updates.
pub const GITHUB_LATEST_RELEASE_API: &str =
    "https://api.github.com/repos/Nikhiluuuuuuuuu/shuddhi/releases/latest";

/// Optional environment override for release endpoint (useful for local mirrors / tests).
pub const UPDATE_API_OVERRIDE_ENV: &str = "SHUDDHI_UPDATE_API_URL";

/// Upper size cap for downloaded release binaries/installers (128 MiB).
pub const MAX_UPDATE_DOWNLOAD_BYTES: u64 = 128 * 1024 * 1024;

/// Parsed Semantic Version (`major.minor.patch[-pre]`) implementing SemVer 2.0 precedence.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SemVer {
    pub major: u64,
    pub minor: u64,
    pub patch: u64,
    pub pre: Option<String>,
}

impl SemVer {
    /// Parses a version string such as `"0.4.1"`, `"v0.5.0"`, or `"1.0.0-rc.1"`.
    ///
    /// Time Complexity:  O(|raw|)
    /// Space Complexity: O(|pre|)
    pub fn parse(raw: &str) -> Result<Self> {
        let trimmed = raw.trim().trim_start_matches(['v', 'V']);
        let main_and_build = trimmed.split('+').next().unwrap_or(trimmed);
        let (core, pre) = match main_and_build.split_once('-') {
            Some((c, p)) if !p.trim().is_empty() => (c, Some(p.trim().to_owned())),
            _ => (main_and_build, None),
        };
        let mut parts = core.split('.');
        let parse_num = |seg: Option<&str>| -> Result<u64> {
            let s = seg.ok_or_else(|| ShuddhiError::InvalidConfiguration {
                field: "version".to_owned(),
                reason: format!("invalid semantic version '{raw}'"),
            })?;
            s.parse::<u64>()
                .map_err(|_| ShuddhiError::InvalidConfiguration {
                    field: "version".to_owned(),
                    reason: format!("non-numeric version segment '{s}' in '{raw}'"),
                })
        };
        let major = parse_num(parts.next())?;
        let minor = parse_num(parts.next())?;
        let patch = parse_num(parts.next())?;
        if parts.next().is_some() {
            return Err(ShuddhiError::InvalidConfiguration {
                field: "version".to_owned(),
                reason: format!("too many version components in '{raw}'"),
            });
        }
        Ok(Self {
            major,
            minor,
            patch,
            pre,
        })
    }
}

impl std::fmt::Display for SemVer {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match &self.pre {
            Some(pre) => write!(f, "{}.{}.{}-{pre}", self.major, self.minor, self.patch),
            None => write!(f, "{}.{}.{}", self.major, self.minor, self.patch),
        }
    }
}

impl Ord for SemVer {
    fn cmp(&self, other: &Self) -> Ordering {
        self.major
            .cmp(&other.major)
            .then_with(|| self.minor.cmp(&other.minor))
            .then_with(|| self.patch.cmp(&other.patch))
            .then_with(|| match (&self.pre, &other.pre) {
                (None, None) => Ordering::Equal,
                (None, Some(_)) => Ordering::Greater,
                (Some(_), None) => Ordering::Less,
                (Some(a), Some(b)) => a.cmp(b),
            })
    }
}

impl PartialOrd for SemVer {
    fn partial_cmp(&self, other: &Self) -> Option<Ordering> {
        Some(self.cmp(other))
    }
}

/// GitHub Release downloadable asset metadata.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReleaseAsset {
    pub name: String,
    pub download_url: String,
    pub size: u64,
}

/// Parsed release response metadata.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ReleaseMetadata {
    pub tag_name: String,
    pub version: SemVer,
    pub html_url: String,
    pub assets: Vec<ReleaseAsset>,
}

/// Lifecycle phases emitted while checking, downloading, verifying, and applying an update.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdatePhase {
    Checking,
    Downloading {
        version: String,
        received_bytes: u64,
        total_bytes: Option<u64>,
    },
    Verifying {
        version: String,
    },
    Installing {
        version: String,
    },
}

/// Result of checking GitHub Releases against the running Shuddhi version.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UpdateCheckOutcome {
    UpToDate {
        current: String,
        latest: String,
    },
    UpdateAvailable {
        current: String,
        latest: String,
        release_url: String,
        asset: ReleaseAsset,
        expected_sha256: String,
        cached_path: Option<PathBuf>,
    },
}

/// Final outcome after running a full check + direct self-install upgrade flow.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UpdateApplySummary {
    pub status: String,
    pub current_version: String,
    pub latest_version: String,
    pub upgraded: bool,
    pub used_cached_download: bool,
    pub relaunched: bool,
    pub should_exit_current: bool,
    pub detail: String,
}

#[derive(Debug, Deserialize)]
struct GithubReleaseJson {
    tag_name: String,
    #[serde(default)]
    html_url: String,
    #[serde(default)]
    assets: Vec<GithubAssetJson>,
}

#[derive(Debug, Deserialize)]
struct GithubAssetJson {
    name: String,
    browser_download_url: String,
    #[serde(default)]
    size: u64,
}

fn build_update_agent(target_url: &str) -> ureq::Agent {
    let mut cfg = ureq::Agent::config_builder().timeout_global(Some(Duration::from_secs(20)));
    let is_loopback = url::Url::parse(target_url)
        .ok()
        .and_then(|u| u.host_str().map(str::to_owned))
        .is_some_and(|h| {
            h.eq_ignore_ascii_case("localhost") || h == "127.0.0.1" || h == "[::1]" || h == "::1"
        });
    if is_loopback {
        cfg = cfg.proxy(None);
    }
    cfg.build().into()
}

/// Queries the latest GitHub release metadata over TLS with bounded timeouts.
///
/// Time Complexity:  O(A) where A = release asset count
/// Space Complexity: O(A)
pub fn fetch_latest_release(api_url_override: Option<&str>) -> Result<ReleaseMetadata> {
    let env_override = std::env::var(UPDATE_API_OVERRIDE_ENV).ok();
    let api_url = api_url_override
        .or(env_override.as_deref())
        .unwrap_or(GITHUB_LATEST_RELEASE_API);

    let agent = build_update_agent(api_url);
    let body = agent
        .get(api_url)
        .header("Accept", "application/vnd.github+json")
        .header(
            "User-Agent",
            &format!("shuddhi-updater/{}", env!("CARGO_PKG_VERSION")),
        )
        .call()
        .map_err(|err| ShuddhiError::ProbeNetwork(format!("update check failed: {err}")))?
        .into_body()
        .read_to_string()
        .map_err(|err| ShuddhiError::ProbeNetwork(format!("failed reading release JSON: {err}")))?;

    let parsed: GithubReleaseJson =
        serde_json::from_str(&body).map_err(|err| ShuddhiError::StorageCorruption {
            path: api_url.to_owned(),
            reason: format!("invalid release metadata JSON: {err}"),
        })?;

    let version = SemVer::parse(&parsed.tag_name)?;
    let assets = parsed
        .assets
        .into_iter()
        .map(|a| ReleaseAsset {
            name: a.name,
            download_url: a.browser_download_url,
            size: a.size,
        })
        .collect();

    Ok(ReleaseMetadata {
        tag_name: parsed.tag_name,
        version,
        html_url: parsed.html_url,
        assets,
    })
}

/// Parses a `SHA256SUMS.txt` manifest mapping normalized asset filenames -> lowercase 64-hex digests.
///
/// Time Complexity:  O(|raw|)
/// Space Complexity: O(L) where L = line count
pub fn parse_sha256sums(raw: &str) -> HashMap<String, String> {
    let mut map = HashMap::new();
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.splitn(2, char::is_whitespace);
        let Some(digest_raw) = parts.next() else {
            continue;
        };
        let Some(name_raw) = parts.next() else {
            continue;
        };
        let digest = digest_raw.trim().to_ascii_lowercase();
        if digest.len() != 64 || !digest.bytes().all(|b| b.is_ascii_hexdigit()) {
            continue;
        }
        let clean_name = name_raw
            .trim()
            .trim_start_matches('*')
            .trim_start_matches("./")
            .rsplit(['/', '\\'])
            .next()
            .unwrap_or("")
            .to_owned();
        if !clean_name.is_empty() {
            map.insert(clean_name, digest);
        }
    }
    map
}

/// Computes the lowercase hex SHA-256 digest of a file in constant auxiliary memory.
///
/// Time Complexity:  O(F) where F = file byte size
/// Space Complexity: O(1) 64 KiB streaming buffer
pub fn compute_file_sha256(path: &Path) -> Result<String> {
    let file = File::open(path).map_err(|source| ShuddhiError::StorageIo {
        path: path.display().to_string(),
        source,
    })?;
    let mut reader = BufReader::new(file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|source| ShuddhiError::StorageIo {
                path: path.display().to_string(),
                source,
            })?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    let digest = hasher.finalize();
    Ok(encode_hex_lower(&digest))
}

/// Checks whether a newer release exists and locates its verified SHA-256 digest & local cache status.
pub fn check_for_update(
    data_dir: &Path,
    api_url_override: Option<&str>,
    current_version_override: Option<&str>,
    install_method_override: Option<&InstallMethod>,
) -> Result<UpdateCheckOutcome> {
    let current_str = current_version_override.unwrap_or(env!("CARGO_PKG_VERSION"));
    let current_ver = SemVer::parse(current_str)?;
    let release = fetch_latest_release(api_url_override)?;

    if release.version <= current_ver {
        return Ok(UpdateCheckOutcome::UpToDate {
            current: current_ver.to_string(),
            latest: release.version.to_string(),
        });
    }

    let method = match install_method_override {
        Some(m) => m.clone(),
        None => {
            let exe = std::env::current_exe().map_err(|source| ShuddhiError::StorageIo {
                path: "current_exe".to_owned(),
                source,
            })?;
            detect_install_method(&exe)
        }
    };

    let candidates = select_asset_candidates(
        &release.version.to_string(),
        std::env::consts::OS,
        std::env::consts::ARCH,
        &method,
    );
    let asset = candidates
        .iter()
        .find_map(|cand| release.assets.iter().find(|a| a.name == *cand).cloned())
        .ok_or_else(|| {
            ShuddhiError::PlatformUnsupported(format!(
                "release v{} has no matching asset for {}/{} (looked for: {})",
                release.version,
                std::env::consts::OS,
                std::env::consts::ARCH,
                candidates.join(", ")
            ))
        })?;

    let sha_asset = release
        .assets
        .iter()
        .find(|a| a.name.eq_ignore_ascii_case("SHA256SUMS.txt"))
        .ok_or_else(|| ShuddhiError::ProbeRejected {
            reason: format!(
                "release v{} is missing SHA256SUMS.txt integrity manifest",
                release.version
            ),
        })?;

    let agent = build_update_agent(&sha_asset.download_url);
    let sums_raw = agent
        .get(&sha_asset.download_url)
        .header(
            "User-Agent",
            &format!("shuddhi-updater/{}", env!("CARGO_PKG_VERSION")),
        )
        .call()
        .map_err(|err| {
            ShuddhiError::ProbeNetwork(format!("failed fetching SHA256SUMS.txt: {err}"))
        })?
        .into_body()
        .read_to_string()
        .map_err(|err| {
            ShuddhiError::ProbeNetwork(format!("failed reading SHA256SUMS.txt: {err}"))
        })?;

    let sums = parse_sha256sums(&sums_raw);
    let expected_sha256 =
        sums.get(&asset.name)
            .cloned()
            .ok_or_else(|| ShuddhiError::ProbeRejected {
                reason: format!(
                    "SHA256SUMS.txt in v{} does not contain checksum for {}",
                    release.version, asset.name
                ),
            })?;

    let cached_candidate =
        update_cache_file_path(data_dir, &release.version.to_string(), &asset.name);
    let cached_path = if cached_candidate.is_file()
        && compute_file_sha256(&cached_candidate)
            .is_ok_and(|actual| actual.eq_ignore_ascii_case(&expected_sha256))
    {
        Some(cached_candidate)
    } else {
        None
    };

    Ok(UpdateCheckOutcome::UpdateAvailable {
        current: current_ver.to_string(),
        latest: release.version.to_string(),
        release_url: release.html_url,
        asset,
        expected_sha256,
        cached_path,
    })
}

/// Downloads and SHA-256 verifies a release asset, reusing the verified cache entry if already present.
///
/// Time Complexity:  O(F) where F = downloaded asset bytes
/// Space Complexity: O(1) bounded 64 KiB stream + hash state
pub fn resolve_or_download_verified_asset<F>(
    data_dir: &Path,
    latest_version: &str,
    asset: &ReleaseAsset,
    expected_sha256: &str,
    mut on_phase: F,
) -> Result<(PathBuf, bool)>
where
    F: FnMut(UpdatePhase),
{
    let dest_path = update_cache_file_path(data_dir, latest_version, &asset.name);
    if dest_path.is_file()
        && compute_file_sha256(&dest_path)
            .is_ok_and(|actual| actual.eq_ignore_ascii_case(expected_sha256))
    {
        return Ok((dest_path, true));
    }

    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent).map_err(|source| ShuddhiError::StorageIo {
            path: parent.display().to_string(),
            source,
        })?;
    }
    prune_stale_update_caches(data_dir, latest_version);

    let part_path = PathBuf::from(format!("{}.part", dest_path.display()));
    if part_path.exists() {
        let _ = fs::remove_file(&part_path);
    }

    let agent = build_update_agent(&asset.download_url);
    let response = agent
        .get(&asset.download_url)
        .header(
            "User-Agent",
            &format!("shuddhi-updater/{}", env!("CARGO_PKG_VERSION")),
        )
        .call()
        .map_err(|err| ShuddhiError::ProbeNetwork(format!("update download failed: {err}")))?;

    let total_bytes = (asset.size > 0).then_some(asset.size);
    let mut reader = response
        .into_body()
        .into_reader()
        .take(MAX_UPDATE_DOWNLOAD_BYTES + 1);

    let part_file = File::create(&part_path).map_err(|source| ShuddhiError::StorageIo {
        path: part_path.display().to_string(),
        source,
    })?;
    let mut writer = BufWriter::new(part_file);
    let mut hasher = Sha256::new();
    let mut buf = [0u8; 65_536];
    let mut received: u64 = 0;

    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|source| ShuddhiError::StorageIo {
                path: part_path.display().to_string(),
                source,
            })?;
        if n == 0 {
            break;
        }
        received = received.saturating_add(n as u64);
        if received > MAX_UPDATE_DOWNLOAD_BYTES {
            drop(writer);
            let _ = fs::remove_file(&part_path);
            return Err(ShuddhiError::ProbeRejected {
                reason: "update asset exceeded maximum permitted size (128 MiB)".to_owned(),
            });
        }
        hasher.update(&buf[..n]);
        writer
            .write_all(&buf[..n])
            .map_err(|source| ShuddhiError::StorageIo {
                path: part_path.display().to_string(),
                source,
            })?;
        on_phase(UpdatePhase::Downloading {
            version: latest_version.to_owned(),
            received_bytes: received,
            total_bytes,
        });
    }

    writer.flush().map_err(|source| ShuddhiError::StorageIo {
        path: part_path.display().to_string(),
        source,
    })?;
    drop(writer);

    on_phase(UpdatePhase::Verifying {
        version: latest_version.to_owned(),
    });
    let actual_hex = encode_hex_lower(&hasher.finalize());
    if !actual_hex.eq_ignore_ascii_case(expected_sha256) {
        let _ = fs::remove_file(&part_path);
        return Err(ShuddhiError::ProbeRejected {
            reason: format!(
                "SHA-256 verification failed for {} (expected {}, got {actual_hex})",
                asset.name, expected_sha256
            ),
        });
    }

    if dest_path.exists() {
        let _ = fs::remove_file(&dest_path);
    }
    fs::rename(&part_path, &dest_path).map_err(|source| ShuddhiError::StorageIo {
        path: dest_path.display().to_string(),
        source,
    })?;

    Ok((dest_path, false))
}

/// Checks for the latest release and, if newer, downloads (or reuses verified cache),
/// verifies SHA-256, installs in-place, and optionally relaunches the upgraded binary.
pub fn check_and_install_update<F>(
    data_dir: &Path,
    api_url_override: Option<&str>,
    current_version_override: Option<&str>,
    install_method_override: Option<&InstallMethod>,
    relaunch: bool,
    relaunch_args: &[&str],
    mut on_phase: F,
) -> Result<UpdateApplySummary>
where
    F: FnMut(UpdatePhase),
{
    on_phase(UpdatePhase::Checking);
    match check_for_update(
        data_dir,
        api_url_override,
        current_version_override,
        install_method_override,
    )? {
        UpdateCheckOutcome::UpToDate { current, latest } => Ok(UpdateApplySummary {
            status: "up_to_date".to_owned(),
            current_version: current.clone(),
            latest_version: latest,
            upgraded: false,
            used_cached_download: false,
            relaunched: false,
            should_exit_current: false,
            detail: format!("Shuddhi v{current} is already the latest version."),
        }),
        UpdateCheckOutcome::UpdateAvailable {
            current,
            latest,
            asset,
            expected_sha256,
            ..
        } => {
            let (artifact_path, used_cache) = resolve_or_download_verified_asset(
                data_dir,
                &latest,
                &asset,
                &expected_sha256,
                &mut on_phase,
            )?;

            on_phase(UpdatePhase::Installing {
                version: latest.clone(),
            });
            let method = match install_method_override {
                Some(m) => m.clone(),
                None => {
                    let exe =
                        std::env::current_exe().map_err(|source| ShuddhiError::StorageIo {
                            path: "current_exe".to_owned(),
                            source,
                        })?;
                    detect_install_method(&exe)
                }
            };
            let outcome = install_verified_artifact(
                &artifact_path,
                &asset.name,
                &method,
                relaunch,
                relaunch_args,
            )?;

            Ok(UpdateApplySummary {
                status: "upgraded".to_owned(),
                current_version: current,
                latest_version: latest,
                upgraded: true,
                used_cached_download: used_cache,
                relaunched: outcome.relaunched,
                should_exit_current: outcome.should_exit_current,
                detail: outcome.detail,
            })
        }
    }
}

fn update_cache_file_path(data_dir: &Path, version: &str, asset_name: &str) -> PathBuf {
    let clean_ver = version.trim_start_matches('v');
    data_dir
        .join("updates")
        .join(format!("v{clean_ver}"))
        .join(asset_name)
}

fn prune_stale_update_caches(data_dir: &Path, keep_version: &str) {
    let updates_dir = data_dir.join("updates");
    let keep_dir = format!("v{}", keep_version.trim_start_matches('v'));
    let Ok(entries) = fs::read_dir(updates_dir) else {
        return;
    };
    for entry in entries.flatten() {
        let p = entry.path();
        if p.is_dir()
            && p.file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n != keep_dir)
        {
            let _ = fs::remove_dir_all(p);
        }
    }
}

fn encode_hex_lower(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0F) as usize] as char);
    }
    out
}

#[cfg(test)]
mod tests {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::thread;

    use super::*;
    use archive::build_deflated_zip_bytes;

    #[test]
    fn semver_ordering_handles_release_and_prerelease_tags() {
        let v041 = SemVer::parse("0.4.1").unwrap();
        let v050_rc = SemVer::parse("v0.5.0-rc.1").unwrap();
        let v050 = SemVer::parse("v0.5.0").unwrap();
        let v100 = SemVer::parse("1.0.0").unwrap();
        assert!(v041 < v050_rc);
        assert!(v050_rc < v050);
        assert!(v050 < v100);
    }

    #[test]
    fn sha256sums_parser_extracts_normalized_basenames() {
        let txt = "\
# Release checksums
0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef  ./release-assets/shuddhi-0.5.0-windows-x64-portable.zip
fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210 *Shuddhi-0.5.0-android-universal.apk
";
        let map = parse_sha256sums(txt);
        assert_eq!(
            map.get("shuddhi-0.5.0-windows-x64-portable.zip")
                .map(String::as_str),
            Some("0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef")
        );
        assert_eq!(
            map.get("Shuddhi-0.5.0-android-universal.apk")
                .map(String::as_str),
            Some("fedcba9876543210fedcba9876543210fedcba9876543210fedcba9876543210")
        );
    }

    #[test]
    fn real_loopback_self_update_downloads_verifies_caches_and_replaces_binary() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("shuddhi_updater_e2e_{nanos}"));
        let data_dir = root.join("data");
        let target_exe = root.join("bin").join("shuddhi.exe");
        fs::create_dir_all(target_exe.parent().unwrap()).unwrap();
        fs::write(&target_exe, b"OLD_BINARY_0_4_1").unwrap();

        let new_payload = b"NEW_VERIFIED_SHUDDHI_BINARY_0_5_0";
        let zip_bytes = build_deflated_zip_bytes("shuddhi.exe", new_payload).unwrap();
        let mut hasher = Sha256::new();
        hasher.update(&zip_bytes);
        let zip_sha = encode_hex_lower(&hasher.finalize());

        let asset_name = select_asset_candidates(
            "0.5.0",
            std::env::consts::OS,
            std::env::consts::ARCH,
            &InstallMethod::WindowsPortable {
                exe_path: target_exe.clone(),
            },
        )
        .into_iter()
        .next()
        .unwrap();

        // Serve either zip or tar.gz matching host OS so this test passes identically on Win/Mac/Linux!
        let (served_name, served_bytes, served_sha, method) = if cfg!(target_os = "windows") {
            (
                asset_name.clone(),
                zip_bytes.clone(),
                zip_sha.clone(),
                InstallMethod::WindowsPortable {
                    exe_path: target_exe.clone(),
                },
            )
        } else {
            let tar_bytes =
                archive::build_tar_gz_bytes(&[("shuddhi/shuddhi", new_payload, 0o755)]).unwrap();
            let mut th = Sha256::new();
            th.update(&tar_bytes);
            let tar_sha = encode_hex_lower(&th.finalize());
            let m = if cfg!(target_os = "macos") {
                InstallMethod::MacOsBinary {
                    exe_path: target_exe.clone(),
                }
            } else {
                InstallMethod::LinuxBinary {
                    exe_path: target_exe.clone(),
                }
            };
            let cname =
                select_asset_candidates("0.5.0", std::env::consts::OS, std::env::consts::ARCH, &m)
                    .into_iter()
                    .next()
                    .unwrap();
            (cname, tar_bytes, tar_sha, m)
        };

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");

        let sums_body = format!("{served_sha}  {served_name}\n");
        let release_json = serde_json::json!({
            "tag_name": "v0.5.0",
            "html_url": format!("{base_url}/releases/tag/v0.5.0"),
            "assets": [
                {
                    "name": served_name,
                    "browser_download_url": format!("{base_url}/asset/{served_name}"),
                    "size": served_bytes.len()
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": format!("{base_url}/SHA256SUMS.txt"),
                    "size": sums_body.len()
                }
            ]
        })
        .to_string();

        // Expect 5 HTTP calls across two runs:
        // Run 1: /latest, /SHA256SUMS.txt, /asset/...
        // Run 2 (cached!): /latest, /SHA256SUMS.txt (NO re-download of /asset!)
        let srv_bytes = served_bytes.clone();
        let srv_sums = sums_body.clone();
        let srv_json = release_json.clone();
        let asset_downloads = std::sync::Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let asset_downloads_srv = std::sync::Arc::clone(&asset_downloads);

        let srv = thread::spawn(move || {
            for _ in 0..5 {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let req_path = req_str
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (ct, body): (&str, Vec<u8>) = if req_path == "/latest" {
                    ("application/json", srv_json.as_bytes().to_vec())
                } else if req_path == "/SHA256SUMS.txt" {
                    ("text/plain", srv_sums.as_bytes().to_vec())
                } else {
                    asset_downloads_srv.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
                    ("application/octet-stream", srv_bytes.clone())
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        let api_url = format!("{base_url}/latest");
        let first = check_and_install_update(
            &data_dir,
            Some(&api_url),
            Some("0.4.1"),
            Some(&method),
            false,
            &[],
            |_| {},
        )
        .unwrap();
        assert!(first.upgraded);
        assert!(!first.used_cached_download);
        assert_eq!(first.latest_version, "0.5.0");
        assert_eq!(fs::read(&target_exe).unwrap(), new_payload);
        assert_eq!(asset_downloads.load(std::sync::atomic::Ordering::SeqCst), 1);

        // Second run at 0.4.1 MUST reuse the verified cached asset without downloading it again!
        fs::write(&target_exe, b"OLD_AGAIN").unwrap();
        let second = check_and_install_update(
            &data_dir,
            Some(&api_url),
            Some("0.4.1"),
            Some(&method),
            false,
            &[],
            |_| {},
        )
        .unwrap();
        assert!(second.upgraded);
        assert!(second.used_cached_download);
        assert_eq!(fs::read(&target_exe).unwrap(), new_payload);
        assert_eq!(asset_downloads.load(std::sync::atomic::Ordering::SeqCst), 1);

        let _ = srv.join();
        let _ = fs::remove_dir_all(&root);
    }

    #[test]
    fn self_update_rejects_tampered_sha256_and_reports_up_to_date_when_current_matches() {
        let nanos = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let root = std::env::temp_dir().join(format!("shuddhi_updater_tamper_{nanos}"));
        let data_dir = root.join("data");
        let target_exe = root.join("shuddhi.exe");
        fs::create_dir_all(&root).unwrap();
        fs::write(&target_exe, b"ORIGINAL_SAFE_BIN").unwrap();

        let payload = build_deflated_zip_bytes("shuddhi.exe", b"TAMPERED_BIN").unwrap();
        let wrong_sha = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff";
        let method = InstallMethod::WindowsPortable {
            exe_path: target_exe.clone(),
        };
        let asset_name = select_asset_candidates(
            "0.9.0",
            std::env::consts::OS,
            std::env::consts::ARCH,
            &method,
        )
        .into_iter()
        .next()
        .unwrap();

        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = listener.local_addr().unwrap();
        let base_url = format!("http://{addr}");
        let sums_body = format!("{wrong_sha}  {asset_name}\n");
        let release_json = serde_json::json!({
            "tag_name": "v0.9.0",
            "html_url": format!("{base_url}/releases/v0.9.0"),
            "assets": [
                {
                    "name": asset_name,
                    "browser_download_url": format!("{base_url}/asset/{asset_name}"),
                    "size": payload.len()
                },
                {
                    "name": "SHA256SUMS.txt",
                    "browser_download_url": format!("{base_url}/SHA256SUMS.txt"),
                    "size": sums_body.len()
                }
            ]
        })
        .to_string();

        let srv = thread::spawn(move || {
            for _ in 0..4 {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(_) => break,
                };
                let mut req_buf = [0u8; 2048];
                let n = stream.read(&mut req_buf).unwrap_or(0);
                let req_str = String::from_utf8_lossy(&req_buf[..n]);
                let req_path = req_str
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("/");
                let (ct, body): (&str, Vec<u8>) = if req_path == "/latest" {
                    ("application/json", release_json.as_bytes().to_vec())
                } else if req_path == "/SHA256SUMS.txt" {
                    ("text/plain", sums_body.as_bytes().to_vec())
                } else {
                    ("application/octet-stream", payload.clone())
                };
                let head = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {ct}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                    body.len()
                );
                let _ = stream.write_all(head.as_bytes());
                let _ = stream.write_all(&body);
                let _ = stream.flush();
            }
        });

        let api_url = format!("{base_url}/latest");

        // 1. Up-to-date check when already at 0.9.0 requires only 1 API call and zero downloads.
        let up_to_date = check_and_install_update(
            &data_dir,
            Some(&api_url),
            Some("0.9.0"),
            Some(&method),
            false,
            &[],
            |_| {},
        )
        .unwrap();
        assert!(!up_to_date.upgraded);
        assert_eq!(up_to_date.status, "up_to_date");

        // 2. Tampered SHA-256 must fail closed and leave original executable completely intact.
        let err = check_and_install_update(
            &data_dir,
            Some(&api_url),
            Some("0.4.1"),
            Some(&method),
            false,
            &[],
            |_| {},
        )
        .unwrap_err();
        assert!(err.to_string().contains("SHA-256"));
        assert_eq!(fs::read(&target_exe).unwrap(), b"ORIGINAL_SAFE_BIN");

        let _ = srv.join();
        let _ = fs::remove_dir_all(&root);
    }
}
