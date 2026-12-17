use std::fs;
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use crate::core::error::{Result, ShuddhiError};

use super::archive::{
    extract_single_file_from_zip, extract_tar_gz_to_dir, find_extracted_dir, find_extracted_file,
};

/// Detected host installation layout governing how in-place upgrades are applied.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum InstallMethod {
    WindowsNsis {
        exe_path: PathBuf,
        install_dir: PathBuf,
    },
    WindowsPortable {
        exe_path: PathBuf,
    },
    MacOsAppBundle {
        app_bundle: PathBuf,
        exe_path: PathBuf,
    },
    MacOsBinary {
        exe_path: PathBuf,
    },
    LinuxDeb {
        exe_path: PathBuf,
    },
    LinuxRpm {
        exe_path: PathBuf,
    },
    LinuxBinary {
        exe_path: PathBuf,
    },
}

impl InstallMethod {
    pub fn executable_path(&self) -> &Path {
        match self {
            Self::WindowsNsis { exe_path, .. }
            | Self::WindowsPortable { exe_path }
            | Self::MacOsAppBundle { exe_path, .. }
            | Self::MacOsBinary { exe_path }
            | Self::LinuxDeb { exe_path }
            | Self::LinuxRpm { exe_path }
            | Self::LinuxBinary { exe_path } => exe_path,
        }
    }
}

/// Result returned after applying a SHA-256 verified update artifact.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct InstallOutcome {
    pub target_path: PathBuf,
    pub relaunched: bool,
    pub should_exit_current: bool,
    pub detail: String,
}

/// Detects the active OS installation method from the executable path.
///
/// Time Complexity:  O(D) path ancestor inspection (bounded < 16)
/// Space Complexity: O(P)
pub fn detect_install_method(current_exe: &Path) -> InstallMethod {
    #[cfg(target_os = "windows")]
    {
        if let Some(parent) = current_exe.parent()
            && parent.join("Uninstall.exe").is_file()
        {
            return InstallMethod::WindowsNsis {
                exe_path: current_exe.to_path_buf(),
                install_dir: parent.to_path_buf(),
            };
        }
        InstallMethod::WindowsPortable {
            exe_path: current_exe.to_path_buf(),
        }
    }

    #[cfg(target_os = "macos")]
    {
        for ancestor in current_exe.ancestors() {
            if ancestor
                .extension()
                .and_then(|e| e.to_str())
                .is_some_and(|e| e.eq_ignore_ascii_case("app"))
            {
                return InstallMethod::MacOsAppBundle {
                    app_bundle: ancestor.to_path_buf(),
                    exe_path: current_exe.to_path_buf(),
                };
            }
        }
        InstallMethod::MacOsBinary {
            exe_path: current_exe.to_path_buf(),
        }
    }

    #[cfg(target_os = "linux")]
    {
        if current_exe == Path::new("/usr/bin/shuddhi") {
            if Command::new("dpkg-query")
                .args(["-S", "/usr/bin/shuddhi"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
            {
                return InstallMethod::LinuxDeb {
                    exe_path: current_exe.to_path_buf(),
                };
            }
            if Command::new("rpm")
                .args(["-qf", "/usr/bin/shuddhi"])
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()
                .is_ok_and(|s| s.success())
            {
                return InstallMethod::LinuxRpm {
                    exe_path: current_exe.to_path_buf(),
                };
            }
        }
        InstallMethod::LinuxBinary {
            exe_path: current_exe.to_path_buf(),
        }
    }

    #[cfg(not(any(target_os = "windows", target_os = "macos", target_os = "linux")))]
    {
        InstallMethod::LinuxBinary {
            exe_path: current_exe.to_path_buf(),
        }
    }
}

/// Computes ordered GitHub Release asset candidate filenames for `(os, arch, method)`.
///
/// Time Complexity:  O(1)
/// Space Complexity: O(1)
pub fn select_asset_candidates(
    version: &str,
    os: &str,
    arch: &str,
    method: &InstallMethod,
) -> Vec<String> {
    let ver = version.trim_start_matches('v');
    match os {
        "windows" => {
            let win_arch = if arch == "aarch64" { "arm64" } else { "x64" };
            match method {
                InstallMethod::WindowsNsis { .. } => vec![
                    format!("Shuddhi-Setup-{ver}-windows-{win_arch}.exe"),
                    format!("shuddhi-{ver}-windows-{win_arch}-portable.zip"),
                ],
                _ => vec![
                    format!("shuddhi-{ver}-windows-{win_arch}-portable.zip"),
                    format!("Shuddhi-Setup-{ver}-windows-{win_arch}.exe"),
                ],
            }
        }
        "macos" => vec![format!("shuddhi-{ver}-macos-universal.tar.gz")],
        "linux" => {
            let tar_arch = if arch == "aarch64" { "arm64" } else { "x64" };
            let deb_arch = if arch == "aarch64" { "arm64" } else { "amd64" };
            let rpm_arch = if arch == "aarch64" {
                "aarch64"
            } else {
                "x86_64"
            };
            match method {
                InstallMethod::LinuxDeb { .. } => vec![
                    format!("shuddhi_{ver}_linux_{deb_arch}.deb"),
                    format!("shuddhi-{ver}-linux-{tar_arch}.tar.gz"),
                ],
                InstallMethod::LinuxRpm { .. } => vec![
                    format!("shuddhi-{ver}-1.{rpm_arch}.rpm"),
                    format!("shuddhi-{ver}-linux-{tar_arch}.tar.gz"),
                ],
                _ => vec![format!("shuddhi-{ver}-linux-{tar_arch}.tar.gz")],
            }
        }
        _ => Vec::new(),
    }
}

/// Removes any leftover `.old` executable left behind by a prior Windows self-replacement.
pub fn cleanup_stale_old_binary() {
    let Ok(exe) = std::env::current_exe() else {
        return;
    };
    let old_path = PathBuf::from(format!("{}.old", exe.display()));
    if old_path.is_file() {
        let _ = fs::remove_file(&old_path);
    }
}

/// Installs a SHA-256 verified update artifact in-place according to `method`.
///
/// Time Complexity:  O(F) archive extraction & atomic swap
/// Space Complexity: O(F) staging buffer
pub fn install_verified_artifact(
    artifact_path: &Path,
    asset_name: &str,
    method: &InstallMethod,
    relaunch: bool,
    relaunch_args: &[&str],
) -> Result<InstallOutcome> {
    match method {
        InstallMethod::WindowsNsis {
            exe_path,
            install_dir,
        } if asset_name.to_ascii_lowercase().ends_with(".exe") => {
            install_windows_nsis(artifact_path, exe_path, install_dir)
        }
        InstallMethod::WindowsNsis { exe_path, .. }
        | InstallMethod::WindowsPortable { exe_path } => {
            install_windows_portable_zip(artifact_path, exe_path, relaunch, relaunch_args)
        }
        InstallMethod::MacOsAppBundle {
            app_bundle,
            exe_path,
        } => install_macos_bundle(artifact_path, app_bundle, exe_path, relaunch, relaunch_args),
        InstallMethod::MacOsBinary { exe_path } => {
            install_tarball_binary(artifact_path, exe_path, relaunch, relaunch_args)
        }
        InstallMethod::LinuxDeb { exe_path } if asset_name.ends_with(".deb") => {
            install_linux_deb(artifact_path, exe_path, relaunch, relaunch_args)
        }
        InstallMethod::LinuxRpm { exe_path } if asset_name.ends_with(".rpm") => {
            install_linux_rpm(artifact_path, exe_path, relaunch, relaunch_args)
        }
        InstallMethod::LinuxDeb { exe_path }
        | InstallMethod::LinuxRpm { exe_path }
        | InstallMethod::LinuxBinary { exe_path } => {
            install_tarball_binary(artifact_path, exe_path, relaunch, relaunch_args)
        }
    }
}

fn install_windows_nsis(
    setup_exe: &Path,
    exe_path: &Path,
    install_dir: &Path,
) -> Result<InstallOutcome> {
    let mut cmd = Command::new(setup_exe);
    cmd.arg("/S")
        .arg(format!("/D={}", install_dir.display()))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());

    #[cfg(target_os = "windows")]
    {
        use std::os::windows::process::CommandExt;
        const DETACHED_PROCESS: u32 = 0x0000_0008;
        const CREATE_NO_WINDOW: u32 = 0x0800_0000;
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
    }

    cmd.spawn().map_err(|source| ShuddhiError::StorageIo {
        path: setup_exe.display().to_string(),
        source,
    })?;

    Ok(InstallOutcome {
        target_path: exe_path.to_path_buf(),
        relaunched: true,
        should_exit_current: true,
        detail: format!(
            "Launched silent Windows upgrade via {}",
            setup_exe.display()
        ),
    })
}

fn install_windows_portable_zip(
    zip_path: &Path,
    target_exe: &Path,
    relaunch: bool,
    relaunch_args: &[&str],
) -> Result<InstallOutcome> {
    let parent = target_exe.parent().ok_or_else(|| ShuddhiError::StorageIo {
        path: target_exe.display().to_string(),
        source: std::io::Error::other("executable has no parent directory"),
    })?;
    fs::create_dir_all(parent).map_err(|source| ShuddhiError::StorageIo {
        path: parent.display().to_string(),
        source,
    })?;

    let new_tmp = PathBuf::from(format!("{}.new", target_exe.display()));
    let old_tmp = PathBuf::from(format!("{}.old", target_exe.display()));

    if new_tmp.exists() {
        let _ = fs::remove_file(&new_tmp);
    }
    extract_single_file_from_zip(zip_path, "shuddhi.exe", &new_tmp)?;

    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = fs::set_permissions(&new_tmp, fs::Permissions::from_mode(0o755));
    }

    if old_tmp.exists() {
        let _ = fs::remove_file(&old_tmp);
    }
    if target_exe.exists() {
        fs::rename(target_exe, &old_tmp).map_err(|source| ShuddhiError::StorageIo {
            path: target_exe.display().to_string(),
            source,
        })?;
    }
    if let Err(err) = fs::rename(&new_tmp, target_exe) {
        if old_tmp.exists() {
            let _ = fs::rename(&old_tmp, target_exe);
        }
        return Err(ShuddhiError::StorageIo {
            path: target_exe.display().to_string(),
            source: err,
        });
    }

    #[allow(unused_mut)]
    let mut relaunched = false;
    if relaunch {
        let mut cmd = Command::new(target_exe);
        cmd.args(relaunch_args)
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null());
        #[cfg(target_os = "windows")]
        {
            use std::os::windows::process::CommandExt;
            const DETACHED_PROCESS: u32 = 0x0000_0008;
            const CREATE_NO_WINDOW: u32 = 0x0800_0000;
            cmd.creation_flags(DETACHED_PROCESS | CREATE_NO_WINDOW);
        }
        if cmd.spawn().is_ok() {
            relaunched = true;
        }
    } else if old_tmp.exists() {
        let _ = fs::remove_file(&old_tmp);
    }

    Ok(InstallOutcome {
        target_path: target_exe.to_path_buf(),
        relaunched,
        should_exit_current: relaunch,
        detail: format!("Upgraded executable at {}", target_exe.display()),
    })
}

fn install_macos_bundle(
    tar_gz_path: &Path,
    app_bundle: &Path,
    exe_path: &Path,
    relaunch: bool,
    relaunch_args: &[&str],
) -> Result<InstallOutcome> {
    let stage = make_temp_stage_dir("shuddhi_macos_stage")?;
    extract_tar_gz_to_dir(tar_gz_path, &stage)?;
    let new_bundle = find_extracted_dir(&stage, "Shuddhi.app").ok_or_else(|| {
        ShuddhiError::StorageCorruption {
            path: tar_gz_path.display().to_string(),
            reason: "archive missing Shuddhi.app bundle".to_owned(),
        }
    })?;

    let parent = app_bundle.parent().ok_or_else(|| ShuddhiError::StorageIo {
        path: app_bundle.display().to_string(),
        source: std::io::Error::other("bundle has no parent directory"),
    })?;
    let bak_bundle = parent.join("Shuddhi.app.bak");

    let direct_swap_ok = (|| -> std::io::Result<()> {
        if bak_bundle.exists() {
            fs::remove_dir_all(&bak_bundle)?;
        }
        if app_bundle.exists() {
            fs::rename(app_bundle, &bak_bundle)?;
        }
        if let Err(err) = fs::rename(&new_bundle, app_bundle) {
            if bak_bundle.exists() {
                let _ = fs::rename(&bak_bundle, app_bundle);
            }
            return Err(err);
        }
        if bak_bundle.exists() {
            let _ = fs::remove_dir_all(&bak_bundle);
        }
        Ok(())
    })();

    if let Err(err) = direct_swap_ok {
        #[cfg(target_os = "macos")]
        {
            let _ = err;
            let script = format!(
                "do shell script \"rm -rf '{}' && mv '{}' '{}'\" with administrator privileges",
                escape_sh_single(&app_bundle.display().to_string()),
                escape_sh_single(&new_bundle.display().to_string()),
                escape_sh_single(&app_bundle.display().to_string()),
            );
            let status = Command::new("osascript")
                .arg("-e")
                .arg(&script)
                .status()
                .map_err(|source| ShuddhiError::StorageIo {
                    path: app_bundle.display().to_string(),
                    source,
                })?;
            if !status.success() {
                let _ = fs::remove_dir_all(&stage);
                return Err(ShuddhiError::PlatformUnsupported(
                    "macOS bundle replacement cancelled or failed".to_owned(),
                ));
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = fs::remove_dir_all(&stage);
            return Err(ShuddhiError::StorageIo {
                path: app_bundle.display().to_string(),
                source: err,
            });
        }
    }

    let _ = fs::remove_dir_all(&stage);

    #[allow(unused_mut)]
    let mut relaunched = false;
    if relaunch {
        #[cfg(target_os = "macos")]
        {
            if relaunch_args.is_empty() {
                relaunched = Command::new("open")
                    .arg("-n")
                    .arg(app_bundle)
                    .spawn()
                    .is_ok();
            } else {
                relaunched = Command::new(exe_path)
                    .args(relaunch_args)
                    .stdin(Stdio::null())
                    .stdout(Stdio::null())
                    .stderr(Stdio::null())
                    .spawn()
                    .is_ok();
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            let _ = (exe_path, relaunch_args);
        }
    }

    Ok(InstallOutcome {
        target_path: app_bundle.to_path_buf(),
        relaunched,
        should_exit_current: relaunch,
        detail: format!("Upgraded macOS bundle at {}", app_bundle.display()),
    })
}

fn install_tarball_binary(
    tar_gz_path: &Path,
    target_exe: &Path,
    relaunch: bool,
    relaunch_args: &[&str],
) -> Result<InstallOutcome> {
    let stage = make_temp_stage_dir("shuddhi_tar_stage")?;
    extract_tar_gz_to_dir(tar_gz_path, &stage)?;
    let bin_name = target_exe
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("shuddhi");
    let extracted_bin = find_extracted_file(&stage, bin_name)
        .or_else(|| find_extracted_file(&stage, "shuddhi"))
        .ok_or_else(|| ShuddhiError::StorageCorruption {
            path: tar_gz_path.display().to_string(),
            reason: format!("archive does not contain '{bin_name}' executable"),
        })?;

    let parent = target_exe.parent().ok_or_else(|| ShuddhiError::StorageIo {
        path: target_exe.display().to_string(),
        source: std::io::Error::other("target executable has no parent directory"),
    })?;
    fs::create_dir_all(parent).map_err(|source| ShuddhiError::StorageIo {
        path: parent.display().to_string(),
        source,
    })?;

    let staged_sibling = parent.join(format!(".{bin_name}.upgrade.tmp"));
    fs::copy(&extracted_bin, &staged_sibling).map_err(|source| ShuddhiError::StorageIo {
        path: staged_sibling.display().to_string(),
        source,
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&staged_sibling, fs::Permissions::from_mode(0o755)).map_err(
            |source| ShuddhiError::StorageIo {
                path: staged_sibling.display().to_string(),
                source,
            },
        )?;
    }

    fs::rename(&staged_sibling, target_exe).map_err(|source| ShuddhiError::StorageIo {
        path: target_exe.display().to_string(),
        source,
    })?;
    let _ = fs::remove_dir_all(&stage);

    #[allow(unused_mut)]
    let mut relaunched = false;
    if relaunch {
        #[cfg(target_os = "linux")]
        {
            let systemd_restarted = Command::new("systemctl")
                .args(["--user", "is-active", "--quiet", "shuddhi.service"])
                .status()
                .is_ok_and(|s| s.success())
                && Command::new("systemctl")
                    .args(["--user", "restart", "shuddhi.service"])
                    .status()
                    .is_ok_and(|s| s.success());
            if systemd_restarted {
                relaunched = true;
            }
        }
        if !relaunched {
            relaunched = Command::new(target_exe)
                .args(relaunch_args)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .spawn()
                .is_ok();
        }
    }

    Ok(InstallOutcome {
        target_path: target_exe.to_path_buf(),
        relaunched,
        should_exit_current: relaunch,
        detail: format!("Upgraded executable at {}", target_exe.display()),
    })
}

fn install_linux_deb(
    deb_path: &Path,
    exe_path: &Path,
    relaunch: bool,
    relaunch_args: &[&str],
) -> Result<InstallOutcome> {
    let status = run_elevated_linux(&["dpkg", "-i", &deb_path.display().to_string()])?;
    if !status.success() {
        return Err(ShuddhiError::PlatformUnsupported(
            "dpkg upgrade failed or was cancelled".to_owned(),
        ));
    }
    let relaunched = relaunch_linux_binary(exe_path, relaunch, relaunch_args);
    Ok(InstallOutcome {
        target_path: exe_path.to_path_buf(),
        relaunched,
        should_exit_current: relaunch,
        detail: format!("Installed Debian package {}", deb_path.display()),
    })
}

fn install_linux_rpm(
    rpm_path: &Path,
    exe_path: &Path,
    relaunch: bool,
    relaunch_args: &[&str],
) -> Result<InstallOutcome> {
    let status = run_elevated_linux(&["rpm", "-Uvh", &rpm_path.display().to_string()])?;
    if !status.success() {
        return Err(ShuddhiError::PlatformUnsupported(
            "rpm upgrade failed or was cancelled".to_owned(),
        ));
    }
    let relaunched = relaunch_linux_binary(exe_path, relaunch, relaunch_args);
    Ok(InstallOutcome {
        target_path: exe_path.to_path_buf(),
        relaunched,
        should_exit_current: relaunch,
        detail: format!("Installed RPM package {}", rpm_path.display()),
    })
}

fn run_elevated_linux(args: &[&str]) -> Result<std::process::ExitStatus> {
    let first = args.first().copied().unwrap_or("dpkg");
    let rest = &args[1..];
    if let Ok(status) = Command::new("pkexec").args(args).status() {
        return Ok(status);
    }
    Command::new(first)
        .args(rest)
        .status()
        .map_err(|source| ShuddhiError::StorageIo {
            path: first.to_owned(),
            source,
        })
}

fn relaunch_linux_binary(exe_path: &Path, relaunch: bool, relaunch_args: &[&str]) -> bool {
    if !relaunch {
        return false;
    }
    if Command::new("systemctl")
        .args(["--user", "is-active", "--quiet", "shuddhi.service"])
        .status()
        .is_ok_and(|s| s.success())
        && Command::new("systemctl")
            .args(["--user", "restart", "shuddhi.service"])
            .status()
            .is_ok_and(|s| s.success())
    {
        return true;
    }
    Command::new(exe_path)
        .args(relaunch_args)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .is_ok()
}

fn make_temp_stage_dir(prefix: &str) -> Result<PathBuf> {
    let nanos = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let dir = std::env::temp_dir().join(format!("{prefix}_{}_{nanos}", std::process::id()));
    fs::create_dir_all(&dir).map_err(|source| ShuddhiError::StorageIo {
        path: dir.display().to_string(),
        source,
    })?;
    Ok(dir)
}

#[cfg(target_os = "macos")]
fn escape_sh_single(raw: &str) -> String {
    raw.replace('\'', "'\\''")
}
