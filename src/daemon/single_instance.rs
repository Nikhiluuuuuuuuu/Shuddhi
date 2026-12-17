use std::fs;
use std::path::{Path, PathBuf};

use crate::core::error::{Result, ShuddhiError};

pub fn pid_file_path(data_dir: &Path) -> PathBuf {
    data_dir.join("shuddhi.pid")
}

pub fn stop_signal_path(data_dir: &Path) -> PathBuf {
    data_dir.join("shuddhi.stop")
}

pub fn undo_signal_path(data_dir: &Path) -> PathBuf {
    data_dir.join("shuddhi.undo")
}

/// Exclusive single-instance PID lock guard ensuring only one hidden daemon watches the clipboard.
pub struct InstanceLockGuard {
    pid_path: PathBuf,
    stop_path: PathBuf,
    undo_path: PathBuf,
}

impl InstanceLockGuard {
    /// Acquires the daemon lockfile or fails with `DaemonAlreadyRunning` if an active PID holds it.
    pub fn acquire(data_dir: &Path) -> Result<Self> {
        fs::create_dir_all(data_dir).map_err(|source| ShuddhiError::StorageIo {
            path: data_dir.display().to_string(),
            source,
        })?;

        let pid_path = pid_file_path(data_dir);
        let stop_path = stop_signal_path(data_dir);
        let undo_path = undo_signal_path(data_dir);

        if let Some(existing_pid) = read_running_pid(data_dir) {
            if existing_pid != std::process::id() {
                return Err(ShuddhiError::DaemonAlreadyRunning(existing_pid));
            }
        }

        // Clear any stale stop/undo sentinels left behind by a prior shutdown.
        if stop_path.is_file() {
            let _ = fs::remove_file(&stop_path);
        }
        if undo_path.is_file() {
            let _ = fs::remove_file(&undo_path);
        }

        let current_pid = std::process::id();
        fs::write(&pid_path, current_pid.to_string()).map_err(|source| {
            ShuddhiError::StorageIo {
                path: pid_path.display().to_string(),
                source,
            }
        })?;

        Ok(Self {
            pid_path,
            stop_path,
            undo_path,
        })
    }

    pub fn stop_requested(&self) -> bool {
        self.stop_path.is_file()
    }

    /// Consumes a pending external Undo request signal if present.
    pub fn take_undo_request(&self) -> bool {
        if self.undo_path.is_file() {
            let _ = fs::remove_file(&self.undo_path);
            true
        } else {
            false
        }
    }
}

impl Drop for InstanceLockGuard {
    fn drop(&mut self) {
        let _ = fs::remove_file(&self.pid_path);
        let _ = fs::remove_file(&self.stop_path);
        let _ = fs::remove_file(&self.undo_path);
    }
}

/// Returns `Some(pid)` if a `shuddhi` tray daemon process is currently running.
pub fn read_running_pid(data_dir: &Path) -> Option<u32> {
    let pid_path = pid_file_path(data_dir);
    let raw = fs::read_to_string(pid_path).ok()?;
    let pid: u32 = raw.trim().parse().ok()?;
    if is_pid_alive(pid) { Some(pid) } else { None }
}

/// Signals a running hidden daemon to terminate cleanly.
pub fn request_stop(data_dir: &Path) -> Result<Option<u32>> {
    let running = read_running_pid(data_dir);
    if running.is_some() {
        let stop_path = stop_signal_path(data_dir);
        fs::write(&stop_path, b"stop").map_err(|source| ShuddhiError::StorageIo {
            path: stop_path.display().to_string(),
            source,
        })?;
    }
    Ok(running)
}

/// Signals a running hidden daemon to perform an immediate Undo on its active history.
pub fn request_undo(data_dir: &Path) -> Result<Option<u32>> {
    let running = read_running_pid(data_dir);
    if running.is_some() {
        let undo_path = undo_signal_path(data_dir);
        fs::write(&undo_path, b"undo").map_err(|source| ShuddhiError::StorageIo {
            path: undo_path.display().to_string(),
            source,
        })?;
    }
    Ok(running)
}

fn is_pid_alive(pid: u32) -> bool {
    if pid == 0 {
        return false;
    }
    #[cfg(target_os = "windows")]
    {
        use core::ffi::c_void;

        const PROCESS_QUERY_LIMITED_INFORMATION: u32 = 0x1000;
        const STILL_ACTIVE: u32 = 259;
        const ERROR_ACCESS_DENIED: u32 = 5;

        unsafe extern "system" {
            fn OpenProcess(
                dw_desired_access: u32,
                b_inherit_handle: i32,
                dw_process_id: u32,
            ) -> *mut c_void;
            fn GetExitCodeProcess(h_process: *mut c_void, lp_exit_code: *mut u32) -> i32;
            fn CloseHandle(h_object: *mut c_void) -> i32;
            fn GetLastError() -> u32;
        }

        // SAFETY: `OpenProcess` with `PROCESS_QUERY_LIMITED_INFORMATION` performs a read-only
        // kernel handle lookup for `pid`; if non-null, we query exit code and immediately close it.
        unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                return GetLastError() == ERROR_ACCESS_DENIED;
            }
            let mut exit_code: u32 = 0;
            let queried = GetExitCodeProcess(handle, &mut exit_code);
            let _ = CloseHandle(handle);
            queried != 0 && exit_code == STILL_ACTIVE
        }
    }
    #[cfg(unix)]
    {
        const EPERM: i32 = 1;
        let Ok(raw_pid) = i32::try_from(pid) else {
            return false;
        };
        unsafe extern "C" {
            fn kill(pid: i32, sig: i32) -> i32;
        }
        // SAFETY: Sending signal 0 performs a side-effect-free POSIX kernel existence check
        // without spawning a `kill` child process. `EPERM` means the process exists under another UID.
        let rc = unsafe { kill(raw_pid, 0) };
        if rc == 0 {
            return true;
        }
        std::io::Error::last_os_error().raw_os_error() == Some(EPERM)
    }
    #[cfg(not(any(target_os = "windows", unix)))]
    {
        let _ = pid;
        false
    }
}
