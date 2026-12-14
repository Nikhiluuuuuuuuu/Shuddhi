#[cfg(target_os = "linux")]
pub mod linux_systemd;
#[cfg(target_os = "macos")]
pub mod macos_launchd;
pub mod manager;
#[cfg(target_os = "windows")]
pub mod windows_startup;

pub use manager::{
    AutostartStatus, add_bin_dir_to_path, autostart_status, install_autostart,
    remove_bin_dir_from_path, uninstall_autostart,
};
