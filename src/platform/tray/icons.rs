use tray_icon::Icon;

use crate::core::error::{Result, ShuddhiError};

const TRAY_ICON_SIZE: u32 = 32;
const ACTIVE_ICON_RGBA: &[u8] = include_bytes!("../../../assets/icons/tray_active_32.rgba");
const PAUSED_ICON_RGBA: &[u8] = include_bytes!("../../../assets/icons/tray_paused_32.rgba");

/// Loads the embedded Shuddhi tray icon for either active or paused protection state.
///
/// Time Complexity:  O(W * H) = O(1) constant 4 KB RGBA copy
/// Space Complexity: O(W * H) = O(1) 4 KB RGBA allocation
pub fn build_tray_icon(paused: bool) -> Result<Icon> {
    build_tray_icon_state(paused, false)
}

/// Loads the embedded Shuddhi tray icon for `active`, `paused`, or active-`probing` state.
/// On macOS, converts foreground pixels into a pure black+alpha mask for Menu Bar template mode.
///
/// Time Complexity:  O(W * H) = O(1) constant 4 KB RGBA transform
/// Space Complexity: O(W * H) = O(1) 4 KB RGBA allocation
pub fn build_tray_icon_state(paused: bool, probing: bool) -> Result<Icon> {
    let mut rgba = if paused {
        PAUSED_ICON_RGBA.to_vec()
    } else {
        ACTIVE_ICON_RGBA.to_vec()
    };

    #[cfg(target_os = "macos")]
    {
        for chunk in rgba.as_chunks_mut::<4>().0 {
            let alpha = chunk[3];
            chunk[0] = 0;
            chunk[1] = 0;
            chunk[2] = 0;
            if paused {
                chunk[3] = alpha / 2;
            }
        }
    }

    if !paused && probing {
        for (idx, chunk) in rgba.as_chunks_mut::<4>().0.iter_mut().enumerate() {
            let x = (idx as u32) % TRAY_ICON_SIZE;
            let y = (idx as u32) / TRAY_ICON_SIZE;
            let dx = x as f32 - 15.5;
            let dy = y as f32 - 15.5;
            let dist_sq = dx * dx + dy * dy;
            // Subtle outer status ring pulse during asynchronous Clean-Probe resolution.
            if (196.0..=235.0).contains(&dist_sq) {
                #[cfg(target_os = "macos")]
                {
                    chunk[0] = 0;
                    chunk[1] = 0;
                    chunk[2] = 0;
                    chunk[3] = chunk[3].max(210);
                }
                #[cfg(not(target_os = "macos"))]
                {
                    chunk[0] = 56;
                    chunk[1] = 189;
                    chunk[2] = 248;
                    chunk[3] = chunk[3].max(230);
                }
            }
        }
    }

    Icon::from_rgba(rgba, TRAY_ICON_SIZE, TRAY_ICON_SIZE)
        .map_err(|err| ShuddhiError::PlatformUnsupported(format!("invalid tray icon asset: {err}")))
}
