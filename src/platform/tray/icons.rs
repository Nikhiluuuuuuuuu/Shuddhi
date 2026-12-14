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
    let bytes = if paused {
        PAUSED_ICON_RGBA
    } else {
        ACTIVE_ICON_RGBA
    };
    Icon::from_rgba(bytes.to_vec(), TRAY_ICON_SIZE, TRAY_ICON_SIZE)
        .map_err(|err| ShuddhiError::PlatformUnsupported(format!("invalid tray icon asset: {err}")))
}
