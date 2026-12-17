pub use super::diff_chips::format_compact_bytes;
use super::diff_chips::{DiffChip, DiffTotals, RecentCleanDiff, format_diff_chips};
use super::tray_app::TraySharedState;

/// Logical popup width in device-independent pixels.
pub const STATS_POPUP_WIDTH: u32 = 256;
/// Logical popup height in device-independent pixels (stats grid + diff chips + bottom update action bar).
pub const STATS_POPUP_HEIGHT: u32 = 188;

/// Live self-update progress state surfaced across the tray menu and stats popup footer.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum UpdateUiState {
    #[default]
    Idle,
    Checking,
    UpToDate {
        latest: String,
    },
    Downloading {
        latest: String,
        percent: Option<u8>,
    },
    Installing {
        latest: String,
    },
    Upgraded {
        latest: String,
    },
    Error {
        summary: String,
    },
}

/// Immutable stats snapshot rendered by the popup box.
#[derive(Debug, Clone)]
pub struct StatsSnapshot {
    pub manual_paused: bool,
    pub probing: bool,
    pub paused_app: Option<String>,
    pub cleaned_count: usize,
    pub trackers_blocked: usize,
    pub hops_bypassed: usize,
    pub bytes_stripped: usize,
    pub update_state: UpdateUiState,
    pub recent_diff: Option<RecentCleanDiff>,
}

impl StatsSnapshot {
    pub fn from_shared(shared: &TraySharedState) -> Self {
        use std::sync::atomic::Ordering;
        Self {
            manual_paused: shared.paused.load(Ordering::Relaxed),
            probing: shared.probing.load(Ordering::Relaxed),
            paused_app: shared.paused_app(),
            cleaned_count: shared.cleaned_count.load(Ordering::Relaxed),
            trackers_blocked: shared.trackers_blocked.load(Ordering::Relaxed),
            hops_bypassed: shared.hops_bypassed.load(Ordering::Relaxed),
            bytes_stripped: shared.bytes_stripped.load(Ordering::Relaxed),
            update_state: shared.update_state(),
            recent_diff: shared.latest_clean_diff(),
        }
    }
}

/// Logical status tone rendered in the popup header indicator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum StatusTone {
    Active,
    Verifying,
    AutoPaused,
    Paused,
}

/// Logical rectangle (in DIPs) used both to draw and hit-test the bottom update button.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct LogicalRect {
    pub x: f32,
    pub y: f32,
    pub w: f32,
    pub h: f32,
}

impl LogicalRect {
    #[inline]
    pub fn contains(&self, px: f32, py: f32) -> bool {
        px >= self.x && px <= self.x + self.w && py >= self.y && py <= self.y + self.h
    }
}

/// Single metric card inside the 2x2 stats grid.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct StatMetricTile {
    pub label: &'static str,
    pub value: String,
}

/// Pure, OS-independent presentation model for the desktop tray stats popup.
#[derive(Debug, Clone, PartialEq)]
pub struct StatsViewModel {
    pub status_label: &'static str,
    pub status_tone: StatusTone,
    pub tiles: [StatMetricTile; 4],
    pub diff_chips: Vec<DiffChip>,
    pub version_label: String,
    pub update_button_label: String,
    pub update_button_enabled: bool,
    pub update_button_accented: bool,
    pub update_button_rect: LogicalRect,
}

impl StatsViewModel {
    /// Derives formatted labels, diff chips, interactive button states, and deterministic bounds from `snap`.
    ///
    /// Time Complexity:  O(K) where K is the bounded count of diff keys in the latest clean
    /// Space Complexity: O(1) bounded output (`<= 3` diff chips)
    pub fn from_snapshot(snap: &StatsSnapshot) -> Self {
        let (status_label, status_tone) = if snap.manual_paused {
            ("Paused", StatusTone::Paused)
        } else if snap.paused_app.is_some() {
            ("Auto-Paused", StatusTone::AutoPaused)
        } else if snap.probing {
            ("Verifying", StatusTone::Verifying)
        } else {
            ("Active", StatusTone::Active)
        };

        let (update_button_label, update_button_enabled, update_button_accented) =
            match &snap.update_state {
                UpdateUiState::Idle => ("Check Updates".to_owned(), true, false),
                UpdateUiState::Checking => ("Checking...".to_owned(), false, false),
                UpdateUiState::UpToDate { .. } => ("Up to date".to_owned(), true, false),
                UpdateUiState::Downloading { latest, percent } => {
                    let lbl = match percent {
                        Some(p) => format!("v{latest} ({p}%)"),
                        None => format!("Downloading v{latest}"),
                    };
                    (lbl, false, true)
                }
                UpdateUiState::Installing { latest } => {
                    (format!("Upgrading v{latest}..."), false, true)
                }
                UpdateUiState::Upgraded { latest } => (format!("Updated v{latest}"), true, true),
                UpdateUiState::Error { .. } => ("Retry Update".to_owned(), true, false),
            };

        let pad = 12.0;
        let btn_w = 122.0;
        let btn_h = 25.0;
        let btn_x = STATS_POPUP_WIDTH as f32 - pad - btn_w;
        let btn_y = STATS_POPUP_HEIGHT as f32 - 31.0;

        let diff_chips = format_diff_chips(
            snap.recent_diff.as_ref(),
            DiffTotals {
                cleaned_count: snap.cleaned_count,
                trackers_blocked: snap.trackers_blocked,
                hops_bypassed: snap.hops_bypassed,
                bytes_stripped: snap.bytes_stripped,
            },
            3,
        );

        Self {
            status_label,
            status_tone,
            tiles: [
                StatMetricTile {
                    label: "Cleaned",
                    value: snap.cleaned_count.to_string(),
                },
                StatMetricTile {
                    label: "Trackers",
                    value: snap.trackers_blocked.to_string(),
                },
                StatMetricTile {
                    label: "Hops",
                    value: snap.hops_bypassed.to_string(),
                },
                StatMetricTile {
                    label: "Saved",
                    value: format_compact_bytes(snap.bytes_stripped),
                },
            ],
            diff_chips,
            version_label: format!("v{}", env!("CARGO_PKG_VERSION")),
            update_button_label,
            update_button_enabled,
            update_button_accented,
            update_button_rect: LogicalRect {
                x: btn_x,
                y: btn_y,
                w: btn_w,
                h: btn_h,
            },
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn view_model_transitions_update_button_and_diff_chips_cleanly() {
        let base = StatsSnapshot {
            manual_paused: false,
            probing: false,
            paused_app: None,
            cleaned_count: 10,
            trackers_blocked: 24,
            hops_bypassed: 3,
            bytes_stripped: 2048,
            update_state: UpdateUiState::Idle,
            recent_diff: Some(RecentCleanDiff {
                host: "example.org".to_owned(),
                removed_keys: vec!["utm_source".to_owned(), "fbclid".to_owned()],
                hops_removed: 1,
                bytes_saved: 74,
                security_warning_count: 0,
            }),
        };
        let idle = StatsViewModel::from_snapshot(&base);
        assert_eq!(idle.update_button_label, "Check Updates");
        assert!(idle.update_button_enabled);
        assert!(!idle.update_button_accented);
        assert_eq!(idle.tiles[3].value, "2.0 KB");
        assert_eq!(idle.diff_chips.len(), 3);
        assert_eq!(idle.diff_chips[0].label, "-2 params");

        let mut dl_snap = base.clone();
        dl_snap.update_state = UpdateUiState::Downloading {
            latest: "0.5.0".to_owned(),
            percent: Some(64),
        };
        let dl = StatsViewModel::from_snapshot(&dl_snap);
        assert_eq!(dl.update_button_label, "v0.5.0 (64%)");
        assert!(!dl.update_button_enabled);
        assert!(dl.update_button_accented);

        let mut up_snap = base;
        up_snap.update_state = UpdateUiState::Upgraded {
            latest: "0.5.0".to_owned(),
        };
        let up = StatsViewModel::from_snapshot(&up_snap);
        assert_eq!(up.update_button_label, "Updated v0.5.0");
        assert!(up.update_button_accented);
    }
}
