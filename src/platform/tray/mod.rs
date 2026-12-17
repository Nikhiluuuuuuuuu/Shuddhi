pub mod diff_chips;
pub mod icons;
pub mod os_window;
pub mod renderer;
pub mod stats_popup;
pub mod theme;
pub mod tray_app;
pub mod view_model;

pub use diff_chips::{
    DiffChip, DiffChipKind, DiffTotals, RecentCleanDiff, format_compact_bytes, format_diff_chips,
    format_recent_diff_summary,
};
pub use icons::{build_tray_icon, build_tray_icon_state};
pub use theme::{OsDesignLanguage, ThemeAppearance, TrayUiTheme};
pub use tray_app::{
    TrayCommand, TrayLoopEvent, TraySharedState, create_tray_event_loop, has_graphical_session,
    run_tray_event_loop,
};
pub use view_model::{
    STATS_POPUP_HEIGHT, STATS_POPUP_WIDTH, StatsSnapshot, StatsViewModel, UpdateUiState,
};
