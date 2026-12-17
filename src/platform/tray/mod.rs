pub mod icons;
pub mod stats_popup;
pub mod tray_app;

pub use icons::{build_tray_icon, build_tray_icon_state};
pub use stats_popup::{STATS_POPUP_HEIGHT, STATS_POPUP_WIDTH, StatsSnapshot};
pub use tray_app::{
    TrayCommand, TrayLoopEvent, TraySharedState, create_tray_event_loop, has_graphical_session,
    run_tray_event_loop,
};
