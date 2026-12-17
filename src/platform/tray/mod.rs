pub mod icons;
pub mod popover;
pub mod tray_app;

pub use icons::{build_tray_icon, build_tray_icon_state};
pub use tray_app::{
    CleanedLinkEntry, DEMO_DIRTY_URL, PopoverChip, PopoverChipKind, TrayCommand, TrayLoopEvent,
    TraySharedState, create_tray_event_loop, has_graphical_session, run_tray_event_loop,
};
