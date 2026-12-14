use std::path::Path;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::thread::JoinHandle;

use crossbeam_channel::Sender;
use tao::event::{Event, StartCause};
use tao::event_loop::{ControlFlow, EventLoop, EventLoopBuilder, EventLoopProxy};
use tao::platform::run_return::EventLoopExtRunReturn;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem};
use tray_icon::{TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::core::error::{Result, ShuddhiError};

use super::icons::build_tray_icon;

const ID_STATUS: &str = "shuddhi.status";
const ID_CLEANED: &str = "shuddhi.cleaned";
const ID_TOGGLE_PAUSE: &str = "shuddhi.toggle_pause";
const ID_HYBRID: &str = "shuddhi.hybrid_mode";
const ID_UNDO: &str = "shuddhi.undo";
const ID_QUIT: &str = "shuddhi.quit";

/// Control command sent from the native OS tray menu to the background clipboard worker.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum TrayCommand {
    TogglePause,
    SetHybridMode(bool),
    UndoLast,
    Quit,
}

/// Asynchronous wake-up event routed into the native `tao` main-thread event loop.
#[derive(Debug, Clone)]
pub enum TrayLoopEvent {
    TrayIcon(TrayIconEvent),
    Menu(MenuEvent),
    RefreshUi,
    ExternalStop,
}

/// Lock-free shared status synchronized between the clipboard worker and the tray UI.
#[derive(Debug)]
pub struct TraySharedState {
    pub paused: AtomicBool,
    pub hybrid_mode: AtomicBool,
    pub cleaned_count: AtomicUsize,
    pub can_undo: AtomicBool,
}

impl TraySharedState {
    pub fn new(hybrid_mode: bool, can_undo: bool) -> Self {
        Self {
            paused: AtomicBool::new(false),
            hybrid_mode: AtomicBool::new(hybrid_mode),
            cleaned_count: AtomicUsize::new(0),
            can_undo: AtomicBool::new(can_undo),
        }
    }
}

/// Returns true when the current OS environment supports rendering a system tray icon.
pub fn has_graphical_session() -> bool {
    #[cfg(target_os = "linux")]
    {
        std::env::var_os("DISPLAY").is_some() || std::env::var_os("WAYLAND_DISPLAY").is_some()
    }
    #[cfg(not(target_os = "linux"))]
    {
        true
    }
}

/// Constructs the main-thread `tao` event loop and wakeup proxy.
/// Sets macOS `ActivationPolicy::Accessory` so Shuddhi lives only in the menu bar without a Dock icon.
pub fn create_tray_event_loop() -> (EventLoop<TrayLoopEvent>, EventLoopProxy<TrayLoopEvent>) {
    #[allow(unused_mut)]
    let mut event_loop = EventLoopBuilder::<TrayLoopEvent>::with_user_event().build();

    #[cfg(target_os = "macos")]
    {
        use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
        event_loop.set_activation_policy(ActivationPolicy::Accessory);
        event_loop.set_dock_visibility(false);
    }

    let proxy = event_loop.create_proxy();
    (event_loop, proxy)
}

/// Runs the native OS tray event loop on the calling (main) thread and cleanly joins the worker on exit.
///
/// Time Complexity:  O(1) per UI/menu/state event (event-driven wakeups via `EventLoopProxy`).
/// Space Complexity: O(1) menu items + two pre-loaded 4 KB tray icons.
pub fn run_tray_event_loop(
    mut event_loop: EventLoop<TrayLoopEvent>,
    proxy: EventLoopProxy<TrayLoopEvent>,
    shared: Arc<TraySharedState>,
    cmd_tx: Sender<TrayCommand>,
    data_dir: &Path,
    worker_handle: JoinHandle<()>,
) -> Result<()> {
    let active_icon = build_tray_icon(false)?;
    let paused_icon = build_tray_icon(true)?;

    let icon_proxy = proxy.clone();
    TrayIconEvent::set_event_handler(Some(move |event| {
        let _ = icon_proxy.send_event(TrayLoopEvent::TrayIcon(event));
    }));

    let menu_proxy = proxy;
    MenuEvent::set_event_handler(Some(move |event| {
        let _ = menu_proxy.send_event(TrayLoopEvent::Menu(event));
    }));

    let initial_hybrid = shared.hybrid_mode.load(Ordering::Relaxed);
    let initial_can_undo = shared.can_undo.load(Ordering::Relaxed);

    let status_item = MenuItem::with_id(ID_STATUS, "Shuddhi · Active", false, None);
    let cleaned_item = MenuItem::with_id(ID_CLEANED, "Cleaned this session: 0", false, None);
    let pause_item = MenuItem::with_id(ID_TOGGLE_PAUSE, "Pause Protection", true, None);
    let hybrid_item = CheckMenuItem::with_id(
        ID_HYBRID,
        "Clean-Probe Verification",
        true,
        initial_hybrid,
        None,
    );
    let undo_item = MenuItem::with_id(ID_UNDO, "Undo Last Clean", initial_can_undo, None);
    let quit_item = MenuItem::with_id(ID_QUIT, "Quit Shuddhi", true, None);

    let sep1 = PredefinedMenuItem::separator();
    let sep2 = PredefinedMenuItem::separator();
    let tray_menu = Menu::with_items(&[
        &status_item,
        &cleaned_item,
        &sep1,
        &pause_item,
        &hybrid_item,
        &undo_item,
        &sep2,
        &quit_item,
    ])
    .map_err(|err| {
        ShuddhiError::PlatformUnsupported(format!("failed to build tray menu: {err}"))
    })?;

    let mut tray_menu_opt = Some(tray_menu);
    let mut tray_icon: Option<TrayIcon> = None;
    let tray_temp_dir = data_dir.join("tray-icons");
    let mut build_error: Option<String> = None;
    let mut last_paused_rendered = false;

    event_loop.run_return(|event, _, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::NewEvents(StartCause::Init) => {
                if tray_icon.is_none() {
                    if let Some(menu) = tray_menu_opt.take() {
                        let builder = TrayIconBuilder::new()
                            .with_id("shuddhi.tray")
                            .with_menu(Box::new(menu))
                            .with_tooltip("Shuddhi — Active")
                            .with_icon(active_icon.clone())
                            .with_temp_dir_path(&tray_temp_dir);

                        match builder.build() {
                            Ok(built) => {
                                tray_icon = Some(built);
                            }
                            Err(err) => {
                                build_error = Some(err.to_string());
                                let _ = cmd_tx.send(TrayCommand::Quit);
                                *control_flow = ControlFlow::Exit;
                            }
                        }
                    }
                }
            }
            Event::UserEvent(TrayLoopEvent::RefreshUi) => {
                sync_tray_widgets(
                    &shared,
                    &status_item,
                    &cleaned_item,
                    &pause_item,
                    &hybrid_item,
                    &undo_item,
                    tray_icon.as_ref(),
                    &active_icon,
                    &paused_icon,
                    &mut last_paused_rendered,
                );
            }
            Event::UserEvent(TrayLoopEvent::ExternalStop) => {
                tray_icon.take();
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(TrayLoopEvent::Menu(menu_event)) => {
                let id = menu_event.id.as_ref();
                match id {
                    ID_TOGGLE_PAUSE => {
                        let _ = cmd_tx.send(TrayCommand::TogglePause);
                    }
                    ID_HYBRID => {
                        let _ = cmd_tx.send(TrayCommand::SetHybridMode(hybrid_item.is_checked()));
                    }
                    ID_UNDO => {
                        let _ = cmd_tx.send(TrayCommand::UndoLast);
                    }
                    ID_QUIT => {
                        let _ = cmd_tx.send(TrayCommand::Quit);
                        tray_icon.take();
                        *control_flow = ControlFlow::Exit;
                    }
                    _ => {}
                }
            }
            Event::UserEvent(TrayLoopEvent::TrayIcon(_)) => {}
            _ => {}
        }
    });

    TrayIconEvent::set_event_handler::<fn(TrayIconEvent)>(None);
    MenuEvent::set_event_handler::<fn(MenuEvent)>(None);
    let _ = cmd_tx.send(TrayCommand::Quit);
    let _ = worker_handle.join();

    if let Some(err) = build_error {
        return Err(ShuddhiError::PlatformUnsupported(format!(
            "failed to create system tray icon: {err}"
        )));
    }
    Ok(())
}

#[allow(clippy::too_many_arguments)]
fn sync_tray_widgets(
    shared: &TraySharedState,
    status_item: &MenuItem,
    cleaned_item: &MenuItem,
    pause_item: &MenuItem,
    hybrid_item: &CheckMenuItem,
    undo_item: &MenuItem,
    tray_icon: Option<&TrayIcon>,
    active_icon: &tray_icon::Icon,
    paused_icon: &tray_icon::Icon,
    last_paused_rendered: &mut bool,
) {
    let paused = shared.paused.load(Ordering::Relaxed);
    let cleaned = shared.cleaned_count.load(Ordering::Relaxed);
    let hybrid = shared.hybrid_mode.load(Ordering::Relaxed);
    let can_undo = shared.can_undo.load(Ordering::Relaxed);

    status_item.set_text(if paused {
        "Shuddhi · Paused"
    } else {
        "Shuddhi · Active"
    });
    cleaned_item.set_text(format!("Cleaned this session: {cleaned}"));
    pause_item.set_text(if paused {
        "Resume Protection"
    } else {
        "Pause Protection"
    });
    hybrid_item.set_checked(hybrid);
    undo_item.set_enabled(can_undo);

    if let Some(icon_handle) = tray_icon {
        let tooltip = if paused {
            "Shuddhi — Paused".to_owned()
        } else if cleaned == 0 {
            "Shuddhi — Active".to_owned()
        } else if cleaned == 1 {
            "Shuddhi — Active (1 link cleaned)".to_owned()
        } else {
            format!("Shuddhi — Active ({cleaned} links cleaned)")
        };
        let _ = icon_handle.set_tooltip(Some(tooltip));

        if *last_paused_rendered != paused {
            let next_icon = if paused {
                paused_icon.clone()
            } else {
                active_icon.clone()
            };
            let _ = icon_handle.set_icon(Some(next_icon));
            *last_paused_rendered = paused;
        }
    }
}
