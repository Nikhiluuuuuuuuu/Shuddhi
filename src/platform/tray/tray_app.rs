use std::collections::VecDeque;
use std::path::Path;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::thread::JoinHandle;

use crossbeam_channel::Sender;
use tao::event::{Event, StartCause};
use tao::event_loop::{ControlFlow, EventLoop, EventLoopBuilder, EventLoopProxy};
use tao::platform::run_return::EventLoopExtRunReturn;
use tray_icon::menu::{CheckMenuItem, Menu, MenuEvent, MenuItem, PredefinedMenuItem, Submenu};
use tray_icon::{MouseButton, MouseButtonState, TrayIcon, TrayIconBuilder, TrayIconEvent};

use crate::core::config::CleaningPreset;
use crate::core::error::{Result, ShuddhiError};
use crate::platform::notifications::middle_truncate;

use super::icons::build_tray_icon_state;
use super::popover::PopoverWindow;

/// Interactive onboarding test URL with social-graph identity leak (`si=`), tracking tags, and `#t=42`.
pub const DEMO_DIRTY_URL: &str =
    "https://youtu.be/dQw4w9WgXcQ?si=demoShareTok99&utm_source=onboarding&fbclid=IwAR_demo&t=42";

const ID_STATUS: &str = "shuddhi.status";
const ID_CLEANED: &str = "shuddhi.cleaned";
const ID_SCORECARD: &str = "shuddhi.scorecard";
const ID_XRAY: &str = "shuddhi.xray";
const ID_OPEN_POPOVER: &str = "shuddhi.open_popover";
const ID_TOGGLE_PAUSE: &str = "shuddhi.toggle_pause";
const ID_HYBRID: &str = "shuddhi.hybrid_mode";
const ID_PRESET_CONSERVATIVE: &str = "shuddhi.preset.conservative";
const ID_PRESET_BALANCED: &str = "shuddhi.preset.balanced";
const ID_PRESET_STRICT: &str = "shuddhi.preset.strict";
const ID_PRESET_SHARE_READY: &str = "shuddhi.preset.share_ready";
const ID_UNDO: &str = "shuddhi.undo";
const ID_QUIT: &str = "shuddhi.quit";

/// Semantic category for color-coded diff pills inside the X-Ray popover.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PopoverChipKind {
    Tracker,
    IdentityLeak,
    Functional,
    Guardrail,
}

/// Color-coded parameter badge inside a recent X-Ray entry card.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PopoverChip {
    pub key: String,
    pub kind: PopoverChipKind,
}

/// Recent purified link shown inside the tray popover UI (ring buffer of up to 5 entries).
#[derive(Debug, Clone)]
pub struct CleanedLinkEntry {
    pub id: u64,
    pub host: String,
    pub original_url: String,
    pub cleaned_url: String,
    pub chips: Vec<PopoverChip>,
    pub unwrapped_hops: usize,
    pub bytes_saved: usize,
    pub badge: Option<String>,
    pub undone: bool,
}

/// Control command sent from the native OS tray menu, popover UI, or global hotkey to the worker.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TrayCommand {
    TogglePause,
    SetHybridMode(bool),
    SetPreset(CleaningPreset),
    UndoLast,
    UndoAndKeepParam {
        entry_id: u64,
        host: String,
        key: String,
        original_url: String,
    },
    CopyDemoUrl,
    DismissOnboarding,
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

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum RenderedIconState {
    Active,
    Probing,
    Paused,
}

/// Lock-free / mutex-guarded status shared between the clipboard worker and the tray UI.
#[derive(Debug)]
pub struct TraySharedState {
    pub paused: AtomicBool,
    pub probing: AtomicBool,
    pub app_paused: AtomicBool,
    pub hybrid_mode: AtomicBool,
    pub cleaned_count: AtomicUsize,
    pub trackers_blocked: AtomicUsize,
    pub hops_bypassed: AtomicUsize,
    pub bytes_stripped: AtomicUsize,
    pub can_undo: AtomicBool,
    next_entry_id: AtomicUsize,
    onboarding_active: AtomicBool,
    onboarding_demo_cleaned: AtomicBool,
    active_preset: Mutex<CleaningPreset>,
    paused_app_name: Mutex<Option<String>>,
    last_xray_summary: Mutex<String>,
    recent_links: Mutex<VecDeque<CleanedLinkEntry>>,
}

impl TraySharedState {
    pub fn new(hybrid_mode: bool, can_undo: bool) -> Self {
        Self {
            paused: AtomicBool::new(false),
            probing: AtomicBool::new(false),
            app_paused: AtomicBool::new(false),
            hybrid_mode: AtomicBool::new(hybrid_mode),
            cleaned_count: AtomicUsize::new(0),
            trackers_blocked: AtomicUsize::new(0),
            hops_bypassed: AtomicUsize::new(0),
            bytes_stripped: AtomicUsize::new(0),
            can_undo: AtomicBool::new(can_undo),
            next_entry_id: AtomicUsize::new(1),
            onboarding_active: AtomicBool::new(false),
            onboarding_demo_cleaned: AtomicBool::new(false),
            active_preset: Mutex::new(CleaningPreset::Balanced),
            paused_app_name: Mutex::new(None),
            last_xray_summary: Mutex::new("Waiting for first URL".to_owned()),
            recent_links: Mutex::new(VecDeque::with_capacity(5)),
        }
    }

    pub fn with_onboarding(self, active: bool) -> Self {
        self.set_onboarding_active(active);
        self
    }

    pub fn onboarding_active(&self) -> bool {
        self.onboarding_active.load(Ordering::Relaxed)
    }

    pub fn set_onboarding_active(&self, active: bool) {
        self.onboarding_active.store(active, Ordering::Relaxed);
    }

    pub fn onboarding_demo_cleaned(&self) -> bool {
        self.onboarding_demo_cleaned.load(Ordering::Relaxed)
    }

    pub fn set_onboarding_demo_cleaned(&self, cleaned: bool) {
        self.onboarding_demo_cleaned
            .store(cleaned, Ordering::Relaxed);
    }

    /// Prepends a recent X-Ray entry into the 5-slot ring buffer and detects live demo purification.
    pub fn push_recent_entry(&self, mut entry: CleanedLinkEntry) {
        entry.id = self.next_entry_id.fetch_add(1, Ordering::Relaxed) as u64;
        if self.onboarding_active.load(Ordering::Relaxed)
            && (entry.original_url == DEMO_DIRTY_URL || entry.cleaned_url.contains("dQw4w9WgXcQ"))
        {
            self.onboarding_demo_cleaned.store(true, Ordering::Relaxed);
        }
        if let Ok(mut guard) = self.recent_links.lock() {
            guard.push_front(entry);
            while guard.len() > 5 {
                guard.pop_back();
            }
        }
    }

    pub fn recent_entries(&self) -> Vec<CleanedLinkEntry> {
        self.recent_links
            .lock()
            .map(|guard| guard.iter().cloned().collect())
            .unwrap_or_default()
    }

    pub fn mark_entry_undone(&self, entry_id: u64) {
        if let Ok(mut guard) = self.recent_links.lock()
            && let Some(item) = guard.iter_mut().find(|e| e.id == entry_id)
        {
            item.undone = true;
        }
    }

    pub fn with_preset(self, preset: CleaningPreset) -> Self {
        self.set_preset(preset);
        self
    }

    pub fn preset(&self) -> CleaningPreset {
        self.active_preset
            .lock()
            .map(|guard| *guard)
            .unwrap_or(CleaningPreset::Balanced)
    }

    pub fn set_preset(&self, preset: CleaningPreset) {
        if let Ok(mut guard) = self.active_preset.lock() {
            *guard = preset;
        }
    }

    pub fn set_paused_app(&self, app_name: Option<String>) {
        self.app_paused.store(app_name.is_some(), Ordering::Relaxed);
        if let Ok(mut guard) = self.paused_app_name.lock() {
            *guard = app_name;
        }
    }

    pub fn paused_app(&self) -> Option<String> {
        self.paused_app_name
            .lock()
            .ok()
            .and_then(|guard| guard.clone())
    }

    pub fn set_last_xray(&self, summary: impl Into<String>) {
        if let Ok(mut guard) = self.last_xray_summary.lock() {
            *guard = summary.into();
        }
    }

    pub fn last_xray(&self) -> String {
        self.last_xray_summary
            .lock()
            .map(|guard| guard.clone())
            .unwrap_or_else(|_| "Unavailable".to_owned())
    }

    /// Atomically records cleaned-link telemetry for the local Privacy Scorecard & X-Ray menu row.
    pub fn record_clean_stats(
        &self,
        params_removed: usize,
        hops_removed: usize,
        bytes_saved: usize,
        xray_summary: impl Into<String>,
    ) {
        self.cleaned_count.fetch_add(1, Ordering::Relaxed);
        self.trackers_blocked
            .fetch_add(params_removed, Ordering::Relaxed);
        self.hops_bypassed
            .fetch_add(hops_removed, Ordering::Relaxed);
        self.bytes_stripped
            .fetch_add(bytes_saved, Ordering::Relaxed);
        self.can_undo.store(true, Ordering::Relaxed);
        self.set_last_xray(xray_summary);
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
/// Space Complexity: O(1) menu items + three pre-loaded 4 KB tray icons (active/probing/paused).
pub fn run_tray_event_loop(
    mut event_loop: EventLoop<TrayLoopEvent>,
    proxy: EventLoopProxy<TrayLoopEvent>,
    shared: Arc<TraySharedState>,
    cmd_tx: Sender<TrayCommand>,
    data_dir: &Path,
    worker_handle: JoinHandle<()>,
) -> Result<()> {
    let active_icon = build_tray_icon_state(false, false)?;
    let probing_icon = build_tray_icon_state(false, true)?;
    let paused_icon = build_tray_icon_state(true, false)?;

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
    let initial_preset = shared.preset();

    let status_item = MenuItem::with_id(ID_STATUS, "Shuddhi · Active", false, None);
    let cleaned_item = MenuItem::with_id(ID_CLEANED, "Cleaned this session: 0", false, None);
    let scorecard_item = MenuItem::with_id(
        ID_SCORECARD,
        "Scorecard: 0 params · 0 hops · 0 B saved",
        false,
        None,
    );
    let xray_item = MenuItem::with_id(ID_XRAY, "Last X-Ray: Waiting for first URL", false, None);
    let open_popover_item =
        MenuItem::with_id(ID_OPEN_POPOVER, "Open X-Ray & Demo Popover...", true, None);
    let pause_item = MenuItem::with_id(ID_TOGGLE_PAUSE, "Pause Protection", true, None);
    let hybrid_item = CheckMenuItem::with_id(
        ID_HYBRID,
        "Clean-Probe Verification",
        true,
        initial_hybrid,
        None,
    );

    let preset_cons = CheckMenuItem::with_id(
        ID_PRESET_CONSERVATIVE,
        "Conservative (Zero-Breakage)",
        true,
        initial_preset == CleaningPreset::Conservative,
        None,
    );
    let preset_bal = CheckMenuItem::with_id(
        ID_PRESET_BALANCED,
        "Balanced (Default)",
        true,
        initial_preset == CleaningPreset::Balanced,
        None,
    );
    let preset_strict = CheckMenuItem::with_id(
        ID_PRESET_STRICT,
        "Strict (Strip Highlights)",
        true,
        initial_preset == CleaningPreset::Strict,
        None,
    );
    let preset_share = CheckMenuItem::with_id(
        ID_PRESET_SHARE_READY,
        "Share-Ready (Canonical Paths)",
        true,
        initial_preset == CleaningPreset::ShareReady,
        None,
    );
    let preset_submenu = Submenu::with_items(
        "Cleaning Preset",
        true,
        &[&preset_cons, &preset_bal, &preset_strict, &preset_share],
    )
    .map_err(|err| {
        ShuddhiError::PlatformUnsupported(format!("failed to build preset submenu: {err}"))
    })?;

    let undo_label = if cfg!(target_os = "macos") {
        "Undo Last Clean (Cmd+Shift+Z)"
    } else {
        "Undo Last Clean (Ctrl+Shift+Z)"
    };
    let undo_item = MenuItem::with_id(ID_UNDO, undo_label, initial_can_undo, None);
    let quit_item = MenuItem::with_id(ID_QUIT, "Quit Shuddhi", true, None);

    let sep1 = PredefinedMenuItem::separator();
    let sep2 = PredefinedMenuItem::separator();
    let tray_menu = Menu::with_items(&[
        &status_item,
        &cleaned_item,
        &scorecard_item,
        &xray_item,
        &open_popover_item,
        &sep1,
        &pause_item,
        &hybrid_item,
        &preset_submenu,
        &undo_item,
        &sep2,
        &quit_item,
    ])
    .map_err(|err| {
        ShuddhiError::PlatformUnsupported(format!("failed to build tray menu: {err}"))
    })?;

    let mut tray_menu_opt = Some(tray_menu);
    let mut tray_icon: Option<TrayIcon> = None;
    let mut popover: Option<PopoverWindow> = None;
    let tray_temp_dir = data_dir.join("tray-icons");
    let mut build_error: Option<String> = None;
    let mut last_rendered = RenderedIconState::Active;
    let open_onboarding_on_start = shared.onboarding_active();

    event_loop.run_return(|event, window_target, control_flow| {
        *control_flow = ControlFlow::Wait;

        match event {
            Event::NewEvents(StartCause::Init) => {
                if tray_icon.is_none()
                    && let Some(menu) = tray_menu_opt.take()
                {
                    let builder = TrayIconBuilder::new()
                        .with_id("shuddhi.tray")
                        .with_menu(Box::new(menu))
                        .with_menu_on_left_click(false)
                        .with_tooltip("Shuddhi — Active")
                        .with_icon(active_icon.clone())
                        .with_icon_as_template(cfg!(target_os = "macos"))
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
                if popover.is_none()
                    && build_error.is_none()
                    && let Ok(pop) = PopoverWindow::create(window_target, open_onboarding_on_start)
                {
                    popover = Some(pop);
                }
            }
            Event::WindowEvent {
                window_id, event, ..
            } => {
                if let Some(ref mut pop) = popover
                    && pop.id() == window_id
                {
                    pop.handle_window_event(&event, &shared, &cmd_tx);
                }
            }
            Event::RedrawRequested(window_id) => {
                if let Some(ref mut pop) = popover
                    && pop.id() == window_id
                {
                    let _ = pop.render(&shared);
                }
            }
            Event::UserEvent(TrayLoopEvent::RefreshUi) => {
                sync_tray_widgets(
                    &shared,
                    &status_item,
                    &cleaned_item,
                    &scorecard_item,
                    &xray_item,
                    &pause_item,
                    &hybrid_item,
                    (&preset_cons, &preset_bal, &preset_strict, &preset_share),
                    &undo_item,
                    tray_icon.as_ref(),
                    &active_icon,
                    &probing_icon,
                    &paused_icon,
                    &mut last_rendered,
                );
                if let Some(ref pop) = popover {
                    pop.request_redraw();
                }
            }
            Event::UserEvent(TrayLoopEvent::ExternalStop) => {
                popover.take();
                tray_icon.take();
                *control_flow = ControlFlow::Exit;
            }
            Event::UserEvent(TrayLoopEvent::Menu(menu_event)) => {
                let id = menu_event.id.as_ref();
                match id {
                    ID_OPEN_POPOVER => {
                        if let Some(ref mut pop) = popover {
                            pop.toggle(None);
                        } else if let Ok(pop) = PopoverWindow::create(window_target, true) {
                            popover = Some(pop);
                        }
                    }
                    ID_TOGGLE_PAUSE => {
                        let _ = cmd_tx.send(TrayCommand::TogglePause);
                    }
                    ID_HYBRID => {
                        let _ = cmd_tx.send(TrayCommand::SetHybridMode(hybrid_item.is_checked()));
                    }
                    ID_PRESET_CONSERVATIVE => {
                        let _ = cmd_tx.send(TrayCommand::SetPreset(CleaningPreset::Conservative));
                    }
                    ID_PRESET_BALANCED => {
                        let _ = cmd_tx.send(TrayCommand::SetPreset(CleaningPreset::Balanced));
                    }
                    ID_PRESET_STRICT => {
                        let _ = cmd_tx.send(TrayCommand::SetPreset(CleaningPreset::Strict));
                    }
                    ID_PRESET_SHARE_READY => {
                        let _ = cmd_tx.send(TrayCommand::SetPreset(CleaningPreset::ShareReady));
                    }
                    ID_UNDO => {
                        let _ = cmd_tx.send(TrayCommand::UndoLast);
                    }
                    ID_QUIT => {
                        let _ = cmd_tx.send(TrayCommand::Quit);
                        popover.take();
                        tray_icon.take();
                        *control_flow = ControlFlow::Exit;
                    }
                    _ => {}
                }
            }
            Event::UserEvent(TrayLoopEvent::TrayIcon(TrayIconEvent::Click {
                button: MouseButton::Left,
                button_state: MouseButtonState::Up,
                position,
                ..
            })) => {
                if let Some(ref mut pop) = popover {
                    pop.toggle(Some(position));
                } else if let Ok(mut pop) = PopoverWindow::create(window_target, false) {
                    pop.show_anchored(Some(position));
                    popover = Some(pop);
                }
            }
            Event::UserEvent(TrayLoopEvent::TrayIcon(_)) => {}
            _ => {}
        }
    });

    popover.take();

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
    scorecard_item: &MenuItem,
    xray_item: &MenuItem,
    pause_item: &MenuItem,
    hybrid_item: &CheckMenuItem,
    preset_items: (
        &CheckMenuItem,
        &CheckMenuItem,
        &CheckMenuItem,
        &CheckMenuItem,
    ),
    undo_item: &MenuItem,
    tray_icon: Option<&TrayIcon>,
    active_icon: &tray_icon::Icon,
    probing_icon: &tray_icon::Icon,
    paused_icon: &tray_icon::Icon,
    last_rendered: &mut RenderedIconState,
) {
    let manual_paused = shared.paused.load(Ordering::Relaxed);
    let app_paused_name = shared.paused_app();
    let app_paused = app_paused_name.is_some();
    let effectively_paused = manual_paused || app_paused;
    let probing = shared.probing.load(Ordering::Relaxed) && !effectively_paused;

    let cleaned = shared.cleaned_count.load(Ordering::Relaxed);
    let trackers = shared.trackers_blocked.load(Ordering::Relaxed);
    let hops = shared.hops_bypassed.load(Ordering::Relaxed);
    let bytes = shared.bytes_stripped.load(Ordering::Relaxed);
    let hybrid = shared.hybrid_mode.load(Ordering::Relaxed);
    let can_undo = shared.can_undo.load(Ordering::Relaxed);
    let preset = shared.preset();
    let xray = shared.last_xray();

    if manual_paused {
        status_item.set_text("Shuddhi · Paused");
    } else if let Some(ref app) = app_paused_name {
        status_item.set_text(format!("Shuddhi · Auto-Paused ({app})"));
    } else if probing {
        status_item.set_text("Shuddhi · Verifying Link...");
    } else {
        status_item.set_text("Shuddhi · Active");
    }

    cleaned_item.set_text(format!("Cleaned this session: {cleaned}"));
    scorecard_item.set_text(format!(
        "Scorecard: {trackers} params · {hops} hops · {}",
        format_bytes(bytes)
    ));
    xray_item.set_text(format!("Last X-Ray: {}", middle_truncate(&xray, 56)));

    pause_item.set_text(if manual_paused {
        "Resume Protection"
    } else {
        "Pause Protection"
    });
    hybrid_item.set_checked(hybrid);
    preset_items
        .0
        .set_checked(preset == CleaningPreset::Conservative);
    preset_items
        .1
        .set_checked(preset == CleaningPreset::Balanced);
    preset_items.2.set_checked(preset == CleaningPreset::Strict);
    preset_items
        .3
        .set_checked(preset == CleaningPreset::ShareReady);
    undo_item.set_enabled(can_undo);

    if let Some(icon_handle) = tray_icon {
        let tooltip = if manual_paused {
            "Shuddhi — Paused".to_owned()
        } else if let Some(ref app) = app_paused_name {
            format!("Shuddhi — Auto-Paused in {app}")
        } else if probing {
            "Shuddhi — Verifying link cleanly...".to_owned()
        } else if cleaned == 0 {
            "Shuddhi — Active".to_owned()
        } else if cleaned == 1 {
            format!("Shuddhi — Active (1 link, {})", format_bytes(bytes))
        } else {
            format!(
                "Shuddhi — Active ({cleaned} links, {})",
                format_bytes(bytes)
            )
        };
        let _ = icon_handle.set_tooltip(Some(tooltip));

        let next_state = if effectively_paused {
            RenderedIconState::Paused
        } else if probing {
            RenderedIconState::Probing
        } else {
            RenderedIconState::Active
        };

        if *last_rendered != next_state {
            let next_icon = match next_state {
                RenderedIconState::Paused => paused_icon.clone(),
                RenderedIconState::Probing => probing_icon.clone(),
                RenderedIconState::Active => active_icon.clone(),
            };
            let _ = icon_handle.set_icon(Some(next_icon));
            *last_rendered = next_state;
        }
    }
}

fn format_bytes(bytes: usize) -> String {
    if bytes < 1_024 {
        format!("{bytes} B saved")
    } else if bytes < 1_048_576 {
        format!("{:.1} KB saved", bytes as f64 / 1_024.0)
    } else {
        format!("{:.2} MB saved", bytes as f64 / 1_048_576.0)
    }
}
