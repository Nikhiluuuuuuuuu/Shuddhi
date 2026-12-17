//! Linux Wayland native clipboard detection & data-control (`ext-data-control-v1` / `zwlr-data-control-manager-v1`).
//!
//! Backed by the audited `wl-clipboard-rs` and `wayland-client` crates so Shuddhi works reliably
//! across Sway, Hyprland, KDE Plasma 6, GNOME Mutter, and Cosmic Wayland compositors without
//! external `wl-copy`/`wl-paste` subprocess dependencies or custom socket/FD wire code.

use std::path::PathBuf;

/// Detected Wayland compositor clipboard protocol support.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum WaylandDataControlStatus {
    ExtDataControlV1 { socket_path: PathBuf, version: u32 },
    ZwlrDataControlManagerV1 { socket_path: PathBuf, version: u32 },
    UnsupportedCompositor { socket_path: PathBuf },
    Unavailable(String),
}

impl WaylandDataControlStatus {
    pub fn supports_native_data_control(&self) -> bool {
        matches!(
            self,
            Self::ExtDataControlV1 { .. } | Self::ZwlrDataControlManagerV1 { .. }
        )
    }

    pub fn summary(&self) -> String {
        match self {
            Self::ExtDataControlV1 { version, .. } => {
                format!("ext_data_control_manager_v1 (v{version})")
            }
            Self::ZwlrDataControlManagerV1 { version, .. } => {
                format!("zwlr_data_control_manager_v1 (v{version})")
            }
            Self::UnsupportedCompositor { .. } => {
                "Wayland active, but compositor lacks ext-data-control-v1 / zwlr-data-control-manager-v1".to_owned()
            }
            Self::Unavailable(reason) => reason.clone(),
        }
    }
}

/// Probes the active Wayland display socket (if `WAYLAND_DISPLAY` is set) for
/// `ext_data_control_manager_v1` or `zwlr_data_control_manager_v1`.
#[cfg(target_os = "linux")]
pub fn probe_wayland_data_control() -> WaylandDataControlStatus {
    linux_impl::probe_data_control_protocol()
}

#[cfg(not(target_os = "linux"))]
pub fn probe_wayland_data_control() -> WaylandDataControlStatus {
    WaylandDataControlStatus::Unavailable("not a Linux Wayland environment".to_owned())
}

/// Spawns a native Wayland selection watcher when `ext-data-control-v1` or
/// `zwlr-data-control-manager-v1` is available, signaling `tx` on selection changes.
#[cfg(target_os = "linux")]
pub fn try_spawn_wayland_watcher(
    tx: crossbeam_channel::Sender<()>,
) -> Option<WaylandWatcherHandle> {
    linux_impl::try_spawn_watcher(tx)
}

#[cfg(target_os = "linux")]
pub use linux_impl::{WaylandClipboardClient, WaylandWatcherHandle};

#[cfg(target_os = "linux")]
mod linux_impl {
    use std::env;
    use std::io::Read;
    use std::path::PathBuf;
    use std::thread::{self, JoinHandle};

    use crossbeam_channel::Sender;
    use wayland_client::globals::{GlobalListContents, registry_queue_init};
    use wayland_client::protocol::wl_registry::WlRegistry;
    use wayland_client::{Connection, Dispatch, Proxy, QueueHandle};
    use wl_clipboard_rs::copy::{
        ClipboardType as CopyClipboardType, MimeSource, MimeType as CopyMimeType, Options,
        Seat as CopySeat, ServeRequests, Source,
    };
    use wl_clipboard_rs::paste::{
        self, ClipboardType as PasteClipboardType, MimeType as PasteMimeType, Seat as PasteSeat,
    };
    use wl_clipboard_rs::watch::{
        CancelHandle, ClipboardEvent, ClipboardType as WatchClipboardType, Watcher,
    };

    use super::WaylandDataControlStatus;
    use crate::core::error::{Result, ShuddhiError};
    use crate::platform::clipboard::privacy_guard::should_skip_clipboard_item;

    const MAX_CLIPBOARD_PIPE_BYTES: usize = 4 * 1024 * 1024;
    const MAX_HINT_PIPE_BYTES: usize = 4096;

    struct ProbeRegistryState;

    impl Dispatch<WlRegistry, GlobalListContents> for ProbeRegistryState {
        fn event(
            _state: &mut Self,
            _proxy: &WlRegistry,
            _event: <WlRegistry as Proxy>::Event,
            _data: &GlobalListContents,
            _conn: &Connection,
            _qh: &QueueHandle<Self>,
        ) {
        }
    }

    pub struct WaylandWatcherHandle {
        cancel: CancelHandle,
        join: Option<JoinHandle<()>>,
    }

    impl WaylandWatcherHandle {
        pub fn stop(mut self) {
            self.cancel.cancel();
            if let Some(handle) = self.join.take() {
                let _ = handle.join();
            }
        }
    }

    pub fn resolve_wayland_socket_path() -> std::result::Result<PathBuf, String> {
        let display = env::var_os("WAYLAND_DISPLAY")
            .ok_or_else(|| "WAYLAND_DISPLAY is not set".to_owned())?;
        let display_path = PathBuf::from(&display);
        if display_path.is_absolute() {
            return Ok(display_path);
        }
        let runtime_dir = env::var_os("XDG_RUNTIME_DIR")
            .ok_or_else(|| "XDG_RUNTIME_DIR is not set".to_owned())?;
        Ok(PathBuf::from(runtime_dir).join(display_path))
    }

    pub fn probe_data_control_protocol() -> WaylandDataControlStatus {
        let socket_path = match resolve_wayland_socket_path() {
            Ok(p) => p,
            Err(reason) => return WaylandDataControlStatus::Unavailable(reason),
        };
        let Ok(conn) = Connection::connect_to_env() else {
            return WaylandDataControlStatus::Unavailable(format!(
                "failed to connect to Wayland socket {}",
                socket_path.display()
            ));
        };
        let Ok((globals, _queue)) = registry_queue_init::<ProbeRegistryState>(&conn) else {
            return WaylandDataControlStatus::UnsupportedCompositor { socket_path };
        };

        globals.contents().with_list(|list| {
            if let Some(ext) = list
                .iter()
                .find(|g| g.interface == "ext_data_control_manager_v1")
            {
                return WaylandDataControlStatus::ExtDataControlV1 {
                    socket_path: socket_path.clone(),
                    version: ext.version,
                };
            }
            if let Some(wlr) = list
                .iter()
                .find(|g| g.interface == "zwlr_data_control_manager_v1")
            {
                return WaylandDataControlStatus::ZwlrDataControlManagerV1 {
                    socket_path: socket_path.clone(),
                    version: wlr.version,
                };
            }
            WaylandDataControlStatus::UnsupportedCompositor {
                socket_path: socket_path.clone(),
            }
        })
    }

    pub struct WaylandClipboardClient;

    impl WaylandClipboardClient {
        pub fn is_available() -> bool {
            probe_data_control_protocol().supports_native_data_control()
        }

        pub fn read_selection_text_and_html() -> Result<Option<(String, Option<String>, bool)>> {
            let mime_types = match paste::get_mime_types_ordered(
                PasteClipboardType::Regular,
                PasteSeat::Unspecified,
            ) {
                Ok(m) => m,
                Err(
                    paste::Error::ClipboardEmpty | paste::Error::NoMimeType | paste::Error::NoSeats,
                ) => return Ok(None),
                Err(err) => return Err(ShuddhiError::ClipboardUnavailable(err.to_string())),
            };

            if should_skip_clipboard_item(&mime_types, |fmt| {
                read_specific_mime_bounded(fmt, MAX_HINT_PIPE_BYTES)
            }) {
                return Ok(Some((String::new(), None, true)));
            }

            let text = match paste::get_contents(
                PasteClipboardType::Regular,
                PasteSeat::Unspecified,
                PasteMimeType::Text,
            ) {
                Ok((pipe, _)) => match read_pipe_bounded(pipe, MAX_CLIPBOARD_PIPE_BYTES) {
                    Some(bytes) => String::from_utf8_lossy(&bytes).into_owned(),
                    None => return Ok(None),
                },
                Err(
                    paste::Error::ClipboardEmpty | paste::Error::NoMimeType | paste::Error::NoSeats,
                ) => return Ok(None),
                Err(err) => return Err(ShuddhiError::ClipboardUnavailable(err.to_string())),
            };

            let has_html = mime_types
                .iter()
                .any(|m| m.eq_ignore_ascii_case("text/html"));
            let html = if has_html {
                read_specific_mime_bounded("text/html", MAX_CLIPBOARD_PIPE_BYTES)
                    .map(|bytes| String::from_utf8_lossy(&bytes).into_owned())
            } else {
                None
            };

            Ok(Some((text, html, false)))
        }

        pub fn write_selection_text_and_html(text: &str, html: Option<&str>) -> Result<()> {
            let mut opts = Options::new();
            opts.clipboard(CopyClipboardType::Regular)
                .seat(CopySeat::All)
                .foreground(false)
                .serve_requests(ServeRequests::Unlimited);

            let res = if let Some(h) = html {
                opts.copy_multi(vec![
                    MimeSource {
                        source: Source::Bytes(text.as_bytes().into()),
                        mime_type: CopyMimeType::Text,
                    },
                    MimeSource {
                        source: Source::Bytes(h.as_bytes().into()),
                        mime_type: CopyMimeType::Specific("text/html".to_owned()),
                    },
                ])
            } else {
                opts.copy(Source::Bytes(text.as_bytes().into()), CopyMimeType::Text)
            };

            res.map_err(|err| ShuddhiError::ClipboardUnavailable(err.to_string()))
        }
    }

    pub fn try_spawn_watcher(tx: Sender<()>) -> Option<WaylandWatcherHandle> {
        let mut watcher = Watcher::new(WatchClipboardType::Regular, PasteSeat::Unspecified).ok()?;
        let cancel = watcher.cancel_handle();

        let join = thread::Builder::new()
            .name("shuddhi-wayland-clipboard".to_owned())
            .spawn(move || {
                while let Ok(Some(event)) = watcher.next_event() {
                    if let ClipboardEvent::Changed { .. } = event {
                        let _ = tx.try_send(());
                    }
                }
            })
            .ok()?;

        Some(WaylandWatcherHandle {
            cancel,
            join: Some(join),
        })
    }

    fn read_specific_mime_bounded(mime: &str, limit: usize) -> Option<Vec<u8>> {
        let (pipe, _) = paste::get_contents(
            PasteClipboardType::Regular,
            PasteSeat::Unspecified,
            PasteMimeType::Specific(mime),
        )
        .ok()?;
        read_pipe_bounded(pipe, limit)
    }

    fn read_pipe_bounded<R: Read>(pipe: R, limit: usize) -> Option<Vec<u8>> {
        let mut out = Vec::new();
        pipe.take((limit + 1) as u64).read_to_end(&mut out).ok()?;
        if out.len() > limit {
            return None;
        }
        Some(out)
    }
}
