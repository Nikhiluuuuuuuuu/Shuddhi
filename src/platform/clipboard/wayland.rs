//! Linux Wayland native clipboard detection & data-control (`ext-data-control-v1` / `zwlr-data-control-manager-v1`).
//!
//! Uses a lightweight Wayland wire-protocol client over `$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY`
//! so Shuddhi works natively on Sway, Hyprland, KDE Plasma 6, and GNOME Wayland compositors
//! without external `wl-copy`/`wl-paste` subprocess dependencies.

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
/// `zwlr-data-control-manager-v1` is available, invoking `on_change` on selection events.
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
    use std::collections::HashMap;
    use std::env;
    use std::io::{Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
    use std::os::unix::net::UnixStream;
    use std::path::PathBuf;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread::{self, JoinHandle};
    use std::time::Duration;

    use crossbeam_channel::Sender;

    use super::WaylandDataControlStatus;
    use crate::core::error::{Result, ShuddhiError};
    use crate::platform::clipboard::privacy_guard::should_skip_clipboard_item;

    const WL_DISPLAY_ID: u32 = 1;
    const WL_DISPLAY_SYNC: u16 = 0;
    const WL_DISPLAY_GET_REGISTRY: u16 = 1;
    const WL_REGISTRY_BIND: u16 = 0;

    // Protocol opcodes shared across `ext_data_control_*_v1` and `zwlr_data_control_*_v1`:
    const MGR_CREATE_DATA_SOURCE: u16 = 0;
    const MGR_GET_DATA_DEVICE: u16 = 1;
    const DEV_SET_SELECTION: u16 = 0;
    const OFFER_RECEIVE: u16 = 0;
    const OFFER_DESTROY: u16 = 1;
    const SRC_OFFER: u16 = 0;
    const SRC_DESTROY: u16 = 1;

    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    enum ProtocolKind {
        ExtDataControl,
        ZwlrDataControl,
    }

    #[derive(Debug)]
    pub struct WaylandWatcherHandle {
        stop: Arc<AtomicBool>,
        join: Option<JoinHandle<()>>,
    }

    impl WaylandWatcherHandle {
        pub fn stop(mut self) {
            self.stop.store(true, Ordering::Release);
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
        let Ok(mut stream) = UnixStream::connect(&socket_path) else {
            return WaylandDataControlStatus::Unavailable(format!(
                "failed to connect to Wayland socket {}",
                socket_path.display()
            ));
        };
        let _ = stream.set_read_timeout(Some(Duration::from_millis(300)));
        let Ok(globals) = fetch_globals(&mut stream) else {
            return WaylandDataControlStatus::UnsupportedCompositor { socket_path };
        };

        if let Some((_, ver)) = globals.get("ext_data_control_manager_v1") {
            return WaylandDataControlStatus::ExtDataControlV1 {
                socket_path,
                version: *ver,
            };
        }
        if let Some((_, ver)) = globals.get("zwlr_data_control_manager_v1") {
            return WaylandDataControlStatus::ZwlrDataControlManagerV1 {
                socket_path,
                version: *ver,
            };
        }
        WaylandDataControlStatus::UnsupportedCompositor { socket_path }
    }

    pub struct WaylandClipboardClient;

    impl WaylandClipboardClient {
        pub fn is_available() -> bool {
            probe_data_control_protocol().supports_native_data_control()
        }

        pub fn read_selection_text_and_html() -> Result<Option<(String, Option<String>, bool)>> {
            let mut conn = WaylandDataConn::connect()?;
            conn.read_current_selection()
        }

        pub fn write_selection_text_and_html(text: &str, html: Option<&str>) -> Result<()> {
            // Wayland selection requires serving `data_source.send(mime, fd)` while owning selection.
            // Spawn a dedicated lightweight source-owner thread that serves requests until cancelled.
            let mut conn = WaylandDataConn::connect()?;
            conn.publish_selection(text.to_owned(), html.map(str::to_owned))
        }
    }

    pub fn try_spawn_watcher(tx: Sender<()>) -> Option<WaylandWatcherHandle> {
        let conn = WaylandDataConn::connect().ok()?;
        let stop = Arc::new(AtomicBool::new(false));
        let stop_flag = Arc::clone(&stop);

        let join = thread::Builder::new()
            .name("shuddhi-wayland-clipboard".to_owned())
            .spawn(move || {
                let mut conn = conn;
                let _ = conn
                    .stream
                    .set_read_timeout(Some(Duration::from_millis(250)));
                while !stop_flag.load(Ordering::Acquire) {
                    match conn.poll_selection_event() {
                        Ok(true) => {
                            let _ = tx.try_send(());
                        }
                        Ok(false) => {}
                        Err(_) => break,
                    }
                }
            })
            .ok()?;

        Some(WaylandWatcherHandle {
            stop,
            join: Some(join),
        })
    }

    struct WaylandDataConn {
        stream: UnixStream,
        next_id: u32,
        device_id: u32,
        _kind: ProtocolKind,
        offers: HashMap<u32, Vec<String>>,
        current_selection_offer: Option<u32>,
    }

    impl WaylandDataConn {
        fn connect() -> Result<Self> {
            let socket_path =
                resolve_wayland_socket_path().map_err(ShuddhiError::ClipboardUnavailable)?;
            let mut stream = UnixStream::connect(&socket_path)
                .map_err(|e| ShuddhiError::ClipboardUnavailable(e.to_string()))?;
            let _ = stream.set_read_timeout(Some(Duration::from_millis(400)));

            let globals = fetch_globals(&mut stream)?;
            let (kind, mgr_iface, (mgr_name, mgr_ver)) =
                if let Some(&pair) = globals.get("ext_data_control_manager_v1") {
                    (
                        ProtocolKind::ExtDataControl,
                        "ext_data_control_manager_v1",
                        pair,
                    )
                } else if let Some(&pair) = globals.get("zwlr_data_control_manager_v1") {
                    (
                        ProtocolKind::ZwlrDataControl,
                        "zwlr_data_control_manager_v1",
                        pair,
                    )
                } else {
                    return Err(ShuddhiError::PlatformUnsupported(
                        "Wayland compositor does not advertise data-control protocol".to_owned(),
                    ));
                };

            let (seat_name, seat_ver) = globals.get("wl_seat").copied().ok_or_else(|| {
                ShuddhiError::PlatformUnsupported("Wayland compositor has no wl_seat".to_owned())
            })?;

            let mut next_id = 4u32;
            let mgr_id = next_id;
            next_id += 1;
            let seat_id = next_id;
            next_id += 1;
            let device_id = next_id;
            next_id += 1;

            send_registry_bind(&mut stream, 2, mgr_name, mgr_iface, mgr_ver.min(2), mgr_id)?;
            send_registry_bind(
                &mut stream,
                2,
                seat_name,
                "wl_seat",
                seat_ver.min(7),
                seat_id,
            )?;
            send_msg(
                &mut stream,
                mgr_id,
                MGR_GET_DATA_DEVICE,
                &[device_id, seat_id],
            )?;

            let sync_cb = next_id;
            next_id += 1;
            send_msg(&mut stream, WL_DISPLAY_ID, WL_DISPLAY_SYNC, &[sync_cb])?;

            let mut conn = Self {
                stream,
                next_id,
                device_id,
                _kind: kind,
                offers: HashMap::new(),
                current_selection_offer: None,
            };
            conn.pump_until_callback_done(sync_cb)?;
            Ok(conn)
        }

        fn pump_until_callback_done(&mut self, cb_id: u32) -> Result<()> {
            for _ in 0..64 {
                if let Some((obj, opcode, payload, _fds)) = recv_msg(&mut self.stream)? {
                    if obj == cb_id && opcode == 0 {
                        return Ok(());
                    }
                    self.handle_event(obj, opcode, &payload);
                }
            }
            Ok(())
        }

        fn poll_selection_event(&mut self) -> Result<bool> {
            match recv_msg_timeout_ok(&mut self.stream)? {
                Some((obj, opcode, payload, _fds)) => {
                    let is_sel = obj == self.device_id && opcode == 1;
                    self.handle_event(obj, opcode, &payload);
                    Ok(is_sel)
                }
                None => Ok(false),
            }
        }

        fn handle_event(&mut self, obj: u32, opcode: u16, payload: &[u8]) {
            if obj == self.device_id {
                match opcode {
                    // data_offer(id: new_id)
                    0 if payload.len() >= 4 => {
                        let offer_id =
                            u32::from_ne_bytes(payload[0..4].try_into().unwrap_or([0; 4]));
                        self.offers.insert(offer_id, Vec::new());
                    }
                    // selection(id: object)
                    1 if payload.len() >= 4 => {
                        let offer_id =
                            u32::from_ne_bytes(payload[0..4].try_into().unwrap_or([0; 4]));
                        if let Some(prev) = self.current_selection_offer.take() {
                            if prev != offer_id {
                                let _ = send_msg(&mut self.stream, prev, OFFER_DESTROY, &[]);
                                self.offers.remove(&prev);
                            }
                        }
                        self.current_selection_offer =
                            if offer_id == 0 { None } else { Some(offer_id) };
                    }
                    _ => {}
                }
            } else if let Some(mimes) = self.offers.get_mut(&obj) {
                // data_offer.offer(mime_type: string)
                if opcode == 0 {
                    if let Some(mime) = read_wl_string(payload, 0).map(|(s, _)| s) {
                        mimes.push(mime);
                    }
                }
            }
        }

        fn read_current_selection(&mut self) -> Result<Option<(String, Option<String>, bool)>> {
            let Some(offer_id) = self.current_selection_offer else {
                return Ok(None);
            };
            let mimes = self.offers.get(&offer_id).cloned().unwrap_or_default();
            if mimes.is_empty() {
                return Ok(None);
            }

            let mut skip = should_skip_clipboard_item(&mimes, |fmt| {
                self.receive_offer_bytes(offer_id, fmt).ok()
            });
            if skip {
                return Ok(Some((String::new(), None, true)));
            }

            let text_mime = ["text/plain;charset=utf-8", "text/plain", "UTF8_STRING"]
                .into_iter()
                .find(|cand| mimes.iter().any(|m| m.eq_ignore_ascii_case(cand)));
            let Some(mime) = text_mime else {
                return Ok(None);
            };
            let text_bytes = self.receive_offer_bytes(offer_id, mime)?;
            let text = String::from_utf8_lossy(&text_bytes).into_owned();

            let html = if mimes.iter().any(|m| m.eq_ignore_ascii_case("text/html")) {
                self.receive_offer_bytes(offer_id, "text/html")
                    .ok()
                    .map(|b| String::from_utf8_lossy(&b).into_owned())
            } else {
                None
            };
            skip = false;
            Ok(Some((text, html, skip)))
        }

        fn receive_offer_bytes(&mut self, offer_id: u32, mime: &str) -> Result<Vec<u8>> {
            let (read_fd, write_fd) = create_pipe()?;
            send_offer_receive(&mut self.stream, offer_id, mime, write_fd.as_raw_fd())?;
            drop(write_fd);
            let _ = self.stream.flush();

            let mut file = unsafe { std::fs::File::from_raw_fd(read_fd.as_raw_fd()) };
            std::mem::forget(read_fd);
            let mut out = Vec::new();
            let _ = file.read_to_end(&mut out);
            Ok(out)
        }

        fn publish_selection(mut self, text: String, html: Option<String>) -> Result<()> {
            let source_id = self.next_id;
            self.next_id += 1;
            send_msg(
                &mut self.stream,
                self.device_id + 0 - self.device_id,
                0,
                &[],
            )
            .ok(); // no-op guard
            // Create data source on manager id 4.
            send_msg(&mut self.stream, 4, MGR_CREATE_DATA_SOURCE, &[source_id])?;
            send_string_msg(
                &mut self.stream,
                source_id,
                SRC_OFFER,
                "text/plain;charset=utf-8",
            )?;
            send_string_msg(&mut self.stream, source_id, SRC_OFFER, "text/plain")?;
            send_string_msg(&mut self.stream, source_id, SRC_OFFER, "UTF8_STRING")?;
            if html.is_some() {
                send_string_msg(&mut self.stream, source_id, SRC_OFFER, "text/html")?;
            }
            send_msg(
                &mut self.stream,
                self.device_id,
                DEV_SET_SELECTION,
                &[source_id],
            )?;
            let _ = self.stream.flush();

            // Spawn detached server thread to satisfy `send(mime, fd)` requests until compositor cancels.
            thread::Builder::new()
                .name("shuddhi-wayland-source".to_owned())
                .spawn(move || {
                    let _ = self.stream.set_read_timeout(Some(Duration::from_secs(30)));
                    while let Ok(Some((obj, opcode, payload, fds))) =
                        recv_msg_timeout_ok(&mut self.stream)
                    {
                        if obj == source_id {
                            if opcode == 0 {
                                // send(mime_type: string, fd: fd)
                                let mime = read_wl_string(&payload, 0)
                                    .map(|(s, _)| s)
                                    .unwrap_or_default();
                                if let Some(fd) = fds.into_iter().next() {
                                    let mut file = unsafe { std::fs::File::from_raw_fd(fd) };
                                    let bytes = if mime.eq_ignore_ascii_case("text/html") {
                                        html.as_deref().unwrap_or(text.as_str()).as_bytes()
                                    } else {
                                        text.as_bytes()
                                    };
                                    let _ = file.write_all(bytes);
                                }
                            } else if opcode == 1 {
                                // cancelled()
                                let _ = send_msg(&mut self.stream, source_id, SRC_DESTROY, &[]);
                                break;
                            }
                        } else {
                            for fd in fds {
                                unsafe { close_fd(fd) };
                            }
                        }
                    }
                })
                .map_err(|e| ShuddhiError::ClipboardUnavailable(e.to_string()))?;
            Ok(())
        }
    }

    fn fetch_globals(stream: &mut UnixStream) -> Result<HashMap<String, (u32, u32)>> {
        send_msg(stream, WL_DISPLAY_ID, WL_DISPLAY_GET_REGISTRY, &[2])?;
        send_msg(stream, WL_DISPLAY_ID, WL_DISPLAY_SYNC, &[3])?;
        let _ = stream.flush();

        let mut globals = HashMap::new();
        for _ in 0..256 {
            let Some((obj, opcode, payload, _)) = recv_msg(stream)? else {
                break;
            };
            if obj == 3 && opcode == 0 {
                break;
            }
            if obj == 2 && opcode == 0 && payload.len() >= 8 {
                let name = u32::from_ne_bytes(payload[0..4].try_into().unwrap_or([0; 4]));
                if let Some((iface, next_off)) = read_wl_string(&payload, 4) {
                    if next_off + 4 <= payload.len() {
                        let ver = u32::from_ne_bytes(
                            payload[next_off..next_off + 4].try_into().unwrap_or([0; 4]),
                        );
                        globals.insert(iface, (name, ver));
                    }
                }
            }
        }
        Ok(globals)
    }

    fn send_msg(stream: &mut UnixStream, obj: u32, opcode: u16, words: &[u32]) -> Result<()> {
        let size = (8 + words.len() * 4) as u32;
        let mut buf = Vec::with_capacity(size as usize);
        buf.extend_from_slice(&obj.to_ne_bytes());
        buf.extend_from_slice(&((size << 16) | (opcode as u32)).to_ne_bytes());
        for w in words {
            buf.extend_from_slice(&w.to_ne_bytes());
        }
        stream
            .write_all(&buf)
            .map_err(|e| ShuddhiError::ClipboardUnavailable(e.to_string()))
    }

    fn send_string_msg(stream: &mut UnixStream, obj: u32, opcode: u16, s: &str) -> Result<()> {
        let mut body = Vec::new();
        push_wl_string(&mut body, s);
        let size = (8 + body.len()) as u32;
        let mut buf = Vec::with_capacity(size as usize);
        buf.extend_from_slice(&obj.to_ne_bytes());
        buf.extend_from_slice(&((size << 16) | (opcode as u32)).to_ne_bytes());
        buf.extend_from_slice(&body);
        stream
            .write_all(&buf)
            .map_err(|e| ShuddhiError::ClipboardUnavailable(e.to_string()))
    }

    fn send_registry_bind(
        stream: &mut UnixStream,
        registry_id: u32,
        name: u32,
        iface: &str,
        version: u32,
        new_id: u32,
    ) -> Result<()> {
        let mut body = Vec::new();
        body.extend_from_slice(&name.to_ne_bytes());
        push_wl_string(&mut body, iface);
        body.extend_from_slice(&version.to_ne_bytes());
        body.extend_from_slice(&new_id.to_ne_bytes());
        let size = (8 + body.len()) as u32;
        let mut buf = Vec::with_capacity(size as usize);
        buf.extend_from_slice(&registry_id.to_ne_bytes());
        buf.extend_from_slice(&((size << 16) | (WL_REGISTRY_BIND as u32)).to_ne_bytes());
        buf.extend_from_slice(&body);
        stream
            .write_all(&buf)
            .map_err(|e| ShuddhiError::ClipboardUnavailable(e.to_string()))
    }

    fn push_wl_string(buf: &mut Vec<u8>, s: &str) {
        let bytes = s.as_bytes();
        let len_with_nul = (bytes.len() + 1) as u32;
        buf.extend_from_slice(&len_with_nul.to_ne_bytes());
        buf.extend_from_slice(bytes);
        buf.push(0);
        while buf.len() % 4 != 0 {
            buf.push(0);
        }
    }

    fn read_wl_string(payload: &[u8], offset: usize) -> Option<(String, usize)> {
        if offset + 4 > payload.len() {
            return None;
        }
        let len = u32::from_ne_bytes(payload[offset..offset + 4].try_into().ok()?) as usize;
        let str_start = offset + 4;
        if len == 0 || str_start + len > payload.len() {
            return None;
        }
        let s = String::from_utf8_lossy(&payload[str_start..str_start + len - 1]).into_owned();
        let padded = (len + 3) & !3;
        Some((s, str_start + padded))
    }

    fn recv_msg(stream: &mut UnixStream) -> Result<Option<(u32, u16, Vec<u8>, Vec<RawFd>)>> {
        let mut hdr = [0u8; 8];
        let mut fds = Vec::new();
        let n = recv_with_fds(stream.as_raw_fd(), &mut hdr, &mut fds)?;
        if n == 0 {
            return Ok(None);
        }
        if n < 8 {
            return Err(ShuddhiError::ClipboardUnavailable(
                "truncated wayland header".to_owned(),
            ));
        }
        let obj = u32::from_ne_bytes(hdr[0..4].try_into().unwrap_or([0; 4]));
        let word = u32::from_ne_bytes(hdr[4..8].try_into().unwrap_or([0; 4]));
        let opcode = (word & 0xFFFF) as u16;
        let size = (word >> 16) as usize;
        let body_len = size.saturating_sub(8);
        let mut payload = vec![0u8; body_len];
        if body_len > 0 {
            stream
                .read_exact(&mut payload)
                .map_err(|e| ShuddhiError::ClipboardUnavailable(e.to_string()))?;
        }
        Ok(Some((obj, opcode, payload, fds)))
    }

    fn recv_msg_timeout_ok(
        stream: &mut UnixStream,
    ) -> Result<Option<(u32, u16, Vec<u8>, Vec<RawFd>)>> {
        match recv_msg(stream) {
            Ok(v) => Ok(v),
            Err(ShuddhiError::ClipboardUnavailable(msg))
                if msg.contains("WouldBlock")
                    || msg.contains("TimedOut")
                    || msg.contains("Resource temporarily unavailable") =>
            {
                Ok(None)
            }
            Err(e) => Err(e),
        }
    }

    fn send_offer_receive(
        stream: &mut UnixStream,
        offer_id: u32,
        mime: &str,
        fd: RawFd,
    ) -> Result<()> {
        let mut body = Vec::new();
        push_wl_string(&mut body, mime);
        let size = (8 + body.len()) as u32;
        let mut buf = Vec::with_capacity(size as usize);
        buf.extend_from_slice(&offer_id.to_ne_bytes());
        buf.extend_from_slice(&((size << 16) | (OFFER_RECEIVE as u32)).to_ne_bytes());
        buf.extend_from_slice(&body);
        send_with_fd(stream.as_raw_fd(), &buf, fd)
    }

    // Minimal Linux C-ABI wrappers for pipe + SCM_RIGHTS FD passing.
    #[repr(C)]
    struct Iovec {
        iov_base: *mut core::ffi::c_void,
        iov_len: usize,
    }

    #[repr(C)]
    struct Msghdr {
        msg_name: *mut core::ffi::c_void,
        msg_namelen: u32,
        msg_iov: *mut Iovec,
        msg_iovlen: usize,
        msg_control: *mut core::ffi::c_void,
        msg_controllen: usize,
        msg_flags: i32,
    }

    #[repr(C)]
    struct Cmsghdr {
        cmsg_len: usize,
        cmsg_level: i32,
        cmsg_type: i32,
    }

    const SOL_SOCKET: i32 = 1;
    const SCM_RIGHTS: i32 = 1;

    #[link(name = "c")]
    unsafe extern "C" {
        fn pipe(fds: *mut i32) -> i32;
        fn close(fd: i32) -> i32;
        fn sendmsg(sockfd: i32, msg: *const Msghdr, flags: i32) -> isize;
        fn recvmsg(sockfd: i32, msg: *mut Msghdr, flags: i32) -> isize;
    }

    unsafe fn close_fd(fd: RawFd) {
        unsafe {
            let _ = close(fd);
        }
    }

    fn create_pipe() -> Result<(OwnedFd, OwnedFd)> {
        let mut fds = [0i32; 2];
        let rc = unsafe { pipe(fds.as_mut_ptr()) };
        if rc != 0 {
            return Err(ShuddhiError::ClipboardUnavailable(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
    }

    fn send_with_fd(sock: RawFd, data: &[u8], fd: RawFd) -> Result<()> {
        let mut iov = Iovec {
            iov_base: data.as_ptr() as *mut core::ffi::c_void,
            iov_len: data.len(),
        };
        let cmsg_hdr_sz = core::mem::size_of::<Cmsghdr>();
        let mut cmsg_buf = [0u8; 64];
        let cmsg_len = cmsg_hdr_sz + core::mem::size_of::<RawFd>();
        let hdr = Cmsghdr {
            cmsg_len,
            cmsg_level: SOL_SOCKET,
            cmsg_type: SCM_RIGHTS,
        };
        unsafe {
            core::ptr::copy_nonoverlapping(
                &hdr as *const Cmsghdr as *const u8,
                cmsg_buf.as_mut_ptr(),
                cmsg_hdr_sz,
            );
            core::ptr::copy_nonoverlapping(
                &fd as *const RawFd as *const u8,
                cmsg_buf.as_mut_ptr().add(cmsg_hdr_sz),
                core::mem::size_of::<RawFd>(),
            );
        }
        let msg = Msghdr {
            msg_name: core::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: cmsg_buf.as_mut_ptr() as *mut core::ffi::c_void,
            msg_controllen: cmsg_len,
            msg_flags: 0,
        };
        let rc = unsafe { sendmsg(sock, &msg, 0) };
        if rc < 0 {
            return Err(ShuddhiError::ClipboardUnavailable(
                std::io::Error::last_os_error().to_string(),
            ));
        }
        Ok(())
    }

    fn recv_with_fds(sock: RawFd, buf: &mut [u8], fds_out: &mut Vec<RawFd>) -> Result<usize> {
        let mut iov = Iovec {
            iov_base: buf.as_mut_ptr() as *mut core::ffi::c_void,
            iov_len: buf.len(),
        };
        let mut cmsg_buf = [0u8; 128];
        let mut msg = Msghdr {
            msg_name: core::ptr::null_mut(),
            msg_namelen: 0,
            msg_iov: &mut iov,
            msg_iovlen: 1,
            msg_control: cmsg_buf.as_mut_ptr() as *mut core::ffi::c_void,
            msg_controllen: cmsg_buf.len(),
            msg_flags: 0,
        };
        let rc = unsafe { recvmsg(sock, &mut msg, 0) };
        if rc < 0 {
            let err = std::io::Error::last_os_error();
            return Err(ShuddhiError::ClipboardUnavailable(format!(
                "{:?}",
                err.kind()
            )));
        }
        if msg.msg_controllen >= core::mem::size_of::<Cmsghdr>() {
            let hdr_sz = core::mem::size_of::<Cmsghdr>();
            let mut offset = 0usize;
            while offset + hdr_sz <= msg.msg_controllen {
                let mut hdr = Cmsghdr {
                    cmsg_len: 0,
                    cmsg_level: 0,
                    cmsg_type: 0,
                };
                unsafe {
                    core::ptr::copy_nonoverlapping(
                        cmsg_buf.as_ptr().add(offset),
                        &mut hdr as *mut Cmsghdr as *mut u8,
                        hdr_sz,
                    );
                }
                if hdr.cmsg_level == SOL_SOCKET
                    && hdr.cmsg_type == SCM_RIGHTS
                    && hdr.cmsg_len >= hdr_sz + 4
                {
                    let fd_bytes = &cmsg_buf[offset + hdr_sz..offset + hdr_sz + 4];
                    let fd = i32::from_ne_bytes(fd_bytes.try_into().unwrap_or([-1; 4]));
                    if fd >= 0 {
                        fds_out.push(fd);
                    }
                }
                if hdr.cmsg_len == 0 {
                    break;
                }
                let aligned = (hdr.cmsg_len + core::mem::size_of::<usize>() - 1)
                    & !(core::mem::size_of::<usize>() - 1);
                offset += aligned;
            }
        }
        Ok(rc as usize)
    }
}
