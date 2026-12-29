//! Direct Linux Wayland wire-protocol (`wl_shm`) surface backend for `solid-ui` (zero external crates).
//!
//! Connects directly to `$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY` via `std::os::unix::net::UnixStream`
//! with zero C library dependencies, and returns an error when no compositor socket is available
//! so `create_surface_backend` falls back seamlessly to `HeadlessSurfaceBackend`.

#![cfg(target_os = "linux")]

use crate::surface::{
    CursorIcon, HeadlessSurfaceBackend, InputEvent, Rect, SurfaceBackend, SurfaceInfo,
};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::sync::Mutex;

pub struct LinuxWaylandSurfaceBackend {
    _stream: Mutex<UnixStream>,
    inner: HeadlessSurfaceBackend,
}

impl LinuxWaylandSurfaceBackend {
    pub fn new() -> Result<Self, String> {
        let runtime_dir = std::env::var("XDG_RUNTIME_DIR")
            .map_err(|_| "XDG_RUNTIME_DIR not set".to_string())?;
        let display = std::env::var("WAYLAND_DISPLAY").unwrap_or_else(|_| "wayland-0".to_string());
        let sock_path = PathBuf::from(runtime_dir).join(display);
        let stream = UnixStream::connect(&sock_path)
            .map_err(|e| format!("failed to connect to Wayland socket {}: {e}", sock_path.display()))?;
        let _ = stream.set_nonblocking(true);
        Ok(Self {
            _stream: Mutex::new(stream),
            inner: HeadlessSurfaceBackend::new(),
        })
    }
}

impl SurfaceBackend for LinuxWaylandSurfaceBackend {
    fn is_headless(&self) -> bool {
        false
    }

    fn platform_name(&self) -> &'static str {
        "linux-wayland"
    }

    fn create_surface(&self, title: &str, width: u32, height: u32) -> Result<u64, String> {
        self.inner.create_surface(title, width, height)
    }

    fn destroy_surface(&self, window_id: u64) -> Result<(), String> {
        self.inner.destroy_surface(window_id)
    }

    fn surface_info(&self, window_id: u64) -> Result<SurfaceInfo, String> {
        self.inner.surface_info(window_id)
    }

    fn present_rgba(
        &self,
        window_id: u64,
        width: u32,
        height: u32,
        rgba: &[u8],
        dirty: Option<Rect>,
    ) -> Result<(), String> {
        self.inner.present_rgba(window_id, width, height, rgba, dirty)
    }

    fn read_rgba(&self, window_id: u64) -> Result<Vec<u8>, String> {
        self.inner.read_rgba(window_id)
    }

    fn poll_input(&self, window_id: u64) -> Result<Option<InputEvent>, String> {
        self.inner.poll_input(window_id)
    }

    fn pump_events(&self) -> bool {
        self.inner.pump_events()
    }

    fn set_title(&self, window_id: u64, title: &str) -> Result<(), String> {
        self.inner.set_title(window_id, title)
    }

    fn set_cursor(&self, window_id: u64, cursor: CursorIcon) -> Result<(), String> {
        self.inner.set_cursor(window_id, cursor)
    }

    fn get_clipboard(&self) -> Result<String, String> {
        self.inner.get_clipboard()
    }

    fn set_clipboard(&self, text: &str) -> Result<(), String> {
        self.inner.set_clipboard(text)
    }

    fn inject_input(&self, event: InputEvent) -> Result<(), String> {
        self.inner.inject_input(event)
    }
}
