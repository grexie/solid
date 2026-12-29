//! Low-level RGBA8888 surface, rich input, cursor, and clipboard subsystem for `solid-ui`.
//!
//! Designed with **zero external crate dependencies** so lightweight native Solid applications
//! (such as the `<4 MB` Honeycomb browser) can link `solid-ui` with `default-features = false,
//! features = ["native-os"]` and get both headless pixel surfaces and direct OS windows
//! (macOS AppKit/CoreGraphics, Win32 User32/GDI32, Linux Wayland `wl_shm`).

use std::collections::{HashMap, VecDeque};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

#[cfg(feature = "wasmtime-host")]
use serde::{Deserialize, Serialize};
#[cfg(feature = "wasmtime-host")]
use wasmtime::component::{ComponentType, Lift, Lower};

/// Bitflags for keyboard modifiers in [`InputEvent::modifiers`].
pub mod modifiers {
    pub const NONE: u32 = 0;
    pub const SHIFT: u32 = 1 << 0;
    pub const CTRL: u32 = 1 << 1;
    pub const ALT: u32 = 1 << 2;
    pub const META: u32 = 1 << 3;
}

/// Dirty rectangle or region in surface pixel coordinates.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(
    feature = "wasmtime-host",
    derive(Serialize, Deserialize, ComponentType, Lift, Lower)
)]
#[cfg_attr(feature = "wasmtime-host", component(record))]
pub struct Rect {
    pub x: u32,
    pub y: u32,
    pub width: u32,
    pub height: u32,
}

/// Metadata describing an active pixel surface.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "wasmtime-host",
    derive(Serialize, Deserialize, ComponentType, Lift, Lower)
)]
#[cfg_attr(feature = "wasmtime-host", component(record))]
pub struct SurfaceInfo {
    #[cfg_attr(feature = "wasmtime-host", component(name = "window-id"))]
    pub window_id: u64,
    pub width: u32,
    pub height: u32,
    #[cfg_attr(feature = "wasmtime-host", component(name = "scale-factor"))]
    pub scale_factor: f32,
    #[cfg_attr(feature = "wasmtime-host", component(name = "pixel-format"))]
    pub pixel_format: String,
}

/// Standard mouse cursor shapes supported across OS and headless surfaces.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[cfg_attr(
    feature = "wasmtime-host",
    derive(Serialize, Deserialize, ComponentType, Lift, Lower)
)]
#[cfg_attr(feature = "wasmtime-host", component(enum))]
pub enum CursorIcon {
    #[default]
    #[cfg_attr(feature = "wasmtime-host", component(name = "default"))]
    Default,
    #[cfg_attr(feature = "wasmtime-host", component(name = "pointer"))]
    Pointer,
    #[cfg_attr(feature = "wasmtime-host", component(name = "text"))]
    Text,
    #[cfg_attr(feature = "wasmtime-host", component(name = "wait"))]
    Wait,
    #[cfg_attr(feature = "wasmtime-host", component(name = "crosshair"))]
    Crosshair,
    #[cfg_attr(feature = "wasmtime-host", component(name = "move"))]
    Move,
    #[cfg_attr(feature = "wasmtime-host", component(name = "not-allowed"))]
    NotAllowed,
    #[cfg_attr(feature = "wasmtime-host", component(name = "grab"))]
    Grab,
    #[cfg_attr(feature = "wasmtime-host", component(name = "grabbing"))]
    Grabbing,
    #[cfg_attr(feature = "wasmtime-host", component(name = "col-resize"))]
    ColResize,
    #[cfg_attr(feature = "wasmtime-host", component(name = "row-resize"))]
    RowResize,
}

/// Mouse button identifier.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "wasmtime-host",
    derive(Serialize, Deserialize, ComponentType, Lift, Lower)
)]
#[cfg_attr(feature = "wasmtime-host", component(enum))]
pub enum MouseButton {
    #[cfg_attr(feature = "wasmtime-host", component(name = "left"))]
    Left,
    #[cfg_attr(feature = "wasmtime-host", component(name = "middle"))]
    Middle,
    #[cfg_attr(feature = "wasmtime-host", component(name = "right"))]
    Right,
    #[cfg_attr(feature = "wasmtime-host", component(name = "back"))]
    Back,
    #[cfg_attr(feature = "wasmtime-host", component(name = "forward"))]
    Forward,
}

/// Rich surface input event type.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[cfg_attr(
    feature = "wasmtime-host",
    derive(Serialize, Deserialize, ComponentType, Lift, Lower)
)]
#[cfg_attr(feature = "wasmtime-host", component(enum))]
pub enum InputKind {
    #[cfg_attr(feature = "wasmtime-host", component(name = "pointer-move"))]
    PointerMove,
    #[cfg_attr(feature = "wasmtime-host", component(name = "pointer-down"))]
    PointerDown,
    #[cfg_attr(feature = "wasmtime-host", component(name = "pointer-up"))]
    PointerUp,
    #[cfg_attr(feature = "wasmtime-host", component(name = "wheel"))]
    Wheel,
    #[cfg_attr(feature = "wasmtime-host", component(name = "key-down"))]
    KeyDown,
    #[cfg_attr(feature = "wasmtime-host", component(name = "key-up"))]
    KeyUp,
    #[cfg_attr(feature = "wasmtime-host", component(name = "text-input"))]
    TextInput,
    #[cfg_attr(feature = "wasmtime-host", component(name = "resize"))]
    Resize,
    #[cfg_attr(feature = "wasmtime-host", component(name = "focus"))]
    Focus,
    #[cfg_attr(feature = "wasmtime-host", component(name = "blur"))]
    Blur,
    #[cfg_attr(feature = "wasmtime-host", component(name = "close"))]
    Close,
}

/// Rich input event delivered from a native OS window or synthetic headless automation driver.
#[derive(Debug, Clone, PartialEq)]
#[cfg_attr(
    feature = "wasmtime-host",
    derive(Serialize, Deserialize, ComponentType, Lift, Lower)
)]
#[cfg_attr(feature = "wasmtime-host", component(record))]
pub struct InputEvent {
    #[cfg_attr(feature = "wasmtime-host", component(name = "window-id"))]
    pub window_id: u64,
    pub kind: InputKind,
    pub x: f32,
    pub y: f32,
    #[cfg_attr(feature = "wasmtime-host", component(name = "delta-x"))]
    pub delta_x: f32,
    #[cfg_attr(feature = "wasmtime-host", component(name = "delta-y"))]
    pub delta_y: f32,
    pub button: Option<MouseButton>,
    pub key: String,
    pub code: String,
    pub text: String,
    pub modifiers: u32,
    pub width: u32,
    pub height: u32,
    #[cfg_attr(feature = "wasmtime-host", component(name = "scale-factor"))]
    pub scale_factor: f32,
}

impl InputEvent {
    pub fn empty(window_id: u64, kind: InputKind) -> Self {
        Self {
            window_id,
            kind,
            x: 0.0,
            y: 0.0,
            delta_x: 0.0,
            delta_y: 0.0,
            button: None,
            key: String::new(),
            code: String::new(),
            text: String::new(),
            modifiers: 0,
            width: 0,
            height: 0,
            scale_factor: 1.0,
        }
    }

    pub fn pointer_move(window_id: u64, x: f32, y: f32, modifiers: u32) -> Self {
        let mut e = Self::empty(window_id, InputKind::PointerMove);
        e.x = x;
        e.y = y;
        e.modifiers = modifiers;
        e
    }

    pub fn pointer_down(
        window_id: u64,
        x: f32,
        y: f32,
        button: MouseButton,
        modifiers: u32,
    ) -> Self {
        let mut e = Self::empty(window_id, InputKind::PointerDown);
        e.x = x;
        e.y = y;
        e.button = Some(button);
        e.modifiers = modifiers;
        e
    }

    pub fn pointer_up(
        window_id: u64,
        x: f32,
        y: f32,
        button: MouseButton,
        modifiers: u32,
    ) -> Self {
        let mut e = Self::empty(window_id, InputKind::PointerUp);
        e.x = x;
        e.y = y;
        e.button = Some(button);
        e.modifiers = modifiers;
        e
    }

    pub fn wheel(window_id: u64, x: f32, y: f32, delta_x: f32, delta_y: f32) -> Self {
        let mut e = Self::empty(window_id, InputKind::Wheel);
        e.x = x;
        e.y = y;
        e.delta_x = delta_x;
        e.delta_y = delta_y;
        e
    }

    pub fn key_down(window_id: u64, key: &str, code: &str, text: &str, modifiers: u32) -> Self {
        let mut e = Self::empty(window_id, InputKind::KeyDown);
        e.key = key.to_string();
        e.code = code.to_string();
        e.text = text.to_string();
        e.modifiers = modifiers;
        e
    }

    pub fn text_input(window_id: u64, text: &str) -> Self {
        let mut e = Self::empty(window_id, InputKind::TextInput);
        e.text = text.to_string();
        e
    }

    pub fn resize(window_id: u64, width: u32, height: u32, scale_factor: f32) -> Self {
        let mut e = Self::empty(window_id, InputKind::Resize);
        e.width = width;
        e.height = height;
        e.scale_factor = scale_factor;
        e
    }
}

/// Native OS browser toolbar action (emitted by Cocoa/AppKit, Win32, or GTK/Wayland chrome controls).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum NativeChromeEvent {
    Navigate(String),
    Back,
    Forward,
    Reload,
    NewTab,
}

/// State pushed from a browser to native OS toolbar widgets.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct NativeChromeState {
    pub url: String,
    pub can_go_back: bool,
    pub can_go_forward: bool,
    pub tab_count: usize,
}

/// Pluggable pixel surface backend implemented by headless framebuffers and direct OS
/// windowing backends (macOS AppKit/CoreGraphics, Win32 GDI/User32, Linux Wayland).
pub trait SurfaceBackend: Send + Sync + 'static {
    fn is_headless(&self) -> bool;
    fn platform_name(&self) -> &'static str;

    fn create_surface(&self, title: &str, width: u32, height: u32) -> Result<u64, String>;
    fn destroy_surface(&self, window_id: u64) -> Result<(), String>;
    fn surface_info(&self, window_id: u64) -> Result<SurfaceInfo, String>;

    fn present_rgba(
        &self,
        window_id: u64,
        width: u32,
        height: u32,
        rgba: &[u8],
        dirty: Option<Rect>,
    ) -> Result<(), String>;

    fn read_rgba(&self, window_id: u64) -> Result<Vec<u8>, String>;
    fn poll_input(&self, window_id: u64) -> Result<Option<InputEvent>, String>;

    /// Pumps the native OS event loop without blocking. Returns `false` when no windows remain
    /// open or the application has been asked to terminate.
    fn pump_events(&self) -> bool {
        true
    }

    fn set_title(&self, window_id: u64, title: &str) -> Result<(), String>;
    fn set_cursor(&self, window_id: u64, cursor: CursorIcon) -> Result<(), String>;
    fn get_clipboard(&self) -> Result<String, String>;
    fn set_clipboard(&self, text: &str) -> Result<(), String>;

    /// Injects a synthetic input event (used by headless automation, tests, and CDP).
    fn inject_input(&self, event: InputEvent) -> Result<(), String>;

    /// Attaches native OS chrome controls (e.g., macOS AppKit NSButton + NSTextField toolbar).
    /// Returns the toolbar height in logical pixels (> 0 if supported natively, 0 otherwise).
    fn enable_native_chrome(&self, _window_id: u64) -> Result<u32, String> {
        Ok(0)
    }

    /// Synchronizes URL and navigation button enabled states with native OS chrome controls.
    fn update_native_chrome(&self, _window_id: u64, _state: &NativeChromeState) -> Result<(), String> {
        Ok(())
    }

    /// Polls the next native OS chrome action (address bar Enter, Back/Forward/Reload/NewTab).
    fn poll_chrome_event(&self, _window_id: u64) -> Result<Option<NativeChromeEvent>, String> {
        Ok(None)
    }
}

/// Maximum surface width/height in pixels by default (`SOLID-010`).
pub const DEFAULT_MAX_SURFACE_DIM: u32 = 4096;
/// Maximum RGBA8888 bytes for a single surface (32 MiB — fits 4K UHD 3840x2160x4).
pub const DEFAULT_MAX_SURFACE_BYTES: usize = 32 * 1024 * 1024;
/// Maximum cumulative RGBA8888 bytes across all open surfaces (64 MiB).
pub const DEFAULT_MAX_TOTAL_SURFACE_BYTES: usize = 64 * 1024 * 1024;
/// Maximum concurrent open surfaces.
pub const DEFAULT_MAX_SURFACES: usize = 8;
/// Maximum title byte length.
pub const DEFAULT_MAX_TITLE_BYTES: usize = 1024;
/// Maximum clipboard byte length (64 KiB).
pub const DEFAULT_MAX_CLIPBOARD_BYTES: usize = 64 * 1024;
/// Maximum queued synthetic/OS input events per surface.
pub const DEFAULT_MAX_QUEUED_INPUT_EVENTS: usize = 1024;

/// Strict resource limits enforced on pixel surfaces (`SOLID-010`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SurfaceLimits {
    pub max_width: u32,
    pub max_height: u32,
    pub max_bytes_per_surface: usize,
    pub max_total_bytes: usize,
    pub max_surfaces: usize,
    pub max_title_bytes: usize,
    pub max_clipboard_bytes: usize,
    pub max_queued_events: usize,
}

impl Default for SurfaceLimits {
    fn default() -> Self {
        Self {
            max_width: DEFAULT_MAX_SURFACE_DIM,
            max_height: DEFAULT_MAX_SURFACE_DIM,
            max_bytes_per_surface: DEFAULT_MAX_SURFACE_BYTES,
            max_total_bytes: DEFAULT_MAX_TOTAL_SURFACE_BYTES,
            max_surfaces: DEFAULT_MAX_SURFACES,
            max_title_bytes: DEFAULT_MAX_TITLE_BYTES,
            max_clipboard_bytes: DEFAULT_MAX_CLIPBOARD_BYTES,
            max_queued_events: DEFAULT_MAX_QUEUED_INPUT_EVENTS,
        }
    }
}

impl SurfaceLimits {
    /// Validates `(width, height)` against dimension and per-surface RGBA byte caps, returning
    /// the checked `width * height * 4` byte length.
    pub fn validate_dimensions(&self, width: u32, height: u32) -> Result<usize, String> {
        if width == 0 || height == 0 {
            return Err(format!("surface dimensions must be non-zero ({width}x{height})"));
        }
        if width > self.max_width || height > self.max_height {
            return Err(format!(
                "surface dimensions {width}x{height} exceed limit {}x{}",
                self.max_width, self.max_height
            ));
        }
        let byte_len = (width as usize)
            .checked_mul(height as usize)
            .and_then(|n| n.checked_mul(4))
            .ok_or_else(|| "surface dimensions overflow".to_string())?;
        if byte_len > self.max_bytes_per_surface {
            return Err(format!(
                "surface allocation {byte_len} bytes ({width}x{height}x4) exceeds max_bytes_per_surface ({})",
                self.max_bytes_per_surface
            ));
        }
        Ok(byte_len)
    }
}

#[derive(Debug, Clone)]
pub struct HeadlessSurfaceState {
    pub id: u64,
    pub title: String,
    pub width: u32,
    pub height: u32,
    pub scale_factor: f32,
    pub cursor: CursorIcon,
    pub rgba: Vec<u8>,
    pub events: VecDeque<InputEvent>,
}

/// Zero-dependency pure-Rust headless RGBA8888 surface backend with strict anti-OOM caps (`SOLID-010`).
///
/// Works identically in CI, servers, containers, WASI, and embedded applications.
pub struct HeadlessSurfaceBackend {
    next_id: AtomicU64,
    limits: SurfaceLimits,
    surfaces: Mutex<HashMap<u64, HeadlessSurfaceState>>,
    clipboard: Mutex<String>,
}

impl Default for HeadlessSurfaceBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl HeadlessSurfaceBackend {
    pub fn new() -> Self {
        Self::with_limits(SurfaceLimits::default())
    }

    pub fn with_limits(limits: SurfaceLimits) -> Self {
        Self {
            next_id: AtomicU64::new(1),
            limits,
            surfaces: Mutex::new(HashMap::new()),
            clipboard: Mutex::new(String::new()),
        }
    }

    pub fn limits(&self) -> SurfaceLimits {
        self.limits
    }

    pub fn snapshot(&self, window_id: u64) -> Option<HeadlessSurfaceState> {
        self.surfaces.lock().unwrap().get(&window_id).cloned()
    }
}

impl SurfaceBackend for HeadlessSurfaceBackend {
    fn is_headless(&self) -> bool {
        true
    }

    fn platform_name(&self) -> &'static str {
        "headless"
    }

    fn create_surface(&self, title: &str, width: u32, height: u32) -> Result<u64, String> {
        if title.len() > self.limits.max_title_bytes {
            return Err(format!(
                "surface title length {} exceeds max_title_bytes ({})",
                title.len(),
                self.limits.max_title_bytes
            ));
        }
        let w = width.max(1);
        let h = height.max(1);
        let byte_len = self.limits.validate_dimensions(w, h)?;

        let mut guard = self.surfaces.lock().unwrap();
        if guard.len() >= self.limits.max_surfaces {
            return Err(format!(
                "surface limit exceeded: {} >= max_surfaces ({})",
                guard.len(),
                self.limits.max_surfaces
            ));
        }
        let current_total: usize = guard.values().map(|s| s.rgba.len()).sum();
        let next_total = current_total
            .checked_add(byte_len)
            .ok_or_else(|| "total surface bytes overflow".to_string())?;
        if next_total > self.limits.max_total_bytes {
            return Err(format!(
                "cumulative surface memory {next_total} bytes exceeds max_total_bytes ({})",
                self.limits.max_total_bytes
            ));
        }

        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        guard.insert(
            id,
            HeadlessSurfaceState {
                id,
                title: title.to_string(),
                width: w,
                height: h,
                scale_factor: 1.0,
                cursor: CursorIcon::Default,
                rgba: vec![255; byte_len],
                events: VecDeque::new(),
            },
        );
        Ok(id)
    }

    fn destroy_surface(&self, window_id: u64) -> Result<(), String> {
        self.surfaces
            .lock()
            .unwrap()
            .remove(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?;
        Ok(())
    }

    fn surface_info(&self, window_id: u64) -> Result<SurfaceInfo, String> {
        let guard = self.surfaces.lock().unwrap();
        let s = guard
            .get(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?;
        Ok(SurfaceInfo {
            window_id: s.id,
            width: s.width,
            height: s.height,
            scale_factor: s.scale_factor,
            pixel_format: "rgba8888".to_string(),
        })
    }

    fn present_rgba(
        &self,
        window_id: u64,
        width: u32,
        height: u32,
        rgba: &[u8],
        dirty: Option<Rect>,
    ) -> Result<(), String> {
        let expected = self.limits.validate_dimensions(width, height)?;
        if rgba.len() > self.limits.max_bytes_per_surface {
            return Err(format!(
                "rgba buffer length {} exceeds max_bytes_per_surface ({})",
                rgba.len(),
                self.limits.max_bytes_per_surface
            ));
        }
        if rgba.len() < expected {
            return Err(format!(
                "rgba buffer too small: got {}, need {} ({}x{}x4)",
                rgba.len(),
                expected,
                width,
                height
            ));
        }

        let mut guard = self.surfaces.lock().unwrap();
        let existing_len = guard
            .get(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?
            .rgba
            .len();
        let other_total: usize = guard
            .values()
            .map(|s| s.rgba.len())
            .sum::<usize>()
            .saturating_sub(existing_len);
        let next_total = other_total
            .checked_add(expected)
            .ok_or_else(|| "total surface bytes overflow".to_string())?;
        if next_total > self.limits.max_total_bytes {
            return Err(format!(
                "cumulative surface memory {next_total} bytes exceeds max_total_bytes ({})",
                self.limits.max_total_bytes
            ));
        }

        let s = guard.get_mut(&window_id).unwrap();
        if s.width != width || s.height != height || dirty.is_none() {
            s.width = width;
            s.height = height;
            s.rgba.resize(expected, 0);
            s.rgba.copy_from_slice(&rgba[..expected]);
        } else if let Some(rect) = dirty {
            let x0 = rect.x.min(width);
            let y0 = rect.y.min(height);
            let x1 = rect.x.saturating_add(rect.width).min(width);
            let y1 = rect.y.saturating_add(rect.height).min(height);
            let row_stride = (width as usize) * 4;
            let copy_bytes = ((x1 - x0) as usize) * 4;
            for y in y0..y1 {
                let off = (y as usize) * row_stride + (x0 as usize) * 4;
                s.rgba[off..off + copy_bytes].copy_from_slice(&rgba[off..off + copy_bytes]);
            }
        }
        Ok(())
    }

    fn read_rgba(&self, window_id: u64) -> Result<Vec<u8>, String> {
        let guard = self.surfaces.lock().unwrap();
        let s = guard
            .get(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?;
        Ok(s.rgba.clone())
    }

    fn poll_input(&self, window_id: u64) -> Result<Option<InputEvent>, String> {
        let mut guard = self.surfaces.lock().unwrap();
        let s = guard
            .get_mut(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?;
        Ok(s.events.pop_front())
    }

    fn pump_events(&self) -> bool {
        !self.surfaces.lock().unwrap().is_empty()
    }

    fn set_title(&self, window_id: u64, title: &str) -> Result<(), String> {
        if title.len() > self.limits.max_title_bytes {
            return Err(format!(
                "surface title length {} exceeds max_title_bytes ({})",
                title.len(),
                self.limits.max_title_bytes
            ));
        }
        let mut guard = self.surfaces.lock().unwrap();
        let s = guard
            .get_mut(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?;
        s.title = title.to_string();
        Ok(())
    }

    fn set_cursor(&self, window_id: u64, cursor: CursorIcon) -> Result<(), String> {
        let mut guard = self.surfaces.lock().unwrap();
        let s = guard
            .get_mut(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?;
        s.cursor = cursor;
        Ok(())
    }

    fn get_clipboard(&self) -> Result<String, String> {
        Ok(self.clipboard.lock().unwrap().clone())
    }

    fn set_clipboard(&self, text: &str) -> Result<(), String> {
        if text.len() > self.limits.max_clipboard_bytes {
            return Err(format!(
                "clipboard text length {} exceeds max_clipboard_bytes ({})",
                text.len(),
                self.limits.max_clipboard_bytes
            ));
        }
        *self.clipboard.lock().unwrap() = text.to_string();
        Ok(())
    }

    fn inject_input(&self, event: InputEvent) -> Result<(), String> {
        let mut guard = self.surfaces.lock().unwrap();
        let existing_len = guard
            .get(&event.window_id)
            .ok_or_else(|| format!("surface {} not found", event.window_id))?
            .rgba
            .len();

        let resize_bytes = if event.kind == InputKind::Resize && event.width > 0 && event.height > 0
        {
            let new_bytes = self.limits.validate_dimensions(event.width, event.height)?;
            let other_total: usize = guard
                .values()
                .map(|s| s.rgba.len())
                .sum::<usize>()
                .saturating_sub(existing_len);
            let next_total = other_total
                .checked_add(new_bytes)
                .ok_or_else(|| "total surface bytes overflow".to_string())?;
            if next_total > self.limits.max_total_bytes {
                return Err(format!(
                    "resize total surface memory {next_total} bytes exceeds max_total_bytes ({})",
                    self.limits.max_total_bytes
                ));
            }
            Some(new_bytes)
        } else {
            None
        };

        let s = guard.get_mut(&event.window_id).unwrap();
        if let Some(new_bytes) = resize_bytes {
            s.width = event.width;
            s.height = event.height;
            if event.scale_factor > 0.0 {
                s.scale_factor = event.scale_factor;
            }
            s.rgba.resize(new_bytes, 255);
        }
        if s.events.len() >= self.limits.max_queued_events {
            s.events.pop_front();
        }
        s.events.push_back(event);
        Ok(())
    }
}

/// Creates the best available surface backend for the current OS:
/// - `headless = true` → [`HeadlessSurfaceBackend`]
/// - `headless = false` with `native-os` feature:
///   - macOS → Direct Cocoa/AppKit + CoreGraphics backend
///   - Windows → Direct Win32 User32/GDI32 backend
///   - Linux → Direct Wayland `wl_shm` client (falls back cleanly to headless if no compositor)
pub fn create_surface_backend(headless: bool) -> Arc<dyn SurfaceBackend> {
    if headless {
        return Arc::new(HeadlessSurfaceBackend::new());
    }

    #[cfg(all(feature = "native-os", target_os = "macos"))]
    {
        if let Ok(b) = crate::native_macos::MacOsSurfaceBackend::new() {
            return Arc::new(b);
        }
    }

    #[cfg(all(feature = "native-os", target_os = "windows"))]
    {
        if let Ok(b) = crate::native_win32::Win32SurfaceBackend::new() {
            return Arc::new(b);
        }
    }

    #[cfg(all(feature = "native-os", target_os = "linux"))]
    {
        if let Ok(b) = crate::native_linux::LinuxWaylandSurfaceBackend::new() {
            return Arc::new(b);
        }
    }

    Arc::new(HeadlessSurfaceBackend::new())
}
