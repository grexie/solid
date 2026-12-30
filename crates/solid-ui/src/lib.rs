//! Optional declarative UI layer (`solid:ui/widgets@0.1.0`) for Solid.
//!
//! Supports:
//! - **CLI / Headless mode**: `is_available() == false`, `platform() == TargetPlatform::Cli`
//! - **Desktop native backends**: AppKit/Cocoa, Win32, GTK4/Qt via `UiBackend` + main-thread broker
//! - **Mobile native backends**: UIKit/SwiftUI & Android Views/Compose via `MobileBridgeBackend`
//! - **DOM-based portable UIs**: `DomBackend` rendering semantic HTML5 + Apple-inspired CSS,
//!   live JSON DOM patches (`DomPatch`) for WebSocket/WebView clients, and inbound DOM event dispatch!

pub mod surface;

#[cfg(all(feature = "native-os", target_os = "macos"))]
pub mod native_macos;
#[cfg(all(feature = "native-os", target_os = "windows"))]
pub mod native_win32;
#[cfg(all(feature = "native-os", target_os = "linux"))]
pub mod native_linux;

#[cfg(feature = "native-plugin")]
pub mod native_plugin;

pub use surface::{
    create_surface_backend, modifiers, CursorIcon, HeadlessSurfaceBackend, HeadlessSurfaceState,
    InputEvent, InputKind, MouseButton, NativeChromeEvent, NativeChromeState, Rect, SurfaceBackend,
    SurfaceInfo, SurfaceLimits, DEFAULT_MAX_CLIPBOARD_BYTES, DEFAULT_MAX_QUEUED_INPUT_EVENTS,
    DEFAULT_MAX_SURFACES, DEFAULT_MAX_SURFACE_BYTES, DEFAULT_MAX_SURFACE_DIM,
    DEFAULT_MAX_TITLE_BYTES, DEFAULT_MAX_TOTAL_SURFACE_BYTES,
};

#[cfg(feature = "wasmtime-host")]
mod host {
    use crate::surface::{
        create_surface_backend, CursorIcon, InputEvent, Rect, SurfaceBackend, SurfaceInfo,
        SurfaceLimits,
    };
    use serde::{Deserialize, Serialize};
    use solid_core::{consume_host_fuel, HostExtension, WorkerState};
    use std::collections::{HashMap, HashSet, VecDeque};
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::sync::{Arc, Mutex};
    use tokio::sync::{broadcast, mpsc, oneshot};
    use wasmtime::component::{ComponentType, Lift, Linker, Lower};

/// Target UI platform matching `solid:ui/widgets.target-platform`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ComponentType, Lift, Lower)]
#[component(enum)]
pub enum TargetPlatform {
    #[component(name = "cli")]
    Cli,
    #[component(name = "desktop")]
    Desktop,
    #[component(name = "mobile")]
    Mobile,
    #[component(name = "dom")]
    Dom,
}

/// Declarative widget kind matching `solid:ui/widgets.widget-kind`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ComponentType, Lift, Lower)]
#[component(enum)]
pub enum WidgetKind {
    #[component(name = "vstack")]
    Vstack,
    #[component(name = "hstack")]
    Hstack,
    #[component(name = "label")]
    Label,
    #[component(name = "button")]
    Button,
    #[component(name = "text-input")]
    TextInput,
    #[component(name = "list-view")]
    ListView,
    #[component(name = "image")]
    Image,
    #[component(name = "progress")]
    Progress,
}

/// Key/value property matching `solid:ui/widgets.prop`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ComponentType, Lift, Lower)]
#[component(record)]
pub struct Prop {
    pub key: String,
    pub value: String,
}

/// Declarative widget node matching `solid:ui/widgets.widget-node`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ComponentType, Lift, Lower)]
#[component(record)]
pub struct WidgetNode {
    pub id: String,
    pub kind: WidgetKind,
    pub props: Vec<Prop>,
    pub children: Vec<String>,
}

/// Typed UI event kind matching `solid:ui/widgets.event-kind`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, ComponentType, Lift, Lower)]
#[component(enum)]
pub enum EventKind {
    #[component(name = "click")]
    Click,
    #[component(name = "change")]
    Change,
    #[component(name = "close")]
    Close,
}

/// Typed UI event matching `solid:ui/widgets.ui-event`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ComponentType, Lift, Lower)]
#[component(record)]
pub struct UiEvent {
    #[component(name = "window-id")]
    pub window_id: u64,
    #[component(name = "widget-id")]
    pub widget_id: String,
    pub kind: EventKind,
    pub value: Option<String>,
}

/// Structured DOM patch emitted by `DomBackend` for live browser/WebView synchronization.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum DomPatch {
    CreateWindow {
        window_id: u64,
        title: String,
        width: u32,
        height: u32,
    },
    CloseWindow {
        window_id: u64,
    },
    SetTree {
        window_id: u64,
        root_id: String,
        nodes: Vec<WidgetNode>,
        html: String,
    },
    UpdateProps {
        window_id: u64,
        widget_id: String,
        props: Vec<Prop>,
    },
}

/// Commands routed across the bounded main-thread UI broker channel so metered or trapped
/// workers never freeze the OS UI loop.
pub enum UiCommand {
    CreateWindow {
        title: String,
        width: u32,
        height: u32,
        reply: oneshot::Sender<Result<u64, String>>,
    },
    CloseWindow {
        window_id: u64,
        reply: oneshot::Sender<Result<(), String>>,
    },
    SetTree {
        window_id: u64,
        root_id: String,
        nodes: Vec<WidgetNode>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    UpdateProps {
        window_id: u64,
        widget_id: String,
        props: Vec<Prop>,
        reply: oneshot::Sender<Result<(), String>>,
    },
    PollEvent {
        window_id: u64,
        reply: oneshot::Sender<Result<Option<UiEvent>, String>>,
    },
    RenderDom {
        window_id: u64,
        reply: oneshot::Sender<Result<String, String>>,
    },
}

/// Pluggable host UI backend trait implemented by Desktop (AppKit/Win32/GTK4),
/// Mobile (iOS/Android), DOM (Browser/WebView), or Headless Mock backends.
pub trait UiBackend: Send + Sync + 'static {
    fn is_available(&self) -> bool {
        true
    }

    fn platform(&self) -> TargetPlatform;

    fn create_window(&self, title: String, width: u32, height: u32) -> Result<u64, String>;

    fn close_window(&self, window_id: u64) -> Result<(), String>;

    fn set_tree(
        &self,
        window_id: u64,
        root_id: String,
        nodes: Vec<WidgetNode>,
    ) -> Result<(), String>;

    fn update_props(
        &self,
        window_id: u64,
        widget_id: String,
        props: Vec<Prop>,
    ) -> Result<(), String>;

    fn poll_event(&self, window_id: u64) -> Result<Option<UiEvent>, String>;

    /// Renders a portable HTML/DOM representation of the window's declarative tree.
    fn render_dom(&self, _window_id: u64) -> Result<String, String> {
        Err("render-dom is not supported by this backend".to_string())
    }
}

/// Disabled CLI-mode backend (`is_available() == false`).
#[derive(Debug, Default)]
pub struct CliUnavailableBackend;

impl UiBackend for CliUnavailableBackend {
    fn is_available(&self) -> bool {
        false
    }

    fn platform(&self) -> TargetPlatform {
        TargetPlatform::Cli
    }

    fn create_window(&self, _title: String, _width: u32, _height: u32) -> Result<u64, String> {
        Err("UI backend is not available in CLI mode".to_string())
    }

    fn close_window(&self, _window_id: u64) -> Result<(), String> {
        Err("UI backend is not available in CLI mode".to_string())
    }

    fn set_tree(
        &self,
        _window_id: u64,
        _root_id: String,
        _nodes: Vec<WidgetNode>,
    ) -> Result<(), String> {
        Err("UI backend is not available in CLI mode".to_string())
    }

    fn update_props(
        &self,
        _window_id: u64,
        _widget_id: String,
        _props: Vec<Prop>,
    ) -> Result<(), String> {
        Err("UI backend is not available in CLI mode".to_string())
    }

    fn poll_event(&self, _window_id: u64) -> Result<Option<UiEvent>, String> {
        Err("UI backend is not available in CLI mode".to_string())
    }
}

#[derive(Debug, Clone)]
pub struct WindowState {
    pub id: u64,
    pub title: String,
    pub width: u32,
    pub height: u32,
    pub root_id: Option<String>,
    pub nodes: HashMap<String, WidgetNode>,
    pub events: VecDeque<UiEvent>,
}

/// Resource caps enforced by `DomBackend` (`SOLID-010`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct DomLimits {
    pub max_windows: usize,
    pub max_nodes_per_window: usize,
    pub max_props_per_node: usize,
    pub max_title_bytes: usize,
    pub max_events_per_window: usize,
    pub max_dimension: u32,
}

impl Default for DomLimits {
    fn default() -> Self {
        Self {
            max_windows: 16,
            max_nodes_per_window: 4_096,
            max_props_per_node: 64,
            max_title_bytes: 1_024,
            max_events_per_window: 1_024,
            max_dimension: 8_192,
        }
    }
}

/// Portable DOM-based UI backend (`TargetPlatform::Dom`).
///
/// Renders declarative `solid:ui` widget trees into semantic, responsive HTML5 + CSS,
/// broadcasts `DomPatch` updates for live browser/WebView sync, and queues inbound DOM events.
pub struct DomBackend {
    platform: TargetPlatform,
    limits: DomLimits,
    next_id: AtomicU64,
    windows: Mutex<HashMap<u64, WindowState>>,
    patches_tx: broadcast::Sender<DomPatch>,
}

impl Default for DomBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl DomBackend {
    pub fn new() -> Self {
        Self::with_platform(TargetPlatform::Dom)
    }

    /// Creates a DOM-capable backend reporting a custom target platform
    /// (useful for hybrid Desktop/Mobile WebView hosts).
    pub fn with_platform(platform: TargetPlatform) -> Self {
        Self::with_platform_and_limits(platform, DomLimits::default())
    }

    pub fn with_platform_and_limits(platform: TargetPlatform, limits: DomLimits) -> Self {
        let (patches_tx, _) = broadcast::channel(256);
        Self {
            platform,
            limits,
            next_id: AtomicU64::new(1),
            windows: Mutex::new(HashMap::new()),
            patches_tx,
        }
    }

    pub fn subscribe_patches(&self) -> broadcast::Receiver<DomPatch> {
        self.patches_tx.subscribe()
    }

    /// Pushes an inbound DOM event (from browser JS, WebSocket, or WebView bridge) into a window's queue.
    pub fn push_event(&self, event: UiEvent) -> Result<(), String> {
        let mut wins = self.windows.lock().unwrap();
        let win = wins
            .get_mut(&event.window_id)
            .ok_or_else(|| format!("window {} not found", event.window_id))?;
        if win.events.len() >= self.limits.max_events_per_window {
            win.events.pop_front();
        }
        win.events.push_back(event);
        Ok(())
    }

    pub fn window_snapshot(&self, window_id: u64) -> Option<WindowState> {
        self.windows.lock().unwrap().get(&window_id).cloned()
    }

    /// Renders a standalone HTML5 document wrapping the rendered widget tree with portable CSS.
    pub fn render_document(&self, window_id: u64) -> Result<String, String> {
        let (title, body) = {
            let wins = self.windows.lock().unwrap();
            let win = wins
                .get(&window_id)
                .ok_or_else(|| format!("window {window_id} not found"))?;
            let html = render_window_tree_html(win);
            (win.title.clone(), html)
        };
        Ok(format!(
            r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{}</title>
<style>
:root {{ font-family: -apple-system, BlinkMacSystemFont, "SF Pro Display", "Segoe UI", Roboto, sans-serif; color-scheme: light dark; }}
body {{ margin: 0; padding: 24px; background: #f5f5f7; color: #1d1d1f; }}
.solid-vstack {{ display: flex; flex-direction: column; gap: 12px; }}
.solid-hstack {{ display: flex; flex-direction: row; gap: 12px; align-items: center; flex-wrap: wrap; }}
.solid-label {{ font-size: 15px; line-height: 1.5; }}
.solid-button {{ padding: 10px 18px; border-radius: 980px; border: none; background: #0071e3; color: #fff; font-weight: 500; cursor: pointer; }}
.solid-input {{ padding: 10px 14px; border-radius: 10px; border: 1px solid #d2d2d7; background: #fff; font-size: 14px; }}
.solid-list {{ list-style: none; margin: 0; padding: 0; display: flex; flex-direction: column; gap: 8px; }}
.solid-progress {{ width: 100%; height: 8px; border-radius: 999px; }}
</style>
</head>
<body>
<main data-solid-window="{window_id}">
{body}
</main>
</body>
</html>"#,
            escape_html(&title)
        ))
    }
}

impl UiBackend for DomBackend {
    fn platform(&self) -> TargetPlatform {
        self.platform
    }

    fn create_window(&self, title: String, width: u32, height: u32) -> Result<u64, String> {
        if title.len() > self.limits.max_title_bytes {
            return Err(format!(
                "window title length {} exceeds limit ({})",
                title.len(),
                self.limits.max_title_bytes
            ));
        }
        if width > self.limits.max_dimension || height > self.limits.max_dimension {
            return Err(format!(
                "window dimensions {width}x{height} exceed limit {}",
                self.limits.max_dimension
            ));
        }
        let mut wins = self.windows.lock().unwrap();
        if wins.len() >= self.limits.max_windows {
            return Err(format!(
                "window count limit ({}) exceeded",
                self.limits.max_windows
            ));
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        wins.insert(
            id,
            WindowState {
                id,
                title: title.clone(),
                width,
                height,
                root_id: None,
                nodes: HashMap::new(),
                events: VecDeque::new(),
            },
        );
        drop(wins);
        let _ = self.patches_tx.send(DomPatch::CreateWindow {
            window_id: id,
            title,
            width,
            height,
        });
        Ok(id)
    }

    fn close_window(&self, window_id: u64) -> Result<(), String> {
        self.windows
            .lock()
            .unwrap()
            .remove(&window_id)
            .ok_or_else(|| format!("window {window_id} not found"))?;
        let _ = self.patches_tx.send(DomPatch::CloseWindow { window_id });
        Ok(())
    }

    fn set_tree(
        &self,
        window_id: u64,
        root_id: String,
        nodes: Vec<WidgetNode>,
    ) -> Result<(), String> {
        if nodes.len() > self.limits.max_nodes_per_window {
            return Err(format!(
                "widget tree node count {} exceeds limit ({})",
                nodes.len(),
                self.limits.max_nodes_per_window
            ));
        }
        for n in &nodes {
            if n.props.len() > self.limits.max_props_per_node {
                return Err(format!(
                    "widget '{}' prop count {} exceeds limit ({})",
                    n.id,
                    n.props.len(),
                    self.limits.max_props_per_node
                ));
            }
        }
        let html = {
            let mut wins = self.windows.lock().unwrap();
            let win = wins
                .get_mut(&window_id)
                .ok_or_else(|| format!("window {window_id} not found"))?;
            win.root_id = Some(root_id.clone());
            win.nodes.clear();
            for n in &nodes {
                win.nodes.insert(n.id.clone(), n.clone());
            }
            render_window_tree_html(win)
        };
        let _ = self.patches_tx.send(DomPatch::SetTree {
            window_id,
            root_id,
            nodes,
            html,
        });
        Ok(())
    }

    fn update_props(
        &self,
        window_id: u64,
        widget_id: String,
        props: Vec<Prop>,
    ) -> Result<(), String> {
        if props.len() > self.limits.max_props_per_node {
            return Err(format!(
                "prop update count {} exceeds limit ({})",
                props.len(),
                self.limits.max_props_per_node
            ));
        }
        {
            let mut wins = self.windows.lock().unwrap();
            let win = wins
                .get_mut(&window_id)
                .ok_or_else(|| format!("window {window_id} not found"))?;
            let node = win
                .nodes
                .get_mut(&widget_id)
                .ok_or_else(|| format!("widget '{widget_id}' not found in window {window_id}"))?;
            for p in &props {
                if let Some(existing) = node.props.iter_mut().find(|ep| ep.key == p.key) {
                    existing.value = p.value.clone();
                } else {
                    if node.props.len() >= self.limits.max_props_per_node {
                        return Err(format!(
                            "widget '{}' prop limit ({}) exceeded",
                            widget_id, self.limits.max_props_per_node
                        ));
                    }
                    node.props.push(p.clone());
                }
            }
        }
        let _ = self.patches_tx.send(DomPatch::UpdateProps {
            window_id,
            widget_id,
            props,
        });
        Ok(())
    }

    fn poll_event(&self, window_id: u64) -> Result<Option<UiEvent>, String> {
        let mut wins = self.windows.lock().unwrap();
        let win = wins
            .get_mut(&window_id)
            .ok_or_else(|| format!("window {window_id} not found"))?;
        Ok(win.events.pop_front())
    }

    fn render_dom(&self, window_id: u64) -> Result<String, String> {
        let wins = self.windows.lock().unwrap();
        let win = wins
            .get(&window_id)
            .ok_or_else(|| format!("window {window_id} not found"))?;
        Ok(render_window_tree_html(win))
    }
}

/// Headless mock UI backend for CI tests (supports Desktop, Mobile, or DOM platform simulation).
pub struct HeadlessMockBackend {
    inner: DomBackend,
}

impl Default for HeadlessMockBackend {
    fn default() -> Self {
        Self::new(TargetPlatform::Desktop)
    }
}

impl HeadlessMockBackend {
    pub fn new(platform: TargetPlatform) -> Self {
        Self {
            inner: DomBackend::with_platform(platform),
        }
    }

    pub fn push_event(&self, event: UiEvent) -> Result<(), String> {
        self.inner.push_event(event)
    }

    pub fn window_snapshot(&self, window_id: u64) -> Option<WindowState> {
        self.inner.window_snapshot(window_id)
    }
}

impl UiBackend for HeadlessMockBackend {
    fn platform(&self) -> TargetPlatform {
        self.inner.platform()
    }

    fn create_window(&self, title: String, width: u32, height: u32) -> Result<u64, String> {
        self.inner.create_window(title, width, height)
    }

    fn close_window(&self, window_id: u64) -> Result<(), String> {
        self.inner.close_window(window_id)
    }

    fn set_tree(
        &self,
        window_id: u64,
        root_id: String,
        nodes: Vec<WidgetNode>,
    ) -> Result<(), String> {
        self.inner.set_tree(window_id, root_id, nodes)
    }

    fn update_props(
        &self,
        window_id: u64,
        widget_id: String,
        props: Vec<Prop>,
    ) -> Result<(), String> {
        self.inner.update_props(window_id, widget_id, props)
    }

    fn poll_event(&self, window_id: u64) -> Result<Option<UiEvent>, String> {
        self.inner.poll_event(window_id)
    }

    fn render_dom(&self, window_id: u64) -> Result<String, String> {
        self.inner.render_dom(window_id)
    }
}

/// Bounded command/event channel broker decoupling Wasm workers from the OS main thread UI loop.
#[derive(Clone)]
pub struct UiBroker {
    available: bool,
    platform: TargetPlatform,
    cmd_tx: Option<mpsc::Sender<UiCommand>>,
    direct_backend: Option<Arc<dyn UiBackend>>,
}

impl UiBroker {
    /// CLI mode broker (`is_available() == false`).
    pub fn cli_unavailable() -> Self {
        Self {
            available: false,
            platform: TargetPlatform::Cli,
            cmd_tx: None,
            direct_backend: Some(Arc::new(CliUnavailableBackend)),
        }
    }

    /// Direct thread-safe backend broker (ideal for `DomBackend`, `HeadlessMockBackend`, or server-side DOM).
    pub fn direct(backend: Arc<dyn UiBackend>) -> Self {
        Self {
            available: backend.is_available(),
            platform: backend.platform(),
            cmd_tx: None,
            direct_backend: Some(backend),
        }
    }

    /// Creates a bounded channel broker + main-thread runner for native OS GUI event loops
    /// (Desktop AppKit/Win32/GTK4 or Mobile UIKit/Android main thread).
    pub fn channel_pair(
        platform: TargetPlatform,
        capacity: usize,
    ) -> (Self, mpsc::Receiver<UiCommand>) {
        let (tx, rx) = mpsc::channel(capacity.max(1));
        let broker = Self {
            available: platform != TargetPlatform::Cli,
            platform,
            cmd_tx: Some(tx),
            direct_backend: None,
        };
        (broker, rx)
    }

    /// Processes commands from a `UiBroker` receiver on the OS main thread against `backend`.
    pub fn run_main_thread_loop(
        backend: Arc<dyn UiBackend>,
        mut rx: mpsc::Receiver<UiCommand>,
    ) {
        while let Some(cmd) = rx.blocking_recv() {
            dispatch_command(backend.as_ref(), cmd);
        }
    }

    pub fn is_available(&self) -> bool {
        self.available
    }

    pub fn platform(&self) -> TargetPlatform {
        self.platform
    }

    async fn send_cmd<T>(
        &self,
        build: impl FnOnce(oneshot::Sender<Result<T, String>>) -> UiCommand,
    ) -> Result<T, String> {
        let Some(tx) = &self.cmd_tx else {
            return Err("UI command channel unavailable".to_string());
        };
        let (reply_tx, reply_rx) = oneshot::channel();
        tx.send(build(reply_tx))
            .await
            .map_err(|_| "UI main-thread loop closed".to_string())?;
        reply_rx
            .await
            .map_err(|_| "UI backend dropped reply".to_string())?
    }

    pub async fn create_window(
        &self,
        title: String,
        width: u32,
        height: u32,
    ) -> Result<u64, String> {
        if let Some(b) = &self.direct_backend {
            return b.create_window(title, width, height);
        }
        self.send_cmd(|reply| UiCommand::CreateWindow {
            title,
            width,
            height,
            reply,
        })
        .await
    }

    pub async fn close_window(&self, window_id: u64) -> Result<(), String> {
        if let Some(b) = &self.direct_backend {
            return b.close_window(window_id);
        }
        self.send_cmd(|reply| UiCommand::CloseWindow { window_id, reply })
            .await
    }

    pub(crate) fn close_window_sync(&self, window_id: u64) {
        if let Some(b) = &self.direct_backend {
            let _ = b.close_window(window_id);
        } else if let Some(tx) = &self.cmd_tx {
            let (reply, _) = oneshot::channel();
            let _ = tx.try_send(UiCommand::CloseWindow { window_id, reply });
        }
    }

    pub async fn set_tree(
        &self,
        window_id: u64,
        root_id: String,
        nodes: Vec<WidgetNode>,
    ) -> Result<(), String> {
        if let Some(b) = &self.direct_backend {
            return b.set_tree(window_id, root_id, nodes);
        }
        self.send_cmd(|reply| UiCommand::SetTree {
            window_id,
            root_id,
            nodes,
            reply,
        })
        .await
    }

    pub async fn update_props(
        &self,
        window_id: u64,
        widget_id: String,
        props: Vec<Prop>,
    ) -> Result<(), String> {
        if let Some(b) = &self.direct_backend {
            return b.update_props(window_id, widget_id, props);
        }
        self.send_cmd(|reply| UiCommand::UpdateProps {
            window_id,
            widget_id,
            props,
            reply,
        })
        .await
    }

    pub async fn poll_event(&self, window_id: u64) -> Result<Option<UiEvent>, String> {
        if let Some(b) = &self.direct_backend {
            return b.poll_event(window_id);
        }
        self.send_cmd(|reply| UiCommand::PollEvent { window_id, reply })
            .await
    }

    pub async fn render_dom(&self, window_id: u64) -> Result<String, String> {
        if let Some(b) = &self.direct_backend {
            return b.render_dom(window_id);
        }
        self.send_cmd(|reply| UiCommand::RenderDom { window_id, reply })
            .await
    }
}

pub fn dispatch_command(backend: &dyn UiBackend, cmd: UiCommand) {
    match cmd {
        UiCommand::CreateWindow {
            title,
            width,
            height,
            reply,
        } => {
            let _ = reply.send(backend.create_window(title, width, height));
        }
        UiCommand::CloseWindow { window_id, reply } => {
            let _ = reply.send(backend.close_window(window_id));
        }
        UiCommand::SetTree {
            window_id,
            root_id,
            nodes,
            reply,
        } => {
            let _ = reply.send(backend.set_tree(window_id, root_id, nodes));
        }
        UiCommand::UpdateProps {
            window_id,
            widget_id,
            props,
            reply,
        } => {
            let _ = reply.send(backend.update_props(window_id, widget_id, props));
        }
        UiCommand::PollEvent { window_id, reply } => {
            let _ = reply.send(backend.poll_event(window_id));
        }
        UiCommand::RenderDom { window_id, reply } => {
            let _ = reply.send(backend.render_dom(window_id));
        }
    }
}

/// Fuel cost schedule for `solid:ui/widgets` and `solid:ui/surface` hostcalls (`SOLID-010`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UiFuelCosts {
    pub create_window: u64,
    pub set_tree_base: u64,
    pub set_tree_per_node: u64,
    pub update_props: u64,
    pub render_dom: u64,
    pub poll_event: u64,
    pub create_surface_base: u64,
    pub surface_per_kib: u64,
    pub surface_op: u64,
}

impl Default for UiFuelCosts {
    fn default() -> Self {
        Self {
            create_window: 5_000,
            set_tree_base: 2_000,
            set_tree_per_node: 50,
            update_props: 1_000,
            render_dom: 2_000,
            poll_event: 200,
            create_surface_base: 10_000,
            surface_per_kib: 50,
            surface_op: 500,
        }
    }
}

/// Per-worker UI resource tracker stored inside `WorkerState`.
/// Enforces per-worker surface & window ownership, byte/count caps, and automatic cleanup on worker drop.
struct WorkerUiState {
    broker: UiBroker,
    surface_backend: Arc<dyn SurfaceBackend>,
    /// surface_id -> allocated RGBA byte length
    surfaces: HashMap<u64, usize>,
    windows: HashSet<u64>,
}

impl WorkerUiState {
    fn new(broker: UiBroker, surface_backend: Arc<dyn SurfaceBackend>) -> Self {
        Self {
            broker,
            surface_backend,
            surfaces: HashMap::new(),
            windows: HashSet::new(),
        }
    }

    fn total_surface_bytes(&self) -> usize {
        self.surfaces.values().copied().sum()
    }
}

impl Drop for WorkerUiState {
    fn drop(&mut self) {
        for surface_id in self.surfaces.keys().copied() {
            let _ = self.surface_backend.destroy_surface(surface_id);
        }
        for window_id in self.windows.iter().copied() {
            self.broker.close_window_sync(window_id);
        }
    }
}

/// `HostExtension` wiring `solid:ui/widgets@0.1.0` and `solid:ui/surface@0.1.0` into a Solid `Linker<WorkerState>`.
#[derive(Clone)]
pub struct UiExtension {
    pub broker: UiBroker,
    pub surface: Arc<dyn SurfaceBackend>,
    pub surface_limits: SurfaceLimits,
    pub allow_surface: bool,
    /// Explicit host capability controlling guest access to `get-clipboard` / `set-clipboard` (`SOLID-016`).
    pub allow_clipboard: bool,
    pub fuel_costs: UiFuelCosts,
}

impl UiExtension {
    pub fn new(broker: UiBroker) -> Self {
        let headless = !broker.is_available() || broker.platform() != TargetPlatform::Desktop;
        let allow_surface = broker.is_available();
        Self {
            broker,
            surface: create_surface_backend(headless),
            surface_limits: SurfaceLimits::default(),
            allow_surface,
            allow_clipboard: false,
            fuel_costs: UiFuelCosts::default(),
        }
    }

    pub fn with_surface(mut self, surface: Arc<dyn SurfaceBackend>) -> Self {
        self.surface = surface;
        self
    }

    pub fn with_surface_limits(mut self, limits: SurfaceLimits) -> Self {
        self.surface_limits = limits;
        self
    }

    pub fn with_surface_enabled(mut self, enabled: bool) -> Self {
        self.allow_surface = enabled;
        self
    }

    /// Explicitly grants or denies guest access to the host clipboard (`SOLID-016`).
    pub fn with_clipboard_enabled(mut self, enabled: bool) -> Self {
        self.allow_clipboard = enabled;
        self
    }

    pub fn with_fuel_costs(mut self, costs: UiFuelCosts) -> Self {
        self.fuel_costs = costs;
        self
    }

    pub fn cli_mode() -> Self {
        Self::new(UiBroker::cli_unavailable())
    }
}

fn ensure_worker_ui_state<'a>(
    state: &'a mut WorkerState,
    broker: &UiBroker,
    surface: &Arc<dyn SurfaceBackend>,
) -> &'a mut WorkerUiState {
    if state.get_extension::<WorkerUiState>().is_none() {
        state.insert_extension(WorkerUiState::new(broker.clone(), surface.clone()));
    }
    state.get_extension_mut::<WorkerUiState>().unwrap()
}

impl HostExtension for UiExtension {
    fn add_to_linker(&self, linker: &mut Linker<WorkerState>) -> anyhow::Result<()> {
        let mut inst = linker.instance("solid:ui/widgets@0.1.0")?;
        let costs = self.fuel_costs;

        let broker = self.broker.clone();
        inst.func_wrap("is-available", move |_store, ()| -> wasmtime::Result<(bool,)> {
            Ok((broker.is_available(),))
        })?;

        let broker = self.broker.clone();
        inst.func_wrap(
            "platform",
            move |_store, ()| -> wasmtime::Result<(TargetPlatform,)> {
                Ok((broker.platform(),))
            },
        )?;

        let broker = self.broker.clone();
        let surface_ref = self.surface.clone();
        inst.func_wrap_async(
            "create-window",
            move |mut store, (title, width, height): (String, u32, u32)| {
                let broker = broker.clone();
                let surface_ref = surface_ref.clone();
                Box::new(async move {
                    consume_host_fuel(&mut store, costs.create_window)?;
                    let res = broker.create_window(title, width, height).await;
                    if let Ok(win_id) = res {
                        ensure_worker_ui_state(store.data_mut(), &broker, &surface_ref)
                            .windows
                            .insert(win_id);
                    }
                    Ok((res,))
                })
            },
        )?;

        let broker = self.broker.clone();
        let surface_ref = self.surface.clone();
        inst.func_wrap_async("close-window", move |mut store, (window_id,): (u64,)| {
            let broker = broker.clone();
            let surface_ref = surface_ref.clone();
            Box::new(async move {
                consume_host_fuel(&mut store, costs.poll_event)?;
                let owns = ensure_worker_ui_state(store.data_mut(), &broker, &surface_ref)
                    .windows
                    .remove(&window_id);
                if !owns {
                    return Ok((Err(format!(
                        "unknown or unauthorized window handle {window_id}"
                    )),));
                }
                Ok((broker.close_window(window_id).await,))
            })
        })?;

        let broker = self.broker.clone();
        inst.func_wrap_async(
            "set-tree",
            move |mut store, (window_id, root_id, nodes): (u64, String, Vec<WidgetNode>)| {
                let broker = broker.clone();
                Box::new(async move {
                    let fuel = costs
                        .set_tree_base
                        .saturating_add((nodes.len() as u64).saturating_mul(costs.set_tree_per_node));
                    consume_host_fuel(&mut store, fuel)?;
                    let owns = store
                        .data()
                        .get_extension::<WorkerUiState>()
                        .map(|u| u.windows.contains(&window_id))
                        .unwrap_or(false);
                    if !owns {
                        return Ok((Err(format!(
                            "unknown or unauthorized window handle {window_id}"
                        )),));
                    }
                    Ok((broker.set_tree(window_id, root_id, nodes).await,))
                })
            },
        )?;

        let broker = self.broker.clone();
        inst.func_wrap_async(
            "update-props",
            move |mut store, (window_id, widget_id, props): (u64, String, Vec<Prop>)| {
                let broker = broker.clone();
                Box::new(async move {
                    let fuel = costs
                        .update_props
                        .saturating_add((props.len() as u64).saturating_mul(50));
                    consume_host_fuel(&mut store, fuel)?;
                    let owns = store
                        .data()
                        .get_extension::<WorkerUiState>()
                        .map(|u| u.windows.contains(&window_id))
                        .unwrap_or(false);
                    if !owns {
                        return Ok((Err(format!(
                            "unknown or unauthorized window handle {window_id}"
                        )),));
                    }
                    Ok((broker.update_props(window_id, widget_id, props).await,))
                })
            },
        )?;

        let broker = self.broker.clone();
        inst.func_wrap_async("poll-event", move |mut store, (window_id,): (u64,)| {
            let broker = broker.clone();
            Box::new(async move {
                consume_host_fuel(&mut store, costs.poll_event)?;
                let owns = store
                    .data()
                    .get_extension::<WorkerUiState>()
                    .map(|u| u.windows.contains(&window_id))
                    .unwrap_or(false);
                if !owns {
                    return Ok((Err(format!(
                        "unknown or unauthorized window handle {window_id}"
                    )),));
                }
                Ok((broker.poll_event(window_id).await,))
            })
        })?;

        let broker = self.broker.clone();
        inst.func_wrap_async("render-dom", move |mut store, (window_id,): (u64,)| {
            let broker = broker.clone();
            Box::new(async move {
                consume_host_fuel(&mut store, costs.render_dom)?;
                let owns = store
                    .data()
                    .get_extension::<WorkerUiState>()
                    .map(|u| u.windows.contains(&window_id))
                    .unwrap_or(false);
                if !owns {
                    return Ok((Err(format!(
                        "unknown or unauthorized window handle {window_id}"
                    )),));
                }
                Ok((broker.render_dom(window_id).await,))
            })
        })?;

        drop(inst);

        // Wire `solid:ui/surface@0.1.0` with strict dimension/byte/count/ownership caps + fuel metering (`SOLID-010`).
        let mut sinst = linker.instance("solid:ui/surface@0.1.0")?;
        let limits = self.surface_limits;
        let allow_surface = self.allow_surface;
        let allow_clipboard = self.allow_clipboard;

        let surface = self.surface.clone();
        let broker_ref = self.broker.clone();
        sinst.func_wrap(
            "create-surface",
            move |mut store, (title, width, height, _headless): (String, u32, u32, bool)| -> wasmtime::Result<(Result<u64, String>,)> {
                consume_host_fuel(&mut store, costs.create_surface_base)?;
                if !allow_surface {
                    return Ok((Err("solid:ui/surface is disabled by host configuration".to_string()),));
                }
                if title.len() > limits.max_title_bytes {
                    return Ok((Err(format!(
                        "surface title length {} exceeds limit ({})",
                        title.len(),
                        limits.max_title_bytes
                    )),));
                }
                let w = width.max(1);
                let h = height.max(1);
                let byte_len = match limits.validate_dimensions(w, h) {
                    Ok(n) => n,
                    Err(e) => return Ok((Err(e),)),
                };
                // Charge proportional fuel BEFORE host allocates the RGBA framebuffer.
                let kib = (byte_len as u64).div_ceil(1024).max(1);
                consume_host_fuel(&mut store, kib.saturating_mul(costs.surface_per_kib))?;

                {
                    let ui = ensure_worker_ui_state(store.data_mut(), &broker_ref, &surface);
                    if ui.surfaces.len() >= limits.max_surfaces {
                        return Ok((Err(format!(
                            "worker surface limit ({}) exceeded",
                            limits.max_surfaces
                        )),));
                    }
                    let next_total = ui.total_surface_bytes().saturating_add(byte_len);
                    if next_total > limits.max_total_bytes {
                        return Ok((Err(format!(
                            "worker total surface bytes ({next_total}) exceeds limit ({})",
                            limits.max_total_bytes
                        )),));
                    }
                }

                match surface.create_surface(&title, w, h) {
                    Ok(id) => {
                        ensure_worker_ui_state(store.data_mut(), &broker_ref, &surface)
                            .surfaces
                            .insert(id, byte_len);
                        Ok((Ok(id),))
                    }
                    Err(e) => Ok((Err(e),)),
                }
            },
        )?;

        let surface = self.surface.clone();
        sinst.func_wrap(
            "destroy-surface",
            move |mut store, (window_id,): (u64,)| -> wasmtime::Result<(Result<(), String>,)> {
                consume_host_fuel(&mut store, costs.surface_op)?;
                let removed = store
                    .data_mut()
                    .get_extension_mut::<WorkerUiState>()
                    .and_then(|u| u.surfaces.remove(&window_id))
                    .is_some();
                if !removed {
                    return Ok((Err(format!(
                        "unknown or unauthorized surface handle {window_id}"
                    )),));
                }
                Ok((surface.destroy_surface(window_id),))
            },
        )?;

        let surface = self.surface.clone();
        sinst.func_wrap(
            "get-surface-info",
            move |mut store, (window_id,): (u64,)| -> wasmtime::Result<(Result<SurfaceInfo, String>,)> {
                consume_host_fuel(&mut store, costs.surface_op)?;
                let owns = store
                    .data()
                    .get_extension::<WorkerUiState>()
                    .map(|u| u.surfaces.contains_key(&window_id))
                    .unwrap_or(false);
                if !owns {
                    return Ok((Err(format!(
                        "unknown or unauthorized surface handle {window_id}"
                    )),));
                }
                Ok((surface.surface_info(window_id),))
            },
        )?;

        let surface = self.surface.clone();
        sinst.func_wrap(
            "present-rgba",
            move |mut store, (window_id, width, height, rgba, dirty): (u64, u32, u32, Vec<u8>, Option<Rect>)| -> wasmtime::Result<(Result<(), String>,)> {
                let kib = (rgba.len() as u64).div_ceil(1024).max(1);
                consume_host_fuel(
                    &mut store,
                    costs
                        .surface_op
                        .saturating_add(kib.saturating_mul(costs.surface_per_kib)),
                )?;
                if !allow_surface {
                    return Ok((Err("solid:ui/surface is disabled by host configuration".to_string()),));
                }
                let expected = match limits.validate_dimensions(width, height) {
                    Ok(n) => n,
                    Err(e) => return Ok((Err(e),)),
                };
                if rgba.len() > limits.max_bytes_per_surface {
                    return Ok((Err(format!(
                        "rgba payload {} exceeds max_bytes_per_surface ({})",
                        rgba.len(),
                        limits.max_bytes_per_surface
                    )),));
                }
                {
                    let Some(ui) = store.data().get_extension::<WorkerUiState>() else {
                        return Ok((Err(format!(
                            "unknown or unauthorized surface handle {window_id}"
                        )),));
                    };
                    let Some(&prev_len) = ui.surfaces.get(&window_id) else {
                        return Ok((Err(format!(
                            "unknown or unauthorized surface handle {window_id}"
                        )),));
                    };
                    let next_total = ui
                        .total_surface_bytes()
                        .saturating_sub(prev_len)
                        .saturating_add(expected);
                    if next_total > limits.max_total_bytes {
                        return Ok((Err(format!(
                            "worker total surface bytes ({next_total}) exceeds limit ({})",
                            limits.max_total_bytes
                        )),));
                    }
                }
                let res = surface.present_rgba(window_id, width, height, &rgba, dirty);
                if res.is_ok() {
                    if let Some(ui) = store.data_mut().get_extension_mut::<WorkerUiState>() {
                        ui.surfaces.insert(window_id, expected);
                    }
                }
                Ok((res,))
            },
        )?;

        let surface = self.surface.clone();
        sinst.func_wrap(
            "read-rgba",
            move |mut store, (window_id,): (u64,)| -> wasmtime::Result<(Result<Vec<u8>, String>,)> {
                let surface_bytes = store
                    .data()
                    .get_extension::<WorkerUiState>()
                    .and_then(|u| u.surfaces.get(&window_id).copied());
                let Some(byte_len) = surface_bytes else {
                    consume_host_fuel(&mut store, costs.surface_op)?;
                    return Ok((Err(format!(
                        "unknown or unauthorized surface handle {window_id}"
                    )),));
                };
                let kib = (byte_len as u64).div_ceil(1024).max(1);
                consume_host_fuel(
                    &mut store,
                    costs
                        .surface_op
                        .saturating_add(kib.saturating_mul(costs.surface_per_kib)),
                )?;
                Ok((surface.read_rgba(window_id),))
            },
        )?;

        let surface = self.surface.clone();
        sinst.func_wrap(
            "poll-input",
            move |mut store, (window_id,): (u64,)| -> wasmtime::Result<(Result<Option<InputEvent>, String>,)> {
                consume_host_fuel(&mut store, costs.poll_event)?;
                let owns = store
                    .data()
                    .get_extension::<WorkerUiState>()
                    .map(|u| u.surfaces.contains_key(&window_id))
                    .unwrap_or(false);
                if !owns {
                    return Ok((Err(format!(
                        "unknown or unauthorized surface handle {window_id}"
                    )),));
                }
                Ok((surface.poll_input(window_id),))
            },
        )?;

        let surface = self.surface.clone();
        sinst.func_wrap(
            "set-title",
            move |mut store, (window_id, title): (u64, String)| -> wasmtime::Result<(Result<(), String>,)> {
                consume_host_fuel(&mut store, costs.surface_op)?;
                if title.len() > limits.max_title_bytes {
                    return Ok((Err(format!(
                        "surface title length {} exceeds limit ({})",
                        title.len(),
                        limits.max_title_bytes
                    )),));
                }
                let owns = store
                    .data()
                    .get_extension::<WorkerUiState>()
                    .map(|u| u.surfaces.contains_key(&window_id))
                    .unwrap_or(false);
                if !owns {
                    return Ok((Err(format!(
                        "unknown or unauthorized surface handle {window_id}"
                    )),));
                }
                Ok((surface.set_title(window_id, &title),))
            },
        )?;

        let surface = self.surface.clone();
        sinst.func_wrap(
            "set-cursor",
            move |mut store, (window_id, cursor): (u64, CursorIcon)| -> wasmtime::Result<(Result<(), String>,)> {
                consume_host_fuel(&mut store, costs.surface_op)?;
                let owns = store
                    .data()
                    .get_extension::<WorkerUiState>()
                    .map(|u| u.surfaces.contains_key(&window_id))
                    .unwrap_or(false);
                if !owns {
                    return Ok((Err(format!(
                        "unknown or unauthorized surface handle {window_id}"
                    )),));
                }
                Ok((surface.set_cursor(window_id, cursor),))
            },
        )?;

        let surface = self.surface.clone();
        sinst.func_wrap(
            "get-clipboard",
            move |mut store, ()| -> wasmtime::Result<(Result<String, String>,)> {
                consume_host_fuel(&mut store, costs.surface_op)?;
                if !allow_surface {
                    return Ok((Err("solid:ui/surface is disabled by host configuration".to_string()),));
                }
                if !allow_clipboard {
                    return Ok((Err("solid:ui/surface clipboard access is disabled by host capability policy".to_string()),));
                }
                Ok((surface.get_clipboard(),))
            },
        )?;

        let surface = self.surface.clone();
        sinst.func_wrap(
            "set-clipboard",
            move |mut store, (text,): (String,)| -> wasmtime::Result<(Result<(), String>,)> {
                let kib = (text.len() as u64).div_ceil(1024).max(1);
                consume_host_fuel(
                    &mut store,
                    costs.surface_op.saturating_add(kib.saturating_mul(25)),
                )?;
                if !allow_surface {
                    return Ok((Err("solid:ui/surface is disabled by host configuration".to_string()),));
                }
                if !allow_clipboard {
                    return Ok((Err("solid:ui/surface clipboard access is disabled by host capability policy".to_string()),));
                }
                if text.len() > limits.max_clipboard_bytes {
                    return Ok((Err(format!(
                        "clipboard text length {} exceeds limit ({})",
                        text.len(),
                        limits.max_clipboard_bytes
                    )),));
                }
                Ok((surface.set_clipboard(&text),))
            },
        )?;

        Ok(())
    }
}

fn prop_val<'a>(node: &'a WidgetNode, key: &str) -> Option<&'a str> {
    node.props
        .iter()
        .find(|p| p.key == key)
        .map(|p| p.value.as_str())
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
        .replace('\'', "&#39;")
}

fn render_window_tree_html(win: &WindowState) -> String {
    let Some(root_id) = &win.root_id else {
        return String::new();
    };
    render_node_html(&win.nodes, root_id, 0)
}

fn render_node_html(nodes: &HashMap<String, WidgetNode>, id: &str, depth: usize) -> String {
    if depth > 64 {
        return String::new();
    }
    let Some(node) = nodes.get(id) else {
        return String::new();
    };
    let eid = escape_html(&node.id);
    let children_html: String = node
        .children
        .iter()
        .map(|cid| render_node_html(nodes, cid, depth + 1))
        .collect();

    match node.kind {
        WidgetKind::Vstack => {
            format!(r#"<div id="{eid}" class="solid-vstack">{children_html}</div>"#)
        }
        WidgetKind::Hstack => {
            format!(r#"<div id="{eid}" class="solid-hstack">{children_html}</div>"#)
        }
        WidgetKind::Label => {
            let text = escape_html(prop_val(node, "text").unwrap_or(""));
            format!(r#"<span id="{eid}" class="solid-label">{text}</span>"#)
        }
        WidgetKind::Button => {
            let text = escape_html(prop_val(node, "text").unwrap_or("Button"));
            format!(
                r#"<button id="{eid}" class="solid-button" data-solid-action="click">{text}</button>"#
            )
        }
        WidgetKind::TextInput => {
            let placeholder = escape_html(prop_val(node, "placeholder").unwrap_or(""));
            let value = escape_html(prop_val(node, "value").unwrap_or(""));
            format!(
                r#"<input id="{eid}" class="solid-input" type="text" placeholder="{placeholder}" value="{value}" data-solid-action="change" />"#
            )
        }
        WidgetKind::ListView => {
            let items_html: String = node
                .children
                .iter()
                .map(|cid| format!("<li>{}</li>", render_node_html(nodes, cid, depth + 1)))
                .collect();
            format!(r#"<ul id="{eid}" class="solid-list">{items_html}</ul>"#)
        }
        WidgetKind::Image => {
            let src = escape_html(prop_val(node, "src").unwrap_or(""));
            let alt = escape_html(prop_val(node, "alt").unwrap_or(""));
            format!(r#"<img id="{eid}" class="solid-image" src="{src}" alt="{alt}" />"#)
        }
        WidgetKind::Progress => {
            let val = escape_html(prop_val(node, "value").unwrap_or("0"));
            let max = escape_html(prop_val(node, "max").unwrap_or("100"));
            format!(r#"<progress id="{eid}" class="solid-progress" value="{val}" max="{max}"></progress>"#)
        }
    }
}
}

#[cfg(feature = "wasmtime-host")]
pub use host::*;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headless_surface_present_read_and_input_roundtrip() {
        let backend = HeadlessSurfaceBackend::new();
        assert!(backend.is_headless());
        let id = backend.create_surface("Honeycomb", 16, 16).unwrap();
        let info = backend.surface_info(id).unwrap();
        assert_eq!(info.width, 16);
        assert_eq!(info.height, 16);

        let mut rgba = vec![0u8; 16 * 16 * 4];
        rgba[0] = 0x12;
        rgba[1] = 0x34;
        rgba[2] = 0x56;
        rgba[3] = 0xff;
        backend
            .present_rgba(id, 16, 16, &rgba, Some(Rect { x: 0, y: 0, width: 4, height: 4 }))
            .unwrap();
        let back = backend.read_rgba(id).unwrap();
        assert_eq!(&back[0..4], &[0x12, 0x34, 0x56, 0xff]);

        backend
            .inject_input(InputEvent::pointer_down(id, 5.0, 6.0, MouseButton::Left, 0))
            .unwrap();
        let ev = backend.poll_input(id).unwrap().unwrap();
        assert_eq!(ev.kind, InputKind::PointerDown);
        assert_eq!(ev.x, 5.0);

        backend.set_clipboard("https://honeycomb.local").unwrap();
        assert_eq!(backend.get_clipboard().unwrap(), "https://honeycomb.local");
        backend.destroy_surface(id).unwrap();
    }

    #[test]
    fn solid_010_surface_enforces_dimension_count_cumulative_byte_and_resize_caps() {
        // 1. Default HeadlessSurfaceBackend rejects 32768x32768 (4 GiB OOM PoC).
        let backend = HeadlessSurfaceBackend::new();
        assert!(
            backend.create_surface("oom", 32_768, 32_768).is_err(),
            "32768x32768 surface must be rejected"
        );
        assert!(
            backend.create_surface("huge-w", 4097, 1).is_err(),
            "dimension > 4096 must be rejected"
        );
        assert!(
            backend.create_surface("over-bytes", 4096, 4096).is_err(),
            "4096x4096x4 = 64 MiB exceeds default 32 MiB per-surface cap"
        );

        // 2. Enforce max_surfaces and cumulative max_total_bytes.
        let limits = SurfaceLimits {
            max_width: 256,
            max_height: 256,
            max_bytes_per_surface: 16 * 1024, // 64x64x4 = 16 KiB
            max_total_bytes: 24 * 1024,
            max_surfaces: 2,
            max_title_bytes: 64,
            max_clipboard_bytes: 128,
            max_queued_events: 4,
        };
        let bounded = HeadlessSurfaceBackend::with_limits(limits);
        // Oversized title rejected.
        assert!(bounded.create_surface(&"a".repeat(65), 16, 16).is_err());
        // Oversized clipboard rejected.
        assert!(bounded.set_clipboard(&"x".repeat(129)).is_err());

        let s1 = bounded.create_surface("s1", 64, 64).unwrap(); // 16 KiB
        // Second 64x64 would be 32 KiB > 24 KiB cumulative cap -> rejected!
        assert!(bounded.create_surface("s2-big", 64, 64).is_err());
        // Smaller 32x32 = 4 KiB fits (20 KiB <= 24 KiB).
        let s2 = bounded.create_surface("s2", 32, 32).unwrap();
        // Third surface exceeds max_surfaces (2) -> rejected!
        assert!(bounded.create_surface("s3", 8, 8).is_err());

        // Oversized present_rgba resize on s2 (64x64 -> 16 KiB + 16 KiB = 32 KiB > 24 KiB) rejected!
        let big_rgba = vec![0u8; 64 * 64 * 4];
        assert!(bounded.present_rgba(s2, 64, 64, &big_rgba, None).is_err());
        // Oversized inject_input Resize rejected!
        assert!(bounded
            .inject_input(InputEvent::resize(s2, 64, 64, 1.0))
            .is_err());

        // Destroying s1 frees its bytes so s2 can now grow to 64x64.
        bounded.destroy_surface(s1).unwrap();
        bounded.present_rgba(s2, 64, 64, &big_rgba, None).unwrap();
        assert_eq!(bounded.surface_info(s2).unwrap().width, 64);
    }

    #[cfg(feature = "wasmtime-host")]
    #[tokio::test]
    async fn solid_010_ui_extension_enforces_surface_fuel_and_caps_and_cleans_up_on_drop() {
        use solid_core::{CapabilityCeiling, MeteringConfig, SolidEngine, Supervisor, WorkerOutcome, WorkerSpec};
        use std::sync::Arc;

        // Guest calling solid:ui/surface@0.1.0#create-surface(32768, 32768) must receive Err
        // and burn host fuel; calling create-surface(64, 64) with tiny fuel must trap OutOfFuel!
        let wat = r#"
            (component
                (import "solid:ui/surface@0.1.0" (instance $surf
                    (export "create-surface" (func
                        (param "title" string)
                        (param "width" u32)
                        (param "height" u32)
                        (param "headless" bool)
                        (result (result u64 (error string)))
                    ))
                ))
                (alias export $surf "create-surface" (func $create))
                (core module $mem_mod
                    (memory (export "memory") 1)
                    (data (i32.const 0) "boom")
                    (func (export "realloc") (param i32 i32 i32 i32) (result i32)
                        i32.const 1024
                    )
                )
                (core instance $mi (instantiate $mem_mod))
                (alias core export $mi "memory" (core memory $mem))
                (alias core export $mi "realloc" (core func $realloc))
                (core func $c_create (canon lower (func $create) (memory $mem) (realloc $realloc)))
                (core module $runner
                    (import "env" "memory" (memory 1))
                    (import "env" "create" (func $create (param i32 i32 i32 i32 i32 i32)))
                    (func (export "run")
                        ;; Attempt 32768x32768 OOM allocation -> must return Err (tag == 1)
                        (call $create (i32.const 0) (i32.const 4) (i32.const 32768) (i32.const 32768) (i32.const 1) (i32.const 256))
                        (if (i32.ne (i32.load8_u (i32.const 256)) (i32.const 1)) (then unreachable))
                        ;; Valid 64x64 surface -> returns Ok (tag == 0)
                        (call $create (i32.const 0) (i32.const 4) (i32.const 64) (i32.const 64) (i32.const 1) (i32.const 512))
                        (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0)) (then unreachable))
                    )
                )
                (core instance $ri (instantiate $runner
                    (with "env" (instance (export "memory" (memory $mem)) (export "create" (func $c_create))))
                ))
                (func (export "run") (canon lift (core func $ri "run")))
            )
        "#;
        let comp = wat::parse_str(wat).unwrap();

        let shared_surface = Arc::new(HeadlessSurfaceBackend::new());
        let engine = SolidEngine::new(MeteringConfig::default().with_fuel(100_000)).unwrap();
        let sup = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());
        let ui_ext = UiExtension::new(UiBroker::direct(Arc::new(DomBackend::new())))
            .with_surface(shared_surface.clone());
        sup.add_extension(Arc::new(ui_ext));

        let rep = sup
            .run_component(WorkerSpec::from_bytes(comp.clone()).with_fuel(100_000))
            .await
            .unwrap();
        assert_eq!(rep.outcome, WorkerOutcome::Completed);
        assert!(
            rep.fuel_consumed.unwrap() >= 20_000,
            "expected >= 20,000 fuel debited for two create-surface calls, got {:?}",
            rep.fuel_consumed
        );
        // After worker exits, WorkerUiState::drop must have automatically destroyed the leaked surface!
        assert!(
            !shared_surface.pump_events(),
            "leaked guest surface must be destroyed automatically on worker drop"
        );

        // With only 5,000 fuel, create-surface (10,000 base fuel) must trap OutOfFuel!
        let rep_oof = sup
            .run_component(WorkerSpec::from_bytes(comp).with_fuel(5_000))
            .await
            .unwrap();
        assert_eq!(rep_oof.outcome, WorkerOutcome::OutOfFuel);
    }

    #[cfg(feature = "wasmtime-host")]
    #[tokio::test]
    async fn solid_016_window_cleanup_on_drop_and_clipboard_capability_gate() {
        use solid_core::{CapabilityCeiling, MeteringConfig, SolidEngine, Supervisor, WorkerOutcome, WorkerSpec};
        use std::sync::Arc;

        // 1. 20 sequential create-window workers succeed without leaking DomLimits::max_windows (16) slots!
        let win_comp = wat::parse_str(
            r#"
            (component
                (import "solid:ui/widgets@0.1.0" (instance $ui
                    (export "create-window" (func
                        (param "title" string)
                        (param "width" u32)
                        (param "height" u32)
                        (result (result u64 (error string)))
                    ))
                ))
                (alias export $ui "create-window" (func $cw))
                (core module $mem_mod
                    (memory (export "memory") 1)
                    (data (i32.const 0) "w")
                    (func (export "realloc") (param i32 i32 i32 i32) (result i32) i32.const 1024)
                )
                (core instance $mi (instantiate $mem_mod))
                (alias core export $mi "memory" (core memory $mem))
                (alias core export $mi "realloc" (core func $realloc))
                (core func $c_cw (canon lower (func $cw) (memory $mem) (realloc $realloc)))
                (core module $main
                    (import "env" "memory" (memory 1))
                    (import "env" "cw" (func $cw (param i32 i32 i32 i32 i32)))
                    (func (export "run")
                        (call $cw (i32.const 0) (i32.const 1) (i32.const 100) (i32.const 100) (i32.const 256))
                        (if (i32.ne (i32.load8_u (i32.const 256)) (i32.const 0)) (then unreachable)))
                )
                (core instance $ri (instantiate $main (with "env" (instance (export "memory" (memory $mem)) (export "cw" (func $c_cw))))))
                (func (export "run") (canon lift (core func $ri "run")))
            )
            "#,
        )
        .unwrap();

        let engine = SolidEngine::new(MeteringConfig::default().with_fuel(1_000_000)).unwrap();
        let sup = Supervisor::new_with_ceiling(engine.clone(), CapabilityCeiling::sandboxed());
        let dom = Arc::new(DomBackend::new());
        let ui_ext = UiExtension::new(UiBroker::direct(dom.clone()));
        assert!(!ui_ext.allow_clipboard);
        sup.add_extension(Arc::new(ui_ext));

        for i in 0..20 {
            let rep = sup
                .run_component(WorkerSpec::from_bytes(win_comp.clone()).with_fuel(1_000_000))
                .await
                .unwrap();
            assert_eq!(
                rep.outcome,
                WorkerOutcome::Completed,
                "worker #{i} failed create-window (window leak?): {:?}",
                rep.outcome
            );
        }

        // 2. Clipboard access is denied by default and succeeds only when explicitly enabled!
        let clip_comp = wat::parse_str(
            r#"
            (component
                (import "solid:ui/surface@0.1.0" (instance $surf
                    (export "set-clipboard" (func (param "text" string) (result (result (error string)))))
                    (export "get-clipboard" (func (result (result string (error string)))))
                ))
                (alias export $surf "set-clipboard" (func $setc))
                (alias export $surf "get-clipboard" (func $getc))
                (core module $mem_mod
                    (memory (export "memory") 1)
                    (data (i32.const 0) "secret")
                    (func (export "realloc") (param i32 i32 i32 i32) (result i32) i32.const 1024)
                )
                (core instance $mi (instantiate $mem_mod))
                (alias core export $mi "memory" (core memory $mem))
                (alias core export $mi "realloc" (core func $realloc))
                (core func $c_set (canon lower (func $setc) (memory $mem) (realloc $realloc)))
                (core func $c_get (canon lower (func $getc) (memory $mem) (realloc $realloc)))
                (core module $main
                    (import "env" "memory" (memory 1))
                    (import "env" "setc" (func $setc (param i32 i32 i32)))
                    (import "env" "getc" (func $getc (param i32)))
                    (func (export "run")
                        (call $setc (i32.const 0) (i32.const 6) (i32.const 256))
                        (if (i32.ne (i32.load8_u (i32.const 256)) (i32.const 0))
                            (then unreachable))
                        (call $getc (i32.const 512))
                        (if (i32.ne (i32.load8_u (i32.const 512)) (i32.const 0))
                            (then unreachable)))
                )
                (core instance $ri (instantiate $main (with "env" (instance (export "memory" (memory $mem)) (export "setc" (func $c_set)) (export "getc" (func $c_get))))))
                (func (export "run") (canon lift (core func $ri "run")))
            )
            "#,
        )
        .unwrap();
        let shared_surf = Arc::new(HeadlessSurfaceBackend::new());
        let sup_deny2 = Supervisor::new_with_ceiling(engine.clone(), CapabilityCeiling::sandboxed());
        sup_deny2.add_extension(Arc::new(
            UiExtension::new(UiBroker::direct(dom.clone())).with_surface(shared_surf.clone()),
        ));
        let rep_deny = sup_deny2
            .run_component(WorkerSpec::from_bytes(clip_comp.clone()).with_fuel(1_000_000))
            .await
            .unwrap();
        assert!(
            matches!(rep_deny.outcome, WorkerOutcome::Trapped(_)),
            "clipboard must be denied when clipboard capability is disabled: {:?}",
            rep_deny.outcome
        );
        assert_eq!(
            shared_surf.get_clipboard().unwrap(),
            "",
            "clipboard must remain empty when clipboard capability is disabled"
        );

        let sup_allow = Supervisor::new_with_ceiling(engine, CapabilityCeiling::sandboxed());
        sup_allow.add_extension(Arc::new(
            UiExtension::new(UiBroker::direct(dom))
                .with_surface(shared_surf.clone())
                .with_clipboard_enabled(true),
        ));
        let rep_allow = sup_allow
            .run_component(WorkerSpec::from_bytes(clip_comp).with_fuel(1_000_000))
            .await
            .unwrap();
        assert_eq!(rep_allow.outcome, WorkerOutcome::Completed);
        assert_eq!(shared_surf.get_clipboard().unwrap(), "secret");
    }
}
