//! Optional declarative UI layer (`solid:ui/widgets@0.1.0`) for Solid.
//!
//! Supports:
//! - **CLI / Headless mode**: `is_available() == false`, `platform() == TargetPlatform::Cli`
//! - **Desktop native backends**: AppKit/Cocoa, Win32, GTK4/Qt via `UiBackend` + main-thread broker
//! - **Mobile native backends**: UIKit/SwiftUI & Android Views/Compose via `MobileBridgeBackend`
//! - **DOM-based portable UIs**: `DomBackend` rendering semantic HTML5 + Apple-inspired CSS,
//!   live JSON DOM patches (`DomPatch`) for WebSocket/WebView clients, and inbound DOM event dispatch!

use serde::{Deserialize, Serialize};
use solid_core::{HostExtension, WorkerState};
use std::collections::{HashMap, VecDeque};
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

/// Portable DOM-based UI backend (`TargetPlatform::Dom`).
///
/// Renders declarative `solid:ui` widget trees into semantic, responsive HTML5 + CSS,
/// broadcasts `DomPatch` updates for live browser/WebView sync, and queues inbound DOM events.
pub struct DomBackend {
    platform: TargetPlatform,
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
        let (patches_tx, _) = broadcast::channel(256);
        Self {
            platform,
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
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        self.windows.lock().unwrap().insert(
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

/// `HostExtension` wiring `solid:ui/widgets@0.1.0` into a Solid `Linker<WorkerState>`.
#[derive(Clone)]
pub struct UiExtension {
    pub broker: UiBroker,
}

impl UiExtension {
    pub fn new(broker: UiBroker) -> Self {
        Self { broker }
    }

    pub fn cli_mode() -> Self {
        Self::new(UiBroker::cli_unavailable())
    }
}

impl HostExtension for UiExtension {
    fn add_to_linker(&self, linker: &mut Linker<WorkerState>) -> anyhow::Result<()> {
        let mut inst = linker.instance("solid:ui/widgets@0.1.0")?;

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
        inst.func_wrap_async(
            "create-window",
            move |_store, (title, width, height): (String, u32, u32)| {
                let broker = broker.clone();
                Box::new(async move { Ok((broker.create_window(title, width, height).await,)) })
            },
        )?;

        let broker = self.broker.clone();
        inst.func_wrap_async("close-window", move |_store, (window_id,): (u64,)| {
            let broker = broker.clone();
            Box::new(async move { Ok((broker.close_window(window_id).await,)) })
        })?;

        let broker = self.broker.clone();
        inst.func_wrap_async(
            "set-tree",
            move |_store, (window_id, root_id, nodes): (u64, String, Vec<WidgetNode>)| {
                let broker = broker.clone();
                Box::new(async move { Ok((broker.set_tree(window_id, root_id, nodes).await,)) })
            },
        )?;

        let broker = self.broker.clone();
        inst.func_wrap_async(
            "update-props",
            move |_store, (window_id, widget_id, props): (u64, String, Vec<Prop>)| {
                let broker = broker.clone();
                Box::new(async move { Ok((broker.update_props(window_id, widget_id, props).await,)) })
            },
        )?;

        let broker = self.broker.clone();
        inst.func_wrap_async("poll-event", move |_store, (window_id,): (u64,)| {
            let broker = broker.clone();
            Box::new(async move { Ok((broker.poll_event(window_id).await,)) })
        })?;

        let broker = self.broker.clone();
        inst.func_wrap_async("render-dom", move |_store, (window_id,): (u64,)| {
            let broker = broker.clone();
            Box::new(async move { Ok((broker.render_dom(window_id).await,)) })
        })?;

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
