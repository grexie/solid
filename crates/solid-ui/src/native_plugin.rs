//! Native DLL plugin (`cdylib`) entrypoint for `solid-ui` (`solid:ui/widgets@0.1.0`).
//!
//! Exposes Solid's declarative UI layer (`cli`, `dom`, `mock`, and native main-thread desktop
//! broker hook) as a dynamically loadable `.dylib` / `.so` / `.dll` plugin.

use crate::{
    DomBackend, EventKind, HeadlessMockBackend, Prop, TargetPlatform, UiBroker, UiEvent,
    WidgetKind, WidgetNode,
};
use serde::{Deserialize, Serialize};
use solid_native_abi::{
    export_solid_native_plugin, HostBridge, InvokeResult, NativePluginManifest, SolidNativePlugin,
    SolidValue, SOLID_LOG_INFO, SOLID_NATIVE_ABI_VERSION,
};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

/// Embedded `wit/ui.wit` definition exported in the native plugin manifest.
pub const UI_WIT_SOURCE: &str = include_str!("../../../wit/ui.wit");

/// Canonical WIT interface identifier exposed by `solid-ui`.
pub const UI_INTERFACE_ID: &str = "solid:ui/widgets@0.1.0";

/// JSON configuration passed to `solid_native_init` for `solid-ui`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct UiNativeConfig {
    /// UI mode: `"cli"`, `"dom"`, `"mock"`, or `"desktop"`.
    pub mode: String,
}

impl Default for UiNativeConfig {
    fn default() -> Self {
        Self {
            mode: "dom".to_string(),
        }
    }
}

/// Native DLL implementation of `solid:ui/widgets@0.1.0`.
pub struct SolidUiNativePlugin {
    host: HostBridge,
    broker: UiBroker,
    rt: tokio::runtime::Runtime,
    /// Tracks window handles per worker for isolation and automatic cleanup on `on_worker_drop`.
    worker_windows: Mutex<HashMap<u64, HashSet<u64>>>,
}

impl SolidUiNativePlugin {
    fn platform_wit(p: TargetPlatform) -> &'static str {
        match p {
            TargetPlatform::Cli => "cli",
            TargetPlatform::Desktop => "desktop",
            TargetPlatform::Mobile => "mobile",
            TargetPlatform::Dom => "dom",
        }
    }

    fn parse_widget_kind(name: &str) -> Result<WidgetKind, String> {
        match name {
            "vstack" => Ok(WidgetKind::Vstack),
            "hstack" => Ok(WidgetKind::Hstack),
            "label" => Ok(WidgetKind::Label),
            "button" => Ok(WidgetKind::Button),
            "text-input" => Ok(WidgetKind::TextInput),
            "list-view" => Ok(WidgetKind::ListView),
            "image" => Ok(WidgetKind::Image),
            "progress" => Ok(WidgetKind::Progress),
            other => Err(format!("unknown widget-kind '{other}'")),
        }
    }

    fn parse_props(val: &SolidValue) -> Result<Vec<Prop>, String> {
        let list = val.as_list()?;
        let mut out = Vec::with_capacity(list.len());
        for item in list {
            out.push(Prop {
                key: item.record_field("key")?.as_str()?.to_string(),
                value: item.record_field("value")?.as_str()?.to_string(),
            });
        }
        Ok(out)
    }

    fn parse_nodes(val: &SolidValue) -> Result<Vec<WidgetNode>, String> {
        let list = val.as_list()?;
        let mut out = Vec::with_capacity(list.len());
        for item in list {
            let id = item.record_field("id")?.as_str()?.to_string();
            let kind = Self::parse_widget_kind(item.record_field("kind")?.as_enum()?)?;
            let props = Self::parse_props(item.record_field("props")?)?;
            let child_vals = item.record_field("children")?.as_list()?;
            let mut children = Vec::with_capacity(child_vals.len());
            for c in child_vals {
                children.push(c.as_str()?.to_string());
            }
            out.push(WidgetNode {
                id,
                kind,
                props,
                children,
            });
        }
        Ok(out)
    }

    fn encode_event(ev: UiEvent) -> SolidValue {
        let kind = match ev.kind {
            EventKind::Click => "click",
            EventKind::Change => "change",
            EventKind::Close => "close",
        };
        SolidValue::Record(vec![
            ("window-id".into(), SolidValue::U64(ev.window_id)),
            ("widget-id".into(), SolidValue::String(ev.widget_id)),
            ("kind".into(), SolidValue::Enum(kind.into())),
            (
                "value".into(),
                match ev.value {
                    Some(v) => SolidValue::some(SolidValue::String(v)),
                    None => SolidValue::none(),
                },
            ),
        ])
    }

    fn owns_window(&self, worker_id: u64, window_id: u64) -> bool {
        self.worker_windows
            .lock()
            .unwrap()
            .get(&worker_id)
            .map(|s| s.contains(&window_id))
            .unwrap_or(false)
    }
}

impl SolidNativePlugin for SolidUiNativePlugin {
    fn manifest() -> NativePluginManifest {
        NativePluginManifest {
            abi_version: SOLID_NATIVE_ABI_VERSION,
            name: "solid-ui".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            kind: "ui".to_string(),
            description:
                "Declarative UI layer (solid:ui/widgets@0.1.0: DOM, headless mock, and main-thread desktop hook) packaged as a native Solid DLL"
                    .to_string(),
            interfaces: vec![UI_INTERFACE_ID.to_string()],
            wit_source: UI_WIT_SOURCE.to_string(),
            requires_main_thread: false,
            cli_commands: vec!["ui".to_string()],
        }
    }

    fn init(host: HostBridge, config_json: &str) -> Result<Self, String> {
        let cfg: UiNativeConfig = if config_json.trim().is_empty() || config_json.trim() == "{}" {
            UiNativeConfig::default()
        } else {
            serde_json::from_str(config_json)
                .map_err(|e| format!("invalid solid-ui config JSON: {e}"))?
        };
        let broker = match cfg.mode.to_ascii_lowercase().as_str() {
            "cli" | "none" | "headless" => UiBroker::cli_unavailable(),
            "mock" => UiBroker::direct(Arc::new(HeadlessMockBackend::new(TargetPlatform::Desktop))),
            "desktop" => UiBroker::direct(Arc::new(HeadlessMockBackend::new(TargetPlatform::Desktop))),
            "dom" | _ => UiBroker::direct(Arc::new(DomBackend::new())),
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("failed to build solid-ui runtime: {e}"))?;
        host.log(
            SOLID_LOG_INFO,
            &format!(
                "solid-ui native plugin initialized (available={}, platform={})",
                broker.is_available(),
                Self::platform_wit(broker.platform())
            ),
        );
        Ok(Self {
            host,
            broker,
            rt,
            worker_windows: Mutex::new(HashMap::new()),
        })
    }

    fn invoke(
        &self,
        worker_id: u64,
        interface: &str,
        func: &str,
        args: Vec<SolidValue>,
    ) -> InvokeResult {
        if interface != UI_INTERFACE_ID {
            return InvokeResult::UnknownFunc(format!("{interface}#{func}"));
        }

        match func {
            "is-available" => InvokeResult::ok_one(SolidValue::Bool(self.broker.is_available())),
            "platform" => InvokeResult::ok_one(SolidValue::Enum(
                Self::platform_wit(self.broker.platform()).into(),
            )),
            "create-window" => {
                if self.host.debit_fuel(worker_id, 5_000).is_err() {
                    return InvokeResult::OutOfFuel;
                }
                let (Some(title), Some(width), Some(height)) = (
                    args.first().and_then(|v| v.as_str().ok()),
                    args.get(1).and_then(|v| v.as_u32().ok()),
                    args.get(2).and_then(|v| v.as_u32().ok()),
                ) else {
                    return InvokeResult::InvalidArgs(
                        "create-window(title, width, height)".into(),
                    );
                };
                let res = self
                    .rt
                    .block_on(self.broker.create_window(title.to_string(), width, height));
                match res {
                    Ok(win_id) => {
                        self.worker_windows
                            .lock()
                            .unwrap()
                            .entry(worker_id)
                            .or_default()
                            .insert(win_id);
                        InvokeResult::ok_one(SolidValue::ok(SolidValue::U64(win_id)))
                    }
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e)),
                }
            }
            "close-window" => {
                if self.host.debit_fuel(worker_id, 200).is_err() {
                    return InvokeResult::OutOfFuel;
                }
                let Some(win_id) = args.first().and_then(|v| v.as_u64().ok()) else {
                    return InvokeResult::InvalidArgs("close-window(window-id)".into());
                };
                if !self.owns_window(worker_id, win_id) {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "unknown or unauthorized window handle {win_id}"
                    )));
                }
                let res = self.rt.block_on(self.broker.close_window(win_id));
                if let Some(set) = self.worker_windows.lock().unwrap().get_mut(&worker_id) {
                    set.remove(&win_id);
                }
                match res {
                    Ok(()) => InvokeResult::ok_one(SolidValue::ok_unit()),
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e)),
                }
            }
            "set-tree" => {
                let (Some(win_id), Some(root_id), Some(nodes_val)) = (
                    args.first().and_then(|v| v.as_u64().ok()),
                    args.get(1).and_then(|v| v.as_str().ok()),
                    args.get(2),
                ) else {
                    return InvokeResult::InvalidArgs(
                        "set-tree(window-id, root-id, nodes)".into(),
                    );
                };
                if !self.owns_window(worker_id, win_id) {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "unknown or unauthorized window handle {win_id}"
                    )));
                }
                let nodes = match Self::parse_nodes(nodes_val) {
                    Ok(n) => n,
                    Err(e) => return InvokeResult::InvalidArgs(e),
                };
                let fuel = 2_000u64.saturating_add((nodes.len() as u64).saturating_mul(50));
                if self.host.debit_fuel(worker_id, fuel).is_err() {
                    return InvokeResult::OutOfFuel;
                }
                match self
                    .rt
                    .block_on(self.broker.set_tree(win_id, root_id.to_string(), nodes))
                {
                    Ok(()) => InvokeResult::ok_one(SolidValue::ok_unit()),
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e)),
                }
            }
            "update-props" => {
                let (Some(win_id), Some(widget_id), Some(props_val)) = (
                    args.first().and_then(|v| v.as_u64().ok()),
                    args.get(1).and_then(|v| v.as_str().ok()),
                    args.get(2),
                ) else {
                    return InvokeResult::InvalidArgs(
                        "update-props(window-id, widget-id, props)".into(),
                    );
                };
                if !self.owns_window(worker_id, win_id) {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "unknown or unauthorized window handle {win_id}"
                    )));
                }
                let props = match Self::parse_props(props_val) {
                    Ok(p) => p,
                    Err(e) => return InvokeResult::InvalidArgs(e),
                };
                let fuel = 1_000u64.saturating_add((props.len() as u64).saturating_mul(50));
                if self.host.debit_fuel(worker_id, fuel).is_err() {
                    return InvokeResult::OutOfFuel;
                }
                match self
                    .rt
                    .block_on(self.broker.update_props(win_id, widget_id.to_string(), props))
                {
                    Ok(()) => InvokeResult::ok_one(SolidValue::ok_unit()),
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e)),
                }
            }
            "poll-event" => {
                if self.host.debit_fuel(worker_id, 200).is_err() {
                    return InvokeResult::OutOfFuel;
                }
                let Some(win_id) = args.first().and_then(|v| v.as_u64().ok()) else {
                    return InvokeResult::InvalidArgs("poll-event(window-id)".into());
                };
                if !self.owns_window(worker_id, win_id) {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "unknown or unauthorized window handle {win_id}"
                    )));
                }
                match self.rt.block_on(self.broker.poll_event(win_id)) {
                    Ok(Some(ev)) => {
                        InvokeResult::ok_one(SolidValue::ok(SolidValue::some(Self::encode_event(ev))))
                    }
                    Ok(None) => InvokeResult::ok_one(SolidValue::ok(SolidValue::none())),
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e)),
                }
            }
            "render-dom" => {
                if self.host.debit_fuel(worker_id, 2_000).is_err() {
                    return InvokeResult::OutOfFuel;
                }
                let Some(win_id) = args.first().and_then(|v| v.as_u64().ok()) else {
                    return InvokeResult::InvalidArgs("render-dom(window-id)".into());
                };
                if !self.owns_window(worker_id, win_id) {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "unknown or unauthorized window handle {win_id}"
                    )));
                }
                match self.rt.block_on(self.broker.render_dom(win_id)) {
                    Ok(html) => InvokeResult::ok_one(SolidValue::ok(SolidValue::String(html))),
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e)),
                }
            }
            other => InvokeResult::UnknownFunc(format!("{interface}#{other}")),
        }
    }

    fn on_worker_drop(&self, worker_id: u64) {
        if let Some(wins) = self.worker_windows.lock().unwrap().remove(&worker_id) {
            for win_id in wins {
                let _ = self.rt.block_on(self.broker.close_window(win_id));
            }
        }
    }

    fn run_main_thread(&self, on_ready: Box<dyn FnOnce() + Send>) -> Result<(), String> {
        on_ready();
        Ok(())
    }

    fn run_cli(&self, _args: &[String]) -> Result<String, String> {
        Ok(format!(
            "solid-ui native plugin (available={}, platform={})\n",
            self.broker.is_available(),
            Self::platform_wit(self.broker.platform())
        ))
    }
}

#[cfg(feature = "native-plugin")]
export_solid_native_plugin!(SolidUiNativePlugin);
