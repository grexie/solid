//! `solid:ui/{widgets,surface}@0.1.0` WIT capability piece (`ui`).

use solid_rt_core::{RuntimeWorkerState, SolidRuntimeHooks, CAP_UI};
use std::collections::HashMap;
use wasmtime::component::{HasSelf, Linker};

mod bindings {
    wasmtime::component::bindgen!({
        path: "../../wit/ui.wit",
        world: "ui-surface-host",
        imports: { default: async },
    });
}

use bindings::solid::ui::{surface, widgets};

#[derive(Default)]
struct UiWorkerExt {
    next_win: u64,
    windows: HashMap<u64, UiWindow>,
    surfaces: HashMap<u64, UiSurface>,
    clipboard: String,
}

struct UiWindow {
    title: String,
    root_id: String,
    nodes: HashMap<String, widgets::WidgetNode>,
}

struct UiSurface {
    title: String,
    width: u32,
    height: u32,
    rgba: Vec<u8>,
}

fn escape_html(s: &str) -> String {
    s.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}

fn render_node(win: &UiWindow, id: &str, depth: usize) -> String {
    if depth > 32 {
        return String::new();
    }
    let Some(n) = win.nodes.get(id) else {
        return String::new();
    };
    let text = n
        .props
        .iter()
        .find(|p| p.key == "text" || p.key == "label" || p.key == "value")
        .map(|p| escape_html(&p.value))
        .unwrap_or_default();
    let inner: String = n
        .children
        .iter()
        .map(|c| render_node(win, c, depth + 1))
        .collect();
    match n.kind {
        widgets::WidgetKind::Vstack => format!("<div class=\"solid-vstack\">{inner}</div>"),
        widgets::WidgetKind::Hstack => format!("<div class=\"solid-hstack\">{inner}</div>"),
        widgets::WidgetKind::Label => format!("<span class=\"solid-label\">{text}</span>"),
        widgets::WidgetKind::Button => format!("<button class=\"solid-button\">{text}</button>"),
        widgets::WidgetKind::TextInput => format!("<input class=\"solid-input\" value=\"{text}\" />"),
        widgets::WidgetKind::ListView => format!("<ul class=\"solid-list\">{inner}</ul>"),
        widgets::WidgetKind::Image => format!("<img class=\"solid-image\" alt=\"{text}\" />"),
        widgets::WidgetKind::Progress => format!("<progress class=\"solid-progress\" value=\"{text}\" max=\"100\"></progress>"),
    }
}

impl widgets::Host for RuntimeWorkerState {
    async fn is_available(&mut self) -> bool {
        true
    }

    async fn platform(&mut self) -> widgets::TargetPlatform {
        match std::env::var("SOLID_UI_MODE").ok().as_deref() {
            Some("dom") => widgets::TargetPlatform::Dom,
            Some("desktop") => widgets::TargetPlatform::Desktop,
            _ => widgets::TargetPlatform::Cli,
        }
    }

    async fn create_window(&mut self, title: String, _w: u32, _h: u32) -> Result<u64, String> {
        if self.get_extension::<UiWorkerExt>().is_none() {
            self.insert_extension(UiWorkerExt::default());
        }
        let ui = self.get_extension_mut::<UiWorkerExt>().unwrap();
        ui.next_win += 1;
        let id = ui.next_win;
        ui.windows.insert(
            id,
            UiWindow {
                title,
                root_id: String::new(),
                nodes: HashMap::new(),
            },
        );
        Ok(id)
    }

    async fn close_window(&mut self, window_id: u64) -> Result<(), String> {
        if let Some(ui) = self.get_extension_mut::<UiWorkerExt>() {
            ui.windows.remove(&window_id);
        }
        Ok(())
    }

    async fn set_tree(
        &mut self,
        window_id: u64,
        root_id: String,
        nodes: Vec<widgets::WidgetNode>,
    ) -> Result<(), String> {
        let ui = self
            .get_extension_mut::<UiWorkerExt>()
            .ok_or_else(|| "no UI windows".to_string())?;
        let win = ui
            .windows
            .get_mut(&window_id)
            .ok_or_else(|| format!("unknown window {window_id}"))?;
        win.root_id = root_id;
        win.nodes = nodes.into_iter().map(|n| (n.id.clone(), n)).collect();
        Ok(())
    }

    async fn update_props(
        &mut self,
        window_id: u64,
        widget_id: String,
        props: Vec<widgets::Prop>,
    ) -> Result<(), String> {
        let ui = self
            .get_extension_mut::<UiWorkerExt>()
            .ok_or_else(|| "no UI windows".to_string())?;
        let win = ui
            .windows
            .get_mut(&window_id)
            .ok_or_else(|| format!("unknown window {window_id}"))?;
        if let Some(node) = win.nodes.get_mut(&widget_id) {
            node.props = props;
        }
        Ok(())
    }

    async fn poll_event(&mut self, _window_id: u64) -> Result<Option<widgets::UiEvent>, String> {
        Ok(None)
    }

    async fn render_dom(&mut self, window_id: u64) -> Result<String, String> {
        let ui = self
            .get_extension::<UiWorkerExt>()
            .ok_or_else(|| "no UI windows".to_string())?;
        let win = ui
            .windows
            .get(&window_id)
            .ok_or_else(|| format!("unknown window {window_id}"))?;
        let body = render_node(win, &win.root_id, 0);
        Ok(format!(
            "<section class=\"solid-window\" data-title=\"{}\">{body}</section>",
            escape_html(&win.title)
        ))
    }
}

impl surface::Host for RuntimeWorkerState {
    async fn create_surface(
        &mut self,
        title: String,
        width: u32,
        height: u32,
        _headless: bool,
    ) -> Result<u64, String> {
        if self.get_extension::<UiWorkerExt>().is_none() {
            self.insert_extension(UiWorkerExt::default());
        }
        let ui = self.get_extension_mut::<UiWorkerExt>().unwrap();
        ui.next_win += 1;
        let id = ui.next_win;
        let bytes = (width as usize)
            .saturating_mul(height as usize)
            .saturating_mul(4)
            .min(64 * 1024 * 1024);
        ui.surfaces.insert(
            id,
            UiSurface {
                title,
                width,
                height,
                rgba: vec![0u8; bytes],
            },
        );
        Ok(id)
    }

    async fn destroy_surface(&mut self, window_id: u64) -> Result<(), String> {
        if let Some(ui) = self.get_extension_mut::<UiWorkerExt>() {
            ui.surfaces.remove(&window_id);
        }
        Ok(())
    }

    async fn get_surface_info(&mut self, window_id: u64) -> Result<surface::SurfaceInfo, String> {
        let ui = self
            .get_extension::<UiWorkerExt>()
            .ok_or_else(|| "no UI surfaces".to_string())?;
        let s = ui
            .surfaces
            .get(&window_id)
            .ok_or_else(|| format!("unknown surface {window_id}"))?;
        Ok(surface::SurfaceInfo {
            window_id,
            width: s.width,
            height: s.height,
            scale_factor: 1.0,
            pixel_format: "rgba8888".into(),
        })
    }

    async fn present_rgba(
        &mut self,
        window_id: u64,
        width: u32,
        height: u32,
        rgba: Vec<u8>,
        _dirty: Option<surface::Rect>,
    ) -> Result<(), String> {
        let ui = self
            .get_extension_mut::<UiWorkerExt>()
            .ok_or_else(|| "no UI surfaces".to_string())?;
        let s = ui
            .surfaces
            .get_mut(&window_id)
            .ok_or_else(|| format!("unknown surface {window_id}"))?;
        s.width = width;
        s.height = height;
        s.rgba = rgba;
        Ok(())
    }

    async fn read_rgba(&mut self, window_id: u64) -> Result<Vec<u8>, String> {
        let ui = self
            .get_extension::<UiWorkerExt>()
            .ok_or_else(|| "no UI surfaces".to_string())?;
        let s = ui
            .surfaces
            .get(&window_id)
            .ok_or_else(|| format!("unknown surface {window_id}"))?;
        Ok(s.rgba.clone())
    }

    async fn poll_input(&mut self, _window_id: u64) -> Result<Option<surface::InputEvent>, String> {
        Ok(None)
    }

    async fn set_title(&mut self, window_id: u64, title: String) -> Result<(), String> {
        if let Some(ui) = self.get_extension_mut::<UiWorkerExt>() {
            if let Some(s) = ui.surfaces.get_mut(&window_id) {
                s.title = title;
            }
        }
        Ok(())
    }

    async fn set_cursor(&mut self, _window_id: u64, _cursor: surface::CursorIcon) -> Result<(), String> {
        Ok(())
    }

    async fn get_clipboard(&mut self) -> Result<String, String> {
        Ok(self
            .get_extension::<UiWorkerExt>()
            .map(|u| u.clipboard.clone())
            .unwrap_or_default())
    }

    async fn set_clipboard(&mut self, text: String) -> Result<(), String> {
        if self.get_extension::<UiWorkerExt>().is_none() {
            self.insert_extension(UiWorkerExt::default());
        }
        self.get_extension_mut::<UiWorkerExt>().unwrap().clipboard = text;
        Ok(())
    }
}

extern "C" fn register_ui_impl(linker: *mut Linker<RuntimeWorkerState>) -> i32 {
    unsafe {
        let Some(l) = linker.as_mut() else {
            return -1;
        };
        if widgets::add_to_linker::<RuntimeWorkerState, HasSelf<RuntimeWorkerState>>(l, |s| s)
            .is_err()
        {
            return -2;
        }
        if surface::add_to_linker::<RuntimeWorkerState, HasSelf<RuntimeWorkerState>>(l, |s| s)
            .is_err()
        {
            return -3;
        }
        0
    }
}

#[no_mangle]
pub extern "C" fn solid_rt_register_ui(hooks: *mut SolidRuntimeHooks) {
    unsafe {
        if let Some(h) = hooks.as_mut() {
            h.capability_mask |= CAP_UI;
            h.register_ui = Some(register_ui_impl);
        }
    }
}
