//! Portable Declarative UI Example using `solid:ui/widgets@0.1.0`.
//!
//! Runs identically across:
//! - Headless CLI (`is-available() == false` -> graceful terminal output)
//! - Native Desktop (AppKit/Cocoa, Win32, GTK4/Qt via `UiBackend`)
//! - Native Mobile (UIKit/SwiftUI, Android Views/Compose via `UiBackend`)
//! - Portable DOM (`DomBackend` -> semantic HTML5 + live `DomPatch` stream)

wit_bindgen::generate!({
    path: "../../wit/ui.wit",
    world: "ui-host",
});

use solid::ui::widgets::{self, Prop, TargetPlatform, WidgetKind, WidgetNode};
use std::env;

fn prop(k: &str, v: &str) -> Prop {
    Prop {
        key: k.to_string(),
        value: v.to_string(),
    }
}

fn main() {
    let title_text = env::args()
        .nth(1)
        .unwrap_or_else(|| "Solid Control Center".to_string());
    let progress_pct = env::args().nth(2).unwrap_or_else(|| "78".to_string());

    let platform = widgets::platform();
    if !widgets::is_available() {
        println!("[ui] platform={platform:?} (headless CLI fallback)");
        println!("[ui] Title: {title_text}");
        println!("[ui] Progress: {progress_pct}%");
        return;
    }

    let win = widgets::create_window(&title_text, 720, 480).expect("create_window");

    let nodes = vec![
        WidgetNode {
            id: "root".into(),
            kind: WidgetKind::Vstack,
            props: vec![],
            children: vec![
                "header".into(),
                "subtitle".into(),
                "search".into(),
                "actions".into(),
                "meter_label".into(),
                "meter".into(),
                "workers_list".into(),
            ],
        },
        WidgetNode {
            id: "header".into(),
            kind: WidgetKind::Label,
            props: vec![prop("text", &format!("{title_text} — {platform:?} Backend"))],
            children: vec![],
        },
        WidgetNode {
            id: "subtitle".into(),
            kind: WidgetKind::Label,
            props: vec![prop(
                "text",
                "One declarative solid:ui widget tree rendered natively on Desktop, Mobile, and Portable DOM.",
            )],
            children: vec![],
        },
        WidgetNode {
            id: "search".into(),
            kind: WidgetKind::TextInput,
            props: vec![
                prop("placeholder", "Filter sandboxed workers..."),
                prop("value", "status:running"),
            ],
            children: vec![],
        },
        WidgetNode {
            id: "actions".into(),
            kind: WidgetKind::Hstack,
            props: vec![],
            children: vec!["btn_spawn".into(), "btn_fuel".into(), "btn_cancel".into()],
        },
        WidgetNode {
            id: "btn_spawn".into(),
            kind: WidgetKind::Button,
            props: vec![prop("text", "Spawn Worker")],
            children: vec![],
        },
        WidgetNode {
            id: "btn_fuel".into(),
            kind: WidgetKind::Button,
            props: vec![prop("text", "+1M Fuel")],
            children: vec![],
        },
        WidgetNode {
            id: "btn_cancel".into(),
            kind: WidgetKind::Button,
            props: vec![prop("text", "Pause Interval")],
            children: vec![],
        },
        WidgetNode {
            id: "meter_label".into(),
            kind: WidgetKind::Label,
            props: vec![prop("text", &format!("Fuel Utilization: {progress_pct}%"))],
            children: vec![],
        },
        WidgetNode {
            id: "meter".into(),
            kind: WidgetKind::Progress,
            props: vec![prop("value", &progress_pct), prop("max", "100")],
            children: vec![],
        },
        WidgetNode {
            id: "workers_list".into(),
            kind: WidgetKind::ListView,
            props: vec![],
            children: vec!["w1".into(), "w2".into(), "w3".into()],
        },
        WidgetNode {
            id: "w1".into(),
            kind: WidgetKind::Label,
            props: vec![prop("text", "• auth-verifier.solid — Completed (14,200 fuel)")],
            children: vec![],
        },
        WidgetNode {
            id: "w2".into(),
            kind: WidgetKind::Label,
            props: vec![prop("text", "• risk-scorer-v1 (ONNX) — Verified SHA-256 (51,040 fuel)")],
            children: vec![],
        },
        WidgetNode {
            id: "w3".into(),
            kind: WidgetKind::Label,
            props: vec![prop("text", "• tunnel-egress.solid — Active via NetworkTunnel (0 host sockets)")],
            children: vec![],
        },
    ];

    widgets::set_tree(win, "root", &nodes).expect("set_tree");

    // Demonstrate live property update.
    widgets::update_props(
        win,
        "meter_label",
        &[prop("text", &format!("Live Fuel Budget Used: {progress_pct}%"))],
    )
    .expect("update_props");

    // Poll any queued event (non-blocking).
    if let Ok(Some(ev)) = widgets::poll_event(win) {
        println!("[ui] received event: {:?} on {}", ev.kind, ev.widget_id);
    }

    println!("[ui] window={win} platform={platform:?} nodes={}", nodes.len());
    if matches!(platform, TargetPlatform::Dom | TargetPlatform::Desktop | TargetPlatform::Mobile) {
        if let Ok(html) = widgets::render_dom(win) {
            println!("__SOLID_DOM_START__");
            println!("{html}");
            println!("__SOLID_DOM_END__");
        }
    }
}
