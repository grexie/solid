//! Direct macOS Cocoa/AppKit + CoreGraphics surface backend for `solid-ui` (zero external crates).
//!
//! Binds directly to `libobjc.A.dylib`, `AppKit.framework`, `CoreGraphics.framework`, and
//! `Foundation.framework` so Solid desktop apps (including Honeycomb) remain tiny (`< 4 MB`)
//! with real native macOS windows, Retina HiDPI presentation, mouse/scroll/keyboard events,
//! cursor changes, and system clipboard support.

#![allow(non_camel_case_types, non_snake_case, dead_code)]

use crate::surface::{
    modifiers, CursorIcon, InputEvent, InputKind, MouseButton, NativeChromeEvent,
    NativeChromeState, Rect, SurfaceBackend, SurfaceInfo,
};
use std::collections::{HashMap, VecDeque};
use std::ffi::{c_char, c_void, CStr, CString};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, OnceLock};

type id = *mut c_void;
type Class = *mut c_void;
type SEL = *mut c_void;
type BOOL = i8;
type NSUInteger = usize;
type NSInteger = isize;
type CGFloat = f64;

const YES: BOOL = 1;
const NO: BOOL = 0;

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct NSPoint {
    x: CGFloat,
    y: CGFloat,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct NSSize {
    width: CGFloat,
    height: CGFloat,
}

#[repr(C)]
#[derive(Clone, Copy, Debug, Default)]
struct NSRect {
    origin: NSPoint,
    size: NSSize,
}

#[link(name = "objc", kind = "dylib")]
extern "C" {
    fn objc_getClass(name: *const c_char) -> Class;
    fn sel_registerName(name: *const c_char) -> SEL;
    fn objc_allocateClassPair(superclass: Class, name: *const c_char, extra_bytes: usize) -> Class;
    fn class_addMethod(cls: Class, name: SEL, imp: *const c_void, types: *const c_char) -> BOOL;
    fn objc_registerClassPair(cls: Class);
    fn objc_msgSend();
}

#[link(name = "AppKit", kind = "framework")]
extern "C" {
    static NSDefaultRunLoopMode: id;
}

#[link(name = "CoreGraphics", kind = "framework")]
extern "C" {
    fn CGColorSpaceCreateDeviceRGB() -> *mut c_void;
    fn CGColorSpaceRelease(space: *mut c_void);
    fn CGDataProviderCreateWithData(
        info: *mut c_void,
        data: *const c_void,
        size: usize,
        release_data: Option<extern "C" fn(*mut c_void, *const c_void, usize)>,
    ) -> *mut c_void;
    fn CGDataProviderRelease(provider: *mut c_void);
    fn CGImageCreate(
        width: usize,
        height: usize,
        bits_per_component: usize,
        bits_per_pixel: usize,
        bytes_per_row: usize,
        space: *mut c_void,
        bitmap_info: u32,
        provider: *mut c_void,
        decode: *const CGFloat,
        should_interpolate: bool,
        intent: u32,
    ) -> *mut c_void;
    fn CGImageRelease(image: *mut c_void);
    fn CGContextDrawImage(ctx: *mut c_void, rect: NSRect, image: *mut c_void);
    fn CGContextSaveGState(ctx: *mut c_void);
    fn CGContextRestoreGState(ctx: *mut c_void);
    fn CGContextTranslateCTM(ctx: *mut c_void, tx: CGFloat, ty: CGFloat);
    fn CGContextScaleCTM(ctx: *mut c_void, sx: CGFloat, sy: CGFloat);
}

#[inline]
unsafe fn sel(name: &str) -> SEL {
    let c = CString::new(name).unwrap();
    sel_registerName(c.as_ptr())
}

#[inline]
unsafe fn cls(name: &str) -> Class {
    let c = CString::new(name).unwrap();
    objc_getClass(c.as_ptr())
}

#[inline]
unsafe fn msg0_id(obj: id, s: SEL) -> id {
    let f: extern "C" fn(id, SEL) -> id = std::mem::transmute(objc_msgSend as *const c_void);
    f(obj, s)
}

#[inline]
unsafe fn msg0_void(obj: id, s: SEL) {
    let f: extern "C" fn(id, SEL) = std::mem::transmute(objc_msgSend as *const c_void);
    f(obj, s)
}

#[inline]
unsafe fn msg0_bool(obj: id, s: SEL) -> BOOL {
    let f: extern "C" fn(id, SEL) -> BOOL = std::mem::transmute(objc_msgSend as *const c_void);
    f(obj, s)
}

#[inline]
unsafe fn msg0_usize(obj: id, s: SEL) -> NSUInteger {
    let f: extern "C" fn(id, SEL) -> NSUInteger = std::mem::transmute(objc_msgSend as *const c_void);
    f(obj, s)
}

#[inline]
unsafe fn msg0_f64(obj: id, s: SEL) -> CGFloat {
    let f: extern "C" fn(id, SEL) -> CGFloat = std::mem::transmute(objc_msgSend as *const c_void);
    f(obj, s)
}

#[inline]
unsafe fn msg0_u16(obj: id, s: SEL) -> u16 {
    let f: extern "C" fn(id, SEL) -> u16 = std::mem::transmute(objc_msgSend as *const c_void);
    f(obj, s)
}

#[inline]
unsafe fn msg0_point(obj: id, s: SEL) -> NSPoint {
    let f: extern "C" fn(id, SEL) -> NSPoint = std::mem::transmute(objc_msgSend as *const c_void);
    f(obj, s)
}

#[inline]
unsafe fn msg0_rect(obj: id, s: SEL) -> NSRect {
    #[cfg(target_arch = "aarch64")]
    {
        let f: extern "C" fn(id, SEL) -> NSRect =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, s)
    }
    #[cfg(not(target_arch = "aarch64"))]
    {
        let f: extern "C" fn(id, SEL) -> NSRect =
            std::mem::transmute(objc_msgSend as *const c_void);
        f(obj, s)
    }
}

#[inline]
unsafe fn msg1_id(obj: id, s: SEL, a: id) -> id {
    let f: extern "C" fn(id, SEL, id) -> id = std::mem::transmute(objc_msgSend as *const c_void);
    f(obj, s, a)
}

#[inline]
unsafe fn msg1_void_id(obj: id, s: SEL, a: id) {
    let f: extern "C" fn(id, SEL, id) = std::mem::transmute(objc_msgSend as *const c_void);
    f(obj, s, a)
}

#[inline]
unsafe fn msg1_void_bool(obj: id, s: SEL, a: BOOL) {
    let f: extern "C" fn(id, SEL, BOOL) = std::mem::transmute(objc_msgSend as *const c_void);
    f(obj, s, a)
}

#[inline]
unsafe fn msg1_bool_isize(obj: id, s: SEL, a: NSInteger) -> BOOL {
    let f: extern "C" fn(id, SEL, NSInteger) -> BOOL =
        std::mem::transmute(objc_msgSend as *const c_void);
    f(obj, s, a)
}

unsafe fn nsstring(s: &str) -> id {
    let c = CString::new(s).unwrap_or_else(|_| CString::new("").unwrap());
    let f: extern "C" fn(Class, SEL, *const c_char) -> id =
        std::mem::transmute(objc_msgSend as *const c_void);
    f(cls("NSString"), sel("stringWithUTF8String:"), c.as_ptr())
}

unsafe fn nsstring_to_rust(ns: id) -> String {
    if ns.is_null() {
        return String::new();
    }
    let f: extern "C" fn(id, SEL) -> *const c_char =
        std::mem::transmute(objc_msgSend as *const c_void);
    let ptr = f(ns, sel("UTF8String"));
    if ptr.is_null() {
        String::new()
    } else {
        CStr::from_ptr(ptr).to_string_lossy().into_owned()
    }
}

struct SharedFramebuffer {
    width: u32,
    height: u32,
    rgba: Vec<u8>,
}

const NATIVE_TOOLBAR_H: u32 = 44;

static VIEW_BUFFERS: OnceLock<Mutex<HashMap<usize, SharedFramebuffer>>> = OnceLock::new();
static CHROME_EVENTS: OnceLock<Mutex<HashMap<u64, VecDeque<NativeChromeEvent>>>> = OnceLock::new();
static TARGET_TO_WIN: OnceLock<Mutex<HashMap<usize, u64>>> = OnceLock::new();

fn view_buffers() -> &'static Mutex<HashMap<usize, SharedFramebuffer>> {
    VIEW_BUFFERS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn chrome_events() -> &'static Mutex<HashMap<u64, VecDeque<NativeChromeEvent>>> {
    CHROME_EVENTS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn target_to_win() -> &'static Mutex<HashMap<usize, u64>> {
    TARGET_TO_WIN.get_or_init(|| Mutex::new(HashMap::new()))
}

extern "C" fn solid_chrome_on_back(this: id, _cmd: SEL, _sender: id) {
    if let Some(&wid) = target_to_win().lock().unwrap().get(&(this as usize)) {
        chrome_events().lock().unwrap().entry(wid).or_default().push_back(NativeChromeEvent::Back);
    }
}

extern "C" fn solid_chrome_on_forward(this: id, _cmd: SEL, _sender: id) {
    if let Some(&wid) = target_to_win().lock().unwrap().get(&(this as usize)) {
        chrome_events().lock().unwrap().entry(wid).or_default().push_back(NativeChromeEvent::Forward);
    }
}

extern "C" fn solid_chrome_on_reload(this: id, _cmd: SEL, _sender: id) {
    if let Some(&wid) = target_to_win().lock().unwrap().get(&(this as usize)) {
        chrome_events().lock().unwrap().entry(wid).or_default().push_back(NativeChromeEvent::Reload);
    }
}

extern "C" fn solid_chrome_on_new_tab(this: id, _cmd: SEL, _sender: id) {
    if let Some(&wid) = target_to_win().lock().unwrap().get(&(this as usize)) {
        chrome_events().lock().unwrap().entry(wid).or_default().push_back(NativeChromeEvent::NewTab);
    }
}

extern "C" fn solid_chrome_on_url_submit(this: id, _cmd: SEL, sender: id) {
    unsafe {
        if let Some(&wid) = target_to_win().lock().unwrap().get(&(this as usize)) {
            let s = msg0_id(sender, sel("stringValue"));
            let url = nsstring_to_rust(s);
            chrome_events()
                .lock()
                .unwrap()
                .entry(wid)
                .or_default()
                .push_back(NativeChromeEvent::Navigate(url));
        }
    }
}

fn ensure_chrome_target_class() -> Class {
    static TARGET_INIT: OnceLock<usize> = OnceLock::new();
    let ptr = *TARGET_INIT.get_or_init(|| unsafe {
        let name = CString::new("SolidChromeTarget").unwrap();
        let existing = objc_getClass(name.as_ptr());
        if !existing.is_null() {
            return existing as usize;
        }
        let new_cls = objc_allocateClassPair(cls("NSObject"), name.as_ptr(), 0);
        let types = CString::new("v@:@").unwrap();
        class_addMethod(new_cls, sel("onBack:"), solid_chrome_on_back as *const c_void, types.as_ptr());
        class_addMethod(new_cls, sel("onForward:"), solid_chrome_on_forward as *const c_void, types.as_ptr());
        class_addMethod(new_cls, sel("onReload:"), solid_chrome_on_reload as *const c_void, types.as_ptr());
        class_addMethod(new_cls, sel("onNewTab:"), solid_chrome_on_new_tab as *const c_void, types.as_ptr());
        class_addMethod(new_cls, sel("onUrlSubmit:"), solid_chrome_on_url_submit as *const c_void, types.as_ptr());
        objc_registerClassPair(new_cls);
        new_cls as usize
    });
    ptr as Class
}

extern "C" fn solid_view_is_flipped(_self: id, _cmd: SEL) -> BOOL {
    YES
}

extern "C" fn solid_view_accepts_first_responder(_self: id, _cmd: SEL) -> BOOL {
    YES
}

extern "C" fn solid_view_draw_rect(this: id, _cmd: SEL, _dirty: NSRect) {
    unsafe {
        let ctx_obj = msg0_id(cls("NSGraphicsContext") as id, sel("currentContext"));
        if ctx_obj.is_null() {
            return;
        }
        let cg_ctx = msg0_id(ctx_obj, sel("CGContext"));
        if cg_ctx.is_null() {
            return;
        }
        let bounds = msg0_rect(this, sel("bounds"));
        let guard = view_buffers().lock().unwrap();
        let Some(fb) = guard.get(&(this as usize)) else {
            return;
        };
        if fb.width == 0 || fb.height == 0 || fb.rgba.len() < (fb.width as usize * fb.height as usize * 4) {
            return;
        }
        let space = CGColorSpaceCreateDeviceRGB();
        let provider = CGDataProviderCreateWithData(
            std::ptr::null_mut(),
            fb.rgba.as_ptr() as *const c_void,
            fb.rgba.len(),
            None,
        );
        // kCGBitmapByteOrder32Big (4 << 12) | kCGImageAlphaPremultipliedLast (1) -> RGBA8888
        const BITMAP_INFO_RGBA: u32 = (4 << 12) | 1;
        let image = CGImageCreate(
            fb.width as usize,
            fb.height as usize,
            8,
            32,
            (fb.width as usize) * 4,
            space,
            BITMAP_INFO_RGBA,
            provider,
            std::ptr::null(),
            false,
            0,
        );
        if !image.is_null() {
            CGContextSaveGState(cg_ctx);
            // View is flipped (y increases downwards), flip CTM back for CGContextDrawImage
            CGContextTranslateCTM(cg_ctx, 0.0, bounds.size.height);
            CGContextScaleCTM(cg_ctx, 1.0, -1.0);
            CGContextDrawImage(
                cg_ctx,
                NSRect {
                    origin: NSPoint { x: 0.0, y: 0.0 },
                    size: bounds.size,
                },
                image,
            );
            CGContextRestoreGState(cg_ctx);
            CGImageRelease(image);
        }
        CGDataProviderRelease(provider);
        CGColorSpaceRelease(space);
    }
}

fn ensure_view_class() -> Class {
    static CLASS_INIT: OnceLock<usize> = OnceLock::new();
    let ptr = *CLASS_INIT.get_or_init(|| unsafe {
        let name = CString::new("SolidSurfaceView").unwrap();
        let existing = objc_getClass(name.as_ptr());
        if !existing.is_null() {
            return existing as usize;
        }
        let super_cls = cls("NSView");
        let new_cls = objc_allocateClassPair(super_cls, name.as_ptr(), 0);
        let draw_types = CString::new("v@:{CGRect={CGPoint=dd}{CGSize=dd}}").unwrap();
        let bool_types = CString::new("c@:").unwrap();
        class_addMethod(
            new_cls,
            sel("drawRect:"),
            solid_view_draw_rect as *const c_void,
            draw_types.as_ptr(),
        );
        class_addMethod(
            new_cls,
            sel("isFlipped"),
            solid_view_is_flipped as *const c_void,
            bool_types.as_ptr(),
        );
        class_addMethod(
            new_cls,
            sel("acceptsFirstResponder"),
            solid_view_accepts_first_responder as *const c_void,
            bool_types.as_ptr(),
        );
        objc_registerClassPair(new_cls);
        new_cls as usize
    });
    ptr as Class
}

struct NativeChromeWidgets {
    target: usize,
    toolbar: usize,
    btn_back: usize,
    btn_fwd: usize,
    btn_reload: usize,
    btn_newtab: usize,
    url_field: usize,
}

struct MacWindow {
    id: u64,
    ns_window: usize,
    root_view: usize,
    ns_view: usize,
    chrome: Option<NativeChromeWidgets>,
    width: u32,
    height: u32,
    scale_factor: f32,
    events: VecDeque<InputEvent>,
}

/// Direct AppKit/CoreGraphics macOS surface backend (zero external crates).
pub struct MacOsSurfaceBackend {
    next_id: AtomicU64,
    windows: Mutex<HashMap<u64, MacWindow>>,
}

unsafe impl Send for MacOsSurfaceBackend {}
unsafe impl Sync for MacOsSurfaceBackend {}

impl MacOsSurfaceBackend {
    pub fn new() -> Result<Self, String> {
        unsafe {
            let app = msg0_id(cls("NSApplication") as id, sel("sharedApplication"));
            if app.is_null() {
                return Err("NSApplication sharedApplication returned null".into());
            }
            // NSApplicationActivationPolicyRegular = 0
            msg1_bool_isize(app, sel("setActivationPolicy:"), 0);
            msg0_void(app, sel("finishLaunching"));
        }
        Ok(Self {
            next_id: AtomicU64::new(1),
            windows: Mutex::new(HashMap::new()),
        })
    }

    fn decode_modifiers(flags: NSUInteger) -> u32 {
        let mut m = modifiers::NONE;
        if (flags & (1 << 17)) != 0 {
            m |= modifiers::SHIFT;
        }
        if (flags & (1 << 18)) != 0 {
            m |= modifiers::CTRL;
        }
        if (flags & (1 << 19)) != 0 {
            m |= modifiers::ALT;
        }
        if (flags & (1 << 20)) != 0 {
            m |= modifiers::META;
        }
        m
    }

    fn map_keycode(keycode: u16, chars: &str) -> (&'static str, &'static str) {
        match keycode {
            36 | 76 => ("Enter", "Enter"),
            48 => ("Tab", "Tab"),
            51 => ("Backspace", "Backspace"),
            53 => ("Escape", "Escape"),
            117 => ("Delete", "Delete"),
            123 => ("ArrowLeft", "ArrowLeft"),
            124 => ("ArrowRight", "ArrowRight"),
            125 => ("ArrowDown", "ArrowDown"),
            126 => ("ArrowUp", "ArrowUp"),
            115 => ("Home", "Home"),
            119 => ("End", "End"),
            116 => ("PageUp", "PageUp"),
            121 => ("PageDown", "PageDown"),
            49 => (" ", "Space"),
            _ => {
                if chars.is_empty() {
                    ("Unidentified", "Unidentified")
                } else {
                    ("", "")
                }
            }
        }
    }
}

impl SurfaceBackend for MacOsSurfaceBackend {
    fn is_headless(&self) -> bool {
        false
    }

    fn platform_name(&self) -> &'static str {
        "macos-appkit"
    }

    fn create_surface(&self, title: &str, width: u32, height: u32) -> Result<u64, String> {
        let w = width.max(1);
        let h = height.max(1);
        let id_num = self.next_id.fetch_add(1, Ordering::Relaxed);
        unsafe {
            let rect = NSRect {
                origin: NSPoint { x: 120.0, y: 120.0 },
                size: NSSize {
                    width: w as CGFloat,
                    height: h as CGFloat,
                },
            };
            // Titled (1) | Closable (2) | Miniaturizable (4) | Resizable (8) = 15
            let style_mask: NSUInteger = 1 | 2 | 4 | 8;
            let backing_buffered: NSUInteger = 2;
            let alloc_win = msg0_id(cls("NSWindow") as id, sel("alloc"));
            let init_fn: extern "C" fn(id, SEL, NSRect, NSUInteger, NSUInteger, BOOL) -> id =
                std::mem::transmute(objc_msgSend as *const c_void);
            let win = init_fn(
                alloc_win,
                sel("initWithContentRect:styleMask:backing:defer:"),
                rect,
                style_mask,
                backing_buffered,
                NO,
            );
            if win.is_null() {
                return Err("failed to create NSWindow".into());
            }
            msg1_void_id(win, sel("setTitle:"), nsstring(title));
            msg1_void_bool(win, sel("setAcceptsMouseMovedEvents:"), YES);
            msg1_void_bool(win, sel("setReleasedWhenClosed:"), NO);

            let root_alloc = msg0_id(cls("NSView") as id, sel("alloc"));
            let init_view: extern "C" fn(id, SEL, NSRect) -> id =
                std::mem::transmute(objc_msgSend as *const c_void);
            let root_view = init_view(
                root_alloc,
                sel("initWithFrame:"),
                NSRect {
                    origin: NSPoint { x: 0.0, y: 0.0 },
                    size: NSSize {
                        width: w as CGFloat,
                        height: h as CGFloat,
                    },
                },
            );

            let view_cls = ensure_view_class();
            let alloc_view = msg0_id(view_cls as id, sel("alloc"));
            let view = init_view(
                alloc_view,
                sel("initWithFrame:"),
                NSRect {
                    origin: NSPoint { x: 0.0, y: 0.0 },
                    size: NSSize {
                        width: w as CGFloat,
                        height: h as CGFloat,
                    },
                },
            );
            // Disable automatic subview layout so our resize handler controls exact toolbar + surface frames
            msg1_void_bool(root_view, sel("setAutoresizesSubviews:"), NO);
            msg1_void_id(root_view, sel("addSubview:"), view);
            msg1_void_id(win, sel("setContentView:"), root_view);
            msg1_void_id(win, sel("makeFirstResponder:"), view);
            msg0_void(win, sel("center"));
            msg1_void_id(win, sel("makeKeyAndOrderFront:"), std::ptr::null_mut());

            let app = msg0_id(cls("NSApplication") as id, sel("sharedApplication"));
            msg1_void_bool(app, sel("activateIgnoringOtherApps:"), YES);

            let scale = msg0_f64(win, sel("backingScaleFactor")) as f32;
            let scale_factor = if scale > 0.0 { scale } else { 1.0 };

            let pw = ((w as f32) * scale_factor).round() as u32;
            let ph = ((h as f32) * scale_factor).round() as u32;
            view_buffers().lock().unwrap().insert(
                view as usize,
                SharedFramebuffer {
                    width: pw,
                    height: ph,
                    rgba: vec![255; (pw as usize) * (ph as usize) * 4],
                },
            );

            self.windows.lock().unwrap().insert(
                id_num,
                MacWindow {
                    id: id_num,
                    ns_window: win as usize,
                    root_view: root_view as usize,
                    ns_view: view as usize,
                    chrome: None,
                    width: w,
                    height: h,
                    scale_factor,
                    events: VecDeque::new(),
                },
            );
        }
        Ok(id_num)
    }

    fn destroy_surface(&self, window_id: u64) -> Result<(), String> {
        let win = self
            .windows
            .lock()
            .unwrap()
            .remove(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?;
        view_buffers().lock().unwrap().remove(&win.ns_view);
        unsafe {
            msg0_void(win.ns_window as id, sel("close"));
        }
        Ok(())
    }

    fn surface_info(&self, window_id: u64) -> Result<SurfaceInfo, String> {
        let guard = self.windows.lock().unwrap();
        let w = guard
            .get(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?;
        Ok(SurfaceInfo {
            window_id: w.id,
            width: w.width,
            height: w.height,
            scale_factor: w.scale_factor,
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
        let expected = (width as usize) * (height as usize) * 4;
        if rgba.len() < expected {
            return Err("rgba buffer too small".into());
        }
        let view_ptr = {
            let guard = self.windows.lock().unwrap();
            let w = guard
                .get(&window_id)
                .ok_or_else(|| format!("surface {window_id} not found"))?;
            w.ns_view
        };
        {
            let mut bufs = view_buffers().lock().unwrap();
            let fb = bufs.entry(view_ptr).or_insert_with(|| SharedFramebuffer {
                width,
                height,
                rgba: vec![255; expected],
            });
            if fb.width != width || fb.height != height || dirty.is_none() {
                fb.width = width;
                fb.height = height;
                fb.rgba.resize(expected, 255);
                fb.rgba.copy_from_slice(&rgba[..expected]);
            } else if let Some(r) = dirty {
                let x0 = r.x.min(width);
                let y0 = r.y.min(height);
                let x1 = r.x.saturating_add(r.width).min(width);
                let y1 = r.y.saturating_add(r.height).min(height);
                let stride = (width as usize) * 4;
                let row_bytes = ((x1 - x0) as usize) * 4;
                for y in y0..y1 {
                    let off = (y as usize) * stride + (x0 as usize) * 4;
                    fb.rgba[off..off + row_bytes].copy_from_slice(&rgba[off..off + row_bytes]);
                }
            }
        }
        unsafe {
            msg1_void_bool(view_ptr as id, sel("setNeedsDisplay:"), YES);
            msg0_void(view_ptr as id, sel("displayIfNeeded"));
        }
        Ok(())
    }

    fn read_rgba(&self, window_id: u64) -> Result<Vec<u8>, String> {
        let view_ptr = {
            let guard = self.windows.lock().unwrap();
            let w = guard
                .get(&window_id)
                .ok_or_else(|| format!("surface {window_id} not found"))?;
            w.ns_view
        };
        let bufs = view_buffers().lock().unwrap();
        let fb = bufs
            .get(&view_ptr)
            .ok_or_else(|| "framebuffer missing".to_string())?;
        Ok(fb.rgba.clone())
    }

    fn poll_input(&self, window_id: u64) -> Result<Option<InputEvent>, String> {
        let mut guard = self.windows.lock().unwrap();
        let w = guard
            .get_mut(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?;
        Ok(w.events.pop_front())
    }

    fn pump_events(&self) -> bool {
        unsafe {
            let app = msg0_id(cls("NSApplication") as id, sel("sharedApplication"));
            let distant_past = msg0_id(cls("NSDate") as id, sel("distantPast"));
            let next_ev_fn: extern "C" fn(id, SEL, NSUInteger, id, id, BOOL) -> id =
                std::mem::transmute(objc_msgSend as *const c_void);

            loop {
                let ev = next_ev_fn(
                    app,
                    sel("nextEventMatchingMask:untilDate:inMode:dequeue:"),
                    usize::MAX,
                    distant_past,
                    NSDefaultRunLoopMode,
                    YES,
                );
                if ev.is_null() {
                    break;
                }
                let ev_type = msg0_usize(ev, sel("type"));
                let ev_win = msg0_id(ev, sel("window")) as usize;
                let mods = Self::decode_modifiers(msg0_usize(ev, sel("modifierFlags")));

                {
                    let mut guard = self.windows.lock().unwrap();
                    if let Some(w) = guard.values_mut().find(|w| w.ns_window == ev_win) {
                        let pt = msg0_point(ev, sel("locationInWindow"));
                        let top_h = if w.chrome.is_some() { NATIVE_TOOLBAR_H as f32 } else { 0.0 };
                        let root_h = w.height as f32 + top_h;
                        let x = pt.x as f32;
                        let y = (root_h - pt.y as f32) - top_h;
                        // Only route clicks inside the web surface view (above y=0) so native Cocoa toolbar handles its own clicks!
                        let in_surface = y >= 0.0;
                        match ev_type {
                            1 if in_surface => w.events.push_back(InputEvent::pointer_down(w.id, x, y, MouseButton::Left, mods)),
                            2 if in_surface => w.events.push_back(InputEvent::pointer_up(w.id, x, y, MouseButton::Left, mods)),
                            3 if in_surface => w.events.push_back(InputEvent::pointer_down(w.id, x, y, MouseButton::Right, mods)),
                            4 if in_surface => w.events.push_back(InputEvent::pointer_up(w.id, x, y, MouseButton::Right, mods)),
                            5 | 6 | 7 if in_surface => w.events.push_back(InputEvent::pointer_move(w.id, x, y, mods)),
                            22 => {
                                let precise = msg0_bool(ev, sel("hasPreciseScrollingDeltas")) != 0;
                                let scale = if precise { 1.0f32 } else { 24.0f32 };
                                let dx = msg0_f64(ev, sel("scrollingDeltaX")) as f32 * scale;
                                let dy = msg0_f64(ev, sel("scrollingDeltaY")) as f32 * scale;
                                w.events.push_back(InputEvent::wheel(w.id, x, y.max(0.0), -dx, -dy));
                            }
                            10 => {
                                // Only intercept keyDown if firstResponder is our surface view (not the native NSTextField!)
                                let fr = msg0_id(w.ns_window as id, sel("firstResponder")) as usize;
                                if fr == w.ns_view {
                                    let keycode = msg0_u16(ev, sel("keyCode"));
                                    let chars_ns = msg0_id(ev, sel("characters"));
                                    let chars = nsstring_to_rust(chars_ns);
                                    let (mapped_key, mapped_code) = Self::map_keycode(keycode, &chars);
                                    let key = if mapped_key.is_empty() { chars.clone() } else { mapped_key.to_string() };
                                    let code = if mapped_code.is_empty() { format!("Key{}", chars.to_uppercase()) } else { mapped_code.to_string() };
                                    let printable = chars.chars().filter(|c| !c.is_control()).collect::<String>();
                                    w.events.push_back(InputEvent::key_down(w.id, &key, &code, &printable, mods));
                                    if !printable.is_empty() && (mods & (modifiers::CTRL | modifiers::META)) == 0 {
                                        w.events.push_back(InputEvent::text_input(w.id, &printable));
                                    }
                                }
                            }
                            _ => {}
                        }
                    }
                }
                // Always forward to AppKit so native Cocoa NSTextField, NSButtons, Cmd+C/V/Q work natively!
                msg1_void_id(app, sel("sendEvent:"), ev);
            }
            msg0_void(app, sel("updateWindows"));

            // Detect window resizes, HiDPI scale changes, and closures
            let mut guard = self.windows.lock().unwrap();
            let mut any_open = false;
            for w in guard.values_mut() {
                let visible = msg0_bool(w.ns_window as id, sel("isVisible")) != 0;
                if !visible {
                    w.events.push_back(InputEvent::empty(w.id, InputKind::Close));
                    continue;
                }
                any_open = true;
                // Query contentLayoutRect directly from NSWindow (always up-to-date on live resize!)
                let content_rect = msg0_rect(w.ns_window as id, sel("contentLayoutRect"));
                let rw = (content_rect.size.width.round() as u32).max(1);
                let rh = (content_rect.size.height.round() as u32).max(1);
                let top_h = if w.chrome.is_some() { NATIVE_TOOLBAR_H } else { 0 };
                let nw = rw;
                let nh = rh.saturating_sub(top_h).max(1);
                let scale = msg0_f64(w.ns_window as id, sel("backingScaleFactor")) as f32;
                let new_scale = if scale > 0.0 { scale } else { 1.0 };
                if nw != w.width || nh != w.height || (new_scale - w.scale_factor).abs() > 0.01 {
                    w.width = nw;
                    w.height = nh;
                    w.scale_factor = new_scale;
                    let set_frame: extern "C" fn(id, SEL, NSRect) =
                        std::mem::transmute(objc_msgSend as *const c_void);
                    set_frame(
                        w.root_view as id,
                        sel("setFrame:"),
                        NSRect {
                            origin: NSPoint { x: 0.0, y: 0.0 },
                            size: NSSize { width: rw as CGFloat, height: rh as CGFloat },
                        },
                    );
                    set_frame(
                        w.ns_view as id,
                        sel("setFrame:"),
                        NSRect {
                            origin: NSPoint { x: 0.0, y: 0.0 },
                            size: NSSize { width: nw as CGFloat, height: nh as CGFloat },
                        },
                    );
                    if let Some(ref c) = w.chrome {
                        set_frame(
                            c.toolbar as id,
                            sel("setFrame:"),
                            NSRect {
                                origin: NSPoint { x: 0.0, y: nh as CGFloat },
                                size: NSSize { width: nw as CGFloat, height: top_h as CGFloat },
                            },
                        );
                        let field_w = (nw as CGFloat - 156.0).max(120.0);
                        set_frame(
                            c.url_field as id,
                            sel("setFrame:"),
                            NSRect {
                                origin: NSPoint { x: 110.0, y: 9.0 },
                                size: NSSize { width: field_w, height: 26.0 },
                            },
                        );
                        set_frame(
                            c.btn_newtab as id,
                            sel("setFrame:"),
                            NSRect {
                                origin: NSPoint { x: nw as CGFloat - 38.0, y: 8.0 },
                                size: NSSize { width: 28.0, height: 28.0 },
                            },
                        );
                    }
                    msg1_void_bool(w.ns_view as id, sel("setNeedsDisplay:"), YES);
                    w.events.push_back(InputEvent::resize(w.id, nw, nh, w.scale_factor));
                }
            }
            any_open
        }
    }

    fn set_title(&self, window_id: u64, title: &str) -> Result<(), String> {
        let win_ptr = {
            let guard = self.windows.lock().unwrap();
            let w = guard
                .get(&window_id)
                .ok_or_else(|| format!("surface {window_id} not found"))?;
            w.ns_window
        };
        unsafe {
            msg1_void_id(win_ptr as id, sel("setTitle:"), nsstring(title));
        }
        Ok(())
    }

    fn set_cursor(&self, _window_id: u64, cursor: CursorIcon) -> Result<(), String> {
        unsafe {
            let selector = match cursor {
                CursorIcon::Pointer => "pointingHandCursor",
                CursorIcon::Text => "IBeamCursor",
                CursorIcon::Crosshair => "crosshairCursor",
                CursorIcon::Grab => "openHandCursor",
                CursorIcon::Grabbing => "closedHandCursor",
                CursorIcon::NotAllowed => "operationNotAllowedCursor",
                CursorIcon::ColResize => "resizeLeftRightCursor",
                CursorIcon::RowResize => "resizeUpDownCursor",
                _ => "arrowCursor",
            };
            let c = msg0_id(cls("NSCursor") as id, sel(selector));
            if !c.is_null() {
                msg0_void(c, sel("set"));
            }
        }
        Ok(())
    }

    fn get_clipboard(&self) -> Result<String, String> {
        unsafe {
            let pb = msg0_id(cls("NSPasteboard") as id, sel("generalPasteboard"));
            let s = msg1_id(pb, sel("stringForType:"), nsstring("public.utf8-plain-text"));
            Ok(nsstring_to_rust(s))
        }
    }

    fn set_clipboard(&self, text: &str) -> Result<(), String> {
        unsafe {
            let pb = msg0_id(cls("NSPasteboard") as id, sel("generalPasteboard"));
            msg0_void(pb, sel("clearContents"));
            let f: extern "C" fn(id, SEL, id, id) -> BOOL =
                std::mem::transmute(objc_msgSend as *const c_void);
            f(
                pb,
                sel("setString:forType:"),
                nsstring(text),
                nsstring("public.utf8-plain-text"),
            );
        }
        Ok(())
    }

    fn inject_input(&self, event: InputEvent) -> Result<(), String> {
        let mut guard = self.windows.lock().unwrap();
        let w = guard
            .get_mut(&event.window_id)
            .ok_or_else(|| format!("surface {} not found", event.window_id))?;
        w.events.push_back(event);
        Ok(())
    }

    fn enable_native_chrome(&self, window_id: u64) -> Result<u32, String> {
        let mut guard = self.windows.lock().unwrap();
        let w = guard
            .get_mut(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?;
        if w.chrome.is_some() {
            return Ok(NATIVE_TOOLBAR_H);
        }
        unsafe {
            let init_frame: extern "C" fn(id, SEL, NSRect) -> id =
                std::mem::transmute(objc_msgSend as *const c_void);
            let set_frame: extern "C" fn(id, SEL, NSRect) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let set_bezel: extern "C" fn(id, SEL, NSUInteger) =
                std::mem::transmute(objc_msgSend as *const c_void);
            let set_action: extern "C" fn(id, SEL, SEL) =
                std::mem::transmute(objc_msgSend as *const c_void);

            let new_h = w.height.saturating_sub(NATIVE_TOOLBAR_H).max(64);
            w.height = new_h;
            set_frame(
                w.ns_view as id,
                sel("setFrame:"),
                NSRect {
                    origin: NSPoint { x: 0.0, y: 0.0 },
                    size: NSSize { width: w.width as CGFloat, height: new_h as CGFloat },
                },
            );

            // Native macOS NSVisualEffectView vibrancy toolbar!
            let tb_alloc = msg0_id(cls("NSVisualEffectView") as id, sel("alloc"));
            let toolbar = init_frame(
                tb_alloc,
                sel("initWithFrame:"),
                NSRect {
                    origin: NSPoint { x: 0.0, y: new_h as CGFloat },
                    size: NSSize { width: w.width as CGFloat, height: NATIVE_TOOLBAR_H as CGFloat },
                },
            );
            // NSVisualEffectMaterialTitlebar = 3
            let set_mat: extern "C" fn(id, SEL, NSInteger) =
                std::mem::transmute(objc_msgSend as *const c_void);
            set_mat(toolbar, sel("setMaterial:"), 3);

            let target_cls = ensure_chrome_target_class();
            let target = msg0_id(msg0_id(target_cls as id, sel("alloc")), sel("init"));
            target_to_win().lock().unwrap().insert(target as usize, window_id);

            let make_btn = |x: f64, title: &str, action: &str| -> id {
                let b = init_frame(
                    msg0_id(cls("NSButton") as id, sel("alloc")),
                    sel("initWithFrame:"),
                    NSRect {
                        origin: NSPoint { x, y: 8.0 },
                        size: NSSize { width: 28.0, height: 28.0 },
                    },
                );
                msg1_void_id(b, sel("setTitle:"), nsstring(title));
                set_bezel(b, sel("setBezelStyle:"), 11); // NSBezelStyleTexturedRounded
                msg1_void_id(b, sel("setTarget:"), target);
                set_action(b, sel("setAction:"), sel(action));
                msg1_void_id(toolbar, sel("addSubview:"), b);
                b
            };

            let btn_back = make_btn(10.0, "‹", "onBack:");
            let btn_fwd = make_btn(42.0, "›", "onForward:");
            let btn_reload = make_btn(74.0, "↻", "onReload:");
            let btn_newtab = make_btn(w.width as f64 - 38.0, "+", "onNewTab:");

            // Native macOS NSTextField rounded address bar (full Cmd+C/V/A, IME, selection!)
            let field_w = (w.width as f64 - 156.0).max(120.0);
            let url_field = init_frame(
                msg0_id(cls("NSTextField") as id, sel("alloc")),
                sel("initWithFrame:"),
                NSRect {
                    origin: NSPoint { x: 110.0, y: 9.0 },
                    size: NSSize { width: field_w, height: 26.0 },
                },
            );
            set_bezel(url_field, sel("setBezelStyle:"), 1); // NSTextFieldRoundedBezel
            msg1_void_id(url_field, sel("setPlaceholderString:"), nsstring("Search or enter website name"));
            msg1_void_id(url_field, sel("setTarget:"), target);
            set_action(url_field, sel("setAction:"), sel("onUrlSubmit:"));
            msg1_void_id(toolbar, sel("addSubview:"), url_field);

            msg1_void_id(w.root_view as id, sel("addSubview:"), toolbar);

            w.chrome = Some(NativeChromeWidgets {
                target: target as usize,
                toolbar: toolbar as usize,
                btn_back: btn_back as usize,
                btn_fwd: btn_fwd as usize,
                btn_reload: btn_reload as usize,
                btn_newtab: btn_newtab as usize,
                url_field: url_field as usize,
            });
        }
        Ok(NATIVE_TOOLBAR_H)
    }

    fn update_native_chrome(&self, window_id: u64, state: &NativeChromeState) -> Result<(), String> {
        let guard = self.windows.lock().unwrap();
        let Some(w) = guard.get(&window_id) else { return Ok(()) };
        let Some(ref c) = w.chrome else { return Ok(()) };
        unsafe {
            msg1_void_id(c.url_field as id, sel("setStringValue:"), nsstring(&state.url));
            msg1_void_bool(c.btn_back as id, sel("setEnabled:"), if state.can_go_back { YES } else { NO });
            msg1_void_bool(c.btn_fwd as id, sel("setEnabled:"), if state.can_go_forward { YES } else { NO });
        }
        Ok(())
    }

    fn poll_chrome_event(&self, window_id: u64) -> Result<Option<NativeChromeEvent>, String> {
        Ok(chrome_events()
            .lock()
            .unwrap()
            .get_mut(&window_id)
            .and_then(|q| q.pop_front()))
    }
}
