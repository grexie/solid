//! Direct Win32 User32 + GDI32 surface backend for `solid-ui` (zero external crates).

#![cfg(target_os = "windows")]
#![allow(non_snake_case, non_camel_case_types, dead_code)]

use crate::surface::{
    CursorIcon, HeadlessSurfaceBackend, InputEvent, Rect, SurfaceBackend, SurfaceInfo,
};
use std::collections::{HashMap, VecDeque};
use std::ffi::c_void;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;

type HWND = *mut c_void;
type HDC = *mut c_void;
type HINSTANCE = *mut c_void;
type WPARAM = usize;
type LPARAM = isize;
type LRESULT = isize;

#[repr(C)]
struct BITMAPINFOHEADER {
    biSize: u32,
    biWidth: i32,
    biHeight: i32,
    biPlanes: u16,
    biBitCount: u16,
    biCompression: u32,
    biSizeImage: u32,
    biXPelsPerMeter: i32,
    biYPelsPerMeter: i32,
    biClrUsed: u32,
    biClrImportant: u32,
}

#[repr(C)]
struct BITMAPINFO {
    bmiHeader: BITMAPINFOHEADER,
    bmiColors: [u32; 1],
}

#[repr(C)]
struct MSG {
    hwnd: HWND,
    message: u32,
    wParam: WPARAM,
    lParam: LPARAM,
    time: u32,
    pt_x: i32,
    pt_y: i32,
}

#[link(name = "user32")]
extern "system" {
    fn CreateWindowExW(
        ex_style: u32,
        class_name: *const u16,
        window_name: *const u16,
        style: u32,
        x: i32,
        y: i32,
        width: i32,
        height: i32,
        parent: HWND,
        menu: *mut c_void,
        instance: HINSTANCE,
        param: *mut c_void,
    ) -> HWND;
    fn DestroyWindow(hwnd: HWND) -> i32;
    fn ShowWindow(hwnd: HWND, cmd: i32) -> i32;
    fn SetWindowTextW(hwnd: HWND, text: *const u16) -> i32;
    fn GetDC(hwnd: HWND) -> HDC;
    fn ReleaseDC(hwnd: HWND, hdc: HDC) -> i32;
    fn PeekMessageW(msg: *mut MSG, hwnd: HWND, min: u32, max: u32, remove: u32) -> i32;
    fn TranslateMessage(msg: *const MSG) -> i32;
    fn DispatchMessageW(msg: *const MSG) -> LRESULT;
    fn IsWindow(hwnd: HWND) -> i32;
}

#[link(name = "gdi32")]
extern "system" {
    fn StretchDIBits(
        hdc: HDC,
        x_dest: i32,
        y_dest: i32,
        dest_w: i32,
        dest_h: i32,
        x_src: i32,
        y_src: i32,
        src_w: i32,
        src_h: i32,
        bits: *const c_void,
        bmi: *const BITMAPINFO,
        usage: u32,
        rop: u32,
    ) -> i32;
}

fn wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

struct Win32Window {
    hwnd: usize,
    width: u32,
    height: u32,
    rgba: Vec<u8>,
    bgra: Vec<u8>,
    events: VecDeque<InputEvent>,
}

pub struct Win32SurfaceBackend {
    next_id: AtomicU64,
    windows: Mutex<HashMap<u64, Win32Window>>,
    fallback: HeadlessSurfaceBackend,
}

unsafe impl Send for Win32SurfaceBackend {}
unsafe impl Sync for Win32SurfaceBackend {}

impl Win32SurfaceBackend {
    pub fn new() -> Result<Self, String> {
        Ok(Self {
            next_id: AtomicU64::new(1),
            windows: Mutex::new(HashMap::new()),
            fallback: HeadlessSurfaceBackend::new(),
        })
    }
}

impl SurfaceBackend for Win32SurfaceBackend {
    fn is_headless(&self) -> bool {
        false
    }

    fn platform_name(&self) -> &'static str {
        "windows-win32"
    }

    fn create_surface(&self, title: &str, width: u32, height: u32) -> Result<u64, String> {
        let w = width.max(1);
        let h = height.max(1);
        let cls = wide("STATIC");
        let title_w = wide(title);
        let hwnd = unsafe {
            CreateWindowExW(
                0,
                cls.as_ptr(),
                title_w.as_ptr(),
                0x00CF0000 | 0x10000000, // WS_OVERLAPPEDWINDOW | WS_VISIBLE
                100,
                100,
                w as i32,
                h as i32,
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
            )
        };
        if hwnd.is_null() {
            return Err("CreateWindowExW failed".into());
        }
        unsafe {
            ShowWindow(hwnd, 5);
        }
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let len = (w as usize) * (h as usize) * 4;
        self.windows.lock().unwrap().insert(
            id,
            Win32Window {
                hwnd: hwnd as usize,
                width: w,
                height: h,
                rgba: vec![255; len],
                bgra: vec![255; len],
                events: VecDeque::new(),
            },
        );
        Ok(id)
    }

    fn destroy_surface(&self, window_id: u64) -> Result<(), String> {
        let w = self
            .windows
            .lock()
            .unwrap()
            .remove(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?;
        unsafe {
            DestroyWindow(w.hwnd as HWND);
        }
        Ok(())
    }

    fn surface_info(&self, window_id: u64) -> Result<SurfaceInfo, String> {
        let g = self.windows.lock().unwrap();
        let w = g
            .get(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?;
        Ok(SurfaceInfo {
            window_id,
            width: w.width,
            height: w.height,
            scale_factor: 1.0,
            pixel_format: "rgba8888".into(),
        })
    }

    fn present_rgba(
        &self,
        window_id: u64,
        width: u32,
        height: u32,
        rgba: &[u8],
        _dirty: Option<Rect>,
    ) -> Result<(), String> {
        let expected = (width as usize) * (height as usize) * 4;
        if rgba.len() < expected {
            return Err("rgba buffer too small".into());
        }
        let mut g = self.windows.lock().unwrap();
        let w = g
            .get_mut(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?;
        w.width = width;
        w.height = height;
        w.rgba.resize(expected, 255);
        w.rgba.copy_from_slice(&rgba[..expected]);
        w.bgra.resize(expected, 255);
        for (src, dst) in rgba[..expected].chunks_exact(4).zip(w.bgra.chunks_exact_mut(4)) {
            dst[0] = src[2];
            dst[1] = src[1];
            dst[2] = src[0];
            dst[3] = src[3];
        }
        let bmi = BITMAPINFO {
            bmiHeader: BITMAPINFOHEADER {
                biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
                biWidth: width as i32,
                biHeight: -(height as i32),
                biPlanes: 1,
                biBitCount: 32,
                biCompression: 0,
                biSizeImage: expected as u32,
                biXPelsPerMeter: 0,
                biYPelsPerMeter: 0,
                biClrUsed: 0,
                biClrImportant: 0,
            },
            bmiColors: [0],
        };
        unsafe {
            let hdc = GetDC(w.hwnd as HWND);
            if !hdc.is_null() {
                StretchDIBits(
                    hdc,
                    0,
                    0,
                    width as i32,
                    height as i32,
                    0,
                    0,
                    width as i32,
                    height as i32,
                    w.bgra.as_ptr() as *const c_void,
                    &bmi,
                    0,
                    0x00CC0020, // SRCCOPY
                );
                ReleaseDC(w.hwnd as HWND, hdc);
            }
        }
        Ok(())
    }

    fn read_rgba(&self, window_id: u64) -> Result<Vec<u8>, String> {
        let g = self.windows.lock().unwrap();
        let w = g
            .get(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?;
        Ok(w.rgba.clone())
    }

    fn poll_input(&self, window_id: u64) -> Result<Option<InputEvent>, String> {
        let mut g = self.windows.lock().unwrap();
        let w = g
            .get_mut(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?;
        Ok(w.events.pop_front())
    }

    fn pump_events(&self) -> bool {
        unsafe {
            let mut msg: MSG = std::mem::zeroed();
            while PeekMessageW(&mut msg, std::ptr::null_mut(), 0, 0, 1) != 0 {
                TranslateMessage(&msg);
                DispatchMessageW(&msg);
            }
        }
        let g = self.windows.lock().unwrap();
        g.values().any(|w| unsafe { IsWindow(w.hwnd as HWND) != 0 })
    }

    fn set_title(&self, window_id: u64, title: &str) -> Result<(), String> {
        let g = self.windows.lock().unwrap();
        let w = g
            .get(&window_id)
            .ok_or_else(|| format!("surface {window_id} not found"))?;
        let t = wide(title);
        unsafe {
            SetWindowTextW(w.hwnd as HWND, t.as_ptr());
        }
        Ok(())
    }

    fn set_cursor(&self, _window_id: u64, _cursor: CursorIcon) -> Result<(), String> {
        Ok(())
    }

    fn get_clipboard(&self) -> Result<String, String> {
        self.fallback.get_clipboard()
    }

    fn set_clipboard(&self, text: &str) -> Result<(), String> {
        self.fallback.set_clipboard(text)
    }

    fn inject_input(&self, event: InputEvent) -> Result<(), String> {
        let mut g = self.windows.lock().unwrap();
        let w = g
            .get_mut(&event.window_id)
            .ok_or_else(|| format!("surface {} not found", event.window_id))?;
        w.events.push_back(event);
        Ok(())
    }
}
