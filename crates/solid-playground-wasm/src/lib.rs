//! Browser-runnable lazy-loaded Solid language compiler module (`wasm32-unknown-unknown`).
//!
//! Built once per language (`--features lang-<lang>`) so users experimenting with Ruby
//! only download `solid-ruby.wasm`, never the TypeScript or C++ frontends.
//!
//! ABI:
//! - `alloc(len: usize) -> *mut u8`
//! - `dealloc(ptr: *mut u8, len: usize)`
//! - `compile(lang_ptr: *const u8, lang_len: usize, src_ptr: *const u8, src_len: usize) -> i32`
//!   Returns `0` on success (result buffer holds the compiled core Wasm bytes),
//!   or `1` on error (result buffer holds a UTF-8 diagnostic message).
//! - `result_ptr() -> *const u8`
//! - `result_len() -> usize`

use solid_compiler::{compile_snippet_to_core_wasm, Language};
use std::alloc::{alloc as rust_alloc, dealloc as rust_dealloc, Layout};
use std::cell::RefCell;

thread_local! {
    static LAST_RESULT: RefCell<Vec<u8>> = const { RefCell::new(Vec::new()) };
}

#[no_mangle]
pub extern "C" fn alloc(len: usize) -> *mut u8 {
    if len == 0 {
        return std::ptr::null_mut();
    }
    let layout = match Layout::from_size_align(len, 1) {
        Ok(l) => l,
        Err(_) => return std::ptr::null_mut(),
    };
    unsafe { rust_alloc(layout) }
}

#[no_mangle]
pub extern "C" fn dealloc(ptr: *mut u8, len: usize) {
    if ptr.is_null() || len == 0 {
        return;
    }
    if let Ok(layout) = Layout::from_size_align(len, 1) {
        unsafe { rust_dealloc(ptr, layout) };
    }
}

#[no_mangle]
pub extern "C" fn result_ptr() -> *const u8 {
    LAST_RESULT.with(|buf| {
        let b = buf.borrow();
        if b.is_empty() {
            std::ptr::null()
        } else {
            b.as_ptr()
        }
    })
}

#[no_mangle]
pub extern "C" fn result_len() -> usize {
    LAST_RESULT.with(|buf| buf.borrow().len())
}

#[no_mangle]
pub extern "C" fn compile(
    lang_ptr: *const u8,
    lang_len: usize,
    src_ptr: *const u8,
    src_len: usize,
) -> i32 {
    let lang_bytes = if lang_ptr.is_null() || lang_len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(lang_ptr, lang_len) }
    };
    let src_bytes = if src_ptr.is_null() || src_len == 0 {
        &[][..]
    } else {
        unsafe { std::slice::from_raw_parts(src_ptr, src_len) }
    };

    let lang_str = match std::str::from_utf8(lang_bytes) {
        Ok(s) => s,
        Err(e) => {
            set_result(format!("invalid UTF-8 language name: {e}").into_bytes());
            return 1;
        }
    };
    let Some(lang) = Language::parse_name(lang_str) else {
        set_result(format!("unknown language '{lang_str}'").into_bytes());
        return 1;
    };
    let src_str = match std::str::from_utf8(src_bytes) {
        Ok(s) => s,
        Err(e) => {
            set_result(format!("invalid UTF-8 source: {e}").into_bytes());
            return 1;
        }
    };

    match compile_snippet_to_core_wasm(lang, src_str, "playground") {
        Ok(wasm_bytes) => {
            set_result(wasm_bytes);
            0
        }
        Err(err) => {
            set_result(err.to_string().into_bytes());
            1
        }
    }
}

fn set_result(bytes: Vec<u8>) {
    LAST_RESULT.with(|buf| {
        *buf.borrow_mut() = bytes;
    });
}
