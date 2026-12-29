//! Stable C ABI (`#[repr(C)]`), canonical binary WIT value codec, and safe Rust export
//! macros for native Solid host plugins (`.dylib` / `.so` / `.dll`).
//!
//! Native plugins expose standard WIT interfaces (such as `solid:gpu/compute@0.1.0`,
//! `solid:ml/inference@0.1.0`, `solid:ui/widgets@0.1.0`, `solid:db/store@0.1.0`, or
//! `solid:pinot/inference@0.1.0`) to sandboxed `.solid` Wasm components over a stable,
//! language-agnostic C ABI with zero Rust-ABI coupling and zero cross-DLL allocator UB.

use serde::{Deserialize, Serialize};
use std::ffi::c_void;

/// Current C ABI version implemented by both host and plugins.
pub const SOLID_NATIVE_ABI_VERSION: u32 = 1;

/// C ABI status codes returned by `solid_native_invoke`, `solid_native_run_main_thread`,
/// `solid_native_cli`, and `SolidHostApiV1` callbacks.
pub const SOLID_OK: i32 = 0;
pub const SOLID_ERR_TRAP: i32 = 1;
pub const SOLID_ERR_OUT_OF_FUEL: i32 = 2;
pub const SOLID_ERR_UNKNOWN_FUNC: i32 = 3;
pub const SOLID_ERR_INVALID_ARGS: i32 = 4;
pub const SOLID_ERR_DENIED: i32 = 5;
pub const SOLID_ERR_INIT: i32 = 6;
pub const SOLID_ERR_NOT_FOUND: i32 = 7;

/// Log levels accepted by `SolidHostApiV1::log`.
pub const SOLID_LOG_TRACE: u8 = 0;
pub const SOLID_LOG_DEBUG: u8 = 1;
pub const SOLID_LOG_INFO: u8 = 2;
pub const SOLID_LOG_WARN: u8 = 3;
pub const SOLID_LOG_ERROR: u8 = 4;

/// Maximum nesting depth permitted when decoding a `SolidValue` wire buffer.
pub const MAX_WIRE_DEPTH: usize = 64;

/// Buffer ownership envelope passed across the DLL boundary.
///
/// Every buffer carries its allocator's `free_fn` so memory allocated inside a plugin DLL
/// is always freed by that exact DLL's allocator (and vice-versa for host-allocated buffers),
/// preventing cross-DLL CRT/heap mismatches on Windows, macOS, and Linux.
#[repr(C)]
pub struct SolidOwnedBuf {
    pub ptr: *mut u8,
    pub len: usize,
    pub cap: usize,
    pub free_fn: Option<extern "C" fn(*mut u8, usize, usize)>,
}

unsafe impl Send for SolidOwnedBuf {}

extern "C" fn solid_local_vec_free(ptr: *mut u8, len: usize, cap: usize) {
    if !ptr.is_null() && cap > 0 {
        unsafe {
            let _ = Vec::from_raw_parts(ptr, len, cap);
        }
    }
}

impl SolidOwnedBuf {
    /// Returns an empty buffer with no allocation.
    pub const fn empty() -> Self {
        Self {
            ptr: std::ptr::null_mut(),
            len: 0,
            cap: 0,
            free_fn: None,
        }
    }

    /// Transfers a `Vec<u8>` into a C-ABI-safe `SolidOwnedBuf` paired with this module's free function.
    pub fn from_vec(mut v: Vec<u8>) -> Self {
        if v.capacity() == 0 {
            return Self::empty();
        }
        let ptr = v.as_mut_ptr();
        let len = v.len();
        let cap = v.capacity();
        std::mem::forget(v);
        Self {
            ptr,
            len,
            cap,
            free_fn: Some(solid_local_vec_free),
        }
    }

    /// Transfers a UTF-8 string into a `SolidOwnedBuf`.
    pub fn from_string(s: String) -> Self {
        Self::from_vec(s.into_bytes())
    }

    /// Borrows the underlying byte slice.
    pub fn as_slice(&self) -> &[u8] {
        if self.ptr.is_null() || self.len == 0 {
            &[]
        } else {
            unsafe { std::slice::from_raw_parts(self.ptr, self.len) }
        }
    }

    /// Copies the buffer into the caller's own `Vec<u8>` and releases the foreign allocation
    /// via its `free_fn`.
    pub fn into_vec(mut self) -> Vec<u8> {
        let out = self.as_slice().to_vec();
        self.release();
        out
    }

    /// Copies the buffer as a UTF-8 string (lossy on invalid UTF-8) and releases the foreign allocation.
    pub fn into_string_lossy(self) -> String {
        String::from_utf8_lossy(&self.into_vec()).into_owned()
    }

    /// Releases the foreign allocation immediately if non-empty.
    pub fn release(&mut self) {
        if let Some(free) = self.free_fn.take() {
            if !self.ptr.is_null() && self.cap > 0 {
                free(self.ptr, self.len, self.cap);
            }
        }
        self.ptr = std::ptr::null_mut();
        self.len = 0;
        self.cap = 0;
    }
}

impl Default for SolidOwnedBuf {
    fn default() -> Self {
        Self::empty()
    }
}

impl Drop for SolidOwnedBuf {
    fn drop(&mut self) {
        self.release();
    }
}

/// Host callback vtable passed to `solid_native_init`.
#[repr(C)]
#[derive(Clone, Copy)]
pub struct SolidHostApiV1 {
    pub abi_version: u32,
    pub host_ctx: *mut c_void,
    /// Deducts `fuel` from the active worker's Wasmtime Store.
    /// Returns `SOLID_OK` (0) or `SOLID_ERR_OUT_OF_FUEL` (2).
    pub debit_fuel: extern "C" fn(host_ctx: *mut c_void, worker_id: u64, fuel: u64) -> i32,
    /// Emits a structured log message to the host runtime.
    pub log: extern "C" fn(host_ctx: *mut c_void, level: u8, msg_ptr: *const u8, msg_len: usize),
    /// Looks up a supervisor-registered, SHA-256-verified binary asset (e.g. model weights,
    /// Pinot bottles, ONNX graphs, or verified WGSL shaders) by ID.
    ///
    /// On `SOLID_OK`, writes the asset bytes into `out_buf` (host-allocated with host `free_fn`)
    /// and its 32-byte raw SHA-256 digest into `out_sha256` (if non-null).
    pub get_registered_asset: extern "C" fn(
        host_ctx: *mut c_void,
        asset_id_ptr: *const u8,
        asset_id_len: usize,
        out_buf: *mut SolidOwnedBuf,
        out_sha256: *mut u8,
    ) -> i32,
}

unsafe impl Send for SolidHostApiV1 {}
unsafe impl Sync for SolidHostApiV1 {}

/// Error returned when a worker runs out of host fuel during a native call.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct HostFuelExhausted;

impl std::fmt::Display for HostFuelExhausted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "worker fuel exhausted")
    }
}

impl std::error::Error for HostFuelExhausted {}

/// Safe Rust wrapper around `SolidHostApiV1` provided to native plugins during `init`.
#[derive(Clone)]
pub struct HostBridge {
    api: SolidHostApiV1,
}

impl HostBridge {
    /// Creates a `HostBridge` from a validated `SolidHostApiV1`.
    pub fn from_raw(api: SolidHostApiV1) -> Self {
        Self { api }
    }

    /// Deducts `fuel` from the calling worker's fuel budget.
    pub fn debit_fuel(&self, worker_id: u64, fuel: u64) -> Result<(), HostFuelExhausted> {
        if fuel == 0 {
            return Ok(());
        }
        let code = (self.api.debit_fuel)(self.api.host_ctx, worker_id, fuel);
        if code == SOLID_OK {
            Ok(())
        } else {
            Err(HostFuelExhausted)
        }
    }

    /// Emits a log message through the Solid host logger.
    pub fn log(&self, level: u8, message: &str) {
        (self.api.log)(self.api.host_ctx, level, message.as_ptr(), message.len());
    }

    /// Fetches a supervisor-registered, SHA-256-verified binary asset by ID.
    /// Returns `(bytes, sha256_bytes)` if registered.
    pub fn get_registered_asset(&self, asset_id: &str) -> Option<(Vec<u8>, [u8; 32])> {
        let mut out_buf = SolidOwnedBuf::empty();
        let mut sha = [0u8; 32];
        let code = (self.api.get_registered_asset)(
            self.api.host_ctx,
            asset_id.as_ptr(),
            asset_id.len(),
            &mut out_buf as *mut SolidOwnedBuf,
            sha.as_mut_ptr(),
        );
        if code == SOLID_OK {
            Some((out_buf.into_vec(), sha))
        } else {
            None
        }
    }
}

/// Self-describing manifest exported by every native Solid plugin (JSON via `solid_native_manifest`
/// and optionally mirrored in a `<lib>.solid-native.json` sidecar for zero-`dlopen` startup enumeration).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct NativePluginManifest {
    pub abi_version: u32,
    pub name: String,
    pub version: String,
    /// Classification such as `"gpu"`, `"ml"`, `"ui"`, `"db"`, `"llm"`, or `"custom"`.
    pub kind: String,
    pub description: String,
    /// Canonical WIT interface identifiers exposed by this plugin (e.g. `["solid:gpu/compute@0.1.0"]`).
    pub interfaces: Vec<String>,
    /// Embedded WIT source parsed by `solid-native-host` to dynamically bind functions onto Wasmtime's `Linker`.
    pub wit_source: String,
    /// True when the plugin must own the OS main thread (e.g. Cocoa/AppKit, Win32, GTK4 GUI plugins).
    #[serde(default)]
    pub requires_main_thread: bool,
    /// Optional CLI subcommands exposed by this plugin (e.g. `["pinot"]` or `["gpu"]`).
    #[serde(default)]
    pub cli_commands: Vec<String>,
}

/// Canonical tagged WIT value exchanged across the C ABI wire format.
#[derive(Debug, Clone, PartialEq)]
pub enum SolidValue {
    Bool(bool),
    S8(i8),
    U8(u8),
    S16(i16),
    U16(u16),
    S32(i32),
    U32(u32),
    S64(i64),
    U64(u64),
    F32(f32),
    F64(f64),
    Char(char),
    String(String),
    /// Fast raw byte buffer representing WIT `list<u8>` without per-element tagging overhead.
    Bytes(Vec<u8>),
    List(Vec<SolidValue>),
    Record(Vec<(String, SolidValue)>),
    Tuple(Vec<SolidValue>),
    Variant {
        name: String,
        payload: Option<Box<SolidValue>>,
    },
    Enum(String),
    Option(Option<Box<SolidValue>>),
    Result(Result<Option<Box<SolidValue>>, Option<Box<SolidValue>>>),
    Flags(Vec<String>),
}

impl SolidValue {
    pub fn ok(val: SolidValue) -> Self {
        Self::Result(Ok(Some(Box::new(val))))
    }

    pub fn ok_unit() -> Self {
        Self::Result(Ok(None))
    }

    pub fn err_str(msg: impl Into<String>) -> Self {
        Self::Result(Err(Some(Box::new(Self::String(msg.into())))))
    }

    pub fn some(val: SolidValue) -> Self {
        Self::Option(Some(Box::new(val)))
    }

    pub fn none() -> Self {
        Self::Option(None)
    }

    pub fn as_bool(&self) -> Result<bool, String> {
        match self {
            Self::Bool(v) => Ok(*v),
            other => Err(format!("expected bool, got {other:?}")),
        }
    }

    pub fn as_u32(&self) -> Result<u32, String> {
        match self {
            Self::U32(v) => Ok(*v),
            other => Err(format!("expected u32, got {other:?}")),
        }
    }

    pub fn as_u64(&self) -> Result<u64, String> {
        match self {
            Self::U64(v) => Ok(*v),
            other => Err(format!("expected u64, got {other:?}")),
        }
    }

    pub fn as_f32(&self) -> Result<f32, String> {
        match self {
            Self::F32(v) => Ok(*v),
            other => Err(format!("expected f32, got {other:?}")),
        }
    }

    pub fn as_f64(&self) -> Result<f64, String> {
        match self {
            Self::F64(v) => Ok(*v),
            other => Err(format!("expected f64, got {other:?}")),
        }
    }

    pub fn as_str(&self) -> Result<&str, String> {
        match self {
            Self::String(s) => Ok(s.as_str()),
            other => Err(format!("expected string, got {other:?}")),
        }
    }

    pub fn as_bytes(&self) -> Result<Vec<u8>, String> {
        match self {
            Self::Bytes(b) => Ok(b.clone()),
            Self::List(items) => {
                let mut out = Vec::with_capacity(items.len());
                for item in items {
                    match item {
                        Self::U8(b) => out.push(*b),
                        other => return Err(format!("expected u8 in list<u8>, got {other:?}")),
                    }
                }
                Ok(out)
            }
            other => Err(format!("expected bytes/list<u8>, got {other:?}")),
        }
    }

    pub fn as_list(&self) -> Result<&[SolidValue], String> {
        match self {
            Self::List(items) => Ok(items.as_slice()),
            other => Err(format!("expected list, got {other:?}")),
        }
    }

    pub fn as_record(&self) -> Result<&[(String, SolidValue)], String> {
        match self {
            Self::Record(fields) => Ok(fields.as_slice()),
            other => Err(format!("expected record, got {other:?}")),
        }
    }

    pub fn record_field(&self, name: &str) -> Result<&SolidValue, String> {
        let fields = self.as_record()?;
        fields
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v)
            .ok_or_else(|| format!("missing record field '{name}'"))
    }

    pub fn as_enum(&self) -> Result<&str, String> {
        match self {
            Self::Enum(name) => Ok(name.as_str()),
            other => Err(format!("expected enum, got {other:?}")),
        }
    }

    pub fn as_variant(&self) -> Result<(&str, Option<&SolidValue>), String> {
        match self {
            Self::Variant { name, payload } => Ok((name.as_str(), payload.as_deref())),
            other => Err(format!("expected variant, got {other:?}")),
        }
    }

    pub fn as_option(&self) -> Result<Option<&SolidValue>, String> {
        match self {
            Self::Option(opt) => Ok(opt.as_deref()),
            other => Err(format!("expected option, got {other:?}")),
        }
    }
}

// Wire format tags (documented in include/solid_native.h).
pub const TAG_BOOL: u8 = 0x01;
pub const TAG_S8: u8 = 0x02;
pub const TAG_U8: u8 = 0x03;
pub const TAG_S16: u8 = 0x04;
pub const TAG_U16: u8 = 0x05;
pub const TAG_S32: u8 = 0x06;
pub const TAG_U32: u8 = 0x07;
pub const TAG_S64: u8 = 0x08;
pub const TAG_U64: u8 = 0x09;
pub const TAG_F32: u8 = 0x0A;
pub const TAG_F64: u8 = 0x0B;
pub const TAG_CHAR: u8 = 0x0C;
pub const TAG_STRING: u8 = 0x0D;
pub const TAG_BYTES: u8 = 0x0E;
pub const TAG_LIST: u8 = 0x0F;
pub const TAG_RECORD: u8 = 0x10;
pub const TAG_TUPLE: u8 = 0x11;
pub const TAG_VARIANT: u8 = 0x12;
pub const TAG_ENUM: u8 = 0x13;
pub const TAG_OPTION: u8 = 0x14;
pub const TAG_RESULT: u8 = 0x15;
pub const TAG_FLAGS: u8 = 0x16;

fn encode_str(out: &mut Vec<u8>, s: &str) {
    let bytes = s.as_bytes();
    out.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
    out.extend_from_slice(bytes);
}

fn encode_value(out: &mut Vec<u8>, val: &SolidValue) {
    match val {
        SolidValue::Bool(v) => {
            out.push(TAG_BOOL);
            out.push(u8::from(*v));
        }
        SolidValue::S8(v) => {
            out.push(TAG_S8);
            out.push(*v as u8);
        }
        SolidValue::U8(v) => {
            out.push(TAG_U8);
            out.push(*v);
        }
        SolidValue::S16(v) => {
            out.push(TAG_S16);
            out.extend_from_slice(&v.to_le_bytes());
        }
        SolidValue::U16(v) => {
            out.push(TAG_U16);
            out.extend_from_slice(&v.to_le_bytes());
        }
        SolidValue::S32(v) => {
            out.push(TAG_S32);
            out.extend_from_slice(&v.to_le_bytes());
        }
        SolidValue::U32(v) => {
            out.push(TAG_U32);
            out.extend_from_slice(&v.to_le_bytes());
        }
        SolidValue::S64(v) => {
            out.push(TAG_S64);
            out.extend_from_slice(&v.to_le_bytes());
        }
        SolidValue::U64(v) => {
            out.push(TAG_U64);
            out.extend_from_slice(&v.to_le_bytes());
        }
        SolidValue::F32(v) => {
            out.push(TAG_F32);
            out.extend_from_slice(&v.to_le_bytes());
        }
        SolidValue::F64(v) => {
            out.push(TAG_F64);
            out.extend_from_slice(&v.to_le_bytes());
        }
        SolidValue::Char(v) => {
            out.push(TAG_CHAR);
            out.extend_from_slice(&(*v as u32).to_le_bytes());
        }
        SolidValue::String(s) => {
            out.push(TAG_STRING);
            encode_str(out, s);
        }
        SolidValue::Bytes(b) => {
            out.push(TAG_BYTES);
            out.extend_from_slice(&(b.len() as u32).to_le_bytes());
            out.extend_from_slice(b);
        }
        SolidValue::List(items) => {
            out.push(TAG_LIST);
            out.extend_from_slice(&(items.len() as u32).to_le_bytes());
            for item in items {
                encode_value(out, item);
            }
        }
        SolidValue::Record(fields) => {
            out.push(TAG_RECORD);
            out.extend_from_slice(&(fields.len() as u32).to_le_bytes());
            for (k, v) in fields {
                encode_str(out, k);
                encode_value(out, v);
            }
        }
        SolidValue::Tuple(items) => {
            out.push(TAG_TUPLE);
            out.extend_from_slice(&(items.len() as u32).to_le_bytes());
            for item in items {
                encode_value(out, item);
            }
        }
        SolidValue::Variant { name, payload } => {
            out.push(TAG_VARIANT);
            encode_str(out, name);
            match payload {
                Some(v) => {
                    out.push(1);
                    encode_value(out, v);
                }
                None => out.push(0),
            }
        }
        SolidValue::Enum(name) => {
            out.push(TAG_ENUM);
            encode_str(out, name);
        }
        SolidValue::Option(opt) => {
            out.push(TAG_OPTION);
            match opt {
                Some(v) => {
                    out.push(1);
                    encode_value(out, v);
                }
                None => out.push(0),
            }
        }
        SolidValue::Result(res) => {
            out.push(TAG_RESULT);
            match res {
                Ok(Some(v)) => {
                    out.push(0);
                    out.push(1);
                    encode_value(out, v);
                }
                Ok(None) => {
                    out.push(0);
                    out.push(0);
                }
                Err(Some(v)) => {
                    out.push(1);
                    out.push(1);
                    encode_value(out, v);
                }
                Err(None) => {
                    out.push(1);
                    out.push(0);
                }
            }
        }
        SolidValue::Flags(names) => {
            out.push(TAG_FLAGS);
            out.extend_from_slice(&(names.len() as u32).to_le_bytes());
            for name in names {
                encode_str(out, name);
            }
        }
    }
}

/// Encodes a slice of `SolidValue`s into the canonical binary C-ABI wire format.
pub fn encode_values(values: &[SolidValue]) -> Vec<u8> {
    let mut out = Vec::with_capacity(64);
    out.extend_from_slice(&(values.len() as u32).to_le_bytes());
    for v in values {
        encode_value(&mut out, v);
    }
    out
}

struct WireReader<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> WireReader<'a> {
    fn new(buf: &'a [u8]) -> Self {
        Self { buf, pos: 0 }
    }

    fn read_bytes(&mut self, n: usize) -> Result<&'a [u8], String> {
        let end = self
            .pos
            .checked_add(n)
            .ok_or_else(|| "wire offset overflow".to_string())?;
        if end > self.buf.len() {
            return Err(format!(
                "unexpected EOF in wire buffer (need {n} bytes, {} remaining)",
                self.buf.len().saturating_sub(self.pos)
            ));
        }
        let s = &self.buf[self.pos..end];
        self.pos = end;
        Ok(s)
    }

    fn read_u8(&mut self) -> Result<u8, String> {
        Ok(self.read_bytes(1)?[0])
    }

    fn read_u16(&mut self) -> Result<u16, String> {
        Ok(u16::from_le_bytes(self.read_bytes(2)?.try_into().unwrap()))
    }

    fn read_u32(&mut self) -> Result<u32, String> {
        Ok(u32::from_le_bytes(self.read_bytes(4)?.try_into().unwrap()))
    }

    fn read_u64(&mut self) -> Result<u64, String> {
        Ok(u64::from_le_bytes(self.read_bytes(8)?.try_into().unwrap()))
    }

    fn read_str(&mut self) -> Result<String, String> {
        let len = self.read_u32()? as usize;
        let bytes = self.read_bytes(len)?;
        std::str::from_utf8(bytes)
            .map(|s| s.to_string())
            .map_err(|e| format!("invalid UTF-8 string in wire buffer: {e}"))
    }

    fn read_value(&mut self, depth: usize) -> Result<SolidValue, String> {
        if depth > MAX_WIRE_DEPTH {
            return Err("maximum wire nesting depth exceeded".to_string());
        }
        let tag = self.read_u8()?;
        match tag {
            TAG_BOOL => Ok(SolidValue::Bool(self.read_u8()? != 0)),
            TAG_S8 => Ok(SolidValue::S8(self.read_u8()? as i8)),
            TAG_U8 => Ok(SolidValue::U8(self.read_u8()?)),
            TAG_S16 => Ok(SolidValue::S16(self.read_u16()? as i16)),
            TAG_U16 => Ok(SolidValue::U16(self.read_u16()?)),
            TAG_S32 => Ok(SolidValue::S32(self.read_u32()? as i32)),
            TAG_U32 => Ok(SolidValue::U32(self.read_u32()?)),
            TAG_S64 => Ok(SolidValue::S64(self.read_u64()? as i64)),
            TAG_U64 => Ok(SolidValue::U64(self.read_u64()?)),
            TAG_F32 => Ok(SolidValue::F32(f32::from_bits(self.read_u32()?))),
            TAG_F64 => Ok(SolidValue::F64(f64::from_bits(self.read_u64()?))),
            TAG_CHAR => {
                let cp = self.read_u32()?;
                char::from_u32(cp)
                    .map(SolidValue::Char)
                    .ok_or_else(|| format!("invalid char scalar {cp:#x}"))
            }
            TAG_STRING => Ok(SolidValue::String(self.read_str()?)),
            TAG_BYTES => {
                let len = self.read_u32()? as usize;
                let bytes = self.read_bytes(len)?.to_vec();
                Ok(SolidValue::Bytes(bytes))
            }
            TAG_LIST => {
                let len = self.read_u32()? as usize;
                if len > self.buf.len().saturating_sub(self.pos) {
                    return Err("wire list length exceeds remaining bytes".to_string());
                }
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(self.read_value(depth + 1)?);
                }
                Ok(SolidValue::List(items))
            }
            TAG_RECORD => {
                let len = self.read_u32()? as usize;
                if len > self.buf.len().saturating_sub(self.pos) {
                    return Err("wire record field count exceeds remaining bytes".to_string());
                }
                let mut fields = Vec::with_capacity(len);
                for _ in 0..len {
                    let k = self.read_str()?;
                    let v = self.read_value(depth + 1)?;
                    fields.push((k, v));
                }
                Ok(SolidValue::Record(fields))
            }
            TAG_TUPLE => {
                let len = self.read_u32()? as usize;
                if len > self.buf.len().saturating_sub(self.pos) {
                    return Err("wire tuple length exceeds remaining bytes".to_string());
                }
                let mut items = Vec::with_capacity(len);
                for _ in 0..len {
                    items.push(self.read_value(depth + 1)?);
                }
                Ok(SolidValue::Tuple(items))
            }
            TAG_VARIANT => {
                let name = self.read_str()?;
                let has_payload = self.read_u8()? != 0;
                let payload = if has_payload {
                    Some(Box::new(self.read_value(depth + 1)?))
                } else {
                    None
                };
                Ok(SolidValue::Variant { name, payload })
            }
            TAG_ENUM => Ok(SolidValue::Enum(self.read_str()?)),
            TAG_OPTION => {
                let is_some = self.read_u8()? != 0;
                if is_some {
                    Ok(SolidValue::Option(Some(Box::new(
                        self.read_value(depth + 1)?,
                    ))))
                } else {
                    Ok(SolidValue::Option(None))
                }
            }
            TAG_RESULT => {
                let is_err = self.read_u8()? != 0;
                let has_val = self.read_u8()? != 0;
                let val = if has_val {
                    Some(Box::new(self.read_value(depth + 1)?))
                } else {
                    None
                };
                if is_err {
                    Ok(SolidValue::Result(Err(val)))
                } else {
                    Ok(SolidValue::Result(Ok(val)))
                }
            }
            TAG_FLAGS => {
                let len = self.read_u32()? as usize;
                if len > self.buf.len().saturating_sub(self.pos) {
                    return Err("wire flags count exceeds remaining bytes".to_string());
                }
                let mut names = Vec::with_capacity(len);
                for _ in 0..len {
                    names.push(self.read_str()?);
                }
                Ok(SolidValue::Flags(names))
            }
            other => Err(format!("unknown wire value tag 0x{other:02x}")),
        }
    }
}

/// Decodes a canonical binary wire buffer into a `Vec<SolidValue>`.
pub fn decode_values(bytes: &[u8]) -> Result<Vec<SolidValue>, String> {
    if bytes.is_empty() {
        return Ok(Vec::new());
    }
    let mut reader = WireReader::new(bytes);
    let count = reader.read_u32()? as usize;
    if count > bytes.len() {
        return Err("wire value count exceeds buffer length".to_string());
    }
    let mut out = Vec::with_capacity(count);
    for _ in 0..count {
        out.push(reader.read_value(0)?);
    }
    if reader.pos != bytes.len() {
        return Err(format!(
            "trailing {} bytes in wire buffer",
            bytes.len() - reader.pos
        ));
    }
    Ok(out)
}

/// Outcome returned by `SolidNativePlugin::invoke`.
#[derive(Debug, Clone)]
pub enum InvokeResult {
    /// Successful return with zero or more WIT return values.
    Ok(Vec<SolidValue>),
    /// Worker exhausted its fuel budget (maps cleanly to `Trap::OutOfFuel`).
    OutOfFuel,
    /// Access denied by plugin policy.
    Denied(String),
    /// Unknown WIT interface or function name.
    UnknownFunc(String),
    /// Malformed argument types/counts.
    InvalidArgs(String),
    /// Fatal host error / trap.
    Trap(String),
}

impl InvokeResult {
    pub fn ok_one(v: SolidValue) -> Self {
        Self::Ok(vec![v])
    }

    pub fn ok_empty() -> Self {
        Self::Ok(Vec::new())
    }
}

/// Safe Rust trait implemented by native Solid host plugins (`.dylib` / `.so` / `.dll`).
///
/// Export the required C ABI symbols using `export_solid_native_plugin!(MyPlugin);`.
pub trait SolidNativePlugin: Send + Sync + 'static {
    /// Returns the plugin's self-describing manifest and embedded WIT source.
    fn manifest() -> NativePluginManifest
    where
        Self: Sized;

    /// Initializes the plugin instance with the host callback bridge and optional JSON config.
    fn init(host: HostBridge, config_json: &str) -> Result<Self, String>
    where
        Self: Sized;

    /// Handles a WIT host function invocation from `worker_id`.
    fn invoke(
        &self,
        worker_id: u64,
        interface: &str,
        func: &str,
        args: Vec<SolidValue>,
    ) -> InvokeResult;

    /// Invoked automatically when a worker exits, cancels, times out, traps, or runs out of fuel.
    /// Plugins MUST release all VRAM buffers, DB/ML handles, and UI windows owned by `worker_id`.
    fn on_worker_drop(&self, _worker_id: u64) {}

    /// Optional OS main-thread entry point for native desktop GUI plugins (`requires_main_thread = true`).
    fn run_main_thread(&self, _on_ready: Box<dyn FnOnce() + Send>) -> Result<(), String> {
        Err("plugin does not require main-thread execution".to_string())
    }

    /// Optional CLI command handler invoked via `solid plugins <name> [args...]`.
    fn run_cli(&self, _args: &[String]) -> Result<String, String> {
        Err("plugin does not expose CLI commands".to_string())
    }
}

/// Internal FFI trampoline helpers used by `export_solid_native_plugin!`.
#[doc(hidden)]
pub mod __private {
    use super::*;
    use std::panic::{catch_unwind, AssertUnwindSafe};

    struct SendReadyCb {
        cb: extern "C" fn(*mut c_void),
        user_data: *mut c_void,
    }
    unsafe impl Send for SendReadyCb {}
    impl SendReadyCb {
        fn call(self) {
            (self.cb)(self.user_data);
        }
    }

    pub fn manifest_trampoline<P: SolidNativePlugin>() -> SolidOwnedBuf {
        let res = catch_unwind(AssertUnwindSafe(|| {
            let m = P::manifest();
            serde_json::to_vec(&m).unwrap_or_default()
        }));
        match res {
            Ok(bytes) => SolidOwnedBuf::from_vec(bytes),
            Err(_) => SolidOwnedBuf::empty(),
        }
    }

    pub unsafe fn init_trampoline<P: SolidNativePlugin>(
        host_api: *const SolidHostApiV1,
        cfg_ptr: *const u8,
        cfg_len: usize,
        out_err: *mut SolidOwnedBuf,
    ) -> *mut c_void {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if host_api.is_null() {
                return Err("null SolidHostApiV1 pointer".to_string());
            }
            let api = *host_api;
            if api.abi_version != SOLID_NATIVE_ABI_VERSION {
                return Err(format!(
                    "incompatible Solid native ABI version: host={}, plugin={}",
                    api.abi_version, SOLID_NATIVE_ABI_VERSION
                ));
            }
            let cfg_bytes = if cfg_ptr.is_null() || cfg_len == 0 {
                &[][..]
            } else {
                std::slice::from_raw_parts(cfg_ptr, cfg_len)
            };
            let cfg_str = std::str::from_utf8(cfg_bytes)
                .map_err(|e| format!("invalid UTF-8 plugin config JSON: {e}"))?;
            let plugin = P::init(HostBridge::from_raw(api), cfg_str)?;
            Ok(Box::into_raw(Box::new(plugin)) as *mut c_void)
        }));
        match res {
            Ok(Ok(ptr)) => ptr,
            Ok(Err(msg)) => {
                if !out_err.is_null() {
                    *out_err = SolidOwnedBuf::from_string(msg);
                }
                std::ptr::null_mut()
            }
            Err(_) => {
                if !out_err.is_null() {
                    *out_err = SolidOwnedBuf::from_string("panic inside solid_native_init".into());
                }
                std::ptr::null_mut()
            }
        }
    }

    #[allow(clippy::too_many_arguments)]
    pub unsafe fn invoke_trampoline<P: SolidNativePlugin>(
        ctx: *mut c_void,
        worker_id: u64,
        iface_ptr: *const u8,
        iface_len: usize,
        func_ptr: *const u8,
        func_len: usize,
        args_ptr: *const u8,
        args_len: usize,
        out_res: *mut SolidOwnedBuf,
        out_err: *mut SolidOwnedBuf,
    ) -> i32 {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if ctx.is_null() {
                return (SOLID_ERR_TRAP, None, Some("null plugin context".to_string()));
            }
            let plugin = &*(ctx as *const P);
            let iface = if iface_ptr.is_null() || iface_len == 0 {
                ""
            } else {
                match std::str::from_utf8(std::slice::from_raw_parts(iface_ptr, iface_len)) {
                    Ok(s) => s,
                    Err(_) => {
                        return (
                            SOLID_ERR_INVALID_ARGS,
                            None,
                            Some("invalid UTF-8 interface name".to_string()),
                        )
                    }
                }
            };
            let func = if func_ptr.is_null() || func_len == 0 {
                ""
            } else {
                match std::str::from_utf8(std::slice::from_raw_parts(func_ptr, func_len)) {
                    Ok(s) => s,
                    Err(_) => {
                        return (
                            SOLID_ERR_INVALID_ARGS,
                            None,
                            Some("invalid UTF-8 function name".to_string()),
                        )
                    }
                }
            };
            let args_bytes = if args_ptr.is_null() || args_len == 0 {
                &[][..]
            } else {
                std::slice::from_raw_parts(args_ptr, args_len)
            };
            let args = match decode_values(args_bytes) {
                Ok(v) => v,
                Err(e) => return (SOLID_ERR_INVALID_ARGS, None, Some(e)),
            };

            match plugin.invoke(worker_id, iface, func, args) {
                InvokeResult::Ok(vals) => (SOLID_OK, Some(encode_values(&vals)), None),
                InvokeResult::OutOfFuel => (
                    SOLID_ERR_OUT_OF_FUEL,
                    None,
                    Some("worker fuel exhausted".to_string()),
                ),
                InvokeResult::Denied(m) => (SOLID_ERR_DENIED, None, Some(m)),
                InvokeResult::UnknownFunc(m) => (SOLID_ERR_UNKNOWN_FUNC, None, Some(m)),
                InvokeResult::InvalidArgs(m) => (SOLID_ERR_INVALID_ARGS, None, Some(m)),
                InvokeResult::Trap(m) => (SOLID_ERR_TRAP, None, Some(m)),
            }
        }));

        match res {
            Ok((code, ok_bytes, err_msg)) => {
                if let (Some(bytes), false) = (ok_bytes, out_res.is_null()) {
                    *out_res = SolidOwnedBuf::from_vec(bytes);
                }
                if let (Some(msg), false) = (err_msg, out_err.is_null()) {
                    *out_err = SolidOwnedBuf::from_string(msg);
                }
                code
            }
            Err(_) => {
                if !out_err.is_null() {
                    *out_err =
                        SolidOwnedBuf::from_string("panic inside solid_native_invoke".into());
                }
                SOLID_ERR_TRAP
            }
        }
    }

    pub unsafe fn worker_drop_trampoline<P: SolidNativePlugin>(ctx: *mut c_void, worker_id: u64) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if !ctx.is_null() {
                let plugin = &*(ctx as *const P);
                plugin.on_worker_drop(worker_id);
            }
        }));
    }

    pub unsafe fn run_main_thread_trampoline<P: SolidNativePlugin>(
        ctx: *mut c_void,
        on_ready: extern "C" fn(*mut c_void),
        user_data: *mut c_void,
        out_err: *mut SolidOwnedBuf,
    ) -> i32 {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if ctx.is_null() {
                return Err("null plugin context".to_string());
            }
            let plugin = &*(ctx as *const P);
            let cb = SendReadyCb { cb: on_ready, user_data };
            plugin.run_main_thread(Box::new(move || cb.call()))
        }));
        match res {
            Ok(Ok(())) => SOLID_OK,
            Ok(Err(msg)) => {
                if !out_err.is_null() {
                    *out_err = SolidOwnedBuf::from_string(msg);
                }
                SOLID_ERR_TRAP
            }
            Err(_) => {
                if !out_err.is_null() {
                    *out_err = SolidOwnedBuf::from_string(
                        "panic inside solid_native_run_main_thread".into(),
                    );
                }
                SOLID_ERR_TRAP
            }
        }
    }

    pub unsafe fn cli_trampoline<P: SolidNativePlugin>(
        ctx: *mut c_void,
        args_ptr: *const u8,
        args_len: usize,
        out_stdout: *mut SolidOwnedBuf,
        out_stderr: *mut SolidOwnedBuf,
    ) -> i32 {
        let res = catch_unwind(AssertUnwindSafe(|| {
            if ctx.is_null() {
                return Err("null plugin context".to_string());
            }
            let plugin = &*(ctx as *const P);
            let raw = if args_ptr.is_null() || args_len == 0 {
                &[][..]
            } else {
                std::slice::from_raw_parts(args_ptr, args_len)
            };
            let args: Vec<String> = if raw.is_empty() {
                Vec::new()
            } else {
                serde_json::from_slice(raw)
                    .map_err(|e| format!("invalid CLI args JSON: {e}"))?
            };
            plugin.run_cli(&args)
        }));
        match res {
            Ok(Ok(stdout)) => {
                if !out_stdout.is_null() {
                    *out_stdout = SolidOwnedBuf::from_string(stdout);
                }
                SOLID_OK
            }
            Ok(Err(stderr)) => {
                if !out_stderr.is_null() {
                    *out_stderr = SolidOwnedBuf::from_string(stderr);
                }
                SOLID_ERR_TRAP
            }
            Err(_) => {
                if !out_stderr.is_null() {
                    *out_stderr = SolidOwnedBuf::from_string("panic inside solid_native_cli".into());
                }
                SOLID_ERR_TRAP
            }
        }
    }

    pub unsafe fn shutdown_trampoline<P: SolidNativePlugin>(ctx: *mut c_void) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if !ctx.is_null() {
                let _ = Box::from_raw(ctx as *mut P);
            }
        }));
    }
}

/// Exports the full Solid Native Plugin C ABI v1 entrypoint table for `$plugin_ty`.
#[macro_export]
macro_rules! export_solid_native_plugin {
    ($plugin_ty:ty) => {
        #[no_mangle]
        pub extern "C" fn solid_native_abi_version() -> u32 {
            $crate::SOLID_NATIVE_ABI_VERSION
        }

        #[no_mangle]
        pub extern "C" fn solid_native_manifest() -> $crate::SolidOwnedBuf {
            $crate::__private::manifest_trampoline::<$plugin_ty>()
        }

        #[no_mangle]
        pub unsafe extern "C" fn solid_native_init(
            host_api: *const $crate::SolidHostApiV1,
            cfg_ptr: *const u8,
            cfg_len: usize,
            out_err: *mut $crate::SolidOwnedBuf,
        ) -> *mut ::std::ffi::c_void {
            $crate::__private::init_trampoline::<$plugin_ty>(host_api, cfg_ptr, cfg_len, out_err)
        }

        #[no_mangle]
        pub unsafe extern "C" fn solid_native_invoke(
            ctx: *mut ::std::ffi::c_void,
            worker_id: u64,
            iface_ptr: *const u8,
            iface_len: usize,
            func_ptr: *const u8,
            func_len: usize,
            args_ptr: *const u8,
            args_len: usize,
            out_res: *mut $crate::SolidOwnedBuf,
            out_err: *mut $crate::SolidOwnedBuf,
        ) -> i32 {
            $crate::__private::invoke_trampoline::<$plugin_ty>(
                ctx, worker_id, iface_ptr, iface_len, func_ptr, func_len, args_ptr, args_len,
                out_res, out_err,
            )
        }

        #[no_mangle]
        pub unsafe extern "C" fn solid_native_worker_drop(
            ctx: *mut ::std::ffi::c_void,
            worker_id: u64,
        ) {
            $crate::__private::worker_drop_trampoline::<$plugin_ty>(ctx, worker_id);
        }

        #[no_mangle]
        pub unsafe extern "C" fn solid_native_run_main_thread(
            ctx: *mut ::std::ffi::c_void,
            on_ready: extern "C" fn(*mut ::std::ffi::c_void),
            user_data: *mut ::std::ffi::c_void,
            out_err: *mut $crate::SolidOwnedBuf,
        ) -> i32 {
            $crate::__private::run_main_thread_trampoline::<$plugin_ty>(
                ctx, on_ready, user_data, out_err,
            )
        }

        #[no_mangle]
        pub unsafe extern "C" fn solid_native_cli(
            ctx: *mut ::std::ffi::c_void,
            args_ptr: *const u8,
            args_len: usize,
            out_stdout: *mut $crate::SolidOwnedBuf,
            out_stderr: *mut $crate::SolidOwnedBuf,
        ) -> i32 {
            $crate::__private::cli_trampoline::<$plugin_ty>(
                ctx, args_ptr, args_len, out_stdout, out_stderr,
            )
        }

        #[no_mangle]
        pub unsafe extern "C" fn solid_native_shutdown(ctx: *mut ::std::ffi::c_void) {
            $crate::__private::shutdown_trampoline::<$plugin_ty>(ctx);
        }
    };
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_codec_round_trips_all_wit_types() {
        let vals = vec![
            SolidValue::Bool(true),
            SolidValue::S8(-12),
            SolidValue::U8(250),
            SolidValue::S16(-1234),
            SolidValue::U16(65000),
            SolidValue::S32(-100_000),
            SolidValue::U32(42),
            SolidValue::S64(-9_000_000),
            SolidValue::U64(123_456_789),
            SolidValue::F32(3.25),
            SolidValue::F64(-0.5),
            SolidValue::Char('🍷'),
            SolidValue::String("Pinot Merlot".into()),
            SolidValue::Bytes(vec![0, 1, 2, 3, 255]),
            SolidValue::Enum("metal".into()),
            SolidValue::Flags(vec!["read".into(), "write".into()]),
            SolidValue::Option(Some(Box::new(SolidValue::U32(7)))),
            SolidValue::Option(None),
            SolidValue::Result(Ok(Some(Box::new(SolidValue::Record(vec![
                ("pk".into(), SolidValue::String("u#1".into())),
                (
                    "op".into(),
                    SolidValue::Variant {
                        name: "put".into(),
                        payload: Some(Box::new(SolidValue::Tuple(vec![
                            SolidValue::U64(1),
                            SolidValue::Bool(false),
                        ]))),
                    },
                ),
            ]))))),
            SolidValue::Result(Ok(None)),
            SolidValue::Result(Err(Some(Box::new(SolidValue::String("denied".into()))))),
            SolidValue::List(vec![SolidValue::U32(1), SolidValue::U32(2)]),
        ];

        let encoded = encode_values(&vals);
        let decoded = decode_values(&encoded).unwrap();
        assert_eq!(vals, decoded);
    }

    #[test]
    fn owned_buf_round_trip() {
        let buf = SolidOwnedBuf::from_vec(b"hello solid native".to_vec());
        assert_eq!(buf.as_slice(), b"hello solid native");
        let v = buf.into_vec();
        assert_eq!(v, b"hello solid native");
    }
}
