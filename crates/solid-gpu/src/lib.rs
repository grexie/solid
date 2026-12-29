//! WebGPU / WebLLM-style GPU compute provider (`solid:gpu/compute@0.1.0`) for Solid.
//!
//! Compiles as BOTH a normal Rust crate (`rlib`) AND a dynamically loadable native host
//! plugin (`cdylib` -> `libsolid_gpu.dylib` / `libsolid_gpu.so` / `solid_gpu.dll`) via
//! `solid-native-abi`.
//!
//! Supports two backends behind the `GpuBackend` trait:
//! - **`WgpuGpuBackend`** (`--features wgpu`): pure-Rust hardware GPU execution via `wgpu`
//!   (Metal on macOS/iOS, Vulkan on Linux/Android, DirectX 12 on Windows, WebGPU in browsers).
//! - **`MockGpuBackend`** (default zero-driver reference backend): deterministic CPU execution
//!   of WGSL compute kernels (`vec_add`, `vec_mul`, `vec_scale`, `relu`, `matvec`) for headless
//!   CI, unit tests, and non-GPU environments.

#[cfg(feature = "wgpu")]
mod wgpu_backend;

#[cfg(feature = "wgpu")]
pub use wgpu_backend::WgpuGpuBackend;

pub mod metal_matrix;

use serde::{Deserialize, Serialize};
#[cfg(feature = "native")]
use solid_native_abi::export_solid_native_plugin;
use solid_native_abi::{
    HostBridge, InvokeResult, NativePluginManifest, SolidNativePlugin, SolidValue, SOLID_LOG_INFO,
    SOLID_NATIVE_ABI_VERSION,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

/// Embedded canonical `wit/gpu.wit` definition exported in the native plugin manifest.
pub const GPU_WIT_SOURCE: &str = include_str!("../../../wit/gpu.wit");

/// Canonical WIT interface identifier exposed by `solid-gpu`.
pub const GPU_INTERFACE_ID: &str = "solid:gpu/compute@0.1.0";

/// Active GPU backend kind matching `solid:gpu/compute.gpu-backend`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum GpuBackendKind {
    Metal,
    Vulkan,
    Dx12,
    WebGpu,
    Gl,
    Mock,
    None,
}

impl GpuBackendKind {
    pub fn wit_name(self) -> &'static str {
        match self {
            Self::Metal => "metal",
            Self::Vulkan => "vulkan",
            Self::Dx12 => "dx12",
            Self::WebGpu => "webgpu",
            Self::Gl => "gl",
            Self::Mock => "mock",
            Self::None => "none",
        }
    }
}

/// Adapter metadata matching `solid:gpu/compute.adapter-info`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AdapterInfo {
    pub name: String,
    pub backend: GpuBackendKind,
    pub max_buffer_bytes: u64,
    pub max_workgroups_per_dim: u32,
    pub supports_f16: bool,
    pub supports_subgroups: bool,
}

/// Buffer usage class matching `solid:gpu/compute.buffer-usage`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum BufferUsage {
    Storage,
    Uniform,
    Staging,
    StorageReadOnly,
}

impl BufferUsage {
    pub fn from_wit(name: &str) -> Result<Self, String> {
        match name {
            "storage" => Ok(Self::Storage),
            "uniform" => Ok(Self::Uniform),
            "staging" => Ok(Self::Staging),
            "storage-read-only" => Ok(Self::StorageReadOnly),
            other => Err(format!("unknown buffer-usage '{other}'")),
        }
    }
}

/// Binding entry matching `solid:gpu/compute.buffer-binding`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BufferBinding {
    pub binding: u32,
    pub buffer_id: u64,
}

/// Dispatch op matching `solid:gpu/compute.dispatch-op`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DispatchOp {
    pub pipeline_id: u64,
    pub bindings: Vec<BufferBinding>,
    pub workgroups_x: u32,
    pub workgroups_y: u32,
    pub workgroups_z: u32,
}

/// Security, VRAM quota, and fuel-metering bounds for `solid-gpu` (`SOLID-018`).
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct GpuBounds {
    /// Maximum size of a single GPU buffer (default: 256 MiB).
    pub max_buffer_bytes: u64,
    /// Maximum aggregate VRAM allocated by a single worker (default: 512 MiB).
    pub max_total_vram_bytes: u64,
    /// Maximum number of concurrent GPU buffers allocated by a single worker (default: 256).
    pub max_buffers_per_worker: usize,
    /// Maximum number of concurrent WGSL shader modules per worker (default: 64).
    pub max_shaders_per_worker: usize,
    /// Maximum number of concurrent compute pipelines per worker (default: 64).
    pub max_pipelines_per_worker: usize,
    /// Maximum WGSL source byte length accepted by `create-shader-module` (default: 256 KiB).
    pub max_wgsl_source_bytes: usize,
    /// Maximum workgroups allowed per dimension (default: 65535).
    pub max_workgroups_per_dim: u32,
    /// Maximum dispatches per `submit-batch` call (default: 256).
    pub max_batch_ops: usize,
    /// Whether workers may compile custom WGSL source strings (default: `false`, opt-in only).
    pub allow_custom_wgsl: bool,
    /// Base fuel charged per dispatch op in `submit-batch`.
    pub fuel_per_dispatch: u64,
    /// Fuel charged per KiB uploaded/downloaded/copied across guest <-> GPU boundary.
    pub fuel_per_kib_transfer: u64,
    /// Fuel charged when compiling a custom WGSL shader module.
    pub fuel_per_shader_compile: u64,
    /// Fuel charged when creating a compute pipeline.
    pub fuel_per_pipeline_create: u64,
    /// Maximum milliseconds to wait for hardware GPU poll / readback before timing out (default: 5000 ms).
    pub poll_timeout_ms: u64,
    /// Preferred backend (`"auto"`, `"wgpu"`, `"mock"`).
    pub backend: String,
}

impl Default for GpuBounds {
    fn default() -> Self {
        Self {
            max_buffer_bytes: 256 * 1024 * 1024,
            max_total_vram_bytes: 512 * 1024 * 1024,
            max_buffers_per_worker: 256,
            max_shaders_per_worker: 64,
            max_pipelines_per_worker: 64,
            max_wgsl_source_bytes: 256 * 1024,
            max_workgroups_per_dim: 65_535,
            max_batch_ops: 256,
            allow_custom_wgsl: false,
            fuel_per_dispatch: 5_000,
            fuel_per_kib_transfer: 50,
            fuel_per_shader_compile: 10_000,
            fuel_per_pipeline_create: 5_000,
            poll_timeout_ms: 5_000,
            backend: "auto".to_string(),
        }
    }
}

/// Pluggable GPU compute backend trait implemented by `WgpuGpuBackend` and `MockGpuBackend`.
pub trait GpuBackend: Send + Sync + 'static {
    fn is_available(&self) -> bool;
    fn adapter_info(&self) -> AdapterInfo;

    fn create_buffer(&self, size_bytes: u64, usage: BufferUsage) -> Result<u64, String>;
    fn create_buffer_init(&self, data: &[u8], usage: BufferUsage) -> Result<u64, String>;
    fn write_buffer(&self, buffer_id: u64, offset: u64, data: &[u8]) -> Result<(), String>;
    fn read_buffer(&self, buffer_id: u64, offset: u64, len: u64) -> Result<Vec<u8>, String>;
    fn copy_buffer(
        &self,
        src_id: u64,
        src_offset: u64,
        dst_id: u64,
        dst_offset: u64,
        len: u64,
    ) -> Result<(), String>;
    fn destroy_buffer(&self, buffer_id: u64) -> Result<(), String>;

    fn create_shader_module(&self, wgsl_source: &str) -> Result<u64, String>;
    fn create_compute_pipeline(&self, shader_id: u64, entry_point: &str) -> Result<u64, String>;
    fn destroy_shader(&self, shader_id: u64) -> Result<(), String>;
    fn destroy_pipeline(&self, pipeline_id: u64) -> Result<(), String>;

    fn submit_batch(&self, ops: &[DispatchOp]) -> Result<(), String>;
}

/// Deterministic CPU reference GPU compute backend for headless CI, tests, and non-GPU hosts.
///
/// Validates WGSL compute entry points and executes standard compute kernels (`vec_add`,
/// `vec_mul`, `vec_scale`, `relu`, `matvec`) directly over isolated VRAM-emulated buffers.
pub struct MockGpuBackend {
    next_id: AtomicU64,
    buffers: Mutex<HashMap<u64, MockBuffer>>,
    shaders: Mutex<HashMap<u64, String>>,
    pipelines: Mutex<HashMap<u64, MockPipeline>>,
}

struct MockBuffer {
    data: Vec<u8>,
    usage: BufferUsage,
}

struct MockPipeline {
    entry_point: String,
    #[allow(dead_code)]
    shader_id: u64,
}

impl Default for MockGpuBackend {
    fn default() -> Self {
        Self::new()
    }
}

impl MockGpuBackend {
    pub fn new() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            buffers: Mutex::new(HashMap::new()),
            shaders: Mutex::new(HashMap::new()),
            pipelines: Mutex::new(HashMap::new()),
        }
    }

    fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn bytes_to_f32(bytes: &[u8]) -> Result<Vec<f32>, String> {
        if bytes.len() % 4 != 0 {
            return Err("buffer byte length is not a multiple of 4 (f32)".to_string());
        }
        Ok(bytes
            .chunks_exact(4)
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect())
    }

    fn f32_to_bytes(vals: &[f32]) -> Vec<u8> {
        let mut out = Vec::with_capacity(vals.len() * 4);
        for v in vals {
            out.extend_from_slice(&v.to_le_bytes());
        }
        out
    }
}

impl GpuBackend for MockGpuBackend {
    fn is_available(&self) -> bool {
        true
    }

    fn adapter_info(&self) -> AdapterInfo {
        AdapterInfo {
            name: "Solid Reference Compute Device (CPU Mock)".to_string(),
            backend: GpuBackendKind::Mock,
            max_buffer_bytes: 256 * 1024 * 1024,
            max_workgroups_per_dim: 65_535,
            supports_f16: true,
            supports_subgroups: false,
        }
    }

    fn create_buffer(&self, size_bytes: u64, usage: BufferUsage) -> Result<u64, String> {
        let id = self.alloc_id();
        self.buffers.lock().unwrap().insert(
            id,
            MockBuffer {
                data: vec![0u8; size_bytes as usize],
                usage,
            },
        );
        Ok(id)
    }

    fn create_buffer_init(&self, data: &[u8], usage: BufferUsage) -> Result<u64, String> {
        let id = self.alloc_id();
        self.buffers.lock().unwrap().insert(
            id,
            MockBuffer {
                data: data.to_vec(),
                usage,
            },
        );
        Ok(id)
    }

    fn write_buffer(&self, buffer_id: u64, offset: u64, data: &[u8]) -> Result<(), String> {
        let mut map = self.buffers.lock().unwrap();
        let buf = map
            .get_mut(&buffer_id)
            .ok_or_else(|| format!("invalid buffer handle {buffer_id}"))?;
        if buf.usage == BufferUsage::StorageReadOnly {
            return Err("cannot write to read-only GPU buffer (StorageReadOnly)".to_string());
        }
        let start = offset as usize;
        let end = start
            .checked_add(data.len())
            .ok_or_else(|| "write offset overflow".to_string())?;
        if end > buf.data.len() {
            return Err(format!(
                "write range {}..{} exceeds buffer size {}",
                start,
                end,
                buf.data.len()
            ));
        }
        buf.data[start..end].copy_from_slice(data);
        Ok(())
    }

    fn read_buffer(&self, buffer_id: u64, offset: u64, len: u64) -> Result<Vec<u8>, String> {
        let map = self.buffers.lock().unwrap();
        let buf = map
            .get(&buffer_id)
            .ok_or_else(|| format!("invalid buffer handle {buffer_id}"))?;
        let start = offset as usize;
        let end = start
            .checked_add(len as usize)
            .ok_or_else(|| "read offset overflow".to_string())?;
        if end > buf.data.len() {
            return Err(format!(
                "read range {}..{} exceeds buffer size {}",
                start,
                end,
                buf.data.len()
            ));
        }
        Ok(buf.data[start..end].to_vec())
    }

    fn copy_buffer(
        &self,
        src_id: u64,
        src_offset: u64,
        dst_id: u64,
        dst_offset: u64,
        len: u64,
    ) -> Result<(), String> {
        if src_offset % 4 != 0 || dst_offset % 4 != 0 || len % 4 != 0 {
            return Err(
                "copy_buffer src_offset, dst_offset, and len must all be 4-byte aligned"
                    .to_string(),
            );
        }
        let mut map = self.buffers.lock().unwrap();
        let slice = {
            let src = map
                .get(&src_id)
                .ok_or_else(|| format!("invalid source buffer handle {src_id}"))?;
            let s0 = src_offset as usize;
            let s1 = s0
                .checked_add(len as usize)
                .ok_or_else(|| "copy src overflow".to_string())?;
            if s1 > src.data.len() {
                return Err("copy source range out of bounds".to_string());
            }
            src.data[s0..s1].to_vec()
        };
        let dst = map
            .get_mut(&dst_id)
            .ok_or_else(|| format!("invalid destination buffer handle {dst_id}"))?;
        if dst.usage == BufferUsage::StorageReadOnly {
            return Err("cannot copy into read-only GPU buffer (StorageReadOnly)".to_string());
        }
        let d0 = dst_offset as usize;
        let d1 = d0
            .checked_add(slice.len())
            .ok_or_else(|| "copy dst overflow".to_string())?;
        if d1 > dst.data.len() {
            return Err("copy destination range out of bounds".to_string());
        }
        dst.data[d0..d1].copy_from_slice(&slice);
        Ok(())
    }

    fn destroy_buffer(&self, buffer_id: u64) -> Result<(), String> {
        self.buffers.lock().unwrap().remove(&buffer_id);
        Ok(())
    }

    fn create_shader_module(&self, wgsl_source: &str) -> Result<u64, String> {
        if !wgsl_source.contains("@compute") || !wgsl_source.contains("fn ") {
            return Err("invalid WGSL compute shader: missing '@compute' entry function".to_string());
        }
        let id = self.alloc_id();
        self.shaders.lock().unwrap().insert(id, wgsl_source.to_string());
        Ok(id)
    }

    fn create_compute_pipeline(&self, shader_id: u64, entry_point: &str) -> Result<u64, String> {
        let shaders = self.shaders.lock().unwrap();
        let src = shaders
            .get(&shader_id)
            .ok_or_else(|| format!("invalid shader module handle {shader_id}"))?;
        let fn_pat = format!("fn {entry_point}");
        if !src.contains(&fn_pat) {
            return Err(format!(
                "WGSL entry point '{entry_point}' not found in shader module {shader_id}"
            ));
        }
        let id = self.alloc_id();
        self.pipelines.lock().unwrap().insert(
            id,
            MockPipeline {
                entry_point: entry_point.to_string(),
                shader_id,
            },
        );
        Ok(id)
    }

    fn destroy_shader(&self, shader_id: u64) -> Result<(), String> {
        self.shaders.lock().unwrap().remove(&shader_id);
        Ok(())
    }

    fn destroy_pipeline(&self, pipeline_id: u64) -> Result<(), String> {
        self.pipelines.lock().unwrap().remove(&pipeline_id);
        Ok(())
    }

    fn submit_batch(&self, ops: &[DispatchOp]) -> Result<(), String> {
        let pipelines = self.pipelines.lock().unwrap();
        let mut buffers = self.buffers.lock().unwrap();

        for op in ops {
            let pipe = pipelines
                .get(&op.pipeline_id)
                .ok_or_else(|| format!("invalid pipeline handle {}", op.pipeline_id))?;

            let mut by_slot: HashMap<u32, u64> = HashMap::new();
            for b in &op.bindings {
                by_slot.insert(b.binding, b.buffer_id);
            }

            match pipe.entry_point.as_str() {
                "vec_add" => {
                    let id0 = *by_slot.get(&0).ok_or("vec_add requires binding 0")?;
                    let id1 = *by_slot.get(&1).ok_or("vec_add requires binding 1")?;
                    let id2 = *by_slot.get(&2).ok_or("vec_add requires binding 2")?;
                    let a = Self::bytes_to_f32(&buffers.get(&id0).ok_or("bad b0")?.data)?;
                    let b = Self::bytes_to_f32(&buffers.get(&id1).ok_or("bad b1")?.data)?;
                    let n = a.len().min(b.len());
                    let out: Vec<f32> = (0..n).map(|i| a[i] + b[i]).collect();
                    let raw = Self::f32_to_bytes(&out);
                    let dst = buffers.get_mut(&id2).ok_or("bad b2")?;
                    if dst.usage == BufferUsage::StorageReadOnly {
                        return Err("cannot write dispatch output to read-only buffer".to_string());
                    }
                    let copy_len = raw.len().min(dst.data.len());
                    dst.data[..copy_len].copy_from_slice(&raw[..copy_len]);
                }
                "vec_mul" => {
                    let id0 = *by_slot.get(&0).ok_or("vec_mul requires binding 0")?;
                    let id1 = *by_slot.get(&1).ok_or("vec_mul requires binding 1")?;
                    let id2 = *by_slot.get(&2).ok_or("vec_mul requires binding 2")?;
                    let a = Self::bytes_to_f32(&buffers.get(&id0).ok_or("bad b0")?.data)?;
                    let b = Self::bytes_to_f32(&buffers.get(&id1).ok_or("bad b1")?.data)?;
                    let n = a.len().min(b.len());
                    let out: Vec<f32> = (0..n).map(|i| a[i] * b[i]).collect();
                    let raw = Self::f32_to_bytes(&out);
                    let dst = buffers.get_mut(&id2).ok_or("bad b2")?;
                    if dst.usage == BufferUsage::StorageReadOnly {
                        return Err("cannot write dispatch output to read-only buffer".to_string());
                    }
                    let copy_len = raw.len().min(dst.data.len());
                    dst.data[..copy_len].copy_from_slice(&raw[..copy_len]);
                }
                "vec_scale" => {
                    let id0 = *by_slot.get(&0).ok_or("vec_scale requires binding 0")?;
                    let inp = Self::bytes_to_f32(&buffers.get(&id0).ok_or("bad b0")?.data)?;
                    let (scale, bias, out_id) = if let Some(&id2) = by_slot.get(&2) {
                        let id1 = *by_slot.get(&1).ok_or("vec_scale requires binding 1")?;
                        let params = Self::bytes_to_f32(&buffers.get(&id1).ok_or("bad b1")?.data)?;
                        let s = params.first().copied().unwrap_or(1.0);
                        let b = params.get(1).copied().unwrap_or(0.0);
                        (s, b, id2)
                    } else {
                        let id1 = *by_slot.get(&1).ok_or("vec_scale requires binding 1")?;
                        (2.0, 0.0, id1)
                    };
                    let out: Vec<f32> = inp.iter().map(|&x| x * scale + bias).collect();
                    let raw = Self::f32_to_bytes(&out);
                    let dst = buffers.get_mut(&out_id).ok_or("bad out buf")?;
                    if dst.usage == BufferUsage::StorageReadOnly {
                        return Err("cannot write dispatch output to read-only buffer".to_string());
                    }
                    let copy_len = raw.len().min(dst.data.len());
                    dst.data[..copy_len].copy_from_slice(&raw[..copy_len]);
                }
                "relu" => {
                    let id0 = *by_slot.get(&0).ok_or("relu requires binding 0")?;
                    let id1 = *by_slot.get(&1).ok_or("relu requires binding 1")?;
                    let inp = Self::bytes_to_f32(&buffers.get(&id0).ok_or("bad b0")?.data)?;
                    let out: Vec<f32> = inp.iter().map(|&x| x.max(0.0)).collect();
                    let raw = Self::f32_to_bytes(&out);
                    let dst = buffers.get_mut(&id1).ok_or("bad b1")?;
                    if dst.usage == BufferUsage::StorageReadOnly {
                        return Err("cannot write dispatch output to read-only buffer".to_string());
                    }
                    let copy_len = raw.len().min(dst.data.len());
                    dst.data[..copy_len].copy_from_slice(&raw[..copy_len]);
                }
                "matvec" => {
                    // binding 0 = weights [M x K] row-major f32, binding 1 = input [K], binding 2 = output [M]
                    let id_w = *by_slot.get(&0).ok_or("matvec requires binding 0 (weights)")?;
                    let id_x = *by_slot.get(&1).ok_or("matvec requires binding 1 (input)")?;
                    let id_y = *by_slot.get(&2).ok_or("matvec requires binding 2 (output)")?;
                    let w = Self::bytes_to_f32(&buffers.get(&id_w).ok_or("bad weights")? .data)?;
                    let x = Self::bytes_to_f32(&buffers.get(&id_x).ok_or("bad x")? .data)?;
                    let k = x.len();
                    if k == 0 || w.len() % k != 0 {
                        return Err(format!(
                            "matvec shape mismatch: weights len {} not divisible by input len {}",
                            w.len(),
                            k
                        ));
                    }
                    let m = w.len() / k;
                    let mut y = vec![0.0_f32; m];
                    for r in 0..m {
                        let mut acc = 0.0_f32;
                        for c in 0..k {
                            acc += w[r * k + c] * x[c];
                        }
                        y[r] = acc;
                    }
                    let raw = Self::f32_to_bytes(&y);
                    let dst = buffers.get_mut(&id_y).ok_or("bad y")?;
                    if dst.usage == BufferUsage::StorageReadOnly {
                        return Err("cannot write dispatch output to read-only buffer".to_string());
                    }
                    let copy_len = raw.len().min(dst.data.len());
                    dst.data[..copy_len].copy_from_slice(&raw[..copy_len]);
                }
                other => {
                    return Err(format!(
                        "MockGpuBackend does not emulate custom WGSL kernel '{other}' (build solid-gpu with `--features wgpu` for full WGSL hardware execution)"
                    ));
                }
            }
        }
        Ok(())
    }
}

#[derive(Default)]
struct WorkerGpuResources {
    /// buffer_id -> size_bytes
    buffers: HashMap<u64, u64>,
    shaders: Vec<u64>,
    pipelines: Vec<u64>,
    total_vram_bytes: u64,
}

/// Core stateful GPU plugin implementing `solid:gpu/compute@0.1.0` with per-worker handle
/// isolation, VRAM quotas, fuel metering, zero-copy registered asset loading, and `on_worker_drop`.
pub struct SolidGpuPlugin {
    host: HostBridge,
    bounds: GpuBounds,
    backend: Arc<dyn GpuBackend>,
    workers: Mutex<HashMap<u64, WorkerGpuResources>>,
}

impl SolidGpuPlugin {
    fn select_backend(bounds: &GpuBounds) -> Arc<dyn GpuBackend> {
        #[cfg(feature = "wgpu")]
        {
            if bounds.backend != "mock" {
                if let Ok(hw) = WgpuGpuBackend::try_new(bounds) {
                    return Arc::new(hw);
                }
            }
        }
        let _ = bounds;
        Arc::new(MockGpuBackend::new())
    }

    fn charge_transfer_fuel(&self, worker_id: u64, bytes: usize) -> Result<(), InvokeResult> {
        let kib = (bytes as u64).div_ceil(1024).max(1);
        let cost = kib.saturating_mul(self.bounds.fuel_per_kib_transfer);
        self.host
            .debit_fuel(worker_id, cost)
            .map_err(|_| InvokeResult::OutOfFuel)
    }

    fn verify_owns_buffer(&self, worker_id: u64, buffer_id: u64) -> Result<(), String> {
        let map = self.workers.lock().unwrap();
        let owns = map
            .get(&worker_id)
            .map(|w| w.buffers.contains_key(&buffer_id))
            .unwrap_or(false);
        if owns {
            Ok(())
        } else {
            Err(format!("unknown or unauthorized GPU buffer handle {buffer_id}"))
        }
    }

    fn verify_owns_pipeline(&self, worker_id: u64, pipeline_id: u64) -> Result<(), String> {
        let map = self.workers.lock().unwrap();
        let owns = map
            .get(&worker_id)
            .map(|w| w.pipelines.contains(&pipeline_id))
            .unwrap_or(false);
        if owns {
            Ok(())
        } else {
            Err(format!("unknown or unauthorized GPU pipeline handle {pipeline_id}"))
        }
    }

    fn reserve_vram(&self, worker_id: u64, size_bytes: u64) -> Result<(), String> {
        if size_bytes == 0 {
            return Err("GPU buffer size must be > 0".to_string());
        }
        if size_bytes > self.bounds.max_buffer_bytes {
            return Err(format!(
                "buffer size {size_bytes} exceeds max_buffer_bytes ({})",
                self.bounds.max_buffer_bytes
            ));
        }
        let mut map = self.workers.lock().unwrap();
        let entry = map.entry(worker_id).or_default();
        if entry.buffers.len() >= self.bounds.max_buffers_per_worker {
            return Err(format!(
                "worker buffer count limit ({}) exceeded",
                self.bounds.max_buffers_per_worker
            ));
        }
        let next = entry
            .total_vram_bytes
            .checked_add(size_bytes)
            .ok_or_else(|| "VRAM accounting overflow".to_string())?;
        if next > self.bounds.max_total_vram_bytes {
            return Err(format!(
                "worker VRAM quota exceeded ({next} > {})",
                self.bounds.max_total_vram_bytes
            ));
        }
        entry.total_vram_bytes = next;
        Ok(())
    }

    fn release_vram_reservation(&self, worker_id: u64, size_bytes: u64) {
        if let Some(entry) = self.workers.lock().unwrap().get_mut(&worker_id) {
            entry.total_vram_bytes = entry.total_vram_bytes.saturating_sub(size_bytes);
        }
    }

    /// Returns total VRAM bytes currently tracked across all workers (useful for leak tests).
    pub fn total_tracked_vram_bytes(&self) -> u64 {
        self.workers
            .lock()
            .unwrap()
            .values()
            .map(|w| w.total_vram_bytes)
            .sum()
    }
}

impl SolidNativePlugin for SolidGpuPlugin {
    fn manifest() -> NativePluginManifest {
        NativePluginManifest {
            abi_version: SOLID_NATIVE_ABI_VERSION,
            name: "solid-gpu".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            kind: "gpu".to_string(),
            description: "WebGPU/WebLLM-style GPU compute interface (solid:gpu/compute@0.1.0) with WGSL shaders and zero-copy registered weight buffers".to_string(),
            interfaces: vec![GPU_INTERFACE_ID.to_string()],
            wit_source: GPU_WIT_SOURCE.to_string(),
            requires_main_thread: false,
            cli_commands: vec!["gpu".to_string()],
        }
    }

    fn init(host: HostBridge, config_json: &str) -> Result<Self, String> {
        let bounds: GpuBounds = if config_json.trim().is_empty() || config_json.trim() == "{}" {
            GpuBounds::default()
        } else {
            serde_json::from_str(config_json)
                .map_err(|e| format!("invalid solid-gpu config JSON: {e}"))?
        };
        let backend = Self::select_backend(&bounds);
        let info = backend.adapter_info();
        host.log(
            SOLID_LOG_INFO,
            &format!(
                "solid-gpu initialized: adapter='{}' backend={}",
                info.name,
                info.backend.wit_name()
            ),
        );
        Ok(Self {
            host,
            bounds,
            backend,
            workers: Mutex::new(HashMap::new()),
        })
    }

    fn invoke(
        &self,
        worker_id: u64,
        interface: &str,
        func: &str,
        args: Vec<SolidValue>,
    ) -> InvokeResult {
        if interface != GPU_INTERFACE_ID {
            return InvokeResult::UnknownFunc(format!("{interface}#{func}"));
        }

        match func {
            "is-available" => InvokeResult::ok_one(SolidValue::Bool(self.backend.is_available())),
            "get-adapter-info" => {
                let mut info = self.backend.adapter_info();
                info.max_buffer_bytes = info.max_buffer_bytes.min(self.bounds.max_buffer_bytes);
                info.max_workgroups_per_dim = info
                    .max_workgroups_per_dim
                    .min(self.bounds.max_workgroups_per_dim);
                InvokeResult::ok_one(SolidValue::Record(vec![
                    ("name".into(), SolidValue::String(info.name)),
                    (
                        "backend".into(),
                        SolidValue::Enum(info.backend.wit_name().into()),
                    ),
                    ("max-buffer-bytes".into(), SolidValue::U64(info.max_buffer_bytes)),
                    (
                        "max-workgroups-per-dim".into(),
                        SolidValue::U32(info.max_workgroups_per_dim),
                    ),
                    ("supports-f16".into(), SolidValue::Bool(info.supports_f16)),
                    (
                        "supports-subgroups".into(),
                        SolidValue::Bool(info.supports_subgroups),
                    ),
                ]))
            }
            "create-buffer" => {
                let Some(size_bytes) = args.first().and_then(|v| v.as_u64().ok()) else {
                    return InvokeResult::InvalidArgs("create-buffer(size-bytes, usage)".into());
                };
                let usage = match args.get(1).and_then(|v| v.as_enum().ok()) {
                    Some(u) => match BufferUsage::from_wit(u) {
                        Ok(val) => val,
                        Err(e) => return InvokeResult::ok_one(SolidValue::err_str(e)),
                    },
                    None => return InvokeResult::InvalidArgs("invalid buffer-usage".into()),
                };
                if let Err(e) = self.reserve_vram(worker_id, size_bytes) {
                    return InvokeResult::ok_one(SolidValue::err_str(e));
                }
                match self.backend.create_buffer(size_bytes, usage) {
                    Ok(id) => {
                        self.workers
                            .lock()
                            .unwrap()
                            .entry(worker_id)
                            .or_default()
                            .buffers
                            .insert(id, size_bytes);
                        InvokeResult::ok_one(SolidValue::ok(SolidValue::U64(id)))
                    }
                    Err(e) => {
                        self.release_vram_reservation(worker_id, size_bytes);
                        InvokeResult::ok_one(SolidValue::err_str(e))
                    }
                }
            }
            "write-buffer" => {
                let (Some(buf_id), Some(offset), Some(data)) = (
                    args.first().and_then(|v| v.as_u64().ok()),
                    args.get(1).and_then(|v| v.as_u64().ok()),
                    args.get(2).and_then(|v| v.as_bytes().ok()),
                ) else {
                    return InvokeResult::InvalidArgs("write-buffer(buffer-id, offset, data)".into());
                };
                if let Err(e) = self.verify_owns_buffer(worker_id, buf_id) {
                    return InvokeResult::ok_one(SolidValue::err_str(e));
                }
                if let Err(oof) = self.charge_transfer_fuel(worker_id, data.len()) {
                    return oof;
                }
                match self.backend.write_buffer(buf_id, offset, &data) {
                    Ok(()) => InvokeResult::ok_one(SolidValue::ok_unit()),
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e)),
                }
            }
            "read-buffer" => {
                let (Some(buf_id), Some(offset), Some(len)) = (
                    args.first().and_then(|v| v.as_u64().ok()),
                    args.get(1).and_then(|v| v.as_u64().ok()),
                    args.get(2).and_then(|v| v.as_u64().ok()),
                ) else {
                    return InvokeResult::InvalidArgs("read-buffer(buffer-id, offset, len)".into());
                };
                if let Err(e) = self.verify_owns_buffer(worker_id, buf_id) {
                    return InvokeResult::ok_one(SolidValue::err_str(e));
                }
                if len > self.bounds.max_buffer_bytes {
                    return InvokeResult::ok_one(SolidValue::err_str(
                        "read length exceeds max_buffer_bytes",
                    ));
                }
                if let Err(oof) = self.charge_transfer_fuel(worker_id, len as usize) {
                    return oof;
                }
                match self.backend.read_buffer(buf_id, offset, len) {
                    Ok(bytes) => InvokeResult::ok_one(SolidValue::ok(SolidValue::Bytes(bytes))),
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e)),
                }
            }
            "copy-buffer" => {
                let (Some(src_id), Some(src_off), Some(dst_id), Some(dst_off), Some(len)) = (
                    args.first().and_then(|v| v.as_u64().ok()),
                    args.get(1).and_then(|v| v.as_u64().ok()),
                    args.get(2).and_then(|v| v.as_u64().ok()),
                    args.get(3).and_then(|v| v.as_u64().ok()),
                    args.get(4).and_then(|v| v.as_u64().ok()),
                ) else {
                    return InvokeResult::InvalidArgs(
                        "copy-buffer(src-id, src-offset, dst-id, dst-offset, len)".into(),
                    );
                };
                if let Err(e) = self.verify_owns_buffer(worker_id, src_id) {
                    return InvokeResult::ok_one(SolidValue::err_str(e));
                }
                if let Err(e) = self.verify_owns_buffer(worker_id, dst_id) {
                    return InvokeResult::ok_one(SolidValue::err_str(e));
                }
                if len > self.bounds.max_buffer_bytes {
                    return InvokeResult::ok_one(SolidValue::err_str(
                        "copy length exceeds max_buffer_bytes",
                    ));
                }
                if let Err(oof) = self.charge_transfer_fuel(worker_id, len as usize) {
                    return oof;
                }
                match self
                    .backend
                    .copy_buffer(src_id, src_off, dst_id, dst_off, len)
                {
                    Ok(()) => InvokeResult::ok_one(SolidValue::ok_unit()),
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e)),
                }
            }
            "load-registered-buffer" => {
                let Some(asset_id) = args.first().and_then(|v| v.as_str().ok()) else {
                    return InvokeResult::InvalidArgs("load-registered-buffer(asset-id)".into());
                };
                let Some((bytes, _sha256)) = self.host.get_registered_asset(asset_id) else {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "registered GPU asset '{asset_id}' not found"
                    )));
                };
                let size_bytes = bytes.len() as u64;
                if let Err(oof) = self.charge_transfer_fuel(worker_id, bytes.len()) {
                    return oof;
                }
                if let Err(e) = self.reserve_vram(worker_id, size_bytes) {
                    return InvokeResult::ok_one(SolidValue::err_str(e));
                }
                match self
                    .backend
                    .create_buffer_init(&bytes, BufferUsage::StorageReadOnly)
                {
                    Ok(id) => {
                        self.workers
                            .lock()
                            .unwrap()
                            .entry(worker_id)
                            .or_default()
                            .buffers
                            .insert(id, size_bytes);
                        InvokeResult::ok_one(SolidValue::ok(SolidValue::U64(id)))
                    }
                    Err(e) => {
                        self.release_vram_reservation(worker_id, size_bytes);
                        InvokeResult::ok_one(SolidValue::err_str(e))
                    }
                }
            }
            "destroy-buffer" => {
                let Some(buf_id) = args.first().and_then(|v| v.as_u64().ok()) else {
                    return InvokeResult::InvalidArgs("destroy-buffer(buffer-id)".into());
                };
                let removed_size = {
                    let mut map = self.workers.lock().unwrap();
                    map.get_mut(&worker_id).and_then(|w| {
                        let sz = w.buffers.remove(&buf_id)?;
                        w.total_vram_bytes = w.total_vram_bytes.saturating_sub(sz);
                        Some(sz)
                    })
                };
                let Some(_) = removed_size else {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "unknown or unauthorized GPU buffer handle {buf_id}"
                    )));
                };
                match self.backend.destroy_buffer(buf_id) {
                    Ok(()) => InvokeResult::ok_one(SolidValue::ok_unit()),
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e)),
                }
            }
            "create-shader-module" => {
                if !self.bounds.allow_custom_wgsl {
                    return InvokeResult::ok_one(SolidValue::err_str(
                        "custom WGSL shader compilation disabled by GpuBounds (allow_custom_wgsl=false)",
                    ));
                }
                let Some(wgsl) = args.first().and_then(|v| v.as_str().ok()) else {
                    return InvokeResult::InvalidArgs("create-shader-module(wgsl-source)".into());
                };
                if wgsl.len() > self.bounds.max_wgsl_source_bytes {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "WGSL source length {} exceeds max_wgsl_source_bytes ({})",
                        wgsl.len(),
                        self.bounds.max_wgsl_source_bytes
                    )));
                }
                let current_shaders = self
                    .workers
                    .lock()
                    .unwrap()
                    .get(&worker_id)
                    .map(|w| w.shaders.len())
                    .unwrap_or(0);
                if current_shaders >= self.bounds.max_shaders_per_worker {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "worker shader count limit ({}) exceeded",
                        self.bounds.max_shaders_per_worker
                    )));
                }
                if self
                    .host
                    .debit_fuel(worker_id, self.bounds.fuel_per_shader_compile)
                    .is_err()
                {
                    return InvokeResult::OutOfFuel;
                }
                match self.backend.create_shader_module(wgsl) {
                    Ok(id) => {
                        self.workers
                            .lock()
                            .unwrap()
                            .entry(worker_id)
                            .or_default()
                            .shaders
                            .push(id);
                        InvokeResult::ok_one(SolidValue::ok(SolidValue::U64(id)))
                    }
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e)),
                }
            }
            "create-compute-pipeline" => {
                let (Some(shader_id), Some(entry)) = (
                    args.first().and_then(|v| v.as_u64().ok()),
                    args.get(1).and_then(|v| v.as_str().ok()),
                ) else {
                    return InvokeResult::InvalidArgs(
                        "create-compute-pipeline(shader-id, entry-point)".into(),
                    );
                };
                let (owns_shader, current_pipelines) = self
                    .workers
                    .lock()
                    .unwrap()
                    .get(&worker_id)
                    .map(|w| (w.shaders.contains(&shader_id), w.pipelines.len()))
                    .unwrap_or((false, 0));
                if !owns_shader {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "unknown or unauthorized shader module handle {shader_id}"
                    )));
                }
                if current_pipelines >= self.bounds.max_pipelines_per_worker {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "worker pipeline count limit ({}) exceeded",
                        self.bounds.max_pipelines_per_worker
                    )));
                }
                if self
                    .host
                    .debit_fuel(worker_id, self.bounds.fuel_per_pipeline_create)
                    .is_err()
                {
                    return InvokeResult::OutOfFuel;
                }
                match self.backend.create_compute_pipeline(shader_id, entry) {
                    Ok(id) => {
                        self.workers
                            .lock()
                            .unwrap()
                            .entry(worker_id)
                            .or_default()
                            .pipelines
                            .push(id);
                        InvokeResult::ok_one(SolidValue::ok(SolidValue::U64(id)))
                    }
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e)),
                }
            }
            "destroy-pipeline" => {
                let Some(pipe_id) = args.first().and_then(|v| v.as_u64().ok()) else {
                    return InvokeResult::InvalidArgs("destroy-pipeline(pipeline-id)".into());
                };
                let mut found = false;
                if let Some(w) = self.workers.lock().unwrap().get_mut(&worker_id) {
                    if let Some(pos) = w.pipelines.iter().position(|&id| id == pipe_id) {
                        w.pipelines.remove(pos);
                        found = true;
                    }
                }
                if !found {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "unknown or unauthorized pipeline handle {pipe_id}"
                    )));
                }
                match self.backend.destroy_pipeline(pipe_id) {
                    Ok(()) => InvokeResult::ok_one(SolidValue::ok_unit()),
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e)),
                }
            }
            "submit-batch" => {
                let Some(op_vals) = args.first().and_then(|v| v.as_list().ok()) else {
                    return InvokeResult::InvalidArgs("submit-batch(ops)".into());
                };
                if op_vals.len() > self.bounds.max_batch_ops {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "batch size {} exceeds max_batch_ops ({})",
                        op_vals.len(),
                        self.bounds.max_batch_ops
                    )));
                }
                let mut ops = Vec::with_capacity(op_vals.len());
                for item in op_vals {
                    let pipeline_id = match item.record_field("pipeline-id").and_then(|v| v.as_u64()) {
                        Ok(v) => v,
                        Err(e) => return InvokeResult::InvalidArgs(e),
                    };
                    if let Err(e) = self.verify_owns_pipeline(worker_id, pipeline_id) {
                        return InvokeResult::ok_one(SolidValue::err_str(e));
                    }
                    let wx = match item.record_field("workgroups-x").and_then(|v| v.as_u32()) {
                        Ok(v) => v,
                        Err(e) => return InvokeResult::InvalidArgs(e),
                    };
                    let wy = match item.record_field("workgroups-y").and_then(|v| v.as_u32()) {
                        Ok(v) => v,
                        Err(e) => return InvokeResult::InvalidArgs(e),
                    };
                    let wz = match item.record_field("workgroups-z").and_then(|v| v.as_u32()) {
                        Ok(v) => v,
                        Err(e) => return InvokeResult::InvalidArgs(e),
                    };
                    if wx > self.bounds.max_workgroups_per_dim
                        || wy > self.bounds.max_workgroups_per_dim
                        || wz > self.bounds.max_workgroups_per_dim
                    {
                        return InvokeResult::ok_one(SolidValue::err_str(format!(
                            "workgroup dimensions ({wx},{wy},{wz}) exceed max_workgroups_per_dim ({})",
                            self.bounds.max_workgroups_per_dim
                        )));
                    }
                    let binding_vals = match item.record_field("bindings").and_then(|v| v.as_list()) {
                        Ok(v) => v,
                        Err(e) => return InvokeResult::InvalidArgs(e),
                    };
                    let mut bindings = Vec::with_capacity(binding_vals.len());
                    for bv in binding_vals {
                        let slot = match bv.record_field("binding").and_then(|v| v.as_u32()) {
                            Ok(v) => v,
                            Err(e) => return InvokeResult::InvalidArgs(e),
                        };
                        let buf_id = match bv.record_field("buffer-id").and_then(|v| v.as_u64()) {
                            Ok(v) => v,
                            Err(e) => return InvokeResult::InvalidArgs(e),
                        };
                        if let Err(e) = self.verify_owns_buffer(worker_id, buf_id) {
                            return InvokeResult::ok_one(SolidValue::err_str(e));
                        }
                        bindings.push(BufferBinding {
                            binding: slot,
                            buffer_id: buf_id,
                        });
                    }
                    ops.push(DispatchOp {
                        pipeline_id,
                        bindings,
                        workgroups_x: wx,
                        workgroups_y: wy,
                        workgroups_z: wz,
                    });
                }

                let fuel_cost = (ops.len() as u64).saturating_mul(self.bounds.fuel_per_dispatch);
                if self.host.debit_fuel(worker_id, fuel_cost).is_err() {
                    return InvokeResult::OutOfFuel;
                }

                match self.backend.submit_batch(&ops) {
                    Ok(()) => InvokeResult::ok_one(SolidValue::ok_unit()),
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e)),
                }
            }
            other => InvokeResult::UnknownFunc(format!("{interface}#{other}")),
        }
    }

    fn on_worker_drop(&self, worker_id: u64) {
        if let Some(res) = self.workers.lock().unwrap().remove(&worker_id) {
            for pipe_id in res.pipelines {
                let _ = self.backend.destroy_pipeline(pipe_id);
            }
            for shader_id in res.shaders {
                let _ = self.backend.destroy_shader(shader_id);
            }
            for buf_id in res.buffers.keys() {
                let _ = self.backend.destroy_buffer(*buf_id);
            }
        }
    }

    fn run_cli(&self, args: &[String]) -> Result<String, String> {
        let cmd = args.first().map(|s| s.as_str()).unwrap_or("info");
        match cmd {
            "info" | "--info" => {
                let info = self.backend.adapter_info();
                serde_json::to_string_pretty(&info)
                    .map(|s| format!("{s}\n"))
                    .map_err(|e| e.to_string())
            }
            other => Err(format!(
                "unknown solid-gpu command '{other}' (supported: info)"
            )),
        }
    }
}

#[cfg(feature = "native")]
export_solid_native_plugin!(SolidGpuPlugin);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mock_gpu_executes_matvec_linear_layer() {
        let gpu = MockGpuBackend::new();
        // 2x3 weight matrix [[1, 2, 3], [4, 5, 6]] * [10, 20, 30] = [140, 320]
        let weights: Vec<f32> = vec![1.0, 2.0, 3.0, 4.0, 5.0, 6.0];
        let x: Vec<f32> = vec![10.0, 20.0, 30.0];
        let w_buf = gpu
            .create_buffer_init(&MockGpuBackend::f32_to_bytes(&weights), BufferUsage::StorageReadOnly)
            .unwrap();
        let x_buf = gpu
            .create_buffer_init(&MockGpuBackend::f32_to_bytes(&x), BufferUsage::Storage)
            .unwrap();
        let y_buf = gpu.create_buffer(8, BufferUsage::Storage).unwrap();

        let wgsl = "@compute @workgroup_size(1) fn matvec() {}";
        let shader = gpu.create_shader_module(wgsl).unwrap();
        let pipe = gpu.create_compute_pipeline(shader, "matvec").unwrap();
        gpu.submit_batch(&[DispatchOp {
            pipeline_id: pipe,
            bindings: vec![
                BufferBinding { binding: 0, buffer_id: w_buf },
                BufferBinding { binding: 1, buffer_id: x_buf },
                BufferBinding { binding: 2, buffer_id: y_buf },
            ],
            workgroups_x: 2,
            workgroups_y: 1,
            workgroups_z: 1,
        }])
        .unwrap();

        let raw = gpu.read_buffer(y_buf, 0, 8).unwrap();
        let y = MockGpuBackend::bytes_to_f32(&raw).unwrap();
        assert_eq!(y, vec![140.0, 320.0]);
    }

    #[test]
    fn solid_018_gpu_defaults_wgsl_off_enforces_readonly_alignment_and_shader_caps() {
        // 1. Default GpuBounds disables custom WGSL compilation.
        let defaults = GpuBounds::default();
        assert!(
            !defaults.allow_custom_wgsl,
            "allow_custom_wgsl must default to false (SOLID-018)"
        );
        assert!(defaults.poll_timeout_ms > 0);

        // 2. StorageReadOnly immutability in write_buffer, copy_buffer, and dispatch output.
        let gpu = MockGpuBackend::new();
        let ro = gpu
            .create_buffer_init(&[1u8; 16], BufferUsage::StorageReadOnly)
            .unwrap();
        let rw = gpu.create_buffer(16, BufferUsage::Storage).unwrap();
        assert!(
            gpu.write_buffer(ro, 0, &[2u8; 4]).is_err(),
            "write_buffer into StorageReadOnly must fail"
        );
        assert!(
            gpu.copy_buffer(rw, 0, ro, 0, 4).is_err(),
            "copy_buffer destination StorageReadOnly must fail"
        );
        // Unaligned copy_buffer must fail cleanly.
        assert!(
            gpu.copy_buffer(rw, 1, rw, 0, 4).is_err(),
            "unaligned src_offset in copy_buffer must fail"
        );
        assert!(
            gpu.copy_buffer(rw, 0, rw, 0, 3).is_err(),
            "unaligned len in copy_buffer must fail"
        );

        let sh = gpu
            .create_shader_module("@compute @workgroup_size(1) fn vec_add() {}")
            .unwrap();
        let pipe = gpu.create_compute_pipeline(sh, "vec_add").unwrap();
        assert!(
            gpu.submit_batch(&[DispatchOp {
                pipeline_id: pipe,
                bindings: vec![
                    BufferBinding { binding: 0, buffer_id: rw },
                    BufferBinding { binding: 1, buffer_id: rw },
                    BufferBinding { binding: 2, buffer_id: ro },
                ],
                workgroups_x: 1,
                workgroups_y: 1,
                workgroups_z: 1,
            }])
            .is_err(),
            "vec_add writing to StorageReadOnly output must fail"
        );

        // 3. SolidGpuPlugin default rejects custom WGSL and enforces shader count + fuel caps.
        extern "C" fn noop_debit(_ctx: *mut std::ffi::c_void, _wid: u64, _amt: u64) -> i32 {
            solid_native_abi::SOLID_OK
        }
        extern "C" fn noop_log(_ctx: *mut std::ffi::c_void, _lvl: u8, _p: *const u8, _n: usize) {}
        extern "C" fn noop_asset(
            _ctx: *mut std::ffi::c_void,
            _p: *const u8,
            _n: usize,
            _out: *mut solid_native_abi::SolidOwnedBuf,
            _sha: *mut u8,
        ) -> i32 {
            -1
        }
        let noop_bridge = || {
            HostBridge::from_raw(solid_native_abi::SolidHostApiV1 {
                abi_version: SOLID_NATIVE_ABI_VERSION,
                host_ctx: std::ptr::null_mut(),
                debit_fuel: noop_debit,
                log: noop_log,
                get_registered_asset: noop_asset,
            })
        };
        let plugin_default =
            SolidGpuPlugin::init(noop_bridge(), r#"{"backend":"mock"}"#).unwrap();
        let denied = plugin_default.invoke(
            1,
            GPU_INTERFACE_ID,
            "create-shader-module",
            vec![SolidValue::String("@compute fn vec_add() {}".into())],
        );
        match denied {
            InvokeResult::Ok(vals) => {
                assert!(matches!(vals.first(), Some(SolidValue::Result(Err(_)))));
            }
            other => panic!("expected Err result for disabled custom WGSL, got {other:?}"),
        }

        let plugin_capped = SolidGpuPlugin::init(
            noop_bridge(),
            r#"{"backend":"mock","allow_custom_wgsl":true,"max_shaders_per_worker":1}"#,
        )
        .unwrap();
        let first = plugin_capped.invoke(
            1,
            GPU_INTERFACE_ID,
            "create-shader-module",
            vec![SolidValue::String("@compute fn vec_add() {}".into())],
        );
        assert!(matches!(first, InvokeResult::Ok(ref v) if matches!(v.first(), Some(SolidValue::Result(Ok(_))))));
        let second = plugin_capped.invoke(
            1,
            GPU_INTERFACE_ID,
            "create-shader-module",
            vec![SolidValue::String("@compute fn vec_mul() {}".into())],
        );
        assert!(
            matches!(second, InvokeResult::Ok(ref v) if matches!(v.first(), Some(SolidValue::Result(Err(_))))),
            "exceeding max_shaders_per_worker must return Err"
        );
    }
}
