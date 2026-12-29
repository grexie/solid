//! Hardware GPU compute backend powered by pure-Rust `wgpu` (Metal / Vulkan / DX12 / WebGPU).

use crate::{AdapterInfo, BufferUsage, DispatchOp, GpuBackend, GpuBackendKind, GpuBounds};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Mutex;
use std::time::Duration;

pub struct WgpuGpuBackend {
    device: wgpu::Device,
    queue: wgpu::Queue,
    info: AdapterInfo,
    poll_timeout: Duration,
    next_id: AtomicU64,
    buffers: Mutex<HashMap<u64, WgpuBufEntry>>,
    shaders: Mutex<HashMap<u64, wgpu::ShaderModule>>,
    pipelines: Mutex<HashMap<u64, wgpu::ComputePipeline>>,
}

struct WgpuBufEntry {
    buffer: wgpu::Buffer,
    size: u64,
    aligned_size: u64,
    usage: BufferUsage,
}

impl WgpuGpuBackend {
    /// Initializes a real hardware `wgpu` adapter and logical compute device.
    pub fn try_new(bounds: &GpuBounds) -> Result<Self, String> {
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("failed to build wgpu init runtime: {e}"))?;

        let instance = wgpu::Instance::default();
        let adapter = rt
            .block_on(instance.request_adapter(&wgpu::RequestAdapterOptions {
                power_preference: wgpu::PowerPreference::HighPerformance,
                compatible_surface: None,
                force_fallback_adapter: false,
                apply_limit_buckets: false,
            }))
            .map_err(|e| format!("no compatible wgpu adapter found: {e}"))?;

        let raw_info = adapter.get_info();
        let adapter_limits = adapter.limits();
        let adapter_features = adapter.features();

        let supports_f16 = adapter_features.contains(wgpu::Features::SHADER_F16);
        let supports_subgroups = adapter_features.contains(wgpu::Features::SUBGROUP);

        let mut req_features = wgpu::Features::empty();
        if supports_f16 {
            req_features |= wgpu::Features::SHADER_F16;
        }
        if supports_subgroups {
            req_features |= wgpu::Features::SUBGROUP;
        }

        let (device, queue) = rt
            .block_on(adapter.request_device(&wgpu::DeviceDescriptor {
                label: Some("solid-gpu-device"),
                required_features: req_features,
                required_limits: wgpu::Limits::downlevel_defaults().using_resolution(adapter_limits.clone()),
                ..Default::default()
            }))
            .map_err(|e| format!("failed to request wgpu device: {e}"))?;

        let backend_kind = match raw_info.backend {
            wgpu::Backend::Metal => GpuBackendKind::Metal,
            wgpu::Backend::Vulkan => GpuBackendKind::Vulkan,
            wgpu::Backend::Dx12 => GpuBackendKind::Dx12,
            wgpu::Backend::BrowserWebGpu => GpuBackendKind::WebGpu,
            wgpu::Backend::Gl => GpuBackendKind::Gl,
            _ => GpuBackendKind::None,
        };

        let info = AdapterInfo {
            name: raw_info.name,
            backend: backend_kind,
            max_buffer_bytes: adapter_limits
                .max_buffer_size
                .min(bounds.max_buffer_bytes),
            max_workgroups_per_dim: adapter_limits
                .max_compute_workgroups_per_dimension
                .min(bounds.max_workgroups_per_dim),
            supports_f16,
            supports_subgroups,
        };

        Ok(Self {
            device,
            queue,
            info,
            poll_timeout: Duration::from_millis(bounds.poll_timeout_ms.max(100)),
            next_id: AtomicU64::new(1),
            buffers: Mutex::new(HashMap::new()),
            shaders: Mutex::new(HashMap::new()),
            pipelines: Mutex::new(HashMap::new()),
        })
    }

    fn alloc_id(&self) -> u64 {
        self.next_id.fetch_add(1, Ordering::Relaxed)
    }

    fn map_usage(usage: BufferUsage) -> wgpu::BufferUsages {
        match usage {
            BufferUsage::Storage => {
                wgpu::BufferUsages::STORAGE
                    | wgpu::BufferUsages::COPY_SRC
                    | wgpu::BufferUsages::COPY_DST
            }
            // StorageReadOnly omits COPY_DST so GPU writes/copies cannot mutate immutable weights (`SOLID-018`).
            BufferUsage::StorageReadOnly => {
                wgpu::BufferUsages::STORAGE | wgpu::BufferUsages::COPY_SRC
            }
            BufferUsage::Uniform => {
                wgpu::BufferUsages::UNIFORM
                    | wgpu::BufferUsages::COPY_SRC
                    | wgpu::BufferUsages::COPY_DST
            }
            BufferUsage::Staging => {
                wgpu::BufferUsages::COPY_SRC | wgpu::BufferUsages::COPY_DST
            }
        }
    }

    fn poll_submission(&self, submission_index: Option<wgpu::SubmissionIndex>) -> Result<(), String> {
        self.device
            .poll(wgpu::PollType::Wait {
                submission_index,
                timeout: Some(self.poll_timeout),
            })
            .map(|_| ())
            .map_err(|e| format!("wgpu device poll timed out or failed: {e}"))
    }

    /// Rounds up to 4-byte alignment required by WebGPU `copy_buffer_to_buffer` / `write_buffer`.
    fn align_up_4(n: u64) -> u64 {
        (n + 3) & !3
    }
}

impl GpuBackend for WgpuGpuBackend {
    fn is_available(&self) -> bool {
        true
    }

    fn adapter_info(&self) -> AdapterInfo {
        self.info.clone()
    }

    fn create_buffer(&self, size_bytes: u64, usage: BufferUsage) -> Result<u64, String> {
        let aligned = Self::align_up_4(size_bytes.max(4));
        let buffer = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("solid-gpu-buf"),
            size: aligned,
            usage: Self::map_usage(usage),
            mapped_at_creation: false,
        });
        let id = self.alloc_id();
        self.buffers.lock().unwrap().insert(
            id,
            WgpuBufEntry {
                buffer,
                size: size_bytes,
                aligned_size: aligned,
                usage,
            },
        );
        Ok(id)
    }

    fn create_buffer_init(&self, data: &[u8], usage: BufferUsage) -> Result<u64, String> {
        let size_bytes = data.len().max(4) as u64;
        let aligned = Self::align_up_4(size_bytes);
        // Use `mapped_at_creation: true` so `StorageReadOnly` buffers can be populated once
        // without granting `BufferUsages::COPY_DST` (`SOLID-018`).
        let buffer = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("solid-gpu-buf-init"),
            size: aligned,
            usage: Self::map_usage(usage),
            mapped_at_creation: true,
        });
        if !data.is_empty() {
            let mut view = buffer
                .slice(..)
                .get_mapped_range_mut()
                .map_err(|e| format!("wgpu mapped_at_creation error: {e:?}"))?;
            view.slice(..data.len()).copy_from_slice(data);
        }
        buffer.unmap();
        let id = self.alloc_id();
        self.buffers.lock().unwrap().insert(
            id,
            WgpuBufEntry {
                buffer,
                size: size_bytes,
                aligned_size: aligned,
                usage,
            },
        );
        Ok(id)
    }

    fn write_buffer(&self, buffer_id: u64, offset: u64, data: &[u8]) -> Result<(), String> {
        let map = self.buffers.lock().unwrap();
        let entry = map
            .get(&buffer_id)
            .ok_or_else(|| format!("invalid wgpu buffer handle {buffer_id}"))?;
        if entry.usage == BufferUsage::StorageReadOnly {
            return Err("cannot write to read-only GPU buffer (StorageReadOnly)".to_string());
        }
        let end = offset
            .checked_add(data.len() as u64)
            .ok_or_else(|| "write_buffer offset overflow".to_string())?;
        if end > entry.size {
            return Err("write_buffer range exceeds buffer size".to_string());
        }
        if offset % 4 != 0 {
            return Err("wgpu write_buffer offset must be 4-byte aligned".to_string());
        }
        let aligned_len = Self::align_up_4(data.len() as u64);
        if offset
            .checked_add(aligned_len)
            .map(|e| e > entry.aligned_size)
            .unwrap_or(true)
        {
            return Err("wgpu write_buffer aligned range exceeds buffer allocation".to_string());
        }
        if data.len() % 4 == 0 {
            self.queue.write_buffer(&entry.buffer, offset, data);
        } else {
            let mut padded = data.to_vec();
            while padded.len() % 4 != 0 {
                padded.push(0);
            }
            self.queue.write_buffer(&entry.buffer, offset, &padded);
        }
        Ok(())
    }

    fn read_buffer(&self, buffer_id: u64, offset: u64, len: u64) -> Result<Vec<u8>, String> {
        let aligned_len = Self::align_up_4(len);
        if offset % 4 != 0 {
            return Err("wgpu read_buffer offset must be 4-byte aligned".to_string());
        }
        let staging = self.device.create_buffer(&wgpu::BufferDescriptor {
            label: Some("solid-gpu-readback"),
            size: aligned_len.max(4),
            usage: wgpu::BufferUsages::MAP_READ | wgpu::BufferUsages::COPY_DST,
            mapped_at_creation: false,
        });

        let sub_idx = {
            let map = self.buffers.lock().unwrap();
            let entry = map
                .get(&buffer_id)
                .ok_or_else(|| format!("invalid wgpu buffer handle {buffer_id}"))?;
            let end = offset
                .checked_add(len)
                .ok_or_else(|| "read_buffer offset overflow".to_string())?;
            if end > entry.size {
                return Err("read_buffer range exceeds buffer size".to_string());
            }
            let mut encoder = self
                .device
                .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                    label: Some("solid-gpu-readback-enc"),
                });
            encoder.copy_buffer_to_buffer(&entry.buffer, offset, &staging, 0, aligned_len);
            self.queue.submit(Some(encoder.finish()))
        };

        let slice = staging.slice(0..aligned_len);
        let (tx, rx) = std::sync::mpsc::channel();
        slice.map_async(wgpu::MapMode::Read, move |res| {
            let _ = tx.send(res);
        });
        self.poll_submission(sub_idx)?;
        rx.recv_timeout(self.poll_timeout)
            .map_err(|e| format!("wgpu readback channel timeout/error: {e}"))?
            .map_err(|e| format!("wgpu readback map error: {e:?}"))?;

        let view = slice
            .get_mapped_range()
            .map_err(|e| format!("wgpu mapped range error: {e:?}"))?;
        let data = view[..len as usize].to_vec();
        drop(view);
        staging.unmap();
        Ok(data)
    }

    fn copy_buffer(
        &self,
        src_id: u64,
        src_offset: u64,
        dst_id: u64,
        dst_offset: u64,
        len: u64,
    ) -> Result<(), String> {
        // Require strict 4-byte alignment on offsets & length instead of padding past dst (`SOLID-018`).
        if src_offset % 4 != 0 || dst_offset % 4 != 0 || len % 4 != 0 {
            return Err(
                "wgpu copy_buffer src_offset, dst_offset, and len must all be 4-byte aligned"
                    .to_string(),
            );
        }
        let map = self.buffers.lock().unwrap();
        let src = map
            .get(&src_id)
            .ok_or_else(|| format!("invalid source buffer handle {src_id}"))?;
        let dst = map
            .get(&dst_id)
            .ok_or_else(|| format!("invalid dest buffer handle {dst_id}"))?;
        if dst.usage == BufferUsage::StorageReadOnly {
            return Err("cannot copy into read-only GPU buffer (StorageReadOnly)".to_string());
        }
        let src_end = src_offset
            .checked_add(len)
            .ok_or_else(|| "copy_buffer src overflow".to_string())?;
        let dst_end = dst_offset
            .checked_add(len)
            .ok_or_else(|| "copy_buffer dst overflow".to_string())?;
        if src_end > src.size || dst_end > dst.size {
            return Err("copy_buffer range out of bounds".to_string());
        }
        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("solid-gpu-copy-enc"),
            });
        encoder.copy_buffer_to_buffer(&src.buffer, src_offset, &dst.buffer, dst_offset, len);
        self.queue.submit(Some(encoder.finish()));
        Ok(())
    }

    fn destroy_buffer(&self, buffer_id: u64) -> Result<(), String> {
        if let Some(entry) = self.buffers.lock().unwrap().remove(&buffer_id) {
            entry.buffer.destroy();
        }
        Ok(())
    }

    fn create_shader_module(&self, wgsl_source: &str) -> Result<u64, String> {
        let scope = self.device.push_error_scope(wgpu::ErrorFilter::Validation);
        let module = self
            .device
            .create_shader_module(wgpu::ShaderModuleDescriptor {
                label: Some("solid-gpu-wgsl"),
                source: wgpu::ShaderSource::Wgsl(wgsl_source.into()),
            });
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .map_err(|e| e.to_string())?;
        if let Some(err) = rt.block_on(scope.pop()) {
            return Err(format!("WGSL shader validation error: {err}"));
        }
        let id = self.alloc_id();
        self.shaders.lock().unwrap().insert(id, module);
        Ok(id)
    }

    fn create_compute_pipeline(&self, shader_id: u64, entry_point: &str) -> Result<u64, String> {
        let shaders = self.shaders.lock().unwrap();
        let module = shaders
            .get(&shader_id)
            .ok_or_else(|| format!("invalid shader handle {shader_id}"))?;
        let scope = self.device.push_error_scope(wgpu::ErrorFilter::Validation);
        let pipeline = self
            .device
            .create_compute_pipeline(&wgpu::ComputePipelineDescriptor {
                label: Some("solid-gpu-compute-pipeline"),
                layout: None,
                module,
                entry_point: Some(entry_point),
                compilation_options: Default::default(),
                cache: None,
            });
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .map_err(|e| e.to_string())?;
        if let Some(err) = rt.block_on(scope.pop()) {
            return Err(format!("wgpu compute pipeline validation error: {err}"));
        }
        let id = self.alloc_id();
        self.pipelines.lock().unwrap().insert(id, pipeline);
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
        let buffers = self.buffers.lock().unwrap();

        let scope = self.device.push_error_scope(wgpu::ErrorFilter::Validation);
        let mut encoder = self
            .device
            .create_command_encoder(&wgpu::CommandEncoderDescriptor {
                label: Some("solid-gpu-batch"),
            });

        for op in ops {
            let pipeline = pipelines
                .get(&op.pipeline_id)
                .ok_or_else(|| format!("invalid pipeline handle {}", op.pipeline_id))?;
            let layout = pipeline.get_bind_group_layout(0);
            let mut entries = Vec::with_capacity(op.bindings.len());
            for b in &op.bindings {
                let buf = buffers
                    .get(&b.buffer_id)
                    .ok_or_else(|| format!("invalid buffer handle {}", b.buffer_id))?;
                entries.push(wgpu::BindGroupEntry {
                    binding: b.binding,
                    resource: buf.buffer.as_entire_binding(),
                });
            }
            let bind_group = self.device.create_bind_group(&wgpu::BindGroupDescriptor {
                label: Some("solid-gpu-bg"),
                layout: &layout,
                entries: &entries,
            });
            let mut pass = encoder.begin_compute_pass(&wgpu::ComputePassDescriptor {
                label: Some("solid-gpu-pass"),
                timestamp_writes: None,
            });
            pass.set_pipeline(pipeline);
            pass.set_bind_group(0, &bind_group, &[]);
            pass.dispatch_workgroups(op.workgroups_x, op.workgroups_y, op.workgroups_z);
        }

        let sub_idx = self.queue.submit(Some(encoder.finish()));
        self.poll_submission(sub_idx)?;
        let rt = tokio::runtime::Builder::new_current_thread()
            .build()
            .map_err(|e| e.to_string())?;
        if let Some(err) = rt.block_on(scope.pop()) {
            return Err(format!("wgpu compute dispatch error: {err}"));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wgpu_hardware_metal_vec_add_wgsl() {
        let bounds = GpuBounds::default();
        let Ok(gpu) = WgpuGpuBackend::try_new(&bounds) else {
            // Headless CI machine with no hardware GPU adapter.
            return;
        };
        let info = gpu.adapter_info();
        eprintln!("wgpu adapter: {} ({:?})", info.name, info.backend);

        let a: Vec<f32> = vec![1.0, 2.0, 3.0, 4.0];
        let b: Vec<f32> = vec![10.0, 20.0, 30.0, 40.0];
        let a_bytes: Vec<u8> = a.iter().flat_map(|f| f.to_le_bytes()).collect();
        let b_bytes: Vec<u8> = b.iter().flat_map(|f| f.to_le_bytes()).collect();

        let buf_a = gpu
            .create_buffer_init(&a_bytes, BufferUsage::StorageReadOnly)
            .unwrap();
        let buf_b = gpu
            .create_buffer_init(&b_bytes, BufferUsage::StorageReadOnly)
            .unwrap();
        let buf_out = gpu.create_buffer(16, BufferUsage::Storage).unwrap();

        let wgsl = r#"
            @group(0) @binding(0) var<storage, read> a: array<f32>;
            @group(0) @binding(1) var<storage, read> b: array<f32>;
            @group(0) @binding(2) var<storage, read_write> out: array<f32>;

            @compute @workgroup_size(4)
            fn vec_add(@builtin(global_invocation_id) id: vec3<u32>) {
                let i = id.x;
                out[i] = a[i] + b[i];
            }
        "#;

        let shader = gpu.create_shader_module(wgsl).unwrap();
        let pipe = gpu.create_compute_pipeline(shader, "vec_add").unwrap();
        gpu.submit_batch(&[DispatchOp {
            pipeline_id: pipe,
            bindings: vec![
                crate::BufferBinding { binding: 0, buffer_id: buf_a },
                crate::BufferBinding { binding: 1, buffer_id: buf_b },
                crate::BufferBinding { binding: 2, buffer_id: buf_out },
            ],
            workgroups_x: 1,
            workgroups_y: 1,
            workgroups_z: 1,
        }])
        .unwrap();

        let out_bytes = gpu.read_buffer(buf_out, 0, 16).unwrap();
        let out: Vec<f32> = out_bytes
            .chunks_exact(4)
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        assert_eq!(out, vec![11.0, 22.0, 33.0, 44.0]);
    }

    #[test]
    fn wgpu_validate_all_pinot_webgpu_shaders() {
        let bounds = GpuBounds::default();
        let Ok(gpu) = WgpuGpuBackend::try_new(&bounds) else {
            return;
        };
        let js_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../examples/pinot-web/public/pinot-webgpu.mjs");
        let src = std::fs::read_to_string(&js_path).expect("read pinot-webgpu.mjs");
        let mut count = 0usize;
        let mut rest = src.as_str();
        let mut matvec_q4_src = String::new();
        while let Some(idx) = rest.find("/* wgsl */ `") {
            let prefix = &rest[..idx];
            let name = prefix
                .rsplit("const ")
                .next()
                .and_then(|s| s.split_whitespace().next())
                .unwrap_or("unknown");
            let body_start = idx + "/* wgsl */ `".len();
            let after = &rest[body_start..];
            let end = after.find('`').expect("unterminated wgsl template");
            let wgsl = &after[..end];
            let shader = gpu
                .create_shader_module(wgsl)
                .unwrap_or_else(|e| panic!("WGSL compile error in {name}: {e}"));
            let _pipe = gpu
                .create_compute_pipeline(shader, "main")
                .unwrap_or_else(|e| panic!("Pipeline error in {name}: {e}"));
            eprintln!("  [OK] compiled Metal/WebGPU pipeline: {name}");
            if name == "WGSL_MATVEC_Q4_0" {
                matvec_q4_src = wgsl.to_string();
            }
            count += 1;
            rest = &after[end + 1..];
        }
        assert_eq!(count, 12, "expected all 12 Pinot WebGPU WGSL shaders");

        // Execute WGSL_MATVEC_Q4_0 on real Metal hardware and assert exact numerical parity!
        // Build 4 rows x 32 cols Q4_0 matrix (1 block per row = 20 bytes/row)
        let mut w_bytes = Vec::new();
        let mut expected = Vec::new();
        let x: Vec<f32> = (0..32).map(|i| (i as f32 - 15.5) * 0.25).collect();
        for r in 0..4usize {
            let scale = 0.5_f32 + r as f32 * 0.25;
            w_bytes.extend_from_slice(&scale.to_le_bytes());
            let mut acc = 0.0_f32;
            for j in 0..16usize {
                let lo = ((r * 3 + j) % 16) as u8;
                let hi = ((r * 5 + j + 7) % 16) as u8;
                w_bytes.push(lo | (hi << 4));
                acc += ((lo as i32 - 8) as f32) * x[j] + ((hi as i32 - 8) as f32) * x[j + 16];
            }
            expected.push(acc * scale);
        }
        let cfg_bytes: Vec<u8> = [4u32, 32u32, 0u32, 0u32]
            .iter()
            .flat_map(|v| v.to_le_bytes())
            .collect();
        let x_bytes: Vec<u8> = x.iter().flat_map(|v| v.to_le_bytes()).collect();
        let b_cfg = gpu.create_buffer_init(&cfg_bytes, BufferUsage::Uniform).unwrap();
        let b_w = gpu.create_buffer_init(&w_bytes, BufferUsage::StorageReadOnly).unwrap();
        let b_x = gpu.create_buffer_init(&x_bytes, BufferUsage::StorageReadOnly).unwrap();
        let b_out = gpu.create_buffer(16, BufferUsage::Storage).unwrap();
        let sh = gpu.create_shader_module(&matvec_q4_src).unwrap();
        let pipe = gpu.create_compute_pipeline(sh, "main").unwrap();
        gpu.submit_batch(&[DispatchOp {
            pipeline_id: pipe,
            bindings: vec![
                crate::BufferBinding { binding: 0, buffer_id: b_cfg },
                crate::BufferBinding { binding: 1, buffer_id: b_w },
                crate::BufferBinding { binding: 2, buffer_id: b_x },
                crate::BufferBinding { binding: 3, buffer_id: b_out },
            ],
            workgroups_x: 1,
            workgroups_y: 1,
            workgroups_z: 1,
        }])
        .unwrap();
        let got_bytes = gpu.read_buffer(b_out, 0, 16).unwrap();
        let got: Vec<f32> = got_bytes
            .chunks_exact(4)
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect();
        eprintln!("  [OK] Metal WGSL_MATVEC_Q4_0 parity: got={got:?} expected={expected:?}");
        for (a, b) in got.iter().zip(expected.iter()) {
            assert!((a - b).abs() < 1e-4, "Q4_0 GPU mismatch: {a} vs {b}");
        }
    }
}
