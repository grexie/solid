//! Optional secured ONNX inference provider (`solid:ml/inference@0.1.0`) for Solid.
//!
//! Enforces `MlPolicy` (default `Deny`, or `AllowModels(Vec<ModelId>)` referencing
//! supervisor-registered SHA-256-verified models), bounded inference concurrency,
//! maximum tensor byte limits, execution timeouts, and fuel charges per `compute()`.

pub mod native_plugin;

use async_trait::async_trait;
use sha2::{Digest, Sha256};
use solid_core::{consume_host_fuel, HostExtension, WorkerState};
use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;
use tokio::sync::Semaphore;
use wasmtime::component::{ComponentType, Lift, Linker, Lower};

/// Model identifier registered by the supervisor.
pub type ModelId = String;

/// Tensor data type matching `solid:ml/inference.tensor-dtype`.
#[repr(u8)]
#[derive(Debug, Clone, Copy, PartialEq, Eq, ComponentType, Lift, Lower)]
#[component(enum)]
pub enum TensorDtype {
    #[component(name = "float32")]
    F32,
    #[component(name = "int64")]
    I64,
    #[component(name = "uint8")]
    U8,
}

/// Tensor payload matching `solid:ml/inference.tensor`.
#[derive(Debug, Clone, PartialEq, Eq, ComponentType, Lift, Lower)]
#[component(record)]
pub struct Tensor {
    pub shape: Vec<u32>,
    pub dtype: TensorDtype,
    pub data: Vec<u8>,
}

impl Tensor {
    pub fn from_f32(shape: Vec<u32>, values: &[f32]) -> Self {
        let mut data = Vec::with_capacity(values.len() * 4);
        for v in values {
            data.extend_from_slice(&v.to_le_bytes());
        }
        Self {
            shape,
            dtype: TensorDtype::F32,
            data,
        }
    }

    pub fn as_f32(&self) -> Result<Vec<f32>, String> {
        if self.dtype != TensorDtype::F32 {
            return Err("tensor dtype is not f32".to_string());
        }
        if self.data.len() % 4 != 0 {
            return Err("invalid f32 byte length".to_string());
        }
        Ok(self
            .data
            .chunks_exact(4)
            .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
            .collect())
    }
}

/// Per-worker ML capability policy.
#[derive(Debug, Clone, Default)]
pub enum MlPolicy {
    /// No model inference allowed (default for untrusted workers).
    #[default]
    Deny,
    /// Only explicitly allow-listed, supervisor-registered SHA-256-verified models may be loaded.
    AllowModels(Vec<ModelId>),
}

impl MlPolicy {
    pub fn is_allowed(&self, model_id: &str) -> bool {
        match self {
            MlPolicy::Deny => false,
            MlPolicy::AllowModels(ids) => ids.iter().any(|id| id == model_id),
        }
    }

    /// Attenuates (intersects) two `MlPolicy` values so child workers can never escalate
    /// beyond their parent's allowed model set.
    pub fn intersect(&self, other: &MlPolicy) -> MlPolicy {
        match (self, other) {
            (MlPolicy::Deny, _) | (_, MlPolicy::Deny) => MlPolicy::Deny,
            (MlPolicy::AllowModels(a), MlPolicy::AllowModels(b)) => {
                let allowed: Vec<ModelId> = a
                    .iter()
                    .filter(|id| b.iter().any(|bid| bid == *id))
                    .cloned()
                    .collect();
                if allowed.is_empty() {
                    MlPolicy::Deny
                } else {
                    MlPolicy::AllowModels(allowed)
                }
            }
        }
    }
}

/// Registered model entry verified by SHA-256.
#[derive(Debug, Clone)]
pub struct RegisteredModel {
    pub id: ModelId,
    pub sha256_hex: String,
    pub bytes: Arc<[u8]>,
}

/// Default maximum concurrent open ML inference contexts per worker (`SOLID-018`).
pub const DEFAULT_MAX_CONTEXTS_PER_WORKER: usize = 16;
/// Default maximum cumulative tensor bytes across all contexts of a worker (64 MiB).
pub const DEFAULT_MAX_TOTAL_TENSOR_BYTES_PER_WORKER: usize = 64 * 1024 * 1024;
/// Default fuel charged on `load-model` (`SOLID-018`).
pub const DEFAULT_FUEL_PER_LOAD_MODEL: u64 = 5_000;
/// Default fuel charged per KiB of tensor uploaded/downloaded via `set-input`/`get-output`.
pub const DEFAULT_FUEL_PER_KIB_TENSOR: u64 = 50;

/// Bounds and metering limits for ML inference.
#[derive(Debug, Clone)]
pub struct MlBounds {
    pub max_concurrent_inferences: usize,
    pub max_tensor_bytes: usize,
    pub compute_timeout: Duration,
    pub fuel_per_compute: u64,
}

impl Default for MlBounds {
    fn default() -> Self {
        Self {
            max_concurrent_inferences: 4,
            max_tensor_bytes: 16 * 1024 * 1024,
            compute_timeout: Duration::from_secs(10),
            fuel_per_compute: 50_000,
        }
    }
}

/// Pluggable inference execution backend (backed by ONNX Runtime `ort` when `onnx` feature is enabled,
/// or a deterministic mock/reference backend for headless tests & pure-Rust builds).
#[async_trait]
pub trait MlBackend: Send + Sync + 'static {
    async fn run_inference(
        &self,
        model: &RegisteredModel,
        inputs: HashMap<String, Tensor>,
    ) -> Result<HashMap<String, Tensor>, String>;
}

/// Built-in deterministic reference backend used when `onnx` feature is disabled or in CI tests.
///
/// Interprets an optional 8-byte scale/bias header (`scale: f32, bias: f32`) or defaults to
/// identity/2x transform (`y = 2.0 * x + 1.0` for f32 tensors, or passthrough for other dtypes)
/// so tests can deterministically assert end-to-end tensor round-trips.
#[derive(Debug, Default)]
pub struct MockOnnxBackend;

#[async_trait]
impl MlBackend for MockOnnxBackend {
    async fn run_inference(
        &self,
        model: &RegisteredModel,
        inputs: HashMap<String, Tensor>,
    ) -> Result<HashMap<String, Tensor>, String> {
        let (scale, bias) = if model.bytes.starts_with(b"SOLIDML1") && model.bytes.len() >= 16 {
            let s = f32::from_le_bytes(model.bytes[8..12].try_into().unwrap());
            let b = f32::from_le_bytes(model.bytes[12..16].try_into().unwrap());
            (s, b)
        } else {
            (2.0_f32, 1.0_f32)
        };

        let mut outputs = HashMap::new();
        for (name, tensor) in inputs {
            let out_name = if name == "input" {
                "output".to_string()
            } else {
                format!("{name}_out")
            };
            let out_tensor = match tensor.dtype {
                TensorDtype::F32 => {
                    let vals = tensor.as_f32()?;
                    let mapped: Vec<f32> = vals.into_iter().map(|v| v * scale + bias).collect();
                    Tensor::from_f32(tensor.shape, &mapped)
                }
                _ => tensor,
            };
            outputs.insert(out_name, out_tensor);
        }
        Ok(outputs)
    }
}

/// ONNX Runtime (`ort`) backend compiled when `--features onnx` is enabled.
#[cfg(feature = "onnx")]
pub struct OrtOnnxBackend;

#[cfg(feature = "onnx")]
#[async_trait]
impl MlBackend for OrtOnnxBackend {
    async fn run_inference(
        &self,
        model: &RegisteredModel,
        inputs: HashMap<String, Tensor>,
    ) -> Result<HashMap<String, Tensor>, String> {
        let model_bytes = model.bytes.clone();
        tokio::task::spawn_blocking(move || {
            let env = ort::init()
                .build()
                .map_err(|e| format!("ort environment init error: {e}"))?;
            let mut session = ort::session::Session::builder(&env)
                .map_err(|e| format!("ort session builder error: {e}"))?
                .commit_from_memory(&model_bytes)
                .map_err(|e| format!("ort model load error: {e}"))?;

            let mut ort_inputs: Vec<(String, ort::value::DynValue)> = Vec::new();
            for (name, t) in inputs {
                let shape: Vec<usize> = t.shape.iter().map(|&d| d as usize).collect();
                match t.dtype {
                    TensorDtype::F32 => {
                        let vals = t.as_f32()?;
                        let v = ort::value::Tensor::from_array((shape, vals))
                            .map_err(|e| format!("ort tensor error: {e}"))?;
                        ort_inputs.push((name, v.into_dyn()));
                    }
                    TensorDtype::I64 => {
                        if t.data.len() % 8 != 0 {
                            return Err("invalid i64 byte length".to_string());
                        }
                        let vals: Vec<i64> = t
                            .data
                            .chunks_exact(8)
                            .map(|c| i64::from_le_bytes(c.try_into().unwrap()))
                            .collect();
                        let v = ort::value::Tensor::from_array((shape, vals))
                            .map_err(|e| format!("ort tensor error: {e}"))?;
                        ort_inputs.push((name, v.into_dyn()));
                    }
                    TensorDtype::U8 => {
                        let v = ort::value::Tensor::from_array((shape, t.data))
                            .map_err(|e| format!("ort tensor error: {e}"))?;
                        ort_inputs.push((name, v.into_dyn()));
                    }
                }
            }

            let session_outputs = session
                .run(ort_inputs)
                .map_err(|e| format!("ort inference failed: {e}"))?;

            let mut out_map = HashMap::new();
            for (name, val) in session_outputs.iter() {
                if let Ok((shape, data)) = val.try_extract_tensor::<f32>() {
                    let shape_u32: Vec<u32> = shape.iter().map(|&d| d as u32).collect();
                    out_map.insert(name.to_string(), Tensor::from_f32(shape_u32, data));
                }
            }
            Ok(out_map)
        })
        .await
        .map_err(|e| format!("inference thread join error: {e}"))?
    }
}

/// Supervisor-managed registry of SHA-256-verified models.
#[derive(Clone, Default)]
pub struct ModelRegistry {
    models: Arc<RwLock<HashMap<ModelId, RegisteredModel>>>,
}

impl ModelRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Registers a model after verifying its SHA-256 digest matches `expected_sha256_hex`.
    pub fn register_verified(
        &self,
        id: impl Into<ModelId>,
        bytes: impl Into<Vec<u8>>,
        expected_sha256_hex: &str,
    ) -> Result<(), String> {
        let raw = bytes.into();
        let actual = hex::encode(Sha256::digest(&raw));
        if !actual.eq_ignore_ascii_case(expected_sha256_hex) {
            return Err(format!(
                "SHA-256 mismatch for model: expected {expected_sha256_hex}, got {actual}"
            ));
        }
        let id = id.into();
        self.models.write().unwrap().insert(
            id.clone(),
            RegisteredModel {
                id,
                sha256_hex: actual,
                bytes: Arc::from(raw.into_boxed_slice()),
            },
        );
        Ok(())
    }

    /// Registers a model and computes its SHA-256 digest automatically.
    pub fn register(&self, id: impl Into<ModelId>, bytes: impl Into<Vec<u8>>) -> String {
        let raw = bytes.into();
        let digest = hex::encode(Sha256::digest(&raw));
        let id = id.into();
        self.models.write().unwrap().insert(
            id.clone(),
            RegisteredModel {
                id,
                sha256_hex: digest.clone(),
                bytes: Arc::from(raw.into_boxed_slice()),
            },
        );
        digest
    }

    pub fn get(&self, id: &str) -> Option<RegisteredModel> {
        self.models.read().unwrap().get(id).cloned()
    }
}

struct InferenceContext {
    model: RegisteredModel,
    inputs: HashMap<String, Tensor>,
    outputs: HashMap<String, Tensor>,
}

impl InferenceContext {
    fn total_tensor_bytes(&self) -> usize {
        let in_bytes: usize = self.inputs.values().map(|t| t.data.len()).sum();
        let out_bytes: usize = self.outputs.values().map(|t| t.data.len()).sum();
        in_bytes.saturating_add(out_bytes)
    }
}

/// Per-worker ML state stored in `WorkerState::insert_extension`.
pub struct WorkerMlState {
    pub policy: MlPolicy,
    next_ctx_id: AtomicU64,
    contexts: Mutex<HashMap<u64, InferenceContext>>,
}

impl WorkerMlState {
    pub fn new(policy: MlPolicy) -> Self {
        Self {
            policy,
            next_ctx_id: AtomicU64::new(1),
            contexts: Mutex::new(HashMap::new()),
        }
    }
}

/// `HostExtension` wiring `solid:ml/inference@0.1.0` into a Solid `Linker<WorkerState>`.
#[derive(Clone)]
pub struct MlExtension {
    pub registry: ModelRegistry,
    pub bounds: MlBounds,
    pub backend: Arc<dyn MlBackend>,
    pub default_policy: MlPolicy,
    pub max_contexts_per_worker: usize,
    pub max_total_tensor_bytes_per_worker: usize,
    pub fuel_per_load_model: u64,
    pub fuel_per_kib_tensor: u64,
    semaphore: Arc<Semaphore>,
}

impl MlExtension {
    pub fn new(
        registry: ModelRegistry,
        bounds: MlBounds,
        backend: Arc<dyn MlBackend>,
        default_policy: MlPolicy,
    ) -> Self {
        let permits = bounds.max_concurrent_inferences.max(1);
        let default_total_bytes = bounds
            .max_tensor_bytes
            .saturating_mul(4)
            .min(DEFAULT_MAX_TOTAL_TENSOR_BYTES_PER_WORKER)
            .max(bounds.max_tensor_bytes);
        Self {
            registry,
            bounds,
            backend,
            default_policy,
            max_contexts_per_worker: DEFAULT_MAX_CONTEXTS_PER_WORKER,
            max_total_tensor_bytes_per_worker: default_total_bytes,
            fuel_per_load_model: DEFAULT_FUEL_PER_LOAD_MODEL,
            fuel_per_kib_tensor: DEFAULT_FUEL_PER_KIB_TENSOR,
            semaphore: Arc::new(Semaphore::new(permits)),
        }
    }

    pub fn with_max_contexts_per_worker(mut self, max: usize) -> Self {
        self.max_contexts_per_worker = max.max(1);
        self
    }

    pub fn with_max_total_tensor_bytes_per_worker(mut self, max_bytes: usize) -> Self {
        self.max_total_tensor_bytes_per_worker = max_bytes;
        self
    }

    pub fn with_fuel_per_load_model(mut self, fuel: u64) -> Self {
        self.fuel_per_load_model = fuel;
        self
    }

    pub fn with_fuel_per_kib_tensor(mut self, fuel: u64) -> Self {
        self.fuel_per_kib_tensor = fuel;
        self
    }

    pub fn with_mock_backend(registry: ModelRegistry, default_policy: MlPolicy) -> Self {
        Self::new(
            registry,
            MlBounds::default(),
            Arc::new(MockOnnxBackend),
            default_policy,
        )
    }

    fn effective_policy<'a>(&'a self, state: &'a WorkerState) -> &'a MlPolicy {
        state
            .get_extension::<WorkerMlState>()
            .map(|s| &s.policy)
            .unwrap_or(&self.default_policy)
    }

    /// Direct Rust helper for executing inference under policy + bounds (useful for host callers/tests).
    pub async fn infer_direct(
        &self,
        policy: &MlPolicy,
        model_id: &str,
        inputs: HashMap<String, Tensor>,
    ) -> Result<HashMap<String, Tensor>, String> {
        if !policy.is_allowed(model_id) {
            return Err(format!("model '{model_id}' is not allowed by MlPolicy"));
        }
        let model = self
            .registry
            .get(model_id)
            .ok_or_else(|| format!("model '{model_id}' is not registered"))?;
        let total_bytes: usize = inputs.values().map(|t| t.data.len()).sum();
        if total_bytes > self.bounds.max_tensor_bytes {
            return Err(format!(
                "input tensor bytes ({total_bytes}) exceed limit ({})",
                self.bounds.max_tensor_bytes
            ));
        }
        let _permit = self
            .semaphore
            .clone()
            .acquire_owned()
            .await
            .map_err(|_| "inference pool closed".to_string())?;
        tokio::time::timeout(
            self.bounds.compute_timeout,
            self.backend.run_inference(&model, inputs),
        )
        .await
        .map_err(|_| "inference timed out".to_string())?
    }
}

impl HostExtension for MlExtension {
    fn add_to_linker(&self, linker: &mut Linker<WorkerState>) -> anyhow::Result<()> {
        let mut inst = linker.instance("solid:ml/inference@0.1.0")?;

        // load-model
        let ext = self.clone();
        inst.func_wrap(
            "load-model",
            move |mut store, (model_id,): (String,)| -> wasmtime::Result<(Result<u64, String>,)> {
                consume_host_fuel(&mut store, ext.fuel_per_load_model)?;
                let allowed = ext.effective_policy(store.data()).is_allowed(&model_id);
                if !allowed {
                    return Ok((Err(format!(
                        "model '{model_id}' denied by worker MlPolicy"
                    )),));
                }
                let model = match ext.registry.get(&model_id) {
                    Some(m) => m,
                    None => {
                        return Ok((Err(format!(
                            "model '{model_id}' is not registered with supervisor"
                        )),));
                    }
                };
                if store.data().get_extension::<WorkerMlState>().is_none() {
                    let pol = ext.default_policy.clone();
                    store.data_mut().insert_extension(WorkerMlState::new(pol));
                }
                let ml_state = store
                    .data_mut()
                    .get_extension_mut::<WorkerMlState>()
                    .unwrap();
                let mut contexts = ml_state.contexts.lock().unwrap();
                if contexts.len() >= ext.max_contexts_per_worker {
                    return Ok((Err(format!(
                        "worker ML context limit ({}) exceeded",
                        ext.max_contexts_per_worker
                    )),));
                }
                let ctx_id = ml_state.next_ctx_id.fetch_add(1, Ordering::Relaxed);
                contexts.insert(
                    ctx_id,
                    InferenceContext {
                        model,
                        inputs: HashMap::new(),
                        outputs: HashMap::new(),
                    },
                );
                Ok((Ok(ctx_id),))
            },
        )?;

        // set-input
        let max_bytes = self.bounds.max_tensor_bytes;
        let max_total_bytes = self.max_total_tensor_bytes_per_worker;
        let fuel_per_kib = self.fuel_per_kib_tensor;
        inst.func_wrap(
            "set-input",
            move |mut store,
                  (ctx_id, name, tensor): (u64, String, Tensor)|
                  -> wasmtime::Result<(Result<(), String>,)> {
                let kib = (tensor.data.len() as u64).div_ceil(1024).max(1);
                consume_host_fuel(&mut store, kib.saturating_mul(fuel_per_kib))?;
                if tensor.data.len() > max_bytes {
                    return Ok((Err(format!(
                        "tensor '{}' size {} exceeds max_tensor_bytes {}",
                        name,
                        tensor.data.len(),
                        max_bytes
                    )),));
                }
                let Some(ml_state) = store.data_mut().get_extension_mut::<WorkerMlState>() else {
                    return Ok((Err("no ML contexts loaded".to_string()),));
                };
                let mut map = ml_state.contexts.lock().unwrap();
                let Some(existing_entry_len) = map
                    .get(&ctx_id)
                    .map(|ctx| ctx.inputs.get(&name).map(|t| t.data.len()).unwrap_or(0))
                else {
                    return Ok((Err(format!("invalid ML context handle {ctx_id}")),));
                };
                let worker_total_other: usize = map
                    .values()
                    .map(|c| c.total_tensor_bytes())
                    .sum::<usize>()
                    .saturating_sub(existing_entry_len);
                if worker_total_other.saturating_add(tensor.data.len()) > max_total_bytes {
                    return Ok((Err(format!(
                        "cumulative worker tensor bytes exceed limit {max_total_bytes}"
                    )),));
                }
                let ctx = map.get_mut(&ctx_id).unwrap();
                let current_ctx_total: usize = ctx
                    .inputs
                    .iter()
                    .filter(|(k, _)| k.as_str() != name.as_str())
                    .map(|(_, t)| t.data.len())
                    .sum();
                if current_ctx_total.saturating_add(tensor.data.len()) > max_bytes {
                    return Ok((Err(format!(
                        "total input tensor bytes exceed limit {max_bytes}"
                    )),));
                }
                ctx.inputs.insert(name, tensor);
                Ok((Ok(()),))
            },
        )?;

        // compute
        let ext = self.clone();
        inst.func_wrap_async(
            "compute",
            move |mut store, (ctx_id,): (u64,)| {
                let ext = ext.clone();
                Box::new(async move {
                    consume_host_fuel(&mut store, ext.bounds.fuel_per_compute)?;
                    let (model, inputs) = {
                        let Some(ml_state) = store.data().get_extension::<WorkerMlState>() else {
                            return Ok((Err("no ML contexts loaded".to_string()),));
                        };
                        let map = ml_state.contexts.lock().unwrap();
                        let Some(ctx) = map.get(&ctx_id) else {
                            return Ok((Err(format!("invalid ML context handle {ctx_id}")),));
                        };
                        (ctx.model.clone(), ctx.inputs.clone())
                    };

                    let permit = match ext.semaphore.clone().acquire_owned().await {
                        Ok(p) => p,
                        Err(_) => return Ok((Err("inference pool closed".to_string()),)),
                    };

                    let res = tokio::time::timeout(
                        ext.bounds.compute_timeout,
                        ext.backend.run_inference(&model, inputs),
                    )
                    .await;
                    drop(permit);

                    let outputs = match res {
                        Ok(Ok(o)) => o,
                        Ok(Err(e)) => return Ok((Err(e),)),
                        Err(_) => return Ok((Err("inference timed out".to_string()),)),
                    };

                    let out_bytes: usize = outputs.values().map(|t| t.data.len()).sum();
                    if let Some(ml_state) = store.data_mut().get_extension_mut::<WorkerMlState>() {
                        let mut map = ml_state.contexts.lock().unwrap();
                        let prev_out: usize = map
                            .get(&ctx_id)
                            .map(|c| c.outputs.values().map(|t| t.data.len()).sum())
                            .unwrap_or(0);
                        let worker_other: usize = map
                            .values()
                            .map(|c| c.total_tensor_bytes())
                            .sum::<usize>()
                            .saturating_sub(prev_out);
                        if worker_other.saturating_add(out_bytes)
                            > ext.max_total_tensor_bytes_per_worker
                        {
                            return Ok((Err(format!(
                                "output tensor bytes exceed cumulative worker limit {}",
                                ext.max_total_tensor_bytes_per_worker
                            )),));
                        }
                        if let Some(ctx) = map.get_mut(&ctx_id) {
                            ctx.outputs = outputs;
                        }
                    }
                    Ok((Ok(()),))
                })
            },
        )?;

        // get-output
        let fuel_per_kib_out = self.fuel_per_kib_tensor;
        inst.func_wrap(
            "get-output",
            move |mut store, (ctx_id, name): (u64, String)| -> wasmtime::Result<(Result<Tensor, String>,)> {
                let maybe_tensor = {
                    let Some(ml_state) = store.data().get_extension::<WorkerMlState>() else {
                        consume_host_fuel(&mut store, fuel_per_kib_out)?;
                        return Ok((Err("no ML contexts loaded".to_string()),));
                    };
                    let map = ml_state.contexts.lock().unwrap();
                    let Some(ctx) = map.get(&ctx_id) else {
                        drop(map);
                        consume_host_fuel(&mut store, fuel_per_kib_out)?;
                        return Ok((Err(format!("invalid ML context handle {ctx_id}")),));
                    };
                    ctx.outputs.get(&name).cloned()
                };
                match maybe_tensor {
                    Some(t) => {
                        let kib = (t.data.len() as u64).div_ceil(1024).max(1);
                        consume_host_fuel(&mut store, kib.saturating_mul(fuel_per_kib_out))?;
                        Ok((Ok(t),))
                    }
                    None => {
                        consume_host_fuel(&mut store, fuel_per_kib_out)?;
                        Ok((Err(format!("output tensor '{name}' not found")),))
                    }
                }
            },
        )?;

        // unload-model
        inst.func_wrap(
            "unload-model",
            move |mut store, (ctx_id,): (u64,)| -> wasmtime::Result<(Result<(), String>,)> {
                let Some(ml_state) = store.data_mut().get_extension_mut::<WorkerMlState>() else {
                    return Ok((Err("no ML contexts loaded".to_string()),));
                };
                if ml_state.contexts.lock().unwrap().remove(&ctx_id).is_some() {
                    Ok((Ok(()),))
                } else {
                    Ok((Err(format!("invalid ML context handle {ctx_id}")),))
                }
            },
        )?;

        Ok(())
    }

    fn capture_child_init(
        &self,
        parent: &WorkerState,
    ) -> Option<Arc<dyn Fn(&mut WorkerState) + Send + Sync>> {
        let parent_policy = self.effective_policy(parent).clone();
        Some(Arc::new(move |child: &mut WorkerState| {
            let effective = if let Some(existing) = child.get_extension::<WorkerMlState>() {
                parent_policy.intersect(&existing.policy)
            } else {
                parent_policy.clone()
            };
            child.insert_extension(WorkerMlState::new(effective));
        }))
    }
}

/// Helper to check whether a set of model IDs contains only registered models.
pub fn validate_allow_list(registry: &ModelRegistry, ids: &[ModelId]) -> Result<(), Vec<ModelId>> {
    let missing: Vec<ModelId> = ids
        .iter()
        .collect::<HashSet<_>>()
        .into_iter()
        .filter(|id| registry.get(id).is_none())
        .cloned()
        .collect();
    if missing.is_empty() {
        Ok(())
    } else {
        Err(missing)
    }
}
