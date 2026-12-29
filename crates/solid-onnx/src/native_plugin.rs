//! Native DLL plugin (`cdylib`) entrypoint for `solid-onnx` (`solid:ml/inference@0.1.0`).
//!
//! Fetches supervisor-registered, SHA-256-verified models via `HostBridge::get_registered_asset`,
//! enforces `MlPolicy` & `MlBounds`, charges fuel via `HostBridge::debit_fuel`, and cleans up
//! all per-worker inference contexts in `on_worker_drop`.

use crate::{
    MlBackend, MlBounds, MlPolicy, MockOnnxBackend, RegisteredModel, Tensor, TensorDtype,
    DEFAULT_FUEL_PER_KIB_TENSOR, DEFAULT_FUEL_PER_LOAD_MODEL, DEFAULT_MAX_CONTEXTS_PER_WORKER,
    DEFAULT_MAX_TOTAL_TENSOR_BYTES_PER_WORKER,
};
use serde::{Deserialize, Serialize};
#[cfg(feature = "native-plugin")]
use solid_native_abi::export_solid_native_plugin;
use solid_native_abi::{
    HostBridge, InvokeResult, NativePluginManifest, SolidNativePlugin, SolidValue, SOLID_LOG_INFO,
    SOLID_NATIVE_ABI_VERSION,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;
use tokio::sync::Semaphore;

/// Embedded `wit/ml.wit` definition exported in the native plugin manifest.
pub const ML_WIT_SOURCE: &str = include_str!("../../../wit/ml.wit");

/// Canonical WIT interface identifier exposed by `solid-onnx`.
pub const ML_INTERFACE_ID: &str = "solid:ml/inference@0.1.0";

/// JSON configuration passed to `solid_native_init` for `solid-onnx`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct OnnxNativeConfig {
    /// Explicit list of supervisor-registered model IDs allowed for inference.
    /// Empty (and `allow_all == false`) enforces `MlPolicy::Deny`.
    pub allow_models: Vec<String>,
    /// Allow any supervisor-registered model present in `NativeAssetRegistry`.
    pub allow_all_registered: bool,
    pub max_concurrent_inferences: usize,
    pub max_tensor_bytes: usize,
    pub max_contexts_per_worker: usize,
    pub max_total_tensor_bytes_per_worker: usize,
    pub compute_timeout_ms: u64,
    pub fuel_per_compute: u64,
    pub fuel_per_load_model: u64,
    pub fuel_per_kib_tensor: u64,
}

impl Default for OnnxNativeConfig {
    fn default() -> Self {
        let d = MlBounds::default();
        Self {
            allow_models: Vec::new(),
            allow_all_registered: false,
            max_concurrent_inferences: d.max_concurrent_inferences,
            max_tensor_bytes: d.max_tensor_bytes,
            max_contexts_per_worker: DEFAULT_MAX_CONTEXTS_PER_WORKER,
            max_total_tensor_bytes_per_worker: DEFAULT_MAX_TOTAL_TENSOR_BYTES_PER_WORKER,
            compute_timeout_ms: d.compute_timeout.as_millis() as u64,
            fuel_per_compute: d.fuel_per_compute,
            fuel_per_load_model: DEFAULT_FUEL_PER_LOAD_MODEL,
            fuel_per_kib_tensor: DEFAULT_FUEL_PER_KIB_TENSOR,
        }
    }
}

struct NativeInferenceCtx {
    model: RegisteredModel,
    inputs: HashMap<String, Tensor>,
    outputs: HashMap<String, Tensor>,
}

impl NativeInferenceCtx {
    fn total_tensor_bytes(&self) -> usize {
        let in_b: usize = self.inputs.values().map(|t| t.data.len()).sum();
        let out_b: usize = self.outputs.values().map(|t| t.data.len()).sum();
        in_b.saturating_add(out_b)
    }
}

/// Native DLL implementation of `solid:ml/inference@0.1.0` with cumulative per-worker
/// context/tensor caps, fuel metering, and bounded inference concurrency (`SOLID-018`).
pub struct SolidOnnxNativePlugin {
    host: HostBridge,
    policy: MlPolicy,
    allow_all_registered: bool,
    bounds: MlBounds,
    max_contexts_per_worker: usize,
    max_total_tensor_bytes_per_worker: usize,
    fuel_per_load_model: u64,
    fuel_per_kib_tensor: u64,
    semaphore: Arc<Semaphore>,
    backend: Arc<dyn MlBackend>,
    rt: tokio::runtime::Runtime,
    next_ctx_id: AtomicU64,
    /// worker_id -> (ctx_id -> NativeInferenceCtx)
    workers: Mutex<HashMap<u64, HashMap<u64, NativeInferenceCtx>>>,
}

impl SolidOnnxNativePlugin {
    fn is_model_allowed(&self, model_id: &str) -> bool {
        self.allow_all_registered || self.policy.is_allowed(model_id)
    }

    fn parse_tensor(val: &SolidValue) -> Result<Tensor, String> {
        let shape_list = val.record_field("shape")?.as_list()?;
        let mut shape = Vec::with_capacity(shape_list.len());
        for s in shape_list {
            shape.push(s.as_u32()?);
        }
        let dtype = match val.record_field("dtype")?.as_enum()? {
            "float32" => TensorDtype::F32,
            "int64" => TensorDtype::I64,
            "uint8" => TensorDtype::U8,
            other => return Err(format!("unknown tensor-dtype '{other}'")),
        };
        let data = val.record_field("data")?.as_bytes()?;
        Ok(Tensor { shape, dtype, data })
    }

    fn encode_tensor(t: &Tensor) -> SolidValue {
        let dtype_name = match t.dtype {
            TensorDtype::F32 => "float32",
            TensorDtype::I64 => "int64",
            TensorDtype::U8 => "uint8",
        };
        SolidValue::Record(vec![
            (
                "shape".into(),
                SolidValue::List(t.shape.iter().map(|&d| SolidValue::U32(d)).collect()),
            ),
            ("dtype".into(), SolidValue::Enum(dtype_name.into())),
            ("data".into(), SolidValue::Bytes(t.data.clone())),
        ])
    }
}

impl SolidNativePlugin for SolidOnnxNativePlugin {
    fn manifest() -> NativePluginManifest {
        NativePluginManifest {
            abi_version: SOLID_NATIVE_ABI_VERSION,
            name: "solid-onnx".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            kind: "ml".to_string(),
            description:
                "Secured ONNX / tensor inference provider (solid:ml/inference@0.1.0) packaged as a native Solid DLL"
                    .to_string(),
            interfaces: vec![ML_INTERFACE_ID.to_string()],
            wit_source: ML_WIT_SOURCE.to_string(),
            requires_main_thread: false,
            cli_commands: vec!["onnx".to_string()],
        }
    }

    fn init(host: HostBridge, config_json: &str) -> Result<Self, String> {
        let cfg: OnnxNativeConfig = if config_json.trim().is_empty() || config_json.trim() == "{}" {
            OnnxNativeConfig::default()
        } else {
            serde_json::from_str(config_json)
                .map_err(|e| format!("invalid solid-onnx config JSON: {e}"))?
        };
        let policy = if cfg.allow_models.is_empty() {
            MlPolicy::Deny
        } else {
            MlPolicy::AllowModels(cfg.allow_models.clone())
        };
        let bounds = MlBounds {
            max_concurrent_inferences: cfg.max_concurrent_inferences.max(1),
            max_tensor_bytes: cfg.max_tensor_bytes,
            compute_timeout: Duration::from_millis(cfg.compute_timeout_ms.max(10)),
            fuel_per_compute: cfg.fuel_per_compute,
        };
        #[cfg(feature = "onnx")]
        let backend: Arc<dyn MlBackend> = Arc::new(crate::OrtOnnxBackend);
        #[cfg(not(feature = "onnx"))]
        let backend: Arc<dyn MlBackend> = Arc::new(MockOnnxBackend);

        let rt = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .build()
            .map_err(|e| format!("failed to build solid-onnx runtime: {e}"))?;

        host.log(
            SOLID_LOG_INFO,
            &format!(
                "solid-onnx native plugin initialized (onnx_feature={})",
                cfg!(feature = "onnx")
            ),
        );

        let semaphore = Arc::new(Semaphore::new(bounds.max_concurrent_inferences));

        Ok(Self {
            host,
            policy,
            allow_all_registered: cfg.allow_all_registered,
            bounds,
            max_contexts_per_worker: cfg.max_contexts_per_worker.max(1),
            max_total_tensor_bytes_per_worker: cfg.max_total_tensor_bytes_per_worker,
            fuel_per_load_model: cfg.fuel_per_load_model,
            fuel_per_kib_tensor: cfg.fuel_per_kib_tensor,
            semaphore,
            backend,
            rt,
            next_ctx_id: AtomicU64::new(1),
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
        if interface != ML_INTERFACE_ID {
            return InvokeResult::UnknownFunc(format!("{interface}#{func}"));
        }

        match func {
            "load-model" => {
                if self
                    .host
                    .debit_fuel(worker_id, self.fuel_per_load_model)
                    .is_err()
                {
                    return InvokeResult::OutOfFuel;
                }
                let Some(model_id) = args.first().and_then(|v| v.as_str().ok()) else {
                    return InvokeResult::InvalidArgs("load-model(model-id)".into());
                };
                if !self.is_model_allowed(model_id) {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "model '{model_id}' is denied by MlPolicy"
                    )));
                }
                let Some((bytes, sha256)) = self.host.get_registered_asset(model_id) else {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "model '{model_id}' is not registered in NativeAssetRegistry"
                    )));
                };
                let mut workers = self.workers.lock().unwrap();
                let worker_ctxs = workers.entry(worker_id).or_default();
                if worker_ctxs.len() >= self.max_contexts_per_worker {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "worker ML context limit ({}) exceeded",
                        self.max_contexts_per_worker
                    )));
                }
                let model = RegisteredModel {
                    id: model_id.to_string(),
                    sha256_hex: hex::encode(sha256),
                    bytes: Arc::from(bytes.into_boxed_slice()),
                };
                let ctx_id = self.next_ctx_id.fetch_add(1, Ordering::Relaxed);
                worker_ctxs.insert(
                    ctx_id,
                    NativeInferenceCtx {
                        model,
                        inputs: HashMap::new(),
                        outputs: HashMap::new(),
                    },
                );
                InvokeResult::ok_one(SolidValue::ok(SolidValue::U64(ctx_id)))
            }
            "set-input" => {
                let (Some(ctx_id), Some(name), Some(tensor_val)) = (
                    args.first().and_then(|v| v.as_u64().ok()),
                    args.get(1).and_then(|v| v.as_str().ok()),
                    args.get(2),
                ) else {
                    return InvokeResult::InvalidArgs("set-input(ctx-id, name, tensor)".into());
                };
                let tensor = match Self::parse_tensor(tensor_val) {
                    Ok(t) => t,
                    Err(e) => return InvokeResult::InvalidArgs(e),
                };
                let kib = (tensor.data.len() as u64).div_ceil(1024).max(1);
                if self
                    .host
                    .debit_fuel(worker_id, kib.saturating_mul(self.fuel_per_kib_tensor))
                    .is_err()
                {
                    return InvokeResult::OutOfFuel;
                }
                if tensor.data.len() > self.bounds.max_tensor_bytes {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "tensor '{}' size {} exceeds max_tensor_bytes {}",
                        name,
                        tensor.data.len(),
                        self.bounds.max_tensor_bytes
                    )));
                }
                let mut workers = self.workers.lock().unwrap();
                let Some(worker_ctxs) = workers.get_mut(&worker_id) else {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "invalid ML context handle {ctx_id}"
                    )));
                };
                let Some(existing_entry_len) = worker_ctxs
                    .get(&ctx_id)
                    .map(|c| c.inputs.get(name).map(|t| t.data.len()).unwrap_or(0))
                else {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "invalid ML context handle {ctx_id}"
                    )));
                };
                let worker_total_other: usize = worker_ctxs
                    .values()
                    .map(|c| c.total_tensor_bytes())
                    .sum::<usize>()
                    .saturating_sub(existing_entry_len);
                if worker_total_other.saturating_add(tensor.data.len())
                    > self.max_total_tensor_bytes_per_worker
                {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "cumulative worker tensor bytes exceed limit {}",
                        self.max_total_tensor_bytes_per_worker
                    )));
                }
                let ctx = worker_ctxs.get_mut(&ctx_id).unwrap();
                let current_total: usize = ctx
                    .inputs
                    .iter()
                    .filter(|(k, _)| k.as_str() != name)
                    .map(|(_, t)| t.data.len())
                    .sum();
                if current_total.saturating_add(tensor.data.len()) > self.bounds.max_tensor_bytes {
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "total input tensor bytes exceed limit {}",
                        self.bounds.max_tensor_bytes
                    )));
                }
                ctx.inputs.insert(name.to_string(), tensor);
                InvokeResult::ok_one(SolidValue::ok_unit())
            }
            "compute" => {
                let Some(ctx_id) = args.first().and_then(|v| v.as_u64().ok()) else {
                    return InvokeResult::InvalidArgs("compute(ctx-id)".into());
                };
                if self
                    .host
                    .debit_fuel(worker_id, self.bounds.fuel_per_compute)
                    .is_err()
                {
                    return InvokeResult::OutOfFuel;
                }
                let (model, inputs) = {
                    let workers = self.workers.lock().unwrap();
                    let Some(ctx) = workers.get(&worker_id).and_then(|m| m.get(&ctx_id)) else {
                        return InvokeResult::ok_one(SolidValue::err_str(format!(
                            "invalid ML context handle {ctx_id}"
                        )));
                    };
                    (ctx.model.clone(), ctx.inputs.clone())
                };
                let backend = self.backend.clone();
                let semaphore = self.semaphore.clone();
                let timeout = self.bounds.compute_timeout;
                let res = self.rt.block_on(async move {
                    tokio::time::timeout(timeout, async move {
                        let _permit = semaphore
                            .acquire_owned()
                            .await
                            .map_err(|_| "inference pool closed".to_string())?;
                        backend.run_inference(&model, inputs).await
                    })
                    .await
                });
                let outputs = match res {
                    Ok(Ok(o)) => o,
                    Ok(Err(e)) => return InvokeResult::ok_one(SolidValue::err_str(e)),
                    Err(_) => {
                        return InvokeResult::ok_one(SolidValue::err_str("inference timed out"))
                    }
                };
                let out_bytes: usize = outputs.values().map(|t| t.data.len()).sum();
                if let Some(worker_ctxs) = self.workers.lock().unwrap().get_mut(&worker_id) {
                    let prev_out: usize = worker_ctxs
                        .get(&ctx_id)
                        .map(|c| c.outputs.values().map(|t| t.data.len()).sum())
                        .unwrap_or(0);
                    let worker_other: usize = worker_ctxs
                        .values()
                        .map(|c| c.total_tensor_bytes())
                        .sum::<usize>()
                        .saturating_sub(prev_out);
                    if worker_other.saturating_add(out_bytes)
                        > self.max_total_tensor_bytes_per_worker
                    {
                        return InvokeResult::ok_one(SolidValue::err_str(format!(
                            "output tensor bytes exceed cumulative worker limit {}",
                            self.max_total_tensor_bytes_per_worker
                        )));
                    }
                    if let Some(ctx) = worker_ctxs.get_mut(&ctx_id) {
                        ctx.outputs = outputs;
                    }
                }
                InvokeResult::ok_one(SolidValue::ok_unit())
            }
            "get-output" => {
                let (Some(ctx_id), Some(name)) = (
                    args.first().and_then(|v| v.as_u64().ok()),
                    args.get(1).and_then(|v| v.as_str().ok()),
                ) else {
                    return InvokeResult::InvalidArgs("get-output(ctx-id, name)".into());
                };
                let workers = self.workers.lock().unwrap();
                let Some(ctx) = workers.get(&worker_id).and_then(|m| m.get(&ctx_id)) else {
                    drop(workers);
                    let _ = self.host.debit_fuel(worker_id, self.fuel_per_kib_tensor);
                    return InvokeResult::ok_one(SolidValue::err_str(format!(
                        "invalid ML context handle {ctx_id}"
                    )));
                };
                match ctx.outputs.get(name) {
                    Some(t) => {
                        let kib = (t.data.len() as u64).div_ceil(1024).max(1);
                        let encoded = Self::encode_tensor(t);
                        drop(workers);
                        if self
                            .host
                            .debit_fuel(worker_id, kib.saturating_mul(self.fuel_per_kib_tensor))
                            .is_err()
                        {
                            return InvokeResult::OutOfFuel;
                        }
                        InvokeResult::ok_one(SolidValue::ok(encoded))
                    }
                    None => {
                        drop(workers);
                        let _ = self.host.debit_fuel(worker_id, self.fuel_per_kib_tensor);
                        InvokeResult::ok_one(SolidValue::err_str(format!(
                            "output tensor '{name}' not found"
                        )))
                    }
                }
            }
            "unload-model" => {
                let Some(ctx_id) = args.first().and_then(|v| v.as_u64().ok()) else {
                    return InvokeResult::InvalidArgs("unload-model(ctx-id)".into());
                };
                let removed = self
                    .workers
                    .lock()
                    .unwrap()
                    .get_mut(&worker_id)
                    .and_then(|m| m.remove(&ctx_id))
                    .is_some();
                if removed {
                    InvokeResult::ok_one(SolidValue::ok_unit())
                } else {
                    InvokeResult::ok_one(SolidValue::err_str(format!(
                        "invalid ML context handle {ctx_id}"
                    )))
                }
            }
            other => InvokeResult::UnknownFunc(format!("{interface}#{other}")),
        }
    }

    fn on_worker_drop(&self, worker_id: u64) {
        self.workers.lock().unwrap().remove(&worker_id);
    }

    fn run_cli(&self, _args: &[String]) -> Result<String, String> {
        Ok(format!(
            "solid-onnx native plugin (ort_enabled={}, max_tensor_bytes={}, fuel_per_compute={})\n",
            cfg!(feature = "onnx"),
            self.bounds.max_tensor_bytes,
            self.bounds.fuel_per_compute
        ))
    }
}

#[cfg(feature = "native-plugin")]
export_solid_native_plugin!(SolidOnnxNativePlugin);

#[cfg(test)]
mod tests {
    use super::*;
    use solid_native_abi::{SolidHostApiV1, SolidOwnedBuf, SOLID_ERR_OUT_OF_FUEL, SOLID_OK};
    use std::ffi::c_void;
    use std::sync::atomic::AtomicU64;

    struct FakeHost {
        fuel: AtomicU64,
    }

    extern "C" fn fake_debit(ctx: *mut c_void, _wid: u64, amount: u64) -> i32 {
        let h = unsafe { &*(ctx as *const FakeHost) };
        let mut cur = h.fuel.load(Ordering::SeqCst);
        loop {
            if cur < amount {
                return SOLID_ERR_OUT_OF_FUEL;
            }
            match h
                .fuel
                .compare_exchange(cur, cur - amount, Ordering::SeqCst, Ordering::SeqCst)
            {
                Ok(_) => return SOLID_OK,
                Err(next) => cur = next,
            }
        }
    }

    extern "C" fn fake_log(_ctx: *mut c_void, _lvl: u8, _p: *const u8, _n: usize) {}

    extern "C" fn fake_get_asset(
        _ctx: *mut c_void,
        id_ptr: *const u8,
        id_len: usize,
        out_bytes: *mut SolidOwnedBuf,
        out_sha: *mut u8,
    ) -> i32 {
        let id = unsafe { std::str::from_utf8(std::slice::from_raw_parts(id_ptr, id_len)).unwrap() };
        if id != "demo-model" {
            return -1;
        }
        let bytes = b"SOLIDML1\x00\x00\x00\x40\x00\x00\x00\x00".to_vec();
        unsafe {
            *out_bytes = SolidOwnedBuf::from_vec(bytes);
            std::ptr::write_bytes(out_sha, 0, 32);
        }
        SOLID_OK
    }

    #[test]
    fn solid_018_onnx_native_enforces_context_cap_cumulative_bytes_and_load_fuel() {
        let fake = Box::new(FakeHost {
            fuel: AtomicU64::new(100_000),
        });
        let api = SolidHostApiV1 {
            abi_version: SOLID_NATIVE_ABI_VERSION,
            host_ctx: &*fake as *const FakeHost as *mut c_void,
            debit_fuel: fake_debit,
            log: fake_log,
            get_registered_asset: fake_get_asset,
        };
        let plugin = SolidOnnxNativePlugin::init(
            HostBridge::from_raw(api),
            r#"{"allow_models":["demo-model"],"max_contexts_per_worker":2,"max_tensor_bytes":64,"max_total_tensor_bytes_per_worker":96,"fuel_per_load_model":1000,"fuel_per_kib_tensor":100}"#,
        )
        .unwrap();

        let load = || match plugin.invoke(
            1,
            ML_INTERFACE_ID,
            "load-model",
            vec![SolidValue::String("demo-model".into())],
        ) {
            InvokeResult::Ok(v) => v[0].clone(),
            other => panic!("unexpected invoke result: {other:?}"),
        };

        let c1 = match load() {
            SolidValue::Result(Ok(Some(v))) => v.as_u64().unwrap(),
            other => panic!("expected ctx 1 ok, got {other:?}"),
        };
        let c2 = match load() {
            SolidValue::Result(Ok(Some(v))) => v.as_u64().unwrap(),
            other => panic!("expected ctx 2 ok, got {other:?}"),
        };
        // 3rd context exceeds max_contexts_per_worker (2) -> Err!
        assert!(
            matches!(load(), SolidValue::Result(Err(_))),
            "3rd concurrent context must be rejected by max_contexts_per_worker"
        );
        // Verify load-model actually debited fuel!
        assert!(fake.fuel.load(Ordering::SeqCst) <= 97_000);

        // Set 64-byte tensor on c1 (<= 64 per-ctx, <= 96 cumulative) -> Ok.
        let t64 = SolidValue::Record(vec![
            ("shape".into(), SolidValue::List(vec![SolidValue::U32(16)])),
            ("dtype".into(), SolidValue::Enum("float32".into())),
            ("data".into(), SolidValue::Bytes(vec![0u8; 64])),
        ]);
        let r1 = plugin.invoke(
            1,
            ML_INTERFACE_ID,
            "set-input",
            vec![SolidValue::U64(c1), SolidValue::String("input".into()), t64.clone()],
        );
        assert!(matches!(r1, InvokeResult::Ok(ref v) if matches!(v.first(), Some(SolidValue::Result(Ok(_))))));

        // Set 64-byte tensor on c2 (<= 64 per-ctx, but 64+64=128 > 96 cumulative!) -> Err!
        let r2 = plugin.invoke(
            1,
            ML_INTERFACE_ID,
            "set-input",
            vec![SolidValue::U64(c2), SolidValue::String("input".into()), t64],
        );
        assert!(
            matches!(r2, InvokeResult::Ok(ref v) if matches!(v.first(), Some(SolidValue::Result(Err(_))))),
            "cumulative worker tensor bytes cap must reject 2nd 64-byte tensor (128 > 96)"
        );

        // Exhaust fuel -> load-model returns OutOfFuel!
        fake.fuel.store(500, Ordering::SeqCst);
        let oof = plugin.invoke(
            1,
            ML_INTERFACE_ID,
            "load-model",
            vec![SolidValue::String("demo-model".into())],
        );
        assert!(matches!(oof, InvokeResult::OutOfFuel));
    }
}
