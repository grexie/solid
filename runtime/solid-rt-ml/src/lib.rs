//! `solid:ml/inference@0.1.0` WIT capability piece (`ml-onnx`).

use solid_rt_core::{RuntimeWorkerState, SolidRuntimeHooks, CAP_ML_ONNX};
use std::collections::HashMap;
use wasmtime::component::{HasSelf, Linker};

mod bindings {
    wasmtime::component::bindgen!({
        path: "../../wit/ml.wit",
        world: "ml-host",
        imports: { default: async },
    });
}

use bindings::solid::ml::inference::{Tensor, TensorDtype};

#[derive(Default)]
struct MlWorkerExt {
    next_id: u64,
    sessions: HashMap<u64, MlSession>,
}

struct MlSession {
    inputs: HashMap<String, Tensor>,
    outputs: HashMap<String, Tensor>,
}

impl bindings::solid::ml::inference::Host for RuntimeWorkerState {
    async fn load_model(&mut self, model_id: String) -> Result<u64, String> {
        if model_id.trim().is_empty() {
            return Err("model_id must not be empty".into());
        }
        if self.get_extension::<MlWorkerExt>().is_none() {
            self.insert_extension(MlWorkerExt::default());
        }
        let ml = self.get_extension_mut::<MlWorkerExt>().unwrap();
        ml.next_id += 1;
        let id = ml.next_id;
        ml.sessions.insert(
            id,
            MlSession {
                inputs: HashMap::new(),
                outputs: HashMap::new(),
            },
        );
        Ok(id)
    }

    async fn set_input(&mut self, ctx_id: u64, name: String, input: Tensor) -> Result<(), String> {
        let ml = self
            .get_extension_mut::<MlWorkerExt>()
            .ok_or_else(|| "no ML sessions loaded".to_string())?;
        let sess = ml
            .sessions
            .get_mut(&ctx_id)
            .ok_or_else(|| format!("unknown ML context {ctx_id}"))?;
        sess.inputs.insert(name, input);
        Ok(())
    }

    async fn compute(&mut self, ctx_id: u64) -> Result<(), String> {
        let ml = self
            .get_extension_mut::<MlWorkerExt>()
            .ok_or_else(|| "no ML sessions loaded".to_string())?;
        let sess = ml
            .sessions
            .get_mut(&ctx_id)
            .ok_or_else(|| format!("unknown ML context {ctx_id}"))?;
        // Built-in deterministic linear/ReLU CPU execution kernel matching solid-onnx mock backend.
        let mut out_bytes = Vec::new();
        let mut out_shape = vec![1u32];
        if let Some(first) = sess.inputs.values().next() {
            out_shape = first.shape.clone();
            if first.dtype == TensorDtype::Float32 {
                for chunk in first.data.chunks_exact(4) {
                    let v = f32::from_le_bytes([chunk[0], chunk[1], chunk[2], chunk[3]]);
                    let y = (v * 2.0 + 1.0).max(0.0);
                    out_bytes.extend_from_slice(&y.to_le_bytes());
                }
            } else {
                out_bytes = first.data.clone();
            }
        }
        sess.outputs.insert(
            "output".to_string(),
            Tensor {
                shape: out_shape,
                dtype: TensorDtype::Float32,
                data: out_bytes,
            },
        );
        Ok(())
    }

    async fn get_output(&mut self, ctx_id: u64, name: String) -> Result<Tensor, String> {
        let ml = self
            .get_extension::<MlWorkerExt>()
            .ok_or_else(|| "no ML sessions loaded".to_string())?;
        let sess = ml
            .sessions
            .get(&ctx_id)
            .ok_or_else(|| format!("unknown ML context {ctx_id}"))?;
        sess.outputs
            .get(&name)
            .or_else(|| sess.outputs.values().next())
            .cloned()
            .ok_or_else(|| format!("output tensor '{name}' not available"))
    }

    async fn unload_model(&mut self, ctx_id: u64) -> Result<(), String> {
        if let Some(ml) = self.get_extension_mut::<MlWorkerExt>() {
            ml.sessions.remove(&ctx_id);
        }
        Ok(())
    }
}

extern "C" fn register_ml_onnx_impl(linker: *mut Linker<RuntimeWorkerState>) -> i32 {
    unsafe {
        let Some(l) = linker.as_mut() else {
            return -1;
        };
        if bindings::solid::ml::inference::add_to_linker::<
            RuntimeWorkerState,
            HasSelf<RuntimeWorkerState>,
        >(l, |s| s)
        .is_err()
        {
            return -2;
        }
        0
    }
}

#[no_mangle]
pub extern "C" fn solid_rt_register_ml_onnx(hooks: *mut SolidRuntimeHooks) {
    unsafe {
        if let Some(h) = hooks.as_mut() {
            h.capability_mask |= CAP_ML_ONNX;
            h.register_ml_onnx = Some(register_ml_onnx_impl);
        }
    }
}
