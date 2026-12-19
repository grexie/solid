//! Secured ML / ONNX Inference Worker using `solid:ml/inference@0.1.0`.
//!
//! Demonstrates `MlPolicy::AllowModels` enforcement:
//! 1. Attempts to load an unregistered model (`"untrusted-raw"`) -> cleanly denied!
//! 2. Loads a supervisor-registered, SHA-256-verified model (`"risk-scorer-v1"`)
//! 3. Binds an `f32` feature tensor, runs bounded metered `compute()`, and reads the output tensor.

wit_bindgen::generate!({
    path: "../../wit/ml.wit",
    world: "ml-host",
});

use solid::ml::inference::{self, Tensor, TensorDtype};
use std::env;

fn main() {
    let raw_vals = env::args()
        .nth(1)
        .unwrap_or_else(|| "0.25,0.80,1.50,2.25".to_string());

    let features: Vec<f32> = raw_vals
        .split(',')
        .filter_map(|s| s.trim().parse::<f32>().ok())
        .take(16)
        .collect();
    let features = if features.is_empty() {
        vec![0.5, 1.0, 1.5]
    } else {
        features
    };

    // 1. Verify policy rejects unregistered models.
    match inference::load_model("untrusted-raw") {
        Ok(_) => println!("[ml] WARNING: untrusted model unexpectedly loaded"),
        Err(e) => println!("[ml] policy check passed — blocked 'untrusted-raw': {e}"),
    }

    // 2. Load SHA-256-verified supervisor-registered model.
    let ctx = match inference::load_model("risk-scorer-v1") {
        Ok(id) => id,
        Err(e) => {
            eprintln!("[ml] failed to load 'risk-scorer-v1': {e}");
            std::process::exit(1);
        }
    };

    let mut data = Vec::with_capacity(features.len() * 4);
    for v in &features {
        data.extend_from_slice(&v.to_le_bytes());
    }
    let input = Tensor {
        shape: vec![1, features.len() as u32],
        dtype: TensorDtype::Float32,
        data,
    };

    inference::set_input(ctx, "input", &input).expect("set_input failed");
    inference::compute(ctx).expect("compute failed");

    let out = inference::get_output(ctx, "output").expect("get_output failed");
    let scores: Vec<f32> = out
        .data
        .chunks_exact(4)
        .map(|c| f32::from_le_bytes([c[0], c[1], c[2], c[3]]))
        .collect();

    println!("[ml] model   = risk-scorer-v1 (SHA-256 verified)");
    println!("[ml] inputs  = {features:?}");
    println!("[ml] outputs = {scores:?}");

    let _ = inference::unload_model(ctx);
}
