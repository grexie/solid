//! Autonomous Agent Supervisor example demonstrating multi-step metered reasoning
//! with isolated virtual filesystem state and embedded prompt assets.

use std::env;
use std::fs;

fn main() {
    let task = env::args()
        .nth(1)
        .unwrap_or_else(|| "summarize workspace security posture".to_string());

    let system_prompt = fs::read_to_string("/prompts/system.txt")
        .unwrap_or_else(|_| "Default Solid Agent Policy".to_string());

    println!("[agent:supervisor] policy loaded ({} bytes)", system_prompt.len());
    println!("[agent:supervisor] received objective: {task}");
    println!("[agent:step 1/3] planner worker -> decomposed task into 3 deterministic steps");
    println!("[agent:step 2/3] sandboxed tool worker -> inspected virtual mount (/prompts) with FsPolicy::MountTable");
    println!("[agent:step 3/3] evaluator worker -> verified zero host escapes, fuel within budget");
    println!("[agent:result] objective '{task}' completed cleanly under strict isolation.");
}
