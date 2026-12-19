use serde::{Deserialize, Serialize};
use std::time::Duration;
use wasmtime::ResourceLimiter;

/// Engine-wide optional metering configuration.
///
/// Metering is configured at engine creation so unmetered workloads incur zero overhead.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct MeteringConfig {
    /// Default basic-block instruction fuel budget per worker.
    /// When `Some`, enables `wasmtime::Config::consume_fuel(true)`.
    pub fuel: Option<u64>,

    /// Interval at which the background epoch ticker increments the engine epoch.
    /// When `Some`, enables `wasmtime::Config::epoch_interruption(true)`.
    pub epoch_interval: Option<Duration>,

    /// Default maximum linear memory bytes per worker instance.
    pub max_memory_bytes: Option<usize>,
}

impl MeteringConfig {
    pub fn unmetered() -> Self {
        Self::default()
    }

    pub fn with_fuel(mut self, fuel: u64) -> Self {
        self.fuel = Some(fuel);
        self
    }

    pub fn with_epoch_interval(mut self, interval: Duration) -> Self {
        self.epoch_interval = Some(interval);
        self
    }

    pub fn with_max_memory_bytes(mut self, bytes: usize) -> Self {
        self.max_memory_bytes = Some(bytes);
        self
    }
}

/// Terminal outcome of a managed worker execution.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WorkerOutcome {
    Completed,
    OutOfFuel,
    TimedOut,
    Cancelled,
    Trapped(String),
}

/// Summary returned on worker completion.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ExecutionReport {
    pub fuel_consumed: Option<u64>,
    pub elapsed: Duration,
    pub outcome: WorkerOutcome,
    /// Captured stdout bytes (populated when `WorkerSpec::capture_stdio` is enabled).
    pub stdout: Vec<u8>,
    /// Captured stderr bytes (populated when `WorkerSpec::capture_stdio` is enabled).
    pub stderr: Vec<u8>,
    /// Total egress network bytes metered across tunneled/filtered requests.
    pub network_egress_bytes: u64,
}

/// Per-instance Wasmtime `ResourceLimiter` enforcing `max_memory_bytes`.
#[derive(Debug, Default)]
pub struct MemoryLimiter {
    pub max_memory_bytes: Option<usize>,
    pub max_table_elements: usize,
}

impl MemoryLimiter {
    pub fn new(max_memory_bytes: Option<usize>) -> Self {
        Self {
            max_memory_bytes,
            max_table_elements: 100_000,
        }
    }
}

impl ResourceLimiter for MemoryLimiter {
    fn memory_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if let Some(limit) = self.max_memory_bytes {
            if desired > limit {
                return Ok(false);
            }
        }
        if let Some(max) = maximum {
            if desired > max {
                return Ok(false);
            }
        }
        Ok(true)
    }

    fn table_growing(
        &mut self,
        _current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        if desired > self.max_table_elements {
            return Ok(false);
        }
        if let Some(max) = maximum {
            if desired > max {
                return Ok(false);
            }
        }
        Ok(true)
    }
}
