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

/// Per-instance Wasmtime `ResourceLimiter` enforcing cumulative `max_memory_bytes`
/// and `max_table_elements` across all linear memories and tables in a `Store`.
#[derive(Debug, Default)]
pub struct MemoryLimiter {
    pub max_memory_bytes: Option<usize>,
    pub max_table_elements: usize,
    total_memory_bytes: usize,
    last_memory_delta: usize,
    total_table_elements: usize,
    last_table_delta: usize,
}

impl MemoryLimiter {
    pub fn new(max_memory_bytes: Option<usize>) -> Self {
        Self {
            max_memory_bytes,
            max_table_elements: 100_000,
            total_memory_bytes: 0,
            last_memory_delta: 0,
            total_table_elements: 0,
            last_table_delta: 0,
        }
    }

    /// Returns the cumulative linear memory bytes currently accounted across all memories.
    pub fn total_memory_bytes(&self) -> usize {
        self.total_memory_bytes
    }

    /// Returns the cumulative table elements currently accounted across all tables.
    pub fn total_table_elements(&self) -> usize {
        self.total_table_elements
    }
}

impl ResourceLimiter for MemoryLimiter {
    fn memory_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.last_memory_delta = 0;
        if let Some(max) = maximum {
            if desired > max {
                return Ok(false);
            }
        }
        let delta = desired.saturating_sub(current);
        let new_total = match self.total_memory_bytes.checked_add(delta) {
            Some(v) => v,
            None => return Ok(false),
        };
        if let Some(limit) = self.max_memory_bytes {
            if desired > limit || new_total > limit {
                return Ok(false);
            }
        }
        self.total_memory_bytes = new_total;
        self.last_memory_delta = delta;
        Ok(true)
    }

    fn memory_grow_failed(&mut self, _error: wasmtime::Error) -> wasmtime::Result<()> {
        self.total_memory_bytes = self
            .total_memory_bytes
            .saturating_sub(self.last_memory_delta);
        self.last_memory_delta = 0;
        Ok(())
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.last_table_delta = 0;
        if let Some(max) = maximum {
            if desired > max {
                return Ok(false);
            }
        }
        let delta = desired.saturating_sub(current);
        let new_total = match self.total_table_elements.checked_add(delta) {
            Some(v) => v,
            None => return Ok(false),
        };
        if desired > self.max_table_elements || new_total > self.max_table_elements {
            return Ok(false);
        }
        self.total_table_elements = new_total;
        self.last_table_delta = delta;
        Ok(true)
    }

    fn table_grow_failed(&mut self, _error: wasmtime::Error) -> wasmtime::Result<()> {
        self.total_table_elements = self
            .total_table_elements
            .saturating_sub(self.last_table_delta);
        self.last_table_delta = 0;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn memory_limiter_enforces_cumulative_cap_across_multiple_memories() {
        let mut limiter = MemoryLimiter::new(Some(128 * 1024));
        // Memory 0 grows to 64 KiB -> allowed (total = 64 KiB)
        assert!(limiter.memory_growing(0, 64 * 1024, Some(128 * 1024)).unwrap());
        assert_eq!(limiter.total_memory_bytes(), 64 * 1024);
        // Memory 1 grows to 64 KiB -> allowed (total = 128 KiB)
        assert!(limiter.memory_growing(0, 64 * 1024, Some(128 * 1024)).unwrap());
        assert_eq!(limiter.total_memory_bytes(), 128 * 1024);
        // Memory 2 tries to allocate 64 KiB -> rejected (would exceed cumulative 128 KiB)
        assert!(!limiter.memory_growing(0, 64 * 1024, Some(128 * 1024)).unwrap());
        assert_eq!(limiter.total_memory_bytes(), 128 * 1024);
    }

    #[test]
    fn memory_limiter_rolls_back_on_grow_failed() {
        let mut limiter = MemoryLimiter::new(Some(128 * 1024));
        assert!(limiter.memory_growing(0, 64 * 1024, Some(128 * 1024)).unwrap());
        limiter.memory_grow_failed(wasmtime::Error::msg("oom")).unwrap();
        assert_eq!(limiter.total_memory_bytes(), 0);
    }
}
