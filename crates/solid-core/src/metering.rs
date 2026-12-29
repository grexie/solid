use crate::supervisor::WorkerControl;
use serde::{Deserialize, Serialize};
use std::sync::Arc;
use std::time::Duration;
use wasmtime::ResourceLimiter;

/// Default fuel charged per 64 KiB linear memory page grown via `memory.grow` (`SOLID-008`).
pub const DEFAULT_FUEL_PER_MEMORY_PAGE: u64 = 1_000;
/// Default fuel charged per table element grown via `table.grow` (`SOLID-008`).
pub const DEFAULT_FUEL_PER_TABLE_ELEMENT: u64 = 1;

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

/// Per-instance Wasmtime `ResourceLimiter` enforcing cumulative `max_memory_bytes`,
/// `max_table_elements`, and byte/element-proportional growth fuel metering (`SOLID-008`)
/// across all linear memories and tables in a `Store`.
pub struct MemoryLimiter {
    pub max_memory_bytes: Option<usize>,
    pub max_table_elements: usize,
    pub fuel_per_memory_page: u64,
    pub fuel_per_table_element: u64,
    total_memory_bytes: usize,
    last_memory_delta: usize,
    last_memory_fuel: u64,
    total_table_elements: usize,
    last_table_delta: usize,
    last_table_fuel: u64,
    fuel_budget: Option<u64>,
    fuel_consumed_by_growth: u64,
    worker_control: Option<Arc<WorkerControl>>,
    growth_charging_active: bool,
}

impl std::fmt::Debug for MemoryLimiter {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MemoryLimiter")
            .field("max_memory_bytes", &self.max_memory_bytes)
            .field("max_table_elements", &self.max_table_elements)
            .field("total_memory_bytes", &self.total_memory_bytes)
            .field("total_table_elements", &self.total_table_elements)
            .field("fuel_budget", &self.fuel_budget)
            .field("fuel_consumed_by_growth", &self.fuel_consumed_by_growth)
            .finish()
    }
}

impl Default for MemoryLimiter {
    fn default() -> Self {
        Self::new(None)
    }
}

impl MemoryLimiter {
    pub fn new(max_memory_bytes: Option<usize>) -> Self {
        Self {
            max_memory_bytes,
            max_table_elements: 100_000,
            fuel_per_memory_page: DEFAULT_FUEL_PER_MEMORY_PAGE,
            fuel_per_table_element: DEFAULT_FUEL_PER_TABLE_ELEMENT,
            total_memory_bytes: 0,
            last_memory_delta: 0,
            last_memory_fuel: 0,
            total_table_elements: 0,
            last_table_delta: 0,
            last_table_fuel: 0,
            fuel_budget: None,
            fuel_consumed_by_growth: 0,
            worker_control: None,
            growth_charging_active: false,
        }
    }

    /// Configures a standalone fuel budget for `memory_growing` and `table_growing`
    /// and immediately enables growth fuel charging.
    pub fn with_fuel_budget(mut self, fuel_budget: u64) -> Self {
        self.fuel_budget = Some(fuel_budget);
        self.growth_charging_active = true;
        self
    }

    /// Configures custom per-page and per-table-element growth fuel rates.
    pub fn with_growth_fuel_rates(
        mut self,
        fuel_per_memory_page: u64,
        fuel_per_table_element: u64,
    ) -> Self {
        self.fuel_per_memory_page = fuel_per_memory_page;
        self.fuel_per_table_element = fuel_per_table_element;
        self
    }

    /// Attaches a `WorkerControl` so `memory.grow` and `table.grow` debit host fuel directly.
    pub fn with_worker_control(mut self, control: Arc<WorkerControl>) -> Self {
        self.worker_control = Some(control);
        self
    }

    /// Enables or disables proportional fuel charging on growth (activated post-instantiation
    /// so static initial memory declarations do not fail micro-budget workers while every
    /// runtime `memory.grow` / `table.grow` is charged deterministically).
    pub fn set_growth_charging(&mut self, active: bool) {
        self.growth_charging_active = active;
    }

    /// Returns the cumulative linear memory bytes currently accounted across all memories.
    pub fn total_memory_bytes(&self) -> usize {
        self.total_memory_bytes
    }

    /// Returns the cumulative table elements currently accounted across all tables.
    pub fn total_table_elements(&self) -> usize {
        self.total_table_elements
    }

    /// Returns cumulative fuel charged by `memory_growing` and `table_growing`.
    pub fn fuel_consumed_by_growth(&self) -> u64 {
        self.fuel_consumed_by_growth
    }

    fn charge_growth_fuel(&mut self, cost: u64) -> Result<(), wasmtime::Error> {
        if cost == 0 {
            return Ok(());
        }
        if let Some(ref mut rem) = self.fuel_budget {
            if *rem < cost {
                return Err(wasmtime::Error::from(wasmtime::Trap::OutOfFuel));
            }
            *rem -= cost;
        }
        if let Some(ref ctrl) = self.worker_control {
            if let Err(trap) = ctrl.charge_host_fuel(cost) {
                if let Some(ref mut rem) = self.fuel_budget {
                    *rem = rem.saturating_add(cost);
                }
                return Err(wasmtime::Error::from(trap));
            }
        }
        self.fuel_consumed_by_growth = self.fuel_consumed_by_growth.saturating_add(cost);
        Ok(())
    }

    fn refund_growth_fuel(&mut self, cost: u64) {
        if cost == 0 {
            return;
        }
        if let Some(ref mut rem) = self.fuel_budget {
            *rem = rem.saturating_add(cost);
        }
        if let Some(ref ctrl) = self.worker_control {
            ctrl.refund_host_fuel(cost);
        }
        self.fuel_consumed_by_growth = self.fuel_consumed_by_growth.saturating_sub(cost);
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
        self.last_memory_fuel = 0;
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
        let should_charge = delta > 0 && (self.growth_charging_active || current > 0);
        let fuel_cost = if should_charge {
            let pages = delta.div_ceil(65_536) as u64;
            pages.saturating_mul(self.fuel_per_memory_page)
        } else {
            0
        };
        if fuel_cost > 0 {
            self.charge_growth_fuel(fuel_cost)?;
        }
        self.total_memory_bytes = new_total;
        self.last_memory_delta = delta;
        self.last_memory_fuel = fuel_cost;
        Ok(true)
    }

    fn memory_grow_failed(&mut self, _error: wasmtime::Error) -> wasmtime::Result<()> {
        self.total_memory_bytes = self
            .total_memory_bytes
            .saturating_sub(self.last_memory_delta);
        self.last_memory_delta = 0;
        let refund = self.last_memory_fuel;
        self.last_memory_fuel = 0;
        self.refund_growth_fuel(refund);
        Ok(())
    }

    fn table_growing(
        &mut self,
        current: usize,
        desired: usize,
        maximum: Option<usize>,
    ) -> wasmtime::Result<bool> {
        self.last_table_delta = 0;
        self.last_table_fuel = 0;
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
        let should_charge = delta > 0 && (self.growth_charging_active || current > 0);
        let fuel_cost = if should_charge {
            (delta as u64).saturating_mul(self.fuel_per_table_element)
        } else {
            0
        };
        if fuel_cost > 0 {
            self.charge_growth_fuel(fuel_cost)?;
        }
        self.total_table_elements = new_total;
        self.last_table_delta = delta;
        self.last_table_fuel = fuel_cost;
        Ok(true)
    }

    fn table_grow_failed(&mut self, _error: wasmtime::Error) -> wasmtime::Result<()> {
        self.total_table_elements = self
            .total_table_elements
            .saturating_sub(self.last_table_delta);
        self.last_table_delta = 0;
        let refund = self.last_table_fuel;
        self.last_table_fuel = 0;
        self.refund_growth_fuel(refund);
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
        let mut limiter = MemoryLimiter::new(Some(128 * 1024)).with_fuel_budget(5_000);
        assert!(limiter.memory_growing(0, 64 * 1024, Some(128 * 1024)).unwrap());
        assert_eq!(limiter.fuel_consumed_by_growth(), DEFAULT_FUEL_PER_MEMORY_PAGE);
        limiter.memory_grow_failed(wasmtime::Error::msg("oom")).unwrap();
        assert_eq!(limiter.total_memory_bytes(), 0);
        assert_eq!(limiter.fuel_consumed_by_growth(), 0);
    }

    #[test]
    fn memory_limiter_charges_proportional_fuel_on_memory_and_table_grow() {
        let mut limiter = MemoryLimiter::new(Some(16 * 1024 * 1024)).with_fuel_budget(2_500);
        // Grow 2 pages = 2,000 fuel -> succeeds, 500 fuel left
        assert!(limiter
            .memory_growing(65_536, 3 * 65_536, Some(16 * 1024 * 1024))
            .unwrap());
        assert_eq!(limiter.fuel_consumed_by_growth(), 2_000);
        // Grow 1 more page = 1,000 fuel > 500 left -> traps OutOfFuel!
        let err = limiter
            .memory_growing(3 * 65_536, 4 * 65_536, Some(16 * 1024 * 1024))
            .unwrap_err();
        assert_eq!(err.downcast_ref::<wasmtime::Trap>(), Some(&wasmtime::Trap::OutOfFuel));

        // Grow 400 table elements = 400 fuel <= 500 left -> succeeds, 100 fuel left
        assert!(limiter.table_growing(0, 400, Some(10_000)).unwrap());
        assert_eq!(limiter.fuel_consumed_by_growth(), 2_400);
        // Grow 200 more table elements = 200 fuel > 100 left -> traps OutOfFuel!
        let err = limiter.table_growing(400, 600, Some(10_000)).unwrap_err();
        assert_eq!(err.downcast_ref::<wasmtime::Trap>(), Some(&wasmtime::Trap::OutOfFuel));
    }
}
