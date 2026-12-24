use async_trait::async_trait;
use serde::{Deserialize, Serialize};
use solid_core::{consume_host_fuel, HostExtension, WorkerState};
use std::collections::HashSet;
use std::sync::{Arc, Mutex};
use std::time::Instant;
use thiserror::Error;
use wasmtime::component::{ComponentType, Lift, Linker, Lower};

/// Errors returned by `DbProvider` and `GuardedDb`.
#[derive(Debug, Clone, Error)]
pub enum DbError {
    #[error("table access denied: {0}")]
    TableDenied(String),
    #[error("table scan is disabled by DbPolicy (allow_scan = false)")]
    ScanDisabled,
    #[error("item size {size} bytes exceeds max_item_bytes ({limit})")]
    ItemTooLarge { size: usize, limit: usize },
    #[error("batch size {count} exceeds max_batch_items ({limit})")]
    BatchTooLarge { count: usize, limit: usize },
    #[error("storage quota exceeded ({current} + {delta} > {limit} bytes)")]
    StorageQuotaExceeded {
        current: u64,
        delta: u64,
        limit: u64,
    },
    #[error("rate limit exceeded: {0}")]
    RateLimited(String),
    #[error("invalid JSON attributes: {0}")]
    InvalidJson(String),
    #[error("backend error: {0}")]
    Backend(String),
}

pub type DbResult<T> = Result<T, DbError>;

/// Primary key matching `solid:db/store.key-value`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ComponentType, Lift, Lower)]
#[component(record)]
pub struct KeyValue {
    pub pk: String,
    pub sk: Option<String>,
}

/// Item record matching `solid:db/store.item`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, ComponentType, Lift, Lower)]
#[component(record)]
pub struct Item {
    pub pk: String,
    pub sk: Option<String>,
    #[component(name = "attributes-json")]
    pub attributes_json: String,
}

impl Item {
    pub fn byte_size(&self) -> usize {
        self.pk.len()
            + self.sk.as_ref().map(|s| s.len()).unwrap_or(0)
            + self.attributes_json.len()
    }
}

/// Query request matching `solid:db/store.query-request`.
#[derive(Debug, Clone, Serialize, Deserialize, ComponentType, Lift, Lower)]
#[component(record)]
pub struct QueryRequest {
    pub table: String,
    pub pk: String,
    #[component(name = "sk-prefix")]
    pub sk_prefix: Option<String>,
    pub limit: Option<u32>,
    #[component(name = "consistent-read")]
    pub consistent_read: bool,
}

/// Query result matching `solid:db/store.query-result`.
#[derive(Debug, Clone, Serialize, Deserialize, ComponentType, Lift, Lower)]
#[component(record)]
pub struct QueryResult {
    pub items: Vec<Item>,
    #[component(name = "scanned-bytes")]
    pub scanned_bytes: u64,
}

/// Paginated query request matching `solid:db/store.query-page-request`.
#[derive(Debug, Clone, Serialize, Deserialize, ComponentType, Lift, Lower)]
#[component(record)]
pub struct QueryPageRequest {
    pub table: String,
    pub pk: String,
    #[component(name = "sk-prefix")]
    pub sk_prefix: Option<String>,
    #[component(name = "after-sk")]
    pub after_sk: Option<String>,
    pub limit: Option<u32>,
    #[component(name = "consistent-read")]
    pub consistent_read: bool,
}

/// Paginated query result matching `solid:db/store.query-page-result`.
#[derive(Debug, Clone, Serialize, Deserialize, ComponentType, Lift, Lower)]
#[component(record)]
pub struct QueryPageResult {
    pub items: Vec<Item>,
    #[component(name = "scanned-bytes")]
    pub scanned_bytes: u64,
    #[component(name = "next-sk")]
    pub next_sk: Option<String>,
}

/// Atomic write op matching `solid:db/store.write-op`.
#[derive(Debug, Clone, Serialize, Deserialize, ComponentType, Lift, Lower)]
#[component(variant)]
pub enum WriteOp {
    #[component(name = "put")]
    Put(Item),
    #[component(name = "delete")]
    Delete(KeyValue),
}

/// Transaction item matching `solid:db/store.transact-item`.
#[derive(Debug, Clone, Serialize, Deserialize, ComponentType, Lift, Lower)]
#[component(record)]
pub struct TransactItem {
    pub table: String,
    pub op: WriteOp,
}

/// Usage summary matching `solid:db/store.db-usage`.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, ComponentType, Lift, Lower)]
#[component(record)]
pub struct DbUsage {
    #[component(name = "rcu-consumed")]
    pub rcu_consumed: f64,
    #[component(name = "wcu-consumed")]
    pub wcu_consumed: f64,
    #[component(name = "storage-bytes")]
    pub storage_bytes: u64,
}

impl DbUsage {
    /// Returns stored data volume in mebibytes (MiB / MB = 1,048,576 bytes).
    pub fn storage_mb(&self) -> f64 {
        self.storage_bytes as f64 / (1024.0 * 1024.0)
    }
}

/// Per-interval / per-request metered database usage delta for host billing ledgers.
#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize)]
pub struct DbUsageDelta {
    pub rcu_consumed: f64,
    pub wcu_consumed: f64,
    pub storage_bytes: u64,
    pub storage_mb: f64,
}

/// Pluggable DynamoDB-style database backend trait.
///
/// Implemented by `SqliteDbProvider` (local CLI, tests, `solid pkg`, single-node) and by
/// cloud backends (e.g., AWS DynamoDB cost-controlled tenant buckets in `solid-hosted`).
/// All guardrails, table scoping, and RCU/WCU metering are enforced above this trait by `GuardedDb`.
#[async_trait]
pub trait DbProvider: Send + Sync + 'static {
    async fn get_item(
        &self,
        scoped_table: &str,
        key: &KeyValue,
        consistent_read: bool,
    ) -> DbResult<Option<Item>>;

    async fn put_item(&self, scoped_table: &str, item: &Item) -> DbResult<()>;

    async fn delete_item(&self, scoped_table: &str, key: &KeyValue) -> DbResult<()>;

    async fn update_item(
        &self,
        scoped_table: &str,
        key: &KeyValue,
        patch_json: &str,
    ) -> DbResult<Item>;

    /// Atomically merges `patch_json` and enforces `max_item_bytes` and `max_storage_bytes`
    /// under the backend's write transaction to prevent concurrent quota TOCTOU races.
    async fn update_item_checked(
        &self,
        scoped_table: &str,
        key: &KeyValue,
        patch_json: &str,
        max_item_bytes: usize,
        table_prefix: &str,
        max_storage_bytes: u64,
    ) -> DbResult<Item> {
        let _ = (max_item_bytes, table_prefix, max_storage_bytes);
        self.update_item(scoped_table, key, patch_json).await
    }

    async fn query(&self, scoped_table: &str, req: &QueryRequest) -> DbResult<QueryResult>;

    async fn query_page(
        &self,
        scoped_table: &str,
        req: &QueryPageRequest,
    ) -> DbResult<QueryPageResult>;

    async fn scan(&self, scoped_table: &str, limit: Option<u32>) -> DbResult<QueryResult>;

    async fn transact_write(&self, scoped_ops: &[(String, WriteOp)]) -> DbResult<()>;

    async fn storage_bytes(&self, table_prefix: &str) -> DbResult<u64>;
}

/// Per-tenant / per-worker database security, quota, and metering policy.
#[derive(Debug, Clone)]
pub struct DbPolicy {
    /// Tenant namespace prefix automatically prepended to all table names (`<prefix>__<table>`).
    pub tenant_prefix: String,
    /// Optional explicit table allow-list (`None` allows any table within `tenant_prefix`).
    pub allowed_tables: Option<HashSet<String>>,
    /// Full table scans are disabled by default to prevent runaway RCU bills.
    pub allow_scan: bool,
    /// Maximum single item size in bytes (DynamoDB standard: 400 KiB).
    pub max_item_bytes: usize,
    /// Maximum operations per `transact_write` batch (DynamoDB standard: 25).
    pub max_batch_items: usize,
    /// Maximum storage bytes across all tables for this tenant.
    pub max_storage_bytes: u64,
    /// Maximum sustained RCU per second (token bucket; `None` = unlimited).
    pub max_rcu_per_sec: Option<f64>,
    /// Maximum sustained WCU per second (token bucket; `None` = unlimited).
    pub max_wcu_per_sec: Option<f64>,
    /// Wasmtime Store fuel deducted per 1.0 RCU.
    pub fuel_per_rcu: u64,
    /// Wasmtime Store fuel deducted per 1.0 WCU.
    pub fuel_per_wcu: u64,
}

impl Default for DbPolicy {
    fn default() -> Self {
        Self {
            tenant_prefix: "default".to_string(),
            allowed_tables: None,
            allow_scan: false,
            max_item_bytes: 400 * 1024,
            max_batch_items: 25,
            max_storage_bytes: 50 * 1024 * 1024,
            max_rcu_per_sec: Some(100.0),
            max_wcu_per_sec: Some(50.0),
            fuel_per_rcu: 2_000,
            fuel_per_wcu: 5_000,
        }
    }
}

impl DbPolicy {
    pub fn for_tenant(tenant_id: impl Into<String>) -> Self {
        Self {
            tenant_prefix: tenant_id.into(),
            ..Default::default()
        }
    }

    pub fn validate_tenant_prefix(&self) -> DbResult<()> {
        if self.tenant_prefix.is_empty()
            || self.tenant_prefix.len() > 128
            || !self
                .tenant_prefix
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
        {
            return Err(DbError::TableDenied(format!(
                "invalid tenant_prefix '{}'",
                self.tenant_prefix
            )));
        }
        Ok(())
    }

    pub fn scope_table(&self, table: &str) -> DbResult<String> {
        self.validate_tenant_prefix()?;
        if table.is_empty()
            || table.len() > 128
            || !table
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-' || c == '.')
        {
            return Err(DbError::TableDenied(format!("invalid table name '{table}'")));
        }
        if let Some(allowed) = &self.allowed_tables {
            if !allowed.contains(table) {
                return Err(DbError::TableDenied(format!(
                    "table '{table}' not in allowed_tables"
                )));
            }
        }
        Ok(format!("{}::_::{}", self.tenant_prefix, table))
    }

    pub fn prefix_filter(&self) -> String {
        format!("{}::_::", self.tenant_prefix)
    }
}

struct TokenBucket {
    tokens: f64,
    capacity: f64,
    rate_per_sec: f64,
    last: Instant,
}

impl TokenBucket {
    fn new(rate_per_sec: f64) -> Self {
        let cap = (rate_per_sec * 2.0).max(1.0);
        Self {
            tokens: cap,
            capacity: cap,
            rate_per_sec,
            last: Instant::now(),
        }
    }

    fn try_consume(&mut self, amount: f64) -> bool {
        let now = Instant::now();
        let dt = now.duration_since(self.last).as_secs_f64();
        self.last = now;
        self.tokens = (self.tokens + dt * self.rate_per_sec).min(self.capacity);
        if self.tokens >= amount {
            self.tokens -= amount;
            true
        } else {
            false
        }
    }
}

struct MeteringState {
    rcu_consumed: f64,
    wcu_consumed: f64,
    pending_rcu: f64,
    pending_wcu: f64,
    rcu_bucket: Option<TokenBucket>,
    wcu_bucket: Option<TokenBucket>,
}

/// Guard & metering middleware wrapping any `Arc<dyn DbProvider>`.
///
/// Automatically enforces table scoping, `allow_scan: false`, item & batch caps,
/// storage byte quotas, RCU/WCU rate limiting, and calculates exact RCU/WCU charges.
#[derive(Clone)]
pub struct GuardedDb {
    provider: Arc<dyn DbProvider>,
    policy: DbPolicy,
    metering: Arc<Mutex<MeteringState>>,
}

impl GuardedDb {
    pub fn new(provider: Arc<dyn DbProvider>, policy: DbPolicy) -> Self {
        let rcu_bucket = policy.max_rcu_per_sec.map(TokenBucket::new);
        let wcu_bucket = policy.max_wcu_per_sec.map(TokenBucket::new);
        Self {
            provider,
            policy,
            metering: Arc::new(Mutex::new(MeteringState {
                rcu_consumed: 0.0,
                wcu_consumed: 0.0,
                pending_rcu: 0.0,
                pending_wcu: 0.0,
                rcu_bucket,
                wcu_bucket,
            })),
        }
    }

    pub fn policy(&self) -> &DbPolicy {
        &self.policy
    }

    pub fn estimate_rcu_fuel(&self, bytes: u64, consistent: bool) -> u64 {
        let units_4k = bytes.max(1).div_ceil(4096) as f64;
        let rcu = if consistent { units_4k } else { units_4k * 0.5 };
        (rcu * self.policy.fuel_per_rcu as f64).ceil() as u64
    }

    pub fn estimate_wcu_fuel(&self, bytes: u64) -> u64 {
        let wcu = bytes.max(1).div_ceil(1024) as f64;
        (wcu * self.policy.fuel_per_wcu as f64).ceil() as u64
    }

    pub fn estimate_transact_wcu_fuel(&self, ops: &[TransactItem]) -> u64 {
        let mut total_tx_wcu_bytes = 0u64;
        for ti in ops {
            match &ti.op {
                WriteOp::Put(item) => {
                    let sz = item.byte_size() as u64;
                    let item_wcu = sz.max(1).div_ceil(1024);
                    total_tx_wcu_bytes = total_tx_wcu_bytes
                        .saturating_add(item_wcu.saturating_mul(2).saturating_mul(1024));
                }
                WriteOp::Delete(_) => {
                    total_tx_wcu_bytes = total_tx_wcu_bytes.saturating_add(2048);
                }
            }
        }
        self.estimate_wcu_fuel(total_tx_wcu_bytes.max(1))
    }

    fn try_consume_rcu(&self, rcu: f64) -> DbResult<u64> {
        let mut st = self.metering.lock().unwrap();
        if let Some(bucket) = &mut st.rcu_bucket {
            if !bucket.try_consume(rcu) {
                return Err(DbError::RateLimited("RCU/s quota exceeded".to_string()));
            }
        }
        st.rcu_consumed += rcu;
        st.pending_rcu += rcu;
        let fuel = (rcu * self.policy.fuel_per_rcu as f64).ceil() as u64;
        Ok(fuel)
    }

    fn precharge_min_rcu(&self, consistent: bool) -> DbResult<(f64, u64)> {
        let min_rcu = if consistent { 1.0 } else { 0.5 };
        let fuel = self.try_consume_rcu(min_rcu)?;
        Ok((min_rcu, fuel))
    }

    fn settle_rcu_after_query(
        &self,
        bytes: u64,
        consistent: bool,
        precharged_rcu: f64,
        precharged_fuel: u64,
    ) -> DbResult<(f64, u64)> {
        let units_4k = bytes.max(1).div_ceil(4096) as f64;
        let total_rcu = if consistent { units_4k } else { units_4k * 0.5 };
        let extra_rcu = (total_rcu - precharged_rcu).max(0.0);
        if extra_rcu > 0.0 {
            let _ = self.try_consume_rcu(extra_rcu)?;
        }
        let total_fuel = (total_rcu * self.policy.fuel_per_rcu as f64).ceil() as u64;
        Ok((total_rcu, total_fuel.max(precharged_fuel)))
    }

    fn charge_wcu(&self, bytes: u64) -> DbResult<(f64, u64)> {
        let wcu = bytes.max(1).div_ceil(1024) as f64;
        let mut st = self.metering.lock().unwrap();
        if let Some(bucket) = &mut st.wcu_bucket {
            if !bucket.try_consume(wcu) {
                return Err(DbError::RateLimited("WCU/s quota exceeded".to_string()));
            }
        }
        st.wcu_consumed += wcu;
        st.pending_wcu += wcu;
        let fuel = (wcu * self.policy.fuel_per_wcu as f64).ceil() as u64;
        Ok((wcu, fuel))
    }

    fn validate_item(&self, item: &Item) -> DbResult<()> {
        let size = item.byte_size();
        if size > self.policy.max_item_bytes {
            return Err(DbError::ItemTooLarge {
                size,
                limit: self.policy.max_item_bytes,
            });
        }
        let parsed: serde_json::Value = serde_json::from_str(&item.attributes_json)
            .map_err(|e| DbError::InvalidJson(e.to_string()))?;
        if !parsed.is_object() {
            return Err(DbError::InvalidJson(
                "attributes-json must be a JSON object".to_string(),
            ));
        }
        Ok(())
    }

    async fn check_storage_quota(&self, delta: u64) -> DbResult<()> {
        let current = self
            .provider
            .storage_bytes(&self.policy.prefix_filter())
            .await?;
        if current.saturating_add(delta) > self.policy.max_storage_bytes {
            return Err(DbError::StorageQuotaExceeded {
                current,
                delta,
                limit: self.policy.max_storage_bytes,
            });
        }
        Ok(())
    }

    pub async fn get_item(
        &self,
        table: &str,
        key: &KeyValue,
        consistent_read: bool,
    ) -> DbResult<(Option<Item>, u64)> {
        let scoped = self.policy.scope_table(table)?;
        let (pre_rcu, pre_fuel) = self.precharge_min_rcu(consistent_read)?;
        let item = self
            .provider
            .get_item(&scoped, key, consistent_read)
            .await?;
        let bytes = item.as_ref().map(|i| i.byte_size() as u64).unwrap_or(1);
        let (_rcu, fuel) = self.settle_rcu_after_query(bytes, consistent_read, pre_rcu, pre_fuel)?;
        Ok((item, fuel))
    }

    pub async fn put_item(&self, table: &str, item: &Item) -> DbResult<u64> {
        let scoped = self.policy.scope_table(table)?;
        self.validate_item(item)?;
        let new_size = item.byte_size() as u64;
        if let Err(err) = self.check_storage_quota(new_size).await {
            // Only pay for an existence lookup if we're near/at the quota ceiling so
            // in-place overwrites that don't exceed the quota still succeed.
            let existing = self
                .provider
                .get_item(
                    &scoped,
                    &KeyValue {
                        pk: item.pk.clone(),
                        sk: item.sk.clone(),
                    },
                    true,
                )
                .await?;
            let old_size = existing.as_ref().map(|it| it.byte_size() as u64).unwrap_or(0);
            let net_delta = new_size.saturating_sub(old_size);
            if net_delta > 0 {
                self.check_storage_quota(net_delta).await?;
            } else if old_size == 0 {
                return Err(err);
            }
        }
        let (_wcu, fuel) = self.charge_wcu(new_size)?;
        self.provider.put_item(&scoped, item).await?;
        Ok(fuel)
    }

    pub async fn delete_item(&self, table: &str, key: &KeyValue) -> DbResult<u64> {
        let scoped = self.policy.scope_table(table)?;
        let (_wcu, fuel) = self.charge_wcu(1024)?;
        self.provider.delete_item(&scoped, key).await?;
        Ok(fuel)
    }

    pub async fn update_item(
        &self,
        table: &str,
        key: &KeyValue,
        patch_json: &str,
    ) -> DbResult<(Item, u64)> {
        let scoped = self.policy.scope_table(table)?;
        if patch_json.len() > self.policy.max_item_bytes {
            return Err(DbError::ItemTooLarge {
                size: patch_json.len(),
                limit: self.policy.max_item_bytes,
            });
        }
        let patch_val: serde_json::Value =
            serde_json::from_str(patch_json).map_err(|e| DbError::InvalidJson(e.to_string()))?;
        let patch_map = match patch_val {
            serde_json::Value::Object(m) => m,
            _ => {
                return Err(DbError::InvalidJson(
                    "patch-json must be a JSON object".to_string(),
                ));
            }
        };

        // Pre-merge and validate max_item_bytes, storage quota, and WCU rate limit BEFORE committing!
        let existing = self.provider.get_item(&scoped, key, true).await?;
        let old_size = existing.as_ref().map(|it| it.byte_size() as u64).unwrap_or(0);
        let mut base_map = match existing {
            Some(it) => serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(
                &it.attributes_json,
            )
            .unwrap_or_default(),
            None => serde_json::Map::new(),
        };
        for (k, v) in patch_map {
            if v.is_null() {
                base_map.remove(&k);
            } else {
                base_map.insert(k, v);
            }
        }
        let merged_json = serde_json::to_string(&serde_json::Value::Object(base_map))
            .map_err(|e| DbError::Backend(e.to_string()))?;
        let merged_item = Item {
            pk: key.pk.clone(),
            sk: key.sk.clone(),
            attributes_json: merged_json,
        };
        self.validate_item(&merged_item)?;
        let new_size = merged_item.byte_size() as u64;
        let storage_delta = new_size.saturating_sub(old_size);
        if storage_delta > 0 {
            self.check_storage_quota(storage_delta).await?;
        }
        let (_wcu, fuel) = self.charge_wcu(new_size)?;
        let updated = self
            .provider
            .update_item_checked(
                &scoped,
                key,
                patch_json,
                self.policy.max_item_bytes,
                &self.policy.prefix_filter(),
                self.policy.max_storage_bytes,
            )
            .await?;
        Ok((updated, fuel))
    }

    pub async fn query(&self, req: &QueryRequest) -> DbResult<(QueryResult, u64)> {
        let scoped = self.policy.scope_table(&req.table)?;
        let (pre_rcu, pre_fuel) = self.precharge_min_rcu(req.consistent_read)?;
        let result = self.provider.query(&scoped, req).await?;
        let (_rcu, fuel) = self.settle_rcu_after_query(
            result.scanned_bytes.max(1),
            req.consistent_read,
            pre_rcu,
            pre_fuel,
        )?;
        Ok((result, fuel))
    }

    pub async fn query_page(&self, req: &QueryPageRequest) -> DbResult<(QueryPageResult, u64)> {
        let scoped = self.policy.scope_table(&req.table)?;
        let (pre_rcu, pre_fuel) = self.precharge_min_rcu(req.consistent_read)?;
        let result = self.provider.query_page(&scoped, req).await?;
        let (_rcu, fuel) = self.settle_rcu_after_query(
            result.scanned_bytes.max(1),
            req.consistent_read,
            pre_rcu,
            pre_fuel,
        )?;
        Ok((result, fuel))
    }

    pub async fn scan(&self, table: &str, limit: Option<u32>) -> DbResult<(QueryResult, u64)> {
        if !self.policy.allow_scan {
            return Err(DbError::ScanDisabled);
        }
        let scoped = self.policy.scope_table(table)?;
        let (pre_rcu, pre_fuel) = self.precharge_min_rcu(false)?;
        let result = self.provider.scan(&scoped, limit).await?;
        let (_rcu, fuel) =
            self.settle_rcu_after_query(result.scanned_bytes.max(1), false, pre_rcu, pre_fuel)?;
        Ok((result, fuel))
    }

    pub async fn transact_write(&self, ops: &[TransactItem]) -> DbResult<u64> {
        if ops.len() > self.policy.max_batch_items {
            return Err(DbError::BatchTooLarge {
                count: ops.len(),
                limit: self.policy.max_batch_items,
            });
        }
        let mut scoped_ops = Vec::with_capacity(ops.len());
        let mut total_write_bytes = 0u64;
        let mut total_tx_wcu_bytes = 0u64;
        for ti in ops {
            let scoped = self.policy.scope_table(&ti.table)?;
            match &ti.op {
                WriteOp::Put(item) => {
                    self.validate_item(item)?;
                    let sz = item.byte_size() as u64;
                    total_write_bytes = total_write_bytes.saturating_add(sz);
                    // DynamoDB TransactWriteItems charges 2x WCU per 1 KiB per item.
                    let item_wcu = sz.max(1).div_ceil(1024);
                    total_tx_wcu_bytes = total_tx_wcu_bytes
                        .saturating_add(item_wcu.saturating_mul(2).saturating_mul(1024));
                }
                WriteOp::Delete(_) => {
                    // Deletes do NOT increase storage usage; only charge 2x WCU.
                    total_tx_wcu_bytes = total_tx_wcu_bytes.saturating_add(2048);
                }
            }
            scoped_ops.push((scoped, ti.op.clone()));
        }
        if total_write_bytes > 0 {
            self.check_storage_quota(total_write_bytes).await?;
        }
        let (_wcu, fuel) = self.charge_wcu(total_tx_wcu_bytes)?;
        self.provider.transact_write(&scoped_ops).await?;
        Ok(fuel)
    }

    pub async fn usage(&self) -> DbUsage {
        let storage_bytes = self
            .provider
            .storage_bytes(&self.policy.prefix_filter())
            .await
            .unwrap_or(0);
        let st = self.metering.lock().unwrap();
        DbUsage {
            rcu_consumed: st.rcu_consumed,
            wcu_consumed: st.wcu_consumed,
            storage_bytes,
        }
    }

    /// Drains pending RCU/WCU deltas since the previous call and reports current stored bytes/MB.
    pub async fn take_usage_delta(&self) -> DbUsageDelta {
        let (rcu, wcu) = {
            let mut st = self.metering.lock().unwrap();
            let rcu = st.pending_rcu;
            let wcu = st.pending_wcu;
            st.pending_rcu = 0.0;
            st.pending_wcu = 0.0;
            (rcu, wcu)
        };
        let storage_bytes = self
            .provider
            .storage_bytes(&self.policy.prefix_filter())
            .await
            .unwrap_or(0);
        DbUsageDelta {
            rcu_consumed: rcu,
            wcu_consumed: wcu,
            storage_bytes,
            storage_mb: storage_bytes as f64 / (1024.0 * 1024.0),
        }
    }
}

/// Optional per-worker `GuardedDb` override stored in `WorkerState::insert_extension`.
pub struct WorkerDbState {
    pub db: GuardedDb,
}

impl WorkerDbState {
    pub fn new(db: GuardedDb) -> Self {
        Self { db }
    }
}

/// `HostExtension` wiring `solid:db/store@0.1.0` into a Solid `Linker<WorkerState>`.
///
/// For multi-tenant hosts, construct via [`DbExtension::multi_tenant`] so workers without an
/// explicit per-worker [`WorkerDbState`] fail closed instead of silently sharing a default DB.
#[derive(Clone)]
pub struct DbExtension {
    pub default_db: Option<GuardedDb>,
}

impl DbExtension {
    /// Creates a `DbExtension` with an explicit opt-in default database (for single-tenant/CLI use).
    pub fn new(default_db: GuardedDb) -> Self {
        Self {
            default_db: Some(default_db),
        }
    }

    /// Creates a strictly isolated multi-tenant `DbExtension` with NO fallback default database.
    /// Every worker MUST have its own [`WorkerDbState`] attached via `WorkerSpec::with_state_init`.
    pub fn multi_tenant() -> Self {
        Self { default_db: None }
    }

    fn resolve_db(&self, state: &WorkerState) -> DbResult<GuardedDb> {
        if let Some(ws) = state.get_extension::<WorkerDbState>() {
            return Ok(ws.db.clone());
        }
        self.default_db.clone().ok_or_else(|| {
            DbError::TableDenied(
                "no tenant database attached to worker (multi-tenant isolation enabled)".to_string(),
            )
        })
    }
}

impl HostExtension for DbExtension {
    fn add_to_linker(&self, linker: &mut Linker<WorkerState>) -> anyhow::Result<()> {
        let mut inst = linker.instance("solid:db/store@0.1.0")?;

        // get-item
        let ext = self.clone();
        inst.func_wrap_async(
            "get-item",
            move |mut store, (table, key, consistent): (String, KeyValue, bool)| {
                let db_res = ext.resolve_db(store.data());
                Box::new(async move {
                    let db = match db_res {
                        Ok(d) => d,
                        Err(e) => return Ok((Err(e.to_string()),)),
                    };
                    let min_fuel = db.estimate_rcu_fuel(1, consistent);
                    consume_host_fuel(&mut store, min_fuel)?;
                    match db.get_item(&table, &key, consistent).await {
                        Ok((item, fuel)) => {
                            let extra = fuel.saturating_sub(min_fuel);
                            if extra > 0 {
                                consume_host_fuel(&mut store, extra)?;
                            }
                            Ok((Ok(item),))
                        }
                        Err(e) => Ok((Err(e.to_string()),)),
                    }
                })
            },
        )?;

        // put-item (charges exact WCU fuel UPFRONT before committing!)
        let ext = self.clone();
        inst.func_wrap_async("put-item", move |mut store, (table, item): (String, Item)| {
            let db_res = ext.resolve_db(store.data());
            Box::new(async move {
                let db = match db_res {
                    Ok(d) => d,
                    Err(e) => return Ok((Err(e.to_string()),)),
                };
                let upfront = db.estimate_wcu_fuel(item.byte_size() as u64);
                consume_host_fuel(&mut store, upfront)?;
                match db.put_item(&table, &item).await {
                    Ok(fuel) => {
                        let extra = fuel.saturating_sub(upfront);
                        if extra > 0 {
                            consume_host_fuel(&mut store, extra)?;
                        }
                        Ok((Ok(()),))
                    }
                    Err(e) => Ok((Err(e.to_string()),)),
                }
            })
        })?;

        // delete-item (charges exact WCU fuel UPFRONT before committing!)
        let ext = self.clone();
        inst.func_wrap_async(
            "delete-item",
            move |mut store, (table, key): (String, KeyValue)| {
                let db_res = ext.resolve_db(store.data());
                Box::new(async move {
                    let db = match db_res {
                        Ok(d) => d,
                        Err(e) => return Ok((Err(e.to_string()),)),
                    };
                    let upfront = db.estimate_wcu_fuel(1024);
                    consume_host_fuel(&mut store, upfront)?;
                    match db.delete_item(&table, &key).await {
                        Ok(fuel) => {
                            let extra = fuel.saturating_sub(upfront);
                            if extra > 0 {
                                consume_host_fuel(&mut store, extra)?;
                            }
                            Ok((Ok(()),))
                        }
                        Err(e) => Ok((Err(e.to_string()),)),
                    }
                })
            },
        )?;

        // update-item (charges upfront WCU fuel before committing!)
        let ext = self.clone();
        inst.func_wrap_async(
            "update-item",
            move |mut store, (table, key, patch_json): (String, KeyValue, String)| {
                let db_res = ext.resolve_db(store.data());
                Box::new(async move {
                    let db = match db_res {
                        Ok(d) => d,
                        Err(e) => return Ok((Err(e.to_string()),)),
                    };
                    let upfront = db.estimate_wcu_fuel(patch_json.len().max(1024) as u64);
                    consume_host_fuel(&mut store, upfront)?;
                    match db.update_item(&table, &key, &patch_json).await {
                        Ok((updated, fuel)) => {
                            let extra = fuel.saturating_sub(upfront);
                            if extra > 0 {
                                consume_host_fuel(&mut store, extra)?;
                            }
                            Ok((Ok(updated),))
                        }
                        Err(e) => Ok((Err(e.to_string()),)),
                    }
                })
            },
        )?;

        // query
        let ext = self.clone();
        inst.func_wrap_async("query", move |mut store, (req,): (QueryRequest,)| {
            let db_res = ext.resolve_db(store.data());
            Box::new(async move {
                let db = match db_res {
                    Ok(d) => d,
                    Err(e) => return Ok((Err(e.to_string()),)),
                };
                let min_fuel = db.estimate_rcu_fuel(1, req.consistent_read);
                consume_host_fuel(&mut store, min_fuel)?;
                match db.query(&req).await {
                    Ok((res, fuel)) => {
                        let extra = fuel.saturating_sub(min_fuel);
                        if extra > 0 {
                            consume_host_fuel(&mut store, extra)?;
                        }
                        Ok((Ok(res),))
                    }
                    Err(e) => Ok((Err(e.to_string()),)),
                }
            })
        })?;

        // query-page
        let ext = self.clone();
        inst.func_wrap_async("query-page", move |mut store, (req,): (QueryPageRequest,)| {
            let db_res = ext.resolve_db(store.data());
            Box::new(async move {
                let db = match db_res {
                    Ok(d) => d,
                    Err(e) => return Ok((Err(e.to_string()),)),
                };
                let min_fuel = db.estimate_rcu_fuel(1, req.consistent_read);
                consume_host_fuel(&mut store, min_fuel)?;
                match db.query_page(&req).await {
                    Ok((res, fuel)) => {
                        let extra = fuel.saturating_sub(min_fuel);
                        if extra > 0 {
                            consume_host_fuel(&mut store, extra)?;
                        }
                        Ok((Ok(res),))
                    }
                    Err(e) => Ok((Err(e.to_string()),)),
                }
            })
        })?;

        // scan
        let ext = self.clone();
        inst.func_wrap_async(
            "scan",
            move |mut store, (table, limit): (String, Option<u32>)| {
                let db_res = ext.resolve_db(store.data());
                Box::new(async move {
                    let db = match db_res {
                        Ok(d) => d,
                        Err(e) => return Ok((Err(e.to_string()),)),
                    };
                    let min_fuel = db.estimate_rcu_fuel(1, false);
                    consume_host_fuel(&mut store, min_fuel)?;
                    match db.scan(&table, limit).await {
                        Ok((res, fuel)) => {
                            let extra = fuel.saturating_sub(min_fuel);
                            if extra > 0 {
                                consume_host_fuel(&mut store, extra)?;
                            }
                            Ok((Ok(res),))
                        }
                        Err(e) => Ok((Err(e.to_string()),)),
                    }
                })
            },
        )?;

        // transact-write (charges exact WCU fuel UPFRONT before committing!)
        let ext = self.clone();
        inst.func_wrap_async(
            "transact-write",
            move |mut store, (ops,): (Vec<TransactItem>,)| {
                let db_res = ext.resolve_db(store.data());
                Box::new(async move {
                    let db = match db_res {
                        Ok(d) => d,
                        Err(e) => return Ok((Err(e.to_string()),)),
                    };
                    let upfront = db.estimate_transact_wcu_fuel(&ops);
                    consume_host_fuel(&mut store, upfront)?;
                    match db.transact_write(&ops).await {
                        Ok(fuel) => {
                            let extra = fuel.saturating_sub(upfront);
                            if extra > 0 {
                                consume_host_fuel(&mut store, extra)?;
                            }
                            Ok((Ok(()),))
                        }
                        Err(e) => Ok((Err(e.to_string()),)),
                    }
                })
            },
        )?;

        // usage (charges RCU + fuel before running storage_bytes aggregation)
        let ext = self.clone();
        inst.func_wrap_async("usage", move |mut store, ()| {
            let db_res = ext.resolve_db(store.data());
            Box::new(async move {
                match db_res {
                    Ok(db) => {
                        let fuel = db.estimate_rcu_fuel(1, true);
                        consume_host_fuel(&mut store, fuel)?;
                        if db.precharge_min_rcu(true).is_err() {
                            return Ok((DbUsage::default(),));
                        }
                        Ok((db.usage().await,))
                    }
                    Err(_) => Ok((DbUsage::default(),)),
                }
            })
        })?;

        Ok(())
    }

    fn capture_child_init(
        &self,
        parent: &WorkerState,
    ) -> Option<Arc<dyn Fn(&mut WorkerState) + Send + Sync>> {
        let db = parent.get_extension::<WorkerDbState>()?.db.clone();
        Some(Arc::new(move |child: &mut WorkerState| {
            child.insert_extension(WorkerDbState::new(db.clone()));
        }))
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sqlite::SqliteDbProvider;

    #[tokio::test]
    async fn update_item_validates_size_before_commit_and_delete_does_not_add_storage() {
        let provider = Arc::new(SqliteDbProvider::in_memory().unwrap());
        let mut policy = DbPolicy::for_tenant("t1");
        policy.max_item_bytes = 64;
        policy.max_storage_bytes = 64;
        let db = GuardedDb::new(provider, policy);

        db.put_item(
            "items",
            &Item {
                pk: "k".into(),
                sk: None,
                attributes_json: r#"{"a":"12345678901234567890"}"#.into(),
            },
        )
        .await
        .unwrap();

        // Update that would exceed max_item_bytes MUST fail AND NOT mutate the stored item!
        let err = db
            .update_item(
                "items",
                &KeyValue {
                    pk: "k".into(),
                    sk: None,
                },
                r#"{"b":"1234567890123456789012345678901234567890"}"#,
            )
            .await
            .unwrap_err();
        assert!(matches!(err, DbError::ItemTooLarge { .. }));

        let (still_old, _) = db
            .get_item(
                "items",
                &KeyValue {
                    pk: "k".into(),
                    sk: None,
                },
                true,
            )
            .await
            .unwrap();
        assert!(!still_old.unwrap().attributes_json.contains("\"b\""));

        // TransactWrite Delete MUST succeed even when storage is near/at quota (no +1024 delta)!
        db.transact_write(&[TransactItem {
            table: "items".into(),
            op: WriteOp::Delete(KeyValue {
                pk: "k".into(),
                sk: None,
            }),
        }])
        .await
        .unwrap();
    }

    #[test]
    fn tenant_prefix_validation_rejects_wildcards_and_separators() {
        let bad = DbPolicy::for_tenant("tenant%evil");
        assert!(bad.scope_table("users").is_err());
        let bad2 = DbPolicy::for_tenant("a::b");
        assert!(bad2.scope_table("users").is_err());
        let good = DbPolicy::for_tenant("org_123-prod.v1");
        assert!(good.scope_table("users").is_ok());
    }

    #[tokio::test]
    async fn guarded_db_drains_rcu_wcu_and_reports_storage_mb() {
        let provider = Arc::new(SqliteDbProvider::in_memory().unwrap());
        let db = GuardedDb::new(provider, DbPolicy::for_tenant("meter-t1"));

        let payload = "x".repeat(2048);
        db.put_item(
            "docs",
            &Item {
                pk: "d1".into(),
                sk: None,
                attributes_json: format!(r#"{{"body":"{payload}"}}"#),
            },
        )
        .await
        .unwrap();

        let _ = db
            .get_item(
                "docs",
                &KeyValue {
                    pk: "d1".into(),
                    sk: None,
                },
                true,
            )
            .await
            .unwrap();

        let d1 = db.take_usage_delta().await;
        assert!(d1.wcu_consumed >= 2.0);
        assert!(d1.rcu_consumed >= 1.0);
        assert!(d1.storage_bytes > 2048);
        assert!(d1.storage_mb > 0.0);

        // Draining again resets RCU/WCU deltas to 0 while keeping current storage_bytes/storage_mb!
        let d2 = db.take_usage_delta().await;
        assert_eq!(d2.rcu_consumed, 0.0);
        assert_eq!(d2.wcu_consumed, 0.0);
        assert_eq!(d2.storage_bytes, d1.storage_bytes);
        assert!((d2.storage_mb - d1.storage_mb).abs() < 1e-9);
    }
}
