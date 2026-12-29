//! Native DLL plugin (`cdylib`) entrypoint for `solid-db` (`solid:db/store@0.1.0`).
//!
//! Wraps `SqliteDbProvider` inside `GuardedDb` so dynamically loaded DB plugins automatically
//! enforce RCU/WCU fuel metering (debited via `HostBridge::debit_fuel` UPFRONT before writes!),
//! 400 KiB item size caps, 25-item transaction limits, storage quotas, tenant table scoping,
//! and `allow_scan: false`.

use crate::{
    DbPolicy, DbProvider, GuardedDb, Item, KeyValue, QueryPageRequest, QueryRequest,
    SqliteDbProvider, TransactItem, WriteOp,
};
use serde::{Deserialize, Serialize};
#[cfg(feature = "native-plugin")]
use solid_native_abi::export_solid_native_plugin;
use solid_native_abi::{
    HostBridge, InvokeResult, NativePluginManifest, SolidNativePlugin, SolidValue, SOLID_LOG_INFO,
    SOLID_NATIVE_ABI_VERSION,
};
use std::collections::{HashMap, HashSet};
use std::sync::{Arc, Mutex};

/// Embedded `wit/db.wit` definition exported in the native plugin manifest.
pub const DB_WIT_SOURCE: &str = include_str!("../../../wit/db.wit");

/// Canonical WIT interface identifier exposed by `solid-db`.
pub const DB_INTERFACE_ID: &str = "solid:db/store@0.1.0";

/// JSON configuration passed to `solid_native_init` for `solid-db`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct DbNativeConfig {
    /// Optional SQLite database file path (`None` uses an isolated in-memory SQLite database).
    pub path: Option<String>,
    pub tenant_prefix: String,
    pub allowed_tables: Option<Vec<String>>,
    pub allow_scan: bool,
    pub max_item_bytes: usize,
    pub max_batch_items: usize,
    pub max_storage_bytes: u64,
    pub max_rcu_per_sec: Option<f64>,
    pub max_wcu_per_sec: Option<f64>,
    pub fuel_per_rcu: u64,
    pub fuel_per_wcu: u64,
}

impl Default for DbNativeConfig {
    fn default() -> Self {
        let p = DbPolicy::default();
        Self {
            path: None,
            tenant_prefix: p.tenant_prefix,
            allowed_tables: None,
            allow_scan: p.allow_scan,
            max_item_bytes: p.max_item_bytes,
            max_batch_items: p.max_batch_items,
            max_storage_bytes: p.max_storage_bytes,
            max_rcu_per_sec: p.max_rcu_per_sec,
            max_wcu_per_sec: p.max_wcu_per_sec,
            fuel_per_rcu: p.fuel_per_rcu,
            fuel_per_wcu: p.fuel_per_wcu,
        }
    }
}

/// Native DLL implementation of `solid:db/store@0.1.0` backed by per-worker isolated
/// `GuardedDb` instances over `SqliteDbProvider` (`SOLID-018`).
pub struct SolidDbNativePlugin {
    host: HostBridge,
    provider: Arc<dyn DbProvider>,
    base_policy: DbPolicy,
    /// Per-worker isolated `GuardedDb` instances keyed by `worker_id` so concurrent workers
    /// never share tables, rows, rate limiters, or storage quotas (`SOLID-018`).
    workers: Mutex<HashMap<u64, Arc<GuardedDb>>>,
    rt: tokio::runtime::Runtime,
}

impl SolidDbNativePlugin {
    /// Returns (or lazily initializes) the isolated `GuardedDb` scoped strictly to `worker_id`.
    fn worker_db(&self, worker_id: u64) -> Arc<GuardedDb> {
        let mut map = self
            .workers
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        map.entry(worker_id)
            .or_insert_with(|| {
                let mut policy = self.base_policy.clone();
                let base = policy.tenant_prefix.trim_end_matches('_');
                policy.tenant_prefix = if base.is_empty() {
                    format!("w{worker_id}")
                } else {
                    format!("{base}_w{worker_id}")
                };
                Arc::new(GuardedDb::new(self.provider.clone(), policy))
            })
            .clone()
    }
    fn parse_opt_str(val: &SolidValue) -> Result<Option<String>, String> {
        match val.as_option()? {
            Some(v) => Ok(Some(v.as_str()?.to_string())),
            None => Ok(None),
        }
    }

    fn parse_opt_u32(val: &SolidValue) -> Result<Option<u32>, String> {
        match val.as_option()? {
            Some(v) => Ok(Some(v.as_u32()?)),
            None => Ok(None),
        }
    }

    fn parse_key_value(val: &SolidValue) -> Result<KeyValue, String> {
        Ok(KeyValue {
            pk: val.record_field("pk")?.as_str()?.to_string(),
            sk: Self::parse_opt_str(val.record_field("sk")?)?,
        })
    }

    fn parse_item(val: &SolidValue) -> Result<Item, String> {
        Ok(Item {
            pk: val.record_field("pk")?.as_str()?.to_string(),
            sk: Self::parse_opt_str(val.record_field("sk")?)?,
            attributes_json: val.record_field("attributes-json")?.as_str()?.to_string(),
        })
    }

    fn encode_item(item: &Item) -> SolidValue {
        SolidValue::Record(vec![
            ("pk".into(), SolidValue::String(item.pk.clone())),
            (
                "sk".into(),
                match &item.sk {
                    Some(s) => SolidValue::some(SolidValue::String(s.clone())),
                    None => SolidValue::none(),
                },
            ),
            (
                "attributes-json".into(),
                SolidValue::String(item.attributes_json.clone()),
            ),
        ])
    }

    fn encode_query_result(items: &[Item], scanned_bytes: u64) -> SolidValue {
        SolidValue::Record(vec![
            (
                "items".into(),
                SolidValue::List(items.iter().map(Self::encode_item).collect()),
            ),
            ("scanned-bytes".into(), SolidValue::U64(scanned_bytes)),
        ])
    }
}

impl SolidNativePlugin for SolidDbNativePlugin {
    fn manifest() -> NativePluginManifest {
        NativePluginManifest {
            abi_version: SOLID_NATIVE_ABI_VERSION,
            name: "solid-db".to_string(),
            version: env!("CARGO_PKG_VERSION").to_string(),
            kind: "db".to_string(),
            description:
                "Guarded DynamoDB-style virtual DB provider (solid:db/store@0.1.0, SQLite backend) packaged as a native Solid DLL"
                    .to_string(),
            interfaces: vec![DB_INTERFACE_ID.to_string()],
            wit_source: DB_WIT_SOURCE.to_string(),
            requires_main_thread: false,
            cli_commands: vec!["db".to_string()],
        }
    }

    fn init(host: HostBridge, config_json: &str) -> Result<Self, String> {
        let cfg: DbNativeConfig = if config_json.trim().is_empty() || config_json.trim() == "{}" {
            DbNativeConfig::default()
        } else {
            serde_json::from_str(config_json)
                .map_err(|e| format!("invalid solid-db config JSON: {e}"))?
        };

        let provider: Arc<dyn DbProvider> =
            match cfg.path.as_deref().filter(|s| !s.trim().is_empty()) {
                Some(path) => Arc::new(SqliteDbProvider::open(path).map_err(|e| e.to_string())?),
                None => Arc::new(SqliteDbProvider::in_memory().map_err(|e| e.to_string())?),
            };
        let base_policy = DbPolicy {
            tenant_prefix: cfg.tenant_prefix.clone(),
            allowed_tables: cfg
                .allowed_tables
                .map(|v| v.into_iter().collect::<HashSet<_>>()),
            allow_scan: cfg.allow_scan,
            max_item_bytes: cfg.max_item_bytes,
            max_batch_items: cfg.max_batch_items,
            max_storage_bytes: cfg.max_storage_bytes,
            max_rcu_per_sec: cfg.max_rcu_per_sec,
            max_wcu_per_sec: cfg.max_wcu_per_sec,
            fuel_per_rcu: cfg.fuel_per_rcu,
            fuel_per_wcu: cfg.fuel_per_wcu,
        };
        let rt = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|e| format!("failed to build solid-db runtime: {e}"))?;

        host.log(
            SOLID_LOG_INFO,
            &format!(
                "solid-db native plugin initialized (base_tenant='{}', sqlite={}, per_worker_isolation=true)",
                cfg.tenant_prefix,
                cfg.path.as_deref().unwrap_or(":memory:")
            ),
        );

        Ok(Self {
            host,
            provider,
            base_policy,
            workers: Mutex::new(HashMap::new()),
            rt,
        })
    }

    fn invoke(
        &self,
        worker_id: u64,
        interface: &str,
        func: &str,
        args: Vec<SolidValue>,
    ) -> InvokeResult {
        if interface != DB_INTERFACE_ID {
            return InvokeResult::UnknownFunc(format!("{interface}#{func}"));
        }
        let db = self.worker_db(worker_id);

        match func {
            "get-item" => {
                let (Some(table), Some(key_val), Some(consistent)) = (
                    args.first().and_then(|v| v.as_str().ok()),
                    args.get(1),
                    args.get(2).and_then(|v| v.as_bool().ok()),
                ) else {
                    return InvokeResult::InvalidArgs(
                        "get-item(table, key, consistent-read)".into(),
                    );
                };
                let key = match Self::parse_key_value(key_val) {
                    Ok(k) => k,
                    Err(e) => return InvokeResult::InvalidArgs(e),
                };
                let min_fuel = db.estimate_rcu_fuel(1, consistent);
                if self.host.debit_fuel(worker_id, min_fuel).is_err() {
                    return InvokeResult::OutOfFuel;
                }
                match self.rt.block_on(db.get_item(table, &key, consistent)) {
                    Ok((item_opt, total_fuel)) => {
                        let extra = total_fuel.saturating_sub(min_fuel);
                        if extra > 0 && self.host.debit_fuel(worker_id, extra).is_err() {
                            return InvokeResult::OutOfFuel;
                        }
                        let encoded = match item_opt {
                            Some(it) => SolidValue::some(Self::encode_item(&it)),
                            None => SolidValue::none(),
                        };
                        InvokeResult::ok_one(SolidValue::ok(encoded))
                    }
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e.to_string())),
                }
            }
            "put-item" => {
                let (Some(table), Some(item_val)) = (
                    args.first().and_then(|v| v.as_str().ok()),
                    args.get(1),
                ) else {
                    return InvokeResult::InvalidArgs("put-item(table, item)".into());
                };
                let item = match Self::parse_item(item_val) {
                    Ok(it) => it,
                    Err(e) => return InvokeResult::InvalidArgs(e),
                };
                let upfront = db.estimate_wcu_fuel(item.byte_size() as u64);
                if self.host.debit_fuel(worker_id, upfront).is_err() {
                    return InvokeResult::OutOfFuel;
                }
                match self.rt.block_on(db.put_item(table, &item)) {
                    Ok(total_fuel) => {
                        let extra = total_fuel.saturating_sub(upfront);
                        if extra > 0 && self.host.debit_fuel(worker_id, extra).is_err() {
                            return InvokeResult::OutOfFuel;
                        }
                        InvokeResult::ok_one(SolidValue::ok_unit())
                    }
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e.to_string())),
                }
            }
            "delete-item" => {
                let (Some(table), Some(key_val)) = (
                    args.first().and_then(|v| v.as_str().ok()),
                    args.get(1),
                ) else {
                    return InvokeResult::InvalidArgs("delete-item(table, key)".into());
                };
                let key = match Self::parse_key_value(key_val) {
                    Ok(k) => k,
                    Err(e) => return InvokeResult::InvalidArgs(e),
                };
                let upfront = db.estimate_wcu_fuel(1024);
                if self.host.debit_fuel(worker_id, upfront).is_err() {
                    return InvokeResult::OutOfFuel;
                }
                match self.rt.block_on(db.delete_item(table, &key)) {
                    Ok(total_fuel) => {
                        let extra = total_fuel.saturating_sub(upfront);
                        if extra > 0 && self.host.debit_fuel(worker_id, extra).is_err() {
                            return InvokeResult::OutOfFuel;
                        }
                        InvokeResult::ok_one(SolidValue::ok_unit())
                    }
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e.to_string())),
                }
            }
            "update-item" => {
                let (Some(table), Some(key_val), Some(patch_json)) = (
                    args.first().and_then(|v| v.as_str().ok()),
                    args.get(1),
                    args.get(2).and_then(|v| v.as_str().ok()),
                ) else {
                    return InvokeResult::InvalidArgs(
                        "update-item(table, key, patch-json)".into(),
                    );
                };
                let key = match Self::parse_key_value(key_val) {
                    Ok(k) => k,
                    Err(e) => return InvokeResult::InvalidArgs(e),
                };
                let upfront = db.estimate_wcu_fuel(patch_json.len().max(1) as u64);
                if self.host.debit_fuel(worker_id, upfront).is_err() {
                    return InvokeResult::OutOfFuel;
                }
                match self
                    .rt
                    .block_on(db.update_item(table, &key, patch_json))
                {
                    Ok((updated, total_fuel)) => {
                        let extra = total_fuel.saturating_sub(upfront);
                        if extra > 0 && self.host.debit_fuel(worker_id, extra).is_err() {
                            return InvokeResult::OutOfFuel;
                        }
                        InvokeResult::ok_one(SolidValue::ok(Self::encode_item(&updated)))
                    }
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e.to_string())),
                }
            }
            "query" => {
                let Some(req_val) = args.first() else {
                    return InvokeResult::InvalidArgs("query(req)".into());
                };
                let req = match (|| -> Result<QueryRequest, String> {
                    Ok(QueryRequest {
                        table: req_val.record_field("table")?.as_str()?.to_string(),
                        pk: req_val.record_field("pk")?.as_str()?.to_string(),
                        sk_prefix: Self::parse_opt_str(req_val.record_field("sk-prefix")?)?,
                        limit: Self::parse_opt_u32(req_val.record_field("limit")?)?,
                        consistent_read: req_val.record_field("consistent-read")?.as_bool()?,
                    })
                })() {
                    Ok(r) => r,
                    Err(e) => return InvokeResult::InvalidArgs(e),
                };
                let min_fuel = db.estimate_rcu_fuel(1, req.consistent_read);
                if self.host.debit_fuel(worker_id, min_fuel).is_err() {
                    return InvokeResult::OutOfFuel;
                }
                match self.rt.block_on(db.query(&req)) {
                    Ok((res, total_fuel)) => {
                        let extra = total_fuel.saturating_sub(min_fuel);
                        if extra > 0 && self.host.debit_fuel(worker_id, extra).is_err() {
                            return InvokeResult::OutOfFuel;
                        }
                        InvokeResult::ok_one(SolidValue::ok(Self::encode_query_result(
                            &res.items,
                            res.scanned_bytes,
                        )))
                    }
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e.to_string())),
                }
            }
            "query-page" => {
                let Some(req_val) = args.first() else {
                    return InvokeResult::InvalidArgs("query-page(req)".into());
                };
                let req = match (|| -> Result<QueryPageRequest, String> {
                    Ok(QueryPageRequest {
                        table: req_val.record_field("table")?.as_str()?.to_string(),
                        pk: req_val.record_field("pk")?.as_str()?.to_string(),
                        sk_prefix: Self::parse_opt_str(req_val.record_field("sk-prefix")?)?,
                        after_sk: Self::parse_opt_str(req_val.record_field("after-sk")?)?,
                        limit: Self::parse_opt_u32(req_val.record_field("limit")?)?,
                        consistent_read: req_val.record_field("consistent-read")?.as_bool()?,
                    })
                })() {
                    Ok(r) => r,
                    Err(e) => return InvokeResult::InvalidArgs(e),
                };
                let min_fuel = db.estimate_rcu_fuel(1, req.consistent_read);
                if self.host.debit_fuel(worker_id, min_fuel).is_err() {
                    return InvokeResult::OutOfFuel;
                }
                match self.rt.block_on(db.query_page(&req)) {
                    Ok((res, total_fuel)) => {
                        let extra = total_fuel.saturating_sub(min_fuel);
                        if extra > 0 && self.host.debit_fuel(worker_id, extra).is_err() {
                            return InvokeResult::OutOfFuel;
                        }
                        InvokeResult::ok_one(SolidValue::ok(SolidValue::Record(vec![
                            (
                                "items".into(),
                                SolidValue::List(
                                    res.items.iter().map(Self::encode_item).collect(),
                                ),
                            ),
                            ("scanned-bytes".into(), SolidValue::U64(res.scanned_bytes)),
                            (
                                "next-sk".into(),
                                match res.next_sk {
                                    Some(s) => SolidValue::some(SolidValue::String(s)),
                                    None => SolidValue::none(),
                                },
                            ),
                        ])))
                    }
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e.to_string())),
                }
            }
            "scan" => {
                let (Some(table), Some(limit_val)) = (
                    args.first().and_then(|v| v.as_str().ok()),
                    args.get(1),
                ) else {
                    return InvokeResult::InvalidArgs("scan(table, limit)".into());
                };
                let limit = match Self::parse_opt_u32(limit_val) {
                    Ok(l) => l,
                    Err(e) => return InvokeResult::InvalidArgs(e),
                };
                let min_fuel = db.estimate_rcu_fuel(1, false);
                if self.host.debit_fuel(worker_id, min_fuel).is_err() {
                    return InvokeResult::OutOfFuel;
                }
                match self.rt.block_on(db.scan(table, limit)) {
                    Ok((res, total_fuel)) => {
                        let extra = total_fuel.saturating_sub(min_fuel);
                        if extra > 0 && self.host.debit_fuel(worker_id, extra).is_err() {
                            return InvokeResult::OutOfFuel;
                        }
                        InvokeResult::ok_one(SolidValue::ok(Self::encode_query_result(
                            &res.items,
                            res.scanned_bytes,
                        )))
                    }
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e.to_string())),
                }
            }
            "transact-write" => {
                let Some(ops_list) = args.first().and_then(|v| v.as_list().ok()) else {
                    return InvokeResult::InvalidArgs("transact-write(ops)".into());
                };
                let mut ops = Vec::with_capacity(ops_list.len());
                for item in ops_list {
                    let parsed = (|| -> Result<TransactItem, String> {
                        let table = item.record_field("table")?.as_str()?.to_string();
                        let (case, payload) = item.record_field("op")?.as_variant()?;
                        let op = match case {
                            "put" => {
                                let p = payload.ok_or("put variant requires item payload")?;
                                WriteOp::Put(Self::parse_item(p)?)
                            }
                            "delete" => {
                                let p = payload.ok_or("delete variant requires key-value payload")?;
                                WriteOp::Delete(Self::parse_key_value(p)?)
                            }
                            other => return Err(format!("unknown write-op variant '{other}'")),
                        };
                        Ok(TransactItem { table, op })
                    })();
                    match parsed {
                        Ok(ti) => ops.push(ti),
                        Err(e) => return InvokeResult::InvalidArgs(e),
                    }
                }
                let upfront = db.estimate_transact_wcu_fuel(&ops);
                if self.host.debit_fuel(worker_id, upfront).is_err() {
                    return InvokeResult::OutOfFuel;
                }
                match self.rt.block_on(db.transact_write(&ops)) {
                    Ok(total_fuel) => {
                        let extra = total_fuel.saturating_sub(upfront);
                        if extra > 0 && self.host.debit_fuel(worker_id, extra).is_err() {
                            return InvokeResult::OutOfFuel;
                        }
                        InvokeResult::ok_one(SolidValue::ok_unit())
                    }
                    Err(e) => InvokeResult::ok_one(SolidValue::err_str(e.to_string())),
                }
            }
            "usage" => {
                let fuel = db.estimate_rcu_fuel(1, true);
                if self.host.debit_fuel(worker_id, fuel).is_err() {
                    return InvokeResult::OutOfFuel;
                }
                let u = self.rt.block_on(db.usage());
                InvokeResult::ok_one(SolidValue::Record(vec![
                    ("rcu-consumed".into(), SolidValue::F64(u.rcu_consumed)),
                    ("wcu-consumed".into(), SolidValue::F64(u.wcu_consumed)),
                    ("storage-bytes".into(), SolidValue::U64(u.storage_bytes)),
                ]))
            }
            other => InvokeResult::UnknownFunc(format!("{interface}#{other}")),
        }
    }

    fn on_worker_drop(&self, worker_id: u64) {
        self.workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .remove(&worker_id);
    }

    fn run_cli(&self, _args: &[String]) -> Result<String, String> {
        let active = self
            .workers
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .len();
        Ok(format!(
            "solid-db native plugin (base_tenant='{}', active_isolated_workers={active})\n",
            self.base_policy.tenant_prefix
        ))
    }
}

#[cfg(feature = "native-plugin")]
export_solid_native_plugin!(SolidDbNativePlugin);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn solid_018_native_db_plugin_isolates_tables_and_rows_per_worker_id() {
        extern "C" fn noop_debit(_ctx: *mut std::ffi::c_void, _wid: u64, _amt: u64) -> i32 {
            solid_native_abi::SOLID_OK
        }
        extern "C" fn noop_log(_ctx: *mut std::ffi::c_void, _lvl: u8, _p: *const u8, _n: usize) {}
        extern "C" fn noop_asset(
            _ctx: *mut std::ffi::c_void,
            _p: *const u8,
            _n: usize,
            _out: *mut solid_native_abi::SolidOwnedBuf,
            _sha: *mut u8,
        ) -> i32 {
            -1
        }
        let bridge = HostBridge::from_raw(solid_native_abi::SolidHostApiV1 {
            abi_version: SOLID_NATIVE_ABI_VERSION,
            host_ctx: std::ptr::null_mut(),
            debit_fuel: noop_debit,
            log: noop_log,
            get_registered_asset: noop_asset,
        });
        let plugin = SolidDbNativePlugin::init(
            bridge,
            r#"{"tenant_prefix":"shared","allow_scan":false}"#,
        )
        .unwrap();

        let item = SolidValue::Record(vec![
            ("pk".into(), SolidValue::String("secret-key".into())),
            ("sk".into(), SolidValue::none()),
            (
                "attributes-json".into(),
                SolidValue::String(r#"{"owner":"worker-1"}"#.into()),
            ),
        ]);
        let put_res = plugin.invoke(
            1,
            DB_INTERFACE_ID,
            "put-item",
            vec![SolidValue::String("secrets".into()), item],
        );
        assert!(matches!(put_res, InvokeResult::Ok(ref v) if matches!(v.first(), Some(SolidValue::Result(Ok(_))))));

        let key = SolidValue::Record(vec![
            ("pk".into(), SolidValue::String("secret-key".into())),
            ("sk".into(), SolidValue::none()),
        ]);

        // Worker 1 can read its own item.
        let w1_get = plugin.invoke(
            1,
            DB_INTERFACE_ID,
            "get-item",
            vec![
                SolidValue::String("secrets".into()),
                key.clone(),
                SolidValue::Bool(true),
            ],
        );
        match w1_get {
            InvokeResult::Ok(vals) => match &vals[0] {
                SolidValue::Result(Ok(Some(opt))) => {
                    let found = opt.as_option().unwrap().expect("worker 1 should see its item");
                    assert_eq!(
                        found.record_field("attributes-json").unwrap().as_str().unwrap(),
                        r#"{"owner":"worker-1"}"#
                    );
                }
                other => panic!("unexpected worker 1 get-item: {other:?}"),
            },
            other => panic!("unexpected worker 1 invoke result: {other:?}"),
        }

        // Worker 2 MUST NOT see Worker 1's item (isolated per-worker tenant table)!
        let w2_get = plugin.invoke(
            2,
            DB_INTERFACE_ID,
            "get-item",
            vec![
                SolidValue::String("secrets".into()),
                key.clone(),
                SolidValue::Bool(true),
            ],
        );
        match w2_get {
            InvokeResult::Ok(vals) => match &vals[0] {
                SolidValue::Result(Ok(Some(opt))) => {
                    assert!(
                        opt.as_option().unwrap().is_none(),
                        "worker 2 must NOT read worker 1's rows (SOLID-018)"
                    );
                }
                other => panic!("unexpected worker 2 get-item: {other:?}"),
            },
            other => panic!("unexpected worker 2 invoke result: {other:?}"),
        }

        // Worker 2 deleting key must NOT delete Worker 1's item!
        let _ = plugin.invoke(
            2,
            DB_INTERFACE_ID,
            "delete-item",
            vec![SolidValue::String("secrets".into()), key.clone()],
        );
        let w1_after = plugin.invoke(
            1,
            DB_INTERFACE_ID,
            "get-item",
            vec![
                SolidValue::String("secrets".into()),
                key,
                SolidValue::Bool(true),
            ],
        );
        match w1_after {
            InvokeResult::Ok(vals) => match &vals[0] {
                SolidValue::Result(Ok(Some(opt))) => {
                    assert!(
                        opt.as_option().unwrap().is_some(),
                        "worker 2 delete must NOT affect worker 1's rows"
                    );
                }
                other => panic!("unexpected worker 1 post-delete get-item: {other:?}"),
            },
            other => panic!("unexpected worker 1 invoke result: {other:?}"),
        }

        plugin.on_worker_drop(1);
        plugin.on_worker_drop(2);
    }
}
