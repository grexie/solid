//! Default SQLite-backed `DbProvider` implementation (`SqliteDbProvider`).
//!
//! Works locally for CLI apps, tests, `solid pkg`, and isolated per-tenant SQLite files,
//! exposing the exact same DynamoDB-style `DbProvider` contract as cloud DynamoDB buckets.

use crate::provider::{
    DbError, DbProvider, DbResult, Item, KeyValue, QueryPageRequest, QueryPageResult, QueryRequest,
    QueryResult, WriteOp,
};
use async_trait::async_trait;
use rusqlite::{params, Connection, OptionalExtension};
use std::path::Path;
use std::sync::{Arc, Mutex};

const SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS solid_kv_items (
    scoped_table TEXT NOT NULL,
    pk           TEXT NOT NULL,
    sk           TEXT NOT NULL,
    attrs_json   TEXT NOT NULL,
    size_bytes   INTEGER NOT NULL,
    PRIMARY KEY (scoped_table, pk, sk)
);
CREATE INDEX IF NOT EXISTS idx_solid_kv_table_pk
    ON solid_kv_items (scoped_table, pk, sk);
"#;

/// SQLite-backed DynamoDB-style `DbProvider`.
#[derive(Clone)]
pub struct SqliteDbProvider {
    conn: Arc<Mutex<Connection>>,
}

impl SqliteDbProvider {
    /// Opens (or creates) a persistent SQLite database file at `path` in WAL mode.
    pub fn open(path: impl AsRef<Path>) -> DbResult<Self> {
        let conn = Connection::open(path.as_ref())
            .map_err(|e| DbError::Backend(format!("sqlite open failed: {e}")))?;
        Self::init(conn)
    }

    /// Creates an ephemeral in-memory SQLite database (ideal for tests and sandboxed workers).
    pub fn in_memory() -> DbResult<Self> {
        let conn = Connection::open_in_memory()
            .map_err(|e| DbError::Backend(format!("sqlite in-memory open failed: {e}")))?;
        Self::init(conn)
    }

    fn init(conn: Connection) -> DbResult<Self> {
        conn.pragma_update(None, "journal_mode", "WAL")
            .map_err(|e| DbError::Backend(e.to_string()))?;
        conn.execute_batch(SCHEMA_SQL)
            .map_err(|e| DbError::Backend(format!("sqlite schema init failed: {e}")))?;
        Ok(Self {
            conn: Arc::new(Mutex::new(conn)),
        })
    }
}

/// Maximum total item bytes returned by a single `query_page` or `scan` call (1 MiB, DynamoDB cap).
pub const MAX_PAGE_BYTES: u64 = 1024 * 1024;

/// Computes the exclusive lexicographical upper bound for an exact UTF-8 prefix range
/// (`scoped_table >= prefix AND scoped_table < upper`), avoiding SQL `LIKE` wildcard injection.
fn prefix_upper_bound(prefix: &str) -> Option<String> {
    let mut chars: Vec<char> = prefix.chars().collect();
    while let Some(c) = chars.pop() {
        let next_code = if c as u32 == 0xD7FF {
            0xE000
        } else {
            (c as u32).saturating_add(1)
        };
        if let Some(next) = char::from_u32(next_code) {
            chars.push(next);
            return Some(chars.into_iter().collect());
        }
    }
    None
}

fn sk_or_empty(sk: &Option<String>) -> &str {
    sk.as_deref().unwrap_or("")
}

fn empty_to_none(sk: String) -> Option<String> {
    if sk.is_empty() {
        None
    } else {
        Some(sk)
    }
}

#[async_trait]
impl DbProvider for SqliteDbProvider {
    async fn get_item(
        &self,
        scoped_table: &str,
        key: &KeyValue,
        _consistent_read: bool,
    ) -> DbResult<Option<Item>> {
        let conn = self.conn.clone();
        let table = scoped_table.to_string();
        let pk = key.pk.clone();
        let sk = sk_or_empty(&key.sk).to_string();

        tokio::task::spawn_blocking(move || {
            let guard = conn.lock().unwrap_or_else(|e| e.into_inner());
            let row: Option<(String, String, String)> = guard
                .query_row(
                    "SELECT pk, sk, attrs_json FROM solid_kv_items WHERE scoped_table = ?1 AND pk = ?2 AND sk = ?3",
                    params![table, pk, sk],
                    |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
                )
                .optional()
                .map_err(|e| DbError::Backend(e.to_string()))?;

            Ok(row.map(|(pk, sk, attributes_json)| Item {
                pk,
                sk: empty_to_none(sk),
                attributes_json,
            }))
        })
        .await
        .map_err(|e| DbError::Backend(e.to_string()))?
    }

    async fn put_item(&self, scoped_table: &str, item: &Item) -> DbResult<()> {
        let conn = self.conn.clone();
        let table = scoped_table.to_string();
        let item = item.clone();
        let size = item.byte_size() as i64;

        tokio::task::spawn_blocking(move || {
            let guard = conn.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .execute(
                    "INSERT INTO solid_kv_items (scoped_table, pk, sk, attrs_json, size_bytes)
                     VALUES (?1, ?2, ?3, ?4, ?5)
                     ON CONFLICT(scoped_table, pk, sk) DO UPDATE SET
                       attrs_json = excluded.attrs_json,
                       size_bytes = excluded.size_bytes",
                    params![
                        table,
                        item.pk,
                        sk_or_empty(&item.sk),
                        item.attributes_json,
                        size
                    ],
                )
                .map_err(|e| DbError::Backend(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| DbError::Backend(e.to_string()))?
    }

    async fn delete_item(&self, scoped_table: &str, key: &KeyValue) -> DbResult<()> {
        let conn = self.conn.clone();
        let table = scoped_table.to_string();
        let pk = key.pk.clone();
        let sk = sk_or_empty(&key.sk).to_string();

        tokio::task::spawn_blocking(move || {
            let guard = conn.lock().unwrap_or_else(|e| e.into_inner());
            guard
                .execute(
                    "DELETE FROM solid_kv_items WHERE scoped_table = ?1 AND pk = ?2 AND sk = ?3",
                    params![table, pk, sk],
                )
                .map_err(|e| DbError::Backend(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| DbError::Backend(e.to_string()))?
    }

    async fn update_item(
        &self,
        scoped_table: &str,
        key: &KeyValue,
        patch_json: &str,
    ) -> DbResult<Item> {
        self.update_item_checked(scoped_table, key, patch_json, usize::MAX, "", u64::MAX)
            .await
    }

    async fn update_item_checked(
        &self,
        scoped_table: &str,
        key: &KeyValue,
        patch_json: &str,
        max_item_bytes: usize,
        table_prefix: &str,
        max_storage_bytes: u64,
    ) -> DbResult<Item> {
        let conn = self.conn.clone();
        let table = scoped_table.to_string();
        let pk = key.pk.clone();
        let sk = sk_or_empty(&key.sk).to_string();
        let patch_str = patch_json.to_string();
        let prefix = table_prefix.to_string();
        let upper = if prefix.is_empty() {
            None
        } else {
            prefix_upper_bound(&prefix)
        };

        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().unwrap_or_else(|e| e.into_inner());
            let tx = guard
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| DbError::Backend(e.to_string()))?;

            let existing: Option<(String, i64)> = tx
                .query_row(
                    "SELECT attrs_json, size_bytes FROM solid_kv_items WHERE scoped_table = ?1 AND pk = ?2 AND sk = ?3",
                    params![&table, &pk, &sk],
                    |r| Ok((r.get(0)?, r.get(1)?)),
                )
                .optional()
                .map_err(|e| DbError::Backend(e.to_string()))?;

            let (old_size, mut base_map) = match existing {
                Some((raw, sz)) => (
                    sz.max(0) as u64,
                    serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&raw)
                        .unwrap_or_default(),
                ),
                None => (0u64, serde_json::Map::new()),
            };
            let patch_map =
                serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&patch_str)
                    .map_err(|e| DbError::InvalidJson(e.to_string()))?;
            for (k, v) in patch_map {
                if v.is_null() {
                    base_map.remove(&k);
                } else {
                    base_map.insert(k, v);
                }
            }

            let merged_json = serde_json::to_string(&serde_json::Value::Object(base_map))
                .map_err(|e| DbError::Backend(e.to_string()))?;
            let item = Item {
                pk: pk.clone(),
                sk: empty_to_none(sk.clone()),
                attributes_json: merged_json.clone(),
            };
            let new_size_usize = item.byte_size();
            if new_size_usize > max_item_bytes {
                return Err(DbError::ItemTooLarge {
                    size: new_size_usize,
                    limit: max_item_bytes,
                });
            }
            let new_size = new_size_usize as u64;
            let storage_delta = new_size.saturating_sub(old_size);
            if storage_delta > 0 && max_storage_bytes < u64::MAX {
                let current_total: i64 = if prefix.is_empty() {
                    tx.query_row(
                        "SELECT COALESCE(SUM(size_bytes), 0) FROM solid_kv_items",
                        [],
                        |r| r.get(0),
                    )
                    .map_err(|e| DbError::Backend(e.to_string()))?
                } else if let Some(hi) = upper {
                    tx.query_row(
                        "SELECT COALESCE(SUM(size_bytes), 0) FROM solid_kv_items
                         WHERE scoped_table >= ?1 AND scoped_table < ?2",
                        params![&prefix, &hi],
                        |r| r.get(0),
                    )
                    .map_err(|e| DbError::Backend(e.to_string()))?
                } else {
                    tx.query_row(
                        "SELECT COALESCE(SUM(size_bytes), 0) FROM solid_kv_items
                         WHERE substr(scoped_table, 1, length(?1)) = ?1",
                        params![&prefix],
                        |r| r.get(0),
                    )
                    .map_err(|e| DbError::Backend(e.to_string()))?
                };
                let current = current_total.max(0) as u64;
                if current.saturating_add(storage_delta) > max_storage_bytes {
                    return Err(DbError::StorageQuotaExceeded {
                        current,
                        delta: storage_delta,
                        limit: max_storage_bytes,
                    });
                }
            }

            let size = new_size as i64;
            tx.execute(
                "INSERT INTO solid_kv_items (scoped_table, pk, sk, attrs_json, size_bytes)
                 VALUES (?1, ?2, ?3, ?4, ?5)
                 ON CONFLICT(scoped_table, pk, sk) DO UPDATE SET
                   attrs_json = excluded.attrs_json,
                   size_bytes = excluded.size_bytes",
                params![&table, &pk, &sk, &merged_json, size],
            )
            .map_err(|e| DbError::Backend(e.to_string()))?;

            tx.commit().map_err(|e| DbError::Backend(e.to_string()))?;
            Ok(item)
        })
        .await
        .map_err(|e| DbError::Backend(e.to_string()))?
    }

    async fn query(&self, scoped_table: &str, req: &QueryRequest) -> DbResult<QueryResult> {
        let page = self
            .query_page(
                scoped_table,
                &QueryPageRequest {
                    table: req.table.clone(),
                    pk: req.pk.clone(),
                    sk_prefix: req.sk_prefix.clone(),
                    after_sk: None,
                    limit: req.limit,
                    consistent_read: req.consistent_read,
                },
            )
            .await?;
        Ok(QueryResult {
            items: page.items,
            scanned_bytes: page.scanned_bytes,
        })
    }

    async fn query_page(
        &self,
        scoped_table: &str,
        req: &QueryPageRequest,
    ) -> DbResult<QueryPageResult> {
        let conn = self.conn.clone();
        let table = scoped_table.to_string();
        let pk = req.pk.clone();
        let sk_prefix = req.sk_prefix.clone().filter(|s| !s.is_empty());
        // Preserve `Some("")` cursor so pagination past an item with `sk == None` (stored as "")
        // continues cleanly via `sk > ''` without truncating results!
        let after_sk = req.after_sk.clone();
        let limit = req.limit.unwrap_or(100).clamp(1, 1000) as usize;
        let fetch_limit = (limit + 1) as i64;

        tokio::task::spawn_blocking(move || {
            let guard = conn.lock().unwrap_or_else(|e| e.into_inner());
            let mut items = Vec::new();
            let mut scanned_bytes = 0u64;
            let mut has_more = false;

            let mut consume_row = |row: rusqlite::Result<(String, String, String, i64)>| -> DbResult<bool> {
                let (r_pk, r_sk, r_attrs, sz) =
                    row.map_err(|e| DbError::Backend(e.to_string()))?;
                if items.len() >= limit {
                    has_more = true;
                    return Ok(false);
                }
                let row_bytes = sz.max(0) as u64;
                if !items.is_empty() && scanned_bytes.saturating_add(row_bytes) > MAX_PAGE_BYTES {
                    has_more = true;
                    return Ok(false);
                }
                scanned_bytes = scanned_bytes.saturating_add(row_bytes);
                items.push(Item {
                    pk: r_pk,
                    sk: empty_to_none(r_sk),
                    attributes_json: r_attrs,
                });
                Ok(true)
            };

            match (sk_prefix, after_sk) {
                (Some(prefix), Some(after)) => {
                    if let Some(upper) = prefix_upper_bound(&prefix) {
                        let mut stmt = guard
                            .prepare(
                                "SELECT pk, sk, attrs_json, size_bytes FROM solid_kv_items
                                 WHERE scoped_table = ?1 AND pk = ?2
                                   AND sk >= ?3 AND sk < ?4
                                   AND sk > ?5
                                 ORDER BY sk ASC LIMIT ?6",
                            )
                            .map_err(|e| DbError::Backend(e.to_string()))?;
                        let mapped = stmt
                            .query_map(params![table, pk, prefix, upper, after, fetch_limit], |r| {
                                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                            })
                            .map_err(|e| DbError::Backend(e.to_string()))?;
                        for row in mapped {
                            if !consume_row(row)? {
                                break;
                            }
                        }
                    } else {
                        let mut stmt = guard
                            .prepare(
                                "SELECT pk, sk, attrs_json, size_bytes FROM solid_kv_items
                                 WHERE scoped_table = ?1 AND pk = ?2
                                   AND sk >= ?3
                                   AND sk > ?4
                                 ORDER BY sk ASC LIMIT ?5",
                            )
                            .map_err(|e| DbError::Backend(e.to_string()))?;
                        let mapped = stmt
                            .query_map(params![table, pk, prefix, after, fetch_limit], |r| {
                                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                            })
                            .map_err(|e| DbError::Backend(e.to_string()))?;
                        for row in mapped {
                            if !consume_row(row)? {
                                break;
                            }
                        }
                    }
                }
                (Some(prefix), None) => {
                    if let Some(upper) = prefix_upper_bound(&prefix) {
                        let mut stmt = guard
                            .prepare(
                                "SELECT pk, sk, attrs_json, size_bytes FROM solid_kv_items
                                 WHERE scoped_table = ?1 AND pk = ?2
                                   AND sk >= ?3 AND sk < ?4
                                 ORDER BY sk ASC LIMIT ?5",
                            )
                            .map_err(|e| DbError::Backend(e.to_string()))?;
                        let mapped = stmt
                            .query_map(params![table, pk, prefix, upper, fetch_limit], |r| {
                                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                            })
                            .map_err(|e| DbError::Backend(e.to_string()))?;
                        for row in mapped {
                            if !consume_row(row)? {
                                break;
                            }
                        }
                    } else {
                        let mut stmt = guard
                            .prepare(
                                "SELECT pk, sk, attrs_json, size_bytes FROM solid_kv_items
                                 WHERE scoped_table = ?1 AND pk = ?2
                                   AND sk >= ?3
                                 ORDER BY sk ASC LIMIT ?4",
                            )
                            .map_err(|e| DbError::Backend(e.to_string()))?;
                        let mapped = stmt
                            .query_map(params![table, pk, prefix, fetch_limit], |r| {
                                Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                            })
                            .map_err(|e| DbError::Backend(e.to_string()))?;
                        for row in mapped {
                            if !consume_row(row)? {
                                break;
                            }
                        }
                    }
                }
                (None, Some(after)) => {
                    let mut stmt = guard
                        .prepare(
                            "SELECT pk, sk, attrs_json, size_bytes FROM solid_kv_items
                             WHERE scoped_table = ?1 AND pk = ?2 AND sk > ?3
                             ORDER BY sk ASC LIMIT ?4",
                        )
                        .map_err(|e| DbError::Backend(e.to_string()))?;
                    let mapped = stmt
                        .query_map(params![table, pk, after, fetch_limit], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                        })
                        .map_err(|e| DbError::Backend(e.to_string()))?;
                    for row in mapped {
                        if !consume_row(row)? {
                            break;
                        }
                    }
                }
                (None, None) => {
                    let mut stmt = guard
                        .prepare(
                            "SELECT pk, sk, attrs_json, size_bytes FROM solid_kv_items
                             WHERE scoped_table = ?1 AND pk = ?2
                             ORDER BY sk ASC LIMIT ?3",
                        )
                        .map_err(|e| DbError::Backend(e.to_string()))?;
                    let mapped = stmt
                        .query_map(params![table, pk, fetch_limit], |r| {
                            Ok((r.get(0)?, r.get(1)?, r.get(2)?, r.get(3)?))
                        })
                        .map_err(|e| DbError::Backend(e.to_string()))?;
                    for row in mapped {
                        if !consume_row(row)? {
                            break;
                        }
                    }
                }
            };

            let next_sk = if has_more {
                items.last().map(|it| it.sk.clone().unwrap_or_default())
            } else {
                None
            };

            Ok(QueryPageResult {
                items,
                scanned_bytes,
                next_sk,
            })
        })
        .await
        .map_err(|e| DbError::Backend(e.to_string()))?
    }

    async fn scan(&self, scoped_table: &str, limit: Option<u32>) -> DbResult<QueryResult> {
        let conn = self.conn.clone();
        let table = scoped_table.to_string();
        let limit = limit.unwrap_or(100).min(1000) as i64;

        tokio::task::spawn_blocking(move || {
            let guard = conn.lock().unwrap_or_else(|e| e.into_inner());
            let mut stmt = guard
                .prepare(
                    "SELECT pk, sk, attrs_json, size_bytes FROM solid_kv_items
                     WHERE scoped_table = ?1
                     ORDER BY pk ASC, sk ASC LIMIT ?2",
                )
                .map_err(|e| DbError::Backend(e.to_string()))?;
            let rows = stmt
                .query_map(params![table, limit], |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, String>(2)?,
                        r.get::<_, i64>(3)?,
                    ))
                })
                .map_err(|e| DbError::Backend(e.to_string()))?;
            let mut items = Vec::new();
            let mut scanned_bytes = 0u64;
            for row in rows {
                let (pk, sk, attributes_json, sz) =
                    row.map_err(|e| DbError::Backend(e.to_string()))?;
                let row_bytes = sz.max(0) as u64;
                if !items.is_empty() && scanned_bytes.saturating_add(row_bytes) > MAX_PAGE_BYTES {
                    break;
                }
                scanned_bytes = scanned_bytes.saturating_add(row_bytes);
                items.push(Item {
                    pk,
                    sk: empty_to_none(sk),
                    attributes_json,
                });
            }
            Ok(QueryResult {
                items,
                scanned_bytes,
            })
        })
        .await
        .map_err(|e| DbError::Backend(e.to_string()))?
    }

    async fn transact_write(&self, scoped_ops: &[(String, WriteOp)]) -> DbResult<()> {
        let conn = self.conn.clone();
        let ops = scoped_ops.to_vec();

        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().unwrap_or_else(|e| e.into_inner());
            let tx = guard
                .transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)
                .map_err(|e| DbError::Backend(e.to_string()))?;
            for (table, op) in ops {
                match op {
                    WriteOp::Put(item) => {
                        let size = item.byte_size() as i64;
                        tx.execute(
                            "INSERT INTO solid_kv_items (scoped_table, pk, sk, attrs_json, size_bytes)
                             VALUES (?1, ?2, ?3, ?4, ?5)
                             ON CONFLICT(scoped_table, pk, sk) DO UPDATE SET
                               attrs_json = excluded.attrs_json,
                               size_bytes = excluded.size_bytes",
                            params![
                                table,
                                item.pk,
                                sk_or_empty(&item.sk),
                                item.attributes_json,
                                size
                            ],
                        )
                        .map_err(|e| DbError::Backend(e.to_string()))?;
                    }
                    WriteOp::Delete(key) => {
                        tx.execute(
                            "DELETE FROM solid_kv_items WHERE scoped_table = ?1 AND pk = ?2 AND sk = ?3",
                            params![table, key.pk, sk_or_empty(&key.sk)],
                        )
                        .map_err(|e| DbError::Backend(e.to_string()))?;
                    }
                }
            }
            tx.commit().map_err(|e| DbError::Backend(e.to_string()))?;
            Ok(())
        })
        .await
        .map_err(|e| DbError::Backend(e.to_string()))?
    }

    async fn storage_bytes(&self, table_prefix: &str) -> DbResult<u64> {
        let conn = self.conn.clone();
        let prefix = table_prefix.to_string();
        let upper = prefix_upper_bound(&prefix);

        tokio::task::spawn_blocking(move || {
            let guard = conn.lock().unwrap_or_else(|e| e.into_inner());
            let total: i64 = if let Some(hi) = upper {
                guard
                    .query_row(
                        "SELECT COALESCE(SUM(size_bytes), 0) FROM solid_kv_items
                         WHERE scoped_table >= ?1 AND scoped_table < ?2",
                        params![prefix, hi],
                        |r| r.get(0),
                    )
                    .map_err(|e| DbError::Backend(e.to_string()))?
            } else {
                guard
                    .query_row(
                        "SELECT COALESCE(SUM(size_bytes), 0) FROM solid_kv_items
                         WHERE substr(scoped_table, 1, length(?1)) = ?1",
                        params![prefix],
                        |r| r.get(0),
                    )
                    .map_err(|e| DbError::Backend(e.to_string()))?
            };
            Ok(total.max(0) as u64)
        })
        .await
        .map_err(|e| DbError::Backend(e.to_string()))?
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn query_page_paginates_with_after_sk_and_prefix() {
        let db = SqliteDbProvider::in_memory().unwrap();
        for i in 1..=5 {
            db.put_item(
                "t::wc",
                &Item {
                    pk: "WC#topic1".into(),
                    sk: Some(format!("000{i}#msg")),
                    attributes_json: format!(r#"{{"i":{i}}}"#),
                },
            )
            .await
            .unwrap();
        }
        db.put_item(
            "t::wc",
            &Item {
                pk: "WC#topic1".into(),
                sk: Some("other#9".into()),
                attributes_json: r#"{"other":true}"#.into(),
            },
        )
        .await
        .unwrap();

        let p1 = db
            .query_page(
                "t::wc",
                &QueryPageRequest {
                    table: "wc".into(),
                    pk: "WC#topic1".into(),
                    sk_prefix: Some("000".into()),
                    after_sk: None,
                    limit: Some(2),
                    consistent_read: true,
                },
            )
            .await
            .unwrap();
        assert_eq!(p1.items.len(), 2);
        assert_eq!(p1.items[0].sk.as_deref(), Some("0001#msg"));
        assert_eq!(p1.items[1].sk.as_deref(), Some("0002#msg"));
        assert_eq!(p1.next_sk.as_deref(), Some("0002#msg"));

        let p2 = db
            .query_page(
                "t::wc",
                &QueryPageRequest {
                    table: "wc".into(),
                    pk: "WC#topic1".into(),
                    sk_prefix: Some("000".into()),
                    after_sk: p1.next_sk.clone(),
                    limit: Some(2),
                    consistent_read: true,
                },
            )
            .await
            .unwrap();
        assert_eq!(p2.items.len(), 2);
        assert_eq!(p2.items[0].sk.as_deref(), Some("0003#msg"));
        assert_eq!(p2.items[1].sk.as_deref(), Some("0004#msg"));
        assert_eq!(p2.next_sk.as_deref(), Some("0004#msg"));

        let p3 = db
            .query_page(
                "t::wc",
                &QueryPageRequest {
                    table: "wc".into(),
                    pk: "WC#topic1".into(),
                    sk_prefix: Some("000".into()),
                    after_sk: p2.next_sk.clone(),
                    limit: Some(2),
                    consistent_read: true,
                },
            )
            .await
            .unwrap();
        assert_eq!(p3.items.len(), 1);
        assert_eq!(p3.items[0].sk.as_deref(), Some("0005#msg"));
        assert_eq!(p3.next_sk, None);
    }

    #[tokio::test]
    async fn storage_bytes_ignores_like_wildcards_and_pagination_handles_empty_sk_and_1mib_cap() {
        let db = SqliteDbProvider::in_memory().unwrap();
        // Wildcard isolation: tenant "a_b" must NOT count tenant "axb"!
        db.put_item(
            "a_b::_::t",
            &Item {
                pk: "k1".into(),
                sk: None,
                attributes_json: r#"{"v":"1234"}"#.into(),
            },
        )
        .await
        .unwrap();
        db.put_item(
            "axb::_::t",
            &Item {
                pk: "k1".into(),
                sk: None,
                attributes_json: format!(r#"{{"v":"{}"}}"#, "z".repeat(2000)),
            },
        )
        .await
        .unwrap();
        let ab_bytes = db.storage_bytes("a_b::_::").await.unwrap();
        let axb_bytes = db.storage_bytes("axb::_::").await.unwrap();
        assert!(ab_bytes < 100);
        assert!(axb_bytes > 2000);

        // Pagination starting at sk == None continues to subsequent items with non-empty sk!
        db.put_item(
            "p::_::t",
            &Item {
                pk: "row".into(),
                sk: None,
                attributes_json: r#"{"i":0}"#.into(),
            },
        )
        .await
        .unwrap();
        db.put_item(
            "p::_::t",
            &Item {
                pk: "row".into(),
                sk: Some("a".into()),
                attributes_json: r#"{"i":1}"#.into(),
            },
        )
        .await
        .unwrap();
        let page1 = db
            .query_page(
                "p::_::t",
                &QueryPageRequest {
                    table: "t".into(),
                    pk: "row".into(),
                    sk_prefix: None,
                    after_sk: None,
                    limit: Some(1),
                    consistent_read: true,
                },
            )
            .await
            .unwrap();
        assert_eq!(page1.items.len(), 1);
        assert_eq!(page1.items[0].sk, None);
        assert_eq!(page1.next_sk.as_deref(), Some(""));

        let page2 = db
            .query_page(
                "p::_::t",
                &QueryPageRequest {
                    table: "t".into(),
                    pk: "row".into(),
                    sk_prefix: None,
                    after_sk: page1.next_sk.clone(),
                    limit: Some(1),
                    consistent_read: true,
                },
            )
            .await
            .unwrap();
        assert_eq!(page2.items.len(), 1);
        assert_eq!(page2.items[0].sk.as_deref(), Some("a"));
        assert_eq!(page2.next_sk, None);

        // 1 MiB page byte cap in query_page
        let big_payload = format!(r#"{{"d":"{}"}}"#, "x".repeat(380 * 1024));
        for i in 0..4 {
            db.put_item(
                "cap::_::t",
                &Item {
                    pk: "big".into(),
                    sk: Some(format!("k{i}")),
                    attributes_json: big_payload.clone(),
                },
            )
            .await
            .unwrap();
        }
        let capped = db
            .query_page(
                "cap::_::t",
                &QueryPageRequest {
                    table: "t".into(),
                    pk: "big".into(),
                    sk_prefix: None,
                    after_sk: None,
                    limit: Some(10),
                    consistent_read: true,
                },
            )
            .await
            .unwrap();
        assert!(capped.scanned_bytes <= MAX_PAGE_BYTES);
        assert_eq!(capped.items.len(), 2);
        assert!(capped.next_sk.is_some());
    }

    #[test]
    fn prefix_upper_bound_jumps_over_surrogate_gap() {
        let p = format!("a{}", '\u{D7FF}');
        let expected = format!("a{}", '\u{E000}');
        assert_eq!(prefix_upper_bound(&p), Some(expected));
        assert_eq!(prefix_upper_bound("\u{10FFFF}"), None);
    }
}
