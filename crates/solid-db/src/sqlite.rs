//! Default SQLite-backed `DbProvider` implementation (`SqliteDbProvider`).
//!
//! Works locally for CLI apps, tests, `solid pkg`, and isolated per-tenant SQLite files,
//! exposing the exact same DynamoDB-style `DbProvider` contract as cloud DynamoDB buckets.

use crate::provider::{
    DbError, DbProvider, DbResult, Item, KeyValue, QueryRequest, QueryResult, WriteOp,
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
            let guard = conn.lock().unwrap();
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
            let guard = conn.lock().unwrap();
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
            let guard = conn.lock().unwrap();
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
        let conn = self.conn.clone();
        let table = scoped_table.to_string();
        let pk = key.pk.clone();
        let sk = sk_or_empty(&key.sk).to_string();
        let patch_str = patch_json.to_string();

        tokio::task::spawn_blocking(move || {
            let mut guard = conn.lock().unwrap();
            let tx = guard
                .transaction()
                .map_err(|e| DbError::Backend(e.to_string()))?;

            let existing: Option<String> = tx
                .query_row(
                    "SELECT attrs_json FROM solid_kv_items WHERE scoped_table = ?1 AND pk = ?2 AND sk = ?3",
                    params![&table, &pk, &sk],
                    |r| r.get(0),
                )
                .optional()
                .map_err(|e| DbError::Backend(e.to_string()))?;

            let mut base_map = match existing {
                Some(raw) => serde_json::from_str::<serde_json::Map<String, serde_json::Value>>(&raw)
                    .unwrap_or_default(),
                None => serde_json::Map::new(),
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
            let size = item.byte_size() as i64;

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
        let conn = self.conn.clone();
        let table = scoped_table.to_string();
        let pk = req.pk.clone();
        let sk_prefix = req.sk_prefix.clone();
        let limit = req.limit.unwrap_or(100).min(1000) as i64;

        tokio::task::spawn_blocking(move || {
            let guard = conn.lock().unwrap();
            let mut items = Vec::new();
            let mut scanned_bytes = 0u64;

            if let Some(prefix) = sk_prefix {
                let pattern = format!("{prefix}%");
                let mut stmt = guard
                    .prepare(
                        "SELECT pk, sk, attrs_json, size_bytes FROM solid_kv_items
                         WHERE scoped_table = ?1 AND pk = ?2 AND sk LIKE ?3
                         ORDER BY sk ASC LIMIT ?4",
                    )
                    .map_err(|e| DbError::Backend(e.to_string()))?;
                let rows = stmt
                    .query_map(params![table, pk, pattern, limit], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, i64>(3)?,
                        ))
                    })
                    .map_err(|e| DbError::Backend(e.to_string()))?;
                for row in rows {
                    let (pk, sk, attributes_json, sz) =
                        row.map_err(|e| DbError::Backend(e.to_string()))?;
                    scanned_bytes += sz.max(0) as u64;
                    items.push(Item {
                        pk,
                        sk: empty_to_none(sk),
                        attributes_json,
                    });
                }
            } else {
                let mut stmt = guard
                    .prepare(
                        "SELECT pk, sk, attrs_json, size_bytes FROM solid_kv_items
                         WHERE scoped_table = ?1 AND pk = ?2
                         ORDER BY sk ASC LIMIT ?3",
                    )
                    .map_err(|e| DbError::Backend(e.to_string()))?;
                let rows = stmt
                    .query_map(params![table, pk, limit], |r| {
                        Ok((
                            r.get::<_, String>(0)?,
                            r.get::<_, String>(1)?,
                            r.get::<_, String>(2)?,
                            r.get::<_, i64>(3)?,
                        ))
                    })
                    .map_err(|e| DbError::Backend(e.to_string()))?;
                for row in rows {
                    let (pk, sk, attributes_json, sz) =
                        row.map_err(|e| DbError::Backend(e.to_string()))?;
                    scanned_bytes += sz.max(0) as u64;
                    items.push(Item {
                        pk,
                        sk: empty_to_none(sk),
                        attributes_json,
                    });
                }
            }

            Ok(QueryResult {
                items,
                scanned_bytes,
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
            let guard = conn.lock().unwrap();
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
                scanned_bytes += sz.max(0) as u64;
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
            let mut guard = conn.lock().unwrap();
            let tx = guard
                .transaction()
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
        let pattern = format!("{table_prefix}%");

        tokio::task::spawn_blocking(move || {
            let guard = conn.lock().unwrap();
            let total: i64 = guard
                .query_row(
                    "SELECT COALESCE(SUM(size_bytes), 0) FROM solid_kv_items WHERE scoped_table LIKE ?1",
                    params![pattern],
                    |r| r.get(0),
                )
                .map_err(|e| DbError::Backend(e.to_string()))?;
            Ok(total.max(0) as u64)
        })
        .await
        .map_err(|e| DbError::Backend(e.to_string()))?
    }
}
