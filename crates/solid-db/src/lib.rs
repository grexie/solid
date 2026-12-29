//! Pluggable guarded DynamoDB-style virtual database layer (`solid:db/store@0.1.0`)
//! for Solid, with a built-in SQLite provider (`SqliteDbProvider`) and enforced
//! RCU/WCU metering, item/batch/storage quotas, table scoping, and `allow_scan: false`.

pub mod native_plugin;
pub mod provider;
pub mod sqlite;

pub use provider::{
    DbError, DbExtension, DbPolicy, DbProvider, DbResult, DbUsage, DbUsageDelta, GuardedDb, Item,
    KeyValue, QueryPageRequest, QueryPageResult, QueryRequest, QueryResult, TransactItem,
    WorkerDbState, WriteOp,
};
pub use sqlite::SqliteDbProvider;
