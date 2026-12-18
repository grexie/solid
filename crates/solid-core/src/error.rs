use thiserror::Error;

/// Top-level error type for `solid-core`.
#[derive(Debug, Error)]
pub enum SolidError {
    #[error("engine configuration error: {0}")]
    EngineConfig(String),

    #[error("component compilation error: {0}")]
    Compile(String),

    #[error("chain mode validation error: {0}")]
    ChainValidation(String),

    #[error("privilege escalation denied: {0}")]
    PrivilegeEscalation(String),

    #[error("module not found: {0}")]
    ModuleNotFound(String),

    #[error("worker not found: {0}")]
    WorkerNotFound(u64),

    #[error("filesystem error: {0}")]
    Filesystem(#[from] crate::vfs::FsError),

    #[error("network error: {0}")]
    Network(String),

    #[error("runtime error: {0}")]
    Runtime(#[from] anyhow::Error),
}

pub type SolidResult<T> = Result<T, SolidError>;
