pub mod deny;
pub mod embedded;
pub mod host;
pub mod mem;
pub mod wasi_adapter;

pub use deny::DenyFs;
pub use embedded::EmbeddedFs;
pub use host::HostDirFs;
pub use mem::MemFs;

use async_trait::async_trait;
use std::fmt;
use std::sync::Arc;
use std::time::SystemTime;
use thiserror::Error;

/// Opaque per-backend file handle identifier.
pub type VfsHandle = u64;

/// Errors returned by `VirtualFs` implementations.
#[derive(Debug, Clone, Error, PartialEq, Eq)]
pub enum FsError {
    #[error("not found: {0}")]
    NotFound(String),
    #[error("permission denied: {0}")]
    PermissionDenied(String),
    #[error("already exists: {0}")]
    AlreadyExists(String),
    #[error("is a directory: {0}")]
    IsDirectory(String),
    #[error("not a directory: {0}")]
    NotDirectory(String),
    #[error("directory not empty: {0}")]
    NotEmpty(String),
    #[error("read-only filesystem")]
    ReadOnly,
    #[error("invalid handle: {0}")]
    InvalidHandle(VfsHandle),
    #[error("invalid path: {0}")]
    InvalidPath(String),
    #[error("io error: {0}")]
    Io(String),
}

pub type FsResult<T> = Result<T, FsError>;

/// Flags used when opening a virtual file or directory.
#[derive(Debug, Clone, Copy, Default)]
pub struct OpenFlags {
    pub read: bool,
    pub write: bool,
    pub create: bool,
    pub truncate: bool,
    pub append: bool,
    pub directory: bool,
}

impl OpenFlags {
    pub fn read_only() -> Self {
        Self {
            read: true,
            ..Default::default()
        }
    }

    pub fn read_write_create() -> Self {
        Self {
            read: true,
            write: true,
            create: true,
            ..Default::default()
        }
    }
}

/// Virtual file type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum FileType {
    File,
    Directory,
}

/// Metadata for a virtual filesystem node.
#[derive(Debug, Clone)]
pub struct FileStat {
    pub file_type: FileType,
    pub size: u64,
    pub readonly: bool,
    pub modified: Option<SystemTime>,
    pub accessed: Option<SystemTime>,
}

/// Entry returned by `VirtualFs::readdir`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DirEntry {
    pub name: String,
    pub file_type: FileType,
}

/// Pluggable async-friendly virtual filesystem trait.
///
/// Paths passed to a `VirtualFs` implementation are normalized relative to that
/// backend's mount root (e.g., `""` or `"/"` for the mount root, `"sub/file.txt"`
/// for nested paths, without leading slash or `..` traversal).
#[async_trait]
pub trait VirtualFs: Send + Sync + 'static {
    async fn open(&self, path: &str, flags: OpenFlags) -> FsResult<VfsHandle>;
    async fn read(&self, handle: VfsHandle, offset: u64, len: usize) -> FsResult<Vec<u8>>;
    async fn write(&self, handle: VfsHandle, offset: u64, data: &[u8]) -> FsResult<usize>;
    async fn stat(&self, path: &str) -> FsResult<FileStat>;
    async fn readdir(&self, path: &str) -> FsResult<Vec<DirEntry>>;
    async fn create_dir(&self, path: &str) -> FsResult<()>;
    async fn remove(&self, path: &str) -> FsResult<()>;
    async fn close(&self, handle: VfsHandle) -> FsResult<()>;

    /// Truncates or extends an open writable file handle to `size` bytes.
    async fn set_size(&self, _handle: VfsHandle, _size: u64) -> FsResult<()> {
        Err(FsError::ReadOnly)
    }

    /// Appends `data` to the current EOF of an open writable file handle.
    async fn append(&self, handle: VfsHandle, data: &[u8]) -> FsResult<usize> {
        self.write(handle, u64::MAX, data).await
    }

    /// Returns `true` if this `VirtualFs` backend accesses the host OS filesystem.
    ///
    /// Used by `CapabilityCeiling` to prevent bypassing `allow_host_fs: false` via
    /// `FsPolicy::MountTable`.
    fn is_host_backed(&self) -> bool {
        false
    }
}

/// Single mount mapping a virtual path prefix to a `VirtualFs` backend.
#[derive(Clone)]
pub struct MountEntry {
    pub target: String,
    pub fs: Arc<dyn VirtualFs>,
    pub readonly: bool,
}

impl fmt::Debug for MountEntry {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("MountEntry")
            .field("target", &self.target)
            .field("readonly", &self.readonly)
            .finish()
    }
}

impl MountEntry {
    pub fn new(target: impl Into<String>, fs: Arc<dyn VirtualFs>, readonly: bool) -> Self {
        Self {
            target: normalize_mount_path(&target.into()),
            fs,
            readonly,
        }
    }
}

/// Per-worker filesystem access policy.
#[derive(Clone, Debug)]
pub enum FsPolicy {
    /// Native host OS `preopened_dir` passthrough (root supervisor / trusted CLI only).
    InheritHost {
        /// Host root path to preopen (defaults to current working directory or `/`).
        host_path: std::path::PathBuf,
        guest_path: String,
    },
    /// No filesystem access whatsoever.
    Deny,
    /// Virtual filesystem backed by a per-worker `MountTable`.
    MountTable(Vec<MountEntry>),
}

impl FsPolicy {
    /// Convenience constructor for inheriting the current working directory.
    pub fn inherit_cwd() -> std::io::Result<Self> {
        Ok(Self::InheritHost {
            host_path: std::env::current_dir()?,
            guest_path: ".".to_string(),
        })
    }

    pub fn inherit_host(host_path: impl Into<std::path::PathBuf>, guest_path: impl Into<String>) -> Self {
        Self::InheritHost {
            host_path: host_path.into(),
            guest_path: guest_path.into(),
        }
    }
}

/// Normalizes a virtual path to an absolute clean path starting with `/` (no `..` escape).
pub fn normalize_virtual_path(path: &str) -> FsResult<String> {
    let mut parts: Vec<&str> = Vec::new();
    for segment in path.split('/') {
        match segment {
            "" | "." => continue,
            ".." => {
                if parts.pop().is_none() {
                    return Err(FsError::PermissionDenied(format!(
                        "path escapes virtual root: {path}"
                    )));
                }
            }
            s => parts.push(s),
        }
    }
    if parts.is_empty() {
        Ok("/".to_string())
    } else {
        Ok(format!("/{}", parts.join("/")))
    }
}

/// Normalizes a mount prefix like `"public/"` -> `"/public"`, `"/"` -> `"/"`.
pub fn normalize_mount_path(path: &str) -> String {
    normalize_virtual_path(path).unwrap_or_else(|_| "/".to_string())
}

/// Joins a base directory path and a strictly relative child path cleanly.
///
/// Rejects leading `/` and any `..` segment that would escape above `base`.
pub fn join_virtual_path(base: &str, child: &str) -> FsResult<String> {
    if child.starts_with('/') {
        return Err(FsError::PermissionDenied(format!(
            "absolute path not allowed in relative *_at operation: {child}"
        )));
    }
    let norm_base = normalize_virtual_path(base)?;
    let mut rel_parts: Vec<&str> = Vec::new();
    for segment in child.split('/') {
        match segment {
            "" | "." => continue,
            ".." => {
                if rel_parts.pop().is_none() {
                    return Err(FsError::PermissionDenied(format!(
                        "relative path escapes base directory '{norm_base}': {child}"
                    )));
                }
            }
            s => rel_parts.push(s),
        }
    }
    if rel_parts.is_empty() {
        Ok(norm_base)
    } else if norm_base == "/" {
        Ok(format!("/{}", rel_parts.join("/")))
    } else {
        Ok(format!("{norm_base}/{}", rel_parts.join("/")))
    }
}

/// Maps virtual path prefixes (e.g. `/`, `/public`, `/data`, `/tmp`) to `Arc<dyn VirtualFs>`.
#[derive(Clone, Debug, Default)]
pub struct MountTable {
    entries: Vec<MountEntry>,
}

impl MountTable {
    pub fn new(mut entries: Vec<MountEntry>) -> Self {
        for e in &mut entries {
            e.target = normalize_mount_path(&e.target);
        }
        // Longest-prefix match first.
        entries.sort_by(|a, b| b.target.len().cmp(&a.target.len()));
        Self { entries }
    }

    pub fn entries(&self) -> &[MountEntry] {
        &self.entries
    }

    /// Resolve a normalized absolute virtual path to `(MountEntry, relative_path_within_mount)`.
    pub fn resolve(&self, abs_path: &str) -> FsResult<(&MountEntry, String)> {
        let norm = normalize_virtual_path(abs_path)?;
        for entry in &self.entries {
            if entry.target == "/" {
                let rel = norm.trim_start_matches('/').to_string();
                return Ok((entry, rel));
            }
            if norm == entry.target {
                return Ok((entry, String::new()));
            }
            if let Some(rest) = norm.strip_prefix(&entry.target) {
                if let Some(rel) = rest.strip_prefix('/') {
                    return Ok((entry, rel.to_string()));
                }
            }
        }
        Err(FsError::NotFound(norm))
    }

    /// Check if `abs_path` is a synthetic ancestor directory of any mount point
    /// (e.g. `/` when only `/public` and `/tmp` are mounted).
    pub fn synthetic_children(&self, abs_path: &str) -> Vec<DirEntry> {
        let norm = match normalize_virtual_path(abs_path) {
            Ok(p) => p,
            Err(_) => return Vec::new(),
        };
        let mut names = std::collections::BTreeSet::new();
        for entry in &self.entries {
            if entry.target == norm {
                continue;
            }
            let remainder = if norm == "/" {
                entry.target.strip_prefix('/')
            } else {
                entry
                    .target
                    .strip_prefix(&norm)
                    .and_then(|r| r.strip_prefix('/'))
            };
            if let Some(rem) = remainder {
                if let Some(first) = rem.split('/').next() {
                    if !first.is_empty() {
                        names.insert(first.to_string());
                    }
                }
            }
        }
        names
            .into_iter()
            .map(|name| DirEntry {
                name,
                file_type: FileType::Directory,
            })
            .collect()
    }

    pub async fn stat(&self, abs_path: &str) -> FsResult<FileStat> {
        let norm = normalize_virtual_path(abs_path)?;
        match self.resolve(&norm) {
            Ok((entry, rel)) => {
                let mut stat = entry.fs.stat(&rel).await?;
                if entry.readonly {
                    stat.readonly = true;
                }
                Ok(stat)
            }
            Err(FsError::NotFound(_)) => {
                if !self.synthetic_children(&norm).is_empty() {
                    Ok(FileStat {
                        file_type: FileType::Directory,
                        size: 0,
                        readonly: true,
                        modified: None,
                        accessed: None,
                    })
                } else {
                    Err(FsError::NotFound(norm))
                }
            }
            Err(e) => Err(e),
        }
    }

    pub async fn readdir(&self, abs_path: &str) -> FsResult<Vec<DirEntry>> {
        let norm = normalize_virtual_path(abs_path)?;
        let mut map = std::collections::BTreeMap::<String, FileType>::new();
        let mut matched = false;

        if let Ok((entry, rel)) = self.resolve(&norm) {
            for item in entry.fs.readdir(&rel).await? {
                map.insert(item.name, item.file_type);
            }
            matched = true;
        }

        let synthetic = self.synthetic_children(&norm);
        if !synthetic.is_empty() {
            matched = true;
            for item in synthetic {
                map.entry(item.name).or_insert(item.file_type);
            }
        }

        if !matched {
            return Err(FsError::NotFound(norm));
        }

        Ok(map
            .into_iter()
            .map(|(name, file_type)| DirEntry { name, file_type })
            .collect())
    }

    pub async fn create_dir(&self, abs_path: &str) -> FsResult<()> {
        let norm = normalize_virtual_path(abs_path)?;
        let (entry, rel) = self.resolve(&norm)?;
        if entry.readonly {
            return Err(FsError::ReadOnly);
        }
        entry.fs.create_dir(&rel).await
    }

    pub async fn remove(&self, abs_path: &str) -> FsResult<()> {
        let norm = normalize_virtual_path(abs_path)?;
        let (entry, rel) = self.resolve(&norm)?;
        if entry.readonly {
            return Err(FsError::ReadOnly);
        }
        entry.fs.remove(&rel).await
    }
}
