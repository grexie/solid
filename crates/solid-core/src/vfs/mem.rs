use crate::vfs::{
    DirEntry, FileStat, FileType, FsError, FsResult, OpenFlags, VfsHandle, VirtualFs,
};
use async_trait::async_trait;
use std::collections::{BTreeMap, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;
use std::time::SystemTime;

#[derive(Debug, Clone)]
enum MemNode {
    File {
        data: Vec<u8>,
        modified: SystemTime,
    },
    Dir {
        modified: SystemTime,
    },
}

#[derive(Debug, Clone)]
struct OpenFile {
    path: String,
    flags: OpenFlags,
}

/// Default total byte quota across all files in a `MemFs` (64 MiB).
pub const DEFAULT_MEMFS_MAX_TOTAL_BYTES: usize = 64 * 1024 * 1024;
/// Default single-file byte quota in a `MemFs` (16 MiB).
pub const DEFAULT_MEMFS_MAX_FILE_BYTES: usize = 16 * 1024 * 1024;
/// Default maximum number of files + directories in a `MemFs`.
pub const DEFAULT_MEMFS_MAX_ENTRIES: usize = 4096;
/// Default maximum path length in bytes in a `MemFs`.
pub const DEFAULT_MEMFS_MAX_PATH_BYTES: usize = 4096;
/// Default maximum cumulative path/metadata bytes across all entries in a `MemFs` (4 MiB).
pub const DEFAULT_MEMFS_MAX_PATH_TOTAL_BYTES: usize = 4 * 1024 * 1024;
/// Default maximum concurrent open handles in a `MemFs`.
pub const DEFAULT_MEMFS_MAX_HANDLES: usize = 1024;

#[derive(Debug)]
struct MemState {
    nodes: BTreeMap<String, MemNode>,
    total_bytes: usize,
    total_path_bytes: usize,
}

/// Thread-safe in-memory `VirtualFs` implementation for isolated workers and tests,
/// enforcing strict per-file, total byte, entry count, path byte, and open-handle quotas
/// to prevent host OOM.
#[derive(Debug)]
pub struct MemFs {
    state: RwLock<MemState>,
    handles: RwLock<HashMap<VfsHandle, OpenFile>>,
    next_handle: AtomicU64,
    max_total_bytes: usize,
    max_file_bytes: usize,
    max_entries: usize,
    max_path_bytes: usize,
    max_path_total_bytes: usize,
    max_handles: usize,
}

impl Default for MemFs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemFs {
    pub fn new() -> Self {
        Self::with_limits(DEFAULT_MEMFS_MAX_TOTAL_BYTES, DEFAULT_MEMFS_MAX_FILE_BYTES)
    }

    pub fn with_limits(max_total_bytes: usize, max_file_bytes: usize) -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            String::new(),
            MemNode::Dir {
                modified: SystemTime::now(),
            },
        );
        Self {
            state: RwLock::new(MemState {
                nodes,
                total_bytes: 0,
                total_path_bytes: 0,
            }),
            handles: RwLock::new(HashMap::new()),
            next_handle: AtomicU64::new(1),
            max_total_bytes,
            max_file_bytes,
            max_entries: DEFAULT_MEMFS_MAX_ENTRIES,
            max_path_bytes: DEFAULT_MEMFS_MAX_PATH_BYTES,
            max_path_total_bytes: DEFAULT_MEMFS_MAX_PATH_TOTAL_BYTES,
            max_handles: DEFAULT_MEMFS_MAX_HANDLES,
        }
    }

    pub fn with_entry_limits(
        mut self,
        max_entries: usize,
        max_path_bytes: usize,
        max_handles: usize,
    ) -> Self {
        self.max_entries = max_entries.max(1);
        self.max_path_bytes = max_path_bytes.max(1);
        self.max_handles = max_handles.max(1);
        self
    }

    pub fn max_total_bytes(&self) -> usize {
        self.max_total_bytes
    }

    pub fn max_file_bytes(&self) -> usize {
        self.max_file_bytes
    }

    pub fn total_bytes(&self) -> usize {
        self.state.read().unwrap().total_bytes
    }

    /// Convenience helper to seed a file (creating parent directories automatically).
    pub fn insert_file(&self, path: &str, data: impl Into<Vec<u8>>) {
        let key = clean_rel(path);
        let data = data.into();
        let mut st = self.state.write().unwrap();
        ensure_parents(&mut st.nodes, &key);
        let new_len = data.len();
        let old_len = match st.nodes.get(&key) {
            Some(MemNode::File { data: prev, .. }) => prev.len(),
            _ => 0,
        };
        st.total_bytes = st
            .total_bytes
            .saturating_sub(old_len)
            .saturating_add(new_len);
        st.nodes.insert(
            key,
            MemNode::File {
                data,
                modified: SystemTime::now(),
            },
        );
    }

    /// Convenience helper to read a file synchronously from host code / tests.
    pub fn get_file(&self, path: &str) -> Option<Vec<u8>> {
        let key = clean_rel(path);
        let st = self.state.read().unwrap();
        match st.nodes.get(&key) {
            Some(MemNode::File { data, .. }) => Some(data.clone()),
            _ => None,
        }
    }
}

fn clean_rel(path: &str) -> String {
    let parts: Vec<&str> = path
        .split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect();
    parts.join("/")
}

fn parent_of(key: &str) -> Option<String> {
    if key.is_empty() {
        return None;
    }
    match key.rfind('/') {
        Some(idx) => Some(key[..idx].to_string()),
        None => Some(String::new()),
    }
}

fn ensure_parents(nodes: &mut BTreeMap<String, MemNode>, key: &str) {
    let mut cur = String::new();
    let parts: Vec<&str> = key.split('/').collect();
    for part in parts.iter().take(parts.len().saturating_sub(1)) {
        if !cur.is_empty() {
            cur.push('/');
        }
        cur.push_str(part);
        nodes.entry(cur.clone()).or_insert_with(|| MemNode::Dir {
            modified: SystemTime::now(),
        });
    }
}

#[async_trait]
impl VirtualFs for MemFs {
    async fn open(&self, path: &str, flags: OpenFlags) -> FsResult<VfsHandle> {
        if path.contains('\0') {
            return Err(FsError::InvalidPath(path.to_string()));
        }
        let key = clean_rel(path);
        if key.len() > self.max_path_bytes {
            return Err(FsError::InvalidPath(format!(
                "path length {} exceeds max_path_bytes {}",
                key.len(),
                self.max_path_bytes
            )));
        }
        if self.handles.read().unwrap().len() >= self.max_handles {
            return Err(FsError::Io(format!(
                "MemFs open handle limit ({}) reached",
                self.max_handles
            )));
        }
        let mut st = self.state.write().unwrap();

        match st.nodes.get_mut(&key) {
            Some(MemNode::File { data, modified }) => {
                if flags.directory {
                    return Err(FsError::NotDirectory(key));
                }
                if flags.truncate && flags.write {
                    let freed = data.len();
                    data.clear();
                    *modified = SystemTime::now();
                    st.total_bytes = st.total_bytes.saturating_sub(freed);
                }
            }
            Some(MemNode::Dir { .. }) => {
                if flags.write && !flags.directory {
                    return Err(FsError::IsDirectory(key));
                }
            }
            None => {
                if flags.create && !flags.directory {
                    if st.nodes.len() >= self.max_entries {
                        return Err(FsError::Io(format!(
                            "MemFs entry limit ({}) reached",
                            self.max_entries
                        )));
                    }
                    let new_path_bytes = st.total_path_bytes.saturating_add(key.len());
                    if new_path_bytes > self.max_path_total_bytes {
                        return Err(FsError::Io(format!(
                            "MemFs path metadata quota ({}) exceeded",
                            self.max_path_total_bytes
                        )));
                    }
                    // Parent directory must exist.
                    if let Some(parent) = parent_of(&key) {
                        match st.nodes.get(&parent) {
                            Some(MemNode::Dir { .. }) => {}
                            Some(_) => return Err(FsError::NotDirectory(parent)),
                            None => return Err(FsError::NotFound(parent)),
                        }
                    }
                    st.total_path_bytes = new_path_bytes;
                    st.nodes.insert(
                        key.clone(),
                        MemNode::File {
                            data: Vec::new(),
                            modified: SystemTime::now(),
                        },
                    );
                } else {
                    return Err(FsError::NotFound(key));
                }
            }
        }

        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        self.handles
            .write()
            .unwrap()
            .insert(handle, OpenFile { path: key, flags });
        Ok(handle)
    }

    async fn read(&self, handle: VfsHandle, offset: u64, len: usize) -> FsResult<Vec<u8>> {
        let open = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .cloned()
            .ok_or(FsError::InvalidHandle(handle))?;

        let st = self.state.read().unwrap();
        match st.nodes.get(&open.path) {
            Some(MemNode::File { data, .. }) => {
                let start = usize::try_from(offset).unwrap_or(usize::MAX).min(data.len());
                let end = start.saturating_add(len).min(data.len());
                Ok(data[start..end].to_vec())
            }
            Some(MemNode::Dir { .. }) => Err(FsError::IsDirectory(open.path)),
            None => Err(FsError::NotFound(open.path)),
        }
    }

    async fn write(&self, handle: VfsHandle, offset: u64, data: &[u8]) -> FsResult<usize> {
        let open = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .cloned()
            .ok_or(FsError::InvalidHandle(handle))?;

        if !open.flags.write {
            return Err(FsError::PermissionDenied(open.path));
        }

        let mut st = self.state.write().unwrap();
        let cur_total = st.total_bytes;
        match st.nodes.get_mut(&open.path) {
            Some(MemNode::File {
                data: buf,
                modified,
            }) => {
                let start = if open.flags.append {
                    buf.len()
                } else {
                    usize::try_from(offset).map_err(|_| {
                        FsError::Io(format!(
                            "write offset {offset} exceeds max_file_bytes {}",
                            self.max_file_bytes
                        ))
                    })?
                };
                let end = start.checked_add(data.len()).ok_or_else(|| {
                    FsError::Io(format!(
                        "write length overflow exceeding max_file_bytes {}",
                        self.max_file_bytes
                    ))
                })?;
                if end > self.max_file_bytes {
                    return Err(FsError::Io(format!(
                        "file size {end} exceeds max_file_bytes {}",
                        self.max_file_bytes
                    )));
                }
                let growth = end.saturating_sub(buf.len());
                let new_total = cur_total.checked_add(growth).ok_or_else(|| {
                    FsError::Io("MemFs total byte quota overflow".to_string())
                })?;
                if new_total > self.max_total_bytes {
                    return Err(FsError::Io(format!(
                        "MemFs total size {new_total} exceeds max_total_bytes {}",
                        self.max_total_bytes
                    )));
                }
                if end > buf.len() {
                    buf.resize(end, 0);
                }
                buf[start..end].copy_from_slice(data);
                *modified = SystemTime::now();
                st.total_bytes = new_total;
                Ok(data.len())
            }
            Some(MemNode::Dir { .. }) => Err(FsError::IsDirectory(open.path)),
            None => Err(FsError::NotFound(open.path)),
        }
    }

    async fn append(&self, handle: VfsHandle, data: &[u8]) -> FsResult<usize> {
        let open = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .cloned()
            .ok_or(FsError::InvalidHandle(handle))?;

        if !open.flags.write {
            return Err(FsError::PermissionDenied(open.path));
        }

        let mut st = self.state.write().unwrap();
        let cur_total = st.total_bytes;
        match st.nodes.get_mut(&open.path) {
            Some(MemNode::File {
                data: buf,
                modified,
            }) => {
                let end = buf.len().checked_add(data.len()).ok_or_else(|| {
                    FsError::Io("file size overflow on append".to_string())
                })?;
                if end > self.max_file_bytes {
                    return Err(FsError::Io(format!(
                        "file size {end} exceeds max_file_bytes {}",
                        self.max_file_bytes
                    )));
                }
                let new_total = cur_total.checked_add(data.len()).ok_or_else(|| {
                    FsError::Io("MemFs total byte quota overflow".to_string())
                })?;
                if new_total > self.max_total_bytes {
                    return Err(FsError::Io(format!(
                        "MemFs total size {new_total} exceeds max_total_bytes {}",
                        self.max_total_bytes
                    )));
                }
                buf.extend_from_slice(data);
                *modified = SystemTime::now();
                st.total_bytes = new_total;
                Ok(data.len())
            }
            Some(MemNode::Dir { .. }) => Err(FsError::IsDirectory(open.path)),
            None => Err(FsError::NotFound(open.path)),
        }
    }

    async fn set_size(&self, handle: VfsHandle, size: u64) -> FsResult<()> {
        let open = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .cloned()
            .ok_or(FsError::InvalidHandle(handle))?;

        if !open.flags.write {
            return Err(FsError::PermissionDenied(open.path));
        }

        let target = usize::try_from(size).map_err(|_| {
            FsError::Io(format!(
                "target size {size} exceeds max_file_bytes {}",
                self.max_file_bytes
            ))
        })?;
        if target > self.max_file_bytes {
            return Err(FsError::Io(format!(
                "target size {target} exceeds max_file_bytes {}",
                self.max_file_bytes
            )));
        }

        let mut st = self.state.write().unwrap();
        let cur_total = st.total_bytes;
        match st.nodes.get_mut(&open.path) {
            Some(MemNode::File {
                data: buf,
                modified,
            }) => {
                let old_len = buf.len();
                let new_total = if target >= old_len {
                    let growth = target - old_len;
                    let nt = cur_total.checked_add(growth).ok_or_else(|| {
                        FsError::Io("MemFs total byte quota overflow".to_string())
                    })?;
                    if nt > self.max_total_bytes {
                        return Err(FsError::Io(format!(
                            "MemFs total size {nt} exceeds max_total_bytes {}",
                            self.max_total_bytes
                        )));
                    }
                    nt
                } else {
                    cur_total.saturating_sub(old_len - target)
                };
                buf.resize(target, 0);
                *modified = SystemTime::now();
                st.total_bytes = new_total;
                Ok(())
            }
            Some(MemNode::Dir { .. }) => Err(FsError::IsDirectory(open.path)),
            None => Err(FsError::NotFound(open.path)),
        }
    }

    async fn stat(&self, path: &str) -> FsResult<FileStat> {
        let key = clean_rel(path);
        let st = self.state.read().unwrap();
        match st.nodes.get(&key) {
            Some(MemNode::File { data, modified }) => Ok(FileStat {
                file_type: FileType::File,
                size: data.len() as u64,
                readonly: false,
                modified: Some(*modified),
                accessed: Some(*modified),
            }),
            Some(MemNode::Dir { modified }) => Ok(FileStat {
                file_type: FileType::Directory,
                size: 0,
                readonly: false,
                modified: Some(*modified),
                accessed: Some(*modified),
            }),
            None => Err(FsError::NotFound(key)),
        }
    }

    async fn readdir(&self, path: &str) -> FsResult<Vec<DirEntry>> {
        let key = clean_rel(path);
        let st = self.state.read().unwrap();
        match st.nodes.get(&key) {
            Some(MemNode::Dir { .. }) => {}
            Some(MemNode::File { .. }) => return Err(FsError::NotDirectory(key)),
            None => return Err(FsError::NotFound(key)),
        }

        let prefix = if key.is_empty() {
            String::new()
        } else {
            format!("{key}/")
        };

        let mut entries = Vec::new();
        for (k, node) in st.nodes.iter() {
            if k.is_empty() || k == &key {
                continue;
            }
            if let Some(rest) = k.strip_prefix(&prefix) {
                if !rest.contains('/') {
                    let file_type = match node {
                        MemNode::File { .. } => FileType::File,
                        MemNode::Dir { .. } => FileType::Directory,
                    };
                    entries.push(DirEntry {
                        name: rest.to_string(),
                        file_type,
                    });
                }
            }
        }
        Ok(entries)
    }

    async fn create_dir(&self, path: &str) -> FsResult<()> {
        if path.contains('\0') {
            return Err(FsError::InvalidPath(path.to_string()));
        }
        let key = clean_rel(path);
        if key.is_empty() {
            return Err(FsError::AlreadyExists("/".to_string()));
        }
        if key.len() > self.max_path_bytes {
            return Err(FsError::InvalidPath(format!(
                "path length {} exceeds max_path_bytes {}",
                key.len(),
                self.max_path_bytes
            )));
        }
        let mut st = self.state.write().unwrap();
        if st.nodes.contains_key(&key) {
            return Err(FsError::AlreadyExists(key));
        }
        if st.nodes.len() >= self.max_entries {
            return Err(FsError::Io(format!(
                "MemFs entry limit ({}) reached",
                self.max_entries
            )));
        }
        let new_path_bytes = st.total_path_bytes.saturating_add(key.len());
        if new_path_bytes > self.max_path_total_bytes {
            return Err(FsError::Io(format!(
                "MemFs path metadata quota ({}) exceeded",
                self.max_path_total_bytes
            )));
        }
        if let Some(parent) = parent_of(&key) {
            match st.nodes.get(&parent) {
                Some(MemNode::Dir { .. }) => {}
                Some(_) => return Err(FsError::NotDirectory(parent)),
                None => return Err(FsError::NotFound(parent)),
            }
        }
        st.total_path_bytes = new_path_bytes;
        st.nodes.insert(
            key,
            MemNode::Dir {
                modified: SystemTime::now(),
            },
        );
        Ok(())
    }

    async fn remove(&self, path: &str) -> FsResult<()> {
        let key = clean_rel(path);
        if key.is_empty() {
            return Err(FsError::PermissionDenied("cannot remove root".to_string()));
        }
        let mut st = self.state.write().unwrap();
        match st.nodes.get(&key) {
            Some(MemNode::Dir { .. }) => {
                let prefix = format!("{key}/");
                if st.nodes.keys().any(|k| k.starts_with(&prefix)) {
                    return Err(FsError::NotEmpty(key));
                }
                st.nodes.remove(&key);
                st.total_path_bytes = st.total_path_bytes.saturating_sub(key.len());
                Ok(())
            }
            Some(MemNode::File { data, .. }) => {
                let freed = data.len();
                st.nodes.remove(&key);
                st.total_bytes = st.total_bytes.saturating_sub(freed);
                st.total_path_bytes = st.total_path_bytes.saturating_sub(key.len());
                Ok(())
            }
            None => Err(FsError::NotFound(key)),
        }
    }

    async fn close(&self, handle: VfsHandle) -> FsResult<()> {
        self.handles
            .write()
            .unwrap()
            .remove(&handle)
            .ok_or(FsError::InvalidHandle(handle))?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::vfs::join_virtual_path;

    #[tokio::test]
    async fn enforces_file_and_total_quotas_and_rejects_sparse_oom() {
        let fs = MemFs::with_limits(4096, 2048);
        let h = fs.open("a.bin", OpenFlags::read_write_create()).await.unwrap();
        // Attempting sparse write at 4 GiB offset must fail immediately without allocating!
        assert!(fs.write(h, 4 * 1024 * 1024 * 1024, b"x").await.is_err());
        assert_eq!(fs.total_bytes(), 0);

        // Exceeding max_file_bytes rejected
        assert!(fs.write(h, 0, &vec![1u8; 2049]).await.is_err());
        // Within limit succeeds
        assert_eq!(fs.write(h, 0, &vec![1u8; 2000]).await.unwrap(), 2000);
        assert_eq!(fs.total_bytes(), 2000);

        // Second file pushing over max_total_bytes (4096) rejected
        let h2 = fs.open("b.bin", OpenFlags::read_write_create()).await.unwrap();
        assert_eq!(fs.write(h2, 0, &vec![2u8; 2000]).await.unwrap(), 2000);
        assert!(fs.write(h2, 2000, &vec![2u8; 100]).await.is_err());

        // set_size truncates and frees quota
        fs.set_size(h, 500).await.unwrap();
        assert_eq!(fs.total_bytes(), 2500);
        assert_eq!(fs.get_file("a.bin").unwrap().len(), 500);

        // append writes to EOF
        fs.append(h, b"tail").await.unwrap();
        let data = fs.get_file("a.bin").unwrap();
        assert_eq!(data.len(), 504);
        assert_eq!(&data[500..], b"tail");
    }

    #[test]
    fn join_virtual_path_blocks_absolute_and_parent_escape() {
        assert_eq!(join_virtual_path("/public", "a/b.txt").unwrap(), "/public/a/b.txt");
        assert_eq!(join_virtual_path("/public", "a/../b.txt").unwrap(), "/public/b.txt");
        assert!(join_virtual_path("/public", "/etc/secret").is_err());
        assert!(join_virtual_path("/public", "../etc/secret").is_err());
        assert!(join_virtual_path("/public", "a/../../etc/secret").is_err());
        assert_eq!(join_virtual_path("/", "public/hello.txt").unwrap(), "/public/hello.txt");
    }
}
