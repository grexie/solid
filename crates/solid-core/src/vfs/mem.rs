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

/// Thread-safe in-memory `VirtualFs` implementation for isolated workers and tests.
#[derive(Debug)]
pub struct MemFs {
    nodes: RwLock<BTreeMap<String, MemNode>>,
    handles: RwLock<HashMap<VfsHandle, OpenFile>>,
    next_handle: AtomicU64,
}

impl Default for MemFs {
    fn default() -> Self {
        Self::new()
    }
}

impl MemFs {
    pub fn new() -> Self {
        let mut nodes = BTreeMap::new();
        nodes.insert(
            String::new(),
            MemNode::Dir {
                modified: SystemTime::now(),
            },
        );
        Self {
            nodes: RwLock::new(nodes),
            handles: RwLock::new(HashMap::new()),
            next_handle: AtomicU64::new(1),
        }
    }

    /// Convenience helper to seed a file (creating parent directories automatically).
    pub fn insert_file(&self, path: &str, data: impl Into<Vec<u8>>) {
        let key = clean_rel(path);
        let mut nodes = self.nodes.write().unwrap();
        ensure_parents(&mut nodes, &key);
        nodes.insert(
            key,
            MemNode::File {
                data: data.into(),
                modified: SystemTime::now(),
            },
        );
    }

    /// Convenience helper to read a file synchronously from host code / tests.
    pub fn get_file(&self, path: &str) -> Option<Vec<u8>> {
        let key = clean_rel(path);
        let nodes = self.nodes.read().unwrap();
        match nodes.get(&key) {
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
        let key = clean_rel(path);
        let mut nodes = self.nodes.write().unwrap();

        match nodes.get_mut(&key) {
            Some(MemNode::File { data, modified }) => {
                if flags.directory {
                    return Err(FsError::NotDirectory(key));
                }
                if flags.truncate && flags.write {
                    data.clear();
                    *modified = SystemTime::now();
                }
            }
            Some(MemNode::Dir { .. }) => {
                if flags.write && !flags.directory {
                    return Err(FsError::IsDirectory(key));
                }
            }
            None => {
                if flags.create && !flags.directory {
                    // Parent directory must exist.
                    if let Some(parent) = parent_of(&key) {
                        match nodes.get(&parent) {
                            Some(MemNode::Dir { .. }) => {}
                            Some(_) => return Err(FsError::NotDirectory(parent)),
                            None => return Err(FsError::NotFound(parent)),
                        }
                    }
                    nodes.insert(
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

        let nodes = self.nodes.read().unwrap();
        match nodes.get(&open.path) {
            Some(MemNode::File { data, .. }) => {
                let start = (offset as usize).min(data.len());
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

        let mut nodes = self.nodes.write().unwrap();
        match nodes.get_mut(&open.path) {
            Some(MemNode::File {
                data: buf,
                modified,
            }) => {
                let start = if open.flags.append {
                    buf.len()
                } else {
                    offset as usize
                };
                let end = start.saturating_add(data.len());
                if end > buf.len() {
                    buf.resize(end, 0);
                }
                buf[start..end].copy_from_slice(data);
                *modified = SystemTime::now();
                Ok(data.len())
            }
            Some(MemNode::Dir { .. }) => Err(FsError::IsDirectory(open.path)),
            None => Err(FsError::NotFound(open.path)),
        }
    }

    async fn stat(&self, path: &str) -> FsResult<FileStat> {
        let key = clean_rel(path);
        let nodes = self.nodes.read().unwrap();
        match nodes.get(&key) {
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
        let nodes = self.nodes.read().unwrap();
        match nodes.get(&key) {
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
        for (k, node) in nodes.iter() {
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
        let key = clean_rel(path);
        if key.is_empty() {
            return Err(FsError::AlreadyExists("/".to_string()));
        }
        let mut nodes = self.nodes.write().unwrap();
        if nodes.contains_key(&key) {
            return Err(FsError::AlreadyExists(key));
        }
        if let Some(parent) = parent_of(&key) {
            match nodes.get(&parent) {
                Some(MemNode::Dir { .. }) => {}
                Some(_) => return Err(FsError::NotDirectory(parent)),
                None => return Err(FsError::NotFound(parent)),
            }
        }
        nodes.insert(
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
        let mut nodes = self.nodes.write().unwrap();
        match nodes.get(&key) {
            Some(MemNode::Dir { .. }) => {
                let prefix = format!("{key}/");
                if nodes.keys().any(|k| k.starts_with(&prefix)) {
                    return Err(FsError::NotEmpty(key));
                }
                nodes.remove(&key);
                Ok(())
            }
            Some(MemNode::File { .. }) => {
                nodes.remove(&key);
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
