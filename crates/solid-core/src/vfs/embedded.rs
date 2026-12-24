use crate::vfs::{
    DirEntry, FileStat, FileType, FsError, FsResult, OpenFlags, VfsHandle, VirtualFs,
};
use async_trait::async_trait;
use bytes::Bytes;
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::RwLock;

/// Read-only in-memory `VirtualFs` backed by embedded static assets (zero disk extraction).
#[derive(Debug)]
pub struct EmbeddedFs {
    files: BTreeMap<String, Bytes>,
    dirs: BTreeSet<String>,
    handles: RwLock<HashMap<VfsHandle, String>>,
    next_handle: AtomicU64,
}

impl EmbeddedFs {
    pub fn from_files<I, K, V>(iter: I) -> Self
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: Into<Bytes>,
    {
        let mut files = BTreeMap::new();
        let mut dirs = BTreeSet::new();
        dirs.insert(String::new());

        for (k, v) in iter {
            let clean = clean_rel(k.as_ref());
            if clean.is_empty() {
                continue;
            }
            let parts: Vec<&str> = clean.split('/').collect();
            let mut cur = String::new();
            for part in parts.iter().take(parts.len().saturating_sub(1)) {
                if !cur.is_empty() {
                    cur.push('/');
                }
                cur.push_str(part);
                dirs.insert(cur.clone());
            }
            files.insert(clean, v.into());
        }

        Self {
            files,
            dirs,
            handles: RwLock::new(HashMap::new()),
            next_handle: AtomicU64::new(1),
        }
    }

    pub fn file_count(&self) -> usize {
        self.files.len()
    }
}

fn clean_rel(path: &str) -> String {
    path.split('/')
        .filter(|s| !s.is_empty() && *s != ".")
        .collect::<Vec<_>>()
        .join("/")
}

#[async_trait]
impl VirtualFs for EmbeddedFs {
    async fn open(&self, path: &str, flags: OpenFlags) -> FsResult<VfsHandle> {
        if flags.write || flags.create || flags.truncate || flags.append {
            return Err(FsError::ReadOnly);
        }
        let key = clean_rel(path);
        if self.files.contains_key(&key) {
            if flags.directory {
                return Err(FsError::NotDirectory(key));
            }
        } else if self.dirs.contains(&key) {
            // Directory open is allowed.
        } else {
            return Err(FsError::NotFound(key));
        }

        let handle = self.next_handle.fetch_add(1, Ordering::Relaxed);
        self.handles.write().unwrap().insert(handle, key);
        Ok(handle)
    }

    async fn read(&self, handle: VfsHandle, offset: u64, len: usize) -> FsResult<Vec<u8>> {
        let key = self
            .handles
            .read()
            .unwrap()
            .get(&handle)
            .cloned()
            .ok_or(FsError::InvalidHandle(handle))?;

        if let Some(data) = self.files.get(&key) {
            let start = usize::try_from(offset).unwrap_or(usize::MAX).min(data.len());
            let end = start.saturating_add(len).min(data.len());
            Ok(data[start..end].to_vec())
        } else if self.dirs.contains(&key) {
            Err(FsError::IsDirectory(key))
        } else {
            Err(FsError::NotFound(key))
        }
    }

    async fn write(&self, _handle: VfsHandle, _offset: u64, _data: &[u8]) -> FsResult<usize> {
        Err(FsError::ReadOnly)
    }

    async fn stat(&self, path: &str) -> FsResult<FileStat> {
        let key = clean_rel(path);
        if let Some(data) = self.files.get(&key) {
            Ok(FileStat {
                file_type: FileType::File,
                size: data.len() as u64,
                readonly: true,
                modified: None,
                accessed: None,
            })
        } else if self.dirs.contains(&key) {
            Ok(FileStat {
                file_type: FileType::Directory,
                size: 0,
                readonly: true,
                modified: None,
                accessed: None,
            })
        } else {
            Err(FsError::NotFound(key))
        }
    }

    async fn readdir(&self, path: &str) -> FsResult<Vec<DirEntry>> {
        let key = clean_rel(path);
        if !self.dirs.contains(&key) {
            if self.files.contains_key(&key) {
                return Err(FsError::NotDirectory(key));
            }
            return Err(FsError::NotFound(key));
        }

        let prefix = if key.is_empty() {
            String::new()
        } else {
            format!("{key}/")
        };

        let mut map = BTreeMap::<String, FileType>::new();
        for d in &self.dirs {
            if d.is_empty() || d == &key {
                continue;
            }
            if let Some(rest) = d.strip_prefix(&prefix) {
                if !rest.contains('/') {
                    map.insert(rest.to_string(), FileType::Directory);
                }
            }
        }
        for f in self.files.keys() {
            if let Some(rest) = f.strip_prefix(&prefix) {
                if !rest.contains('/') {
                    map.insert(rest.to_string(), FileType::File);
                }
            }
        }

        Ok(map
            .into_iter()
            .map(|(name, file_type)| DirEntry { name, file_type })
            .collect())
    }

    async fn create_dir(&self, _path: &str) -> FsResult<()> {
        Err(FsError::ReadOnly)
    }

    async fn remove(&self, _path: &str) -> FsResult<()> {
        Err(FsError::ReadOnly)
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
