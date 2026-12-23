use crate::vfs::{
    DirEntry, FileStat, FileType, FsError, FsResult, OpenFlags, VfsHandle, VirtualFs,
};
use async_trait::async_trait;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

#[derive(Debug)]
struct OpenHostHandle {
    file: Option<Mutex<File>>,
    flags: OpenFlags,
}

/// Host directory-backed `VirtualFs` strictly jailed to a root directory.
///
/// Useful for mounting a local project directory read-write (e.g., `/content` in
/// `solid run --pages`) alongside read-only embedded VFS mounts like `/public`.
#[derive(Debug)]
pub struct HostDirFs {
    root: PathBuf,
    readonly: bool,
    handles: RwLock<HashMap<VfsHandle, OpenHostHandle>>,
    next_handle: AtomicU64,
}

impl HostDirFs {
    pub fn new(root: impl Into<PathBuf>, readonly: bool) -> FsResult<Self> {
        let raw = root.into();
        let canonical = fs::canonicalize(&raw).unwrap_or(raw);
        if !canonical.is_dir() {
            return Err(FsError::NotDirectory(canonical.display().to_string()));
        }
        Ok(Self {
            root: canonical,
            readonly,
            handles: RwLock::new(HashMap::new()),
            next_handle: AtomicU64::new(1),
        })
    }

    fn resolve(&self, rel: &str) -> FsResult<PathBuf> {
        if rel.contains('\0') || rel.contains('\\') {
            return Err(FsError::InvalidPath(rel.to_string()));
        }
        let mut out = self.root.clone();
        for comp in Path::new(rel.trim_start_matches('/')).components() {
            match comp {
                Component::CurDir | Component::RootDir => {}
                Component::Normal(seg) => out.push(seg),
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(FsError::PermissionDenied(format!(
                        "path escapes host mount root: {rel}"
                    )));
                }
            }
        }
        // Verify no symlink escapes `self.root` if an ancestor exists on disk.
        let mut probe = out.as_path();
        while !probe.exists() {
            match probe.parent() {
                Some(p) => probe = p,
                None => break,
            }
        }
        if let Ok(canon) = fs::canonicalize(probe) {
            if !canon.starts_with(&self.root) {
                return Err(FsError::PermissionDenied(format!(
                    "symlink escapes host mount root: {rel}"
                )));
            }
        }
        Ok(out)
    }

    fn map_io(path: &str, err: std::io::Error) -> FsError {
        match err.kind() {
            std::io::ErrorKind::NotFound => FsError::NotFound(path.to_string()),
            std::io::ErrorKind::PermissionDenied => FsError::PermissionDenied(path.to_string()),
            std::io::ErrorKind::AlreadyExists => FsError::AlreadyExists(path.to_string()),
            _ => FsError::Io(err.to_string()),
        }
    }
}

#[async_trait]
impl VirtualFs for HostDirFs {
    async fn open(&self, path: &str, flags: OpenFlags) -> FsResult<VfsHandle> {
        if self.readonly && (flags.write || flags.create || flags.truncate || flags.append) {
            return Err(FsError::ReadOnly);
        }
        let full = self.resolve(path)?;
        if flags.directory {
            let meta = fs::metadata(&full).map_err(|e| Self::map_io(path, e))?;
            if !meta.is_dir() {
                return Err(FsError::NotDirectory(path.to_string()));
            }
            let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
            self.handles.write().unwrap().insert(
                id,
                OpenHostHandle {
                    file: None,
                    flags,
                },
            );
            return Ok(id);
        }

        if full.is_dir() {
            let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
            self.handles.write().unwrap().insert(
                id,
                OpenHostHandle {
                    file: None,
                    flags: OpenFlags {
                        directory: true,
                        ..flags
                    },
                },
            );
            return Ok(id);
        }

        let mut opts = OpenOptions::new();
        opts.read(flags.read || !flags.write);
        if flags.write || flags.append || flags.truncate {
            opts.write(true);
        }
        if flags.create {
            opts.create(true);
        }
        if flags.truncate {
            opts.truncate(true);
        }
        if flags.append {
            opts.append(true);
        }
        let file = opts.open(&full).map_err(|e| Self::map_io(path, e))?;
        let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
        self.handles.write().unwrap().insert(
            id,
            OpenHostHandle {
                file: Some(Mutex::new(file)),
                flags,
            },
        );
        Ok(id)
    }

    async fn read(&self, handle: VfsHandle, offset: u64, len: usize) -> FsResult<Vec<u8>> {
        let handles = self.handles.read().unwrap();
        let entry = handles.get(&handle).ok_or(FsError::InvalidHandle(handle))?;
        let Some(file_mtx) = &entry.file else {
            return Err(FsError::IsDirectory(handle.to_string()));
        };
        let mut file = file_mtx.lock().unwrap();
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| FsError::Io(e.to_string()))?;
        let mut buf = vec![0u8; len];
        let n = file.read(&mut buf).map_err(|e| FsError::Io(e.to_string()))?;
        buf.truncate(n);
        Ok(buf)
    }

    async fn write(&self, handle: VfsHandle, offset: u64, data: &[u8]) -> FsResult<usize> {
        if self.readonly {
            return Err(FsError::ReadOnly);
        }
        let handles = self.handles.read().unwrap();
        let entry = handles.get(&handle).ok_or(FsError::InvalidHandle(handle))?;
        if !entry.flags.write && !entry.flags.append {
            return Err(FsError::PermissionDenied("handle not opened for writing".into()));
        }
        let Some(file_mtx) = &entry.file else {
            return Err(FsError::IsDirectory(handle.to_string()));
        };
        let mut file = file_mtx.lock().unwrap();
        if offset == u64::MAX || entry.flags.append {
            file.seek(SeekFrom::End(0))
                .map_err(|e| FsError::Io(e.to_string()))?;
        } else {
            file.seek(SeekFrom::Start(offset))
                .map_err(|e| FsError::Io(e.to_string()))?;
        }
        let n = file.write(data).map_err(|e| FsError::Io(e.to_string()))?;
        Ok(n)
    }

    async fn set_size(&self, handle: VfsHandle, size: u64) -> FsResult<()> {
        if self.readonly {
            return Err(FsError::ReadOnly);
        }
        let handles = self.handles.read().unwrap();
        let entry = handles.get(&handle).ok_or(FsError::InvalidHandle(handle))?;
        let Some(file_mtx) = &entry.file else {
            return Err(FsError::IsDirectory(handle.to_string()));
        };
        let file = file_mtx.lock().unwrap();
        file.set_len(size).map_err(|e| FsError::Io(e.to_string()))
    }

    async fn stat(&self, path: &str) -> FsResult<FileStat> {
        let full = self.resolve(path)?;
        let meta = fs::metadata(&full).map_err(|e| Self::map_io(path, e))?;
        let file_type = if meta.is_dir() {
            FileType::Directory
        } else {
            FileType::File
        };
        Ok(FileStat {
            file_type,
            size: meta.len(),
            readonly: self.readonly || meta.permissions().readonly(),
            modified: meta.modified().ok(),
            accessed: meta.accessed().ok(),
        })
    }

    async fn readdir(&self, path: &str) -> FsResult<Vec<DirEntry>> {
        let full = self.resolve(path)?;
        let rd = fs::read_dir(&full).map_err(|e| Self::map_io(path, e))?;
        let mut out = Vec::new();
        for ent in rd.flatten() {
            let name = ent.file_name().to_string_lossy().into_owned();
            let file_type = match ent.file_type() {
                Ok(ft) if ft.is_dir() => FileType::Directory,
                _ => FileType::File,
            };
            out.push(DirEntry { name, file_type });
        }
        out.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(out)
    }

    async fn create_dir(&self, path: &str) -> FsResult<()> {
        if self.readonly {
            return Err(FsError::ReadOnly);
        }
        let full = self.resolve(path)?;
        fs::create_dir(&full).map_err(|e| Self::map_io(path, e))
    }

    async fn remove(&self, path: &str) -> FsResult<()> {
        if self.readonly {
            return Err(FsError::ReadOnly);
        }
        let full = self.resolve(path)?;
        if full == self.root {
            return Err(FsError::PermissionDenied("cannot remove mount root".into()));
        }
        let meta = fs::metadata(&full).map_err(|e| Self::map_io(path, e))?;
        if meta.is_dir() {
            fs::remove_dir(&full).map_err(|e| Self::map_io(path, e))
        } else {
            fs::remove_file(&full).map_err(|e| Self::map_io(path, e))
        }
    }

    async fn close(&self, handle: VfsHandle) -> FsResult<()> {
        self.handles.write().unwrap().remove(&handle);
        Ok(())
    }
}
