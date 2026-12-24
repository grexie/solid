use crate::vfs::{
    DirEntry, FileStat, FileType, FsError, FsResult, OpenFlags, VfsHandle, VirtualFs,
};
use async_trait::async_trait;
use std::collections::HashMap;
use std::fs::{self, File, OpenOptions};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

/// Default maximum single-file size permitted for writes/truncations in `HostDirFs` (64 MiB).
pub const DEFAULT_HOSTFS_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum cumulative written bytes permitted across a `HostDirFs` instance (256 MiB).
pub const DEFAULT_HOSTFS_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Default maximum chunk size allocated per `HostDirFs::read` call (16 MiB).
pub const DEFAULT_HOSTFS_MAX_READ_CHUNK: usize = 16 * 1024 * 1024;
/// Default maximum concurrent open file/directory handles per `HostDirFs` instance.
pub const DEFAULT_HOSTFS_MAX_HANDLES: usize = 256;

#[derive(Debug)]
struct OpenHostHandle {
    file: Option<Mutex<File>>,
    flags: OpenFlags,
}

/// Host directory-backed `VirtualFs` strictly jailed to a root directory.
///
/// Rejects symlinks (including dangling symlinks) at every path component, uses
/// `O_NOFOLLOW` on Unix opens, enforces per-file and cumulative write quotas,
/// and bounds per-read buffer allocations.
#[derive(Debug)]
pub struct HostDirFs {
    root: PathBuf,
    readonly: bool,
    handles: RwLock<HashMap<VfsHandle, OpenHostHandle>>,
    next_handle: AtomicU64,
    max_file_bytes: u64,
    max_total_bytes: u64,
    max_read_chunk: usize,
    max_handles: usize,
    written_bytes: AtomicU64,
}

impl HostDirFs {
    pub fn new(root: impl Into<PathBuf>, readonly: bool) -> FsResult<Self> {
        let raw = root.into();
        let canonical =
            fs::canonicalize(&raw).map_err(|e| Self::map_io(&raw.display().to_string(), e))?;
        let meta =
            fs::symlink_metadata(&canonical).map_err(|e| Self::map_io(&raw.display().to_string(), e))?;
        if !meta.is_dir() {
            return Err(FsError::NotDirectory(canonical.display().to_string()));
        }
        Ok(Self {
            root: canonical,
            readonly,
            handles: RwLock::new(HashMap::new()),
            next_handle: AtomicU64::new(1),
            max_file_bytes: DEFAULT_HOSTFS_MAX_FILE_BYTES,
            max_total_bytes: DEFAULT_HOSTFS_MAX_TOTAL_BYTES,
            max_read_chunk: DEFAULT_HOSTFS_MAX_READ_CHUNK,
            max_handles: DEFAULT_HOSTFS_MAX_HANDLES,
            written_bytes: AtomicU64::new(0),
        })
    }

    /// Configures per-file and cumulative total write quotas (in bytes).
    pub fn with_limits(mut self, max_total_bytes: u64, max_file_bytes: u64) -> Self {
        self.max_total_bytes = max_total_bytes;
        self.max_file_bytes = max_file_bytes;
        self
    }

    pub fn with_max_read_chunk(mut self, max_read_chunk: usize) -> Self {
        self.max_read_chunk = max_read_chunk.max(1);
        self
    }

    pub fn with_max_handles(mut self, max_handles: usize) -> Self {
        self.max_handles = max_handles.max(1);
        self
    }

    fn reserve_quota_growth(&self, growth: u64) -> FsResult<()> {
        if growth == 0 {
            return Ok(());
        }
        loop {
            let cur = self.written_bytes.load(Ordering::Acquire);
            let next = cur.checked_add(growth).ok_or_else(|| {
                FsError::Io("HostDirFs total byte quota overflow".to_string())
            })?;
            if next > self.max_total_bytes {
                return Err(FsError::Io(format!(
                    "HostDirFs total written bytes {next} exceeds max_total_bytes {}",
                    self.max_total_bytes
                )));
            }
            if self
                .written_bytes
                .compare_exchange(cur, next, Ordering::AcqRel, Ordering::Acquire)
                .is_ok()
            {
                return Ok(());
            }
        }
    }

    fn release_quota(&self, freed: u64) {
        if freed == 0 {
            return;
        }
        let mut cur = self.written_bytes.load(Ordering::Acquire);
        loop {
            let next = cur.saturating_sub(freed);
            match self.written_bytes.compare_exchange(
                cur,
                next,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => break,
                Err(actual) => cur = actual,
            }
        }
    }

    fn resolve(&self, rel: &str) -> FsResult<PathBuf> {
        if rel.contains('\0') || rel.contains('\\') {
            return Err(FsError::InvalidPath(rel.to_string()));
        }
        let mut out = self.root.clone();
        let mut deepest_existing = self.root.clone();
        let mut missing_seen = false;

        for comp in Path::new(rel.trim_start_matches('/')).components() {
            match comp {
                Component::CurDir | Component::RootDir => {}
                Component::Normal(seg) => {
                    out.push(seg);
                    if !missing_seen {
                        match fs::symlink_metadata(&out) {
                            Ok(meta) => {
                                // Reject ANY symlink along the path (including dangling symlinks!).
                                if meta.file_type().is_symlink() {
                                    return Err(FsError::PermissionDenied(format!(
                                        "symlinks are forbidden inside HostDirFs mount: {rel}"
                                    )));
                                }
                                deepest_existing = out.clone();
                            }
                            Err(e) if e.kind() == ErrorKind::NotFound => {
                                missing_seen = true;
                            }
                            Err(e) => {
                                return Err(Self::map_io(rel, e));
                            }
                        }
                    }
                }
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(FsError::PermissionDenied(format!(
                        "path escapes host mount root: {rel}"
                    )));
                }
            }
        }

        // Fail closed if canonicalization of the deepest existing ancestor fails or escapes `self.root`.
        let canon = fs::canonicalize(&deepest_existing).map_err(|e| Self::map_io(rel, e))?;
        if !canon.starts_with(&self.root) {
            return Err(FsError::PermissionDenied(format!(
                "path escapes host mount root: {rel}"
            )));
        }
        Ok(out)
    }

    fn map_io(path: &str, err: std::io::Error) -> FsError {
        #[cfg(unix)]
        if err.raw_os_error() == Some(libc::ELOOP) {
            return FsError::PermissionDenied(format!("symlink loop / O_NOFOLLOW denied: {path}"));
        }
        match err.kind() {
            ErrorKind::NotFound => FsError::NotFound(path.to_string()),
            ErrorKind::PermissionDenied => FsError::PermissionDenied(path.to_string()),
            ErrorKind::AlreadyExists => FsError::AlreadyExists(path.to_string()),
            _ => FsError::Io(err.to_string()),
        }
    }
}

#[async_trait]
impl VirtualFs for HostDirFs {
    fn is_host_backed(&self) -> bool {
        true
    }

    async fn open(&self, path: &str, flags: OpenFlags) -> FsResult<VfsHandle> {
        if self.readonly && (flags.write || flags.create || flags.truncate || flags.append) {
            return Err(FsError::ReadOnly);
        }
        if self.handles.read().unwrap().len() >= self.max_handles {
            return Err(FsError::Io(format!(
                "HostDirFs open handle limit ({}) reached",
                self.max_handles
            )));
        }

        let full = self.resolve(path)?;

        let existing_meta = match fs::symlink_metadata(&full) {
            Ok(meta) => {
                if meta.file_type().is_symlink() {
                    return Err(FsError::PermissionDenied(format!(
                        "symlinks are forbidden inside HostDirFs mount: {path}"
                    )));
                }
                Some(meta)
            }
            Err(e) if e.kind() == ErrorKind::NotFound => None,
            Err(e) => return Err(Self::map_io(path, e)),
        };

        if flags.directory {
            let meta = existing_meta.ok_or_else(|| FsError::NotFound(path.to_string()))?;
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

        if let Some(ref meta) = existing_meta {
            if meta.is_dir() {
                if flags.write || flags.truncate || flags.append {
                    return Err(FsError::IsDirectory(path.to_string()));
                }
                let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
                self.handles.write().unwrap_or_else(|e| e.into_inner()).insert(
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
            // Reject non-regular files (FIFOs, sockets, device nodes) BEFORE opening!
            if !meta.is_file() {
                return Err(FsError::PermissionDenied(format!(
                    "non-regular file forbidden in HostDirFs: {path}"
                )));
            }
        }

        if flags.truncate && !flags.write {
            return Err(FsError::PermissionDenied(
                "truncate requires write permission".into(),
            ));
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
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            opts.custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        }

        let file = opts.open(&full).map_err(|e| Self::map_io(path, e))?;
        let opened_meta = file.metadata().map_err(|e| Self::map_io(path, e))?;
        if !opened_meta.is_file() {
            return Err(FsError::PermissionDenied(format!(
                "non-regular file forbidden in HostDirFs: {path}"
            )));
        }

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
        let file_len = file
            .metadata()
            .map_err(|e| FsError::Io(e.to_string()))?
            .len();
        if offset >= file_len || len == 0 {
            return Ok(Vec::new());
        }
        let remaining = usize::try_from(file_len - offset).unwrap_or(usize::MAX);
        let alloc_len = len.min(self.max_read_chunk).min(remaining);
        file.seek(SeekFrom::Start(offset))
            .map_err(|e| FsError::Io(e.to_string()))?;
        let mut buf = vec![0u8; alloc_len];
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
            return Err(FsError::PermissionDenied(
                "handle not opened for writing".into(),
            ));
        }
        let Some(file_mtx) = &entry.file else {
            return Err(FsError::IsDirectory(handle.to_string()));
        };
        let mut file = file_mtx.lock().unwrap();
        let cur_len = file
            .metadata()
            .map_err(|e| FsError::Io(e.to_string()))?
            .len();
        let start = if offset == u64::MAX || entry.flags.append {
            cur_len
        } else {
            offset
        };
        let end = start.checked_add(data.len() as u64).ok_or_else(|| {
            FsError::Io(format!(
                "write offset overflow exceeding max_file_bytes {}",
                self.max_file_bytes
            ))
        })?;
        if end > self.max_file_bytes {
            return Err(FsError::Io(format!(
                "file size {end} exceeds HostDirFs max_file_bytes {}",
                self.max_file_bytes
            )));
        }
        let growth = end.saturating_sub(cur_len);
        self.reserve_quota_growth(growth)?;

        let seek_res = if offset == u64::MAX || entry.flags.append {
            file.seek(SeekFrom::End(0))
        } else {
            file.seek(SeekFrom::Start(offset))
        };
        if let Err(e) = seek_res {
            self.release_quota(growth);
            return Err(FsError::Io(e.to_string()));
        }
        match file.write(data) {
            Ok(n) => Ok(n),
            Err(e) => {
                self.release_quota(growth);
                Err(FsError::Io(e.to_string()))
            }
        }
    }

    async fn set_size(&self, handle: VfsHandle, size: u64) -> FsResult<()> {
        if self.readonly {
            return Err(FsError::ReadOnly);
        }
        let handles = self.handles.read().unwrap();
        let entry = handles.get(&handle).ok_or(FsError::InvalidHandle(handle))?;
        if !entry.flags.write && !entry.flags.append {
            return Err(FsError::PermissionDenied(
                "handle not opened for writing".into(),
            ));
        }
        if size > self.max_file_bytes {
            return Err(FsError::Io(format!(
                "target size {size} exceeds HostDirFs max_file_bytes {}",
                self.max_file_bytes
            )));
        }
        let Some(file_mtx) = &entry.file else {
            return Err(FsError::IsDirectory(handle.to_string()));
        };
        let file = file_mtx.lock().unwrap();
        let cur_len = file
            .metadata()
            .map_err(|e| FsError::Io(e.to_string()))?
            .len();
        let growth = size.saturating_sub(cur_len);
        self.reserve_quota_growth(growth)?;
        if let Err(e) = file.set_len(size) {
            self.release_quota(growth);
            return Err(FsError::Io(e.to_string()));
        }
        if size < cur_len {
            self.release_quota(cur_len - size);
        }
        Ok(())
    }

    async fn stat(&self, path: &str) -> FsResult<FileStat> {
        let full = self.resolve(path)?;
        let meta = fs::symlink_metadata(&full).map_err(|e| Self::map_io(path, e))?;
        if meta.file_type().is_symlink() {
            return Err(FsError::PermissionDenied(format!(
                "symlinks are forbidden inside HostDirFs mount: {path}"
            )));
        }
        let file_type = if meta.is_dir() {
            FileType::Directory
        } else {
            FileType::File
        };
        Ok(FileStat {
            file_type,
            size: if meta.is_dir() { 0 } else { meta.len() },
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
            let Ok(ft) = ent.file_type() else {
                continue;
            };
            if ft.is_symlink() {
                continue;
            }
            let name = ent.file_name().to_string_lossy().into_owned();
            let file_type = if ft.is_dir() {
                FileType::Directory
            } else {
                FileType::File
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
        let meta = fs::symlink_metadata(&full).map_err(|e| Self::map_io(path, e))?;
        if meta.file_type().is_symlink() {
            return Err(FsError::PermissionDenied(format!(
                "symlinks are forbidden inside HostDirFs mount: {path}"
            )));
        }
        if meta.is_dir() {
            fs::remove_dir(&full).map_err(|e| Self::map_io(path, e))
        } else {
            let len = meta.len();
            fs::remove_file(&full).map_err(|e| Self::map_io(path, e))?;
            self.release_quota(len);
            Ok(())
        }
    }

    async fn close(&self, handle: VfsHandle) -> FsResult<()> {
        self.handles.write().unwrap().remove(&handle);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn rejects_dangling_and_live_symlinks_and_enforces_quotas_and_readonly_set_size() {
        let base = std::env::temp_dir().join(format!(
            "solid-hostdir-sec-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = base.join("jail");
        let outside = base.join("outside.txt");
        fs::create_dir_all(&root).unwrap();
        fs::write(&outside, b"secret").unwrap();

        let hfs = HostDirFs::new(&root, false)
            .unwrap()
            .with_limits(1024, 512);
        assert!(hfs.is_host_backed());

        #[cfg(unix)]
        {
            // Live symlink pointing outside jail -> denied
            std::os::unix::fs::symlink(&outside, root.join("live_escape.txt")).unwrap();
            assert!(matches!(
                hfs.open("live_escape.txt", OpenFlags::read_only()).await,
                Err(FsError::PermissionDenied(_))
            ));

            // Dangling symlink pointing to non-existent file outside jail -> denied on create!
            let dangling_target = base.join("created_outside.txt");
            std::os::unix::fs::symlink(&dangling_target, root.join("dangling.txt")).unwrap();
            assert!(matches!(
                hfs.open("dangling.txt", OpenFlags::read_write_create()).await,
                Err(FsError::PermissionDenied(_))
            ));
            assert!(!dangling_target.exists());
        }

        // Write quota & read-only handle set_size check
        let hw = hfs.open("a.bin", OpenFlags::read_write_create()).await.unwrap();
        assert!(hfs.write(hw, 0, &vec![1u8; 513]).await.is_err());
        assert_eq!(hfs.write(hw, 0, &vec![1u8; 400]).await.unwrap(), 400);
        hfs.close(hw).await.unwrap();

        let hr = hfs.open("a.bin", OpenFlags::read_only()).await.unwrap();
        // set_size on a read-only handle MUST be denied
        assert!(matches!(
            hfs.set_size(hr, 10).await,
            Err(FsError::PermissionDenied(_))
        ));
        // Asking for huge read len on small file returns only remaining bytes cleanly
        let got = hfs.read(hr, 0, usize::MAX).await.unwrap();
        assert_eq!(got.len(), 400);
        hfs.close(hr).await.unwrap();

        let _ = fs::remove_dir_all(&base);
    }
}
