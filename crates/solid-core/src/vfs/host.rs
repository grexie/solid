use crate::vfs::{
    DirEntry, FileStat, FileType, FsError, FsResult, OpenFlags, VfsHandle, VirtualFs,
};
use async_trait::async_trait;
use std::collections::HashMap;
use std::fs::{self, File};
use std::io::{ErrorKind, Read, Seek, SeekFrom, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, RwLock};

#[cfg(unix)]
use std::ffi::{CStr, CString, OsStr};
#[cfg(unix)]
use std::os::unix::ffi::OsStrExt;
#[cfg(unix)]
use std::os::unix::fs::MetadataExt;
#[cfg(unix)]
use std::os::unix::io::{AsRawFd, FromRawFd, IntoRawFd, OwnedFd};

/// Default maximum single-file size permitted for writes/truncations in `HostDirFs` (64 MiB).
pub const DEFAULT_HOSTFS_MAX_FILE_BYTES: u64 = 64 * 1024 * 1024;
/// Default maximum cumulative written bytes permitted across a `HostDirFs` instance (256 MiB).
pub const DEFAULT_HOSTFS_MAX_TOTAL_BYTES: u64 = 256 * 1024 * 1024;
/// Default maximum chunk size allocated per `HostDirFs::read` call (16 MiB).
pub const DEFAULT_HOSTFS_MAX_READ_CHUNK: usize = 16 * 1024 * 1024;
/// Default maximum concurrent open file/directory handles per `HostDirFs` instance.
pub const DEFAULT_HOSTFS_MAX_HANDLES: usize = 256;

#[cfg(unix)]
type InodeKey = (u64, u64);
#[cfg(not(unix))]
type InodeKey = PathBuf;

#[derive(Debug, Default)]
struct InodeQuotaState {
    open_handles: usize,
    unlinked: bool,
    tracked_bytes: u64,
}

#[derive(Debug)]
struct OpenHostHandle {
    file: Option<Mutex<File>>,
    flags: OpenFlags,
    inode: Option<InodeKey>,
}

/// Host directory-backed `VirtualFs` strictly jailed to a root directory.
///
/// On Unix, traverses every path component-by-component with `openat(..., O_NOFOLLOW | O_DIRECTORY)`
/// anchored on a kernel-pinned root directory fd (eliminating intermediate-component symlink TOCTOU,
/// `SOLID-016`), tracks open/unlinked inodes by `(dev, ino)` so disk quota is released ONLY after
/// a file is both unlinked AND all open handles referencing it are closed (`SOLID-016`), enforces
/// per-file and cumulative write quotas, and bounds per-read buffer allocations.
#[derive(Debug)]
pub struct HostDirFs {
    #[allow(dead_code)]
    root: PathBuf,
    #[cfg(unix)]
    root_fd: OwnedFd,
    readonly: bool,
    handles: RwLock<HashMap<VfsHandle, OpenHostHandle>>,
    inodes: Mutex<HashMap<InodeKey, InodeQuotaState>>,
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
        let meta = fs::symlink_metadata(&canonical)
            .map_err(|e| Self::map_io(&raw.display().to_string(), e))?;
        if !meta.is_dir() {
            return Err(FsError::NotDirectory(canonical.display().to_string()));
        }

        #[cfg(unix)]
        let root_fd = {
            let c_root = CString::new(canonical.as_os_str().as_bytes())
                .map_err(|_| FsError::InvalidPath(canonical.display().to_string()))?;
            let fd = unsafe {
                libc::open(
                    c_root.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
                )
            };
            if fd < 0 {
                return Err(Self::map_io(
                    &canonical.display().to_string(),
                    std::io::Error::last_os_error(),
                ));
            }
            unsafe { OwnedFd::from_raw_fd(fd) }
        };

        Ok(Self {
            root: canonical,
            #[cfg(unix)]
            root_fd,
            readonly,
            handles: RwLock::new(HashMap::new()),
            inodes: Mutex::new(HashMap::new()),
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

    /// Returns currently accounted quota bytes (including still-open unlinked inodes).
    pub fn written_bytes(&self) -> u64 {
        self.written_bytes.load(Ordering::Acquire)
    }

    fn reserve_quota_growth(&self, growth: u64) -> FsResult<()> {
        if growth == 0 {
            return Ok(());
        }
        loop {
            let cur = self.written_bytes.load(Ordering::Acquire);
            let next = cur
                .checked_add(growth)
                .ok_or_else(|| FsError::Io("HostDirFs total byte quota overflow".to_string()))?;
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

    fn parse_components<'a>(&self, rel: &'a str) -> FsResult<Vec<&'a std::ffi::OsStr>> {
        if rel.contains('\0') || rel.contains('\\') {
            return Err(FsError::InvalidPath(rel.to_string()));
        }
        let mut comps = Vec::new();
        for comp in Path::new(rel.trim_start_matches('/')).components() {
            match comp {
                Component::CurDir | Component::RootDir => {}
                Component::Normal(seg) => comps.push(seg),
                Component::ParentDir | Component::Prefix(_) => {
                    return Err(FsError::PermissionDenied(format!(
                        "path escapes host mount root: {rel}"
                    )));
                }
            }
        }
        Ok(comps)
    }

    /// Opens a fresh independent directory descriptor for `self.root_fd` via `openat(root_fd, ".")`
    /// so `fdopendir`/`readdir("")` calls never share or exhaust a single directory offset on `root_fd`.
    #[cfg(unix)]
    fn dup_root_fd(&self) -> FsResult<OwnedFd> {
        let dot = CString::new(".").unwrap();
        let fd = unsafe {
            libc::openat(
                self.root_fd.as_raw_fd(),
                dot.as_ptr(),
                libc::O_RDONLY | libc::O_DIRECTORY | libc::O_CLOEXEC,
            )
        };
        if fd < 0 {
            return Err(Self::map_io("/", std::io::Error::last_os_error()));
        }
        Ok(unsafe { OwnedFd::from_raw_fd(fd) })
    }

    /// Component-by-component `openat(..., O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC)`
    /// traversal anchored at `self.root_fd`, eliminating intermediate-component symlink races (`SOLID-016`).
    #[cfg(unix)]
    fn open_dir_chain(&self, rel: &str, dirs: &[&OsStr]) -> FsResult<OwnedFd> {
        let mut cur = self.dup_root_fd()?;
        for seg in dirs {
            let cseg =
                CString::new(seg.as_bytes()).map_err(|_| FsError::InvalidPath(rel.to_string()))?;
            let next = unsafe {
                libc::openat(
                    cur.as_raw_fd(),
                    cseg.as_ptr(),
                    libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                )
            };
            if next < 0 {
                let err = std::io::Error::last_os_error();
                if err.raw_os_error() == Some(libc::ENOTDIR) || err.raw_os_error() == Some(libc::ELOOP)
                {
                    // Distinguish symlink (PermissionDenied) from regular file (NotDirectory).
                    let mut st: libc::stat = unsafe { std::mem::zeroed() };
                    let rc = unsafe {
                        libc::fstatat(
                            cur.as_raw_fd(),
                            cseg.as_ptr(),
                            &mut st,
                            libc::AT_SYMLINK_NOFOLLOW,
                        )
                    };
                    if rc == 0 && (st.st_mode & libc::S_IFMT) == libc::S_IFLNK {
                        return Err(FsError::PermissionDenied(format!(
                            "symlinks are forbidden inside HostDirFs mount: {rel}"
                        )));
                    }
                    if err.raw_os_error() == Some(libc::ENOTDIR) {
                        return Err(FsError::NotDirectory(rel.to_string()));
                    }
                }
                return Err(Self::map_io(rel, err));
            }
            cur = unsafe { OwnedFd::from_raw_fd(next) };
        }
        Ok(cur)
    }

    #[cfg(unix)]
    fn stat_to_file_stat(&self, st: &libc::stat) -> FsResult<FileStat> {
        let ftype = st.st_mode & libc::S_IFMT;
        if ftype == libc::S_IFLNK {
            return Err(FsError::PermissionDenied(
                "symlinks are forbidden inside HostDirFs mount".to_string(),
            ));
        }
        let file_type = if ftype == libc::S_IFDIR {
            FileType::Directory
        } else if ftype == libc::S_IFREG {
            FileType::File
        } else {
            return Err(FsError::PermissionDenied(
                "non-regular file forbidden in HostDirFs".to_string(),
            ));
        };
        let to_sys_time = |secs: i64, nanos: i64| -> Option<std::time::SystemTime> {
            if secs < 0 {
                return None;
            }
            let d = std::time::Duration::new(secs as u64, nanos.clamp(0, 999_999_999) as u32);
            std::time::UNIX_EPOCH.checked_add(d)
        };
        let is_ro = self.readonly || (st.st_mode & 0o222) == 0;
        Ok(FileStat {
            file_type,
            size: if file_type == FileType::Directory {
                0
            } else {
                st.st_size.max(0) as u64
            },
            readonly: is_ro,
            modified: to_sys_time(st.st_mtime as i64, st.st_mtime_nsec as i64),
            accessed: to_sys_time(st.st_atime as i64, st.st_atime_nsec as i64),
        })
    }

    #[cfg(not(unix))]
    fn resolve(&self, rel: &str) -> FsResult<PathBuf> {
        let comps = self.parse_components(rel)?;
        let mut out = self.root.clone();
        let mut deepest_existing = self.root.clone();
        let mut missing_seen = false;
        for seg in comps {
            out.push(seg);
            if !missing_seen {
                match fs::symlink_metadata(&out) {
                    Ok(meta) => {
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
                    Err(e) => return Err(Self::map_io(rel, e)),
                }
            }
        }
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
        {
            if err.raw_os_error() == Some(libc::ELOOP) {
                return FsError::PermissionDenied(format!(
                    "symlink loop / O_NOFOLLOW denied: {path}"
                ));
            }
            if err.raw_os_error() == Some(libc::ENOTDIR) {
                return FsError::NotDirectory(path.to_string());
            }
            if err.raw_os_error() == Some(libc::EISDIR) {
                return FsError::IsDirectory(path.to_string());
            }
            if err.raw_os_error() == Some(libc::ENOTEMPTY) {
                return FsError::NotEmpty(path.to_string());
            }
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

        #[cfg(unix)]
        {
            let comps = self.parse_components(path)?;
            if comps.is_empty() {
                if flags.write || flags.truncate || flags.append {
                    return Err(FsError::IsDirectory(path.to_string()));
                }
                let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
                self.handles.write().unwrap().insert(
                    id,
                    OpenHostHandle {
                        file: None,
                        flags: OpenFlags {
                            directory: true,
                            ..flags
                        },
                        inode: None,
                    },
                );
                return Ok(id);
            }

            let parent_fd = self.open_dir_chain(path, &comps[..comps.len() - 1])?;
            let leaf_c = CString::new(comps[comps.len() - 1].as_bytes())
                .map_err(|_| FsError::InvalidPath(path.to_string()))?;

            let mut pre_st: libc::stat = unsafe { std::mem::zeroed() };
            let pre_rc = unsafe {
                libc::fstatat(
                    parent_fd.as_raw_fd(),
                    leaf_c.as_ptr(),
                    &mut pre_st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            let existing = if pre_rc == 0 {
                let ftype = pre_st.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFLNK {
                    return Err(FsError::PermissionDenied(format!(
                        "symlinks are forbidden inside HostDirFs mount: {path}"
                    )));
                }
                Some(pre_st)
            } else {
                let err = std::io::Error::last_os_error();
                if err.kind() == ErrorKind::NotFound {
                    None
                } else {
                    return Err(Self::map_io(path, err));
                }
            };

            if flags.directory {
                let st = existing.ok_or_else(|| FsError::NotFound(path.to_string()))?;
                if (st.st_mode & libc::S_IFMT) != libc::S_IFDIR {
                    return Err(FsError::NotDirectory(path.to_string()));
                }
                // Verify opening the directory itself with O_DIRECTORY | O_NOFOLLOW.
                let _dir_fd = self.open_dir_chain(path, &comps)?;
                let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
                self.handles.write().unwrap().insert(
                    id,
                    OpenHostHandle {
                        file: None,
                        flags,
                        inode: None,
                    },
                );
                return Ok(id);
            }

            if let Some(st) = existing {
                let ftype = st.st_mode & libc::S_IFMT;
                if ftype == libc::S_IFDIR {
                    if flags.write || flags.truncate || flags.append {
                        return Err(FsError::IsDirectory(path.to_string()));
                    }
                    let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
                    self.handles
                        .write()
                        .unwrap_or_else(|e| e.into_inner())
                        .insert(
                            id,
                            OpenHostHandle {
                                file: None,
                                flags: OpenFlags {
                                    directory: true,
                                    ..flags
                                },
                                inode: None,
                            },
                        );
                    return Ok(id);
                }
                if ftype != libc::S_IFREG {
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

            let want_write = flags.write || flags.append || flags.truncate;
            let want_read = flags.read || !flags.write;
            let mut oflags = match (want_read, want_write) {
                (true, true) => libc::O_RDWR,
                (false, true) => libc::O_WRONLY,
                _ => libc::O_RDONLY,
            };
            if flags.create {
                oflags |= libc::O_CREAT;
            }
            if flags.truncate {
                oflags |= libc::O_TRUNC;
            }
            if flags.append {
                oflags |= libc::O_APPEND;
            }
            oflags |= libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC;

            let raw_fd = unsafe {
                libc::openat(
                    parent_fd.as_raw_fd(),
                    leaf_c.as_ptr(),
                    oflags,
                    0o600 as libc::c_uint,
                )
            };
            if raw_fd < 0 {
                return Err(Self::map_io(path, std::io::Error::last_os_error()));
            }
            let owned = unsafe { OwnedFd::from_raw_fd(raw_fd) };
            let file = File::from(owned);
            let opened_meta = file.metadata().map_err(|e| Self::map_io(path, e))?;
            if !opened_meta.is_file() {
                return Err(FsError::PermissionDenied(format!(
                    "non-regular file forbidden in HostDirFs: {path}"
                )));
            }

            let inode_key: InodeKey = (opened_meta.dev(), opened_meta.ino());
            let new_len = opened_meta.len();
            {
                let mut inodes = self.inodes.lock().unwrap_or_else(|e| e.into_inner());
                let entry = inodes.entry(inode_key).or_default();
                if flags.truncate {
                    let prev_len = existing
                        .map(|s| s.st_size.max(0) as u64)
                        .unwrap_or(entry.tracked_bytes);
                    if prev_len > new_len {
                        self.release_quota(prev_len - new_len);
                    }
                    entry.tracked_bytes = new_len;
                } else {
                    entry.tracked_bytes = entry.tracked_bytes.max(new_len);
                }
                entry.open_handles += 1;
            }

            let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
            self.handles.write().unwrap().insert(
                id,
                OpenHostHandle {
                    file: Some(Mutex::new(file)),
                    flags,
                    inode: Some(inode_key),
                },
            );
            Ok(id)
        }

        #[cfg(not(unix))]
        {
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
                        inode: None,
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
                    self.handles.write().unwrap().insert(
                        id,
                        OpenHostHandle {
                            file: None,
                            flags: OpenFlags {
                                directory: true,
                                ..flags
                            },
                            inode: None,
                        },
                    );
                    return Ok(id);
                }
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
            let mut opts = std::fs::OpenOptions::new();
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
            let opened_meta = file.metadata().map_err(|e| Self::map_io(path, e))?;
            if !opened_meta.is_file() {
                return Err(FsError::PermissionDenied(format!(
                    "non-regular file forbidden in HostDirFs: {path}"
                )));
            }
            let inode_key = full.clone();
            {
                let mut inodes = self.inodes.lock().unwrap_or_else(|e| e.into_inner());
                let entry = inodes.entry(inode_key.clone()).or_default();
                entry.open_handles += 1;
                entry.tracked_bytes = entry.tracked_bytes.max(opened_meta.len());
            }
            let id = self.next_handle.fetch_add(1, Ordering::Relaxed);
            self.handles.write().unwrap().insert(
                id,
                OpenHostHandle {
                    file: Some(Mutex::new(file)),
                    flags,
                    inode: Some(inode_key),
                },
            );
            Ok(id)
        }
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
            Ok(n) => {
                let actual_end = start.saturating_add(n as u64);
                let new_len = cur_len.max(actual_end);
                if new_len < end {
                    let over_reserved = end - new_len;
                    self.release_quota(over_reserved.min(growth));
                }
                if let Some(ref key) = entry.inode {
                    let mut inodes = self.inodes.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(st) = inodes.get_mut(key) {
                        st.tracked_bytes = new_len;
                    }
                }
                Ok(n)
            }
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
        if let Some(ref key) = entry.inode {
            let mut inodes = self.inodes.lock().unwrap_or_else(|e| e.into_inner());
            if let Some(st) = inodes.get_mut(key) {
                st.tracked_bytes = size;
            }
        }
        Ok(())
    }

    async fn stat(&self, path: &str) -> FsResult<FileStat> {
        #[cfg(unix)]
        {
            let comps = self.parse_components(path)?;
            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let rc = if comps.is_empty() {
                unsafe { libc::fstat(self.root_fd.as_raw_fd(), &mut st) }
            } else {
                let parent_fd = self.open_dir_chain(path, &comps[..comps.len() - 1])?;
                let leaf_c = CString::new(comps[comps.len() - 1].as_bytes())
                    .map_err(|_| FsError::InvalidPath(path.to_string()))?;
                unsafe {
                    libc::fstatat(
                        parent_fd.as_raw_fd(),
                        leaf_c.as_ptr(),
                        &mut st,
                        libc::AT_SYMLINK_NOFOLLOW,
                    )
                }
            };
            if rc != 0 {
                return Err(Self::map_io(path, std::io::Error::last_os_error()));
            }
            self.stat_to_file_stat(&st)
        }
        #[cfg(not(unix))]
        {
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
    }

    async fn readdir(&self, path: &str) -> FsResult<Vec<DirEntry>> {
        #[cfg(unix)]
        {
            let comps = self.parse_components(path)?;
            let dir_fd = self.open_dir_chain(path, &comps)?;
            let raw_fd = dir_fd.into_raw_fd();
            let dir_ptr = unsafe { libc::fdopendir(raw_fd) };
            if dir_ptr.is_null() {
                let err = std::io::Error::last_os_error();
                unsafe { libc::close(raw_fd) };
                return Err(Self::map_io(path, err));
            }
            struct DirGuard(*mut libc::DIR);
            impl Drop for DirGuard {
                fn drop(&mut self) {
                    unsafe { libc::closedir(self.0) };
                }
            }
            let guard = DirGuard(dir_ptr);
            let mut out = Vec::new();
            loop {
                let ent = unsafe { libc::readdir(guard.0) };
                if ent.is_null() {
                    break;
                }
                let name_c = unsafe { CStr::from_ptr((*ent).d_name.as_ptr()) };
                let name_bytes = name_c.to_bytes();
                if name_bytes == b"." || name_bytes == b".." {
                    continue;
                }
                let d_type = unsafe { (*ent).d_type };
                let file_type = match d_type {
                    libc::DT_LNK => continue,
                    libc::DT_DIR => FileType::Directory,
                    libc::DT_REG => FileType::File,
                    _ => {
                        let mut st: libc::stat = unsafe { std::mem::zeroed() };
                        let dfd = unsafe { libc::dirfd(guard.0) };
                        let rc = unsafe {
                            libc::fstatat(dfd, name_c.as_ptr(), &mut st, libc::AT_SYMLINK_NOFOLLOW)
                        };
                        if rc != 0 {
                            continue;
                        }
                        match st.st_mode & libc::S_IFMT {
                            libc::S_IFDIR => FileType::Directory,
                            libc::S_IFREG => FileType::File,
                            _ => continue,
                        }
                    }
                };
                let name = String::from_utf8_lossy(name_bytes).into_owned();
                out.push(DirEntry { name, file_type });
            }
            out.sort_by(|a, b| a.name.cmp(&b.name));
            Ok(out)
        }
        #[cfg(not(unix))]
        {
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
    }

    async fn create_dir(&self, path: &str) -> FsResult<()> {
        if self.readonly {
            return Err(FsError::ReadOnly);
        }
        #[cfg(unix)]
        {
            let comps = self.parse_components(path)?;
            if comps.is_empty() {
                return Err(FsError::AlreadyExists(path.to_string()));
            }
            let parent_fd = self.open_dir_chain(path, &comps[..comps.len() - 1])?;
            let leaf_c = CString::new(comps[comps.len() - 1].as_bytes())
                .map_err(|_| FsError::InvalidPath(path.to_string()))?;
            let rc = unsafe { libc::mkdirat(parent_fd.as_raw_fd(), leaf_c.as_ptr(), 0o755) };
            if rc != 0 {
                return Err(Self::map_io(path, std::io::Error::last_os_error()));
            }
            Ok(())
        }
        #[cfg(not(unix))]
        {
            let full = self.resolve(path)?;
            fs::create_dir(&full).map_err(|e| Self::map_io(path, e))
        }
    }

    async fn remove(&self, path: &str) -> FsResult<()> {
        if self.readonly {
            return Err(FsError::ReadOnly);
        }
        #[cfg(unix)]
        {
            let comps = self.parse_components(path)?;
            if comps.is_empty() {
                return Err(FsError::PermissionDenied("cannot remove mount root".into()));
            }
            let parent_fd = self.open_dir_chain(path, &comps[..comps.len() - 1])?;
            let leaf_c = CString::new(comps[comps.len() - 1].as_bytes())
                .map_err(|_| FsError::InvalidPath(path.to_string()))?;

            let mut st: libc::stat = unsafe { std::mem::zeroed() };
            let rc = unsafe {
                libc::fstatat(
                    parent_fd.as_raw_fd(),
                    leaf_c.as_ptr(),
                    &mut st,
                    libc::AT_SYMLINK_NOFOLLOW,
                )
            };
            if rc != 0 {
                return Err(Self::map_io(path, std::io::Error::last_os_error()));
            }
            let ftype = st.st_mode & libc::S_IFMT;
            if ftype == libc::S_IFLNK {
                return Err(FsError::PermissionDenied(format!(
                    "symlinks are forbidden inside HostDirFs mount: {path}"
                )));
            }
            if ftype == libc::S_IFDIR {
                let urc =
                    unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf_c.as_ptr(), libc::AT_REMOVEDIR) };
                if urc != 0 {
                    return Err(Self::map_io(path, std::io::Error::last_os_error()));
                }
                Ok(())
            } else {
                let len = st.st_size.max(0) as u64;
                let key: InodeKey = (st.st_dev as u64, st.st_ino as u64);
                let urc = unsafe { libc::unlinkat(parent_fd.as_raw_fd(), leaf_c.as_ptr(), 0) };
                if urc != 0 {
                    return Err(Self::map_io(path, std::io::Error::last_os_error()));
                }
                // Release quota ONLY if no open handle still holds this unlinked inode (`SOLID-016`).
                let mut inodes = self.inodes.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = inodes.get_mut(&key) {
                    if entry.open_handles > 0 {
                        entry.unlinked = true;
                        entry.tracked_bytes = entry.tracked_bytes.max(len);
                        return Ok(());
                    }
                    inodes.remove(&key);
                }
                drop(inodes);
                self.release_quota(len);
                Ok(())
            }
        }
        #[cfg(not(unix))]
        {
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
                let mut inodes = self.inodes.lock().unwrap_or_else(|e| e.into_inner());
                if let Some(entry) = inodes.get_mut(&full) {
                    if entry.open_handles > 0 {
                        entry.unlinked = true;
                        entry.tracked_bytes = entry.tracked_bytes.max(len);
                        return Ok(());
                    }
                    inodes.remove(&full);
                }
                drop(inodes);
                self.release_quota(len);
                Ok(())
            }
        }
    }

    async fn close(&self, handle: VfsHandle) -> FsResult<()> {
        let removed = self.handles.write().unwrap().remove(&handle);
        if let Some(entry) = removed {
            let final_len = entry
                .file
                .as_ref()
                .and_then(|mtx| mtx.lock().ok())
                .and_then(|f| f.metadata().ok())
                .map(|m| m.len())
                .unwrap_or(0);
            let inode_key = entry.inode;
            // Drop the File BEFORE releasing quota so OS disk blocks for unlinked inodes are freed first.
            drop(entry.file);
            if let Some(key) = inode_key {
                let mut release_bytes = 0u64;
                {
                    let mut inodes = self.inodes.lock().unwrap_or_else(|e| e.into_inner());
                    if let Some(st) = inodes.get_mut(&key) {
                        st.open_handles = st.open_handles.saturating_sub(1);
                        st.tracked_bytes = st.tracked_bytes.max(final_len);
                        if st.open_handles == 0 {
                            let finished = inodes.remove(&key).unwrap();
                            if finished.unlinked {
                                release_bytes = finished.tracked_bytes;
                            }
                        }
                    }
                }
                if release_bytes > 0 {
                    self.release_quota(release_bytes);
                }
            }
        }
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

            // Intermediate directory symlink pointing outside jail -> denied via openat O_NOFOLLOW!
            std::os::unix::fs::symlink(&base, root.join("dir_escape")).unwrap();
            assert!(matches!(
                hfs.open("dir_escape/outside.txt", OpenFlags::read_only()).await,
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

    #[tokio::test]
    async fn solid_016_unlinked_open_file_retains_quota_until_final_close() {
        let base = std::env::temp_dir().join(format!(
            "solid-hostdir-unlink-quota-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let root = base.join("jail");
        fs::create_dir_all(&root).unwrap();

        let quota = 1024 * 1024; // 1 MiB
        let hfs = HostDirFs::new(&root, false)
            .unwrap()
            .with_limits(quota, quota);

        let h1 = hfs.open("a.bin", OpenFlags::read_write_create()).await.unwrap();
        let data = vec![0xAAu8; quota as usize];
        assert_eq!(hfs.write(h1, 0, &data).await.unwrap(), quota as usize);
        assert_eq!(hfs.written_bytes(), quota);

        // Unlink while h1 is STILL OPEN: quota MUST NOT be released yet!
        hfs.remove("a.bin").await.unwrap();
        assert_eq!(hfs.written_bytes(), quota);

        // Attempting to write another 1 MiB file MUST fail with quota error!
        let h2 = hfs.open("b.bin", OpenFlags::read_write_create()).await.unwrap();
        assert!(
            hfs.write(h2, 0, &data).await.is_err(),
            "unlinked-but-open inode must still consume quota"
        );

        // Once h1 is closed, OS reclaims the unlinked inode and quota is released -> h2 succeeds!
        hfs.close(h1).await.unwrap();
        assert_eq!(hfs.written_bytes(), 0);
        assert_eq!(hfs.write(h2, 0, &data).await.unwrap(), quota as usize);
        assert_eq!(hfs.written_bytes(), quota);
        hfs.close(h2).await.unwrap();

        // Repeated root readdir("") calls must each start at offset 0 and list `b.bin`.
        let rd1 = hfs.readdir("").await.unwrap();
        let rd2 = hfs.readdir("").await.unwrap();
        assert_eq!(rd1.len(), 1);
        assert_eq!(rd2.len(), 1);
        assert_eq!(rd1[0].name, "b.bin");
        assert_eq!(rd2[0].name, "b.bin");

        let _ = fs::remove_dir_all(&base);
    }
}
