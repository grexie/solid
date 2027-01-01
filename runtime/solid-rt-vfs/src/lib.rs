//! Virtual filesystem (`vfs` piece): `wasi:filesystem/{types,preopens}` backed by
//! `EmbeddedFs` (from embedded `.solid` bundle mounts), `MemFs`, optional `HostDirFs`,
//! and pluggable `S3` mounts registered by `solid-rt-s3`.

use bytes::Bytes;
use solid_rt_core::wasi_cli::bindings::wasi::clocks::wall_clock;
use solid_rt_core::{
    GlobalServices, RuntimeBundle, RuntimeWorkerState, SolidRuntimeHooks, CAP_VFS,
};
use std::collections::{BTreeMap, VecDeque};
use std::path::PathBuf;
use std::sync::{Arc, RwLock};
use std::time::{SystemTime, UNIX_EPOCH};
use wasmtime::component::{HasSelf, Linker, Resource};
use wasmtime_wasi_io::poll::Pollable;
use wasmtime_wasi_io::streams::{
    DynInputStream, DynOutputStream, InputStream, OutputStream, StreamError, StreamResult,
};

pub mod bindings {
    wasmtime::component::bindgen!({
        path: "../../crates/solid-core/wit/wasi-fs",
        world: "vfs-host",
        trappable_error_type: {
            "wasi:filesystem/types.error-code" => crate::WasiFsError,
        },
        imports: {
            default: async | trappable,
            "wasi:filesystem/types.[drop]descriptor": async,
            "wasi:filesystem/types.[drop]directory-entry-stream": async,
        },
        with: {
            "wasi:io": wasmtime_wasi_io::bindings::wasi::io,
            "wasi:clocks": solid_rt_core::wasi_cli::bindings::wasi::clocks,
            "wasi:filesystem/types.descriptor": crate::VirtualDescriptor,
            "wasi:filesystem/types.directory-entry-stream": crate::VirtualDirStream,
        },
    });
}

use bindings::wasi::filesystem::{preopens, types};

#[derive(Debug)]
pub struct WasiFsError(pub types::ErrorCode);

impl From<types::ErrorCode> for WasiFsError {
    fn from(code: types::ErrorCode) -> Self {
        Self(code)
    }
}

pub type WasiFsResult<T> = Result<T, WasiFsError>;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VfsFileType {
    File,
    Directory,
}

#[derive(Debug, Clone)]
pub struct VfsStat {
    pub file_type: VfsFileType,
    pub size: u64,
    pub modified: Option<SystemTime>,
}

#[derive(Debug, Clone)]
pub struct VfsDirEntry {
    pub name: String,
    pub file_type: VfsFileType,
}

pub trait VirtualFsBackend: Send + Sync + 'static {
    fn stat(&self, rel: &str) -> Result<VfsStat, types::ErrorCode>;
    fn read(&self, rel: &str) -> Result<Bytes, types::ErrorCode>;
    fn write(&self, rel: &str, data: Bytes) -> Result<(), types::ErrorCode>;
    fn list_dir(&self, rel: &str) -> Result<Vec<VfsDirEntry>, types::ErrorCode>;
    fn mkdir(&self, rel: &str) -> Result<(), types::ErrorCode>;
    fn remove(&self, rel: &str) -> Result<(), types::ErrorCode>;
}

/// Read-only in-memory filesystem populated from embedded bundle mounts (zero disk extraction).
pub struct EmbeddedFs {
    files: BTreeMap<String, Bytes>,
}

impl EmbeddedFs {
    pub fn new(files: BTreeMap<String, Bytes>) -> Self {
        Self { files }
    }
}

impl VirtualFsBackend for EmbeddedFs {
    fn stat(&self, rel: &str) -> Result<VfsStat, types::ErrorCode> {
        let norm = rel.trim_matches('/');
        if norm.is_empty() {
            return Ok(VfsStat {
                file_type: VfsFileType::Directory,
                size: 0,
                modified: None,
            });
        }
        if let Some(b) = self.files.get(norm) {
            return Ok(VfsStat {
                file_type: VfsFileType::File,
                size: b.len() as u64,
                modified: None,
            });
        }
        let prefix = format!("{norm}/");
        if self.files.keys().any(|k| k.starts_with(&prefix)) {
            return Ok(VfsStat {
                file_type: VfsFileType::Directory,
                size: 0,
                modified: None,
            });
        }
        Err(types::ErrorCode::NoEntry)
    }

    fn read(&self, rel: &str) -> Result<Bytes, types::ErrorCode> {
        let norm = rel.trim_matches('/');
        self.files
            .get(norm)
            .cloned()
            .ok_or(types::ErrorCode::NoEntry)
    }

    fn write(&self, _rel: &str, _data: Bytes) -> Result<(), types::ErrorCode> {
        Err(types::ErrorCode::ReadOnly)
    }

    fn list_dir(&self, rel: &str) -> Result<Vec<VfsDirEntry>, types::ErrorCode> {
        let norm = rel.trim_matches('/');
        let prefix = if norm.is_empty() {
            String::new()
        } else {
            format!("{norm}/")
        };
        let mut seen = BTreeMap::new();
        for k in self.files.keys() {
            if let Some(rest) = k.strip_prefix(&prefix) {
                if let Some((dir, _)) = rest.split_once('/') {
                    seen.entry(dir.to_string()).or_insert(VfsFileType::Directory);
                } else if !rest.is_empty() {
                    seen.insert(rest.to_string(), VfsFileType::File);
                }
            }
        }
        if seen.is_empty() && !norm.is_empty() {
            return Err(types::ErrorCode::NoEntry);
        }
        Ok(seen
            .into_iter()
            .map(|(name, file_type)| VfsDirEntry { name, file_type })
            .collect())
    }

    fn mkdir(&self, _rel: &str) -> Result<(), types::ErrorCode> {
        Err(types::ErrorCode::ReadOnly)
    }

    fn remove(&self, _rel: &str) -> Result<(), types::ErrorCode> {
        Err(types::ErrorCode::ReadOnly)
    }
}

/// Writable in-memory overlay filesystem.
#[derive(Default)]
pub struct MemFs {
    files: RwLock<BTreeMap<String, Bytes>>,
}

impl VirtualFsBackend for MemFs {
    fn stat(&self, rel: &str) -> Result<VfsStat, types::ErrorCode> {
        let norm = rel.trim_matches('/');
        if norm.is_empty() {
            return Ok(VfsStat {
                file_type: VfsFileType::Directory,
                size: 0,
                modified: Some(SystemTime::now()),
            });
        }
        let map = self.files.read().unwrap();
        if let Some(b) = map.get(norm) {
            return Ok(VfsStat {
                file_type: VfsFileType::File,
                size: b.len() as u64,
                modified: Some(SystemTime::now()),
            });
        }
        let prefix = format!("{norm}/");
        if map.keys().any(|k| k.starts_with(&prefix)) {
            return Ok(VfsStat {
                file_type: VfsFileType::Directory,
                size: 0,
                modified: Some(SystemTime::now()),
            });
        }
        Err(types::ErrorCode::NoEntry)
    }

    fn read(&self, rel: &str) -> Result<Bytes, types::ErrorCode> {
        let norm = rel.trim_matches('/');
        self.files
            .read()
            .unwrap()
            .get(norm)
            .cloned()
            .ok_or(types::ErrorCode::NoEntry)
    }

    fn write(&self, rel: &str, data: Bytes) -> Result<(), types::ErrorCode> {
        let norm = rel.trim_matches('/');
        if norm.is_empty() {
            return Err(types::ErrorCode::IsDirectory);
        }
        self.files.write().unwrap().insert(norm.to_string(), data);
        Ok(())
    }

    fn list_dir(&self, rel: &str) -> Result<Vec<VfsDirEntry>, types::ErrorCode> {
        let norm = rel.trim_matches('/');
        let prefix = if norm.is_empty() {
            String::new()
        } else {
            format!("{norm}/")
        };
        let map = self.files.read().unwrap();
        let mut seen = BTreeMap::new();
        for k in map.keys() {
            if let Some(rest) = k.strip_prefix(&prefix) {
                if let Some((d, _)) = rest.split_once('/') {
                    seen.entry(d.to_string()).or_insert(VfsFileType::Directory);
                } else if !rest.is_empty() {
                    seen.insert(rest.to_string(), VfsFileType::File);
                }
            }
        }
        Ok(seen
            .into_iter()
            .map(|(name, file_type)| VfsDirEntry { name, file_type })
            .collect())
    }

    fn mkdir(&self, _rel: &str) -> Result<(), types::ErrorCode> {
        Ok(())
    }

    fn remove(&self, rel: &str) -> Result<(), types::ErrorCode> {
        let norm = rel.trim_matches('/');
        self.files
            .write()
            .unwrap()
            .remove(norm)
            .map(|_| ())
            .ok_or(types::ErrorCode::NoEntry)
    }
}

/// Confined host directory mount (rejects `..` traversal and symlinks).
pub struct HostDirFs {
    root: PathBuf,
    readonly: bool,
}

impl HostDirFs {
    pub fn new(root: PathBuf, readonly: bool) -> std::io::Result<Self> {
        Ok(Self {
            root: std::fs::canonicalize(root)?,
            readonly,
        })
    }

    fn resolve(&self, rel: &str) -> Result<PathBuf, types::ErrorCode> {
        let mut cur = self.root.clone();
        for seg in rel.split('/') {
            if seg.is_empty() || seg == "." {
                continue;
            }
            if seg == ".." || seg.contains('\\') || seg.contains('\0') {
                return Err(types::ErrorCode::NotPermitted);
            }
            cur.push(seg);
        }
        Ok(cur)
    }
}

impl VirtualFsBackend for HostDirFs {
    fn stat(&self, rel: &str) -> Result<VfsStat, types::ErrorCode> {
        let p = self.resolve(rel)?;
        let meta = std::fs::symlink_metadata(&p).map_err(|_| types::ErrorCode::NoEntry)?;
        if meta.file_type().is_symlink() {
            return Err(types::ErrorCode::NotPermitted);
        }
        Ok(VfsStat {
            file_type: if meta.is_dir() {
                VfsFileType::Directory
            } else {
                VfsFileType::File
            },
            size: meta.len(),
            modified: meta.modified().ok(),
        })
    }

    fn read(&self, rel: &str) -> Result<Bytes, types::ErrorCode> {
        let p = self.resolve(rel)?;
        let meta = std::fs::symlink_metadata(&p).map_err(|_| types::ErrorCode::NoEntry)?;
        if meta.file_type().is_symlink() {
            return Err(types::ErrorCode::NotPermitted);
        }
        let data = std::fs::read(&p).map_err(|_| types::ErrorCode::Io)?;
        Ok(Bytes::from(data))
    }

    fn write(&self, rel: &str, data: Bytes) -> Result<(), types::ErrorCode> {
        if self.readonly {
            return Err(types::ErrorCode::ReadOnly);
        }
        let p = self.resolve(rel)?;
        if let Some(parent) = p.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        std::fs::write(&p, &data).map_err(|_| types::ErrorCode::Io)
    }

    fn list_dir(&self, rel: &str) -> Result<Vec<VfsDirEntry>, types::ErrorCode> {
        let p = self.resolve(rel)?;
        let rd = std::fs::read_dir(&p).map_err(|_| types::ErrorCode::NoEntry)?;
        let mut out = Vec::new();
        for ent in rd.flatten() {
            let Ok(ft) = ent.file_type() else { continue };
            if ft.is_symlink() {
                continue;
            }
            out.push(VfsDirEntry {
                name: ent.file_name().to_string_lossy().into_owned(),
                file_type: if ft.is_dir() {
                    VfsFileType::Directory
                } else {
                    VfsFileType::File
                },
            });
        }
        Ok(out)
    }

    fn mkdir(&self, rel: &str) -> Result<(), types::ErrorCode> {
        if self.readonly {
            return Err(types::ErrorCode::ReadOnly);
        }
        let p = self.resolve(rel)?;
        std::fs::create_dir_all(&p).map_err(|_| types::ErrorCode::Io)
    }

    fn remove(&self, rel: &str) -> Result<(), types::ErrorCode> {
        if self.readonly {
            return Err(types::ErrorCode::ReadOnly);
        }
        let p = self.resolve(rel)?;
        if p.is_dir() {
            std::fs::remove_dir(&p).map_err(|_| types::ErrorCode::Io)
        } else {
            std::fs::remove_file(&p).map_err(|_| types::ErrorCode::Io)
        }
    }
}

#[derive(Clone)]
pub struct VfsMountEntry {
    pub target: String,
    pub readonly: bool,
    pub backend: Arc<dyn VirtualFsBackend>,
}

#[derive(Clone, Default)]
pub struct MountTable {
    mounts: Arc<RwLock<Vec<VfsMountEntry>>>,
}

impl MountTable {
    pub fn add_mount(&self, target: impl Into<String>, backend: Arc<dyn VirtualFsBackend>, readonly: bool) {
        let t = normalize_mount(&target.into());
        let mut guard = self.mounts.write().unwrap();
        guard.retain(|m| m.target != t);
        guard.push(VfsMountEntry {
            target: t,
            readonly,
            backend,
        });
        // Longest prefix first for deterministic mount resolution.
        guard.sort_by(|a, b| b.target.len().cmp(&a.target.len()));
    }

    pub fn mounts(&self) -> Vec<VfsMountEntry> {
        self.mounts.read().unwrap().clone()
    }

    fn resolve(&self, full_path: &str) -> Option<(VfsMountEntry, String)> {
        let norm = normalize_virtual_path(full_path)?;
        let guard = self.mounts.read().unwrap();
        for m in guard.iter() {
            if m.target == "/" {
                let rel = norm.trim_start_matches('/').to_string();
                return Some((m.clone(), rel));
            }
            if norm == m.target {
                return Some((m.clone(), String::new()));
            }
            if let Some(rest) = norm.strip_prefix(&format!("{}/", m.target)) {
                return Some((m.clone(), rest.to_string()));
            }
        }
        None
    }
}

fn normalize_mount(s: &str) -> String {
    let t = s.trim().trim_end_matches('/');
    if t.is_empty() || t == "/" {
        "/".to_string()
    } else if t.starts_with('/') {
        t.to_string()
    } else {
        format!("/{t}")
    }
}

fn normalize_virtual_path(raw: &str) -> Option<String> {
    let mut segs: Vec<&str> = Vec::new();
    for part in raw.split('/') {
        if part.is_empty() || part == "." {
            continue;
        }
        if part == ".." {
            segs.pop()?;
            continue;
        }
        if part.contains('\\') || part.contains('\0') {
            return None;
        }
        segs.push(part);
    }
    if segs.is_empty() {
        Some("/".to_string())
    } else {
        Some(format!("/{}", segs.join("/")))
    }
}

fn join_virtual(base: &str, rel: &str) -> Option<String> {
    if rel.starts_with('/') {
        normalize_virtual_path(rel)
    } else if base == "/" {
        normalize_virtual_path(&format!("/{rel}"))
    } else {
        normalize_virtual_path(&format!("{base}/{rel}"))
    }
}

pub struct VirtualDescriptor {
    path: String,
    readonly: bool,
    is_dir: bool,
}

pub struct VirtualDirStream {
    entries: VecDeque<VfsDirEntry>,
}

struct VfsWorkerExt {
    mounts: MountTable,
}

struct VfsReadStream {
    data: Bytes,
    offset: usize,
}

#[async_trait::async_trait]
impl Pollable for VfsReadStream {
    async fn ready(&mut self) {}
}

impl InputStream for VfsReadStream {
    fn read(&mut self, size: usize) -> StreamResult<Bytes> {
        if self.offset >= self.data.len() {
            return Err(StreamError::Closed);
        }
        let end = (self.offset + size).min(self.data.len());
        let chunk = self.data.slice(self.offset..end);
        self.offset = end;
        Ok(chunk)
    }
}

struct VfsWriteStream {
    mount: VfsMountEntry,
    rel: String,
    buf: Vec<u8>,
}

#[async_trait::async_trait]
impl Pollable for VfsWriteStream {
    async fn ready(&mut self) {}
}

impl OutputStream for VfsWriteStream {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        self.buf.extend_from_slice(&bytes);
        self.mount
            .backend
            .write(&self.rel, Bytes::from(self.buf.clone()))
            .map_err(|_| StreamError::LastOperationFailed(wasmtime::Error::msg("vfs write failed")))
    }

    fn flush(&mut self) -> StreamResult<()> {
        Ok(())
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        Ok(64 * 1024)
    }
}

fn map_time(t: Option<SystemTime>) -> Option<wall_clock::Datetime> {
    let dur = t?.duration_since(UNIX_EPOCH).ok()?;
    Some(wall_clock::Datetime {
        seconds: dur.as_secs(),
        nanoseconds: dur.subsec_nanos(),
    })
}

impl preopens::Host for RuntimeWorkerState {
    async fn get_directories(
        &mut self,
    ) -> wasmtime::Result<Vec<(Resource<VirtualDescriptor>, String)>> {
        let mounts = self
            .get_extension::<VfsWorkerExt>()
            .map(|e| e.mounts.mounts())
            .unwrap_or_default();
        let mut out = Vec::new();
        for m in mounts {
            let desc = VirtualDescriptor {
                path: m.target.clone(),
                readonly: m.readonly,
                is_dir: true,
            };
            let res = self.table.push(desc)?;
            out.push((res, m.target));
        }
        Ok(out)
    }
}

impl types::Host for RuntimeWorkerState {
    fn convert_error_code(&mut self, err: WasiFsError) -> wasmtime::Result<types::ErrorCode> {
        Ok(err.0)
    }

    async fn filesystem_error_code(
        &mut self,
        _err: Resource<wasmtime_wasi_io::bindings::wasi::io::error::Error>,
    ) -> wasmtime::Result<Option<types::ErrorCode>> {
        Ok(Some(types::ErrorCode::Io))
    }
}

impl types::HostDirectoryEntryStream for RuntimeWorkerState {
    async fn read_directory_entry(
        &mut self,
        self_: Resource<VirtualDirStream>,
    ) -> WasiFsResult<Option<types::DirectoryEntry>> {
        let st = self
            .table
            .get_mut(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?;
        Ok(st.entries.pop_front().map(|e| types::DirectoryEntry {
            type_: match e.file_type {
                VfsFileType::File => types::DescriptorType::RegularFile,
                VfsFileType::Directory => types::DescriptorType::Directory,
            },
            name: e.name,
        }))
    }

    async fn drop(&mut self, rep: Resource<VirtualDirStream>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep);
        Ok(())
    }
}

impl types::HostDescriptor for RuntimeWorkerState {
    async fn read_via_stream(
        &mut self,
        self_: Resource<VirtualDescriptor>,
        offset: types::Filesize,
    ) -> WasiFsResult<Resource<DynInputStream>> {
        let path = self
            .table
            .get(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?
            .path
            .clone();
        let mounts = self
            .get_extension::<VfsWorkerExt>()
            .ok_or(types::ErrorCode::NoEntry)?
            .mounts
            .clone();
        let (m, rel) = mounts.resolve(&path).ok_or(types::ErrorCode::NoEntry)?;
        let data = m.backend.read(&rel)?;
        let off = (offset as usize).min(data.len());
        let stream: DynInputStream = Box::new(VfsReadStream {
            data,
            offset: off,
        });
        self.table.push(stream).map_err(|_| types::ErrorCode::Io.into())
    }

    async fn write_via_stream(
        &mut self,
        self_: Resource<VirtualDescriptor>,
        offset: types::Filesize,
    ) -> WasiFsResult<Resource<DynOutputStream>> {
        let desc = self
            .table
            .get(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?;
        if desc.readonly {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        let path = desc.path.clone();
        let mounts = self
            .get_extension::<VfsWorkerExt>()
            .ok_or(types::ErrorCode::NoEntry)?
            .mounts
            .clone();
        let (m, rel) = mounts.resolve(&path).ok_or(types::ErrorCode::NoEntry)?;
        if m.readonly {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        let mut buf = m.backend.read(&rel).unwrap_or_default().to_vec();
        if (offset as usize) < buf.len() {
            buf.truncate(offset as usize);
        }
        let stream: DynOutputStream = Box::new(VfsWriteStream {
            mount: m,
            rel,
            buf,
        });
        self.table.push(stream).map_err(|_| types::ErrorCode::Io.into())
    }

    async fn append_via_stream(
        &mut self,
        self_: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<Resource<DynOutputStream>> {
        Self::write_via_stream(self, self_, u64::MAX).await
    }

    async fn advise(
        &mut self,
        _self_: Resource<VirtualDescriptor>,
        _offset: types::Filesize,
        _length: types::Filesize,
        _advice: types::Advice,
    ) -> WasiFsResult<()> {
        Ok(())
    }

    async fn sync_data(&mut self, _self_: Resource<VirtualDescriptor>) -> WasiFsResult<()> {
        Ok(())
    }

    async fn get_flags(
        &mut self,
        self_: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<types::DescriptorFlags> {
        let desc = self
            .table
            .get(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?;
        let mut flags = types::DescriptorFlags::READ;
        if !desc.readonly {
            flags |= types::DescriptorFlags::WRITE | types::DescriptorFlags::MUTATE_DIRECTORY;
        }
        Ok(flags)
    }

    async fn get_type(
        &mut self,
        self_: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<types::DescriptorType> {
        let desc = self
            .table
            .get(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?;
        Ok(if desc.is_dir {
            types::DescriptorType::Directory
        } else {
            types::DescriptorType::RegularFile
        })
    }

    async fn set_size(
        &mut self,
        self_: Resource<VirtualDescriptor>,
        size: types::Filesize,
    ) -> WasiFsResult<()> {
        let desc = self
            .table
            .get(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?;
        if desc.readonly {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        let path = desc.path.clone();
        let mounts = self
            .get_extension::<VfsWorkerExt>()
            .ok_or(types::ErrorCode::NoEntry)?
            .mounts
            .clone();
        let (m, rel) = mounts.resolve(&path).ok_or(types::ErrorCode::NoEntry)?;
        if m.readonly {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        let mut data = m.backend.read(&rel).unwrap_or_default().to_vec();
        data.resize(size as usize, 0);
        m.backend.write(&rel, Bytes::from(data))?;
        Ok(())
    }

    async fn set_times(
        &mut self,
        _self_: Resource<VirtualDescriptor>,
        _at: types::NewTimestamp,
        _mt: types::NewTimestamp,
    ) -> WasiFsResult<()> {
        Ok(())
    }

    async fn read(
        &mut self,
        self_: Resource<VirtualDescriptor>,
        length: types::Filesize,
        offset: types::Filesize,
    ) -> WasiFsResult<(Vec<u8>, bool)> {
        let path = self
            .table
            .get(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?
            .path
            .clone();
        let mounts = self
            .get_extension::<VfsWorkerExt>()
            .ok_or(types::ErrorCode::NoEntry)?
            .mounts
            .clone();
        let (m, rel) = mounts.resolve(&path).ok_or(types::ErrorCode::NoEntry)?;
        let data = m.backend.read(&rel)?;
        let start = (offset as usize).min(data.len());
        let end = start.saturating_add(length as usize).min(data.len());
        let slice = data[start..end].to_vec();
        let eof = end >= data.len();
        Ok((slice, eof))
    }

    async fn write(
        &mut self,
        self_: Resource<VirtualDescriptor>,
        buffer: Vec<u8>,
        offset: types::Filesize,
    ) -> WasiFsResult<types::Filesize> {
        let desc = self
            .table
            .get(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?;
        if desc.readonly {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        let path = desc.path.clone();
        let mounts = self
            .get_extension::<VfsWorkerExt>()
            .ok_or(types::ErrorCode::NoEntry)?
            .mounts
            .clone();
        let (m, rel) = mounts.resolve(&path).ok_or(types::ErrorCode::NoEntry)?;
        if m.readonly {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        let mut data = m.backend.read(&rel).unwrap_or_default().to_vec();
        let off = offset as usize;
        if off + buffer.len() > data.len() {
            data.resize(off + buffer.len(), 0);
        }
        data[off..off + buffer.len()].copy_from_slice(&buffer);
        m.backend.write(&rel, Bytes::from(data))?;
        Ok(buffer.len() as u64)
    }

    async fn read_directory(
        &mut self,
        self_: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<Resource<VirtualDirStream>> {
        let path = self
            .table
            .get(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?
            .path
            .clone();
        let mounts = self
            .get_extension::<VfsWorkerExt>()
            .ok_or(types::ErrorCode::NoEntry)?
            .mounts
            .clone();
        let (m, rel) = mounts.resolve(&path).ok_or(types::ErrorCode::NoEntry)?;
        let entries = m.backend.list_dir(&rel)?;
        self.table
            .push(VirtualDirStream {
                entries: entries.into(),
            })
            .map_err(|_| types::ErrorCode::Io.into())
    }

    async fn sync(&mut self, _self_: Resource<VirtualDescriptor>) -> WasiFsResult<()> {
        Ok(())
    }

    async fn create_directory_at(
        &mut self,
        self_: Resource<VirtualDescriptor>,
        path: String,
    ) -> WasiFsResult<()> {
        let base = self
            .table
            .get(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?
            .path
            .clone();
        let full = join_virtual(&base, &path).ok_or(types::ErrorCode::NotPermitted)?;
        let mounts = self
            .get_extension::<VfsWorkerExt>()
            .ok_or(types::ErrorCode::NoEntry)?
            .mounts
            .clone();
        let (m, rel) = mounts.resolve(&full).ok_or(types::ErrorCode::NoEntry)?;
        if m.readonly {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        m.backend.mkdir(&rel)?;
        Ok(())
    }

    async fn stat(
        &mut self,
        self_: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<types::DescriptorStat> {
        let path = self
            .table
            .get(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?
            .path
            .clone();
        let mounts = self
            .get_extension::<VfsWorkerExt>()
            .ok_or(types::ErrorCode::NoEntry)?
            .mounts
            .clone();
        let (m, rel) = mounts.resolve(&path).ok_or(types::ErrorCode::NoEntry)?;
        let st = m.backend.stat(&rel)?;
        Ok(types::DescriptorStat {
            type_: match st.file_type {
                VfsFileType::File => types::DescriptorType::RegularFile,
                VfsFileType::Directory => types::DescriptorType::Directory,
            },
            link_count: 1,
            size: st.size,
            data_access_timestamp: map_time(st.modified),
            data_modification_timestamp: map_time(st.modified),
            status_change_timestamp: map_time(st.modified),
        })
    }

    async fn stat_at(
        &mut self,
        self_: Resource<VirtualDescriptor>,
        _path_flags: types::PathFlags,
        path: String,
    ) -> WasiFsResult<types::DescriptorStat> {
        let base = self
            .table
            .get(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?
            .path
            .clone();
        let full = join_virtual(&base, &path).ok_or(types::ErrorCode::NotPermitted)?;
        let mounts = self
            .get_extension::<VfsWorkerExt>()
            .ok_or(types::ErrorCode::NoEntry)?
            .mounts
            .clone();
        let (m, rel) = mounts.resolve(&full).ok_or(types::ErrorCode::NoEntry)?;
        let st = m.backend.stat(&rel)?;
        Ok(types::DescriptorStat {
            type_: match st.file_type {
                VfsFileType::File => types::DescriptorType::RegularFile,
                VfsFileType::Directory => types::DescriptorType::Directory,
            },
            link_count: 1,
            size: st.size,
            data_access_timestamp: map_time(st.modified),
            data_modification_timestamp: map_time(st.modified),
            status_change_timestamp: map_time(st.modified),
        })
    }

    async fn set_times_at(
        &mut self,
        _self_: Resource<VirtualDescriptor>,
        _path_flags: types::PathFlags,
        _path: String,
        _at: types::NewTimestamp,
        _mt: types::NewTimestamp,
    ) -> WasiFsResult<()> {
        Ok(())
    }

    async fn link_at(
        &mut self,
        _self_: Resource<VirtualDescriptor>,
        _old_path_flags: types::PathFlags,
        _old_path: String,
        _new_descriptor: Resource<VirtualDescriptor>,
        _new_path: String,
    ) -> WasiFsResult<()> {
        Err(types::ErrorCode::Unsupported.into())
    }

    async fn open_at(
        &mut self,
        self_: Resource<VirtualDescriptor>,
        _path_flags: types::PathFlags,
        path: String,
        open_flags: types::OpenFlags,
        flags: types::DescriptorFlags,
    ) -> WasiFsResult<Resource<VirtualDescriptor>> {
        let base = self
            .table
            .get(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?
            .path
            .clone();
        let full = join_virtual(&base, &path).ok_or(types::ErrorCode::NotPermitted)?;
        let mounts = self
            .get_extension::<VfsWorkerExt>()
            .ok_or(types::ErrorCode::NoEntry)?
            .mounts
            .clone();
        let (m, rel) = mounts.resolve(&full).ok_or(types::ErrorCode::NoEntry)?;
        let want_write = flags.contains(types::DescriptorFlags::WRITE)
            || open_flags.contains(types::OpenFlags::CREATE)
            || open_flags.contains(types::OpenFlags::TRUNCATE);
        if want_write && m.readonly {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        let is_dir = match m.backend.stat(&rel) {
            Ok(st) => {
                if open_flags.contains(types::OpenFlags::EXCLUSIVE)
                    && open_flags.contains(types::OpenFlags::CREATE)
                {
                    return Err(types::ErrorCode::Exist.into());
                }
                if open_flags.contains(types::OpenFlags::TRUNCATE) && st.file_type == VfsFileType::File {
                    m.backend.write(&rel, Bytes::new())?;
                }
                st.file_type == VfsFileType::Directory
            }
            Err(types::ErrorCode::NoEntry) if open_flags.contains(types::OpenFlags::CREATE) => {
                m.backend.write(&rel, Bytes::new())?;
                false
            }
            Err(e) => return Err(e.into()),
        };
        if open_flags.contains(types::OpenFlags::DIRECTORY) && !is_dir {
            return Err(types::ErrorCode::NotDirectory.into());
        }
        self.table
            .push(VirtualDescriptor {
                path: full,
                readonly: m.readonly || !want_write,
                is_dir,
            })
            .map_err(|_| types::ErrorCode::Io.into())
    }

    async fn readlink_at(
        &mut self,
        _self_: Resource<VirtualDescriptor>,
        _path: String,
    ) -> WasiFsResult<String> {
        Err(types::ErrorCode::Unsupported.into())
    }

    async fn remove_directory_at(
        &mut self,
        self_: Resource<VirtualDescriptor>,
        path: String,
    ) -> WasiFsResult<()> {
        Self::unlink_file_at(self, self_, path).await
    }

    async fn rename_at(
        &mut self,
        self_: Resource<VirtualDescriptor>,
        old_path: String,
        new_descriptor: Resource<VirtualDescriptor>,
        new_path: String,
    ) -> WasiFsResult<()> {
        let old_base = self
            .table
            .get(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?
            .path
            .clone();
        let new_base = self
            .table
            .get(&new_descriptor)
            .map_err(|_| types::ErrorCode::BadDescriptor)?
            .path
            .clone();
        let old_full = join_virtual(&old_base, &old_path).ok_or(types::ErrorCode::NotPermitted)?;
        let new_full = join_virtual(&new_base, &new_path).ok_or(types::ErrorCode::NotPermitted)?;
        let mounts = self
            .get_extension::<VfsWorkerExt>()
            .ok_or(types::ErrorCode::NoEntry)?
            .mounts
            .clone();
        let (m1, r1) = mounts.resolve(&old_full).ok_or(types::ErrorCode::NoEntry)?;
        let (m2, r2) = mounts.resolve(&new_full).ok_or(types::ErrorCode::NoEntry)?;
        if m1.readonly || m2.readonly {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        let data = m1.backend.read(&r1)?;
        m2.backend.write(&r2, data)?;
        m1.backend.remove(&r1)?;
        Ok(())
    }

    async fn symlink_at(
        &mut self,
        _self_: Resource<VirtualDescriptor>,
        _old_path: String,
        _new_path: String,
    ) -> WasiFsResult<()> {
        Err(types::ErrorCode::Unsupported.into())
    }

    async fn unlink_file_at(
        &mut self,
        self_: Resource<VirtualDescriptor>,
        path: String,
    ) -> WasiFsResult<()> {
        let base = self
            .table
            .get(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?
            .path
            .clone();
        let full = join_virtual(&base, &path).ok_or(types::ErrorCode::NotPermitted)?;
        let mounts = self
            .get_extension::<VfsWorkerExt>()
            .ok_or(types::ErrorCode::NoEntry)?
            .mounts
            .clone();
        let (m, rel) = mounts.resolve(&full).ok_or(types::ErrorCode::NoEntry)?;
        if m.readonly {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        m.backend.remove(&rel)?;
        Ok(())
    }

    async fn is_same_object(
        &mut self,
        self_: Resource<VirtualDescriptor>,
        other: Resource<VirtualDescriptor>,
    ) -> wasmtime::Result<bool> {
        let a = self.table.get(&self_).map(|d| d.path.clone()).ok();
        let b = self.table.get(&other).map(|d| d.path.clone()).ok();
        Ok(a.is_some() && a == b)
    }

    async fn metadata_hash(
        &mut self,
        self_: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<types::MetadataHashValue> {
        let path = self
            .table
            .get(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?
            .path
            .clone();
        let h = path.bytes().fold(0xcbf2_9ce4_8422_2325u64, |acc, b| {
            (acc ^ b as u64).wrapping_mul(0x100_0000_01b3)
        });
        Ok(types::MetadataHashValue { lower: h, upper: 0 })
    }

    async fn metadata_hash_at(
        &mut self,
        self_: Resource<VirtualDescriptor>,
        _path_flags: types::PathFlags,
        path: String,
    ) -> WasiFsResult<types::MetadataHashValue> {
        let base = self
            .table
            .get(&self_)
            .map_err(|_| types::ErrorCode::BadDescriptor)?
            .path
            .clone();
        let full = join_virtual(&base, &path).ok_or(types::ErrorCode::NotPermitted)?;
        let h = full.bytes().fold(0xcbf2_9ce4_8422_2325u64, |acc, b| {
            (acc ^ b as u64).wrapping_mul(0x100_0000_01b3)
        });
        Ok(types::MetadataHashValue { lower: h, upper: 0 })
    }

    async fn drop(&mut self, rep: Resource<VirtualDescriptor>) -> wasmtime::Result<()> {
        let _ = self.table.delete(rep);
        Ok(())
    }
}

extern "C" fn init_vfs_mounts_impl(
    bundle: *const RuntimeBundle,
    services: *mut GlobalServices,
    sandbox: bool,
) -> i32 {
    unsafe {
        let (Some(b), Some(svcs)) = (bundle.as_ref(), services.as_mut()) else {
            return -1;
        };
        let table = MountTable::default();
        for m in &b.mounts {
            let fs = Arc::new(EmbeddedFs::new(m.files.clone()));
            table.add_mount(&m.target, fs, m.readonly);
        }
        if !sandbox {
            if let Ok(raw) = std::env::var("SOLID_MOUNT") {
                for spec in raw.split(',').map(str::trim).filter(|s| !s.is_empty()) {
                    let parts: Vec<&str> = spec.split(':').collect();
                    if parts.len() >= 2 {
                        let ro = parts.get(2).map(|&m| m != "rw").unwrap_or(true);
                        if let Ok(hfs) = HostDirFs::new(PathBuf::from(parts[0]), ro) {
                            table.add_mount(parts[1], Arc::new(hfs), ro);
                        }
                    }
                }
            }
            if b.mounts.is_empty() {
                if let Ok(cwd) = std::env::current_dir() {
                    if let Ok(hfs) = HostDirFs::new(cwd, false) {
                        table.add_mount("/", Arc::new(hfs), false);
                    }
                }
            }
        } else if b.mounts.is_empty() {
            table.add_mount("/tmp", Arc::new(MemFs::default()), false);
        }
        svcs.insert(Arc::new(table));
        0
    }
}

extern "C" fn register_vfs_impl(linker: *mut Linker<RuntimeWorkerState>) -> i32 {
    unsafe {
        let Some(l) = linker.as_mut() else {
            return -1;
        };
        if preopens::add_to_linker::<RuntimeWorkerState, HasSelf<RuntimeWorkerState>>(l, |s| s)
            .is_err()
        {
            return -2;
        }
        if types::add_to_linker::<RuntimeWorkerState, HasSelf<RuntimeWorkerState>>(l, |s| s)
            .is_err()
        {
            return -3;
        }
        0
    }
}

extern "C" fn init_vfs_state_impl(state: *mut RuntimeWorkerState, services: *const GlobalServices) {
    unsafe {
        if let (Some(st), Some(svcs)) = (state.as_mut(), services.as_ref()) {
            let mounts = svcs
                .get::<MountTable>()
                .map(|m| (*m).clone())
                .unwrap_or_default();
            st.insert_extension(VfsWorkerExt { mounts });
        }
    }
}

#[no_mangle]
pub extern "C" fn solid_rt_register_vfs(hooks: *mut SolidRuntimeHooks) {
    unsafe {
        if let Some(h) = hooks.as_mut() {
            h.capability_mask |= CAP_VFS;
            h.init_vfs_mounts = Some(init_vfs_mounts_impl);
            h.register_vfs = Some(register_vfs_impl);
            h.init_vfs_state = Some(init_vfs_state_impl);
        }
    }
}
