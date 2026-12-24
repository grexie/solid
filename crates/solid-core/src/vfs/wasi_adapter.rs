use crate::supervisor::WorkerControl;
use crate::vfs::{
    join_virtual_path, normalize_virtual_path, DirEntry, FileType, FsError as VfsError, MountTable,
    OpenFlags as VfsOpenFlags, VfsHandle, VirtualFs,
};
use bytes::Bytes;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use wasmtime::component::{HasData, Linker, Resource, ResourceTable};
use wasmtime_wasi::p2::{
    bindings::clocks::wall_clock,
    InputStream, OutputStream, Pollable, StreamError, StreamResult,
};
use wasmtime_wasi::TrappableError;

pub mod bindings {
    wasmtime::component::bindgen!({
        path: "wit/wasi-fs",
        world: "vfs-host",
        trappable_error_type: {
            "wasi:filesystem/types.error-code" => crate::vfs::wasi_adapter::WasiFsError,
        },
        imports: { default: async | trappable },
        with: {
            "wasi:io": wasmtime_wasi::p2::bindings::io,
            "wasi:clocks": wasmtime_wasi::p2::bindings::clocks,
            "wasi:filesystem/types.descriptor": crate::vfs::wasi_adapter::VirtualDescriptor,
            "wasi:filesystem/types.directory-entry-stream": crate::vfs::wasi_adapter::VirtualDirStream,
        },
    });
}

use bindings::wasi::filesystem::{preopens, types};

pub type WasiFsError = TrappableError<types::ErrorCode>;
pub type WasiFsResult<T> = Result<T, WasiFsError>;

fn map_err(err: VfsError) -> WasiFsError {
    let code = match err {
        VfsError::NotFound(_) => types::ErrorCode::NoEntry,
        VfsError::PermissionDenied(_) => types::ErrorCode::Access,
        VfsError::AlreadyExists(_) => types::ErrorCode::Exist,
        VfsError::IsDirectory(_) => types::ErrorCode::IsDirectory,
        VfsError::NotDirectory(_) => types::ErrorCode::NotDirectory,
        VfsError::NotEmpty(_) => types::ErrorCode::NotEmpty,
        VfsError::ReadOnly => types::ErrorCode::ReadOnly,
        VfsError::InvalidHandle(_) => types::ErrorCode::BadDescriptor,
        VfsError::InvalidPath(_) => types::ErrorCode::Invalid,
        VfsError::Io(_) => types::ErrorCode::Io,
    };
    code.into()
}

fn map_time(t: Option<SystemTime>) -> Option<wall_clock::Datetime> {
    let dur = t?.duration_since(UNIX_EPOCH).ok()?;
    Some(wall_clock::Datetime {
        seconds: dur.as_secs(),
        nanoseconds: dur.subsec_nanos(),
    })
}

/// Resource backing `wasi:filesystem/types.descriptor` when `FsPolicy::MountTable` is active.
pub struct VirtualDescriptor {
    pub abs_path: String,
    pub is_dir: bool,
    pub readonly: bool,
    pub backend: Option<(Arc<dyn VirtualFs>, VfsHandle)>,
}

/// Resource backing `wasi:filesystem/types.directory-entry-stream`.
pub struct VirtualDirStream {
    entries: VecDeque<DirEntry>,
}

/// View into `MountTable` + `ResourceTable` for implementing `wasi:filesystem`.
pub struct MountTableView<'a> {
    pub mount_table: &'a Arc<MountTable>,
    pub table: &'a mut ResourceTable,
    pub(crate) control: Arc<WorkerControl>,
    pub(crate) out_of_fuel: &'a mut bool,
}

pub struct MountTableHasData;

impl HasData for MountTableHasData {
    type Data<'a> = MountTableView<'a>;
}

/// Registers custom `wasi:filesystem/types` and `wasi:filesystem/preopens` bindings backed by `MountTable`.
pub fn add_mount_table_to_linker<T: Send + 'static>(
    linker: &mut Linker<T>,
    get: fn(&mut T) -> MountTableView<'_>,
) -> wasmtime::Result<()> {
    linker.allow_shadowing(true);
    types::add_to_linker::<T, MountTableHasData>(linker, get)?;
    preopens::add_to_linker::<T, MountTableHasData>(linker, get)?;
    linker.allow_shadowing(false);
    Ok(())
}

/// Runs an async VFS future synchronously from WASI stream traits without panicking on
/// single-threaded (`current_thread`) Tokio runtimes.
fn run_sync_vfs<F, T>(fut: F) -> T
where
    F: std::future::Future<Output = T> + Send + 'static,
    T: Send + 'static,
{
    let handle = tokio::runtime::Handle::current();
    match handle.runtime_flavor() {
        tokio::runtime::RuntimeFlavor::MultiThread => {
            tokio::task::block_in_place(|| handle.block_on(fut))
        }
        _ => std::thread::spawn(move || handle.block_on(fut))
            .join()
            .expect("vfs sync bridge thread panicked"),
    }
}

/// Buffered `wasi:io/streams.input-stream` reading from a `VirtualFs` file handle.
struct VirtualFileInputStream {
    fs: Arc<dyn VirtualFs>,
    handle: VfsHandle,
    offset: u64,
    eof: bool,
    control: Arc<WorkerControl>,
}

#[async_trait::async_trait]
impl Pollable for VirtualFileInputStream {
    async fn ready(&mut self) {}
}

impl InputStream for VirtualFileInputStream {
    fn read(&mut self, size: usize) -> StreamResult<Bytes> {
        if self.eof {
            return Err(StreamError::Closed);
        }
        let capped = size.min(16 * 1024 * 1024);
        if let Err(trap) = self.control.charge_vfs_read_fuel(capped) {
            return Err(StreamError::Trap(wasmtime::Error::from(trap)));
        }
        let fs = self.fs.clone();
        let handle = self.handle;
        let offset = self.offset;
        let data = run_sync_vfs(async move { fs.read(handle, offset, capped).await })
            .map_err(|e| StreamError::LastOperationFailed(wasmtime::Error::msg(e.to_string())))?;

        if data.is_empty() {
            self.eof = true;
            Err(StreamError::Closed)
        } else {
            self.offset += data.len() as u64;
            Ok(Bytes::from(data))
        }
    }
}

/// Buffered `wasi:io/streams.output-stream` writing to a `VirtualFs` file handle.
struct VirtualFileOutputStream {
    fs: Arc<dyn VirtualFs>,
    handle: VfsHandle,
    offset: u64,
    append: bool,
    control: Arc<WorkerControl>,
}

#[async_trait::async_trait]
impl Pollable for VirtualFileOutputStream {
    async fn ready(&mut self) {}
}

impl OutputStream for VirtualFileOutputStream {
    fn write(&mut self, bytes: Bytes) -> StreamResult<()> {
        if let Err(trap) = self.control.charge_vfs_write_fuel(bytes.len()) {
            return Err(StreamError::Trap(wasmtime::Error::from(trap)));
        }
        let fs = self.fs.clone();
        let handle = self.handle;
        let offset = self.offset;
        let is_append = self.append;
        let n = run_sync_vfs(async move {
            if is_append {
                fs.append(handle, &bytes).await
            } else {
                fs.write(handle, offset, &bytes).await
            }
        })
        .map_err(|e| StreamError::LastOperationFailed(wasmtime::Error::msg(e.to_string())))?;
        if !self.append {
            self.offset += n as u64;
        }
        Ok(())
    }

    fn flush(&mut self) -> StreamResult<()> {
        Ok(())
    }

    fn check_write(&mut self) -> StreamResult<usize> {
        Ok(1024 * 1024)
    }
}

impl preopens::Host for MountTableView<'_> {
    async fn get_directories(
        &mut self,
    ) -> wasmtime::Result<Vec<(Resource<VirtualDescriptor>, String)>> {
        // Expose root `/` preopen (which routes through the entire MountTable),
        // plus explicit top-level mount prefixes if `/` isn't the only mount.
        let mut preopens = Vec::new();
        let root_desc = VirtualDescriptor {
            abs_path: "/".to_string(),
            is_dir: true,
            readonly: false,
            backend: None,
        };
        let root_res = self.table.push(root_desc)?;
        preopens.push((root_res, "/".to_string()));
        Ok(preopens)
    }
}

impl types::Host for MountTableView<'_> {
    fn convert_error_code(&mut self, err: WasiFsError) -> wasmtime::Result<types::ErrorCode> {
        err.downcast()
    }

    async fn filesystem_error_code(
        &mut self,
        _err: Resource<wasmtime::Error>,
    ) -> wasmtime::Result<Option<types::ErrorCode>> {
        Ok(Some(types::ErrorCode::Io))
    }
}

impl types::HostDirectoryEntryStream for MountTableView<'_> {
    async fn read_directory_entry(
        &mut self,
        stream: Resource<VirtualDirStream>,
    ) -> WasiFsResult<Option<types::DirectoryEntry>> {
        let s = self
            .table
            .get_mut(&stream)
            .map_err(WasiFsError::trap)?;
        Ok(s.entries.pop_front().map(|e| types::DirectoryEntry {
            type_: match e.file_type {
                FileType::File => types::DescriptorType::RegularFile,
                FileType::Directory => types::DescriptorType::Directory,
            },
            name: e.name,
        }))
    }

    async fn drop(&mut self, stream: Resource<VirtualDirStream>) -> wasmtime::Result<()> {
        let _ = self.table.delete(stream)?;
        Ok(())
    }
}

impl types::HostDescriptor for MountTableView<'_> {
    async fn read_via_stream(
        &mut self,
        fd: Resource<VirtualDescriptor>,
        offset: types::Filesize,
    ) -> WasiFsResult<Resource<wasmtime_wasi::p2::DynInputStream>> {
        let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
        if desc.is_dir {
            return Err(types::ErrorCode::IsDirectory.into());
        }
        let (fs, handle) = desc
            .backend
            .as_ref()
            .ok_or_else(|| WasiFsError::from(types::ErrorCode::BadDescriptor))?;
        let stream: wasmtime_wasi::p2::DynInputStream = Box::new(VirtualFileInputStream {
            fs: fs.clone(),
            handle: *handle,
            offset,
            eof: false,
            control: self.control.clone(),
        });
        let res = self.table.push(stream).map_err(WasiFsError::trap)?;
        Ok(res)
    }

    async fn write_via_stream(
        &mut self,
        fd: Resource<VirtualDescriptor>,
        offset: types::Filesize,
    ) -> WasiFsResult<Resource<wasmtime_wasi::p2::DynOutputStream>> {
        let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
        if desc.readonly {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        if desc.is_dir {
            return Err(types::ErrorCode::IsDirectory.into());
        }
        let (fs, handle) = desc
            .backend
            .as_ref()
            .ok_or_else(|| WasiFsError::from(types::ErrorCode::BadDescriptor))?;
        let stream: wasmtime_wasi::p2::DynOutputStream = Box::new(VirtualFileOutputStream {
            fs: fs.clone(),
            handle: *handle,
            offset,
            append: false,
            control: self.control.clone(),
        });
        let res = self.table.push(stream).map_err(WasiFsError::trap)?;
        Ok(res)
    }

    async fn append_via_stream(
        &mut self,
        fd: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<Resource<wasmtime_wasi::p2::DynOutputStream>> {
        let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
        if desc.readonly {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        if desc.is_dir {
            return Err(types::ErrorCode::IsDirectory.into());
        }
        let (fs, handle) = desc
            .backend
            .as_ref()
            .ok_or_else(|| WasiFsError::from(types::ErrorCode::BadDescriptor))?;
        let stream: wasmtime_wasi::p2::DynOutputStream = Box::new(VirtualFileOutputStream {
            fs: fs.clone(),
            handle: *handle,
            offset: 0,
            append: true,
            control: self.control.clone(),
        });
        let res = self.table.push(stream).map_err(WasiFsError::trap)?;
        Ok(res)
    }

    async fn advise(
        &mut self,
        _fd: Resource<VirtualDescriptor>,
        _offset: types::Filesize,
        _len: types::Filesize,
        _advice: types::Advice,
    ) -> WasiFsResult<()> {
        Ok(())
    }

    async fn sync_data(&mut self, _fd: Resource<VirtualDescriptor>) -> WasiFsResult<()> {
        Ok(())
    }

    async fn get_flags(
        &mut self,
        fd: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<types::DescriptorFlags> {
        let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
        let mut flags = types::DescriptorFlags::READ;
        if !desc.readonly {
            flags |= types::DescriptorFlags::WRITE | types::DescriptorFlags::MUTATE_DIRECTORY;
        }
        Ok(flags)
    }

    async fn get_type(
        &mut self,
        fd: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<types::DescriptorType> {
        let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
        Ok(if desc.is_dir {
            types::DescriptorType::Directory
        } else {
            types::DescriptorType::RegularFile
        })
    }

    async fn set_size(
        &mut self,
        fd: Resource<VirtualDescriptor>,
        size: types::Filesize,
    ) -> WasiFsResult<()> {
        let (fs, handle) = {
            let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
            if desc.readonly {
                return Err(types::ErrorCode::ReadOnly.into());
            }
            if desc.is_dir {
                return Err(types::ErrorCode::IsDirectory.into());
            }
            let (fs, h) = desc
                .backend
                .as_ref()
                .ok_or_else(|| WasiFsError::from(types::ErrorCode::BadDescriptor))?;
            (fs.clone(), *h)
        };
        if let Err(trap) = self
            .control
            .charge_vfs_write_fuel(usize::try_from(size).unwrap_or(usize::MAX).min(16 * 1024 * 1024))
        {
            *self.out_of_fuel = true;
            return Err(WasiFsError::trap(wasmtime::Error::from(trap)));
        }
        fs.set_size(handle, size).await.map_err(map_err)?;
        Ok(())
    }

    async fn set_times(
        &mut self,
        fd: Resource<VirtualDescriptor>,
        _atim: types::NewTimestamp,
        _mtim: types::NewTimestamp,
    ) -> WasiFsResult<()> {
        let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
        if desc.readonly {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        Ok(())
    }

    async fn read(
        &mut self,
        fd: Resource<VirtualDescriptor>,
        len: types::Filesize,
        offset: types::Filesize,
    ) -> WasiFsResult<(Vec<u8>, bool)> {
        let (fs, handle) = {
            let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
            if desc.is_dir {
                return Err(types::ErrorCode::IsDirectory.into());
            }
            let (fs, h) = desc
                .backend
                .as_ref()
                .ok_or_else(|| WasiFsError::from(types::ErrorCode::BadDescriptor))?;
            (fs.clone(), *h)
        };
        let read_len = usize::try_from(len).unwrap_or(usize::MAX).min(16 * 1024 * 1024);
        if let Err(trap) = self.control.charge_vfs_read_fuel(read_len) {
            *self.out_of_fuel = true;
            return Err(WasiFsError::trap(wasmtime::Error::from(trap)));
        }
        let buf = fs
            .read(handle, offset, read_len)
            .await
            .map_err(map_err)?;
        let eof = buf.is_empty();
        Ok((buf, eof))
    }

    async fn write(
        &mut self,
        fd: Resource<VirtualDescriptor>,
        buf: Vec<u8>,
        offset: types::Filesize,
    ) -> WasiFsResult<types::Filesize> {
        let (fs, handle) = {
            let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
            if desc.readonly {
                return Err(types::ErrorCode::ReadOnly.into());
            }
            if desc.is_dir {
                return Err(types::ErrorCode::IsDirectory.into());
            }
            let (fs, h) = desc
                .backend
                .as_ref()
                .ok_or_else(|| WasiFsError::from(types::ErrorCode::BadDescriptor))?;
            (fs.clone(), *h)
        };
        if let Err(trap) = self.control.charge_vfs_write_fuel(buf.len()) {
            *self.out_of_fuel = true;
            return Err(WasiFsError::trap(wasmtime::Error::from(trap)));
        }
        let n = fs.write(handle, offset, &buf).await.map_err(map_err)?;
        Ok(n as u64)
    }

    async fn read_directory(
        &mut self,
        fd: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<Resource<VirtualDirStream>> {
        let abs_path = {
            let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            desc.abs_path.clone()
        };
        let entries = self.mount_table.readdir(&abs_path).await.map_err(map_err)?;
        let res = self
            .table
            .push(VirtualDirStream {
                entries: entries.into(),
            })
            .map_err(WasiFsError::trap)?;
        Ok(res)
    }

    async fn sync(&mut self, _fd: Resource<VirtualDescriptor>) -> WasiFsResult<()> {
        Ok(())
    }

    async fn create_directory_at(
        &mut self,
        fd: Resource<VirtualDescriptor>,
        path: String,
    ) -> WasiFsResult<()> {
        let base = {
            let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            if desc.readonly {
                return Err(types::ErrorCode::ReadOnly.into());
            }
            desc.abs_path.clone()
        };
        if let Err(trap) = self.control.charge_vfs_op_fuel() {
            *self.out_of_fuel = true;
            return Err(WasiFsError::trap(wasmtime::Error::from(trap)));
        }
        let full = join_virtual_path(&base, &path).map_err(map_err)?;
        self.mount_table.create_dir(&full).await.map_err(map_err)?;
        Ok(())
    }

    async fn stat(
        &mut self,
        fd: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<types::DescriptorStat> {
        let abs_path = {
            let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
            desc.abs_path.clone()
        };
        let st = self.mount_table.stat(&abs_path).await.map_err(map_err)?;
        Ok(types::DescriptorStat {
            type_: match st.file_type {
                FileType::File => types::DescriptorType::RegularFile,
                FileType::Directory => types::DescriptorType::Directory,
            },
            link_count: 1,
            size: st.size,
            data_access_timestamp: map_time(st.accessed),
            data_modification_timestamp: map_time(st.modified),
            status_change_timestamp: map_time(st.modified),
        })
    }

    async fn stat_at(
        &mut self,
        fd: Resource<VirtualDescriptor>,
        _path_flags: types::PathFlags,
        path: String,
    ) -> WasiFsResult<types::DescriptorStat> {
        let base = {
            let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            desc.abs_path.clone()
        };
        let full = join_virtual_path(&base, &path).map_err(map_err)?;
        let st = self.mount_table.stat(&full).await.map_err(map_err)?;
        Ok(types::DescriptorStat {
            type_: match st.file_type {
                FileType::File => types::DescriptorType::RegularFile,
                FileType::Directory => types::DescriptorType::Directory,
            },
            link_count: 1,
            size: st.size,
            data_access_timestamp: map_time(st.accessed),
            data_modification_timestamp: map_time(st.modified),
            status_change_timestamp: map_time(st.modified),
        })
    }

    async fn set_times_at(
        &mut self,
        fd: Resource<VirtualDescriptor>,
        _path_flags: types::PathFlags,
        path: String,
        _atim: types::NewTimestamp,
        _mtim: types::NewTimestamp,
    ) -> WasiFsResult<()> {
        let base = {
            let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            if desc.readonly {
                return Err(types::ErrorCode::ReadOnly.into());
            }
            desc.abs_path.clone()
        };
        let _full = join_virtual_path(&base, &path).map_err(map_err)?;
        Ok(())
    }

    async fn link_at(
        &mut self,
        _fd: Resource<VirtualDescriptor>,
        _old_path_flags: types::PathFlags,
        _old_path: String,
        _new_descriptor: Resource<VirtualDescriptor>,
        _new_path: String,
    ) -> WasiFsResult<()> {
        Err(types::ErrorCode::Unsupported.into())
    }

    async fn open_at(
        &mut self,
        fd: Resource<VirtualDescriptor>,
        _path_flags: types::PathFlags,
        path: String,
        oflags: types::OpenFlags,
        dflags: types::DescriptorFlags,
    ) -> WasiFsResult<Resource<VirtualDescriptor>> {
        let (base, parent_readonly) = {
            let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            (desc.abs_path.clone(), desc.readonly)
        };
        if let Err(trap) = self.control.charge_vfs_op_fuel() {
            *self.out_of_fuel = true;
            return Err(WasiFsError::trap(wasmtime::Error::from(trap)));
        }
        let full = join_virtual_path(&base, &path).map_err(map_err)?;
        let norm = normalize_virtual_path(&full).map_err(map_err)?;

        let want_write = dflags.contains(types::DescriptorFlags::WRITE)
            || dflags.contains(types::DescriptorFlags::MUTATE_DIRECTORY)
            || oflags.contains(types::OpenFlags::CREATE)
            || oflags.contains(types::OpenFlags::TRUNCATE);
        let want_dir = oflags.contains(types::OpenFlags::DIRECTORY);

        if parent_readonly && want_write {
            return Err(types::ErrorCode::ReadOnly.into());
        }

        // Synthetic ancestor directories (e.g. `/` when only `/public` is mounted).
        if self.mount_table.resolve(&norm).is_err() {
            if !self.mount_table.synthetic_children(&norm).is_empty() && !want_write {
                let res = self
                    .table
                    .push(VirtualDescriptor {
                        abs_path: norm,
                        is_dir: true,
                        readonly: true,
                        backend: None,
                    })
                    .map_err(WasiFsError::trap)?;
                return Ok(res);
            }
            return Err(types::ErrorCode::NoEntry.into());
        }

        let (entry, rel) = self.mount_table.resolve(&norm).map_err(map_err)?;
        if entry.readonly && want_write {
            return Err(types::ErrorCode::ReadOnly.into());
        }

        // Check exclusive flag.
        if oflags.contains(types::OpenFlags::EXCLUSIVE) && entry.fs.stat(&rel).await.is_ok() {
            return Err(types::ErrorCode::Exist.into());
        }

        let vflags = VfsOpenFlags {
            read: dflags.contains(types::DescriptorFlags::READ) || !want_write,
            write: want_write,
            create: oflags.contains(types::OpenFlags::CREATE),
            truncate: oflags.contains(types::OpenFlags::TRUNCATE),
            append: false,
            directory: want_dir,
        };

        let handle = entry.fs.open(&rel, vflags).await.map_err(map_err)?;
        let st = match entry.fs.stat(&rel).await {
            Ok(st) => st,
            Err(e) => {
                let _ = entry.fs.close(handle).await;
                return Err(map_err(e));
            }
        };
        let is_dir = st.file_type == FileType::Directory;
        if want_dir && !is_dir {
            let _ = entry.fs.close(handle).await;
            return Err(types::ErrorCode::NotDirectory.into());
        }
        let desc = VirtualDescriptor {
            abs_path: norm,
            is_dir,
            readonly: parent_readonly || entry.readonly || !want_write,
            backend: Some((entry.fs.clone(), handle)),
        };
        match self.table.push(desc) {
            Ok(res) => Ok(res),
            Err(e) => {
                let _ = entry.fs.close(handle).await;
                Err(WasiFsError::trap(e))
            }
        }
    }

    async fn readlink_at(
        &mut self,
        fd: Resource<VirtualDescriptor>,
        path: String,
    ) -> WasiFsResult<String> {
        let base = {
            let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            desc.abs_path.clone()
        };
        let full = join_virtual_path(&base, &path).map_err(map_err)?;
        // Verify path exists (`NoEntry` if missing); MountTable forbids symlinks, so POSIX/WASI
        // `readlink` on an existing non-symlink returns `Invalid` (`EINVAL`), allowing guest
        // `std::fs::canonicalize` to succeed cleanly!
        let _ = self.mount_table.stat(&full).await.map_err(map_err)?;
        Err(types::ErrorCode::Invalid.into())
    }

    async fn remove_directory_at(
        &mut self,
        fd: Resource<VirtualDescriptor>,
        path: String,
    ) -> WasiFsResult<()> {
        let base = {
            let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            if desc.readonly {
                return Err(types::ErrorCode::ReadOnly.into());
            }
            desc.abs_path.clone()
        };
        let full = join_virtual_path(&base, &path).map_err(map_err)?;
        let st = self.mount_table.stat(&full).await.map_err(map_err)?;
        if st.file_type != FileType::Directory {
            return Err(types::ErrorCode::NotDirectory.into());
        }
        self.mount_table.remove(&full).await.map_err(map_err)?;
        Ok(())
    }

    async fn rename_at(
        &mut self,
        _fd: Resource<VirtualDescriptor>,
        _old_path: String,
        _new_fd: Resource<VirtualDescriptor>,
        _new_path: String,
    ) -> WasiFsResult<()> {
        Err(types::ErrorCode::Unsupported.into())
    }

    async fn symlink_at(
        &mut self,
        _fd: Resource<VirtualDescriptor>,
        _src_path: String,
        _dest_path: String,
    ) -> WasiFsResult<()> {
        Err(types::ErrorCode::Unsupported.into())
    }

    async fn unlink_file_at(
        &mut self,
        fd: Resource<VirtualDescriptor>,
        path: String,
    ) -> WasiFsResult<()> {
        let base = {
            let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            if desc.readonly {
                return Err(types::ErrorCode::ReadOnly.into());
            }
            desc.abs_path.clone()
        };
        let full = join_virtual_path(&base, &path).map_err(map_err)?;
        let st = self.mount_table.stat(&full).await.map_err(map_err)?;
        if st.file_type == FileType::Directory {
            return Err(types::ErrorCode::IsDirectory.into());
        }
        self.mount_table.remove(&full).await.map_err(map_err)?;
        Ok(())
    }

    async fn is_same_object(
        &mut self,
        a: Resource<VirtualDescriptor>,
        b: Resource<VirtualDescriptor>,
    ) -> wasmtime::Result<bool> {
        let da = self.table.get(&a)?;
        let db = self.table.get(&b)?;
        Ok(da.abs_path == db.abs_path)
    }

    async fn metadata_hash(
        &mut self,
        fd: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<types::MetadataHashValue> {
        let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
        Ok(hash_path(&desc.abs_path))
    }

    async fn metadata_hash_at(
        &mut self,
        fd: Resource<VirtualDescriptor>,
        _path_flags: types::PathFlags,
        path: String,
    ) -> WasiFsResult<types::MetadataHashValue> {
        let base = {
            let desc = self.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            desc.abs_path.clone()
        };
        let full = join_virtual_path(&base, &path).map_err(map_err)?;
        Ok(hash_path(&full))
    }

    async fn drop(&mut self, fd: Resource<VirtualDescriptor>) -> wasmtime::Result<()> {
        let desc = self.table.delete(fd)?;
        if let Some((fs, handle)) = desc.backend {
            let _ = fs.close(handle).await;
        }
        Ok(())
    }
}

fn hash_path(path: &str) -> types::MetadataHashValue {
    use std::hash::{Hash, Hasher};
    let mut h = std::collections::hash_map::DefaultHasher::new();
    path.hash(&mut h);
    types::MetadataHashValue {
        lower: h.finish(),
        upper: path.len() as u64,
    }
}
