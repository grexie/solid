use crate::supervisor::{apply_pending_fuel, consume_host_fuel, WorkerControl, WorkerState};
use crate::vfs::{
    join_virtual_path, normalize_virtual_path, DirEntry, FileType, FsError as VfsError, MountTable,
    OpenFlags as VfsOpenFlags, VfsHandle, VirtualFs,
};
use bytes::Bytes;
use std::collections::VecDeque;
use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};
use wasmtime::component::{Access, HasData, HasSelf, Linker, Resource, ResourceTable};
use wasmtime::{AsContextMut, Trap};
use wasmtime_wasi::clocks::WasiClocksView;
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
        imports: {
            default: async | trappable | store,
            "wasi:filesystem/types.[drop]descriptor": async,
            "wasi:filesystem/types.[drop]directory-entry-stream": async,
        },
        with: {
            "wasi:io": wasmtime_wasi::p2::bindings::io,
            "wasi:clocks": wasmtime_wasi::p2::bindings::clocks,
            "wasi:filesystem/types.descriptor": crate::vfs::wasi_adapter::VirtualDescriptor,
            "wasi:filesystem/types.directory-entry-stream": crate::vfs::wasi_adapter::VirtualDirStream,
        },
    });
}

pub mod fuel_sync_bindings {
    wasmtime::component::bindgen!({
        path: "wit/wasi-fs",
        world: "fuel-sync-wasi",
        trappable_error_type: {
            "wasi:io/streams.stream-error" => wasmtime_wasi::p2::StreamError,
        },
        imports: {
            default: async | trappable | store,
            "wasi:io/streams.[drop]input-stream": async,
            "wasi:io/streams.[drop]output-stream": async,
            "wasi:io/poll.[drop]pollable": async,
        },
        with: {
            "wasi:io/error": wasmtime_wasi::p2::bindings::io::error,
            "wasi:io/poll.pollable": wasmtime_wasi::p2::DynPollable,
            "wasi:io/streams.input-stream": wasmtime_wasi::p2::DynInputStream,
            "wasi:io/streams.output-stream": wasmtime_wasi::p2::DynOutputStream,
        },
    });
}

use bindings::wasi::filesystem::{preopens, types};
use fuel_sync_bindings::wasi::clocks::monotonic_clock as fs_monotonic_clock;
use fuel_sync_bindings::wasi::io::{poll as fs_poll, streams as fs_streams};

pub type WasiFsError = TrappableError<types::ErrorCode>;
pub type WasiFsResult<T> = Result<T, WasiFsError>;

const VFS_OP_FUEL: u64 = 250;

fn vfs_read_fuel(bytes: usize) -> u64 {
    let kib = bytes.div_ceil(1024) as u64;
    200u64.saturating_add(kib.saturating_mul(25))
}

fn vfs_write_fuel(bytes: usize) -> u64 {
    let kib = bytes.div_ceil(1024) as u64;
    500u64.saturating_add(kib.saturating_mul(100))
}

fn debit_vfs_fuel(
    host: &mut Access<'_, WorkerState, MountTableHasData>,
    cost: u64,
) -> Result<(), WasiFsError> {
    let mut store = host.as_context_mut();
    consume_host_fuel(&mut store, cost).map_err(WasiFsError::trap)
}

fn sync_store_fuel(
    store: &mut wasmtime::StoreContextMut<'_, WorkerState>,
) -> wasmtime::Result<()> {
    apply_pending_fuel(store);
    if store.data().out_of_fuel {
        return Err(wasmtime::Error::from(Trap::OutOfFuel));
    }
    Ok(())
}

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
}

pub struct MountTableHasData;

impl HasData for MountTableHasData {
    type Data<'a> = MountTableView<'a>;
}

/// Registers custom `wasi:filesystem/types` and `wasi:filesystem/preopens` bindings backed by
/// `MountTable`, debiting fuel directly from `StoreContextMut<'_, WorkerState>` (`SOLID-015`/`SOLID-016`).
pub fn add_mount_table_to_linker(
    linker: &mut Linker<WorkerState>,
    get: fn(&mut WorkerState) -> MountTableView<'_>,
) -> wasmtime::Result<()> {
    linker.allow_shadowing(true);
    types::add_to_linker::<WorkerState, MountTableHasData>(linker, get)?;
    preopens::add_to_linker::<WorkerState, MountTableHasData>(linker, get)?;
    linker.allow_shadowing(false);
    Ok(())
}

/// Wraps `wasi:io/streams`, `wasi:io/poll`, and `wasi:clocks/monotonic-clock` so every WASI
/// I/O, poll, and clock hostcall immediately synchronizes `pending_fuel_debit` and live
/// `pending_fuel_add` into the running Wasmtime `Store` before returning to Wasm (`SOLID-015`).
pub fn add_fuel_sync_wasi_to_linker(linker: &mut Linker<WorkerState>) -> wasmtime::Result<()> {
    linker.allow_shadowing(true);
    fs_streams::add_to_linker::<WorkerState, HasSelf<WorkerState>>(linker, |s| s)?;
    fs_poll::add_to_linker::<WorkerState, HasSelf<WorkerState>>(linker, |s| s)?;
    fs_monotonic_clock::add_to_linker::<WorkerState, HasSelf<WorkerState>>(linker, |s| s)?;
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

impl preopens::Host for MountTableView<'_> {}

impl preopens::HostWithStore<WorkerState> for MountTableHasData {
    async fn get_directories(
        mut host: Access<'_, WorkerState, Self>,
    ) -> wasmtime::Result<Vec<(Resource<VirtualDescriptor>, String)>> {
        sync_store_fuel(&mut host.as_context_mut())?;
        let view = host.get();
        let mut preopens = Vec::new();
        let root_desc = VirtualDescriptor {
            abs_path: "/".to_string(),
            is_dir: true,
            readonly: false,
            backend: None,
        };
        let root_res = view.table.push(root_desc)?;
        preopens.push((root_res, "/".to_string()));
        Ok(preopens)
    }
}

impl types::Host for MountTableView<'_> {
    fn convert_error_code(&mut self, err: WasiFsError) -> wasmtime::Result<types::ErrorCode> {
        err.downcast()
    }
}

impl types::HostWithStore<WorkerState> for MountTableHasData {
    async fn filesystem_error_code(
        mut host: Access<'_, WorkerState, Self>,
        _err: Resource<wasmtime::Error>,
    ) -> wasmtime::Result<Option<types::ErrorCode>> {
        sync_store_fuel(&mut host.as_context_mut())?;
        Ok(Some(types::ErrorCode::Io))
    }
}

impl types::HostDirectoryEntryStream for MountTableView<'_> {
    async fn drop(&mut self, stream: Resource<VirtualDirStream>) -> wasmtime::Result<()> {
        let _ = self.table.delete(stream)?;
        Ok(())
    }
}

impl types::HostDirectoryEntryStreamWithStore<WorkerState> for MountTableHasData {
    async fn read_directory_entry(
        mut host: Access<'_, WorkerState, Self>,
        stream: Resource<VirtualDirStream>,
    ) -> WasiFsResult<Option<types::DirectoryEntry>> {
        debit_vfs_fuel(&mut host, 50)?;
        let view = host.get();
        let s = view.table.get_mut(&stream).map_err(WasiFsError::trap)?;
        Ok(s.entries.pop_front().map(|e| types::DirectoryEntry {
            type_: match e.file_type {
                FileType::File => types::DescriptorType::RegularFile,
                FileType::Directory => types::DescriptorType::Directory,
            },
            name: e.name,
        }))
    }
}

impl types::HostDescriptor for MountTableView<'_> {
    async fn drop(&mut self, fd: Resource<VirtualDescriptor>) -> wasmtime::Result<()> {
        let desc = self.table.delete(fd)?;
        if let Some((fs, handle)) = desc.backend {
            let _ = fs.close(handle).await;
        }
        Ok(())
    }
}

impl types::HostDescriptorWithStore<WorkerState> for MountTableHasData {
    async fn read_via_stream(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
        offset: types::Filesize,
    ) -> WasiFsResult<Resource<wasmtime_wasi::p2::DynInputStream>> {
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        let view = host.get();
        let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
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
            control: view.control.clone(),
        });
        let res = view.table.push(stream).map_err(WasiFsError::trap)?;
        Ok(res)
    }

    async fn write_via_stream(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
        offset: types::Filesize,
    ) -> WasiFsResult<Resource<wasmtime_wasi::p2::DynOutputStream>> {
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        let view = host.get();
        let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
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
            control: view.control.clone(),
        });
        let res = view.table.push(stream).map_err(WasiFsError::trap)?;
        Ok(res)
    }

    async fn append_via_stream(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<Resource<wasmtime_wasi::p2::DynOutputStream>> {
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        let view = host.get();
        let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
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
            control: view.control.clone(),
        });
        let res = view.table.push(stream).map_err(WasiFsError::trap)?;
        Ok(res)
    }

    async fn advise(
        mut host: Access<'_, WorkerState, Self>,
        _fd: Resource<VirtualDescriptor>,
        _offset: types::Filesize,
        _len: types::Filesize,
        _advice: types::Advice,
    ) -> WasiFsResult<()> {
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        Ok(())
    }

    async fn sync_data(
        mut host: Access<'_, WorkerState, Self>,
        _fd: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<()> {
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        Ok(())
    }

    async fn get_flags(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<types::DescriptorFlags> {
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        let view = host.get();
        let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
        let mut flags = types::DescriptorFlags::READ;
        if !desc.readonly {
            flags |= types::DescriptorFlags::WRITE | types::DescriptorFlags::MUTATE_DIRECTORY;
        }
        Ok(flags)
    }

    async fn get_type(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<types::DescriptorType> {
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        let view = host.get();
        let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
        Ok(if desc.is_dir {
            types::DescriptorType::Directory
        } else {
            types::DescriptorType::RegularFile
        })
    }

    async fn set_size(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
        size: types::Filesize,
    ) -> WasiFsResult<()> {
        let (fs, handle) = {
            let view = host.get();
            let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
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
        let capped = usize::try_from(size).unwrap_or(usize::MAX).min(16 * 1024 * 1024);
        debit_vfs_fuel(&mut host, vfs_write_fuel(capped))?;
        fs.set_size(handle, size).await.map_err(map_err)?;
        Ok(())
    }

    async fn set_times(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
        _atim: types::NewTimestamp,
        _mtim: types::NewTimestamp,
    ) -> WasiFsResult<()> {
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        let view = host.get();
        let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
        if desc.readonly {
            return Err(types::ErrorCode::ReadOnly.into());
        }
        Ok(())
    }

    async fn read(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
        len: types::Filesize,
        offset: types::Filesize,
    ) -> WasiFsResult<(Vec<u8>, bool)> {
        let (fs, handle) = {
            let view = host.get();
            let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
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
        debit_vfs_fuel(&mut host, vfs_read_fuel(read_len))?;
        let buf = fs
            .read(handle, offset, read_len)
            .await
            .map_err(map_err)?;
        let eof = buf.is_empty();
        Ok((buf, eof))
    }

    async fn write(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
        buf: Vec<u8>,
        offset: types::Filesize,
    ) -> WasiFsResult<types::Filesize> {
        let (fs, handle) = {
            let view = host.get();
            let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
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
        debit_vfs_fuel(&mut host, vfs_write_fuel(buf.len()))?;
        let n = fs.write(handle, offset, &buf).await.map_err(map_err)?;
        Ok(n as u64)
    }

    async fn read_directory(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<Resource<VirtualDirStream>> {
        let (abs_path, mt) = {
            let view = host.get();
            let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            (desc.abs_path.clone(), view.mount_table.clone())
        };
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        let entries = mt.readdir(&abs_path).await.map_err(map_err)?;
        let view = host.get();
        let res = view
            .table
            .push(VirtualDirStream {
                entries: entries.into(),
            })
            .map_err(WasiFsError::trap)?;
        Ok(res)
    }

    async fn sync(
        mut host: Access<'_, WorkerState, Self>,
        _fd: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<()> {
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        Ok(())
    }

    async fn create_directory_at(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
        path: String,
    ) -> WasiFsResult<()> {
        let (base, mt) = {
            let view = host.get();
            let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            if desc.readonly {
                return Err(types::ErrorCode::ReadOnly.into());
            }
            (desc.abs_path.clone(), view.mount_table.clone())
        };
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        let full = join_virtual_path(&base, &path).map_err(map_err)?;
        mt.create_dir(&full).await.map_err(map_err)?;
        Ok(())
    }

    async fn stat(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<types::DescriptorStat> {
        let (abs_path, mt) = {
            let view = host.get();
            let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
            (desc.abs_path.clone(), view.mount_table.clone())
        };
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        let st = mt.stat(&abs_path).await.map_err(map_err)?;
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
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
        _path_flags: types::PathFlags,
        path: String,
    ) -> WasiFsResult<types::DescriptorStat> {
        let (base, mt) = {
            let view = host.get();
            let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            (desc.abs_path.clone(), view.mount_table.clone())
        };
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        let full = join_virtual_path(&base, &path).map_err(map_err)?;
        let st = mt.stat(&full).await.map_err(map_err)?;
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
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
        _path_flags: types::PathFlags,
        path: String,
        _atim: types::NewTimestamp,
        _mtim: types::NewTimestamp,
    ) -> WasiFsResult<()> {
        let base = {
            let view = host.get();
            let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            if desc.readonly {
                return Err(types::ErrorCode::ReadOnly.into());
            }
            desc.abs_path.clone()
        };
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        let _full = join_virtual_path(&base, &path).map_err(map_err)?;
        Ok(())
    }

    async fn link_at(
        mut host: Access<'_, WorkerState, Self>,
        _fd: Resource<VirtualDescriptor>,
        _old_path_flags: types::PathFlags,
        _old_path: String,
        _new_descriptor: Resource<VirtualDescriptor>,
        _new_path: String,
    ) -> WasiFsResult<()> {
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        Err(types::ErrorCode::Unsupported.into())
    }

    async fn open_at(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
        _path_flags: types::PathFlags,
        path: String,
        oflags: types::OpenFlags,
        dflags: types::DescriptorFlags,
    ) -> WasiFsResult<Resource<VirtualDescriptor>> {
        let (base, parent_readonly, mt) = {
            let view = host.get();
            let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            (desc.abs_path.clone(), desc.readonly, view.mount_table.clone())
        };
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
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
        if mt.resolve(&norm).is_err() {
            if !mt.synthetic_children(&norm).is_empty() && !want_write {
                let view = host.get();
                let res = view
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

        let (entry, rel) = mt.resolve(&norm).map_err(map_err)?;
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
        let view = host.get();
        match view.table.push(desc) {
            Ok(res) => Ok(res),
            Err(e) => {
                let _ = entry.fs.close(handle).await;
                Err(WasiFsError::trap(e))
            }
        }
    }

    async fn readlink_at(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
        path: String,
    ) -> WasiFsResult<String> {
        let (base, mt) = {
            let view = host.get();
            let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            (desc.abs_path.clone(), view.mount_table.clone())
        };
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        let full = join_virtual_path(&base, &path).map_err(map_err)?;
        let _ = mt.stat(&full).await.map_err(map_err)?;
        Err(types::ErrorCode::Invalid.into())
    }

    async fn remove_directory_at(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
        path: String,
    ) -> WasiFsResult<()> {
        let (base, mt) = {
            let view = host.get();
            let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            if desc.readonly {
                return Err(types::ErrorCode::ReadOnly.into());
            }
            (desc.abs_path.clone(), view.mount_table.clone())
        };
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        let full = join_virtual_path(&base, &path).map_err(map_err)?;
        let st = mt.stat(&full).await.map_err(map_err)?;
        if st.file_type != FileType::Directory {
            return Err(types::ErrorCode::NotDirectory.into());
        }
        mt.remove(&full).await.map_err(map_err)?;
        Ok(())
    }

    async fn rename_at(
        mut host: Access<'_, WorkerState, Self>,
        _fd: Resource<VirtualDescriptor>,
        _old_path: String,
        _new_fd: Resource<VirtualDescriptor>,
        _new_path: String,
    ) -> WasiFsResult<()> {
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        Err(types::ErrorCode::Unsupported.into())
    }

    async fn symlink_at(
        mut host: Access<'_, WorkerState, Self>,
        _fd: Resource<VirtualDescriptor>,
        _src_path: String,
        _dest_path: String,
    ) -> WasiFsResult<()> {
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        Err(types::ErrorCode::Unsupported.into())
    }

    async fn unlink_file_at(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
        path: String,
    ) -> WasiFsResult<()> {
        let (base, mt) = {
            let view = host.get();
            let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            if desc.readonly {
                return Err(types::ErrorCode::ReadOnly.into());
            }
            (desc.abs_path.clone(), view.mount_table.clone())
        };
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        let full = join_virtual_path(&base, &path).map_err(map_err)?;
        let st = mt.stat(&full).await.map_err(map_err)?;
        if st.file_type == FileType::Directory {
            return Err(types::ErrorCode::IsDirectory.into());
        }
        mt.remove(&full).await.map_err(map_err)?;
        Ok(())
    }

    async fn is_same_object(
        mut host: Access<'_, WorkerState, Self>,
        a: Resource<VirtualDescriptor>,
        b: Resource<VirtualDescriptor>,
    ) -> wasmtime::Result<bool> {
        sync_store_fuel(&mut host.as_context_mut())?;
        let view = host.get();
        let da = view.table.get(&a)?;
        let db = view.table.get(&b)?;
        Ok(da.abs_path == db.abs_path)
    }

    async fn metadata_hash(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
    ) -> WasiFsResult<types::MetadataHashValue> {
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        let view = host.get();
        let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
        Ok(hash_path(&desc.abs_path))
    }

    async fn metadata_hash_at(
        mut host: Access<'_, WorkerState, Self>,
        fd: Resource<VirtualDescriptor>,
        _path_flags: types::PathFlags,
        path: String,
    ) -> WasiFsResult<types::MetadataHashValue> {
        let base = {
            let view = host.get();
            let desc = view.table.get(&fd).map_err(WasiFsError::trap)?;
            if !desc.is_dir {
                return Err(types::ErrorCode::NotDirectory.into());
            }
            desc.abs_path.clone()
        };
        debit_vfs_fuel(&mut host, VFS_OP_FUEL)?;
        let full = join_virtual_path(&base, &path).map_err(map_err)?;
        Ok(hash_path(&full))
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

// ---------------------------------------------------------------------------
// Fuel-syncing wrappers for `wasi:io/streams`, `wasi:io/poll`, and
// `wasi:clocks/monotonic-clock` (`SOLID-015`).
// ---------------------------------------------------------------------------

impl fs_streams::Host for WorkerState {
    fn convert_stream_error(
        &mut self,
        err: StreamError,
    ) -> wasmtime::Result<fs_streams::StreamError> {
        match err {
            StreamError::Closed => Ok(fs_streams::StreamError::Closed),
            StreamError::LastOperationFailed(e) => Ok(
                fs_streams::StreamError::LastOperationFailed(self.table.push(e)?),
            ),
            StreamError::Trap(e) => Err(e),
        }
    }
}

impl fs_streams::HostInputStream for WorkerState {
    async fn drop(
        &mut self,
        stream: Resource<wasmtime_wasi::p2::DynInputStream>,
    ) -> wasmtime::Result<()> {
        wasmtime_wasi::p2::bindings::io::streams::HostInputStream::drop(&mut self.table, stream)
            .await
    }
}

impl fs_streams::HostInputStreamWithStore<WorkerState> for HasSelf<WorkerState> {
    async fn read(
        mut host: Access<'_, WorkerState, Self>,
        stream: Resource<wasmtime_wasi::p2::DynInputStream>,
        len: u64,
    ) -> StreamResult<Vec<u8>> {
        let res = wasmtime_wasi::p2::bindings::io::streams::HostInputStream::read(
            &mut host.data_mut().table,
            stream,
            len,
        );
        sync_store_fuel(&mut host.as_context_mut()).map_err(StreamError::Trap)?;
        res
    }

    async fn blocking_read(
        mut host: Access<'_, WorkerState, Self>,
        stream: Resource<wasmtime_wasi::p2::DynInputStream>,
        len: u64,
    ) -> StreamResult<Vec<u8>> {
        let res = wasmtime_wasi::p2::bindings::io::streams::HostInputStream::blocking_read(
            &mut host.data_mut().table,
            stream,
            len,
        )
        .await;
        sync_store_fuel(&mut host.as_context_mut()).map_err(StreamError::Trap)?;
        res
    }

    async fn skip(
        mut host: Access<'_, WorkerState, Self>,
        stream: Resource<wasmtime_wasi::p2::DynInputStream>,
        len: u64,
    ) -> StreamResult<u64> {
        let res = wasmtime_wasi::p2::bindings::io::streams::HostInputStream::skip(
            &mut host.data_mut().table,
            stream,
            len,
        );
        sync_store_fuel(&mut host.as_context_mut()).map_err(StreamError::Trap)?;
        res
    }

    async fn blocking_skip(
        mut host: Access<'_, WorkerState, Self>,
        stream: Resource<wasmtime_wasi::p2::DynInputStream>,
        len: u64,
    ) -> StreamResult<u64> {
        let res = wasmtime_wasi::p2::bindings::io::streams::HostInputStream::blocking_skip(
            &mut host.data_mut().table,
            stream,
            len,
        )
        .await;
        sync_store_fuel(&mut host.as_context_mut()).map_err(StreamError::Trap)?;
        res
    }

    async fn subscribe(
        mut host: Access<'_, WorkerState, Self>,
        stream: Resource<wasmtime_wasi::p2::DynInputStream>,
    ) -> wasmtime::Result<Resource<wasmtime_wasi::p2::DynPollable>> {
        let res = wasmtime_wasi::p2::bindings::io::streams::HostInputStream::subscribe(
            &mut host.data_mut().table,
            stream,
        );
        sync_store_fuel(&mut host.as_context_mut())?;
        res
    }
}

impl fs_streams::HostOutputStream for WorkerState {
    async fn drop(
        &mut self,
        stream: Resource<wasmtime_wasi::p2::DynOutputStream>,
    ) -> wasmtime::Result<()> {
        wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::drop(&mut self.table, stream)
            .await
    }
}

impl fs_streams::HostOutputStreamWithStore<WorkerState> for HasSelf<WorkerState> {
    async fn check_write(
        mut host: Access<'_, WorkerState, Self>,
        stream: Resource<wasmtime_wasi::p2::DynOutputStream>,
    ) -> StreamResult<u64> {
        let res = wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::check_write(
            &mut host.data_mut().table,
            stream,
        );
        sync_store_fuel(&mut host.as_context_mut()).map_err(StreamError::Trap)?;
        res
    }

    async fn write(
        mut host: Access<'_, WorkerState, Self>,
        stream: Resource<wasmtime_wasi::p2::DynOutputStream>,
        bytes: Vec<u8>,
    ) -> StreamResult<()> {
        let res = wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::write(
            &mut host.data_mut().table,
            stream,
            bytes,
        );
        sync_store_fuel(&mut host.as_context_mut()).map_err(StreamError::Trap)?;
        res
    }

    async fn blocking_write_and_flush(
        mut host: Access<'_, WorkerState, Self>,
        stream: Resource<wasmtime_wasi::p2::DynOutputStream>,
        bytes: Vec<u8>,
    ) -> StreamResult<()> {
        let res =
            wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::blocking_write_and_flush(
                &mut host.data_mut().table,
                stream,
                bytes,
            )
            .await;
        sync_store_fuel(&mut host.as_context_mut()).map_err(StreamError::Trap)?;
        res
    }

    async fn flush(
        mut host: Access<'_, WorkerState, Self>,
        stream: Resource<wasmtime_wasi::p2::DynOutputStream>,
    ) -> StreamResult<()> {
        let res = wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::flush(
            &mut host.data_mut().table,
            stream,
        );
        sync_store_fuel(&mut host.as_context_mut()).map_err(StreamError::Trap)?;
        res
    }

    async fn blocking_flush(
        mut host: Access<'_, WorkerState, Self>,
        stream: Resource<wasmtime_wasi::p2::DynOutputStream>,
    ) -> StreamResult<()> {
        let res = wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::blocking_flush(
            &mut host.data_mut().table,
            stream,
        )
        .await;
        sync_store_fuel(&mut host.as_context_mut()).map_err(StreamError::Trap)?;
        res
    }

    async fn subscribe(
        mut host: Access<'_, WorkerState, Self>,
        stream: Resource<wasmtime_wasi::p2::DynOutputStream>,
    ) -> wasmtime::Result<Resource<wasmtime_wasi::p2::DynPollable>> {
        let res = wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::subscribe(
            &mut host.data_mut().table,
            stream,
        );
        sync_store_fuel(&mut host.as_context_mut())?;
        res
    }

    async fn write_zeroes(
        mut host: Access<'_, WorkerState, Self>,
        stream: Resource<wasmtime_wasi::p2::DynOutputStream>,
        len: u64,
    ) -> StreamResult<()> {
        let res = wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::write_zeroes(
            &mut host.data_mut().table,
            stream,
            len,
        );
        sync_store_fuel(&mut host.as_context_mut()).map_err(StreamError::Trap)?;
        res
    }

    async fn blocking_write_zeroes_and_flush(
        mut host: Access<'_, WorkerState, Self>,
        stream: Resource<wasmtime_wasi::p2::DynOutputStream>,
        len: u64,
    ) -> StreamResult<()> {
        let res = wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::blocking_write_zeroes_and_flush(
            &mut host.data_mut().table,
            stream,
            len,
        )
        .await;
        sync_store_fuel(&mut host.as_context_mut()).map_err(StreamError::Trap)?;
        res
    }

    async fn splice(
        mut host: Access<'_, WorkerState, Self>,
        dst: Resource<wasmtime_wasi::p2::DynOutputStream>,
        src: Resource<wasmtime_wasi::p2::DynInputStream>,
        len: u64,
    ) -> StreamResult<u64> {
        let res = wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::splice(
            &mut host.data_mut().table,
            dst,
            src,
            len,
        );
        sync_store_fuel(&mut host.as_context_mut()).map_err(StreamError::Trap)?;
        res
    }

    async fn blocking_splice(
        mut host: Access<'_, WorkerState, Self>,
        dst: Resource<wasmtime_wasi::p2::DynOutputStream>,
        src: Resource<wasmtime_wasi::p2::DynInputStream>,
        len: u64,
    ) -> StreamResult<u64> {
        let res = wasmtime_wasi::p2::bindings::io::streams::HostOutputStream::blocking_splice(
            &mut host.data_mut().table,
            dst,
            src,
            len,
        )
        .await;
        sync_store_fuel(&mut host.as_context_mut()).map_err(StreamError::Trap)?;
        res
    }
}

impl fs_poll::Host for WorkerState {}

impl fs_poll::HostWithStore<WorkerState> for HasSelf<WorkerState> {
    async fn poll(
        mut host: Access<'_, WorkerState, Self>,
        pollables: Vec<Resource<wasmtime_wasi::p2::DynPollable>>,
    ) -> wasmtime::Result<Vec<u32>> {
        let res = wasmtime_wasi::p2::bindings::io::poll::Host::poll(
            &mut host.data_mut().table,
            pollables,
        )
        .await;
        sync_store_fuel(&mut host.as_context_mut())?;
        res
    }
}

impl fs_poll::HostPollable for WorkerState {
    async fn drop(
        &mut self,
        pollable: Resource<wasmtime_wasi::p2::DynPollable>,
    ) -> wasmtime::Result<()> {
        wasmtime_wasi::p2::bindings::io::poll::HostPollable::drop(&mut self.table, pollable)
    }
}

impl fs_poll::HostPollableWithStore<WorkerState> for HasSelf<WorkerState> {
    async fn ready(
        mut host: Access<'_, WorkerState, Self>,
        pollable: Resource<wasmtime_wasi::p2::DynPollable>,
    ) -> wasmtime::Result<bool> {
        let res = wasmtime_wasi::p2::bindings::io::poll::HostPollable::ready(
            &mut host.data_mut().table,
            pollable,
        )
        .await;
        sync_store_fuel(&mut host.as_context_mut())?;
        res
    }

    async fn block(
        mut host: Access<'_, WorkerState, Self>,
        pollable: Resource<wasmtime_wasi::p2::DynPollable>,
    ) -> wasmtime::Result<()> {
        let res = wasmtime_wasi::p2::bindings::io::poll::HostPollable::block(
            &mut host.data_mut().table,
            pollable,
        )
        .await;
        sync_store_fuel(&mut host.as_context_mut())?;
        res
    }
}

impl fs_monotonic_clock::Host for WorkerState {}

impl fs_monotonic_clock::HostWithStore<WorkerState> for HasSelf<WorkerState> {
    async fn now(
        mut host: Access<'_, WorkerState, Self>,
    ) -> wasmtime::Result<fs_monotonic_clock::Instant> {
        let res = wasmtime_wasi::p2::bindings::clocks::monotonic_clock::Host::now(
            &mut host.data_mut().clocks(),
        );
        sync_store_fuel(&mut host.as_context_mut())?;
        res
    }

    async fn resolution(
        mut host: Access<'_, WorkerState, Self>,
    ) -> wasmtime::Result<fs_monotonic_clock::Duration> {
        let res = wasmtime_wasi::p2::bindings::clocks::monotonic_clock::Host::resolution(
            &mut host.data_mut().clocks(),
        );
        sync_store_fuel(&mut host.as_context_mut())?;
        res
    }

    async fn subscribe_instant(
        mut host: Access<'_, WorkerState, Self>,
        when: fs_monotonic_clock::Instant,
    ) -> wasmtime::Result<Resource<wasmtime_wasi::p2::DynPollable>> {
        let res = wasmtime_wasi::p2::bindings::clocks::monotonic_clock::Host::subscribe_instant(
            &mut host.data_mut().clocks(),
            when,
        );
        sync_store_fuel(&mut host.as_context_mut())?;
        res
    }

    async fn subscribe_duration(
        mut host: Access<'_, WorkerState, Self>,
        when: fs_monotonic_clock::Duration,
    ) -> wasmtime::Result<Resource<wasmtime_wasi::p2::DynPollable>> {
        let res = wasmtime_wasi::p2::bindings::clocks::monotonic_clock::Host::subscribe_duration(
            &mut host.data_mut().clocks(),
            when,
        );
        sync_store_fuel(&mut host.as_context_mut())?;
        res
    }
}
