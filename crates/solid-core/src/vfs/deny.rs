use crate::vfs::{DirEntry, FileStat, FsError, FsResult, OpenFlags, VfsHandle, VirtualFs};
use async_trait::async_trait;

/// `VirtualFs` backend that denies every operation with `PermissionDenied`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DenyFs;

#[async_trait]
impl VirtualFs for DenyFs {
    async fn open(&self, path: &str, _flags: OpenFlags) -> FsResult<VfsHandle> {
        Err(FsError::PermissionDenied(path.to_string()))
    }

    async fn read(&self, _handle: VfsHandle, _offset: u64, _len: usize) -> FsResult<Vec<u8>> {
        Err(FsError::PermissionDenied("read".to_string()))
    }

    async fn write(&self, _handle: VfsHandle, _offset: u64, _data: &[u8]) -> FsResult<usize> {
        Err(FsError::PermissionDenied("write".to_string()))
    }

    async fn stat(&self, path: &str) -> FsResult<FileStat> {
        Err(FsError::PermissionDenied(path.to_string()))
    }

    async fn readdir(&self, path: &str) -> FsResult<Vec<DirEntry>> {
        Err(FsError::PermissionDenied(path.to_string()))
    }

    async fn create_dir(&self, path: &str) -> FsResult<()> {
        Err(FsError::PermissionDenied(path.to_string()))
    }

    async fn remove(&self, path: &str) -> FsResult<()> {
        Err(FsError::PermissionDenied(path.to_string()))
    }

    async fn close(&self, _handle: VfsHandle) -> FsResult<()> {
        Ok(())
    }
}
