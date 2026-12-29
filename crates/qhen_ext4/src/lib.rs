//! Shared ext4 filesystem inspection, superblock mutation, and in-place patching.

mod csum;
pub mod dir;
pub mod error;
pub mod extent;
pub mod fs;
pub mod superblock;
pub mod xattr;

use std::fs::File;
use std::io;

pub use csum::EXT4_S_IFLNK;
pub use error::{Ext4Error, Ext4Result};
pub use fs::{Ext4Fs, FsEntryStat, ReadOnlyExt4File, ReadOnlyExt4Region, ReadOnlyExt4Storage};
pub use superblock::{
    crc32c_raw, is_sparse_super_backup_group, read_volume_label, update_superblock_checksum,
};

pub const EXT4_SUPERBLOCK_OFF: u64 = 1024;
pub const EXT4_SUPERBLOCK_SIZE: usize = 1024;
pub const EXT4_MAGIC_OFFSET: usize = (EXT4_SUPERBLOCK_OFF as usize) + 0x38;
pub const EXT4_VOLUME_NAME_LEN: usize = 16;

pub const EXT4_SUPER_MAGIC: u16 = 0xef53;
pub const EXT4_BLOCK_BYTES: usize = 4096;
pub const EXT4_ROOT_INO: u32 = 2;
pub const EXT4_EXTENT_MAGIC: u16 = 0xf30a;

pub const EXT4_INCOMPAT_FILETYPE: u32 = 0x0002;
pub const EXT4_INCOMPAT_META_BG: u32 = 0x0010;
pub const EXT4_INCOMPAT_EXTENTS: u32 = 0x0040;
pub const EXT4_INCOMPAT_64BIT: u32 = 0x0080;
pub const EXT4_INCOMPAT_CSUM_SEED: u32 = 0x2000;

pub const EXT4_RO_COMPAT_METADATA_CSUM: u32 = 0x0400;
pub const EXT4_RO_COMPAT_SHARED_BLOCKS: u32 = 0x4000;

pub const EXT4_S_IFMT: u16 = 0xf000;
pub const EXT4_S_IFDIR: u16 = 0x4000;
pub const EXT4_S_IFREG: u16 = 0x8000;
pub const EXT4_EXTENTS_FL: u32 = 0x0008_0000;
pub const EXT4_INLINE_DATA_FL: u32 = 0x1000_0000;

pub trait Ext4Read {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Ext4Result<()>;
}

pub trait Ext4Storage: Ext4Read {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Ext4Result<()>;

    fn sync_data(&self) -> Ext4Result<()> {
        Ok(())
    }
}

impl Ext4Storage for File {
    fn write_at(&self, offset: u64, buf: &[u8]) -> Ext4Result<()> {
        qhen_sys::pwrite_full(self, buf, offset).map_err(Ext4Error::from)
    }

    fn sync_data(&self) -> Ext4Result<()> {
        File::sync_data(self).map_err(|e| Ext4Error::Io(io_errno(e)))
    }
}

impl Ext4Read for File {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Ext4Result<()> {
        qhen_sys::pread_full(self, buf, offset).map_err(Ext4Error::from)
    }
}

impl Ext4Read for [u8] {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Ext4Result<()> {
        let start = usize::try_from(offset).map_err(|_| Ext4Error::Overflow)?;
        let end = start.checked_add(buf.len()).ok_or(Ext4Error::Overflow)?;
        let slice = self.get(start..end).ok_or(Ext4Error::Io(libc::EIO))?;
        buf.copy_from_slice(slice);
        Ok(())
    }
}

impl Ext4Read for Vec<u8> {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Ext4Result<()> {
        self.as_slice().read_at(offset, buf)
    }
}

impl<T: Ext4Read + ?Sized> Ext4Read for &T {
    fn read_at(&self, offset: u64, buf: &mut [u8]) -> Ext4Result<()> {
        (*self).read_at(offset, buf)
    }
}

pub(crate) use qhen_sys::{read_u16_le, read_u32_le, write_u32_le};

pub(crate) fn io_errno(err: io::Error) -> i32 {
    err.raw_os_error().unwrap_or(libc::EIO)
}
