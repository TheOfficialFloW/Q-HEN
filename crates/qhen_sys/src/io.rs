//! POSIX time, identity, fd I/O, block device ioctls, cleanup, and reboot.

use std::fs::{self, File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::os::unix::fs::{FileExt, FileTypeExt, OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::time::Duration;

use crate::endian::round_up_u64;

pub type IoctlRequest = libc::Ioctl;

pub const LBA_SIZE: u64 = 512;
pub const PAGE_SIZE_4K: u64 = 4096;

const BLKSSZGET_REQ: u32 = 0x0000_1268;
const BLKGETSIZE64_REQ: u32 = 0x8008_1272;
const BLKFLSBUF_REQ: u32 = 0x0000_1261;

// Linux reboot(2) magic values and commands from <linux/reboot.h>.
const LINUX_REBOOT_MAGIC1: libc::c_int = 0xfee1_dead_u32 as libc::c_int;
const LINUX_REBOOT_MAGIC2: libc::c_int = 0x2812_1969;
const LINUX_REBOOT_CMD_RESTART: libc::c_uint = 0x0123_4567;

#[inline]
fn io_errno(err: io::Error) -> i32 {
    err.raw_os_error().unwrap_or(libc::EIO)
}

#[inline]
fn checked_range_end(offset: u64, len: usize) -> Result<u64, i32> {
    offset.checked_add(len as u64).ok_or(libc::EOVERFLOW)
}

/// Return the thread-local errno from the most recent failed OS call, defaulting to EIO.
pub fn last_errno() -> i32 {
    io_errno(io::Error::last_os_error())
}

pub fn sleep_ms(millis: u64) {
    std::thread::sleep(Duration::from_millis(millis));
}

pub fn geteuid() -> u32 {
    unsafe { libc::geteuid() as u32 }
}

pub fn getpid() -> i32 {
    unsafe { libc::getpid() as i32 }
}

pub fn chmod_path(path: &Path, mode: u32) {
    let Ok(meta) = fs::metadata(path) else {
        return;
    };
    let mut perms = meta.permissions();
    perms.set_mode(mode);
    let _ = fs::set_permissions(path, perms);
}

pub fn pread_full(file: &File, buf: &mut [u8], offset: u64) -> Result<(), i32> {
    checked_range_end(offset, buf.len())?;
    file.read_exact_at(buf, offset).map_err(io_errno)
}

pub fn pwrite_full(file: &File, buf: &[u8], offset: u64) -> Result<(), i32> {
    checked_range_end(offset, buf.len())?;
    file.write_all_at(buf, offset).map_err(io_errno)
}

pub fn open_sync_rw(path: &Path) -> Result<File, i32> {
    OpenOptions::new()
        .read(true)
        .write(true)
        .custom_flags(libc::O_SYNC)
        .open(path)
        .map_err(io_errno)
}

pub fn is_all_zero(buf: &[u8]) -> bool {
    buf.iter().all(|&b| b == 0)
}

pub fn drop_page_cache(file: &File, offset: u64, len: u64) {
    if len == 0 {
        return;
    }
    let aligned_start = offset & !(PAGE_SIZE_4K - 1);
    let max_off = i64::MAX as u64;
    if aligned_start >= max_off {
        return;
    }
    let aligned_end = round_up_u64(offset.saturating_add(len), PAGE_SIZE_4K).min(max_off);
    let aligned_len = aligned_end.saturating_sub(aligned_start);
    if aligned_len == 0 {
        return;
    }

    #[cfg(target_os = "android")]
    unsafe {
        let _ = libc::posix_fadvise64(
            file.as_raw_fd(),
            aligned_start as libc::off64_t,
            aligned_len as libc::off64_t,
            libc::POSIX_FADV_DONTNEED,
        );
    }
    #[cfg(all(target_os = "linux", not(target_os = "android")))]
    unsafe {
        let _ = libc::posix_fadvise(
            file.as_raw_fd(),
            aligned_start as libc::off_t,
            aligned_len as libc::off_t,
            libc::POSIX_FADV_DONTNEED,
        );
    }
    #[cfg(not(any(target_os = "linux", target_os = "android")))]
    let _ = (file, aligned_start, aligned_len);
}

/// Write payload at offset, flush, drop page cache, and verify byte-for-byte readback.
pub fn write_verified_at(file: &File, offset: u64, payload: &[u8]) -> Result<(), i32> {
    pwrite_full(file, payload, offset)?;
    file.sync_all().map_err(io_errno)?;
    drop_page_cache(file, offset, payload.len() as u64);

    let mut verify_buf = vec![0_u8; payload.len()];
    pread_full(file, &mut verify_buf, offset)?;
    if verify_buf != payload {
        return Err(libc::EIO);
    }
    Ok(())
}

pub fn zero_fd_range(file: &File, offset: u64, len: u64) -> Result<(), i32> {
    if len == 0 {
        return Ok(());
    }
    let zeros = vec![0_u8; len.min(1024 * 1024) as usize];
    let mut done = 0_u64;
    while done < len {
        let chunk = (len - done).min(zeros.len() as u64) as usize;
        let cur_off = offset.checked_add(done).ok_or(libc::EOVERFLOW)?;
        pwrite_full(file, &zeros[..chunk], cur_off)?;
        done += chunk as u64;
    }
    Ok(())
}

pub fn query_block_sector_size(file: &File) -> Option<u32> {
    let mut sector_sz: libc::c_int = 0;
    let rc = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            BLKSSZGET_REQ as IoctlRequest,
            &mut sector_sz,
        )
    };
    (rc == 0 && (sector_sz == 512 || sector_sz == 4096)).then_some(sector_sz as u32)
}

pub fn get_fd_size_bytes(file: &File) -> Result<u64, i32> {
    let meta = file.metadata().map_err(io_errno)?;
    if !meta.file_type().is_block_device() {
        return Ok(meta.len());
    }
    let mut blk_bytes = 0_u64;
    let rc = unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            BLKGETSIZE64_REQ as IoctlRequest,
            &mut blk_bytes,
        )
    };
    if rc != 0 {
        return Err(last_errno());
    }
    if blk_bytes == 0 {
        return Err(libc::EINVAL);
    }
    Ok(blk_bytes)
}

pub fn flush_block_fd(file: &File) {
    let _ = unsafe { libc::ioctl(file.as_raw_fd(), BLKFLSBUF_REQ as IoctlRequest) };
}

pub fn flush_block_node_cache(path: &Path) {
    if let Ok(file) = File::open(path) {
        flush_block_fd(&file);
    }
}

pub fn sync_filesystems() {
    unsafe {
        libc::sync();
    }
}

pub fn rm_rf_path(path: &Path) -> Result<(), i32> {
    if path.as_os_str().is_empty() || path == Path::new("/") || path == Path::new("/data") {
        return Err(libc::EINVAL);
    }
    let meta = match fs::symlink_metadata(path) {
        Ok(val) => val,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(io_errno(err)),
    };
    let res = if meta.file_type().is_dir() {
        fs::remove_dir_all(path)
    } else {
        fs::remove_file(path)
    };
    match res {
        Ok(()) => Ok(()),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(err) => Err(io_errno(err)),
    }
}

fn reboot_syscall(cmd: libc::c_uint, arg: *const libc::c_char) -> i32 {
    unsafe {
        libc::syscall(
            libc::SYS_reboot as libc::c_long,
            LINUX_REBOOT_MAGIC1,
            LINUX_REBOOT_MAGIC2,
            cmd,
            arg,
        );
    }
    last_errno()
}

pub fn reboot_autoboot() -> i32 {
    reboot_syscall(LINUX_REBOOT_CMD_RESTART, std::ptr::null())
}

pub fn reboot_device() {
    sync_filesystems();
    let _ = reboot_autoboot();
}

pub fn pipe2_cloexec(nonblock: bool) -> io::Result<(OwnedFd, OwnedFd)> {
    let flags = if nonblock {
        libc::O_NONBLOCK | libc::O_CLOEXEC
    } else {
        libc::O_CLOEXEC
    };
    let mut fds = [-1 as libc::c_int; 2];
    if unsafe { libc::pipe2(fds.as_mut_ptr(), flags) } != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(unsafe { (OwnedFd::from_raw_fd(fds[0]), OwnedFd::from_raw_fd(fds[1])) })
}

pub fn dup2_fd(old_fd: RawFd, new_fd: RawFd) {
    unsafe {
        let _ = libc::dup2(old_fd, new_fd);
    }
}

pub fn fork_process() -> Result<libc::pid_t, i32> {
    let pid = unsafe { libc::fork() };
    if pid < 0 { Err(last_errno()) } else { Ok(pid) }
}

pub fn exit_process(code: i32) -> ! {
    unsafe {
        libc::_exit(code);
    }
}

pub fn kill_pid(pid: libc::pid_t, sig: libc::c_int) {
    unsafe {
        let _ = libc::kill(pid, sig);
    }
}
