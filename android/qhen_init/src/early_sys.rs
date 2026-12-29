//! Early-boot PID 1 Linux syscalls, virtual mounts, module loading, and init handoff.

use std::ffi::{CStr, CString};
use std::fs::{self, DirBuilder, File, OpenOptions};
use std::io;
use std::os::fd::AsRawFd;
use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
use std::path::Path;
use std::ptr;

use qhen_sys::{IoctlRequest, dup2_fd};

/// Returns true if path is a regular (non-symlink) file with at least one execute bit set.
pub fn is_executable_file(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .is_ok_and(|meta| meta.file_type().is_file() && (meta.permissions().mode() & 0o111) != 0)
}

pub fn mkdir_p(path: &str, mode: libc::mode_t) {
    let _ = DirBuilder::new().recursive(true).mode(mode).create(path);
}

pub fn mount_fs(source: &str, target: &str, fstype: &str, data: Option<&str>) -> io::Result<()> {
    let c_src = CString::new(source).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let c_tgt = CString::new(target).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let c_fs = CString::new(fstype).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let c_data = data.and_then(|value| CString::new(value).ok());
    let data_ptr = c_data
        .as_ref()
        .map_or(ptr::null(), |value| value.as_ptr().cast());
    let rc = unsafe { libc::mount(c_src.as_ptr(), c_tgt.as_ptr(), c_fs.as_ptr(), 0, data_ptr) };
    if rc == 0 {
        return Ok(());
    }
    let err = io::Error::last_os_error();
    if err.raw_os_error() == Some(libc::EBUSY) {
        return Ok(());
    }
    Err(err)
}

pub fn umount_path(target: &str, detach_fallback: bool) {
    let Ok(c_tgt) = CString::new(target) else {
        return;
    };
    if unsafe { libc::umount2(c_tgt.as_ptr(), 0) } != 0 && detach_fallback {
        unsafe {
            let _ = libc::umount2(c_tgt.as_ptr(), libc::MNT_DETACH);
        }
    }
}

pub fn mknod_dev(
    path: &str,
    is_blk: bool,
    mode: libc::mode_t,
    major: u32,
    minor: u32,
) -> io::Result<()> {
    let c_path = CString::new(path).map_err(|_| io::Error::from(io::ErrorKind::InvalidInput))?;
    let file_type = if is_blk { libc::S_IFBLK } else { libc::S_IFCHR };
    let rc = unsafe {
        libc::mknod(
            c_path.as_ptr(),
            file_type | mode,
            libc::makedev(major, minor),
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        if err.raw_os_error() != Some(libc::EEXIST) {
            return Err(err);
        }
    }
    Ok(())
}

pub fn ensure_dev_node(
    sysfs_dev: &str,
    dev_path: &str,
    mode: libc::mode_t,
    is_blk: bool,
) -> io::Result<()> {
    if Path::new(dev_path).exists() {
        return Ok(());
    }
    let text = fs::read_to_string(sysfs_dev)?;
    let (maj, min) = text
        .trim()
        .split_once(':')
        .ok_or_else(|| io::Error::other("malformed sysfs dev attribute"))?;
    let major: u32 = maj
        .parse()
        .map_err(|_| io::Error::other("bad major number"))?;
    let minor: u32 = min
        .parse()
        .map_err(|_| io::Error::other("bad minor number"))?;
    mknod_dev(dev_path, is_blk, mode, major, minor)
}

pub fn finit_module_file(file: &File) -> io::Result<()> {
    let empty = b"\0";
    let rc = unsafe {
        libc::syscall(
            libc::SYS_finit_module,
            file.as_raw_fd(),
            empty.as_ptr(),
            0_usize,
        )
    };
    if rc == 0 {
        Ok(())
    } else {
        Err(io::Error::last_os_error())
    }
}

pub fn ioctl_read_buf(file: &File, req: IoctlRequest, buf: &mut [u8]) -> i32 {
    unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            req,
            buf.as_mut_ptr().cast::<libc::c_void>(),
        )
    }
}

pub fn close_fds_from(start_fd: i32, max_fd: i32) {
    for fd in start_fd..=max_fd {
        unsafe {
            let _ = libc::close(fd);
        }
    }
}

pub fn rebind_stdio_dev_null() {
    let Ok(null_file) = OpenOptions::new().read(true).write(true).open("/dev/null") else {
        return;
    };
    let raw_fd = null_file.as_raw_fd();
    for target in [libc::STDIN_FILENO, libc::STDOUT_FILENO, libc::STDERR_FILENO] {
        if raw_fd != target {
            dup2_fd(raw_fd, target);
        }
    }
    if raw_fd <= libc::STDERR_FILENO {
        std::mem::forget(null_file);
    }
}

pub fn exec_init_binary(program: &CStr) -> io::Error {
    let arg0 = c"/init";
    let argv: [*const libc::c_char; 2] = [arg0.as_ptr(), ptr::null()];
    unsafe {
        let _ = libc::execv(program.as_ptr(), argv.as_ptr());
    }
    io::Error::last_os_error()
}

pub fn exec_stock_init() -> io::Error {
    exec_init_binary(c"/init.stock")
}

pub fn exec_recovery_init() -> io::Error {
    exec_init_binary(c"/init")
}

/// Exit PID 1 unconditionally to trigger a kernel panic reset (immediate reboot
/// when the kernel is built with CONFIG_PANIC_TIMEOUT=-1) if reboot() returns.
pub fn exit_pid1() -> ! {
    unsafe { libc::_exit(1) }
}
