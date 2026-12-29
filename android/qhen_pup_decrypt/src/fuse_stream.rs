//! Minimal read-only FUSE filesystem exposing a streaming .pup as a regular seekable file.

use std::ffi::CString;
use std::fs::{self, File, OpenOptions};
use std::mem::{size_of, zeroed};
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::os::unix::ffi::OsStrExt;
use std::path::{Path, PathBuf};
use std::thread::{self, JoinHandle};

use qhen_sys::{chmod_path, getpid, last_errno, pipe2_cloexec, read_u32_le, read_u64_le};

use crate::http_stream::PupHttpBuffer;

pub const PUP_FUSE_FILENAME: &str = "package.pup";
const FUSE_ROOT_ID: u64 = 1;
const PUP_NODE_ID: u64 = 2;
const PUP_FILE_HANDLE: u64 = 1;
const ROOT_DIR_HANDLE: u64 = 2;

const FUSE_KERNEL_VERSION: u32 = 7;
const FUSE_KERNEL_MINOR_CAP: u32 = 36;
const FUSE_MAX_READ: u32 = 1_048_576;
const FUSE_MAX_WRITE: u32 = 65_536;
const FUSE_MAX_PAGES_VAL: u16 = 256;
const FUSE_DEV_READ_BUF_BYTES: usize = 131_072;

// Linux <uapi/linux/fuse.h> opcodes.
const FUSE_LOOKUP: u32 = 1;
const FUSE_FORGET: u32 = 2;
const FUSE_GETATTR: u32 = 3;
const FUSE_OPEN: u32 = 14;
const FUSE_READ: u32 = 15;
const FUSE_STATFS: u32 = 17;
const FUSE_RELEASE: u32 = 18;
const FUSE_FSYNC: u32 = 20;
const FUSE_FLUSH: u32 = 25;
const FUSE_INIT: u32 = 26;
const FUSE_OPENDIR: u32 = 27;
const FUSE_READDIR: u32 = 28;
const FUSE_RELEASEDIR: u32 = 29;
const FUSE_ACCESS: u32 = 34;
const FUSE_INTERRUPT: u32 = 36;
const FUSE_DESTROY: u32 = 38;
const FUSE_BATCH_FORGET: u32 = 42;

const FUSE_ASYNC_READ: u32 = 1 << 0;
const FUSE_BIG_WRITES: u32 = 1 << 5;
const FUSE_MAX_PAGES: u32 = 1 << 22;
const FOPEN_DIRECT_IO: u32 = 1 << 0;

const S_IFDIR_MODE: u32 = libc::S_IFDIR | 0o555;
const S_IFREG_MODE: u32 = libc::S_IFREG | 0o444;

pub trait FuseByteSource: Clone + Send + Sync + 'static {
    fn file_size(&self) -> u64;
    fn read_range(&self, offset: u64, size: usize) -> Result<Vec<u8>, i32>;
}

impl FuseByteSource for PupHttpBuffer {
    fn file_size(&self) -> u64 {
        self.total_size()
    }

    fn read_range(&self, offset: u64, size: usize) -> Result<Vec<u8>, i32> {
        self.read_at(offset, size)
    }
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseInHeader {
    len: u32,
    opcode: u32,
    unique: u64,
    nodeid: u64,
    uid: u32,
    gid: u32,
    pid: u32,
    total_extlen: u16,
    padding: u16,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseOutHeader {
    len: u32,
    error: i32,
    unique: u64,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseAttr {
    ino: u64,
    size: u64,
    blocks: u64,
    atime: u64,
    mtime: u64,
    ctime: u64,
    atimensec: u32,
    mtimensec: u32,
    ctimensec: u32,
    mode: u32,
    nlink: u32,
    uid: u32,
    gid: u32,
    rdev: u32,
    blksize: u32,
    flags: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseEntryOut {
    nodeid: u64,
    generation: u64,
    entry_valid: u64,
    attr_valid: u64,
    entry_valid_nsec: u32,
    attr_valid_nsec: u32,
    attr: FuseAttr,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseAttrOut {
    attr_valid: u64,
    attr_valid_nsec: u32,
    dummy: u32,
    attr: FuseAttr,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseOpenOut {
    fh: u64,
    open_flags: u32,
    passthrough_fh: u32,
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseInitOut {
    major: u32,
    minor: u32,
    max_readahead: u32,
    flags: u32,
    max_background: u16,
    congestion_threshold: u16,
    max_write: u32,
    time_gran: u32,
    max_pages: u16,
    map_alignment: u16,
    flags2: u32,
    unused: [u32; 7],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseKstatfs {
    blocks: u64,
    bfree: u64,
    bavail: u64,
    files: u64,
    ffree: u64,
    bsize: u32,
    namelen: u32,
    frsize: u32,
    padding: u32,
    spare: [u32; 6],
}

#[repr(C)]
#[derive(Clone, Copy, Default)]
struct FuseDirentHeader {
    ino: u64,
    off: u64,
    namelen: u32,
    kind: u32,
}

fn as_bytes<T: Sized>(val: &T) -> &[u8] {
    unsafe { std::slice::from_raw_parts((val as *const T).cast::<u8>(), size_of::<T>()) }
}

fn write_fuse_reply_fd(fd: RawFd, unique: u64, error: i32, payload: &[u8]) -> Result<(), i32> {
    let out_hdr = FuseOutHeader {
        len: (size_of::<FuseOutHeader>() + payload.len()) as u32,
        error,
        unique,
    };
    let hdr_bytes = as_bytes(&out_hdr);

    if payload.is_empty() {
        let mut written = 0_usize;
        while written < hdr_bytes.len() {
            let n = unsafe {
                libc::write(
                    fd,
                    hdr_bytes[written..].as_ptr().cast::<libc::c_void>(),
                    hdr_bytes.len() - written,
                )
            };
            if n < 0 {
                let err = last_errno();
                if err == libc::EINTR {
                    continue;
                }
                return Err(err);
            }
            written += n as usize;
        }
        return Ok(());
    }

    let iovs = [
        libc::iovec {
            iov_base: hdr_bytes.as_ptr().cast_mut().cast(),
            iov_len: hdr_bytes.len(),
        },
        libc::iovec {
            iov_base: payload.as_ptr().cast_mut().cast(),
            iov_len: payload.len(),
        },
    ];
    loop {
        let rc = unsafe { libc::writev(fd, iovs.as_ptr(), 2) };
        if rc < 0 {
            let err = last_errno();
            if err == libc::EINTR {
                continue;
            }
            return Err(err);
        }
        return Ok(());
    }
}

fn parse_in_header(packet: &[u8]) -> Option<(FuseInHeader, &[u8])> {
    if packet.len() < size_of::<FuseInHeader>() {
        return None;
    }
    let mut hdr: FuseInHeader = unsafe { zeroed() };
    unsafe {
        std::ptr::copy_nonoverlapping(
            packet.as_ptr(),
            (&raw mut hdr).cast::<u8>(),
            size_of::<FuseInHeader>(),
        );
    }
    let total_len = (hdr.len as usize).min(packet.len());
    Some((hdr, &packet[size_of::<FuseInHeader>()..total_len]))
}

fn make_attr(nodeid: u64, file_size: u64) -> FuseAttr {
    if nodeid == FUSE_ROOT_ID {
        FuseAttr {
            ino: FUSE_ROOT_ID,
            mode: S_IFDIR_MODE,
            nlink: 2,
            blksize: 4096,
            ..Default::default()
        }
    } else {
        FuseAttr {
            ino: PUP_NODE_ID,
            size: file_size,
            blocks: file_size.div_ceil(512),
            mode: S_IFREG_MODE,
            nlink: 1,
            blksize: 4096,
            ..Default::default()
        }
    }
}

fn build_readdir_payload(offset: u64, max_bytes: usize) -> Vec<u8> {
    let entries: [(u64, u64, u32, &[u8]); 3] = [
        (FUSE_ROOT_ID, 1, u32::from(libc::DT_DIR), b"."),
        (FUSE_ROOT_ID, 2, u32::from(libc::DT_DIR), b".."),
        (
            PUP_NODE_ID,
            3,
            u32::from(libc::DT_REG),
            PUP_FUSE_FILENAME.as_bytes(),
        ),
    ];
    let mut out = Vec::new();
    for (idx, &(ino, next_off, kind, name)) in entries.iter().enumerate() {
        if (idx as u64) < offset {
            continue;
        }
        let raw_len = size_of::<FuseDirentHeader>() + name.len();
        let padded = (raw_len + 7) & !7;
        if out.len() + padded > max_bytes {
            break;
        }
        let dirent = FuseDirentHeader {
            ino,
            off: next_off,
            namelen: name.len() as u32,
            kind,
        };
        out.extend_from_slice(as_bytes(&dirent));
        out.extend_from_slice(name);
        out.resize(out.len() + (padded - raw_len), 0);
    }
    out
}

pub struct FuseProtocol<S: FuseByteSource> {
    source: S,
}

impl<S: FuseByteSource> FuseProtocol<S> {
    pub fn new(source: S) -> Self {
        Self { source }
    }

    pub fn handle_packet<F>(&self, packet: &[u8], mut reply: F) -> Result<bool, i32>
    where
        F: FnMut(u64, i32, &[u8]) -> Result<(), i32>,
    {
        let Some((hdr, body)) = parse_in_header(packet) else {
            return Ok(true);
        };
        let file_size = self.source.file_size();

        match hdr.opcode {
            FUSE_FORGET | FUSE_BATCH_FORGET => Ok(true),
            FUSE_DESTROY => {
                let _ = reply(hdr.unique, 0, &[]);
                Ok(false)
            }
            FUSE_INIT => {
                if body.len() < 16 {
                    reply(hdr.unique, -libc::EINVAL, &[])?;
                    return Ok(true);
                }
                let in_major = read_u32_le(body, 0);
                let in_minor = read_u32_le(body, 4);
                let in_flags = read_u32_le(body, 12);
                let out = if in_major != FUSE_KERNEL_VERSION {
                    FuseInitOut {
                        major: FUSE_KERNEL_VERSION,
                        minor: FUSE_KERNEL_MINOR_CAP,
                        ..Default::default()
                    }
                } else {
                    FuseInitOut {
                        major: FUSE_KERNEL_VERSION,
                        minor: in_minor.min(FUSE_KERNEL_MINOR_CAP),
                        max_readahead: FUSE_MAX_READ,
                        flags: in_flags & (FUSE_ASYNC_READ | FUSE_BIG_WRITES | FUSE_MAX_PAGES),
                        max_background: 16,
                        congestion_threshold: 12,
                        max_write: FUSE_MAX_WRITE,
                        time_gran: 1,
                        max_pages: FUSE_MAX_PAGES_VAL,
                        ..Default::default()
                    }
                };
                reply(hdr.unique, 0, as_bytes(&out))?;
                Ok(true)
            }
            FUSE_LOOKUP => {
                let name = body.split(|&b| b == 0).next().unwrap_or(b"");
                if hdr.nodeid != FUSE_ROOT_ID || name != PUP_FUSE_FILENAME.as_bytes() {
                    reply(hdr.unique, -libc::ENOENT, &[])?;
                    return Ok(true);
                }
                let out = FuseEntryOut {
                    nodeid: PUP_NODE_ID,
                    generation: 1,
                    entry_valid: 3600,
                    attr_valid: 3600,
                    attr: make_attr(PUP_NODE_ID, file_size),
                    ..Default::default()
                };
                reply(hdr.unique, 0, as_bytes(&out))?;
                Ok(true)
            }
            FUSE_GETATTR => {
                if hdr.nodeid != FUSE_ROOT_ID && hdr.nodeid != PUP_NODE_ID {
                    reply(hdr.unique, -libc::ENOENT, &[])?;
                    return Ok(true);
                }
                let out = FuseAttrOut {
                    attr_valid: 3600,
                    attr: make_attr(hdr.nodeid, file_size),
                    ..Default::default()
                };
                reply(hdr.unique, 0, as_bytes(&out))?;
                Ok(true)
            }
            FUSE_OPEN => {
                if hdr.nodeid != PUP_NODE_ID || body.len() < 4 {
                    reply(hdr.unique, -libc::ENOENT, &[])?;
                    return Ok(true);
                }
                let flags = read_u32_le(body, 0) as i32;
                if (flags & libc::O_ACCMODE) != libc::O_RDONLY {
                    reply(hdr.unique, -libc::EACCES, &[])?;
                    return Ok(true);
                }
                let out = FuseOpenOut {
                    fh: PUP_FILE_HANDLE,
                    open_flags: FOPEN_DIRECT_IO,
                    passthrough_fh: 0,
                };
                reply(hdr.unique, 0, as_bytes(&out))?;
                Ok(true)
            }
            FUSE_READ => {
                if body.len() < 20 {
                    reply(hdr.unique, -libc::EINVAL, &[])?;
                    return Ok(true);
                }
                if hdr.nodeid != PUP_NODE_ID {
                    reply(hdr.unique, -libc::EBADF, &[])?;
                    return Ok(true);
                }
                let offset = read_u64_le(body, 8);
                let size = read_u32_le(body, 16) as usize;
                match self.source.read_range(offset, size) {
                    Ok(bytes) => reply(hdr.unique, 0, &bytes)?,
                    Err(errno) => reply(hdr.unique, -errno, &[])?,
                }
                Ok(true)
            }
            FUSE_INTERRUPT => Ok(true),
            FUSE_OPENDIR => {
                if hdr.nodeid != FUSE_ROOT_ID {
                    reply(hdr.unique, -libc::ENOTDIR, &[])?;
                    return Ok(true);
                }
                let out = FuseOpenOut {
                    fh: ROOT_DIR_HANDLE,
                    open_flags: 0,
                    passthrough_fh: 0,
                };
                reply(hdr.unique, 0, as_bytes(&out))?;
                Ok(true)
            }
            FUSE_READDIR => {
                if hdr.nodeid != FUSE_ROOT_ID || body.len() < 20 {
                    reply(hdr.unique, -libc::ENOTDIR, &[])?;
                    return Ok(true);
                }
                let payload =
                    build_readdir_payload(read_u64_le(body, 8), read_u32_le(body, 16) as usize);
                reply(hdr.unique, 0, &payload)?;
                Ok(true)
            }
            FUSE_RELEASE | FUSE_RELEASEDIR | FUSE_FLUSH | FUSE_FSYNC => {
                reply(hdr.unique, 0, &[])?;
                Ok(true)
            }
            FUSE_ACCESS => {
                let err = if body.len() >= 4 && ((read_u32_le(body, 0) as i32) & libc::W_OK) != 0 {
                    -libc::EACCES
                } else {
                    0
                };
                reply(hdr.unique, err, &[])?;
                Ok(true)
            }
            FUSE_STATFS => {
                let stat = FuseKstatfs {
                    blocks: file_size.div_ceil(4096),
                    files: 2,
                    bsize: 4096,
                    namelen: 255,
                    frsize: 4096,
                    ..Default::default()
                };
                reply(hdr.unique, 0, as_bytes(&stat))?;
                Ok(true)
            }
            _ => {
                reply(hdr.unique, -libc::ENOSYS, &[])?;
                Ok(true)
            }
        }
    }
}

fn isolate_mount_namespace() -> Result<(), String> {
    if unsafe { libc::unshare(libc::CLONE_NEWNS) } != 0 {
        return Err(format!(
            "unshare(CLONE_NEWNS) failed (errno {}); root/CAP_SYS_ADMIN is required for \
             on-the-fly URL streaming",
            last_errno()
        ));
    }
    let root_c = CString::new("/").expect("static slash");
    let rc = unsafe {
        libc::mount(
            std::ptr::null(),
            root_c.as_ptr(),
            std::ptr::null(),
            libc::MS_REC | libc::MS_PRIVATE,
            std::ptr::null(),
        )
    };
    if rc != 0 {
        return Err(format!(
            "mount --make-rprivate / failed (errno {})",
            last_errno()
        ));
    }
    Ok(())
}

pub struct FuseMount {
    fuse_fd: Option<OwnedFd>,
    mount_dir: PathBuf,
    mounted: bool,
}

impl FuseMount {
    pub fn create() -> Result<Self, String> {
        isolate_mount_namespace()?;

        let mount_dir = Path::new("/data/local/tmp").join(format!(".qhen_pup_fuse_{}", getpid()));
        let _ = fs::remove_dir(&mount_dir);
        fs::create_dir_all(&mount_dir).map_err(|err| {
            format!(
                "Failed creating FUSE mountpoint {}: {err}",
                mount_dir.display()
            )
        })?;
        chmod_path(&mount_dir, 0o755);

        let fuse_file: File = OpenOptions::new()
            .read(true)
            .write(true)
            .open("/dev/fuse")
            .map_err(|err| {
                let _ = fs::remove_dir(&mount_dir);
                format!("Failed opening /dev/fuse: {err}")
            })?;
        let raw_fd = fuse_file.as_raw_fd();
        let owned_fd = OwnedFd::from(fuse_file);
        unsafe {
            let _ = libc::fcntl(raw_fd, libc::F_SETFD, libc::FD_CLOEXEC);
        }

        let src_c = CString::new("pupfs").expect("static source");
        let dst_c = CString::new(mount_dir.as_os_str().as_bytes())
            .map_err(|_| "Mount path contains interior NUL".to_owned())?;
        let fstype_c = CString::new("fuse").expect("static fstype");
        let opts_c = CString::new(format!(
            "fd={raw_fd},rootmode=40000,user_id=0,group_id=0,allow_other,max_read={FUSE_MAX_READ}"
        ))
        .expect("numeric fuse opts");

        let rc = unsafe {
            libc::mount(
                src_c.as_ptr(),
                dst_c.as_ptr(),
                fstype_c.as_ptr(),
                libc::MS_RDONLY | libc::MS_NOSUID | libc::MS_NODEV,
                opts_c.as_ptr().cast::<libc::c_void>(),
            )
        };
        if rc != 0 {
            let errno = last_errno();
            drop(owned_fd);
            let _ = fs::remove_dir(&mount_dir);
            return Err(format!(
                "Failed mounting FUSE at {} (errno {errno})",
                mount_dir.display()
            ));
        }

        Ok(Self {
            fuse_fd: Some(owned_fd),
            mount_dir,
            mounted: true,
        })
    }

    pub fn input_file_path(&self) -> PathBuf {
        self.mount_dir.join(PUP_FUSE_FILENAME)
    }

    pub fn close_fd_in_child(&mut self) {
        self.mounted = false;
        drop(self.fuse_fd.take());
    }

    pub fn spawn_server(&self, buffer: PupHttpBuffer) -> Result<FuseServerHandle, String> {
        let fd = self
            .fuse_fd
            .as_ref()
            .ok_or_else(|| "FUSE descriptor already closed".to_owned())?
            .as_raw_fd();

        let (stop_rd, stop_wr) = pipe2_cloexec(true)
            .map_err(|err| format!("Failed creating FUSE control pipe: {err}"))?;
        let stop_rd_fd = stop_rd.as_raw_fd();

        let proto = FuseProtocol::new(buffer);

        let dispatcher = thread::spawn(move || {
            let _keep_stop_rd = stop_rd;
            let mut pkt_buf = vec![0_u8; FUSE_DEV_READ_BUF_BYTES];
            loop {
                let mut pfds = [
                    libc::pollfd {
                        fd,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                    libc::pollfd {
                        fd: stop_rd_fd,
                        events: libc::POLLIN,
                        revents: 0,
                    },
                ];
                let rc = unsafe { libc::poll(pfds.as_mut_ptr(), 2, 200) };
                if rc < 0 {
                    if last_errno() == libc::EINTR {
                        continue;
                    }
                    break;
                }
                if (pfds[1].revents & (libc::POLLIN | libc::POLLHUP | libc::POLLERR)) != 0
                    || (pfds[0].revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL)) != 0
                {
                    break;
                }
                if (pfds[0].revents & libc::POLLIN) == 0 {
                    continue;
                }

                let n = unsafe {
                    libc::read(
                        fd,
                        pkt_buf.as_mut_ptr().cast::<libc::c_void>(),
                        pkt_buf.len(),
                    )
                };
                if n < 0 {
                    let errno = last_errno();
                    if errno == libc::EINTR || errno == libc::EAGAIN || errno == libc::ENOENT {
                        continue;
                    }
                    break;
                }
                if n == 0 {
                    break;
                }
                let keep = proto
                    .handle_packet(&pkt_buf[..n as usize], |u, e, p| {
                        write_fuse_reply_fd(fd, u, e, p)
                    })
                    .unwrap_or(false);
                if !keep {
                    break;
                }
            }
        });

        Ok(FuseServerHandle {
            stop_wr: Some(stop_wr),
            dispatcher: Some(dispatcher),
        })
    }

    pub fn detach_mount(&mut self) {
        if self.mounted {
            self.mounted = false;
            if let Ok(dst_c) = CString::new(self.mount_dir.as_os_str().as_bytes()) {
                unsafe {
                    let _ = libc::umount2(dst_c.as_ptr(), libc::MNT_DETACH);
                }
            }
        }
    }

    pub fn unmount_and_cleanup(&mut self) {
        self.detach_mount();
        drop(self.fuse_fd.take());
        let _ = fs::remove_dir(&self.mount_dir);
    }
}

impl Drop for FuseMount {
    fn drop(&mut self) {
        if self.mounted || self.fuse_fd.is_some() {
            self.unmount_and_cleanup();
        }
    }
}

pub struct FuseServerHandle {
    stop_wr: Option<OwnedFd>,
    dispatcher: Option<JoinHandle<()>>,
}

impl FuseServerHandle {
    pub fn stop_and_join(&mut self, mount: &mut FuseMount) {
        drop(self.stop_wr.take());
        mount.detach_mount();
        if let Some(h) = self.dispatcher.take() {
            let _ = h.join();
        }
        mount.unmount_and_cleanup();
    }
}

impl Drop for FuseServerHandle {
    fn drop(&mut self) {
        drop(self.stop_wr.take());
        if let Some(h) = self.dispatcher.take() {
            let _ = h.join();
        }
    }
}
