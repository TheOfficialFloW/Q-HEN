//! Early-boot QSEECom DMA-BUF client and Keymaster device_info provisioning.

pub mod rpmb;

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, FromRawFd, OwnedFd, RawFd};
use std::path::Path;
use std::ptr;

use qhen_avb::{KMTB_DEVINFO_MAGIC, KMTB_STATE_BYTES};
use qhen_sys::{IoctlRequest, PAGE_SIZE_4K, read_u32_le, write_u32_le};

use rpmb::RpmbListenerGuard;
pub use rpmb::{
    RPMB_CMD_INIT, RPMB_LISTENER_SB_SIZE, handle_rpmb_init, sb_read_word, sb_write_word,
};

pub const QSEECOM_DEV_PATH: &str = "/dev/qseecom";
pub const QSEECOM_HEAP_PATH: &str = "/dev/dma_heap/qcom,qseecom";
pub const SYSFS_QSEECOM_DEV: &str = "/sys/class/qseecom/qseecom/dev";
pub const SYSFS_QSEECOM_HEAP_DEV: &str = "/sys/class/dma_heap/qcom,qseecom/dev";

pub(super) const QSEECOM_IOCTL_REGISTER_LISTENER_REQ: IoctlRequest =
    0xc018_9701_u32 as IoctlRequest;
pub(super) const QSEECOM_IOCTL_UNREGISTER_LISTENER_REQ: IoctlRequest =
    0x0000_9702_u32 as IoctlRequest;
pub(super) const QSEECOM_IOCTL_RECEIVE_REQ: IoctlRequest = 0x0000_9705_u32 as IoctlRequest;
pub(super) const QSEECOM_IOCTL_SEND_RESP: IoctlRequest = 0x0000_9706_u32 as IoctlRequest;
const QSEECOM_IOCTL_SET_MEM_PARAM_REQ: IoctlRequest = 0xc018_9708_u32 as IoctlRequest;
const QSEECOM_IOCTL_GET_QSEOS_VERSION_REQ: IoctlRequest = 0xc004_970a_u32 as IoctlRequest;
const QSEECOM_IOCTL_APP_LOADED_QUERY_REQ: IoctlRequest = 0xc048_970f_u32 as IoctlRequest;
const QSEECOM_IOCTL_SEND_MODFD_CMD_64_REQ: IoctlRequest = 0xc040_9723_u32 as IoctlRequest;

const DMA_HEAP_IOCTL_ALLOC: IoctlRequest = 0xc018_4800_u32 as IoctlRequest;
const DMA_BUF_IOCTL_SYNC: IoctlRequest = 0x4008_6200_u32 as IoctlRequest;
const DMA_BUF_SYNC_START: u64 = 0;
const DMA_BUF_SYNC_END: u64 = 4;
const DMA_BUF_SYNC_RW: u64 = 3;

const KEYMASTER_TA_NAME: &[u8] = b"keymaster64";
const KM_SB_SIZE: usize = 0xa000;
const KM_CMD_READ_DEVICE_STATE: u32 = 0x0202;
const KM_CMD_WRITE_DEVICE_STATE: u32 = 0x0203;
const KM_CMD_REQ_LEN: usize = 16;
const KM_CMD_RESP_OFF: usize = 64;
const KM_CMD_RESP_STATUS_OFF: usize = 8;

pub(super) fn ioctl_with_ptr<T>(file: &File, req: IoctlRequest, arg: &mut T) -> i32 {
    unsafe {
        libc::ioctl(
            file.as_raw_fd(),
            req,
            (arg as *mut T).cast::<libc::c_void>(),
        )
    }
}

pub(super) fn ioctl_no_arg(file: &File, req: IoctlRequest) -> i32 {
    unsafe { libc::ioctl(file.as_raw_fd(), req) }
}

pub(super) fn waitpid_pid(pid: libc::pid_t, options: libc::c_int) -> libc::pid_t {
    let mut status: libc::c_int = 0;
    unsafe { libc::waitpid(pid, &raw mut status, options) }
}

#[repr(C)]
#[derive(Default)]
struct DmaHeapAllocationData {
    len: u64,
    fd: u32,
    fd_flags: u32,
    heap_flags: u64,
}

#[repr(C)]
#[derive(Default)]
struct DmaBufSync {
    flags: u64,
}

#[repr(C)]
#[derive(Default)]
pub(super) struct QseecomRegisterListenerReq {
    pub listener_id: u32,
    pub ifd_data_fd: i32,
    pub virt_sb_base: u64,
    pub sb_size: u32,
    pub pad0: u32,
}

#[repr(C)]
#[derive(Default)]
struct QseecomSetSbMemParamReq {
    ifd_data_fd: i32,
    pad0: u32,
    virt_sb_base: u64,
    sb_len: u32,
    pad1: u32,
}

#[repr(C)]
struct QseecomQseosAppLoadQuery {
    app_name: [u8; 64],
    app_id: u32,
    app_arch: u32,
}

impl Default for QseecomQseosAppLoadQuery {
    fn default() -> Self {
        Self {
            app_name: [0_u8; 64],
            app_id: 0,
            app_arch: 0,
        }
    }
}

#[repr(C)]
#[derive(Clone, Copy)]
struct QseecomIonFdData {
    fd: i32,
    cmd_buf_offset: u32,
}

impl Default for QseecomIonFdData {
    fn default() -> Self {
        Self {
            fd: -1,
            cmd_buf_offset: 0,
        }
    }
}

#[repr(C)]
#[derive(Default)]
struct QseecomSendModfdCmdReq {
    cmd_req_buf: u64,
    cmd_req_len: u32,
    pad0: u32,
    resp_buf: u64,
    resp_len: u32,
    ifd_data: [QseecomIonFdData; 4],
    pad1: u32,
}

const _: () = {
    assert!(core::mem::size_of::<QseecomRegisterListenerReq>() == 0x18);
    assert!(core::mem::size_of::<QseecomSetSbMemParamReq>() == 0x18);
    assert!(core::mem::size_of::<QseecomQseosAppLoadQuery>() == 0x48);
    assert!(core::mem::size_of::<QseecomSendModfdCmdReq>() == 0x40);
    assert!(core::mem::size_of::<DmaHeapAllocationData>() == 0x18);
    assert!(core::mem::size_of::<DmaBufSync>() == 0x08);
};

pub(super) struct DmaBuf {
    fd: OwnedFd,
    ptr: *mut u8,
    len: usize,
}

impl DmaBuf {
    pub(super) fn alloc(req_len: usize) -> io::Result<Self> {
        let heap = File::open(QSEECOM_HEAP_PATH)?;
        let align = (PAGE_SIZE_4K as usize) - 1;
        let alloc_len = (req_len + align) & !align;
        let mut req = DmaHeapAllocationData {
            len: alloc_len as u64,
            fd: 0,
            fd_flags: (libc::O_RDWR | libc::O_CLOEXEC) as u32,
            heap_flags: 0,
        };
        if ioctl_with_ptr(&heap, DMA_HEAP_IOCTL_ALLOC, &mut req) != 0 {
            return Err(io::Error::last_os_error());
        }
        let fd = unsafe { OwnedFd::from_raw_fd(req.fd as RawFd) };
        let mapped = unsafe {
            libc::mmap(
                ptr::null_mut(),
                alloc_len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED,
                fd.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            return Err(io::Error::last_os_error());
        }
        Ok(Self {
            fd,
            ptr: mapped.cast(),
            len: alloc_len,
        })
    }

    pub(super) fn raw_fd(&self) -> RawFd {
        self.fd.as_raw_fd()
    }

    pub(super) fn as_ptr_u64(&self) -> u64 {
        self.ptr as usize as u64
    }

    pub(super) fn with_synced_slice<R>(&self, func: impl FnOnce(&[u8]) -> R) -> R {
        self.sync(DMA_BUF_SYNC_START);
        let out = func(unsafe { core::slice::from_raw_parts(self.ptr, self.len) });
        self.sync(DMA_BUF_SYNC_END);
        out
    }

    pub(super) fn with_synced_slice_mut<R>(&mut self, func: impl FnOnce(&mut [u8]) -> R) -> R {
        self.sync(DMA_BUF_SYNC_START);
        let out = func(unsafe { core::slice::from_raw_parts_mut(self.ptr, self.len) });
        self.sync(DMA_BUF_SYNC_END);
        out
    }

    pub(super) fn zero_init(&mut self) {
        self.with_synced_slice_mut(|buf| buf.fill(0));
    }

    fn sync(&self, start_or_end: u64) {
        let mut req = DmaBufSync {
            flags: start_or_end | DMA_BUF_SYNC_RW,
        };
        unsafe {
            let _ = libc::ioctl(
                self.fd.as_raw_fd(),
                DMA_BUF_IOCTL_SYNC,
                (&raw mut req).cast::<libc::c_void>(),
            );
        }
    }
}

impl Drop for DmaBuf {
    fn drop(&mut self) {
        unsafe {
            let _ = libc::munmap(self.ptr.cast(), self.len);
        }
    }
}

fn send_km_device_state_cmd(
    qsee_file: &File,
    sb_dma: &mut DmaBuf,
    st_dma: &DmaBuf,
    cmd_id: u32,
) -> Result<(), String> {
    sb_dma.with_synced_slice_mut(|sb| {
        sb[..128].fill(0);
        write_u32_le(sb, 0, cmd_id);
        write_u32_le(sb, 12, KMTB_STATE_BYTES as u32);
    });

    let sb_base = sb_dma.as_ptr_u64();
    let mut creq = QseecomSendModfdCmdReq {
        cmd_req_buf: sb_base,
        cmd_req_len: KM_CMD_REQ_LEN as u32,
        resp_buf: sb_base + KM_CMD_RESP_OFF as u64,
        resp_len: 64,
        ifd_data: [
            QseecomIonFdData {
                fd: st_dma.raw_fd(),
                cmd_buf_offset: 4,
            },
            QseecomIonFdData::default(),
            QseecomIonFdData::default(),
            QseecomIonFdData::default(),
        ],
        ..QseecomSendModfdCmdReq::default()
    };

    if ioctl_with_ptr(qsee_file, QSEECOM_IOCTL_SEND_MODFD_CMD_64_REQ, &mut creq) != 0 {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        return Err(format!("QSEECom cmd 0x{cmd_id:x} ioctl errno {errno}"));
    }

    let status = sb_dma.with_synced_slice(|sb| {
        if sb.len() < KM_CMD_RESP_OFF + 12 {
            -1_i32
        } else {
            read_u32_le(sb, KM_CMD_RESP_OFF + KM_CMD_RESP_STATUS_OFF) as i32
        }
    });
    if status != 0 {
        return Err(format!("TZ rejected RPMB state update (status {status})"));
    }
    Ok(())
}

/// Reads keymaster64 KMTB device_info via /dev/qseecom, invokes mutator, and writes + verifies
/// the updated state when mutator returns Ok(true).
pub fn qseecom_mutate_device_state(
    rpmb_path: &Path,
    mutator: &mut dyn FnMut(&mut [u8; KMTB_STATE_BYTES]) -> Result<bool, String>,
) -> Result<[u8; KMTB_STATE_BYTES], String> {
    if !Path::new(QSEECOM_DEV_PATH).exists()
        || !Path::new(QSEECOM_HEAP_PATH).exists()
        || !rpmb_path.exists()
    {
        return Err("QSEECom RPMB write unavailable in this environment".to_owned());
    }

    let _listener = RpmbListenerGuard::spawn(rpmb_path)?;

    let qsee_file = OpenOptions::new()
        .read(true)
        .write(true)
        .open(QSEECOM_DEV_PATH)
        .map_err(|err| format!("open {QSEECOM_DEV_PATH} failed: {err}"))?;

    let mut qver = 0_u32;
    if ioctl_with_ptr(&qsee_file, QSEECOM_IOCTL_GET_QSEOS_VERSION_REQ, &mut qver) != 0 {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        return Err(format!("QSEECom version failed (errno {errno})"));
    }

    let mut qry = QseecomQseosAppLoadQuery::default();
    qry.app_name[..KEYMASTER_TA_NAME.len()].copy_from_slice(KEYMASTER_TA_NAME);
    let qrc = ioctl_with_ptr(&qsee_file, QSEECOM_IOCTL_APP_LOADED_QUERY_REQ, &mut qry);
    let qerr = io::Error::last_os_error().raw_os_error().unwrap_or(0);
    if (qrc != 0 && qerr != libc::EEXIST) || qry.app_id == 0 {
        return Err(format!("keymaster64 TA query failed (errno {qerr})"));
    }

    let mut sb_dma = DmaBuf::alloc(KM_SB_SIZE).map_err(|err| format!("QSEECom sb alloc: {err}"))?;
    sb_dma.zero_init();
    let mut mreq = QseecomSetSbMemParamReq {
        ifd_data_fd: sb_dma.raw_fd(),
        virt_sb_base: sb_dma.as_ptr_u64(),
        sb_len: KM_SB_SIZE as u32,
        ..QseecomSetSbMemParamReq::default()
    };
    if ioctl_with_ptr(&qsee_file, QSEECOM_IOCTL_SET_MEM_PARAM_REQ, &mut mreq) != 0 {
        let errno = io::Error::last_os_error().raw_os_error().unwrap_or(-1);
        return Err(format!("QSEECom set_mem_param errno {errno}"));
    }

    let mut st_dma =
        DmaBuf::alloc(KMTB_STATE_BYTES).map_err(|err| format!("QSEECom state alloc: {err}"))?;
    st_dma.zero_init();

    send_km_device_state_cmd(&qsee_file, &mut sb_dma, &st_dma, KM_CMD_READ_DEVICE_STATE)?;
    let mut state = [0_u8; KMTB_STATE_BYTES];
    let magic_ok = st_dma.with_synced_slice(|buf| {
        if buf.len() < KMTB_STATE_BYTES || &buf[..KMTB_DEVINFO_MAGIC.len()] != KMTB_DEVINFO_MAGIC {
            return false;
        }
        state.copy_from_slice(&buf[..KMTB_STATE_BYTES]);
        true
    });
    if !magic_ok {
        return Err("invalid KMTB ANDROID-BOOT! magic from keymaster".to_owned());
    }

    if !mutator(&mut state)? {
        return Ok(state);
    }

    st_dma.with_synced_slice_mut(|buf| buf[..KMTB_STATE_BYTES].copy_from_slice(&state));
    send_km_device_state_cmd(&qsee_file, &mut sb_dma, &st_dma, KM_CMD_WRITE_DEVICE_STATE)?;

    st_dma.zero_init();
    send_km_device_state_cmd(&qsee_file, &mut sb_dma, &st_dma, KM_CMD_READ_DEVICE_STATE)?;
    let verified = st_dma.with_synced_slice(|buf| buf.get(..KMTB_STATE_BYTES) == Some(&state[..]));
    if !verified {
        return Err("RPMB device_info readback verification mismatch".to_owned());
    }
    Ok(state)
}
