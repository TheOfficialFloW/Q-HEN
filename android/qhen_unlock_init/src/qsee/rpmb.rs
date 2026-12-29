//! eMMC RPMB QSEECom listener child daemon for Keymaster TA requests.

use std::fs::{File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

use qhen_emmc::{
    MMC_IOC_MULTI_CMD_REQ, MMC_READ_MULTIPLE_BLOCK, MMC_RSP_R1_ADTC_FLAGS, MMC_WRITE_FLAG_RELIABLE,
    MMC_WRITE_MULTIPLE_BLOCK, MmcIocCmd, MmcIocMultiCmd, read_emmc_rpmb_geometry,
};
use qhen_sys::{
    IoctlRequest, RPMB_FRAME_BYTES, exit_process, fork_process, kill_pid, pipe2_cloexec,
    read_u32_le, sleep_ms, write_u32_le,
};

use super::{
    DmaBuf, QSEECOM_DEV_PATH, QSEECOM_IOCTL_RECEIVE_REQ, QSEECOM_IOCTL_REGISTER_LISTENER_REQ,
    QSEECOM_IOCTL_SEND_RESP, QSEECOM_IOCTL_UNREGISTER_LISTENER_REQ, QseecomRegisterListenerReq,
    ioctl_no_arg, ioctl_with_ptr, waitpid_pid,
};

const KEYMASTER_LISTENER_RPMB: u32 = 0x2000;
pub const RPMB_LISTENER_SB_SIZE: usize = 0x6400;
pub const RPMB_CMD_INIT: u32 = 0x101;
const RPMB_CMD_READ: u32 = 0x102;
const RPMB_CMD_WRITE: u32 = 0x103;
const RPMB_RESP_HDR_LEN: usize = 0x14;
const MMC_IOC_MULTI_CMD: IoctlRequest = MMC_IOC_MULTI_CMD_REQ as IoctlRequest;

pub fn sb_read_word(sb: &[u8], word_idx: usize) -> u32 {
    read_u32_le(sb, word_idx * 4)
}

pub fn sb_write_word(sb: &mut [u8], word_idx: usize, val: u32) {
    write_u32_le(sb, word_idx * 4, val);
}

pub fn handle_rpmb_init(sb: &mut [u8], rpmb_sectors: u32, rel_sec: u32) {
    match sb_read_word(sb, 1) {
        1 => {
            sb_write_word(sb, 0, RPMB_CMD_INIT);
            sb_write_word(sb, 1, 1);
            sb_write_word(sb, 2, 0);
            sb_write_word(sb, 3, rpmb_sectors);
            sb_write_word(sb, 4, rel_sec);
        }
        0 => {
            sb_write_word(sb, 0, RPMB_CMD_INIT);
            sb_write_word(sb, 1, 1);
            sb_write_word(sb, 2, u32::MAX);
            sb_write_word(sb, 3, 0);
            sb_write_word(sb, 4, 0);
        }
        _ => {
            sb_write_word(sb, 0, RPMB_CMD_INIT);
            sb_write_word(sb, 1, 2);
            sb_write_word(sb, 2, 0);
            sb_write_word(sb, 3, rpmb_sectors);
            sb_write_word(sb, 4, rel_sec);
            sb_write_word(sb, 5, 3);
            sb[24..40].fill(0);
        }
    }
}

fn write_rpmb_resp_hdr(sb: &mut [u8], status_word: u32, payload_bytes: u32) {
    sb_write_word(sb, 1, status_word);
    sb_write_word(sb, 2, payload_bytes);
    sb_write_word(sb, 3, RPMB_RESP_HDR_LEN as u32);
}

fn handle_rpmb_read(mmc_file: &File, sb: &mut [u8]) {
    let num_sec = sb_read_word(sb, 1) as usize;
    let req_off = sb_read_word(sb, 3) as usize;
    let max_read_sec = (RPMB_LISTENER_SB_SIZE - RPMB_RESP_HDR_LEN) / RPMB_FRAME_BYTES;
    if num_sec == 0 || num_sec > max_read_sec || req_off > RPMB_LISTENER_SB_SIZE - RPMB_FRAME_BYTES
    {
        write_rpmb_resp_hdr(sb, (-libc::EINVAL) as u32, 0);
        return;
    }

    let base_addr = sb.as_mut_ptr() as usize;
    let mut multi = MmcIocMultiCmd {
        num_of_cmds: 2,
        cmds: [
            MmcIocCmd {
                write_flag: 1,
                opcode: MMC_WRITE_MULTIPLE_BLOCK,
                flags: MMC_RSP_R1_ADTC_FLAGS,
                blksz: RPMB_FRAME_BYTES as u32,
                blocks: 1,
                data_ptr: (base_addr + req_off) as u64,
                ..MmcIocCmd::default()
            },
            MmcIocCmd {
                write_flag: 0,
                opcode: MMC_READ_MULTIPLE_BLOCK,
                flags: MMC_RSP_R1_ADTC_FLAGS,
                blksz: RPMB_FRAME_BYTES as u32,
                blocks: num_sec as u32,
                data_ptr: (base_addr + RPMB_RESP_HDR_LEN) as u64,
                ..MmcIocCmd::default()
            },
        ],
    };

    if ioctl_with_ptr(mmc_file, MMC_IOC_MULTI_CMD, &mut multi) != 0 {
        let errno = io::Error::last_os_error()
            .raw_os_error()
            .unwrap_or(libc::EIO);
        write_rpmb_resp_hdr(sb, (-errno) as u32, 0);
        return;
    }
    write_rpmb_resp_hdr(sb, 0, (num_sec * RPMB_FRAME_BYTES) as u32);
}

fn handle_rpmb_write(mmc_file: &File, sb: &mut [u8], result_req: &[u8; RPMB_FRAME_BYTES]) {
    let num_sec = sb_read_word(sb, 1) as usize;
    let wr_off = sb_read_word(sb, 3) as usize;
    let fpt_word = sb_read_word(sb, 5) as usize;
    let fpt = if fpt_word != 0 { fpt_word } else { 1 };

    if num_sec == 0
        || wr_off > RPMB_LISTENER_SB_SIZE
        || num_sec > (RPMB_LISTENER_SB_SIZE - wr_off) / RPMB_FRAME_BYTES
    {
        write_rpmb_resp_hdr(sb, (-libc::EINVAL) as u32, 0);
        return;
    }

    let base_addr = sb.as_mut_ptr() as usize;
    let mut wr_ptr = base_addr + wr_off;
    let resp_ptr = base_addr + RPMB_RESP_HDR_LEN;
    let result_req_ptr = result_req.as_ptr() as usize as u64;

    let mut io_err = 0_i32;
    let mut done = 0_usize;
    while done < num_sec {
        let cnt = (num_sec - done).min(fpt);
        let mut multi = MmcIocMultiCmd {
            num_of_cmds: 3,
            cmds: [
                MmcIocCmd {
                    write_flag: MMC_WRITE_FLAG_RELIABLE,
                    opcode: MMC_WRITE_MULTIPLE_BLOCK,
                    flags: MMC_RSP_R1_ADTC_FLAGS,
                    blksz: RPMB_FRAME_BYTES as u32,
                    blocks: cnt as u32,
                    data_ptr: wr_ptr as u64,
                    ..MmcIocCmd::default()
                },
                MmcIocCmd {
                    write_flag: 1,
                    opcode: MMC_WRITE_MULTIPLE_BLOCK,
                    flags: MMC_RSP_R1_ADTC_FLAGS,
                    blksz: RPMB_FRAME_BYTES as u32,
                    blocks: 1,
                    data_ptr: result_req_ptr,
                    ..MmcIocCmd::default()
                },
                MmcIocCmd {
                    write_flag: 0,
                    opcode: MMC_READ_MULTIPLE_BLOCK,
                    flags: MMC_RSP_R1_ADTC_FLAGS,
                    blksz: RPMB_FRAME_BYTES as u32,
                    blocks: 1,
                    data_ptr: resp_ptr as u64,
                    ..MmcIocCmd::default()
                },
            ],
        };
        if ioctl_with_ptr(mmc_file, MMC_IOC_MULTI_CMD, &mut multi) != 0 {
            io_err = -io::Error::last_os_error()
                .raw_os_error()
                .unwrap_or(libc::EIO);
            break;
        }
        if sb[RPMB_RESP_HDR_LEN + 0x1fc] != 0 || sb[RPMB_RESP_HDR_LEN + 0x1fd] != 0 {
            break;
        }
        wr_ptr += cnt * RPMB_FRAME_BYTES;
        done += cnt;
    }

    let payload_len = if io_err == 0 {
        RPMB_FRAME_BYTES as u32
    } else {
        0
    };
    write_rpmb_resp_hdr(sb, io_err as u32, payload_len);
}

fn dispatch_rpmb_cmd(
    cmd: u32,
    sb: &mut [u8],
    mmc_file: &File,
    rpmb_sectors: u32,
    rel_sec: u32,
    result_req: &[u8; RPMB_FRAME_BYTES],
) {
    match cmd {
        RPMB_CMD_INIT => handle_rpmb_init(sb, rpmb_sectors, rel_sec),
        RPMB_CMD_READ => handle_rpmb_read(mmc_file, sb),
        RPMB_CMD_WRITE => handle_rpmb_write(mmc_file, sb, result_req),
        _ => {
            sb_write_word(sb, 1, 0);
            sb_write_word(sb, 2, (-7_i32) as u32);
            sb_write_word(sb, 3, RPMB_RESP_HDR_LEN as u32);
        }
    }
}

fn run_rpmb_listener(rpmb_path: &Path, ready_fd: OwnedFd) -> i32 {
    let Some(geom) = read_emmc_rpmb_geometry() else {
        return 1;
    };

    let Ok(mmc_file) = OpenOptions::new().read(true).write(true).open(rpmb_path) else {
        return 1;
    };
    let Ok(qsee_file) = OpenOptions::new()
        .read(true)
        .write(true)
        .open(QSEECOM_DEV_PATH)
    else {
        return 1;
    };
    let Ok(mut sb_dma) = DmaBuf::alloc(RPMB_LISTENER_SB_SIZE) else {
        return 1;
    };
    sb_dma.zero_init();

    let mut reg = QseecomRegisterListenerReq {
        listener_id: KEYMASTER_LISTENER_RPMB,
        ifd_data_fd: sb_dma.raw_fd(),
        virt_sb_base: sb_dma.as_ptr_u64(),
        sb_size: RPMB_LISTENER_SB_SIZE as u32,
        pad0: 0,
    };
    if ioctl_with_ptr(&qsee_file, QSEECOM_IOCTL_REGISTER_LISTENER_REQ, &mut reg) != 0 {
        return 1;
    }

    let mut ready_file = File::from(ready_fd);
    let _ = ready_file.write_all(&[1_u8]);
    drop(ready_file);

    // JEDEC RPMB result read request (0x0005, big-endian at bytes 510..512).
    let mut result_req = [0_u8; RPMB_FRAME_BYTES];
    result_req[511] = 0x05;

    loop {
        if ioctl_no_arg(&qsee_file, QSEECOM_IOCTL_RECEIVE_REQ) != 0 {
            let err = io::Error::last_os_error().raw_os_error().unwrap_or(0);
            if err == libc::EINTR || err == 512 {
                continue;
            }
            break;
        }
        sb_dma.with_synced_slice_mut(|sb| {
            let cmd = sb_read_word(&sb[..RPMB_LISTENER_SB_SIZE], 0);
            dispatch_rpmb_cmd(
                cmd,
                &mut sb[..RPMB_LISTENER_SB_SIZE],
                &mmc_file,
                geom.rpmb_sectors,
                geom.rel_sectors,
                &result_req,
            );
        });
        if ioctl_no_arg(&qsee_file, QSEECOM_IOCTL_SEND_RESP) != 0 {
            break;
        }
    }

    let _ = ioctl_no_arg(&qsee_file, QSEECOM_IOCTL_UNREGISTER_LISTENER_REQ);
    0
}

pub(super) struct RpmbListenerGuard {
    child_pid: Option<libc::pid_t>,
}

impl RpmbListenerGuard {
    pub(super) fn spawn(rpmb_path: &Path) -> Result<Self, String> {
        let (ready_read, ready_write) =
            pipe2_cloexec(false).map_err(|err| format!("RPMB pipe failed: {err}"))?;
        let pid = fork_process().map_err(|err| format!("RPMB fork failed (errno {err})"))?;
        if pid == 0 {
            drop(ready_read);
            exit_process(run_rpmb_listener(rpmb_path, ready_write));
        }
        drop(ready_write);

        let guard = Self {
            child_pid: Some(pid),
        };
        let mut ready_file = File::from(ready_read);
        let mut ready_byte = [0_u8; 1];
        if ready_file.read(&mut ready_byte).unwrap_or(0) != 1 || ready_byte[0] != 1 {
            return Err("RPMB listener failed to register".to_owned());
        }
        Ok(guard)
    }

    fn shutdown(&mut self) {
        let Some(pid) = self.child_pid.take() else {
            return;
        };
        kill_pid(pid, libc::SIGTERM);
        for _ in 0..10 {
            if waitpid_pid(pid, libc::WNOHANG) == pid {
                return;
            }
            sleep_ms(20);
        }
        kill_pid(pid, libc::SIGKILL);
        let _ = waitpid_pid(pid, 0);
    }
}

impl Drop for RpmbListenerGuard {
    fn drop(&mut self) {
        self.shutdown();
    }
}
