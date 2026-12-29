//! Linux MMC RPMB multi-command ioctl reader, shared structs, and sysfs geometry helpers.

use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsRawFd, RawFd};
use std::path::Path;

use qhen_sys::{
    IoctlRequest, MAX_RPMB_READ_HALF_SECTORS, RPMB_ADDR_OFFSET, RPMB_DATA_BYTES, RPMB_DATA_OFFSET,
    RPMB_FRAME_BYTES, RPMB_REQ_READ_DATA, RPMB_REQ_RESP_OFFSET, RPMB_RESP_READ_DATA,
    RPMB_RESULT_OFFSET, RPMB_RESULT_STATUS_MASK, RpmbReader, last_errno, sysfs_read_trimmed,
};

/// Default Linux eMMC RPMB character device node path.
pub const DEFAULT_EMMC_RPMB_DEV: &str = "/dev/mmcblk0rpmb";
/// Sysfs major:minor attribute for the primary eMMC RPMB character device.
pub const SYSFS_EMMC_RPMB_DEV: &str = "/sys/bus/mmc_rpmb/devices/mmcblk0rpmb/dev";
/// Sysfs major:minor attribute for the primary eMMC user-data-area block device.
pub const SYSFS_EMMC_BLK_DEV: &str = "/sys/block/mmcblk0/dev";
/// Sysfs device directory for the primary eMMC card.
pub const SYSFS_EMMC_DEVICE_DIR: &str = "/sys/block/mmcblk0/device";
/// Sysfs attribute reporting EXT_CSD RPMB_SIZE_MULT (128 KiB units, hex).
pub const SYSFS_RPMB_SIZE_MULT: &str = "/sys/block/mmcblk0/device/raw_rpmb_size_mult";
/// Sysfs attribute reporting EXT_CSD REL_WR_SEC_C (hex).
pub const SYSFS_RPMB_REL_SECTORS: &str = "/sys/block/mmcblk0/device/rel_sectors";

/// Linux MMC_IOC_MULTI_CMD ioctl request code (uapi linux/mmc/ioctl.h).
pub const MMC_IOC_MULTI_CMD_REQ: u32 = 0xc008_b301;
/// JEDEC MMC CMD25 (WRITE_MULTIPLE_BLOCK).
pub const MMC_WRITE_MULTIPLE_BLOCK: u32 = 25;
/// JEDEC MMC CMD18 (READ_MULTIPLE_BLOCK).
pub const MMC_READ_MULTIPLE_BLOCK: u32 = 18;
/// MMC_RSP_SPI_R1 | MMC_RSP_R1 | MMC_CMD_ADTC flags for RPMB block transfers.
pub const MMC_RSP_R1_ADTC_FLAGS: u32 = 0x35;
/// Write flag with bit 31 set to request a JEDEC reliable write (CMD23).
pub const MMC_WRITE_FLAG_RELIABLE: libc::c_int = 0x8000_0001_u32 as libc::c_int;

// Enhanced RPMB permits 32-frame (0x20) reliable write bursts.
const ENHANCED_RPMB_REL_SECTORS: u32 = 0x20;
// Each RPMB_SIZE_MULT unit is 128 KiB = 256 (1 << 8) 512-byte sectors.
const RPMB_SIZE_MULT_SECTOR_SHIFT: u32 = 8;

/// Mirror of Linux uapi struct mmc_ioc_cmd (linux/mmc/ioctl.h).
#[repr(C)]
#[derive(Clone, Copy, Default)]
pub struct MmcIocCmd {
    pub write_flag: libc::c_int,
    pub is_acmd: libc::c_int,
    pub opcode: u32,
    pub arg: u32,
    pub response: [u32; 4],
    pub flags: libc::c_uint,
    pub blksz: libc::c_uint,
    pub blocks: libc::c_uint,
    pub postsleep_min_us: libc::c_uint,
    pub postsleep_max_us: libc::c_uint,
    pub data_timeout_ns: libc::c_uint,
    pub cmd_timeout_ms: libc::c_uint,
    pub pad: u32,
    pub data_ptr: u64,
}

/// Mirror of Linux uapi struct mmc_ioc_multi_cmd with a fixed command array.
#[repr(C)]
pub struct MmcIocMultiCmd<const N: usize> {
    pub num_of_cmds: u64,
    pub cmds: [MmcIocCmd; N],
}

pub type MmcIocMultiCmd2 = MmcIocMultiCmd<2>;

const _: () = {
    assert!(std::mem::size_of::<MmcIocCmd>() == 0x48);
    assert!(std::mem::offset_of!(MmcIocCmd, flags) == 0x20);
    assert!(std::mem::offset_of!(MmcIocCmd, data_ptr) == 0x40);
};

/// Parsed eMMC RPMB geometry exported by Linux mmc sysfs attributes.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EmmcRpmbGeometry {
    pub raw_rpmb_size_mult: u32,
    pub rpmb_sectors: u32,
    pub rel_sectors: u32,
    pub enhanced: bool,
}

fn read_sysfs_hex_u32(path: &Path) -> Option<u32> {
    let text = sysfs_read_trimmed(path)?;
    let digits = text.strip_prefix("0x").unwrap_or(&text);
    u32::from_str_radix(digits, 16).ok()
}

/// Read eMMC RPMB geometry from a sysfs card device directory (such as /sys/block/mmcblk0/device).
pub fn read_emmc_rpmb_geometry_in(device_dir: &Path) -> Option<EmmcRpmbGeometry> {
    let raw_rpmb_size_mult = read_sysfs_hex_u32(&device_dir.join("raw_rpmb_size_mult"))?;
    let mut rel_sectors = read_sysfs_hex_u32(&device_dir.join("rel_sectors"))?;
    let enhanced =
        read_sysfs_hex_u32(&device_dir.join("enhanced_rpmb_supported")).is_some_and(|val| val != 0);
    if enhanced {
        rel_sectors = ENHANCED_RPMB_REL_SECTORS;
    }
    let rpmb_sectors = raw_rpmb_size_mult.checked_shl(RPMB_SIZE_MULT_SECTOR_SHIFT)?;
    Some(EmmcRpmbGeometry {
        raw_rpmb_size_mult,
        rpmb_sectors,
        rel_sectors,
        enhanced,
    })
}

/// Read eMMC RPMB geometry from the default primary eMMC sysfs device directory.
pub fn read_emmc_rpmb_geometry() -> Option<EmmcRpmbGeometry> {
    read_emmc_rpmb_geometry_in(Path::new(SYSFS_EMMC_DEVICE_DIR))
}

/// Read count 256-byte RPMB half-sectors starting at start_half_sector via MMC_IOC_MULTI_CMD.
pub fn rpmb_read_half_sectors(
    rpmb_fd: RawFd,
    start_half_sector: u16,
    count: u16,
) -> Result<Vec<u8>, i32> {
    if count == 0 || count > MAX_RPMB_READ_HALF_SECTORS {
        return Err(libc::EINVAL);
    }

    let mut req_frame = [0_u8; RPMB_FRAME_BYTES];
    req_frame[RPMB_ADDR_OFFSET..RPMB_ADDR_OFFSET + 2]
        .copy_from_slice(&start_half_sector.to_be_bytes());
    req_frame[RPMB_REQ_RESP_OFFSET..RPMB_REQ_RESP_OFFSET + 2]
        .copy_from_slice(&RPMB_REQ_READ_DATA.to_be_bytes());

    let mut resp_frames = vec![0_u8; usize::from(count) * RPMB_FRAME_BYTES];
    let mut multi = MmcIocMultiCmd2 {
        num_of_cmds: 2,
        cmds: [
            MmcIocCmd {
                write_flag: 1,
                opcode: MMC_WRITE_MULTIPLE_BLOCK,
                flags: MMC_RSP_R1_ADTC_FLAGS,
                blksz: RPMB_FRAME_BYTES as libc::c_uint,
                blocks: 1,
                data_ptr: req_frame.as_ptr() as usize as u64,
                ..Default::default()
            },
            MmcIocCmd {
                write_flag: 0,
                opcode: MMC_READ_MULTIPLE_BLOCK,
                flags: MMC_RSP_R1_ADTC_FLAGS,
                blksz: RPMB_FRAME_BYTES as libc::c_uint,
                blocks: libc::c_uint::from(count),
                data_ptr: resp_frames.as_mut_ptr() as usize as u64,
                ..Default::default()
            },
        ],
    };

    if unsafe { libc::ioctl(rpmb_fd, MMC_IOC_MULTI_CMD_REQ as IoctlRequest, &mut multi) } < 0 {
        return Err(last_errno());
    }

    let mut out_data = Vec::with_capacity(usize::from(count) * RPMB_DATA_BYTES);
    for frame in resp_frames.chunks_exact(RPMB_FRAME_BYTES) {
        let result = u16::from_be_bytes([frame[RPMB_RESULT_OFFSET], frame[RPMB_RESULT_OFFSET + 1]]);
        let resp =
            u16::from_be_bytes([frame[RPMB_REQ_RESP_OFFSET], frame[RPMB_REQ_RESP_OFFSET + 1]]);
        if (result & RPMB_RESULT_STATUS_MASK) != 0 || resp != RPMB_RESP_READ_DATA {
            return Err(libc::EIO);
        }
        out_data.extend_from_slice(&frame[RPMB_DATA_OFFSET..RPMB_DATA_OFFSET + RPMB_DATA_BYTES]);
    }
    Ok(out_data)
}

/// Open handle to a Linux eMMC RPMB character device implementing qhen_sys::RpmbReader.
#[derive(Debug)]
pub struct EmmcRpmb {
    file: File,
}

impl EmmcRpmb {
    /// Open an eMMC RPMB character device read-write (required by MMC_IOC_MULTI_CMD).
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = OpenOptions::new().read(true).write(true).open(path)?;
        Ok(Self { file })
    }

    /// Borrow the underlying device file.
    pub fn as_file(&self) -> &File {
        &self.file
    }
}

impl RpmbReader for EmmcRpmb {
    fn read_half_sectors(&self, start_half_sector: u16, count: u16) -> Result<Vec<u8>, i32> {
        rpmb_read_half_sectors(self.file.as_raw_fd(), start_half_sector, count)
    }
}
