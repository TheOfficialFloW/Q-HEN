//! Dual-GPT slot controller, recovery loader, and safety guards.

pub mod error;
mod wire;

use std::fs::File;
use std::path::{Path, PathBuf};

pub use error::{GptError, GptResult};
pub use qhen_sys::BootSlot;
use qhen_sys::{
    crc32_ieee, flush_block_fd, flush_block_node_cache, get_fd_size_bytes, is_all_zero,
    open_sync_rw, query_block_sector_size, read_u64_le, write_verified_at,
};

use wire::{
    GPT_ENTRY_ATTR_BASE_OFF, GPT_ENTRY_ATTR54_OFF, GPT_ENTRY_FIRST_LBA_OFF, GPT_ENTRY_LAST_LBA_OFF,
    GPT_ENTRY_MIN_SIZE, GptCopy, GptHeader, build_peer_header, decode_utf16_entry_name,
    encode_utf16_entry_name, load_gpt_copy, swap_entry_guid_and_attrs,
};

pub const DEFAULT_BY_NAME_DIR: &str = "/dev/block/by-name";

const GPT_ATTR54_PRIORITY_MASK: u8 = 0x03;
/// GPT attribute bit 50 (byte 0x36, bit 2): active-slot marker toggled by ABL on slotted entries.
pub const GPT_ATTR54_ACTIVE_BIT: u8 = 1 << 2;
const GPT_ATTR54_RETRY_SHIFT: u8 = 3;
const GPT_ATTR54_RETRY_MASK: u8 = 0x07 << GPT_ATTR54_RETRY_SHIFT;
const GPT_ATTR54_SUCCESS_BIT: u8 = 1 << 6;
const GPT_ATTR54_UNBOOTABLE_BIT: u8 = 1 << 7;

/// Priority=3, Active=1, Retry=6, BootSuccess=1.
pub const GPT_ATTR54_ACTIVE_SUCCESS: u8 = 0x77;
/// Priority=3, Active=0, Retry=6, BootSuccess=1.
pub const GPT_ATTR54_INACTIVE_SUCCESS: u8 = 0x73;
/// Priority=2, Active=0, Retry=6, BootSuccess=1 (matches ABL SetActiveSlot fallback state).
pub const GPT_ATTR54_INACTIVE_FALLBACK: u8 = 0x72;
/// Default and maximum retry counts accepted for trial-boot activation.
pub const GPT_ATTR54_DEFAULT_TRIAL_RETRIES: u8 = 3;
pub const GPT_ATTR54_MAX_TRIAL_RETRIES: u8 = 6;

/// Encode a trial-boot attr54 byte (priority=3, active=1, retry=retries, success=0, unbootable=0).
pub fn make_trial_boot_attr54(retries: u8) -> GptResult<u8> {
    if !(1..=GPT_ATTR54_MAX_TRIAL_RETRIES).contains(&retries) {
        return Err(GptError::InvalidLayout);
    }
    Ok(GPT_ATTR54_PRIORITY_MASK | GPT_ATTR54_ACTIVE_BIT | (retries << GPT_ATTR54_RETRY_SHIFT))
}

/// Qualcomm inactive slot PartitionTypeGUID (77036CD4-03D5-42BB-8ED1-37E5A88BAA34).
pub const INACTIVE_TYPE_GUID: [u8; 16] = [
    0xd4, 0x6c, 0x03, 0x77, 0xd5, 0x03, 0xbb, 0x42, 0x8e, 0xd1, 0x37, 0xe5, 0xa8, 0x8b, 0xaa, 0x34,
];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct SlotAttr(pub u8);

impl SlotAttr {
    pub fn priority(self) -> u8 {
        self.0 & GPT_ATTR54_PRIORITY_MASK
    }

    pub fn is_active(self) -> bool {
        (self.0 & GPT_ATTR54_ACTIVE_BIT) != 0
    }

    pub fn retries(self) -> u8 {
        (self.0 & GPT_ATTR54_RETRY_MASK) >> GPT_ATTR54_RETRY_SHIFT
    }

    pub fn is_successful(self) -> bool {
        (self.0 & GPT_ATTR54_SUCCESS_BIT) != 0
    }

    pub fn is_unbootable(self) -> bool {
        (self.0 & GPT_ATTR54_UNBOOTABLE_BIT) != 0
    }

    pub fn is_healthy_bootable(self) -> bool {
        self.is_successful() && !self.is_unbootable() && self.priority() > 0
    }

    pub fn is_active_healthy(self) -> bool {
        self.is_active() && self.is_healthy_bootable()
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SlottedEntryPair {
    pub base: String,
    pub idx_a: usize,
    pub idx_b: usize,
}

impl SlottedEntryPair {
    pub fn src_dst(&self, cur_slot: BootSlot) -> (usize, usize) {
        cur_slot.pick((self.idx_a, self.idx_b), (self.idx_b, self.idx_a))
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum GptVerifyMode {
    /// Require valid primary and backup CRCs plus bit-for-bit identical tables.
    Strict,
    /// Allow loading primary GPT even if backup differs (for recovery/repair).
    PrimaryTolerant,
    /// Adopt valid primary (flagging backup corruption for repair), or recover from valid backup.
    Recoverable,
}

#[derive(Clone)]
pub struct LoadedGpt {
    disk_path: PathBuf,
    lba_size: usize,
    pri_hdr: GptHeader,
    bak_hdr: GptHeader,
    pri_hdr_blk: Vec<u8>,
    bak_hdr_blk: Vec<u8>,
    pri_entries: Vec<u8>,
    bak_entries: Vec<u8>,
    idx_boot_a: Option<usize>,
    idx_boot_b: Option<usize>,
    pri_valid: bool,
    bak_valid: bool,
    repair_needed: bool,
}

impl LoadedGpt {
    pub fn load_and_verify(disk_path: &Path) -> GptResult<Self> {
        Self::load_with_mode(disk_path, GptVerifyMode::Strict)
    }

    pub fn load_with_mode(disk_path: &Path, mode: GptVerifyMode) -> GptResult<Self> {
        let gpt = Self::load_recoverable(disk_path)?;
        let valid = match mode {
            GptVerifyMode::Recoverable => true,
            GptVerifyMode::PrimaryTolerant => {
                gpt.pri_valid && gpt.pri_hdr.my_lba == 1 && gpt.pri_hdr.alternate_lba > 2
            }
            GptVerifyMode::Strict => {
                gpt.pri_valid
                    && gpt.bak_valid
                    && !gpt.repair_needed
                    && gpt.pri_hdr.my_lba == 1
                    && gpt.pri_hdr.alternate_lba > 2
                    && gpt.bak_hdr.my_lba == gpt.pri_hdr.alternate_lba
                    && gpt.bak_hdr.alternate_lba == 1
                    && gpt.bak_hdr.num_partition_entries == gpt.pri_hdr.num_partition_entries
                    && gpt.bak_hdr.sizeof_partition_entry == gpt.pri_hdr.sizeof_partition_entry
            }
        };
        if !valid {
            return Err(GptError::CorruptTable);
        }
        Ok(gpt)
    }

    // Follows EDK2 PartitionDxe precedence: adopt valid Primary when present,
    // falling back to valid Backup only when Primary fails validation.
    fn load_recoverable(disk_path: &Path) -> GptResult<Self> {
        flush_block_node_cache(disk_path);
        let file = File::open(disk_path)
            .map_err(|err| GptError::Io(err.raw_os_error().unwrap_or(libc::EIO)))?;
        let disk_bytes = get_fd_size_bytes(&file)?;

        // Regular-file disk images do not support BLKSSZGET, so probe both sizes only for None.
        let candidates: &[usize] = match query_block_sector_size(&file) {
            Some(4096) => &[4096],
            Some(512) => &[512],
            Some(_) => return Err(GptError::CorruptTable),
            None => &[512, 4096],
        };

        for &lba_size in candidates {
            let total_sectors = disk_bytes / (lba_size as u64);
            if total_sectors < 6 {
                continue;
            }
            let pri = load_gpt_copy(&file, lba_size, total_sectors, 1, true);
            let probe_alt = pri
                .hdr
                .as_ref()
                .map_or(total_sectors - 1, |hdr| hdr.alternate_lba);
            let mut bak = load_gpt_copy(&file, lba_size, total_sectors, probe_alt, false);
            if !bak.entries_valid && pri.hdr.is_some() && probe_alt != total_sectors - 1 {
                bak = load_gpt_copy(&file, lba_size, total_sectors, total_sectors - 1, false);
            }

            if let Some(loaded) = Self::assemble_from_primary(disk_path, lba_size, &pri, &bak) {
                return Ok(loaded);
            }
            if let Some(loaded) = Self::assemble_from_backup(disk_path, lba_size, &bak) {
                return Ok(loaded);
            }
        }

        Err(GptError::CorruptTable)
    }

    fn assemble_from_primary(
        disk_path: &Path,
        lba_size: usize,
        pri: &GptCopy,
        bak: &GptCopy,
    ) -> Option<Self> {
        let pri_hdr = pri.hdr.as_ref().filter(|_| pri.entries_valid)?.clone();
        let table_secs = pri_hdr.entries_byte_len()?.div_ceil(lba_size) as u64;

        let exact_match = bak.entries_valid
            && bak.hdr.as_ref().is_some_and(|bak_hdr| {
                bak_hdr.num_partition_entries == pri_hdr.num_partition_entries
                    && bak_hdr.sizeof_partition_entry == pri_hdr.sizeof_partition_entry
                    && bak_hdr.my_lba == pri_hdr.alternate_lba
                    && bak.entries == pri.entries
            });

        let (bak_hdr, bak_hdr_blk, bak_entries, repair_needed) =
            if exact_match && let Some(hdr) = bak.hdr.clone() {
                (hdr, bak.hdr_blk.clone(), bak.entries.clone(), false)
            } else {
                let bak_part_lba = Self::select_backup_entry_lba(&pri_hdr, bak, table_secs)?;
                let (rebuilt_hdr, rebuilt_blk) = build_peer_header(
                    &pri.hdr_blk,
                    &pri_hdr,
                    pri_hdr.alternate_lba,
                    1,
                    bak_part_lba,
                    lba_size,
                )?;
                (rebuilt_hdr, rebuilt_blk, pri.entries.clone(), true)
            };

        Some(Self::from_parts(
            disk_path,
            lba_size,
            pri_hdr,
            bak_hdr,
            pri.hdr_blk.clone(),
            bak_hdr_blk,
            pri.entries.clone(),
            bak_entries,
            true,
            bak.entries_valid,
            repair_needed,
        ))
    }

    fn select_backup_entry_lba(pri_hdr: &GptHeader, bak: &GptCopy, table_secs: u64) -> Option<u64> {
        let cand_lba = bak.hdr.as_ref().map_or(0, |h| h.partition_entry_lba);
        if cand_lba > pri_hdr.last_usable_lba
            && cand_lba
                .checked_add(table_secs)
                .is_some_and(|end| end <= pri_hdr.alternate_lba)
        {
            return Some(cand_lba);
        }
        pri_hdr.last_usable_lba.checked_add(1).filter(|start| {
            start
                .checked_add(table_secs)
                .is_some_and(|end| end <= pri_hdr.alternate_lba)
        })
    }

    fn assemble_from_backup(disk_path: &Path, lba_size: usize, bak: &GptCopy) -> Option<Self> {
        let bak_hdr = bak.hdr.as_ref().filter(|_| bak.entries_valid)?.clone();
        let table_secs = bak_hdr.entries_byte_len()?.div_ceil(lba_size) as u64;
        if 2 + table_secs > bak_hdr.first_usable_lba {
            return None;
        }
        let (pri_hdr, pri_hdr_blk) =
            build_peer_header(&bak.hdr_blk, &bak_hdr, 1, bak_hdr.my_lba, 2, lba_size)?;
        Some(Self::from_parts(
            disk_path,
            lba_size,
            pri_hdr,
            bak_hdr,
            pri_hdr_blk,
            bak.hdr_blk.clone(),
            bak.entries.clone(),
            bak.entries.clone(),
            false,
            true,
            true,
        ))
    }

    #[allow(clippy::too_many_arguments)]
    fn from_parts(
        disk_path: &Path,
        lba_size: usize,
        pri_hdr: GptHeader,
        bak_hdr: GptHeader,
        pri_hdr_blk: Vec<u8>,
        bak_hdr_blk: Vec<u8>,
        pri_entries: Vec<u8>,
        bak_entries: Vec<u8>,
        pri_valid: bool,
        bak_valid: bool,
        repair_needed: bool,
    ) -> Self {
        let (idx_boot_a, idx_boot_b) = Self::scan_boot_indices(
            pri_hdr.num_partition_entries,
            pri_hdr.sizeof_partition_entry,
            &pri_entries,
        );
        Self {
            disk_path: disk_path.to_path_buf(),
            lba_size,
            pri_hdr,
            bak_hdr,
            pri_hdr_blk,
            bak_hdr_blk,
            pri_entries,
            bak_entries,
            idx_boot_a,
            idx_boot_b,
            pri_valid,
            bak_valid,
            repair_needed,
        }
    }

    fn scan_boot_indices(
        num_entries: usize,
        stride: usize,
        entries: &[u8],
    ) -> (Option<usize>, Option<usize>) {
        let mut idx_a = None;
        let mut idx_b = None;
        for idx in 0..num_entries {
            let entry = &entries[idx * stride..idx * stride + GPT_ENTRY_MIN_SIZE];
            match decode_utf16_entry_name(entry).as_str() {
                "boot_a" => idx_a = Some(idx),
                "boot_b" => idx_b = Some(idx),
                _ => {}
            }
        }
        (idx_a, idx_b)
    }

    pub fn disk_path(&self) -> &Path {
        &self.disk_path
    }

    pub fn lba_size(&self) -> usize {
        self.lba_size
    }

    pub fn pri_valid(&self) -> bool {
        self.pri_valid
    }

    pub fn bak_valid(&self) -> bool {
        self.bak_valid
    }

    pub fn repair_needed(&self) -> bool {
        self.repair_needed
    }

    pub fn num_entries(&self) -> usize {
        self.pri_hdr.num_partition_entries
    }

    pub fn populated_count(&self) -> usize {
        (0..self.num_entries())
            .filter(|&idx| !self.entry_is_empty(idx))
            .count()
    }

    pub fn usable_lba_range(&self) -> (u64, u64) {
        (self.pri_hdr.first_usable_lba, self.pri_hdr.last_usable_lba)
    }

    pub fn boot_entry_idx(&self, slot: BootSlot) -> Option<usize> {
        slot.pick(self.idx_boot_a, self.idx_boot_b)
    }

    fn pri_entry_slice(&self, idx: usize) -> &[u8] {
        let stride = self.pri_hdr.sizeof_partition_entry;
        &self.pri_entries[idx * stride..(idx + 1) * stride]
    }

    pub fn entry_is_empty(&self, idx: usize) -> bool {
        idx >= self.num_entries() || is_all_zero(self.pri_entry_slice(idx))
    }

    pub fn entry_name(&self, idx: usize) -> String {
        if idx >= self.num_entries() {
            return String::new();
        }
        decode_utf16_entry_name(self.pri_entry_slice(idx))
    }

    pub fn set_entry_name(&mut self, idx: usize, name: &str) {
        let pri_off = idx * self.pri_hdr.sizeof_partition_entry;
        let bak_off = idx * self.bak_hdr.sizeof_partition_entry;
        encode_utf16_entry_name(
            &mut self.pri_entries[pri_off..pri_off + GPT_ENTRY_MIN_SIZE],
            name,
        );
        encode_utf16_entry_name(
            &mut self.bak_entries[bak_off..bak_off + GPT_ENTRY_MIN_SIZE],
            name,
        );
    }

    pub fn entry_type_guid(&self, idx: usize) -> [u8; 16] {
        let mut guid = [0_u8; 16];
        guid.copy_from_slice(&self.pri_entry_slice(idx)[..16]);
        guid
    }

    pub fn set_entry_type_guid(&mut self, idx: usize, guid: &[u8; 16]) {
        let pri_off = idx * self.pri_hdr.sizeof_partition_entry;
        let bak_off = idx * self.bak_hdr.sizeof_partition_entry;
        self.pri_entries[pri_off..pri_off + 16].copy_from_slice(guid);
        self.bak_entries[bak_off..bak_off + 16].copy_from_slice(guid);
    }

    /// Swap only the 16-byte PartitionTypeGUID between two entries on the same disk,
    /// leaving every attribute byte untouched.
    pub fn swap_type_guid_in_place(&mut self, idx_a: usize, idx_b: usize) {
        if idx_a == idx_b {
            return;
        }
        let guid_a = self.entry_type_guid(idx_a);
        let guid_b = self.entry_type_guid(idx_b);
        self.set_entry_type_guid(idx_a, &guid_b);
        self.set_entry_type_guid(idx_b, &guid_a);
    }

    /// Swap only the 16-byte PartitionTypeGUID between an entry on this disk and one on another.
    pub fn swap_type_guid_with(&mut self, my_idx: usize, other: &mut Self, other_idx: usize) {
        let my_guid = self.entry_type_guid(my_idx);
        let other_guid = other.entry_type_guid(other_idx);
        self.set_entry_type_guid(my_idx, &other_guid);
        other.set_entry_type_guid(other_idx, &my_guid);
    }

    /// Determine the active owner of a slotted pair that may span two distinct GPT disks.
    /// Non-inactive PartitionTypeGUID takes precedence over a distinct active attr54 bit.
    pub fn detect_cross_pair_owner(
        gpt_a: &Self,
        idx_a: usize,
        gpt_b: &Self,
        idx_b: usize,
    ) -> Option<BootSlot> {
        match (
            gpt_a.entry_is_inactive_guid(idx_a),
            gpt_b.entry_is_inactive_guid(idx_b),
        ) {
            (false, true) => return Some(BootSlot::SlotA),
            (true, false) => return Some(BootSlot::SlotB),
            _ => {}
        }
        let active_a = SlotAttr(gpt_a.entry_attr54(idx_a)).is_active();
        let active_b = SlotAttr(gpt_b.entry_attr54(idx_b)).is_active();
        match (active_a, active_b) {
            (true, false) => Some(BootSlot::SlotA),
            (false, true) => Some(BootSlot::SlotB),
            _ => None,
        }
    }

    /// Returns true if primary and backup entry arrays both match another loaded GPT verbatim.
    pub fn has_entries_equal(&self, other: &Self) -> bool {
        self.pri_entries == other.pri_entries && self.bak_entries == other.bak_entries
    }

    /// Returns true if every entry shares the same 16-byte PartitionTypeGUID as another GPT.
    pub fn has_type_guids_equal(&self, other: &Self) -> bool {
        self.num_entries() == other.num_entries()
            && (0..self.num_entries())
                .all(|idx| self.entry_type_guid(idx) == other.entry_type_guid(idx))
    }

    /// Returns true if entry idx is byte-for-byte identical in both GPT tables.
    pub fn entry_bytes_equal(&self, other: &Self, idx: usize) -> bool {
        self.pri_hdr.sizeof_partition_entry == other.pri_hdr.sizeof_partition_entry
            && self.pri_entry_slice(idx) == other.pri_entry_slice(idx)
    }

    /// Returns true if entry idx differs only in PartitionTypeGUID (0..16) and Attributes (48..56).
    pub fn entry_bytes_equal_except_guid_and_attr54(&self, other: &Self, idx: usize) -> bool {
        if self.pri_hdr.sizeof_partition_entry != other.pri_hdr.sizeof_partition_entry {
            return false;
        }
        let left = self.pri_entry_slice(idx);
        let right = other.pri_entry_slice(idx);
        left[16..GPT_ENTRY_ATTR_BASE_OFF] == right[16..GPT_ENTRY_ATTR_BASE_OFF]
            && left[GPT_ENTRY_ATTR_BASE_OFF + 8..] == right[GPT_ENTRY_ATTR_BASE_OFF + 8..]
    }

    pub fn entry_is_inactive_guid(&self, idx: usize) -> bool {
        self.entry_type_guid(idx) == INACTIVE_TYPE_GUID
    }

    pub fn entry_attr54(&self, idx: usize) -> u8 {
        self.pri_entry_slice(idx)[GPT_ENTRY_ATTR54_OFF]
    }

    pub fn set_entry_attr54(&mut self, idx: usize, val: u8) {
        let pri_off = idx * self.pri_hdr.sizeof_partition_entry + GPT_ENTRY_ATTR54_OFF;
        let bak_off = idx * self.bak_hdr.sizeof_partition_entry + GPT_ENTRY_ATTR54_OFF;
        self.pri_entries[pri_off] = val;
        self.bak_entries[bak_off] = val;
    }

    pub fn entry_lba_range(&self, idx: usize) -> Option<(u64, u64)> {
        let entry = self.pri_entry_slice(idx);
        let flba = read_u64_le(entry, GPT_ENTRY_FIRST_LBA_OFF);
        let llba = read_u64_le(entry, GPT_ENTRY_LAST_LBA_OFF);
        (flba != 0 && llba >= flba).then_some((flba, llba))
    }

    pub fn entry_byte_range(&self, idx: usize) -> Option<(u64, u64)> {
        let (flba, llba) = self.entry_lba_range(idx)?;
        let lba = self.lba_size as u64;
        let offset = flba.checked_mul(lba)?;
        let bytes = llba.checked_sub(flba)?.checked_add(1)?.checked_mul(lba)?;
        Some((offset, bytes))
    }

    pub fn find_entry_by_name(&self, target: &str) -> Option<usize> {
        (0..self.num_entries()).find(|&idx| {
            let entry = self.pri_entry_slice(idx);
            read_u64_le(entry, GPT_ENTRY_FIRST_LBA_OFF) != 0
                && decode_utf16_entry_name(entry) == target
        })
    }

    pub fn boot_attrs(&self) -> GptResult<(SlotAttr, SlotAttr)> {
        let idx_a = self.idx_boot_a.ok_or(GptError::InvalidLayout)?;
        let idx_b = self.idx_boot_b.ok_or(GptError::InvalidLayout)?;
        Ok((
            SlotAttr(self.entry_attr54(idx_a)),
            SlotAttr(self.entry_attr54(idx_b)),
        ))
    }

    pub fn detect_active_slot(&self) -> Option<BootSlot> {
        let (idx_a, idx_b) = (self.idx_boot_a?, self.idx_boot_b?);
        self.detect_pair_owner(idx_a, idx_b)
    }

    pub fn verify_no_overlap_and_bounds(&self) -> GptResult<()> {
        let (first_usable, last_usable) = self.usable_lba_range();
        let mut spans = Vec::new();
        for idx in 0..self.num_entries() {
            if self.entry_is_empty(idx) {
                continue;
            }
            let (flba, llba) = self
                .entry_lba_range(idx)
                .ok_or(GptError::OverlapOrOutOfBounds)?;
            if flba < first_usable || llba < flba || llba > last_usable {
                return Err(GptError::OverlapOrOutOfBounds);
            }
            spans.push((flba, llba));
        }
        spans.sort_unstable();
        if spans.windows(2).any(|w| w[0].1 >= w[1].0) {
            return Err(GptError::OverlapOrOutOfBounds);
        }
        Ok(())
    }

    pub fn commit_and_verify(&mut self) -> GptResult<()> {
        let arr_crc = crc32_ieee(&self.pri_entries);
        if crc32_ieee(&self.bak_entries) != arr_crc {
            return Err(GptError::InvalidLayout);
        }

        self.pri_hdr.update_crcs(&mut self.pri_hdr_blk, arr_crc);
        self.bak_hdr.update_crcs(&mut self.bak_hdr_blk, arr_crc);

        let file = open_sync_rw(&self.disk_path)?;
        let lba_u64 = self.lba_size as u64;

        // Commit backup GPT before primary so mid-write power loss keeps a valid table.
        write_verified_at(
            &file,
            self.bak_hdr.partition_entry_lba * lba_u64,
            &self.bak_entries,
        )?;
        write_verified_at(
            &file,
            self.pri_hdr.alternate_lba * lba_u64,
            &self.bak_hdr_blk,
        )?;
        write_verified_at(
            &file,
            self.pri_hdr.partition_entry_lba * lba_u64,
            &self.pri_entries,
        )?;
        write_verified_at(&file, lba_u64, &self.pri_hdr_blk)?;
        flush_block_fd(&file);
        drop(file);

        let verified = Self::load_and_verify(&self.disk_path)?;
        if verified.pri_entries != self.pri_entries || verified.bak_entries != self.bak_entries {
            return Err(GptError::VerifyMismatch);
        }
        self.pri_valid = true;
        self.bak_valid = true;
        self.repair_needed = false;
        Ok(())
    }

    pub fn collect_slotted_pairs(&self) -> Vec<SlottedEntryPair> {
        (0..self.num_entries())
            .filter(|&idx| !self.entry_is_empty(idx))
            .filter_map(|idx_a| {
                let name = self.entry_name(idx_a);
                let stem = name.strip_suffix("_a").filter(|s| !s.is_empty())?;
                let idx_b = self.find_entry_by_name(&BootSlot::SlotB.partition_name(stem))?;
                Some(SlottedEntryPair {
                    base: stem.to_owned(),
                    idx_a,
                    idx_b,
                })
            })
            .collect()
    }

    pub fn collect_slotted_pairs_verified(&self) -> GptResult<Vec<SlottedEntryPair>> {
        let slotted_entries = (0..self.num_entries())
            .filter(|&idx| !self.entry_is_empty(idx))
            .filter(|&idx| {
                let name = self.entry_name(idx);
                name.strip_suffix("_a")
                    .or_else(|| name.strip_suffix("_b"))
                    .is_some_and(|stem| !stem.is_empty())
            })
            .count();
        let pairs = self.collect_slotted_pairs();
        if slotted_entries != pairs.len() * 2 {
            return Err(GptError::CorruptTable);
        }
        Ok(pairs)
    }

    /// Swap type_guid and all 8 attribute bytes across all *_a/*_b pairs whose
    /// active owner differs from target_slot, without committing to disk.
    pub fn swap_slotted_pairs_in_memory(&mut self, target_slot: BootSlot) {
        let pri_stride = self.pri_hdr.sizeof_partition_entry;
        let bak_stride = self.bak_hdr.sizeof_partition_entry;
        for pair in self.collect_slotted_pairs() {
            let owner = self.detect_pair_owner(pair.idx_a, pair.idx_b);
            if owner.is_none() || owner == Some(target_slot) {
                continue;
            }
            swap_entry_guid_and_attrs(&mut self.pri_entries, pri_stride, pair.idx_a, pair.idx_b);
            swap_entry_guid_and_attrs(&mut self.bak_entries, bak_stride, pair.idx_a, pair.idx_b);
        }
    }

    // Precedence shared by slot detection, in-memory swaps, and bootctl:
    // non-inactive TypeGUID wins first, falling back to distinct Active attr54 bit.
    fn detect_pair_owner(&self, idx_a: usize, idx_b: usize) -> Option<BootSlot> {
        Self::detect_cross_pair_owner(self, idx_a, self, idx_b)
    }
}

/// Parse primary GPT boot_a/boot_b slot attributes from a disk prefix buffer
/// covering LBA 0 through the end of the primary partition entry array.
pub fn gpt_boot_attrs_from_prefix(prefix: &[u8]) -> GptResult<(SlotAttr, SlotAttr)> {
    for lba_size in [512_usize, 4096_usize] {
        let Some(hdr_end) = lba_size.checked_mul(2) else {
            continue;
        };
        if prefix.len() < hdr_end {
            continue;
        }
        let Some(hdr) = GptHeader::parse(&prefix[lba_size..hdr_end], lba_size) else {
            continue;
        };
        if hdr.my_lba != 1 || hdr.first_usable_lba <= 2 {
            continue;
        }
        let Some(entries_bytes) = hdr.entries_byte_len() else {
            continue;
        };
        let Some(entries_off) = hdr
            .partition_entry_lba
            .checked_mul(lba_size as u64)
            .and_then(|off| usize::try_from(off).ok())
        else {
            continue;
        };
        let Some(entries_end) = entries_off.checked_add(entries_bytes) else {
            return Err(GptError::BufferTooSmall);
        };
        if entries_end > prefix.len() {
            return Err(GptError::BufferTooSmall);
        }
        let entries = &prefix[entries_off..entries_end];
        if crc32_ieee(entries) != hdr.partition_entry_array_crc32 {
            return Err(GptError::CorruptTable);
        }
        let (Some(idx_a), Some(idx_b)) = LoadedGpt::scan_boot_indices(
            hdr.num_partition_entries,
            hdr.sizeof_partition_entry,
            entries,
        ) else {
            return Err(GptError::InvalidLayout);
        };
        let stride = hdr.sizeof_partition_entry;
        return Ok((
            SlotAttr(entries[idx_a * stride + GPT_ENTRY_ATTR54_OFF]),
            SlotAttr(entries[idx_b * stride + GPT_ENTRY_ATTR54_OFF]),
        ));
    }
    Err(GptError::CorruptTable)
}
