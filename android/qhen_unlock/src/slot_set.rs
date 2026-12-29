//! Storage-agnostic single-disk and multi-disk GPT discovery, global A/B pairing,
//! and rollback-safe slot switching.

use std::collections::{BTreeMap, BTreeSet};
use std::fs::File;
use std::path::{Path, PathBuf};

use qhen_avb::AVB_IMAGE_MAGIC;
use qhen_bootimg::{BOOT_IMAGE_MAGIC, VENDOR_BOOT_IMAGE_MAGIC};
use qhen_gpt::{BootSlot, GPT_ATTR54_ACTIVE_BIT, GptVerifyMode, INACTIVE_TYPE_GUID, LoadedGpt};
use qhen_sys::{block_abort_signals, drop_page_cache, format_size, pread_full};

use crate::avb_verify::AvbPartitionSource;
use crate::common::{check_misc_vab_clean_at, flush_by_name_cache, read_misc_vab_status_at};

/// Original and temporary GPT names for vbmeta_a when slot-A AVB bypass rename is used.
pub const VBMETA_GPT_ORIG_NAME: &str = "vbmeta_a";
pub const VBMETA_GPT_PATCHED_NAME: &str = "vbmeta_x";

const MAX_SLOTTED_PAIRS: usize = 64;
const ELF_MAGIC: &[u8] = b"\x7fELF";
const DTBO_MAGIC: &[u8] = &[0xd7, 0xb7, 0xab, 0x1e];

/// Trailing filler partition repeated verbatim across distinct storage disks.
const ALLOWED_CROSS_DISK_UNSLOTTED: &[&str] = &["last_parti"];

/// Expected leading magic bytes for recognized firmware partitions.
const FIRMWARE_MAGICS: &[(&str, &[u8])] = &[
    ("xbl", ELF_MAGIC),
    ("xbl_config", ELF_MAGIC),
    ("xbl_ramdump", ELF_MAGIC),
    ("uefi", ELF_MAGIC),
    ("aop", ELF_MAGIC),
    ("aop_config", ELF_MAGIC),
    ("tz", ELF_MAGIC),
    ("hyp", ELF_MAGIC),
    ("abl", ELF_MAGIC),
    ("keymaster", ELF_MAGIC),
    ("devcfg", ELF_MAGIC),
    ("qupfw", ELF_MAGIC),
    ("uefisecapp", ELF_MAGIC),
    ("imagefv", ELF_MAGIC),
    ("shrm", ELF_MAGIC),
    ("cpucp", ELF_MAGIC),
    ("featenabler", ELF_MAGIC),
    ("boot", BOOT_IMAGE_MAGIC),
    ("init_boot", BOOT_IMAGE_MAGIC),
    ("recovery", BOOT_IMAGE_MAGIC),
    ("pvmfw", BOOT_IMAGE_MAGIC),
    ("vendor_boot", VENDOR_BOOT_IMAGE_MAGIC),
    ("vbmeta", AVB_IMAGE_MAGIC),
    ("vbmeta_system", AVB_IMAGE_MAGIC),
    ("dtbo", DTBO_MAGIC),
];

/// Hardware slot-selection control used alongside GPT updates on multi-unit boot storage.
pub trait SlotSwitchControl {
    /// Short label for the hardware selector in diagnostics (for example, "boot_unit").
    fn selector_name(&self) -> &'static str {
        "hardware selector"
    }
    /// Human-readable description of the backing hardware control endpoint.
    fn describe(&self) -> String;
    /// Confirms the control endpoint can be opened read-write before staging writes.
    fn verify_writable_open(&self) -> Result<(), String>;
    /// Reads the active hardware slot selector and verifies consistency across views.
    fn read_consistent(&self) -> Result<u8, String>;
    /// Returns the expected hardware selector value for slot.
    fn target_id_for_slot(&self, slot: BootSlot) -> u8;
    /// Switches the hardware slot selector to target_id and verifies readback.
    fn set_and_verify(&self, target_id: u8) -> Result<(), String>;
    /// Prints platform-specific hardware selector diagnostics for --status.
    fn print_status(&self, _active_slot: BootSlot) {}
}

/// Input descriptor for a candidate block device or offline disk image.
#[derive(Clone, Debug)]
pub struct DiskSpec {
    pub path: PathBuf,
    pub unit_id: Option<u32>,
    pub read_only: bool,
}

/// Loaded GPT for one relevant disk holding slotted entries, super, or misc.
pub struct StorageDisk {
    pub path: PathBuf,
    pub unit_id: Option<u32>,
    pub read_only: bool,
    pub gpt: LoadedGpt,
}

/// Resolved location of a GPT partition across the discovered storage set.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PartRef {
    pub disk_idx: usize,
    pub entry_idx: usize,
    pub name: String,
    pub offset: u64,
    pub bytes: u64,
}

/// Paired *_a / *_b partition entries on the same disk or across distinct boot disks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CrossDiskPair {
    pub base: String,
    pub slot_a: PartRef,
    pub slot_b: PartRef,
}

impl CrossDiskPair {
    pub fn part(&self, slot: BootSlot) -> &PartRef {
        slot.pick(&self.slot_a, &self.slot_b)
    }

    pub fn src_dst(&self, cur_slot: BootSlot) -> (&PartRef, &PartRef) {
        cur_slot.pick((&self.slot_a, &self.slot_b), (&self.slot_b, &self.slot_a))
    }
}

/// Validation policy controlling how StorageSlotSet loads and checks GPT layouts.
#[derive(Clone, Copy, Debug)]
pub struct SlotLoadPolicy<'a> {
    pub verify_mode: GptVerifyMode,
    pub required_bases: &'a [&'a str],
    pub allowed_unpaired: &'a [&'a str],
    /// Optional required (base_name, slot_a_unit_id, slot_b_unit_id) placement constraints.
    pub required_unit_placements: &'a [(&'a str, u32, u32)],
    pub allow_vbmeta_x_rename: bool,
}

/// Strategy used to update slotted GPT entries during slot switchover.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PairSwitchMode {
    /// Require every slotted pair to have a clear owner, swap PartitionTypeGUID, and toggle
    /// only GPT_ATTR54_ACTIVE_BIT on non-boot pairs.
    AllPairsGuidAndActiveBit,
    /// Swap PartitionTypeGUID and attribute bytes on pairs whose active owner matches cur_slot
    /// while leaving un-owned pairs untouched.
    OwnedPairsOnly,
}

/// Parameters controlling an atomic GPT (and optional hardware slot selector) switchover.
#[derive(Clone, Copy, Debug)]
pub struct CoreSlotSwitchPlan {
    pub cur_slot: BootSlot,
    pub target_slot: BootSlot,
    pub cur_boot_attr54: u8,
    pub target_boot_attr54: u8,
    pub expect_cur_hw_id: Option<u8>,
    pub require_all_pairs_on_cur: bool,
    pub block_signals: bool,
}

/// Validated view over all disks carrying slotted partitions, super, or misc.
pub struct StorageSlotSet {
    pub disks: Vec<StorageDisk>,
    pub pairs: Vec<CrossDiskPair>,
    pub unpaired: Vec<String>,
    parts_by_name: BTreeMap<String, PartRef>,
    boot_disk_idx: usize,
    super_part: PartRef,
    misc_part: PartRef,
    slotted_disk_indices: Vec<usize>,
    vbmeta_entry_idx: Option<usize>,
    vbmeta_renamed: bool,
}

fn split_slotted_name(name: &str) -> Option<(&str, BootSlot)> {
    if let Some(stem) = name.strip_suffix("_a").filter(|stem| !stem.is_empty()) {
        return Some((stem, BootSlot::SlotA));
    }
    if let Some(stem) = name.strip_suffix("_b").filter(|stem| !stem.is_empty()) {
        return Some((stem, BootSlot::SlotB));
    }
    None
}

fn gpt_is_relevant(gpt: &LoadedGpt) -> bool {
    (0..gpt.num_entries()).any(|idx| {
        if gpt.entry_is_empty(idx) {
            return false;
        }
        let name = gpt.entry_name(idx);
        name == "super"
            || name == "misc"
            || name == VBMETA_GPT_PATCHED_NAME
            || split_slotted_name(&name).is_some()
    })
}

fn ranges_overlap(left: &PartRef, right: &PartRef) -> bool {
    if left.disk_idx != right.disk_idx {
        return false;
    }
    let left_end = left.offset.saturating_add(left.bytes);
    let right_end = right.offset.saturating_add(right.bytes);
    left.offset < right_end && right.offset < left_end
}

fn check_magic_at(file: &File, part: &PartRef, expected: &[u8]) -> Result<(), String> {
    if part.bytes < expected.len() as u64 {
        return Err(format!(
            "{} too small ({})",
            part.name,
            format_size(part.bytes)
        ));
    }
    let mut buf = vec![0_u8; expected.len()];
    pread_full(file, &mut buf, part.offset)
        .map_err(|err| format!("Failed reading {} magic (errno {err})", part.name))?;
    if buf != expected {
        return Err(format!(
            "{} has unexpected magic prefix {buf:02x?} (expected {expected:02x?})",
            part.name
        ));
    }
    Ok(())
}

/// Drops page cache for part and reads its full bytes, enforcing an upper sanity bound.
pub fn read_part_cold(file: &File, part: &PartRef, max_bytes: u64) -> Result<Vec<u8>, String> {
    if part.bytes == 0 || part.bytes > max_bytes {
        return Err(format!(
            "{}: unexpected partition size {}",
            part.name,
            format_size(part.bytes)
        ));
    }
    drop_page_cache(file, part.offset, part.bytes);
    let mut buf = vec![0_u8; part.bytes as usize];
    pread_full(file, &mut buf, part.offset)
        .map_err(|err| format!("Failed reading {} (errno {err})", part.name))?;
    Ok(buf)
}

/// Clears active/priority bits and sets priority=2 while preserving retries/success/unbootable,
/// mirroring bootloader SetActiveSlot when demoting the previous boot slot.
pub fn demote_boot_attr54(current: u8) -> u8 {
    (current & !0x07) | 0x02
}

fn validate_unit_placements(
    disks: &[StorageDisk],
    pairs: &[CrossDiskPair],
    placements: &[(&str, u32, u32)],
) -> Result<(), String> {
    for &(base, exp_a, exp_b) in placements {
        let pair = pairs
            .iter()
            .find(|item| item.base == base)
            .ok_or_else(|| format!("Missing required boot unit pair {base}_a/{base}_b"))?;
        let unit_a = disks[pair.slot_a.disk_idx].unit_id;
        let unit_b = disks[pair.slot_b.disk_idx].unit_id;
        if unit_a != Some(exp_a) || unit_b != Some(exp_b) {
            return Err(format!(
                "Unexpected storage unit placement for {base}: _a is on {unit_a:?} (expected unit {exp_a}), _b is on {unit_b:?} (expected unit {exp_b})"
            ));
        }
        if pair.slot_a.disk_idx == pair.slot_b.disk_idx {
            return Err(format!(
                "{base}_a and {base}_b unexpectedly share the same disk"
            ));
        }
    }
    Ok(())
}

fn entry_bytes_equal_except_name(
    left_gpt: &LoadedGpt,
    right_gpt: &LoadedGpt,
    idx: usize,
    allow_guid_and_attrs: bool,
) -> bool {
    let mut left_copy = left_gpt.clone();
    left_copy.set_entry_name(idx, &right_gpt.entry_name(idx));
    if allow_guid_and_attrs {
        left_copy.entry_bytes_equal_except_guid_and_attr54(right_gpt, idx)
    } else {
        left_copy.entry_bytes_equal(right_gpt, idx)
    }
}

fn validate_staged_switch(
    orig: &[LoadedGpt],
    staged: &[LoadedGpt],
    pairs: &[CrossDiskPair],
    boot_disk_idx: usize,
    plan: CoreSlotSwitchPlan,
    pair_mode: PairSwitchMode,
    rename_entry: Option<(usize, &'static str)>,
) -> Result<(), String> {
    let mut paired_indices: BTreeSet<(usize, usize)> = BTreeSet::new();
    for pair in pairs {
        paired_indices.insert((pair.slot_a.disk_idx, pair.slot_a.entry_idx));
        paired_indices.insert((pair.slot_b.disk_idx, pair.slot_b.entry_idx));
    }

    for (disk_idx, (before, after)) in orig.iter().zip(staged.iter()).enumerate() {
        after.verify_no_overlap_and_bounds().map_err(|err| {
            format!(
                "Staged GPT bounds/overlap check failed on {}: {err}",
                after.disk_path().display()
            )
        })?;
        for entry_idx in 0..before.num_entries() {
            let is_paired = paired_indices.contains(&(disk_idx, entry_idx));
            let is_renamed =
                disk_idx == boot_disk_idx && rename_entry.is_some_and(|(idx, _)| idx == entry_idx);
            let ok = if is_renamed {
                entry_bytes_equal_except_name(before, after, entry_idx, is_paired)
            } else if is_paired {
                before.entry_bytes_equal_except_guid_and_attr54(after, entry_idx)
            } else {
                before.entry_bytes_equal(after, entry_idx)
            };
            if !ok {
                return Err(format!(
                    "Staged GPT mutated unexpected bytes in entry {} ({}) on {}",
                    entry_idx,
                    before.entry_name(entry_idx),
                    before.disk_path().display()
                ));
            }
        }
    }

    if let Some((rename_idx, new_name)) = rename_entry
        && staged[boot_disk_idx].entry_name(rename_idx) != new_name
    {
        return Err(format!(
            "Staged GPT entry {rename_idx} was not renamed to {new_name}"
        ));
    }

    for pair in pairs {
        let orig_owner = LoadedGpt::detect_cross_pair_owner(
            &orig[pair.slot_a.disk_idx],
            pair.slot_a.entry_idx,
            &orig[pair.slot_b.disk_idx],
            pair.slot_b.entry_idx,
        );
        let staged_owner = LoadedGpt::detect_cross_pair_owner(
            &staged[pair.slot_a.disk_idx],
            pair.slot_a.entry_idx,
            &staged[pair.slot_b.disk_idx],
            pair.slot_b.entry_idx,
        );
        let expected_owner = match pair_mode {
            PairSwitchMode::AllPairsGuidAndActiveBit => Some(plan.target_slot),
            PairSwitchMode::OwnedPairsOnly => {
                if orig_owner == Some(plan.cur_slot) {
                    Some(plan.target_slot)
                } else {
                    orig_owner
                }
            }
        };
        if staged_owner != expected_owner {
            return Err(format!(
                "Staged pair {} reports owner {staged_owner:?} instead of {expected_owner:?}",
                pair.base
            ));
        }
    }

    let boot_gpt = &staged[boot_disk_idx];
    let staged_active = boot_gpt.detect_active_slot();
    if staged_active != Some(plan.target_slot) {
        return Err(format!(
            "Staged active slot is {staged_active:?} instead of {}",
            plan.target_slot
        ));
    }
    let boot_cur = boot_gpt
        .boot_entry_idx(plan.cur_slot)
        .ok_or("Missing staged cur boot")?;
    let boot_tgt = boot_gpt
        .boot_entry_idx(plan.target_slot)
        .ok_or("Missing staged target boot")?;
    if boot_gpt.entry_attr54(boot_cur) != plan.cur_boot_attr54
        || boot_gpt.entry_attr54(boot_tgt) != plan.target_boot_attr54
    {
        return Err("Staged boot attr54 mismatch".to_owned());
    }
    let boot_tgt_guid = boot_gpt.entry_type_guid(boot_tgt);
    if boot_tgt_guid == INACTIVE_TYPE_GUID {
        return Err(format!(
            "Staged boot{} carries the inactive PartitionTypeGUID",
            plan.target_slot
        ));
    }
    // Mirrors bootloader ValidateSlotGuids when abl_<slot> is present (boot GUID != abl GUID).
    let abl_name = plan.target_slot.partition_name("abl");
    if let Some(abl_idx) = boot_gpt.find_entry_by_name(&abl_name)
        && boot_gpt.entry_type_guid(abl_idx) == boot_tgt_guid
    {
        return Err(format!(
            "Staged boot{} and {abl_name} share the same PartitionTypeGUID",
            plan.target_slot
        ));
    }
    Ok(())
}

/// Verifies the hardware slot selector remains at prev_hw_id after a failed set_and_verify, and
/// attempts to restore prev_hw_id whenever hardware drifted or readback is uncertain.
fn revert_failed_hw_switch(hw_switch: &dyn SlotSwitchControl, prev_hw_id: u8) -> String {
    let sel = hw_switch.selector_name();
    let status = match hw_switch.read_consistent() {
        Ok(actual) if actual == prev_hw_id => {
            return format!("{sel} still verified at {prev_hw_id}");
        }
        Ok(actual) => format!("{sel} had changed to {actual}"),
        Err(read_err) => format!("{sel} readback uncertain ({read_err})"),
    };
    match hw_switch.set_and_verify(prev_hw_id) {
        Ok(()) => format!("{status}; restored {sel} -> {prev_hw_id}"),
        Err(revert_err) => {
            format!("{status}; FAILED restoring {sel} -> {prev_hw_id}: {revert_err}")
        }
    }
}

fn rollback_switch(
    orig: &[LoadedGpt],
    committed: &[usize],
    boot_disk_idx: usize,
    target_slot: BootSlot,
    hw_switch: Option<&dyn SlotSwitchControl>,
    switched_hw: bool,
    prev_hw_id: u8,
) -> String {
    let mut notes = Vec::new();
    let mut keep_target_hw = false;
    for &disk_idx in committed.iter().rev() {
        let mut snap = orig[disk_idx].clone();
        match snap.commit_and_verify() {
            Ok(()) => notes.push(format!("restored GPT {}", snap.disk_path().display())),
            Err(err) => {
                notes.push(format!(
                    "FAILED restoring GPT {}: {err}",
                    snap.disk_path().display()
                ));
                if disk_idx == boot_disk_idx
                    && LoadedGpt::load_with_mode(snap.disk_path(), GptVerifyMode::Recoverable)
                        .is_ok_and(|reloaded| reloaded.detect_active_slot() == Some(target_slot))
                {
                    keep_target_hw = true;
                    break;
                }
            }
        }
    }
    if let Some(ctrl) = hw_switch
        && switched_hw
    {
        let sel = ctrl.selector_name();
        if keep_target_hw {
            notes.push(format!(
                "kept {sel}={} to match un-reverted boot GPT (slot {target_slot})",
                ctrl.target_id_for_slot(target_slot)
            ));
        } else {
            match ctrl.set_and_verify(prev_hw_id) {
                Ok(()) => notes.push(format!("restored {sel} -> {prev_hw_id}")),
                Err(err) => notes.push(format!("FAILED restoring {sel} -> {prev_hw_id}: {err}")),
            }
        }
    }
    if notes.is_empty() {
        "no persistent switch state had been written".to_owned()
    } else {
        notes.join("; ")
    }
}

fn resolve_vbmeta_rename_state(gpt: &LoadedGpt, label: &Path) -> Result<(usize, bool), String> {
    let orig = gpt.find_entry_by_name(VBMETA_GPT_ORIG_NAME);
    let patched = gpt.find_entry_by_name(VBMETA_GPT_PATCHED_NAME);
    match (orig, patched) {
        (Some(_), Some(_)) => Err(format!(
            "Both {VBMETA_GPT_ORIG_NAME} and {VBMETA_GPT_PATCHED_NAME} exist in GPT of {}",
            label.display()
        )),
        (Some(idx), None) => Ok((idx, false)),
        (None, Some(idx)) => Ok((idx, true)),
        (None, None) => Err(format!(
            "Missing {VBMETA_GPT_ORIG_NAME}/{VBMETA_GPT_PATCHED_NAME} partition in GPT of {}",
            label.display()
        )),
    }
}

impl StorageSlotSet {
    /// Loads and validates GPTs across specs using the given SlotLoadPolicy.
    pub fn load_with_policy(
        specs: &[DiskSpec],
        policy: &SlotLoadPolicy<'_>,
    ) -> Result<Self, String> {
        let mut disks = Vec::new();
        for spec in specs {
            let gpt = LoadedGpt::load_with_mode(&spec.path, policy.verify_mode).map_err(|err| {
                format!(
                    "Failed validating GPT on {} (mode {:?}): {err}",
                    spec.path.display(),
                    policy.verify_mode,
                )
            })?;
            if !gpt_is_relevant(&gpt) {
                continue;
            }
            gpt.verify_no_overlap_and_bounds().map_err(|err| {
                format!(
                    "GPT bounds/overlap check failed on {}: {err}",
                    spec.path.display()
                )
            })?;
            disks.push(StorageDisk {
                path: spec.path.clone(),
                unit_id: spec.unit_id,
                read_only: spec.read_only,
                gpt,
            });
        }

        let mut parts_by_name: BTreeMap<String, PartRef> = BTreeMap::new();
        let mut half_pairs: BTreeMap<String, (Option<PartRef>, Option<PartRef>)> = BTreeMap::new();
        let mut slotted_set = BTreeSet::new();

        for (disk_idx, disk) in disks.iter().enumerate() {
            let lba_size = disk.gpt.lba_size() as u64;
            let mut seen_on_disk = BTreeSet::new();
            for entry_idx in 0..disk.gpt.num_entries() {
                if disk.gpt.entry_is_empty(entry_idx) {
                    continue;
                }
                let name = disk.gpt.entry_name(entry_idx);
                if name.is_empty() {
                    continue;
                }
                let (offset, bytes) = disk.gpt.entry_byte_range(entry_idx).ok_or_else(|| {
                    format!("Invalid LBA range for {name} on {}", disk.path.display())
                })?;
                if bytes == 0 || !bytes.is_multiple_of(lba_size) {
                    return Err(format!(
                        "Unaligned or empty partition {name} ({bytes} B) on {}",
                        disk.path.display()
                    ));
                }
                if !seen_on_disk.insert(name.clone()) {
                    return Err(format!(
                        "Duplicate partition {name} on {}",
                        disk.path.display()
                    ));
                }
                if ALLOWED_CROSS_DISK_UNSLOTTED.contains(&name.as_str()) {
                    continue;
                }
                let part_ref = PartRef {
                    disk_idx,
                    entry_idx,
                    name: name.clone(),
                    offset,
                    bytes,
                };
                if let Some(prev) = parts_by_name.insert(name.clone(), part_ref.clone()) {
                    return Err(format!(
                        "Duplicate partition {name} on {} and {}",
                        disks[prev.disk_idx].path.display(),
                        disk.path.display()
                    ));
                }
                if let Some((stem, slot)) = split_slotted_name(&name) {
                    let entry = half_pairs.entry(stem.to_owned()).or_insert((None, None));
                    match slot {
                        BootSlot::SlotA => entry.0 = Some(part_ref),
                        BootSlot::SlotB => entry.1 = Some(part_ref),
                    }
                    slotted_set.insert(disk_idx);
                }
            }
        }

        let boot_a = parts_by_name.get("boot_a").ok_or("Missing boot_a")?;
        let boot_b = parts_by_name.get("boot_b").ok_or("Missing boot_b")?;
        if boot_a.disk_idx != boot_b.disk_idx {
            return Err("boot_a and boot_b must reside on the same disk".to_owned());
        }
        let boot_disk_idx = boot_a.disk_idx;

        let (vbmeta_entry_idx, vbmeta_renamed) = if policy.allow_vbmeta_x_rename {
            let (idx, renamed) =
                resolve_vbmeta_rename_state(&disks[boot_disk_idx].gpt, &disks[boot_disk_idx].path)?;
            (Some(idx), renamed)
        } else {
            (None, false)
        };

        let mut pairs = Vec::new();
        let mut unpaired = Vec::new();
        for (base, (opt_a, opt_b)) in half_pairs {
            match (opt_a, opt_b) {
                (Some(slot_a), Some(slot_b)) => {
                    if slot_a.bytes != slot_b.bytes {
                        return Err(format!(
                            "Asymmetric A/B size for {base}: {}_a is {} vs {}_b is {}",
                            base,
                            format_size(slot_a.bytes),
                            base,
                            format_size(slot_b.bytes)
                        ));
                    }
                    if ranges_overlap(&slot_a, &slot_b) {
                        return Err(format!("{base}_a and {base}_b overlap on disk"));
                    }
                    pairs.push(CrossDiskPair {
                        base,
                        slot_a,
                        slot_b,
                    });
                }
                (Some(only), None) | (None, Some(only)) => {
                    let allowed_by_rename = vbmeta_renamed && only.name == "vbmeta_b";
                    if !allowed_by_rename && !policy.allowed_unpaired.contains(&only.name.as_str())
                    {
                        return Err(format!(
                            "Unexpected orphaned slotted partition {} on {}",
                            only.name,
                            disks[only.disk_idx].path.display()
                        ));
                    }
                    unpaired.push(only.name);
                }
                (None, None) => {}
            }
        }
        if pairs.len() > MAX_SLOTTED_PAIRS {
            return Err(format!(
                "Too many slotted partition pairs ({})",
                pairs.len()
            ));
        }
        for &req in policy.required_bases {
            if vbmeta_renamed && req == "vbmeta" {
                continue;
            }
            if !pairs.iter().any(|pair| pair.base == req) {
                return Err(format!(
                    "Missing required A/B partition pair {req}_a/{req}_b"
                ));
            }
        }
        validate_unit_placements(&disks, &pairs, policy.required_unit_placements)?;

        let super_part = parts_by_name
            .get("super")
            .cloned()
            .ok_or_else(|| "Missing super partition across discovered storage".to_owned())?;
        let misc_part = parts_by_name
            .get("misc")
            .cloned()
            .ok_or_else(|| "Missing misc partition across discovered storage".to_owned())?;

        Ok(Self {
            disks,
            pairs,
            unpaired,
            parts_by_name,
            boot_disk_idx,
            super_part,
            misc_part,
            slotted_disk_indices: slotted_set.into_iter().collect(),
            vbmeta_entry_idx,
            vbmeta_renamed,
        })
    }

    pub fn boot_disk_idx(&self) -> usize {
        self.boot_disk_idx
    }

    pub fn boot_gpt(&self) -> &LoadedGpt {
        &self.disks[self.boot_disk_idx].gpt
    }

    pub fn vbmeta_entry_idx(&self) -> Option<usize> {
        self.vbmeta_entry_idx
    }

    pub fn vbmeta_renamed(&self) -> bool {
        self.vbmeta_renamed
    }

    pub fn active_slot(&self) -> Result<BootSlot, String> {
        self.boot_gpt().detect_active_slot().ok_or_else(|| {
            "Cannot determine active boot slot from boot_a/boot_b GPT entries".to_owned()
        })
    }

    pub fn super_part(&self) -> &PartRef {
        &self.super_part
    }

    pub fn misc_part(&self) -> &PartRef {
        &self.misc_part
    }

    pub fn find_part(&self, name: &str) -> Option<&PartRef> {
        self.parts_by_name.get(name)
    }

    pub fn find_pair(&self, base: &str) -> Option<&CrossDiskPair> {
        self.pairs.iter().find(|pair| pair.base == base)
    }

    pub fn pair_owner(&self, pair: &CrossDiskPair) -> Option<BootSlot> {
        LoadedGpt::detect_cross_pair_owner(
            &self.disks[pair.slot_a.disk_idx].gpt,
            pair.slot_a.entry_idx,
            &self.disks[pair.slot_b.disk_idx].gpt,
            pair.slot_b.entry_idx,
        )
    }

    /// Returns pairs whose detected owner disagrees with expected.
    pub fn inconsistent_pairs(&self, expected: BootSlot) -> Vec<(String, Option<BootSlot>)> {
        self.pairs
            .iter()
            .filter_map(|pair| {
                let owner = self.pair_owner(pair);
                (owner != Some(expected)).then(|| (pair.base.clone(), owner))
            })
            .collect()
    }

    /// Verifies every slotted disk (plus super when include_super is set) is writable.
    pub fn ensure_disks_writable(&self, include_super: bool) -> Result<(), String> {
        let mut indices: BTreeSet<usize> = self.slotted_disk_indices.iter().copied().collect();
        if include_super {
            indices.insert(self.super_part.disk_idx);
        }
        for idx in indices {
            if self.disks[idx].read_only {
                return Err(format!(
                    "Storage device {} is marked read-only in sysfs; refusing to modify storage",
                    self.disks[idx].path.display()
                ));
            }
        }
        Ok(())
    }

    /// Opens every retained disk read-only.
    pub fn open_all_ro(&self) -> Result<Vec<File>, String> {
        self.disks
            .iter()
            .map(|disk| {
                File::open(&disk.path)
                    .map_err(|err| format!("Cannot open {} ro: {err}", disk.path.display()))
            })
            .collect()
    }

    /// Checks bootloader ValidateSlotGuids invariant (boot non-inactive and distinct from abl).
    pub fn check_slot_boot_abl_guids(&self, slot: BootSlot) -> Result<(), String> {
        let boot_gpt = self.boot_gpt();
        let boot_idx = boot_gpt
            .boot_entry_idx(slot)
            .ok_or_else(|| format!("Missing boot{slot}"))?;
        let boot_guid = boot_gpt.entry_type_guid(boot_idx);
        if boot_guid == INACTIVE_TYPE_GUID {
            return Err(format!("boot{slot} has the inactive PartitionTypeGUID"));
        }
        let abl_name = slot.partition_name("abl");
        if let Some(abl_idx) = boot_gpt.find_entry_by_name(&abl_name)
            && boot_guid == boot_gpt.entry_type_guid(abl_idx)
        {
            return Err(format!(
                "boot{slot} and {abl_name} share the same PartitionTypeGUID"
            ));
        }
        Ok(())
    }

    /// Confirms every recognized firmware image in slot starts with its expected magic bytes.
    pub fn check_slot_firmware_magics(&self, files: &[File], slot: BootSlot) -> Result<(), String> {
        for &(base, expected) in FIRMWARE_MAGICS {
            let name = slot.partition_name(base);
            let part = self
                .find_part(&name)
                .ok_or_else(|| format!("Missing required firmware partition {name}"))?;
            check_magic_at(&files[part.disk_idx], part, expected)?;
        }
        Ok(())
    }

    /// Returns the Virtual A/B merge status stored inside misc, or None if misc is too small.
    pub fn read_misc_vab_status(&self, files: &[File]) -> Result<Option<u8>, String> {
        read_misc_vab_status_at(
            &files[self.misc_part.disk_idx],
            self.misc_part.offset,
            self.misc_part.bytes,
        )
    }

    /// Aborts if misc reports an in-progress Virtual A/B merge (statuses 1..=3).
    pub fn check_misc_vab_clean(&self, files: &[File]) -> Result<(), String> {
        check_misc_vab_clean_at(
            &files[self.misc_part.disk_idx],
            self.misc_part.offset,
            self.misc_part.bytes,
        )
    }

    /// Full switchover entrypoint supporting both multi-disk storage (with SlotSwitchControl)
    /// and single-GPT storage (with optional vbmeta_a -> vbmeta_x rename).
    pub fn switch_active_slot_full<F>(
        &mut self,
        hw_switch: Option<&dyn SlotSwitchControl>,
        plan: CoreSlotSwitchPlan,
        pair_mode: PairSwitchMode,
        rename_entry: Option<(usize, &'static str)>,
        mut commit_disk: F,
    ) -> Result<(), String>
    where
        F: FnMut(usize, &mut LoadedGpt) -> Result<(), String>,
    {
        if plan.cur_slot == plan.target_slot {
            return Err("cur_slot and target_slot must differ".to_owned());
        }
        self.ensure_disks_writable(false)?;

        let orig: Vec<LoadedGpt> = self.disks.iter().map(|disk| disk.gpt.clone()).collect();
        let mut staged = orig.clone();

        match pair_mode {
            PairSwitchMode::AllPairsGuidAndActiveBit => {
                for pair in &self.pairs {
                    let (cur_ref, tgt_ref) = pair.src_dst(plan.cur_slot);
                    let owner = LoadedGpt::detect_cross_pair_owner(
                        &staged[pair.slot_a.disk_idx],
                        pair.slot_a.entry_idx,
                        &staged[pair.slot_b.disk_idx],
                        pair.slot_b.entry_idx,
                    );
                    if plan.require_all_pairs_on_cur && owner != Some(plan.cur_slot) {
                        return Err(format!(
                            "Slotted pair {} owner is {owner:?}, expected {}",
                            pair.base, plan.cur_slot
                        ));
                    }
                    if owner.is_none() {
                        return Err(format!(
                            "Slotted pair {} has ambiguous owner; refusing to guess GUID swap",
                            pair.base
                        ));
                    }
                    if owner != Some(plan.target_slot) {
                        if cur_ref.disk_idx == tgt_ref.disk_idx {
                            staged[cur_ref.disk_idx]
                                .swap_type_guid_in_place(cur_ref.entry_idx, tgt_ref.entry_idx);
                        } else {
                            let (lo_idx, hi_idx) = if cur_ref.disk_idx < tgt_ref.disk_idx {
                                (cur_ref.disk_idx, tgt_ref.disk_idx)
                            } else {
                                (tgt_ref.disk_idx, cur_ref.disk_idx)
                            };
                            let (head, tail) = staged.split_at_mut(hi_idx);
                            let (cur_gpt, tgt_gpt) = if cur_ref.disk_idx < tgt_ref.disk_idx {
                                (&mut head[lo_idx], &mut tail[0])
                            } else {
                                (&mut tail[0], &mut head[lo_idx])
                            };
                            cur_gpt.swap_type_guid_with(
                                cur_ref.entry_idx,
                                tgt_gpt,
                                tgt_ref.entry_idx,
                            );
                        }
                    }
                    if pair.base != "boot" {
                        let cur_attr = staged[cur_ref.disk_idx].entry_attr54(cur_ref.entry_idx);
                        let tgt_attr = staged[tgt_ref.disk_idx].entry_attr54(tgt_ref.entry_idx);
                        staged[cur_ref.disk_idx]
                            .set_entry_attr54(cur_ref.entry_idx, cur_attr & !GPT_ATTR54_ACTIVE_BIT);
                        staged[tgt_ref.disk_idx]
                            .set_entry_attr54(tgt_ref.entry_idx, tgt_attr | GPT_ATTR54_ACTIVE_BIT);
                    }
                }
            }
            PairSwitchMode::OwnedPairsOnly => {
                staged[self.boot_disk_idx].swap_slotted_pairs_in_memory(plan.target_slot);
            }
        }

        let boot_cur = staged[self.boot_disk_idx]
            .boot_entry_idx(plan.cur_slot)
            .ok_or("Missing cur boot entry")?;
        let boot_tgt = staged[self.boot_disk_idx]
            .boot_entry_idx(plan.target_slot)
            .ok_or("Missing target boot entry")?;
        staged[self.boot_disk_idx].set_entry_attr54(boot_cur, plan.cur_boot_attr54);
        staged[self.boot_disk_idx].set_entry_attr54(boot_tgt, plan.target_boot_attr54);
        if let Some((rename_idx, new_name)) = rename_entry {
            staged[self.boot_disk_idx].set_entry_name(rename_idx, new_name);
        }

        validate_staged_switch(
            &orig,
            &staged,
            &self.pairs,
            self.boot_disk_idx,
            plan,
            pair_mode,
            rename_entry,
        )?;

        let (prev_hw_id, target_hw_id) = match hw_switch {
            Some(ctrl) => {
                let current = ctrl.read_consistent()?;
                if let Some(expected_id) = plan.expect_cur_hw_id
                    && current != expected_id
                {
                    return Err(format!(
                        "Hardware slot selector is {current}, expected {expected_id} for slot {}",
                        plan.cur_slot
                    ));
                }
                (current, ctrl.target_id_for_slot(plan.target_slot))
            }
            None => (0, 0),
        };

        let mut commit_order = Vec::new();
        let mut attr_only_disks = Vec::new();
        for idx in 0..staged.len() {
            if idx == self.boot_disk_idx || staged[idx].has_entries_equal(&orig[idx]) {
                continue;
            }
            if staged[idx].has_type_guids_equal(&orig[idx]) {
                attr_only_disks.push(idx);
            } else {
                commit_order.push(idx);
            }
        }
        if !staged[self.boot_disk_idx].has_entries_equal(&orig[self.boot_disk_idx]) {
            commit_order.push(self.boot_disk_idx);
        }
        commit_order.extend(attr_only_disks);

        if plan.block_signals {
            block_abort_signals();
        }

        let mut switched_hw = false;
        if let Some(ctrl) = hw_switch
            && prev_hw_id != target_hw_id
        {
            if let Err(err) = ctrl.set_and_verify(target_hw_id) {
                let revert_note = revert_failed_hw_switch(ctrl, prev_hw_id);
                return Err(format!(
                    "Failed switching hardware slot selector {prev_hw_id} -> {target_hw_id}: {err} (rollback: {revert_note})"
                ));
            }
            switched_hw = true;
        }

        let mut committed = Vec::with_capacity(commit_order.len());
        for &disk_idx in &commit_order {
            if let Err(err) = commit_disk(disk_idx, &mut staged[disk_idx]) {
                committed.push(disk_idx);
                let rb = rollback_switch(
                    &orig,
                    &committed,
                    self.boot_disk_idx,
                    plan.target_slot,
                    hw_switch,
                    switched_hw,
                    prev_hw_id,
                );
                return Err(format!(
                    "GPT commit failed on {}: {err} (rollback: {rb})",
                    self.disks[disk_idx].path.display()
                ));
            }
            committed.push(disk_idx);
        }

        for pair in &self.pairs {
            flush_by_name_cache(&pair.slot_a.name);
            flush_by_name_cache(&pair.slot_b.name);
        }
        if let Some((_, new_name)) = rename_entry {
            flush_by_name_cache(new_name);
        }
        flush_by_name_cache("super");

        for &disk_idx in &commit_order {
            let path = &self.disks[disk_idx].path;
            let ok = LoadedGpt::load_with_mode(path, GptVerifyMode::Strict)
                .map_err(|err| err.to_string())
                .and_then(|reloaded| {
                    if reloaded.has_entries_equal(&staged[disk_idx]) {
                        Ok(())
                    } else {
                        Err("reloaded GPT bytes differ from staged table".to_owned())
                    }
                });
            if let Err(err) = ok {
                let rb = rollback_switch(
                    &orig,
                    &committed,
                    self.boot_disk_idx,
                    plan.target_slot,
                    hw_switch,
                    switched_hw,
                    prev_hw_id,
                );
                return Err(format!(
                    "Post-commit GPT verification failed on {}: {err} (rollback: {rb})",
                    path.display()
                ));
            }
        }

        if let Some(ctrl) = hw_switch {
            match ctrl.read_consistent() {
                Ok(actual) if actual == target_hw_id => {}
                Ok(actual) => {
                    let rb = rollback_switch(
                        &orig,
                        &committed,
                        self.boot_disk_idx,
                        plan.target_slot,
                        hw_switch,
                        switched_hw,
                        prev_hw_id,
                    );
                    return Err(format!(
                        "Post-commit hardware slot selector is {actual} (expected {target_hw_id}) (rollback: {rb})"
                    ));
                }
                Err(err) => {
                    let rb = rollback_switch(
                        &orig,
                        &committed,
                        self.boot_disk_idx,
                        plan.target_slot,
                        hw_switch,
                        switched_hw,
                        prev_hw_id,
                    );
                    return Err(format!(
                        "Post-commit hardware slot selector verification failed: {err} (rollback: {rb})"
                    ));
                }
            }
        }

        for (disk, next_gpt) in self.disks.iter_mut().zip(staged) {
            disk.gpt = next_gpt;
        }
        if rename_entry.is_some() {
            self.vbmeta_renamed = true;
        }
        Ok(())
    }
}

impl AvbPartitionSource for (&StorageSlotSet, &[File]) {
    fn lookup_partition(&self, name: &str) -> Option<(&File, u64, u64)> {
        let (slots, files) = *self;
        let part = slots.find_part(name)?;
        Some((&files[part.disk_idx], part.offset, part.bytes))
    }

    fn lookup_super(&self) -> Option<(&File, u64, u64)> {
        let (slots, files) = *self;
        let part = slots.super_part();
        Some((&files[part.disk_idx], part.offset, part.bytes))
    }
}
