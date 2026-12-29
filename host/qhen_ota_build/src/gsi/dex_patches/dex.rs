//! Minimal Dalvik DEX parsing, instruction scanning, hash refreshing, and fixed-slot emitter.

use std::collections::{HashMap, HashSet};

use adler2::adler32_slice;
use anyhow::{Context, Result, bail};
use qhen_sys::{try_read_u16_le, try_read_u32_le, try_write_u16_le, try_write_u32_le};
use sha1::{Digest, Sha1};

// DEX header layout offsets and record widths.
const DEX_MAGIC_PREFIX: &[u8; 4] = b"dex\n";
const DEX_HEADER_SIZE: usize = 0x70;
const DEX_CHECKSUM_OFFSET: usize = 8;
const DEX_SIGNATURE_OFFSET: usize = 12;
const DEX_SIGNED_DATA_OFFSET: usize = 32;
const DEX_STRING_IDS_SIZE_OFFSET: usize = 0x38;
const DEX_STRING_IDS_OFF_OFFSET: usize = 0x3C;
const DEX_TYPE_IDS_SIZE_OFFSET: usize = 0x40;
const DEX_TYPE_IDS_OFF_OFFSET: usize = 0x44;
const DEX_PROTO_IDS_OFF_OFFSET: usize = 0x4C;
const DEX_FIELD_IDS_SIZE_OFFSET: usize = 0x50;
const DEX_FIELD_IDS_OFF_OFFSET: usize = 0x54;
const DEX_METHOD_IDS_SIZE_OFFSET: usize = 0x58;
const DEX_METHOD_IDS_OFF_OFFSET: usize = 0x5C;
const DEX_CLASS_DEFS_SIZE_OFFSET: usize = 0x60;
const DEX_CLASS_DEFS_OFF_OFFSET: usize = 0x64;
const DEX_ID_ENTRY_SIZE: usize = 4;
const DEX_MEMBER_ID_SIZE: usize = 8;
const DEX_PROTO_ID_SIZE: usize = 12;
const DEX_CLASS_DEF_SIZE: usize = 32;
const DEX_CLASS_DEF_DATA_OFF_FIELD: usize = 24;
const DEX_CODE_INSNS_SIZE_OFFSET: usize = 12;
const DEX_CODE_INSNS_OFFSET: usize = 16;

// Dalvik pseudo-instruction payload identifier words.
pub(super) const PAYLOAD_PACKED_SWITCH: u16 = 0x0100;
pub(super) const PAYLOAD_SPARSE_SWITCH: u16 = 0x0200;
const PAYLOAD_FILL_ARRAY_DATA: u16 = 0x0300;

// Dalvik bytecode opcodes referenced by the system DEX patchers.
pub const OP_NOP: u16 = 0x00;
pub(super) const OP_MOVE: u16 = 0x01;
pub(super) const OP_MOVE_FROM16: u16 = 0x02;
pub(super) const OP_MOVE_OBJECT_FROM16: u16 = 0x08;
pub(super) const OP_MOVE_RESULT: u16 = 0x0A;
pub(super) const OP_MOVE_RESULT_OBJECT: u16 = 0x0C;
pub const OP_RETURN_VOID: u16 = 0x0E;
pub const OP_RETURN: u16 = 0x0F;
pub const OP_CONST_4: u16 = 0x12;
pub const OP_CONST_16: u16 = 0x13;
pub const OP_CONST_31I: u16 = 0x14;
pub(super) const OP_CONST_HIGH16: u16 = 0x15;
pub(super) const OP_CONST_STRING: u16 = 0x1A;
pub(super) const OP_CONST_STRING_JUMBO: u16 = 0x1B;
pub const OP_NEW_INSTANCE: u16 = 0x22;
pub(super) const OP_GOTO: u16 = 0x28;
pub const OP_IF_EQ: u16 = 0x32;
pub const OP_IF_NE: u16 = 0x33;
pub const OP_IF_EQZ: u16 = 0x38;
pub(super) const OP_AGET_BOOLEAN: u16 = 0x47;
pub(super) const OP_IGET: u16 = 0x52;
pub(super) const OP_IGET_BOOLEAN: u16 = 0x55;
pub(super) const OP_IPUT: u16 = 0x59;
pub(super) const OP_IPUT_BOOLEAN: u16 = 0x5C;
pub const OP_SGET_OBJECT: u16 = 0x62;
pub(super) const OP_SGET_BOOLEAN: u16 = 0x63;
pub(super) const OP_INVOKE_VIRTUAL: u16 = 0x6E;
pub(super) const OP_INVOKE_VIRTUAL_1: u16 = 0x106E;
pub(super) const OP_INVOKE_DIRECT: u16 = 0x70;
pub(super) const OP_INVOKE_STATIC_4: u16 = 0x4071;
pub(super) const OP_INVOKE_VIRTUAL_RANGE: u16 = 0x74;
pub(super) const OP_INVOKE_DIRECT_RANGE: u16 = 0x76;
pub const OP_AND_INT_2ADDR: u16 = 0xB5;

/// Encodes Dalvik format 11n (B|A|op): dest_reg = sign_extend_4(nibble_val).
pub const fn dalvik_fmt11n(opcode: u16, dest_reg: u16, nibble_val: u16) -> u16 {
    opcode | ((dest_reg & 0xF) << 8) | ((nibble_val & 0xF) << 12)
}

/// Encodes Dalvik format 12x (B|A|op): dest_reg = src_reg.
pub(super) const fn dalvik_fmt12x(opcode: u16, dest_reg: u16, src_reg: u16) -> u16 {
    opcode | ((dest_reg & 0xF) << 8) | ((src_reg & 0xF) << 12)
}

/// Encodes Dalvik format 10t/21c/21t/22x leading unit (AA|op).
pub const fn dalvik_fmt_reg_op(opcode: u16, reg_or_imm: u16) -> u16 {
    opcode | ((reg_or_imm & 0xFF) << 8)
}

/// Encodes Dalvik format 22c/22t leading unit (B|A|op).
pub const fn dalvik_fmt_two_reg_op(opcode: u16, reg_a: u16, reg_b: u16) -> u16 {
    opcode | ((reg_a & 0xF) << 8) | ((reg_b & 0xF) << 12)
}

/// Encodes Dalvik format 35c register-list word for four arguments {arg0, arg1, arg2, arg3}.
pub(super) const fn dalvik_fmt35c_args4(arg0: u16, arg1: u16, arg2: u16, arg3: u16) -> u16 {
    (arg0 & 0xF) | ((arg1 & 0xF) << 4) | ((arg2 & 0xF) << 8) | ((arg3 & 0xF) << 12)
}

pub(super) fn contains_bytes(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty()
        && haystack
            .windows(needle.len())
            .any(|window| window == needle)
}

pub(super) fn read_u16(buf: &[u8], offset: usize) -> Result<u16> {
    try_read_u16_le(buf, offset).with_context(|| format!("Out-of-bounds u16 read at 0x{offset:x}"))
}

pub fn read_u32(buf: &[u8], offset: usize) -> Result<u32> {
    try_read_u32_le(buf, offset).with_context(|| format!("Out-of-bounds u32 read at 0x{offset:x}"))
}

pub(super) fn write_u16(buf: &mut [u8], offset: usize, value: u16) -> Result<()> {
    try_write_u16_le(buf, offset, value)
        .with_context(|| format!("Out-of-bounds u16 write at 0x{offset:x}"))
}

pub(super) fn write_u32(buf: &mut [u8], offset: usize, value: u32) -> Result<()> {
    try_write_u32_le(buf, offset, value)
        .with_context(|| format!("Out-of-bounds u32 write at 0x{offset:x}"))
}

fn code_unit_byte_offset(insns_offset: usize, unit_index: usize) -> Result<usize> {
    unit_index
        .checked_mul(2)
        .and_then(|rel| insns_offset.checked_add(rel))
        .context("DEX code unit offset overflow")
}

pub fn read_code_unit(dex: &[u8], insns_offset: usize, unit_index: usize) -> Result<u16> {
    read_u16(dex, code_unit_byte_offset(insns_offset, unit_index)?)
}

pub(super) fn read_code_s16(dex: &[u8], insns_offset: usize, unit_index: usize) -> Result<i16> {
    Ok(read_code_unit(dex, insns_offset, unit_index)? as i16)
}

pub(super) fn write_code_unit(
    dex: &mut [u8],
    insns_offset: usize,
    unit_index: usize,
    word: u16,
) -> Result<()> {
    write_u16(dex, code_unit_byte_offset(insns_offset, unit_index)?, word)
}

pub(super) fn write_code_units(
    dex: &mut [u8],
    insns_offset: usize,
    start_unit: usize,
    words: &[u16],
) -> Result<()> {
    for (rel_index, &word) in words.iter().enumerate() {
        write_code_unit(dex, insns_offset, start_unit + rel_index, word)?;
    }
    Ok(())
}

pub(super) fn nop_code_units(
    dex: &mut [u8],
    insns_offset: usize,
    start_unit: usize,
    end_unit: usize,
) -> Result<()> {
    for unit_index in start_unit..end_unit {
        write_code_unit(dex, insns_offset, unit_index, OP_NOP)?;
    }
    Ok(())
}

pub(super) fn write_code_units_and_nop(
    dex: &mut [u8],
    insns_offset: usize,
    start_unit: usize,
    words: &[u16],
    end_unit: usize,
) -> Result<()> {
    write_code_units(dex, insns_offset, start_unit, words)?;
    nop_code_units(dex, insns_offset, start_unit + words.len(), end_unit)
}

pub(super) fn matches_code_units(
    dex: &[u8],
    insns_offset: usize,
    start_unit: usize,
    expected: &[u16],
) -> Result<bool> {
    for (rel_index, &expected_word) in expected.iter().enumerate() {
        if read_code_unit(dex, insns_offset, start_unit + rel_index)? != expected_word {
            return Ok(false);
        }
    }
    Ok(true)
}

pub(super) fn resolve_branch_target(origin_unit: usize, rel_offset: isize) -> Option<usize> {
    origin_unit.checked_add_signed(rel_offset)
}

fn read_uleb128(buf: &[u8], mut cursor: usize) -> Result<(u32, usize)> {
    let mut value = 0_u32;
    let mut shift = 0_u32;
    loop {
        let byte = *buf.get(cursor).context("Truncated DEX ULEB128")?;
        cursor += 1;
        value |= u32::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Ok((value, cursor));
        }
        shift += 7;
        // Standard 32-bit ULEB128 occupies at most 5 seven-bit groups.
        if shift >= 35 {
            bail!("Malformed DEX ULEB128");
        }
    }
}

/// Decoded encoded_method entry for a targeted class definition.
pub(super) struct DexMethodEntry {
    pub(super) name: String,
    pub(super) method_id: u16,
    pub(super) is_virtual: bool,
    pub(super) code_offset: usize,
}

/// Decoded header metadata for a DEX code_item.
pub struct DexCodeHeader {
    pub(super) regs: u16,
    pub(super) ins: u16,
    pub insns_size: usize,
    pub insns_offset: usize,
}

/// Indexed DEX string/type/method pools plus method lists for requested target classes.
pub(super) struct DexTables {
    pub(super) strings: Vec<String>,
    types: Vec<String>,
    proto_offset: usize,
    field_count: usize,
    field_offset: usize,
    method_offset: usize,
    methods: HashMap<(String, String), Vec<u16>>,
    pub(super) class_methods: HashMap<String, Vec<DexMethodEntry>>,
}

fn parse_class_methods(
    dex: &[u8],
    method_offset: usize,
    strings: &[String],
    class_data_offset: usize,
) -> Result<Vec<DexMethodEntry>> {
    let (static_fields, cursor) = read_uleb128(dex, class_data_offset)?;
    let (instance_fields, cursor) = read_uleb128(dex, cursor)?;
    let (direct_methods, cursor) = read_uleb128(dex, cursor)?;
    let (virtual_methods, mut cursor) = read_uleb128(dex, cursor)?;

    // Skip encoded_field pairs (field_idx_diff, access_flags).
    for _ in 0..static_fields.saturating_add(instance_fields) {
        let (_idx_diff, next) = read_uleb128(dex, cursor)?;
        let (_flags, next) = read_uleb128(dex, next)?;
        cursor = next;
    }

    let mut entries = Vec::with_capacity(direct_methods.saturating_add(virtual_methods) as usize);
    for (is_virtual, count) in [(false, direct_methods), (true, virtual_methods)] {
        let mut method_index = 0_u32;
        for _ in 0..count {
            let (idx_diff, next) = read_uleb128(dex, cursor)?;
            let (_flags, next) = read_uleb128(dex, next)?;
            let (code_offset, next) = read_uleb128(dex, next)?;
            cursor = next;
            method_index = method_index
                .checked_add(idx_diff)
                .context("DEX encoded_method index overflow")?;
            let name_off = method_offset
                .checked_add((method_index as usize) * DEX_MEMBER_ID_SIZE + 4)
                .context("DEX method_ids offset overflow")?;
            let name_index = read_u32(dex, name_off)? as usize;
            let name = strings
                .get(name_index)
                .with_context(|| format!("DEX encoded_method name_idx {name_index} out of bounds"))?
                .clone();
            entries.push(DexMethodEntry {
                name,
                method_id: u16::try_from(method_index).context("DEX method_id exceeds u16")?,
                is_virtual,
                code_offset: code_offset as usize,
            });
        }
    }
    Ok(entries)
}

/// Returns the raw NUL-terminated MUTF-8 bytes of string_ids[index] without allocating.
fn read_dex_string_bytes(
    dex: &[u8],
    string_offset: usize,
    string_count: usize,
    index: usize,
) -> Result<&[u8]> {
    if index >= string_count {
        bail!("DEX string_idx {index} out of bounds (count: {string_count})");
    }
    let entry_off = string_offset
        .checked_add(index * DEX_ID_ENTRY_SIZE)
        .context("DEX string_ids offset overflow")?;
    let data_offset = read_u32(dex, entry_off)? as usize;
    let (_utf16_len, text_start) = read_uleb128(dex, data_offset)?;
    let tail = dex
        .get(text_start..)
        .with_context(|| format!("Out-of-bounds DEX string data at 0x{text_start:x}"))?;
    let nul_offset = tail
        .iter()
        .position(|&byte| byte == 0)
        .context("Unterminated DEX string")?;
    Ok(&tail[..nul_offset])
}

/// Parses DEX tables only when at least one descriptor in target_classes is defined in this DEX.
fn parse_dex_tables_for_classes(dex: &[u8], target_classes: &[&str]) -> Result<Option<DexTables>> {
    if dex.len() < DEX_HEADER_SIZE || !dex.starts_with(DEX_MAGIC_PREFIX) {
        bail!("Invalid DEX header");
    }
    let string_count = read_u32(dex, DEX_STRING_IDS_SIZE_OFFSET)? as usize;
    let string_offset = read_u32(dex, DEX_STRING_IDS_OFF_OFFSET)? as usize;
    let type_count = read_u32(dex, DEX_TYPE_IDS_SIZE_OFFSET)? as usize;
    let type_offset = read_u32(dex, DEX_TYPE_IDS_OFF_OFFSET)? as usize;
    let proto_offset = read_u32(dex, DEX_PROTO_IDS_OFF_OFFSET)? as usize;
    let field_count = read_u32(dex, DEX_FIELD_IDS_SIZE_OFFSET)? as usize;
    let field_offset = read_u32(dex, DEX_FIELD_IDS_OFF_OFFSET)? as usize;
    let method_count = read_u32(dex, DEX_METHOD_IDS_SIZE_OFFSET)? as usize;
    let method_offset = read_u32(dex, DEX_METHOD_IDS_OFF_OFFSET)? as usize;
    let class_count = read_u32(dex, DEX_CLASS_DEFS_SIZE_OFFSET)? as usize;
    let class_offset = read_u32(dex, DEX_CLASS_DEFS_OFF_OFFSET)? as usize;

    // Pre-scan class_defs against target_classes before materializing the full string, type, and
    // method tables so unrelated classes*.dex shards return immediately without allocating.
    let mut matched_classes = Vec::new();
    for index in 0..class_count {
        let base = class_offset
            .checked_add(index * DEX_CLASS_DEF_SIZE)
            .context("DEX class_defs offset overflow")?;
        let class_index = read_u32(dex, base)? as usize;
        if class_index >= type_count {
            bail!("DEX class_def {index} class_idx {class_index} out of bounds");
        }
        let type_entry_off = type_offset
            .checked_add(class_index * DEX_ID_ENTRY_SIZE)
            .context("DEX type_ids offset overflow")?;
        let string_index = read_u32(dex, type_entry_off)? as usize;
        let desc_bytes = read_dex_string_bytes(dex, string_offset, string_count, string_index)
            .with_context(|| {
                format!("DEX type {class_index} string_idx {string_index} out of bounds")
            })?;
        let Some(&matched_name) = target_classes
            .iter()
            .find(|&&target| target.as_bytes() == desc_bytes)
        else {
            continue;
        };
        let class_data_offset = read_u32(dex, base + DEX_CLASS_DEF_DATA_OFF_FIELD)? as usize;
        if class_data_offset != 0 {
            matched_classes.push((matched_name, class_data_offset));
        }
    }
    if matched_classes.is_empty() {
        return Ok(None);
    }

    let mut strings = Vec::with_capacity(string_count);
    for index in 0..string_count {
        let raw = read_dex_string_bytes(dex, string_offset, string_count, index)?;
        strings.push(String::from_utf8_lossy(raw).into_owned());
    }

    let mut types = Vec::with_capacity(type_count);
    for index in 0..type_count {
        let string_index = read_u32(dex, type_offset + index * DEX_ID_ENTRY_SIZE)? as usize;
        let descriptor = strings
            .get(string_index)
            .with_context(|| format!("DEX type {index} string_idx {string_index} out of bounds"))?;
        types.push(descriptor.clone());
    }

    let mut class_methods = HashMap::with_capacity(matched_classes.len());
    for (class_name, class_data_offset) in matched_classes {
        let entries = parse_class_methods(dex, method_offset, &strings, class_data_offset)?;
        class_methods.insert(class_name.to_owned(), entries);
    }

    let mut methods: HashMap<(String, String), Vec<u16>> = HashMap::new();
    for index in 0..method_count {
        let base = method_offset + index * DEX_MEMBER_ID_SIZE;
        let class_index = usize::from(read_u16(dex, base)?);
        let name_index = read_u32(dex, base + 4)? as usize;
        let class_desc = types
            .get(class_index)
            .with_context(|| format!("DEX method {index} class_idx {class_index} out of bounds"))?;
        let method_name = strings
            .get(name_index)
            .with_context(|| format!("DEX method {index} name_idx {name_index} out of bounds"))?;
        let method_id = u16::try_from(index).context("DEX method_id exceeds u16")?;
        methods
            .entry((class_desc.clone(), method_name.clone()))
            .or_default()
            .push(method_id);
    }

    Ok(Some(DexTables {
        strings,
        types,
        proto_offset,
        field_count,
        field_offset,
        method_offset,
        methods,
        class_methods,
    }))
}

impl DexTables {
    pub(super) fn string_id(&self, target: &str) -> Option<u16> {
        self.strings
            .iter()
            .position(|item| item == target)
            .and_then(|index| u16::try_from(index).ok())
    }

    pub(super) fn require_string_id(&self, target: &str) -> Result<u16> {
        self.string_id(target)
            .with_context(|| format!("Missing or out-of-range DEX string {target}"))
    }

    pub(super) fn method_ids(&self, class_desc: &str, method_name: &str) -> Option<&[u16]> {
        self.methods
            .get(&(class_desc.to_owned(), method_name.to_owned()))
            .map(Vec::as_slice)
    }

    pub(super) fn method_id_set(&self, class_desc: &str, method_name: &str) -> HashSet<u16> {
        self.method_ids(class_desc, method_name)
            .map(|list| list.iter().copied().collect())
            .unwrap_or_default()
    }

    pub(super) fn field_id(
        &self,
        dex: &[u8],
        class_desc: &str,
        field_name: &str,
        type_desc: Option<&str>,
    ) -> Result<Option<u16>> {
        for index in 0..self.field_count {
            let base = self.field_offset + index * DEX_MEMBER_ID_SIZE;
            let class_index = usize::from(read_u16(dex, base)?);
            if self.types.get(class_index).map(String::as_str) != Some(class_desc) {
                continue;
            }
            if let Some(wanted_type) = type_desc {
                let type_index = usize::from(read_u16(dex, base + 2)?);
                if self.types.get(type_index).map(String::as_str) != Some(wanted_type) {
                    continue;
                }
            }
            let name_index = read_u32(dex, base + 4)? as usize;
            if self.strings.get(name_index).map(String::as_str) == Some(field_name) {
                return Ok(Some(
                    u16::try_from(index).context("DEX field_id exceeds u16")?,
                ));
            }
        }
        Ok(None)
    }

    pub(super) fn require_field_id(
        &self,
        dex: &[u8],
        class_desc: &str,
        field_name: &str,
        type_desc: &str,
    ) -> Result<u16> {
        self.field_id(dex, class_desc, field_name, Some(type_desc))?
            .with_context(|| format!("Missing DEX field {class_desc}.{field_name}:{type_desc}"))
    }

    fn method_matches_signature(
        &self,
        dex: &[u8],
        method_id: u16,
        expected_ret: &str,
        expected_params: &[&str],
    ) -> Result<bool> {
        let proto_index = usize::from(read_u16(
            dex,
            self.method_offset + usize::from(method_id) * DEX_MEMBER_ID_SIZE + 2,
        )?);
        let proto_base = self.proto_offset + proto_index * DEX_PROTO_ID_SIZE;
        let ret_type_index = read_u32(dex, proto_base + 4)? as usize;
        if self.types.get(ret_type_index).map(String::as_str) != Some(expected_ret) {
            return Ok(false);
        }
        let params_offset = read_u32(dex, proto_base + 8)? as usize;
        if params_offset == 0 {
            return Ok(expected_params.is_empty());
        }
        let param_count = read_u32(dex, params_offset)? as usize;
        if param_count != expected_params.len() {
            return Ok(false);
        }
        for (index, &expected_param) in expected_params.iter().enumerate() {
            let type_index = usize::from(read_u16(dex, params_offset + 4 + index * 2)?);
            if self.types.get(type_index).map(String::as_str) != Some(expected_param) {
                return Ok(false);
            }
        }
        Ok(true)
    }

    pub(super) fn method_id_with_sig(
        &self,
        dex: &[u8],
        class_desc: &str,
        method_name: &str,
        expected_ret: &str,
        expected_params: &[&str],
    ) -> Result<Option<u16>> {
        let Some(candidates) = self.method_ids(class_desc, method_name) else {
            return Ok(None);
        };
        for &method_id in candidates {
            if self.method_matches_signature(dex, method_id, expected_ret, expected_params)? {
                return Ok(Some(method_id));
            }
        }
        Ok(None)
    }

    pub(super) fn method_code_offset(
        &self,
        dex: &[u8],
        class_desc: &str,
        method_name: &str,
        expected_ret: &str,
        expected_params: &[&str],
    ) -> Result<Option<usize>> {
        let Some(entries) = self.class_methods.get(class_desc) else {
            return Ok(None);
        };
        let Some(method_id) =
            self.method_id_with_sig(dex, class_desc, method_name, expected_ret, expected_params)?
        else {
            return Ok(None);
        };
        Ok(entries
            .iter()
            .find(|entry| entry.method_id == method_id && entry.code_offset != 0)
            .map(|entry| entry.code_offset))
    }
}

fn update_dex_hashes(dex: &mut [u8]) {
    // DEX signature is SHA-1 of bytes [32..]; Adler-32 checksum covers [12..] including signature.
    let digest: [u8; 20] = Sha1::digest(&dex[DEX_SIGNED_DATA_OFFSET..]).into();
    dex[DEX_SIGNATURE_OFFSET..DEX_SIGNED_DATA_OFFSET].copy_from_slice(&digest);
    let checksum = adler32_slice(&dex[DEX_SIGNATURE_OFFSET..]);
    dex[DEX_CHECKSUM_OFFSET..DEX_SIGNATURE_OFFSET].copy_from_slice(&checksum.to_le_bytes());
}

pub(super) fn patch_single_dex(
    orig_dex: &[u8],
    target_classes: &[&str],
    patch_fn: impl FnOnce(&mut [u8], &DexTables) -> Result<()>,
) -> Result<Option<Vec<u8>>> {
    let Some(tables) = parse_dex_tables_for_classes(orig_dex, target_classes)? else {
        return Ok(None);
    };
    let mut dex = orig_dex.to_vec();
    patch_fn(&mut dex, &tables)?;
    if dex.as_slice() == orig_dex {
        return Ok(None);
    }
    update_dex_hashes(&mut dex);
    Ok(Some(dex))
}

pub(super) fn read_method_insns(dex: &[u8], code_offset: usize) -> Result<(usize, usize)> {
    if code_offset == 0 {
        bail!("Expected non-zero DEX code_offset");
    }
    let insns_size = read_u32(dex, code_offset + DEX_CODE_INSNS_SIZE_OFFSET)? as usize;
    let insns_offset = code_offset
        .checked_add(DEX_CODE_INSNS_OFFSET)
        .context("DEX code_item insns offset overflow")?;
    let insns_end = insns_size
        .checked_mul(2)
        .and_then(|byte_len| insns_offset.checked_add(byte_len))
        .context("DEX code_item size overflow")?;
    if insns_end > dex.len() {
        bail!("Truncated DEX code_item at 0x{code_offset:x}");
    }
    Ok((insns_size, insns_offset))
}

pub fn read_code_header(dex: &[u8], code_offset: usize) -> Result<DexCodeHeader> {
    let (insns_size, insns_offset) = read_method_insns(dex, code_offset)?;
    Ok(DexCodeHeader {
        regs: read_u16(dex, code_offset)?,
        ins: read_u16(dex, code_offset + 2)?,
        insns_size,
        insns_offset,
    })
}

fn dalvik_insn_units(dex: &[u8], insns_offset: usize, unit_index: usize) -> Result<usize> {
    let word0 = read_code_unit(dex, insns_offset, unit_index)?;
    if word0 == PAYLOAD_PACKED_SWITCH {
        let count = usize::from(read_code_unit(dex, insns_offset, unit_index + 1)?);
        return Ok(count * 2 + 4);
    }
    if word0 == PAYLOAD_SPARSE_SWITCH {
        let count = usize::from(read_code_unit(dex, insns_offset, unit_index + 1)?);
        return Ok(count * 4 + 2);
    }
    if word0 == PAYLOAD_FILL_ARRAY_DATA {
        let element_width = usize::from(read_code_unit(dex, insns_offset, unit_index + 1)?);
        let low = usize::from(read_code_unit(dex, insns_offset, unit_index + 2)?);
        let high = usize::from(read_code_unit(dex, insns_offset, unit_index + 3)?);
        let count = low | (high << 16);
        return Ok((count * element_width).div_ceil(2) + 4);
    }
    let opcode = (word0 & 0x00FF) as u8;
    let units = match opcode {
        0x00..=0x01
        | 0x04
        | 0x07
        | 0x0A..=0x12
        | 0x1D..=0x1E
        | 0x21
        | 0x27..=0x28
        | 0x3E..=0x43
        | 0x7B..=0x8F
        | 0xB0..=0xCF => 1,
        0x02
        | 0x05
        | 0x08
        | 0x13
        | 0x15..=0x16
        | 0x19..=0x1A
        | 0x1C
        | 0x1F..=0x20
        | 0x22..=0x23
        | 0x29
        | 0x2D..=0x3D
        | 0x44..=0x6D
        | 0x90..=0xAF
        | 0xD0..=0xE2
        | 0xFE..=0xFF => 2,
        0x03
        | 0x06
        | 0x09
        | 0x14
        | 0x17
        | 0x1B
        | 0x24..=0x26
        | 0x2A..=0x2C
        | 0x6E..=0x72
        | 0x74..=0x78
        | 0xFC..=0xFD => 3,
        0xFA..=0xFB => 4,
        0x18 => 5,
        _ => bail!("Unsupported Dalvik opcode 0x{opcode:02x}"),
    };
    Ok(units)
}

/// Returns the starting code-unit index of every Dalvik instruction and payload in a method body.
pub fn collect_insn_offsets(
    dex: &[u8],
    insns_offset: usize,
    insns_size: usize,
) -> Result<Vec<usize>> {
    let mut offsets = Vec::new();
    let mut unit_index = 0_usize;
    while unit_index < insns_size {
        offsets.push(unit_index);
        unit_index += dalvik_insn_units(dex, insns_offset, unit_index)?;
    }
    Ok(offsets)
}

/// Minimal label-resolving Dalvik assembler that pads emitted code with NOPs to fill a fixed slot.
#[derive(Default)]
pub(super) struct DalvikEmitter {
    units: Vec<u16>,
    labels: Vec<Option<usize>>,
    fixups: Vec<BranchFixup>,
}

struct BranchFixup {
    insn_pos: usize,
    label_id: usize,
}

impl DalvikEmitter {
    pub(super) fn new_label(&mut self) -> usize {
        let label_id = self.labels.len();
        self.labels.push(None);
        label_id
    }

    pub(super) fn bind_label(&mut self, label_id: usize) {
        self.labels[label_id] = Some(self.units.len());
    }

    pub(super) fn emit_return(&mut self, value_reg: u16) {
        self.units.push(dalvik_fmt_reg_op(OP_RETURN, value_reg));
    }

    pub(super) fn emit_const_4(&mut self, dest_reg: u16, signed_val: i8) {
        self.units
            .push(dalvik_fmt11n(OP_CONST_4, dest_reg, signed_val as u16));
    }

    pub(super) fn emit_const_16(&mut self, dest_reg: u16, imm: u16) {
        self.units.push(dalvik_fmt_reg_op(OP_CONST_16, dest_reg));
        self.units.push(imm);
    }

    pub(super) fn emit_if_test(
        &mut self,
        opcode: u16,
        lhs_reg: u16,
        rhs_reg: u16,
        label_id: usize,
    ) {
        let insn_pos = self.units.len();
        self.units
            .push(dalvik_fmt_two_reg_op(opcode, lhs_reg, rhs_reg));
        self.units.push(0);
        self.fixups.push(BranchFixup { insn_pos, label_id });
    }

    pub(super) fn emit_if_zero(&mut self, opcode: u16, test_reg: u16, label_id: usize) {
        let insn_pos = self.units.len();
        self.units.push(dalvik_fmt_reg_op(opcode, test_reg));
        self.units.push(0);
        self.fixups.push(BranchFixup { insn_pos, label_id });
    }

    pub(super) fn emit_and_int_2addr(&mut self, dest_lhs_reg: u16, rhs_reg: u16) {
        self.units
            .push(dalvik_fmt12x(OP_AND_INT_2ADDR, dest_lhs_reg, rhs_reg));
    }

    pub(super) fn finish(mut self, slot_len: usize) -> Result<Vec<u16>> {
        if self.units.len() > slot_len {
            bail!(
                "Dalvik replacement block ({} units) exceeds slot ({slot_len} units)",
                self.units.len()
            );
        }
        for fixup in self.fixups {
            let target = self
                .labels
                .get(fixup.label_id)
                .and_then(|value| *value)
                .with_context(|| format!("Unbound Dalvik emitter label {}", fixup.label_id))?;
            let rel = (target as isize) - (fixup.insn_pos as isize);
            let rel_i16 = i16::try_from(rel)
                .context("16-bit Dalvik branch offset overflow in replacement block")?;
            self.units[fixup.insn_pos + 1] = rel_i16 as u16;
        }
        self.units.resize(slot_len, OP_NOP);
        Ok(self.units)
    }
}
