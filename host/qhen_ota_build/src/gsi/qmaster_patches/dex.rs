//! Dalvik DEX parsing, bytecode scanning/mutation, hash updating, and miniature assembler.

use anyhow::{Context, Result, bail};
use sha1::{Digest, Sha1};
use std::collections::{HashMap, HashSet};

use super::{
    DALVIK_OP_CONST_4, DALVIK_OP_GOTO_16, DALVIK_OP_MOVE_RESULT, DALVIK_OP_MOVE_RESULT_OBJECT,
    DALVIK_OP_NOP, DALVIK_OP_RETURN, DALVIK_OP_RETURN_VOID, find_bytes,
};

pub(super) const DEX_CODE_INSNS_SIZE_OFFSET: usize = 12;
pub(super) const DEX_CODE_INSNS_OFFSET: usize = 16;
pub(super) const DALVIK_NOP_3_UNITS: [u8; 6] = [0u8; 6];

pub(super) const DALVIK_OP_MOVE: u16 = 0x01;
pub(super) const DALVIK_OP_RETURN_WIDE: u16 = 0x10;
pub(super) const DALVIK_OP_CONST_16_V1: u16 = 0x0113;
pub(super) const DALVIK_OP_CONST_31I: u16 = 0x14;
pub(super) const DALVIK_OP_CONST_STRING_JUMBO: u16 = 0x1B;
pub(super) const DALVIK_OP_CONST_CLASS: u16 = 0x1C;
pub(super) const DALVIK_OP_CHECK_CAST: u16 = 0x1F;
pub(super) const DALVIK_OP_THROW: u16 = 0x27;
pub(super) const DALVIK_OP_GOTO: u16 = 0x28;
pub(super) const DALVIK_OP_GOTO_32: u16 = 0x002A;
pub(super) const DALVIK_OP_SPARSE_SWITCH: u16 = 0x002C;
pub(super) const DALVIK_OP_IF_EQ: u16 = 0x32;
pub(super) const DALVIK_OP_IF_LT: u16 = 0x34;
pub(super) const DALVIK_OP_IF_GE: u16 = 0x35;
pub(super) const DALVIK_OP_AGET: u16 = 0x44;
pub(super) const DALVIK_OP_APUT: u16 = 0x4B;
pub(super) const DALVIK_OP_INVOKE_VIRTUAL_2: u16 = 0x206E;
pub(super) const DALVIK_OP_INVOKE_SUPER_2: u16 = 0x206F;
pub(super) const DALVIK_OP_INVOKE_DIRECT: u16 = 0x70;
pub(super) const DALVIK_OP_INVOKE_DIRECT_1: u16 = 0x1070;
pub(super) const DALVIK_OP_INVOKE_STATIC: u16 = 0x71;
pub(super) const DALVIK_OP_INVOKE_STATIC_2: u16 = 0x2071;
pub(super) const DALVIK_OP_INVOKE_INTERFACE_1: u16 = 0x1072;
pub(super) const DALVIK_OP_INVOKE_DIRECT_RANGE: u16 = 0x76;
pub(super) const DALVIK_OP_AND_INT_2ADDR: u16 = 0xB5;

#[doc(hidden)]
pub fn read_u16(buf: &[u8], offset: usize) -> Result<u16> {
    qhen_sys::try_read_u16_le(buf, offset)
        .with_context(|| format!("Out-of-bounds u16 at 0x{offset:x}"))
}

pub(super) fn read_i16(buf: &[u8], offset: usize) -> Result<i16> {
    Ok(read_u16(buf, offset)? as i16)
}

#[doc(hidden)]
pub fn read_u32(buf: &[u8], offset: usize) -> Result<u32> {
    qhen_sys::try_read_u32_le(buf, offset)
        .with_context(|| format!("Out-of-bounds u32 at 0x{offset:x}"))
}

pub(super) fn read_i32(buf: &[u8], offset: usize) -> Result<i32> {
    Ok(read_u32(buf, offset)? as i32)
}

#[doc(hidden)]
pub fn write_u16(buf: &mut [u8], offset: usize, val: u16) -> Result<()> {
    qhen_sys::try_write_u16_le(buf, offset, val)
        .with_context(|| format!("Out-of-bounds u16 write at 0x{offset:x}"))
}

#[doc(hidden)]
pub fn write_u32(buf: &mut [u8], offset: usize, val: u32) -> Result<()> {
    qhen_sys::try_write_u32_le(buf, offset, val)
        .with_context(|| format!("Out-of-bounds u32 write at 0x{offset:x}"))
}

#[doc(hidden)]
pub fn read_uleb128(buf: &[u8], mut pos: usize) -> Result<(u32, usize)> {
    let mut result = 0u32;
    let mut shift = 0u32;
    loop {
        let byte = *buf.get(pos).context("Truncated ULEB128")?;
        pos += 1;
        result |= u32::from(byte & 0x7F) << shift;
        if (byte & 0x80) == 0 {
            return Ok((result, pos));
        }
        shift += 7;
        if shift >= 35 {
            bail!("Malformed ULEB128");
        }
    }
}

#[derive(Clone, Debug)]
#[doc(hidden)]
pub struct DexMethodEntry {
    pub name: String,
    pub method_idx: u16,
    pub is_virt: bool,
    pub flags: u32,
    pub code_off: usize,
}

#[doc(hidden)]
pub struct DexTables {
    pub strings: Vec<String>,
    pub types: Vec<String>,
    pub methods: HashMap<(String, String), Vec<u16>>,
    pub class_methods: HashMap<String, Vec<DexMethodEntry>>,
}

#[doc(hidden)]
pub fn parse_dex_tables(dex: &[u8]) -> Result<DexTables> {
    let str_sz = read_u32(dex, 0x38)? as usize;
    let str_off = read_u32(dex, 0x3C)? as usize;
    let type_sz = read_u32(dex, 0x40)? as usize;
    let type_off = read_u32(dex, 0x44)? as usize;
    let meth_sz = read_u32(dex, 0x58)? as usize;
    let meth_off = read_u32(dex, 0x5C)? as usize;
    let cls_sz = read_u32(dex, 0x60)? as usize;
    let cls_off = read_u32(dex, 0x64)? as usize;

    let mut strings = Vec::with_capacity(str_sz);
    for idx in 0..str_sz {
        let s_data_off = read_u32(dex, str_off + idx * 4)? as usize;
        let (_, text_start) = read_uleb128(dex, s_data_off)?;
        let tail = dex
            .get(text_start..)
            .with_context(|| format!("Out-of-bounds DEX string data at 0x{text_start:x}"))?;
        let nul_rel = tail
            .iter()
            .position(|&byte| byte == 0)
            .context("Unterminated DEX string")?;
        strings.push(String::from_utf8_lossy(&tail[..nul_rel]).into_owned());
    }

    let mut types = Vec::with_capacity(type_sz);
    for idx in 0..type_sz {
        let str_idx = read_u32(dex, type_off + idx * 4)? as usize;
        let desc = strings
            .get(str_idx)
            .with_context(|| format!("DEX type {idx} string_idx {str_idx} out of bounds"))?;
        types.push(desc.clone());
    }

    let mut methods: HashMap<(String, String), Vec<u16>> = HashMap::new();
    for idx in 0..meth_sz {
        let cls_idx = read_u16(dex, meth_off + idx * 8)? as usize;
        let name_idx = read_u32(dex, meth_off + idx * 8 + 4)? as usize;
        let cls_desc = types
            .get(cls_idx)
            .with_context(|| format!("DEX method {idx} class_idx {cls_idx} out of bounds"))?;
        let meth_name = strings
            .get(name_idx)
            .with_context(|| format!("DEX method {idx} name_idx {name_idx} out of bounds"))?;
        let mid = u16::try_from(idx).context("DEX method_id exceeds u16 range")?;
        methods
            .entry((cls_desc.clone(), meth_name.clone()))
            .or_default()
            .push(mid);
    }

    let mut class_methods: HashMap<String, Vec<DexMethodEntry>> = HashMap::new();
    for idx in 0..cls_sz {
        let base = cls_off + idx * 32;
        let cls_idx = read_u32(dex, base)? as usize;
        let c_data_off = read_u32(dex, base + 24)? as usize;
        if c_data_off == 0 {
            continue;
        }
        let cname = types
            .get(cls_idx)
            .with_context(|| format!("DEX class_def {idx} class_idx {cls_idx} out of bounds"))?
            .clone();
        let (sf_sz, pos1) = read_uleb128(dex, c_data_off)?;
        let (if_sz, pos2) = read_uleb128(dex, pos1)?;
        let (dm_sz, pos3) = read_uleb128(dex, pos2)?;
        let (vm_sz, mut cursor) = read_uleb128(dex, pos3)?;
        for _ in 0..(sf_sz + if_sz) {
            let (_, next1) = read_uleb128(dex, cursor)?;
            let (_, next2) = read_uleb128(dex, next1)?;
            cursor = next2;
        }
        let mut mlist = Vec::with_capacity((dm_sz + vm_sz) as usize);
        for &(is_virt, count) in &[(false, dm_sz), (true, vm_sz)] {
            let mut meth_idx = 0u32;
            for _ in 0..count {
                let (delta, next1) = read_uleb128(dex, cursor)?;
                let (flags, next2) = read_uleb128(dex, next1)?;
                let (code_off, next3) = read_uleb128(dex, next2)?;
                cursor = next3;
                meth_idx = meth_idx
                    .checked_add(delta)
                    .context("DEX encoded_method index overflow")?;
                let name_idx = read_u32(dex, meth_off + (meth_idx as usize) * 8 + 4)? as usize;
                let name = strings
                    .get(name_idx)
                    .with_context(|| {
                        format!("DEX encoded_method name_idx {name_idx} out of bounds")
                    })?
                    .clone();
                let mid = u16::try_from(meth_idx).context("DEX method_idx exceeds u16 range")?;
                mlist.push(DexMethodEntry {
                    name,
                    method_idx: mid,
                    is_virt,
                    flags,
                    code_off: code_off as usize,
                });
            }
        }
        class_methods.insert(cname, mlist);
    }

    Ok(DexTables {
        strings,
        types,
        methods,
        class_methods,
    })
}

fn find_str_u16(items: &[String], target: &str) -> Option<u16> {
    items
        .iter()
        .position(|val| val == target)
        .and_then(|idx| u16::try_from(idx).ok())
}

impl DexTables {
    pub(super) fn string_idx(&self, target: &str) -> Option<u16> {
        find_str_u16(&self.strings, target)
    }

    pub(super) fn type_idx(&self, target: &str) -> Option<u16> {
        find_str_u16(&self.types, target)
    }

    pub(super) fn req_string(&self, target: &str) -> Result<u16> {
        self.string_idx(target)
            .with_context(|| format!("Missing or out-of-range string {target}"))
    }

    pub(super) fn req_type(&self, target: &str) -> Result<u16> {
        self.type_idx(target)
            .with_context(|| format!("Missing type {target}"))
    }

    pub(super) fn method_ids(&self, cls: &str, name: &str) -> Option<&[u16]> {
        self.methods
            .get(&(cls.to_owned(), name.to_owned()))
            .map(Vec::as_slice)
    }

    pub(super) fn first_method_id(&self, cls: &str, name: &str) -> Option<u16> {
        self.method_ids(cls, name)
            .and_then(|list| list.first().copied())
    }

    pub(super) fn method_id_set(&self, cls: &str, name: &str) -> HashSet<u16> {
        self.method_ids(cls, name)
            .map(|list| list.iter().copied().collect())
            .unwrap_or_default()
    }

    pub(super) fn unique_method_id(&self, cls: &str, name: &str) -> Result<u16> {
        let mids = self
            .method_ids(cls, name)
            .with_context(|| format!("Missing {cls}.{name} method_id"))?;
        match mids {
            [mid] => Ok(*mid),
            _ => bail!("Expected unique {cls}.{name} method_id, got {mids:?}"),
        }
    }

    pub(super) fn method_matches_sig(
        &self,
        dex: &[u8],
        method_idx: u16,
        ret_type: &str,
        params: &[&str],
    ) -> Result<bool> {
        let (actual_ret, actual_params) = get_method_signature(dex, &self.types, method_idx)?;
        Ok(actual_ret == ret_type
            && actual_params
                .iter()
                .map(String::as_str)
                .eq(params.iter().copied()))
    }
}

pub(super) struct DexLookup<'a> {
    pub(super) dex: &'a [u8],
    pub(super) tables: &'a DexTables,
}

impl<'a> DexLookup<'a> {
    pub(super) fn new(dex: &'a [u8], tables: &'a DexTables) -> Self {
        Self { dex, tables }
    }

    pub(super) fn string(&self, target: &str) -> Option<u16> {
        self.tables.string_idx(target)
    }

    pub(super) fn req_string(&self, target: &str) -> Result<u16> {
        self.tables.req_string(target)
    }

    pub(super) fn req_type(&self, target: &str) -> Result<u16> {
        self.tables.req_type(target)
    }

    pub(super) fn find_fields(
        &self,
        class_desc: Option<&str>,
        field_name: Option<&str>,
        type_desc: Option<&str>,
    ) -> Result<Vec<u16>> {
        let field_count = read_u32(self.dex, 0x50)? as usize;
        let field_off = read_u32(self.dex, 0x54)? as usize;
        let mut matches = Vec::new();
        for field_idx in 0..field_count {
            let base = field_off + field_idx * 8;
            if let Some(want_cls) = class_desc {
                let cls_idx = read_u16(self.dex, base)? as usize;
                if self.tables.types.get(cls_idx).map(String::as_str) != Some(want_cls) {
                    continue;
                }
            }
            if let Some(want_type) = type_desc {
                let type_idx = read_u16(self.dex, base + 2)? as usize;
                if self.tables.types.get(type_idx).map(String::as_str) != Some(want_type) {
                    continue;
                }
            }
            if let Some(want_name) = field_name {
                let name_idx = read_u32(self.dex, base + 4)? as usize;
                if self.tables.strings.get(name_idx).map(String::as_str) != Some(want_name) {
                    continue;
                }
            }
            matches.push(u16::try_from(field_idx).context("DEX field_id exceeds u16 range")?);
        }
        Ok(matches)
    }

    pub(super) fn field(&self, cls: &str, name: &str, ty: &str) -> Result<Option<u16>> {
        Ok(self
            .find_fields(Some(cls), Some(name), Some(ty))?
            .into_iter()
            .next())
    }

    pub(super) fn field_named(&self, cls: &str, name: &str) -> Result<Option<u16>> {
        Ok(self
            .find_fields(Some(cls), Some(name), None)?
            .into_iter()
            .next())
    }

    pub(super) fn req_field(&self, cls: &str, name: &str, ty: &str) -> Result<u16> {
        self.field(cls, name, ty)?
            .with_context(|| format!("Missing {cls}.{name}:{ty}"))
    }

    pub(super) fn req_field_named(&self, cls: &str, name: &str) -> Result<u16> {
        self.field_named(cls, name)?
            .with_context(|| format!("Missing {cls}.{name}"))
    }

    fn filter_method_sig(&self, mids: &[u16], ret: &str, params: &[&str]) -> Result<Vec<u16>> {
        let mut matched = Vec::new();
        for &mid in mids {
            if self.tables.method_matches_sig(self.dex, mid, ret, params)? {
                matched.push(mid);
            }
        }
        Ok(matched)
    }

    pub(super) fn method(
        &self,
        cls: &str,
        name: &str,
        ret: &str,
        params: &[&str],
    ) -> Result<Option<u16>> {
        let Some(mids) = self.tables.method_ids(cls, name) else {
            return Ok(None);
        };
        Ok(self
            .filter_method_sig(mids, ret, params)?
            .into_iter()
            .next())
    }

    pub(super) fn req_method(
        &self,
        cls: &str,
        name: &str,
        ret: &str,
        params: &[&str],
    ) -> Result<u16> {
        self.method(cls, name, ret, params)?
            .with_context(|| format!("Missing {cls}.{name}"))
    }

    pub(super) fn unique_method(
        &self,
        cls: &str,
        name: &str,
        ret: &str,
        params: &[&str],
    ) -> Result<u16> {
        let mids = self
            .tables
            .method_ids(cls, name)
            .with_context(|| format!("Missing {cls}.{name} method_id"))?;
        let matched = self.filter_method_sig(mids, ret, params)?;
        match matched.as_slice() {
            [mid] => Ok(*mid),
            _ => bail!("Expected unique {cls}.{name} signature, got {matched:?}"),
        }
    }

    pub(super) fn method_code_off(
        &self,
        cls: &str,
        name: &str,
        ret: &str,
        params: &[&str],
    ) -> Result<Option<usize>> {
        let Some(methods) = self.tables.class_methods.get(cls) else {
            return Ok(None);
        };
        let Some(mid) = self.method(cls, name, ret, params)? else {
            return Ok(None);
        };
        Ok(methods
            .iter()
            .find(|item| item.method_idx == mid && item.code_off != 0)
            .map(|item| item.code_off))
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum DexMemberKind {
    StaticField,
    DirectMethod,
}

/// Mutates low-7-bit ULEB128 `access_flags` in place without shifting bytes.
pub(super) fn mutate_dex_member_flags(
    dex: &mut [u8],
    owner_cls_idx: u32,
    kind: DexMemberKind,
    target_idx: u16,
    clear_mask: u8,
    set_mask: u8,
    promote_class: bool,
) -> Result<()> {
    if ((clear_mask | set_mask) & 0x80) != 0 {
        bail!("DEX access flag mask touches ULEB128 continuation bit");
    }
    let cls_sz = read_u32(dex, 0x60)? as usize;
    let cls_off = read_u32(dex, 0x64)? as usize;
    let mut class_data_off = None;
    for idx in 0..cls_sz {
        let def_base = cls_off + idx * 32;
        if read_u32(dex, def_base)? != owner_cls_idx {
            continue;
        }
        let off = read_u32(dex, def_base + 24)? as usize;
        if off == 0 {
            bail!("Class {owner_cls_idx} missing class_data_item for member {target_idx}");
        }
        if promote_class {
            let cls_flags = read_u32(dex, def_base + 4)?;
            write_u32(dex, def_base + 4, (cls_flags & !0x06) | 0x01)?;
        }
        class_data_off = Some(off);
        break;
    }
    let class_data_off =
        class_data_off.with_context(|| format!("Defining class {owner_cls_idx} not found"))?;

    let (sf_sz, pos) = read_uleb128(dex, class_data_off)?;
    let (if_sz, pos) = read_uleb128(dex, pos)?;
    let (dm_sz, pos) = read_uleb128(dex, pos)?;
    let (_, mut cursor) = read_uleb128(dex, pos)?;

    let is_method = kind == DexMemberKind::DirectMethod;
    if is_method {
        for _ in 0..(sf_sz + if_sz) {
            let (_, next) = read_uleb128(dex, cursor)?;
            let (_, next) = read_uleb128(dex, next)?;
            cursor = next;
        }
    }

    let count = if is_method { dm_sz } else { sf_sz };
    let mut cur_idx = 0u32;
    for _ in 0..count {
        let (diff, flags_off) = read_uleb128(dex, cursor)?;
        cur_idx = cur_idx
            .checked_add(diff)
            .context("DEX class_data_item member index overflow")?;
        let (_, mut next) = read_uleb128(dex, flags_off)?;
        if is_method {
            let (_, after_code) = read_uleb128(dex, next)?;
            next = after_code;
        }
        if cur_idx == u32::from(target_idx) {
            let flag_byte = dex
                .get_mut(flags_off)
                .context("DEX member access_flags offset out of bounds")?;
            *flag_byte = (*flag_byte & !clear_mask) | set_mask;
            return Ok(());
        }
        cursor = next;
    }
    bail!("Member {target_idx} not found in class {owner_cls_idx} class_data_item")
}

pub(super) fn get_method_signature(
    dex: &[u8],
    types: &[String],
    method_idx: u16,
) -> Result<(String, Vec<String>)> {
    let proto_off = read_u32(dex, 0x4C)? as usize;
    let meth_off = read_u32(dex, 0x5C)? as usize;
    let proto_idx = read_u16(dex, meth_off + (method_idx as usize) * 8 + 2)? as usize;
    let ret_type_idx = read_u32(dex, proto_off + proto_idx * 12 + 4)? as usize;
    let params_off = read_u32(dex, proto_off + proto_idx * 12 + 8)? as usize;
    let mut param_types = Vec::new();
    if params_off != 0 {
        let count = read_u32(dex, params_off)? as usize;
        for idx in 0..count {
            let tid = read_u16(dex, params_off + 4 + idx * 2)? as usize;
            let param_type = types
                .get(tid)
                .with_context(|| format!("DEX proto {proto_idx} param type {tid} out of bounds"))?;
            param_types.push(param_type.clone());
        }
    }
    let ret_type = types.get(ret_type_idx).with_context(|| {
        format!("DEX proto {proto_idx} return type {ret_type_idx} out of bounds")
    })?;
    Ok((ret_type.clone(), param_types))
}

#[doc(hidden)]
pub fn update_dex_hashes(mut dex: Vec<u8>) -> Vec<u8> {
    let sha1_digest: [u8; 20] = Sha1::digest(&dex[32..]).into();
    dex[12..32].copy_from_slice(&sha1_digest);
    let checksum = adler2::adler32_slice(&dex[12..]);
    dex[8..12].copy_from_slice(&checksum.to_le_bytes());
    dex
}

pub(super) fn patch_single_dex(
    dex_bytes: &[u8],
    patch: impl FnOnce(&mut [u8], &DexTables) -> Result<bool>,
) -> Result<Option<Vec<u8>>> {
    let tables = parse_dex_tables(dex_bytes)?;
    let mut dex = dex_bytes.to_vec();
    Ok(patch(&mut dex, &tables)?.then(|| update_dex_hashes(dex)))
}

#[doc(hidden)]
pub fn get_method_insns(dex: &[u8], code_off: usize) -> Result<(usize, usize)> {
    if code_off == 0 {
        bail!("Expected non-zero code_off");
    }
    let insns_size = read_u32(dex, code_off + DEX_CODE_INSNS_SIZE_OFFSET)? as usize;
    let insns_off = code_off
        .checked_add(DEX_CODE_INSNS_OFFSET)
        .context("DEX code_item insns offset overflow")?;
    let insns_end = insns_size
        .checked_mul(2)
        .and_then(|byte_len| insns_off.checked_add(byte_len))
        .context("DEX code_item size overflow")?;
    if insns_end > dex.len() {
        bail!("Truncated DEX code_item at 0x{code_off:x}");
    }
    Ok((insns_size, insns_off))
}

#[doc(hidden)]
pub fn read_u16_unit(dex: &[u8], insns_off: usize, unit_idx: usize) -> Result<u16> {
    read_u16(dex, insns_off + unit_idx * 2)
}

pub(super) fn read_s16_unit(dex: &[u8], insns_off: usize, unit_idx: usize) -> Result<i16> {
    read_i16(dex, insns_off + unit_idx * 2)
}

#[doc(hidden)]
pub fn read_i32_unit(dex: &[u8], insns_off: usize, unit_idx: usize) -> Result<i32> {
    read_i32(dex, insns_off + unit_idx * 2)
}

pub(super) fn write_u16_unit(
    dex: &mut [u8],
    insns_off: usize,
    unit_idx: usize,
    val: u16,
) -> Result<()> {
    write_u16(dex, insns_off + unit_idx * 2, val)
}

pub(super) fn write_i32_unit(
    dex: &mut [u8],
    insns_off: usize,
    unit_idx: usize,
    val: i32,
) -> Result<()> {
    write_u32(dex, insns_off + unit_idx * 2, val as u32)
}

pub(super) struct DexCodeHeader {
    pub(super) regs: u16,
    pub(super) ins: u16,
    pub(super) outs: u16,
    pub(super) tries: u16,
    pub(super) insns_size: usize,
    pub(super) insns_off: usize,
}

pub(super) fn read_code_header(dex: &[u8], code_off: usize) -> Result<DexCodeHeader> {
    let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
    Ok(DexCodeHeader {
        regs: read_u16(dex, code_off)?,
        ins: read_u16(dex, code_off + 2)?,
        outs: read_u16(dex, code_off + 4)?,
        tries: read_u16(dex, code_off + 6)?,
        insns_size,
        insns_off,
    })
}

pub(super) fn write_u16_units(
    dex: &mut [u8],
    insns_off: usize,
    start_unit: usize,
    words: &[u16],
) -> Result<()> {
    for (offset, &word) in words.iter().enumerate() {
        write_u16_unit(dex, insns_off, start_unit + offset, word)?;
    }
    Ok(())
}

pub(super) fn write_u16_units_and_nop(
    dex: &mut [u8],
    insns_off: usize,
    start_unit: usize,
    words: &[u16],
    end_unit: usize,
) -> Result<()> {
    write_u16_units(dex, insns_off, start_unit, words)?;
    nop_dalvik_units(dex, insns_off, start_unit + words.len(), end_unit)
}

pub(super) fn nop_invoke3_in_range(
    dex: &mut [u8],
    start: usize,
    end: usize,
    opcode: u16,
    mids: &[u16],
    align_to_start: bool,
) -> usize {
    let mut patched = 0usize;
    let step = if align_to_start {
        2
    } else {
        DALVIK_NOP_3_UNITS.len()
    };
    for &mid in mids {
        let mut pat = [0u8; 4];
        pat[0..2].copy_from_slice(&opcode.to_le_bytes());
        pat[2..4].copy_from_slice(&mid.to_le_bytes());
        let mut pos = start;
        while let Some(idx) = find_bytes(dex, &pat, pos, end) {
            let aligned = !align_to_start || (idx - start).is_multiple_of(2);
            if aligned && idx + DALVIK_NOP_3_UNITS.len() <= end {
                dex[idx..idx + DALVIK_NOP_3_UNITS.len()].copy_from_slice(&DALVIK_NOP_3_UNITS);
                patched += 1;
            }
            pos = idx + step;
        }
    }
    patched
}

pub(super) fn nop_dalvik_units(
    dex: &mut [u8],
    insns_off: usize,
    start_unit: usize,
    end_unit: usize,
) -> Result<()> {
    for unit_idx in start_unit..end_unit {
        write_u16_unit(dex, insns_off, unit_idx, DALVIK_OP_NOP)?;
    }
    Ok(())
}

pub(super) fn write_goto16(
    dex: &mut [u8],
    insns_off: usize,
    at_unit: usize,
    target_unit: usize,
) -> Result<()> {
    let delta = (target_unit as isize) - (at_unit as isize);
    write_u16_unit(dex, insns_off, at_unit, DALVIK_OP_GOTO_16)?;
    write_u16_unit(dex, insns_off, at_unit + 1, (delta as i16) as u16)
}

pub(super) fn stub_void_method_entry(dex: &mut [u8], code_off: usize, label: &str) -> Result<()> {
    let tries_size = read_u16(dex, code_off + 6)?;
    if tries_size != 0 {
        bail!("{label} has {tries_size} try/catch blocks; refusing return-void stub");
    }
    let (insns_size, insns_off) = get_method_insns(dex, code_off)?;
    if insns_size < 1 {
        bail!("{label} has empty insns");
    }
    write_u16_unit(dex, insns_off, 0, DALVIK_OP_RETURN_VOID)?;
    nop_dalvik_units(dex, insns_off, 1, insns_size)
}

pub(super) fn overwrite_void_method_return_void(
    dex: &mut [u8],
    tables: &DexTables,
    cls_desc: &str,
    method_name: &str,
    expected_params: &[&str],
) -> Result<bool> {
    let Some(methods) = tables.class_methods.get(cls_desc) else {
        return Ok(false);
    };
    let mut patched = false;
    for entry in methods {
        if entry.name != method_name || entry.code_off == 0 {
            continue;
        }
        if tables.method_matches_sig(dex, entry.method_idx, "V", expected_params)? {
            stub_void_method_entry(dex, entry.code_off, &format!("{cls_desc}.{method_name}"))?;
            patched = true;
        }
    }
    if !patched {
        bail!("Failed locating {cls_desc}.{method_name} with expected void signature");
    }
    Ok(true)
}

pub(super) fn dalvik_insn_units(dex: &[u8], insns_off: usize, unit_idx: usize) -> Result<usize> {
    let word0 = read_u16_unit(dex, insns_off, unit_idx)?;
    if word0 == 0x0100 {
        let size = read_u16_unit(dex, insns_off, unit_idx + 1)? as usize;
        return Ok(size * 2 + 4);
    }
    if word0 == 0x0200 {
        let size = read_u16_unit(dex, insns_off, unit_idx + 1)? as usize;
        return Ok(size * 4 + 2);
    }
    if word0 == 0x0300 {
        let elem_width = read_u16_unit(dex, insns_off, unit_idx + 1)? as usize;
        let low = read_u16_unit(dex, insns_off, unit_idx + 2)? as usize;
        let high = read_u16_unit(dex, insns_off, unit_idx + 3)? as usize;
        let count = low | (high << 16);
        return Ok((count * elem_width).div_ceil(2) + 4);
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
        | 0xD0..=0xE2 => 2,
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
        | 0xFE => 3,
        0xFA..=0xFD => 4,
        0x18 => 5,
        _ => bail!("Unsupported Dalvik opcode 0x{opcode:02x}"),
    };
    Ok(units)
}

#[doc(hidden)]
pub fn collect_dalvik_insn_offsets(
    dex: &[u8],
    insns_off: usize,
    insns_size: usize,
) -> Result<Vec<usize>> {
    let mut offsets = Vec::new();
    let mut unit_idx = 0usize;
    while unit_idx < insns_size {
        offsets.push(unit_idx);
        unit_idx += dalvik_insn_units(dex, insns_off, unit_idx)?;
    }
    Ok(offsets)
}

#[derive(Default)]
pub(super) struct DalvikEmitter {
    units: Vec<u16>,
    labels: Vec<Option<usize>>,
    fixups: Vec<(usize, usize, bool)>,
}

impl DalvikEmitter {
    pub(super) fn new_label(&mut self) -> usize {
        let label_id = self.labels.len();
        self.labels.push(None);
        label_id
    }

    pub(super) fn new_external_label(&mut self, rel_unit: usize) -> usize {
        let label_id = self.labels.len();
        self.labels.push(Some(rel_unit));
        label_id
    }

    pub(super) fn bind_label(&mut self, label_id: usize) {
        self.labels[label_id] = Some(self.units.len());
    }

    pub(super) fn label_rel(&self, label_id: usize) -> Option<usize> {
        self.labels[label_id]
    }

    pub(super) fn emit_move(&mut self, dst: u16, src: u16) {
        self.units
            .push(((src & 0xF) << 12) | ((dst & 0xF) << 8) | DALVIK_OP_MOVE);
    }

    pub(super) fn emit_move_result(&mut self, dst: u16) {
        self.units
            .push(((dst & 0xFF) << 8) | u16::from(DALVIK_OP_MOVE_RESULT));
    }

    pub(super) fn emit_move_result_object(&mut self, dst: u16) {
        self.units
            .push(((dst & 0xFF) << 8) | DALVIK_OP_MOVE_RESULT_OBJECT);
    }

    pub(super) fn emit_return(&mut self, reg: u16) {
        self.units.push(((reg & 0xFF) << 8) | DALVIK_OP_RETURN);
    }

    pub(super) fn emit_const_4(&mut self, dst: u16, signed_val: i8) {
        let nib = (signed_val as u16) & 0xF;
        self.units
            .push((nib << 12) | ((dst & 0xF) << 8) | DALVIK_OP_CONST_4);
    }

    pub(super) fn emit_const_16(&mut self, dst: u16, imm: u16) {
        self.units
            .push(((dst & 0xFF) << 8) | super::DALVIK_OP_CONST_16);
        self.units.push(imm);
    }

    pub(super) fn emit_const_high16(&mut self, dst: u16, high16: u16) {
        self.units
            .push(((dst & 0xFF) << 8) | super::DALVIK_OP_CONST_HIGH16);
        self.units.push(high16);
    }

    pub(super) fn emit_const_32(&mut self, dst: u16, imm: u32) {
        self.units.push(((dst & 0xFF) << 8) | DALVIK_OP_CONST_31I);
        self.units.push((imm & 0xFFFF) as u16);
        self.units.push((imm >> 16) as u16);
    }

    pub(super) fn emit_const_string(&mut self, dst: u16, str_idx: u16) {
        self.units
            .push(((dst & 0xFF) << 8) | super::DALVIK_OP_CONST_STRING);
        self.units.push(str_idx);
    }

    pub(super) fn emit_goto_short(&mut self, label_id: usize) {
        let pos = self.units.len();
        self.units.push(DALVIK_OP_GOTO);
        self.fixups.push((pos, label_id, true));
    }

    pub(super) fn emit_if_test(&mut self, op: u16, reg_lhs: u16, reg_rhs: u16, label_id: usize) {
        let pos = self.units.len();
        self.units
            .push(((reg_rhs & 0xF) << 12) | ((reg_lhs & 0xF) << 8) | op);
        self.units.push(0);
        self.fixups.push((pos, label_id, false));
    }

    pub(super) fn emit_if_zero(&mut self, op: u16, reg: u16, label_id: usize) {
        let pos = self.units.len();
        self.units.push(((reg & 0xF) << 8) | op);
        self.units.push(0);
        self.fixups.push((pos, label_id, false));
    }

    pub(super) fn emit_aget(&mut self, dst: u16, arr: u16, idx: u16) {
        self.units.push(((dst & 0xFF) << 8) | DALVIK_OP_AGET);
        self.units.push(((idx & 0xFF) << 8) | (arr & 0xFF));
    }

    pub(super) fn emit_aput(&mut self, val: u16, arr: u16, idx: u16) {
        self.units.push(((val & 0xFF) << 8) | DALVIK_OP_APUT);
        self.units.push(((idx & 0xFF) << 8) | (arr & 0xFF));
    }

    pub(super) fn emit_iget(&mut self, op: u16, dst: u16, obj: u16, fid: u16) {
        self.units
            .push(((obj & 0xF) << 12) | ((dst & 0xF) << 8) | op);
        self.units.push(fid);
    }

    pub(super) fn emit_iput(&mut self, op: u16, src: u16, obj: u16, fid: u16) {
        self.units
            .push(((obj & 0xF) << 12) | ((src & 0xF) << 8) | op);
        self.units.push(fid);
    }

    pub(super) fn emit_and_int_2addr(&mut self, dst_lhs: u16, rhs: u16) {
        self.units
            .push(((rhs & 0xF) << 12) | ((dst_lhs & 0xF) << 8) | DALVIK_OP_AND_INT_2ADDR);
    }

    pub(super) fn emit_invoke_1(&mut self, op: u16, mid: u16, arg0: u16) {
        self.units.push((1 << 12) | op);
        self.units.push(mid);
        self.units.push(arg0 & 0xF);
    }

    pub(super) fn emit_invoke_2(&mut self, op: u16, mid: u16, arg0: u16, arg1: u16) {
        self.units.push((2 << 12) | op);
        self.units.push(mid);
        self.units.push(((arg1 & 0xF) << 4) | (arg0 & 0xF));
    }

    pub(super) fn emit_invoke_3(&mut self, op: u16, mid: u16, arg0: u16, arg1: u16, arg2: u16) {
        self.units.push((3 << 12) | op);
        self.units.push(mid);
        self.units
            .push(((arg2 & 0xF) << 8) | ((arg1 & 0xF) << 4) | (arg0 & 0xF));
    }

    pub(super) fn emit_invoke_virtual_5(&mut self, mid: u16, args: [u16; 5]) {
        self.units
            .push((5 << 12) | ((args[4] & 0xF) << 8) | super::DALVIK_OP_INVOKE_VIRTUAL);
        self.units.push(mid);
        self.units.push(
            ((args[3] & 0xF) << 12)
                | ((args[2] & 0xF) << 8)
                | ((args[1] & 0xF) << 4)
                | (args[0] & 0xF),
        );
    }

    pub(super) fn emit_invoke_virtual_range(&mut self, mid: u16, first_reg: u16, count: u16) {
        self.units
            .push(((count & 0xFF) << 8) | super::DALVIK_OP_INVOKE_VIRTUAL_RANGE);
        self.units.push(mid);
        self.units.push(first_reg);
    }

    pub(super) fn finish(mut self, slot_len: usize) -> Result<Vec<u16>> {
        if self.units.len() > slot_len {
            bail!(
                "Dalvik replacement block ({} units) exceeds slot ({slot_len} units)",
                self.units.len()
            );
        }
        for (insn_pos, label_id, is_short_goto) in self.fixups {
            let target = self
                .labels
                .get(label_id)
                .and_then(|val| *val)
                .with_context(|| format!("Unbound Dalvik emitter label {label_id}"))?;
            let rel = target as isize - insn_pos as isize;
            if is_short_goto {
                let rel_i8 = i8::try_from(rel)
                    .context("Short Dalvik goto offset overflow in replacement block")?;
                self.units[insn_pos] = (self.units[insn_pos] & 0x00FF) | ((rel_i8 as u16) << 8);
            } else {
                let rel_i16 = i16::try_from(rel)
                    .context("16-bit Dalvik branch offset overflow in replacement block")?;
                self.units[insn_pos + 1] = rel_i16 as u16;
            }
        }
        self.units.resize(slot_len, DALVIK_OP_NOP);
        Ok(self.units)
    }
}
