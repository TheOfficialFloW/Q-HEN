//! Pure-Rust AArch64 ELF64 binary patchers for audio HAL, AudioFlinger, and AudioPolicy.

use super::arm64_asm::{Arm64Emitter, Cond, Label, SP, WZR, emit_arm64, emit_arm64_bytes};
use anyhow::{Context, Result, bail};
use goblin::container::{Container, Ctx, Endian};
use goblin::elf::header::{ELFCLASS64, ELFDATA2LSB};
use goblin::elf::program_header::{PF_X, PT_LOAD};
use goblin::elf::section_header::{SHN_UNDEF, SHT_DYNSYM, SHT_NOBITS, SHT_RELA, SHT_SYMTAB};
use goblin::elf::{Elf, RelocSection, SectionHeader, Symtab};
use goblin::strtab::Strtab;
use lzma_rust2::XzReader;
use std::collections::BTreeMap;
use std::io::Read;

/// Android `AUDIO_CHANNEL_OUT_STEREO | AUDIO_CHANNEL_OUT_HAPTIC_AB` (`0x30000003`).
const AUDIO_CHANNEL_OUT_STEREO_HAPTIC_AB: u32 = 0x3000_0003;
const AUDIO_CHANNEL_OUT_QUAD_DEFAULT: u32 = 0x33;
/// `IAudioFlingerService::TransactionCode::SET_MIC_MUTE` on Android 15.
const IAUDIOFLINGER_SET_MIC_MUTE_TX: u16 = 0x11;

const ARM64_B_OP: u32 = 0b00_0101;
const ARM64_BL_OP: u32 = 0b10_0101;

#[derive(Clone, Copy, Debug)]
#[doc(hidden)]
pub struct ElfSymInfo {
    pub vaddr: u64,
    pub size: usize,
    pub file_off: usize,
}

impl ElfSymInfo {
    fn end(self) -> usize {
        self.file_off.saturating_add(self.size)
    }

    fn va_at(self, file_off: usize) -> u64 {
        self.vaddr + (file_off - self.file_off) as u64
    }
}

/// How `AudioPolicyManager::getOutputForAttrInt` preserves its `audio_config_t*` argument (`x7`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[doc(hidden)]
pub enum ConfigLoad {
    /// Raw `ldr x8, [sp, #off]` instruction reloading the spilled pointer.
    SpillLdr(u32),
    /// Callee-saved register `xN` still holding the pointer directly.
    Reg(u8),
}

fn read_u32_le(buf: &[u8], offset: usize) -> Result<u32> {
    qhen_sys::try_read_u32_le(buf, offset)
        .with_context(|| format!("Out-of-bounds u32 read at 0x{offset:x}"))
}

fn is_b(word: u32) -> bool {
    (word >> 26) == ARM64_B_OP
}

fn is_bl(word: u32) -> bool {
    (word >> 26) == ARM64_BL_OP
}

fn is_b_ne(word: u32) -> bool {
    (word & 0xFF00_001F) == 0x5400_0001
}

fn is_b_hs(word: u32) -> bool {
    (word & 0xFF00_001F) == 0x5400_0002
}

fn is_cbz_w0(word: u32) -> bool {
    (word & 0xFF00_001F) == 0x3400_0000
}

fn is_tbz_bit0(word: u32) -> bool {
    (word & 0xFFF8_0000) == 0x3600_0000
}

fn is_cmp_w_imm(word: u32) -> bool {
    (word & 0xFFE0_001F) == 0x7100_001F
}

fn is_add_reg_sp_imm(word: u32, rd: u32) -> bool {
    (word & 0xFFC0_03FF) == (0x9100_03E0 | rd)
}

fn is_ldrb_uimm(word: u32) -> bool {
    (word & 0xFFC0_0000) == 0x3940_0000
}

fn rewrite_str_sp_to_ldr_x8(str_word: u32, expected_rt: u32) -> Option<u32> {
    const STR_X_SP_MASK: u32 = 0xFFC0_03FF;
    if (str_word & STR_X_SP_MASK) == (0xF900_03E0 | expected_rt) {
        Some((str_word & !STR_X_SP_MASK) | 0xF940_03E8)
    } else {
        None
    }
}

/// Manages allocation and emission into trailing padding of the executable `PT_LOAD` segment.
struct CodeCave {
    cur_va: u64,
    cur_foff: usize,
}

impl CodeCave {
    fn alloc(buf: &mut [u8], cave_len: usize) -> Result<Self> {
        let elf = Elf::parse(buf).context("Failed parsing ELF64 headers")?;
        if !elf.is_64 || !elf.little_endian {
            bail!("Expected little-endian ELF64 binary");
        }
        let e_phoff = elf.header.e_phoff as usize;
        let e_phentsize = elf.header.e_phentsize as usize;

        let loads: Vec<_> = elf
            .program_headers
            .iter()
            .enumerate()
            .filter(|(_, ph)| ph.p_type == PT_LOAD)
            .map(|(idx, ph)| (e_phoff + idx * e_phentsize, ph))
            .collect();

        let rx_pos = loads
            .iter()
            .position(|(_, ph)| (ph.p_flags & PF_X) != 0)
            .context("ELF64 executable PT_LOAD segment not found")?;

        let (ph_off, rx_ph) = loads[rx_pos];
        let next_foff = loads
            .get(rx_pos + 1)
            .map(|(_, next)| next.p_offset as usize)
            .unwrap_or(buf.len());

        let cave_foff = (rx_ph.p_offset as usize + rx_ph.p_filesz as usize + 3) & !3;
        let aligned_end = (cave_foff + cave_len + 3) & !3;
        if aligned_end > next_foff {
            bail!("Insufficient zero padding after executable PT_LOAD");
        }

        let new_filesz = (aligned_end as u64) - rx_ph.p_offset;
        let new_memsz = rx_ph.p_memsz.max(new_filesz);
        buf[ph_off + 32..ph_off + 40].copy_from_slice(&new_filesz.to_le_bytes());
        buf[ph_off + 40..ph_off + 48].copy_from_slice(&new_memsz.to_le_bytes());

        Ok(Self {
            cur_va: rx_ph.p_vaddr + (cave_foff as u64 - rx_ph.p_offset),
            cur_foff: cave_foff,
        })
    }

    fn emit_stub(&mut self, buf: &mut [u8], build: impl FnOnce(&mut Arm64Emitter)) -> Result<u64> {
        let stub_va = self.cur_va;
        let code = emit_arm64(stub_va, build)?;
        buf[self.cur_foff..self.cur_foff + code.len()].copy_from_slice(&code);
        self.cur_va += code.len() as u64;
        self.cur_foff += code.len();
        Ok(stub_va)
    }

    fn write_tag(&mut self, buf: &mut [u8], tag: &[u8]) {
        buf[self.cur_foff..self.cur_foff + tag.len()].copy_from_slice(tag);
        self.cur_va += tag.len() as u64;
        self.cur_foff += tag.len();
    }

    fn patch_branch(buf: &mut [u8], site_foff: usize, site_va: u64, dst_va: u64) -> Result<()> {
        let branch = emit_arm64(site_va, |asm| {
            asm.b(dst_va);
        })?;
        buf[site_foff..site_foff + 4].copy_from_slice(&branch);
        Ok(())
    }
}

fn parse_strtab<'a>(bytes: &'a [u8], sec: &SectionHeader) -> Strtab<'a> {
    Strtab::parse(bytes, sec.sh_offset as usize, sec.sh_size as usize, 0x0).unwrap_or_default()
}

fn vaddr_to_file_offset(loads: &[(u64, usize, usize)], vaddr: u64) -> Option<usize> {
    loads.iter().find_map(|&(seg_va, seg_off, seg_filesz)| {
        let seg_end = seg_va.saturating_add(seg_filesz as u64);
        (vaddr >= seg_va && vaddr < seg_end).then(|| seg_off + (vaddr - seg_va) as usize)
    })
}

fn collect_symtab_entries(
    bytes: &[u8],
    shdrs: &[SectionHeader],
    sec: &SectionHeader,
    ctx: Ctx,
    loads: &[(u64, usize, usize)],
    out: &mut BTreeMap<String, ElfSymInfo>,
) {
    let Some(str_sec) = shdrs.get(sec.sh_link as usize) else {
        return;
    };
    let strtab = parse_strtab(bytes, str_sec);
    let count = (sec.sh_size / sec.sh_entsize) as usize;
    let Ok(symtab) = Symtab::parse(bytes, sec.sh_offset as usize, count, ctx) else {
        return;
    };

    for sym in symtab.iter() {
        if sym.st_shndx as u32 == SHN_UNDEF || sym.st_value == 0 {
            continue;
        }
        let name = strtab.get_at(sym.st_name).unwrap_or("");
        if name.is_empty() {
            continue;
        }
        if let Some(file_off) = vaddr_to_file_offset(loads, sym.st_value) {
            out.insert(
                name.to_string(),
                ElfSymInfo {
                    vaddr: sym.st_value,
                    size: sym.st_size as usize,
                    file_off,
                },
            );
        }
    }
}

fn collect_plt_entries(
    bytes: &[u8],
    shdrs: &[SectionHeader],
    plt: &SectionHeader,
    rela: &SectionHeader,
    ctx: Ctx,
    out: &mut BTreeMap<String, ElfSymInfo>,
) {
    if rela.sh_entsize < 24 {
        return;
    }
    let Some(dynsym_sec) = shdrs.get(rela.sh_link as usize) else {
        return;
    };
    if dynsym_sec.sh_entsize < 24 {
        return;
    }
    let Some(dynstr_sec) = shdrs.get(dynsym_sec.sh_link as usize) else {
        return;
    };
    let Ok(dynsym) = Symtab::parse(
        bytes,
        dynsym_sec.sh_offset as usize,
        (dynsym_sec.sh_size / dynsym_sec.sh_entsize) as usize,
        ctx,
    ) else {
        return;
    };
    let Ok(relocs) = RelocSection::parse(
        bytes,
        rela.sh_offset as usize,
        rela.sh_size as usize,
        true,
        ctx,
    ) else {
        return;
    };

    let dynstr = parse_strtab(bytes, dynstr_sec);
    let plt_va_base = plt.sh_addr + 0x20;
    let plt_foff_base = plt.sh_offset as usize + 0x20;

    for (rel_idx, reloc) in relocs.iter().enumerate() {
        let Some(sym) = dynsym.get(reloc.r_sym) else {
            continue;
        };
        let name = dynstr.get_at(sym.st_name).unwrap_or("");
        if !name.is_empty() && !out.contains_key(name) {
            let slot_off = rel_idx * 0x10;
            out.insert(
                name.to_string(),
                ElfSymInfo {
                    vaddr: plt_va_base + slot_off as u64,
                    size: 16,
                    file_off: plt_foff_base + slot_off,
                },
            );
        }
    }
}

fn scan_elf_symbols(
    bytes: &[u8],
    loads: &[(u64, usize, usize)],
    out: &mut BTreeMap<String, ElfSymInfo>,
    allow_debugdata: bool,
) {
    // Low-level section parsing allows .gnu_debugdata mini-ELFs (whose PROGBITS are stripped to NOBITS)
    // to contribute .symtab entries resolved against the parent ELF's PT_LOAD map.
    let Ok(header) = Elf::parse_header(bytes) else {
        return;
    };
    if header.e_ident[4] != ELFCLASS64 || header.e_ident[5] != ELFDATA2LSB {
        return;
    }
    let ctx = Ctx::new(Container::Big, Endian::Little);
    let Ok(shdrs) = SectionHeader::parse(bytes, header.e_shoff as usize, header.e_shnum as usize, ctx)
    else {
        return;
    };
    let shstrtab = shdrs
        .get(header.e_shstrndx as usize)
        .map(|sec| parse_strtab(bytes, sec))
        .unwrap_or_default();

    let mut plt_sec: Option<&SectionHeader> = None;
    let mut rela_plt_sec: Option<&SectionHeader> = None;

    for sec in &shdrs {
        let sec_name = shstrtab.get_at(sec.sh_name).unwrap_or("");
        if allow_debugdata && sec_name == ".gnu_debugdata" {
            let start = sec.sh_offset as usize;
            if let Some(compressed) = start
                .checked_add(sec.sh_size as usize)
                .and_then(|end| bytes.get(start..end))
            {
                let mut reader = XzReader::new(compressed, false);
                let mut decompressed = Vec::new();
                if reader.read_to_end(&mut decompressed).is_ok() {
                    scan_elf_symbols(&decompressed, loads, out, false);
                }
            }
        } else if sec_name == ".plt" && sec.sh_type != SHT_NOBITS {
            plt_sec = Some(sec);
        } else if sec_name == ".rela.plt" && sec.sh_type == SHT_RELA {
            rela_plt_sec = Some(sec);
        } else if matches!(sec.sh_type, SHT_SYMTAB | SHT_DYNSYM) && sec.sh_entsize >= 24 {
            collect_symtab_entries(bytes, &shdrs, sec, ctx, loads, out);
        }
    }

    if let (Some(plt), Some(rela)) = (plt_sec, rela_plt_sec) {
        collect_plt_entries(bytes, &shdrs, plt, rela, ctx, out);
    }
}

fn parse_elf64_symbols(orig: &[u8]) -> BTreeMap<String, ElfSymInfo> {
    let mut out = BTreeMap::new();
    let Ok(elf) = Elf::parse(orig) else {
        return out;
    };
    if !elf.is_64 || !elf.little_endian {
        return out;
    }
    let loads: Vec<_> = elf
        .program_headers
        .iter()
        .filter(|ph| ph.p_type == PT_LOAD)
        .map(|ph| (ph.p_vaddr, ph.p_offset as usize, ph.p_filesz as usize))
        .collect();
    scan_elf_symbols(orig, &loads, &mut out, true);
    out
}

fn find_elf64_symbol(syms: &BTreeMap<String, ElfSymInfo>, needles: &[&str]) -> Option<ElfSymInfo> {
    syms.iter()
        .filter(|(name, info)| {
            info.size >= 16
                && !name.starts_with("_ZNSt")
                && !name.starts_with("_ZNKSt")
                && !name.starts_with("_ZZ")
                && !name.starts_with("_ZT")
                && needles.iter().all(|needle| name.contains(needle))
        })
        .map(|(_, &info)| info)
        .max_by_key(|info| info.size)
}

fn require_elf64_symbol(
    syms: &BTreeMap<String, ElfSymInfo>,
    lib_label: &str,
    needles: &[&str],
) -> Result<ElfSymInfo> {
    find_elf64_symbol(syms, needles)
        .with_context(|| format!("Symbol matching {needles:?} not found in {lib_label}"))
}

#[doc(hidden)]
pub fn decode_arm64_imm19_target(insn_va: u64, word: u32) -> u64 {
    let raw = ((word >> 5) & 0x7_FFFF) as i64;
    let signed = if (raw & (1 << 18)) != 0 {
        raw - (1 << 19)
    } else {
        raw
    };
    (insn_va as i64 + signed * 4) as u64
}

#[doc(hidden)]
pub fn decode_arm64_imm26_target(insn_va: u64, word: u32) -> u64 {
    let raw = (word & 0x03FF_FFFF) as i64;
    let signed = if (raw & (1 << 25)) != 0 {
        raw - (1 << 26)
    } else {
        raw
    };
    (insn_va as i64 + signed * 4) as u64
}

fn find_subslice(haystack: &[u8], needle: &[u8], start: usize, end: usize) -> Option<usize> {
    let clamped_end = end.min(haystack.len());
    if start >= clamped_end || needle.is_empty() {
        return None;
    }
    haystack[start..clamped_end]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|rel| start + rel)
}

fn require_subslice(
    buf: &[u8],
    pattern: &[u8],
    start: usize,
    end: usize,
    desc: &str,
) -> Result<usize> {
    find_subslice(buf, pattern, start, end)
        .with_context(|| format!("Expected instruction pattern not found for {desc}"))
}

fn apply_tagged_patch(
    orig: &[u8],
    tag: &[u8; 8],
    cave_len: usize,
    apply: impl FnOnce(&mut [u8], &BTreeMap<String, ElfSymInfo>, &mut CodeCave) -> Result<()>,
) -> Result<Vec<u8>> {
    if find_subslice(orig, tag, 0, orig.len()).is_some() {
        return Ok(orig.to_vec());
    }
    let syms = parse_elf64_symbols(orig);
    let mut buf = orig.to_vec();
    let mut cave = CodeCave::alloc(&mut buf, cave_len)?;
    apply(&mut buf, &syms, &mut cave)?;
    cave.write_tag(&mut buf, tag);
    Ok(buf)
}

/// Emits the tail that strips `USB_DEVICE` (`0x4000`) from a `DeviceVector` holding >= 2 devices,
/// executes `orig_word`, and jumps to `resume_va`.
fn emit_strip_usb_device_tail(
    asm: &mut Arm64Emitter,
    vec_setup_word: u32,
    rm_device_va: u64,
    orig_word: u32,
    resume_va: u64,
    done: Label,
) {
    let dev_loop = asm.label();
    let dev_next = asm.label();
    let found_usb = asm.label();
    asm.raw(vec_setup_word)
        .ldr_x(8, 0, 0x10)
        .cmp_x_imm(8, 2)
        .b_lo(done)
        .ldr_x(9, 0, 8)
        .bind(dev_loop)
        .ldr_x_post(10, 9, 8)
        .cbz_x(10, dev_next)
        .ldr_w(11, 10, 0x148)
        .cmp_w_imm_lsl12(11, 4)
        .b_eq(found_usb)
        .bind(dev_next)
        .subs_x_imm(8, 8, 1)
        .b_ne(dev_loop)
        .b(done)
        .bind(found_usb)
        .str_x_pre(10, SP, -16)
        .add_x_imm(1, SP, 0)
        .bl(rm_device_va)
        .add_x_imm(SP, SP, 16)
        .bind(done)
        .raw(orig_word)
        .b(resume_va);
}

#[doc(hidden)]
pub fn find_get_devices_for_attributes_symbol(
    syms: &BTreeMap<String, ElfSymInfo>,
) -> Result<ElfSymInfo> {
    find_elf64_symbol(
        syms,
        &["AudioPolicyManager", "getDevicesForAttributes", "DeviceVector"],
    )
    .context("Symbol matching getDevicesForAttributes not found in libaudiopolicymanagerdefault.so")
}

#[doc(hidden)]
pub fn find_get_output_for_attr_config_load(
    buf: &[u8],
    fn_start: usize,
    hook_foff: usize,
) -> Result<ConfigLoad> {
    const MOV_X_FROM_X7_MASK: u32 = 0xFFFF_FFE0;
    const MOV_X_FROM_X7_VAL: u32 = 0xAA07_03E0;

    let pro_end = (fn_start + 0x90).min(hook_foff);
    let mut scan = fn_start;
    while scan + 4 <= pro_end {
        let word = read_u32_le(buf, scan)?;
        if (word & MOV_X_FROM_X7_MASK) == MOV_X_FROM_X7_VAL {
            let reg_num = word & 0x1F;
            let mut spill_scan = scan + 4;
            while spill_scan + 4 <= hook_foff {
                let spill_word = read_u32_le(buf, spill_scan)?;
                if let Some(ldr_x8) = rewrite_str_sp_to_ldr_x8(spill_word, reg_num) {
                    return Ok(ConfigLoad::SpillLdr(ldr_x8));
                }
                spill_scan += 4;
            }
            return Ok(ConfigLoad::Reg(reg_num as u8));
        }
        if let Some(ldr_x8) = rewrite_str_sp_to_ldr_x8(word, 7) {
            return Ok(ConfigLoad::SpillLdr(ldr_x8));
        }
        scan += 4;
    }
    bail!("Failed locating audio_config_t* register save in getOutputForAttrInt")
}

pub fn patch_gsi_libwilhelm_so(orig: &[u8]) -> Result<Vec<u8>> {
    apply_tagged_patch(orig, b"HRZ_WLH1", 8, |buf, syms, _cave| {
        let pack = |masks: &[u32]| -> Vec<u8> {
            masks.iter().flat_map(|v| v.to_le_bytes()).collect()
        };
        let old_tbl = pack(&[1, 3, 7, AUDIO_CHANNEL_OUT_QUAD_DEFAULT, 0x37, 0x3F, 0x13F, 0x63F]);
        let new_tbl = pack(&[
            1,
            3,
            7,
            AUDIO_CHANNEL_OUT_STEREO_HAPTIC_AB,
            0x37,
            0x3F,
            0x13F,
            0x63F,
        ]);
        let idx_tbl = require_subslice(buf, &old_tbl, 0, buf.len(), "libwilhelm default channel mask table")?;
        buf[idx_tbl..idx_tbl + old_tbl.len()].copy_from_slice(&new_tbl);

        let cnt_fn = require_elf64_symbol(syms, "libwilhelm.so", &["android_audioPlayer_checkSourceSink"])?;
        let old_cnt = emit_arm64_bytes(|asm| {
            asm.mov_w_imm(8, 0xFF).mov_w_imm(9, 0x3_FFFF).cmp_w_imm(3, 0);
        });
        let idx_cnt = require_subslice(
            buf,
            &old_cnt,
            cnt_fn.file_off,
            cnt_fn.end(),
            "android_audioPlayer_checkSourceSink mask limit",
        )?;
        buf[idx_cnt + 4..idx_cnt + 8].copy_from_slice(&emit_arm64_bytes(|asm| {
            asm.mov_w_imm(9, 0x3003_FFFF);
        }));

        let fmt_fn = require_elf64_symbol(syms, "libwilhelm.so", &["checkDataFormat"])?;
        let new_fmt = emit_arm64_bytes(|asm| {
            asm.mov_w_imm(10, 0x3003_FFFF);
        });
        if find_subslice(buf, &new_fmt, fmt_fn.file_off, fmt_fn.end()).is_none() {
            let old_fmt = emit_arm64_bytes(|asm| {
                asm.mov_w_imm(9, 0xFF)
                    .mov_w_imm(10, 0x3_FFFF)
                    .ldr_w(4, 2, 4)
                    .cmp_w_imm(5, 0);
            });
            let idx_fmt = require_subslice(
                buf,
                &old_fmt,
                fmt_fn.file_off,
                fmt_fn.end(),
                "checkDataFormat mask limit",
            )?;
            buf[idx_fmt + 4..idx_fmt + 8].copy_from_slice(&new_fmt);
        }

        let map_fn = require_elf64_symbol(syms, "libwilhelm.so", &["sles_to_audio_output_channel_mask"])?;
        let old_mask = emit_arm64_bytes(|asm| {
            asm.mov_w_imm(9, !0x3_FFFF);
        });
        let idx_mask = require_subslice(
            buf,
            &old_mask,
            map_fn.file_off,
            map_fn.end(),
            "sles_to_audio_output_channel_mask valid bits",
        )?;
        buf[idx_mask..idx_mask + 4].copy_from_slice(&emit_arm64_bytes(|asm| {
            asm.mov_w_imm(9, !0x3003_FFFF);
        }));

        let old_strip = emit_arm64_bytes(|asm| {
            asm.mov_w(9, WZR).and_w_imm(10, 4, 0x3_FFFF);
        });
        let idx_strip = require_subslice(
            buf,
            &old_strip,
            map_fn.file_off,
            map_fn.end(),
            "sles_to_audio_output_channel_mask haptic bits",
        )?;
        let new_strip = emit_arm64_bytes(|asm| {
            asm.and_w_imm(9, 4, 0x3000_0000).mov_w(10, 4);
        });
        buf[idx_strip..idx_strip + new_strip.len()].copy_from_slice(&new_strip);

        let rz_fn = require_elf64_symbol(syms, "libwilhelm.so", &["android_audioPlayer_realize"])?;
        let idx_rz = require_subslice(
            buf,
            &emit_arm64_bytes(|asm| {
                asm.lsr_w(8, 0, 30);
            }),
            rz_fn.file_off,
            rz_fn.end(),
            "android_audioPlayer_realize representation shift",
        )?;
        buf[idx_rz..idx_rz + 4].copy_from_slice(&emit_arm64_bytes(|asm| {
            asm.lsr_w(8, 0, 28);
        }));

        Ok(())
    })
}

fn patch_volume_get_device_for_volume(
    buf: &mut [u8],
    syms: &BTreeMap<String, ElfSymInfo>,
    lib_label: &str,
    cave: &mut CodeCave,
) -> Result<()> {
    let fn_info = require_elf64_symbol(syms, lib_label, &["Volume", "getDeviceForVolume"])?;
    let idx_vd = require_subslice(
        buf,
        &emit_arm64_bytes(|asm| {
            asm.mov_x(19, 0).cmp_x_imm(8, 1);
        }),
        fn_info.file_off,
        fn_info.end(),
        &format!("{lib_label} Volume::getDeviceForVolume single-device check"),
    )?;
    let bne_foff = idx_vd + 8;
    if bne_foff + 16 > fn_info.end() {
        bail!("Truncated prologue in {lib_label} getDeviceForVolume");
    }
    let bne_word = read_u32_le(buf, bne_foff)?;
    let b_ret_word = read_u32_le(buf, bne_foff + 12)?;
    if !is_b_ne(bne_word) || !is_b(b_ret_word) {
        bail!("Unexpected branch layout in {lib_label} getDeviceForVolume");
    }
    let bne_va = fn_info.va_at(bne_foff);
    let multi_va = decode_arm64_imm19_target(bne_va, bne_word);
    let single_ret_va = decode_arm64_imm26_target(bne_va + 12, b_ret_word);

    let stub_va = cave.emit_stub(buf, |asm| {
        asm.b_eq(bne_va + 4)
            .cmp_x_imm(8, 2)
            .b_ne(multi_va)
            .ldp_x(9, 10, 19, 0)
            .ldr_x(11, 9, 8)
            .cmp_x(9, 10)
            .csel_x(10, 11, 10, Cond::Eq)
            .ldr_w(9, 9, 0x1C)
            .ldr_w(10, 10, 0x1C)
            .cmp_w_imm_lsl12(9, 4)
            .csel_w(0, 10, 9, Cond::Eq)
            .b_eq(single_ret_va)
            .cmp_w_imm_lsl12(10, 4)
            .b_eq(single_ret_va)
            .b(multi_va);
    })?;
    CodeCave::patch_branch(buf, bne_foff, bne_va, stub_va)
}

pub fn patch_gsi_libaudiopolicycomponents_so(orig: &[u8]) -> Result<Vec<u8>> {
    const LIB: &str = "libaudiopolicycomponents.so";
    apply_tagged_patch(orig, b"HRZ_APC1", 0x40, |buf, syms, cave| {
        let devid_fn = require_elf64_symbol(syms, LIB, &["DeviceVector", "getDeviceFromId"])?;
        let idx_dev = require_subslice(
            buf,
            &emit_arm64_bytes(|asm| {
                asm.ldr_x(9, 14, 0x90);
            }),
            devid_fn.file_off,
            devid_fn.end(),
            "libaudiopolicycomponents.so DeviceVector::getDeviceFromId loop",
        )?;
        let site_va = devid_fn.va_at(idx_dev);
        let found_va = decode_arm64_imm19_target(site_va + 0x28, read_u32_le(buf, idx_dev + 0x28)?);
        let devid_patch = emit_arm64(site_va, |asm| {
            asm.ldr_w(9, 14, 0xA4)
                .cmp_w(9, 1)
                .b_eq(found_va)
                .cmp_w_imm(1, 5)
                .b_ne(site_va + 0x2C)
                .ldr_w(9, 14, 0x148)
                .cmp_w_imm_lsl12(9, 4)
                .b_eq(found_va)
                .nop()
                .nop()
                .nop();
        })?;
        buf[idx_dev..idx_dev + devid_patch.len()].copy_from_slice(&devid_patch);

        let fix_fn = require_elf64_symbol(syms, LIB, &["SwAudioOutputDescriptor", "isFixedVolume"])?;
        let idx_fix = require_subslice(
            buf,
            &emit_arm64_bytes(|asm| {
                asm.ldr_w(8, 8, 0x1C).cmp_w_imm_lsl12(8, 8);
            }),
            fix_fn.file_off,
            fix_fn.end(),
            "libaudiopolicycomponents.so SwAudioOutputDescriptor::isFixedVolume check",
        )?;
        let fix_va = fix_fn.va_at(idx_fix);
        let stub_va = cave.emit_stub(buf, |asm| {
            asm.ldr_w(8, 8, 0x1C)
                .cmp_w_imm_lsl12(8, 4)
                .b_ne(fix_va + 4)
                .mov_w_imm(0, 1)
                .ret();
        })?;
        CodeCave::patch_branch(buf, idx_fix, fix_va, stub_va)
    })
}

pub fn patch_gsi_libaudiopolicyenginedefault_so(orig: &[u8]) -> Result<Vec<u8>> {
    apply_tagged_patch(orig, b"HRZ_APE1", 0x48, |buf, syms, cave| {
        patch_volume_get_device_for_volume(buf, syms, "libaudiopolicyenginedefault.so", cave)
    })
}

fn patch_apm_connection_and_volume(
    buf: &mut [u8],
    syms: &BTreeMap<String, ElfSymInfo>,
    cave: &mut CodeCave,
) -> Result<()> {
    const LIB: &str = "libaudiopolicymanagerdefault.so";

    let conn_fn = require_elf64_symbol(syms, LIB, &["AudioPolicyManager", "setDeviceConnectionStateInt", "AudioPort"])?;
    let idx_conn = require_subslice(
        buf,
        &emit_arm64_bytes(|asm| {
            asm.mov_w_imm(8, 0x400_0000).cmp_w(1, 8);
        }),
        conn_fn.file_off,
        conn_fn.end(),
        "setDeviceConnectionStateInt USB_HEADSET check",
    )?;
    // Original sequence at idx_conn:
    //   +0: mov w8, #0x4000000    (AUDIO_DEVICE_OUT_USB_HEADSET)
    //   +4: cmp w1, w8
    //   +8: b.eq valid_va         (accept device -> 0x28bf4)
    //   +12: b fallthrough        (check other device types -> 0x28d50)
    //
    // Hook at idx_conn (leaving the preceding b.eq for 0x400000 untouched):
    // - If w1 != 0x04000000: jump to fallthrough (idx_conn + 12).
    // - If w1 == 0x04000000 and x3 (AudioPort.name) starts with "Wireless Control"
    //   (DualSense "Wireless Controller"): rewrite w1 = 0x4000
    //   (AUDIO_DEVICE_OUT_USB_DEVICE) and jump to valid_va.
    // - Otherwise (PS Link / Pulse Explore / USB-C headsets): keep w1 = 0x04000000
    //   and jump to valid_va!
    let beq_foff = idx_conn + 8;
    let beq_word = read_u32_le(buf, beq_foff)?;
    if (beq_word & 0xFF00_001F) != 0x5400_0000 {
        bail!("Expected b.eq after setDeviceConnectionStateInt USB_HEADSET cmp");
    }
    let patch_va = conn_fn.va_at(idx_conn);
    let valid_va = decode_arm64_imm19_target(conn_fn.va_at(beq_foff), beq_word);
    let fallthrough_va = patch_va + 12;
    let conn_stub = cave.emit_stub(buf, |asm| {
        let keep_usb_headset = asm.label();
        let emit_cmp_fourcc = |asm: &mut Arm64Emitter, off: u32, tag: &[u8; 4]| {
            let val = u32::from_le_bytes(*tag);
            asm.ldr_w(8, 3, off)
                .mov_w_imm(9, val & 0xFFFF)
                .movk_w(9, (val >> 16) as u16, 16)
                .cmp_w(8, 9)
                .b_ne(keep_usb_headset);
        };
        asm.mov_w_imm(8, 0x0400_0000)
            .cmp_w(1, 8)
            .b_ne(fallthrough_va)
            .cbz_x(3, keep_usb_headset);
        emit_cmp_fourcc(asm, 0, b"Wire");
        emit_cmp_fourcc(asm, 4, b"less");
        emit_cmp_fourcc(asm, 8, b" Con");
        emit_cmp_fourcc(asm, 12, b"trol");
        asm.mov_w_imm(1, 0x4000)
            .bind(keep_usb_headset)
            .b(valid_va);
    })?;
    CodeCave::patch_branch(buf, idx_conn, patch_va, conn_stub)?;
    let nops = emit_arm64_bytes(|asm| {
        asm.nop().nop();
    });
    buf[idx_conn + 4..idx_conn + 12].copy_from_slice(&nops);

    let eng_fn = require_elf64_symbol(syms, LIB, &["AudioPolicyManager", "setEngineDeviceConnectionState"])?;
    let idx_ldr = require_subslice(
        buf,
        &emit_arm64_bytes(|asm| {
            asm.ldr_w(8, 23, 0x148).cmp_w_imm_lsl12(8, 8);
        }),
        eng_fn.file_off,
        eng_fn.end(),
        "setEngineDeviceConnectionState device type load",
    )?;
    let idx_epi = require_subslice(
        buf,
        &emit_arm64_bytes(|asm| {
            asm.ldr_x(9, SP, 8).cmp_x(8, 9);
        }),
        eng_fn.file_off + 4,
        eng_fn.end(),
        "setEngineDeviceConnectionState epilogue",
    )? - 4;
    let ldr_va = eng_fn.va_at(idx_ldr);
    let epi_va = eng_fn.va_at(idx_epi);
    let eng_stub = cave.emit_stub(buf, |asm| {
        asm.ldr_w(8, 23, 0x148)
            .cmp_w_imm_lsl12(8, 4)
            .b_eq(epi_va)
            .b(ldr_va + 4);
    })?;
    CodeCave::patch_branch(buf, idx_ldr, ldr_va, eng_stub)?;

    let vol_fn = require_elf64_symbol(syms, LIB, &["AudioPolicyManager", "setVolumeIndexForAttributes"])?;
    let mov_pat = emit_arm64_bytes(|asm| {
        asm.mov_w(3, 19);
    });
    let mut pos = vol_fn.file_off;
    let mut patched_vol = false;
    while let Some(idx_mov) = find_subslice(buf, &mov_pat, pos, vol_fn.end()) {
        if idx_mov + 16 > vol_fn.end() {
            break;
        }
        let bl_word = read_u32_le(buf, idx_mov + 4)?;
        let cbz_word = read_u32_le(buf, idx_mov + 12)?;
        if !is_bl(bl_word) || !is_cbz_w0(cbz_word) {
            pos = idx_mov + 4;
            continue;
        }
        let cbz_foff = idx_mov + 12;
        let cbz_va = vol_fn.va_at(cbz_foff);
        let apply_va = decode_arm64_imm19_target(cbz_va, cbz_word);
        let scan_end = (cbz_foff + 0x50).min(vol_fn.end());
        let mut exit_va = None;
        for scan in ((cbz_foff + 4)..=scan_end.saturating_sub(4)).step_by(4) {
            let word = read_u32_le(buf, scan)?;
            if is_b(word) {
                exit_va = Some(decode_arm64_imm26_target(vol_fn.va_at(scan), word));
                break;
            }
        }
        if let Some(exit_va) = exit_va {
            let vol_stub = cave.emit_stub(buf, |asm| {
                asm.cbnz_w(0, cbz_va + 4)
                    .cmp_w_imm_lsl12(19, 4)
                    .b_ne(apply_va)
                    .mov_w(21, WZR)
                    .b(exit_va);
            })?;
            CodeCave::patch_branch(buf, cbz_foff, cbz_va, vol_stub)?;
            patched_vol = true;
        }
        break;
    }
    if !patched_vol {
        bail!("Failed locating volume callsite in setVolumeIndexForAttributes");
    }
    Ok(())
}

fn patch_apm_output_opening(
    buf: &mut [u8],
    syms: &BTreeMap<String, ElfSymInfo>,
    cave: &mut CodeCave,
) -> Result<()> {
    let open_fn = require_elf64_symbol(
        syms,
        "libaudiopolicymanagerdefault.so",
        &["AudioPolicyManager", "openOutputWithProfileAndDevice"],
    )?;
    const PICK_SP_OFF: u32 = 0x50;
    let idx_pick = require_subslice(
        buf,
        &emit_arm64_bytes(|asm| {
            asm.ldr_d(0, SP, PICK_SP_OFF).ldr_w(8, SP, PICK_SP_OFF + 8);
        }),
        open_fn.file_off,
        open_fn.end(),
        "openOutputWithProfileAndDevice channel_mask load",
    )?;
    let pick_va = open_fn.va_at(idx_pick);
    let pick_stub = cave.emit_stub(buf, |asm| {
        let skip = asm.label();
        asm.cmp_w_imm_lsl12(24, 4)
            .b_ne(skip)
            .mov_w_imm(8, 3)
            .movk_w(8, 0x3000, 16)
            .str_w(8, SP, PICK_SP_OFF + 4)
            .bind(skip)
            .ldr_d(0, SP, PICK_SP_OFF)
            .b(pick_va + 4);
    })?;
    CodeCave::patch_branch(buf, idx_pick, pick_va, pick_stub)?;

    let idx_dup = require_subslice(
        buf,
        &emit_arm64_bytes(|asm| {
            asm.add_x_imm(2, SP, 0xC0)
                .add_x_imm(3, SP, 0x44)
                .mov_x(0, 22)
                .mov_x(1, 23);
        }),
        open_fn.file_off,
        open_fn.end(),
        "openOutputWithProfileAndDevice openDuplicating setup",
    )?;
    let w_set_x2 = read_u32_le(buf, idx_dup)?;
    let w_add_x3 = read_u32_le(buf, idx_dup + 4)?;
    let w_mov_x0 = read_u32_le(buf, idx_dup + 8)?;
    let dup_va = open_fn.va_at(idx_dup);
    let dup_stub = cave.emit_stub(buf, |asm| {
        let scan_loop = asm.label();
        let scan_next = asm.label();
        let after_scan = asm.label();
        let do_call = asm.label();
        asm.raw(w_set_x2)
            .ldr_x(10, 2, 0)
            .ldr_x(8, 23, 0x20)
            .ldr_x(9, 23, 0x28)
            .cbz_x(9, after_scan)
            .bind(scan_loop)
            .ldr_x(11, 8, 8)
            .cbz_x(11, scan_next)
            .cmp_x(11, 10)
            .b_eq(scan_next)
            .ldr_x(12, 11, 0x1C8)
            .cbnz_x(12, scan_next)
            .ldr_w(12, 11, 0x10)
            .tst_w_imm(12, 0x3000_0000)
            .b_eq(scan_next)
            .add_x_imm(23, 8, 8)
            .bind(scan_next)
            .add_x_imm(8, 8, 16)
            .subs_x_imm(9, 9, 1)
            .b_ne(scan_loop)
            .bind(after_scan)
            .mov_x(1, 23)
            .cbz_x(10, do_call)
            .ldr_w(11, 10, 0x10)
            .tst_w_imm(11, 0x3000_0000)
            .b_ne(do_call)
            .ldr_x(11, 23, 0)
            .cbz_x(11, do_call)
            .ldr_w(12, 11, 0x10)
            .tst_w_imm(12, 0x3000_0000)
            .b_eq(do_call)
            .mov_x(1, 2)
            .mov_x(2, 23)
            .bind(do_call)
            .raw(w_add_x3)
            .raw(w_mov_x0)
            .b(dup_va + 16);
    })?;
    CodeCave::patch_branch(buf, idx_dup, dup_va, dup_stub)
}

fn patch_apm_device_routing(
    buf: &mut [u8],
    syms: &BTreeMap<String, ElfSymInfo>,
    cave: &mut CodeCave,
) -> Result<()> {
    const LIB: &str = "libaudiopolicymanagerdefault.so";

    let attr_fn = require_elf64_symbol(syms, LIB, &["AudioPolicyManager", "getOutputForAttrInt"])?;
    let rm_fn = require_elf64_symbol(syms, LIB, &["DeviceVector", "remove", "DeviceDescriptor"])?;
    let mut hook_site = None;
    for scan in (attr_fn.file_off..=attr_fn.end().saturating_sub(24)).step_by(4) {
        let w0 = read_u32_le(buf, scan)?;
        let w1 = read_u32_le(buf, scan + 4)?;
        let w2 = read_u32_le(buf, scan + 8)?;
        let w3 = read_u32_le(buf, scan + 12)?;
        let w4 = read_u32_le(buf, scan + 16)?;
        let orig_w = read_u32_le(buf, scan + 20)?;
        if is_add_reg_sp_imm(w0, 0)
            && is_add_reg_sp_imm(w1, 1)
            && is_bl(w2)
            && w3 == (w1 & !0x1F)
            && is_bl(w4)
            && is_ldrb_uimm(orig_w)
        {
            hook_site = Some((scan + 20, w0, orig_w));
            break;
        }
    }
    let Some((hook_foff, vec_setup_insn, orig_w)) = hook_site else {
        bail!("Failed locating DeviceVector selection site in getOutputForAttrInt");
    };

    let cfg_load = find_get_output_for_attr_config_load(buf, attr_fn.file_off, hook_foff)?;
    let hook_va = attr_fn.va_at(hook_foff);
    let attr_stub = cave.emit_stub(buf, |asm| {
        let check_dev = asm.label();
        let done = asm.label();
        match cfg_load {
            ConfigLoad::SpillLdr(ldr_x8) => {
                asm.raw(ldr_x8).cbz_x(8, check_dev).ldrb_w(8, 8, 7);
            }
            ConfigLoad::Reg(reg_num) => {
                asm.cbz_x(reg_num, check_dev).ldrb_w(8, reg_num, 7);
            }
        }
        asm.tst_w_imm(8, 0x30).b_ne(done).bind(check_dev);
        emit_strip_usb_device_tail(asm, vec_setup_insn, rm_fn.vaddr, orig_w, hook_va + 4, done);
    })?;
    CodeCave::patch_branch(buf, hook_foff, hook_va, attr_stub)?;

    patch_volume_get_device_for_volume(buf, syms, LIB, cave)?;

    let gdfa_fn = find_get_devices_for_attributes_symbol(syms)?;
    let idx_submix = require_subslice(
        buf,
        &emit_arm64_bytes(|asm| {
            asm.mov_w_imm(8, 0x40_0000);
        }),
        gdfa_fn.file_off,
        gdfa_fn.end(),
        "getDevicesForAttributes forVolume REMOTE_SUBMIX literal",
    )?;
    let back_min = gdfa_fn.file_off.max(idx_submix.saturating_sub(0x40));
    let mut gdfa_hook_foff = None;
    let mut back_scan = idx_submix;
    while back_scan >= back_min + 4 {
        back_scan -= 4;
        if is_tbz_bit0(read_u32_le(buf, back_scan)?) {
            gdfa_hook_foff = Some(back_scan + 4);
            break;
        }
    }

    let mov_x0_x19 = u32::from_le_bytes(emit_arm64_bytes(|asm| {
        asm.mov_x(0, 19);
    })[..4].try_into()?);
    let fwd_limit = gdfa_fn.end().min(idx_submix + 0x40);
    let mut gdfa_sub_word = 0u32;
    for fwd_scan in ((idx_submix + 4)..=fwd_limit.saturating_sub(4)).step_by(4) {
        let word = read_u32_le(buf, fwd_scan)?;
        if word == mov_x0_x19 {
            gdfa_sub_word = word;
            break;
        }
    }
    let (Some(gdfa_hook_foff), true) = (gdfa_hook_foff, gdfa_sub_word != 0) else {
        bail!("Failed locating forVolume block in getDevicesForAttributes");
    };
    let gdfa_orig_word = read_u32_le(buf, gdfa_hook_foff)?;
    let gdfa_hook_va = gdfa_fn.va_at(gdfa_hook_foff);
    let gdfa_stub = cave.emit_stub(buf, |asm| {
        let done = asm.label();
        emit_strip_usb_device_tail(
            asm,
            gdfa_sub_word,
            rm_fn.vaddr,
            gdfa_orig_word,
            gdfa_hook_va + 4,
            done,
        );
    })?;
    CodeCave::patch_branch(buf, gdfa_hook_foff, gdfa_hook_va, gdfa_stub)
}

pub fn patch_gsi_libaudiopolicymanagerdefault_so(orig: &[u8]) -> Result<Vec<u8>> {
    apply_tagged_patch(orig, b"HRZ_APM3", 0x280, |buf, syms, cave| {
        patch_apm_connection_and_volume(buf, syms, cave)?;
        patch_apm_output_opening(buf, syms, cave)?;
        patch_apm_device_routing(buf, syms, cave)
    })
}

pub fn patch_gsi_audioserver(orig: &[u8]) -> Result<Vec<u8>> {
    const BIN: &str = "audioserver";
    apply_tagged_patch(orig, b"HRZ_AFL2", 0x48, |buf, syms, cave| {
        let ro_fn = require_elf64_symbol(syms, BIN, &["PlaybackThread", "readOutputParameters_l"])?;
        require_subslice(
            buf,
            &emit_arm64_bytes(|asm| {
                asm.ldr_w(9, 19, 0x270);
            }),
            ro_fn.file_off,
            ro_fn.end(),
            "PlaybackThread::readOutputParameters_l haptic mask extraction",
        )?;

        let tx_fn = require_elf64_symbol(syms, BIN, &["12AudioFlinger", "onTransactWrapper"])?;
        let idx_tx = require_subslice(
            buf,
            &emit_arm64_bytes(|asm| {
                asm.lsr_w(8, 0, 4).cmp_w_imm(8, 0x271);
            }),
            tx_fn.file_off,
            tx_fn.end(),
            "AudioFlinger::onTransactWrapper MUTE_MICROPHONE check",
        )?;
        let bhs_word = read_u32_le(buf, idx_tx + 8)?;
        let cmp_word = read_u32_le(buf, idx_tx + 12)?;
        let code_reg = ((cmp_word >> 5) & 0x1F) as u8;
        if !is_b_hs(bhs_word) || !is_cmp_w_imm(cmp_word) || code_reg >= 31 {
            bail!("Unexpected gate sequence in AudioFlinger::onTransactWrapper");
        }
        let bhs_foff = idx_tx + 8;
        let bhs_va = tx_fn.va_at(bhs_foff);
        let reject_va = decode_arm64_imm19_target(bhs_va, bhs_word);
        let tx_stub = cave.emit_stub(buf, |asm| {
            let allow = asm.label();
            let reject = asm.label();
            asm.b_lo(allow)
                .cmp_w_imm(code_reg, IAUDIOFLINGER_SET_MIC_MUTE_TX)
                .b_ne(reject)
                .bind(allow)
                .b(bhs_va + 4)
                .bind(reject)
                .b(reject_va);
        })?;
        CodeCave::patch_branch(buf, bhs_foff, bhs_va, tx_stub)?;

        let at_fn = require_elf64_symbol(syms, BIN, &["PlaybackThread", "addTrack_l"])?;
        let ext_vib_tail = emit_arm64_bytes(|asm| {
            asm.ldr_x(21, SP, 0x28).mov_x(22, 1).str_x(0, SP, 0x18);
        });
        let idx_tail = require_subslice(
            buf,
            &ext_vib_tail,
            at_fn.file_off + 8,
            at_fn.end(),
            "PlaybackThread::addTrack_l onExternalVibrationStart callsite",
        )?;
        let idx_ext = idx_tail - 8;
        if !is_bl(read_u32_le(buf, idx_ext + 4)?) {
            bail!("Unexpected instruction before onExternalVibrationStart tail");
        }
        let ext_bypass = emit_arm64_bytes(|asm| {
            // 0x3f800000 = 1.0f; place in high 32 bits of x0 so external vibration attenuation is bypassed.
            asm.mov_w_imm(22, 0x3F80_0000)
                .lsl_x(0, 22, 32)
                .ldr_x(21, SP, 0x28)
                .nop();
        });
        buf[idx_ext..idx_ext + ext_bypass.len()].copy_from_slice(&ext_bypass);

        let dup_fn = require_elf64_symbol(syms, BIN, &["DuplicatingThread", "addOutputTrack"])?;
        let idx_out = require_subslice(
            buf,
            &emit_arm64_bytes(|asm| {
                asm.add_x_imm_lsl12(9, 19, 0x44).ldr_w(4, 19, 0x270);
            }),
            dup_fn.file_off,
            dup_fn.end(),
            "DuplicatingThread::addOutputTrack channel mask load",
        )?;
        let dup_hook_foff = idx_out + 4;
        let dup_hook_va = dup_fn.va_at(dup_hook_foff);
        let dup_stub = cave.emit_stub(buf, |asm| {
            asm.ldr_w(4, 19, 0x270)
                .ldr_w(8, 19, 0x2440)
                .orr_w(4, 4, 8)
                .str_w(4, 19, 0x270)
                .b(dup_hook_va + 4);
        })?;
        CodeCave::patch_branch(buf, dup_hook_foff, dup_hook_va, dup_stub)
    })
}

pub fn patch_vendor_audio_usb_default_so(orig: &[u8]) -> Result<Vec<u8>> {
    let mut buf = orig.to_vec();
    let new_seq = emit_arm64_bytes(|asm| {
        let match_lbl = asm.label();
        asm.fmov_w_s(24, 0)
            .b_eq(match_lbl)
            .cmp_w_imm(8, 4)
            .b_eq(match_lbl)
            .space(12)
            .bind(match_lbl);
    });
    let new_pat = &new_seq[..16];
    if find_subslice(&buf, new_pat, 0, buf.len()).is_some() {
        return Ok(orig.to_vec());
    }
    let old_seq = emit_arm64_bytes(|asm| {
        let match_lbl = asm.label();
        let miss_lbl = asm.label();
        asm.fmov_w_s(24, 0)
            .b_eq(match_lbl)
            .cmp_w_imm(8, 1)
            .b_ne(miss_lbl)
            .space(12)
            .bind(match_lbl)
            .space(12)
            .bind(miss_lbl);
    });
    let old_pat = &old_seq[..16];
    let idx = require_subslice(
        &buf,
        old_pat,
        0,
        buf.len(),
        "audio.usb.default.so ALSA card index check",
    )?;
    buf[idx..idx + new_pat.len()].copy_from_slice(new_pat);
    Ok(buf)
}
