//! AArch64 ELF64 inspection, instruction decoding, and recovery /system/bin/init patching.

use object::LittleEndian as LE;
use object::elf;
use object::read::elf::{
    FileHeader as _, ProgramHeader as _, Rela as _, SectionHeader as _, SectionTable, Sym as _,
    SymbolTable,
};
use object::read::{ReadRef as _, SectionIndex, StringTable};
use qhen_sys::{read_u32_le, write_u32_le};

use crate::error::{PatchError, PatchResult};
use crate::recovery_unlock::RECOVERY_INIT_CPIO_PATH;

type ElfHeader = elf::FileHeader64<LE>;
type ElfShdr = elf::SectionHeader64<LE>;

/// Byte size of an ELF64 Rela relocation record.
pub const ELF64_RELA_SIZE: usize = size_of::<elf::Rela64<LE>>();

/// ELF program-header execute permission flag.
pub const PF_X: u32 = elf::PF_X.0;
/// ELF program-header write permission flag.
pub const PF_W: u32 = elf::PF_W.0;
/// ELF program-header read permission flag.
pub const PF_R: u32 = elf::PF_R.0;

/// ELF section type for relocation entries with explicit addends.
pub const SHT_RELA: u32 = elf::SHT_RELA.0;

const RO_PREFIX_CSTR: &[u8] = b"ro.\0";
const RO_ALREADY_SET_CSTR: &[u8] = b"Read-only property was already set\0";
const STARTS_WITH_SV_SYM: &str =
    "_ZN7android4base10StartsWithENSt3__117basic_string_viewIcNS1_11char_traitsIcEEEES5_";
// Bounded instruction windows around PropertySet's StartsWith(name, "ro.") guard.
const RO_GUARD_PRE_WINDOW_BYTES: usize = 32;
const RO_GUARD_BRANCH_WINDOW_BYTES: usize = 12;
const RO_GUARD_ERR_WINDOW_BYTES: usize = 32;

/// Byte width of a single AArch64 instruction word.
pub const AARCH64_INSN_BYTES: usize = 4;
/// Mask stripping the low 12-bit offset within a 4 KiB AArch64 ADRP page.
pub const AARCH64_PAGE_MASK: u64 = !0xfff;
/// AArch64 NOP encoding.
pub const AARCH64_NOP: u32 = 0xd503_201f;
/// AArch64 BTI c landing-pad encoding.
pub const AARCH64_BTI_C: u32 = 0xd503_245f;
/// AArch64 MOVZ w0, #0 encoding.
pub const AARCH64_MOV_W0_0: u32 = 0x5280_0000;
/// AArch64 RET (x30) encoding.
pub const AARCH64_RET: u32 = 0xd65f_03c0;
/// AArch64 BR x17 encoding used by standard PLT stubs.
pub const AARCH64_BR_X17: u32 = 0xd61f_0220;
/// Byte size of the standard AArch64 PLT0 header.
pub const AARCH64_PLT0_SIZE: usize = 32;
const SECURITY_SETENFORCE_SYM: &str = "security_setenforce";

// Little-endian u16 chunks emitted by Clang for "androidboot.force_normal_boot".
const FORCE_NORMAL_COMPANION: [u16; 4] = [0x6f6f, 0x2e74, 0x6f66, 0x6372];
const FORCE_NORMAL_TAIL_ORIG: [u16; 4] = [0x5f65, 0x6f6e, 0x6d72, 0x6c61];
const FORCE_NORMAL_TAIL_PATCHED_HW0: u16 = 0x5f58;
const MOVK_MAX_SEQUENCE_SPAN: usize = 64;
// Android 15 Clang hoists the "e_normal" movz/movk literal ahead of its "oot.forc"
// companion comparisons across both bootconfig and cmdline branches in FirstStageMain.
const COMPANION_MAX_BYTE_DIST: usize = 0x1000;
const MAX_FORCE_NORMAL_MATCHES: usize = 16;

/// Parsed ELF64 PT_LOAD program header entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LoadSegment {
    pub flags: u32,
    pub file_offset: u64,
    pub vaddr: u64,
    pub file_size: u64,
}

/// Virtual address and byte size of a defined ELF64 dynamic symbol.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfSymbol {
    pub vaddr: u64,
    pub size: u64,
}

/// Parsed ELF64 section header entry.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ElfSection {
    pub name_off: u32,
    pub sh_type: u32,
    pub sh_flags: u64,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_link: u32,
    pub sh_entsize: u64,
}

impl From<&ElfShdr> for ElfSection {
    fn from(shdr: &ElfShdr) -> Self {
        Self {
            name_off: shdr.sh_name(LE),
            sh_type: shdr.sh_type(LE).0,
            sh_flags: shdr.sh_flags(LE).0,
            sh_addr: shdr.sh_addr(LE),
            sh_offset: shdr.sh_offset(LE),
            sh_size: shdr.sh_size(LE),
            sh_link: shdr.sh_link(LE),
            sh_entsize: shdr.sh_entsize(LE),
        }
    }
}

/// Borrowed zero-copy view over a validated little-endian AArch64 ELF64 file and its sections.
pub struct Elf64View<'a> {
    bytes: &'a [u8],
    sections: SectionTable<'a, ElfHeader>,
    has_shstr: bool,
}

/// Converts an ELF (offset, size) pair into a validated half-open byte range within buf_len.
pub fn checked_range(
    buf_len: usize,
    offset: u64,
    size: u64,
    label: &str,
) -> PatchResult<(usize, usize)> {
    let start = usize::try_from(offset)
        .map_err(|_| PatchError::InvalidArg(format!("ELF64 {label} offset overflow")))?;
    let len = usize::try_from(size)
        .map_err(|_| PatchError::InvalidArg(format!("ELF64 {label} size overflow")))?;
    let end = start
        .checked_add(len)
        .ok_or_else(|| PatchError::InvalidArg(format!("ELF64 {label} end overflow")))?;
    if end > buf_len {
        return Err(PatchError::InvalidArg(format!(
            "ELF64 {label} exceeds file bounds"
        )));
    }
    Ok((start, end))
}

fn parse_aarch64_header<'a>(bytes: &'a [u8], label: &str) -> PatchResult<&'a ElfHeader> {
    // Read via ReadRef rather than FileHeader::parse so callers get specific class/endian/machine
    // diagnostics and minimal headers without EI_VERSION populated are still accepted.
    let header = bytes
        .read_at::<ElfHeader>(0)
        .ok()
        .filter(|hdr| hdr.e_ident.magic == elf::ELFMAG)
        .ok_or_else(|| PatchError::InvalidArg(format!("{label} is not a valid ELF64 file")))?;
    if !header.is_class_64() || !header.is_little_endian() {
        return Err(PatchError::InvalidArg(format!(
            "{label} must be little-endian ELF64 (class: {}, data: {})",
            header.e_ident.class.0, header.e_ident.data.0
        )));
    }
    let machine = header.e_machine(LE);
    if machine != elf::EM_AARCH64 {
        return Err(PatchError::InvalidArg(format!(
            "{label} has unexpected ELF machine {} (expected AArch64)",
            machine.0
        )));
    }
    Ok(header)
}

/// Verifies that bytes start with a little-endian ELF64 AArch64 ET_DYN header (shared object or
/// PIE executable).
pub fn validate_aarch64_et_dyn_elf(bytes: &[u8], label: &str) -> PatchResult<()> {
    let header = parse_aarch64_header(bytes, label)?;
    let elf_type = header.e_type(LE);
    if elf_type != elf::ET_DYN {
        return Err(PatchError::InvalidArg(format!(
            "{label} must be an ET_DYN ELF64 object (e_type: {})",
            elf_type.0
        )));
    }
    Ok(())
}

/// Parses all PT_LOAD entries from an ELF64 program header table without requiring section headers.
pub fn parse_load_segments(bytes: &[u8]) -> PatchResult<Vec<LoadSegment>> {
    let header = bytes
        .read_at::<ElfHeader>(0)
        .map_err(|_| PatchError::InvalidArg("ELF64 header is truncated".to_owned()))?;
    let phdrs = header
        .program_headers(LE, bytes)
        .map_err(|err| PatchError::InvalidArg(format!("ELF64 program header table: {err}")))?;
    if phdrs.is_empty() {
        return Err(PatchError::InvalidArg(
            "ELF64 missing program header table".to_owned(),
        ));
    }
    Ok(phdrs
        .iter()
        .filter(|phdr| phdr.p_type(LE) == elf::PT_LOAD)
        .map(|phdr| LoadSegment {
            flags: phdr.p_flags(LE).0,
            file_offset: phdr.p_offset(LE),
            vaddr: phdr.p_vaddr(LE),
            file_size: phdr.p_filesz(LE),
        })
        .collect())
}

/// Parses all executable (PF_X) PT_LOAD entries from an ELF64 program header table.
pub fn parse_exec_segments(elf: &[u8]) -> PatchResult<Vec<LoadSegment>> {
    Ok(parse_load_segments(elf)?
        .into_iter()
        .filter(|segment| (segment.flags & PF_X) != 0)
        .collect())
}

/// Maps a virtual address range into a half-open file-offset range inside the first PT_LOAD
/// segment satisfying (flags & flag_mask) == required_flags, returning None when unmapped or out
/// of file bounds.
pub fn try_map_vaddr_range(
    segments: &[LoadSegment],
    elf_len: usize,
    vaddr: u64,
    size: u64,
    flag_mask: u32,
    required_flags: u32,
) -> Option<(usize, usize)> {
    let range_end = vaddr.checked_add(size)?;
    for segment in segments {
        if (segment.flags & flag_mask) != required_flags {
            continue;
        }
        let seg_end = segment.vaddr.checked_add(segment.file_size)?;
        if vaddr < segment.vaddr || range_end > seg_end {
            continue;
        }
        let file_off = segment.file_offset.checked_add(vaddr - segment.vaddr)?;
        return checked_range(elf_len, file_off, size, "PT_LOAD").ok();
    }
    None
}

impl<'a> Elf64View<'a> {
    /// Validates the AArch64 ELF64 header and parses its section header table. An e_shstrndx of
    /// SHN_UNDEF (0) is accepted so callers inspecting sections by type (such as SHT_DYNSYM) work
    /// on objects without a .shstrtab section.
    pub fn parse(bytes: &'a [u8]) -> PatchResult<Self> {
        let header = parse_aarch64_header(bytes, "ELF64")?;
        let raw_sections = header
            .section_headers(LE, bytes)
            .map_err(|err| PatchError::InvalidArg(format!("ELF64 section header table: {err}")))?;
        if raw_sections.is_empty() {
            return Err(PatchError::InvalidArg(
                "ELF64 missing section header table".to_owned(),
            ));
        }

        let (strings, has_shstr) = if header.e_shstrndx(LE) == elf::SHN_UNDEF {
            (StringTable::default(), false)
        } else {
            let index = header
                .section_strings_index(LE, bytes)
                .map_err(|err| PatchError::InvalidArg(format!("ELF64 e_shstrndx: {err}")))?;
            let shstr_sec = raw_sections.get(index.0).ok_or_else(|| {
                PatchError::InvalidArg("ELF64 e_shstrndx out of range".to_owned())
            })?;
            let table = shstr_sec
                .strings(LE, bytes)
                .map_err(|err| PatchError::InvalidArg(format!("ELF64 .shstrtab: {err}")))?
                .ok_or_else(|| {
                    PatchError::InvalidArg(
                        "ELF64 e_shstrndx does not reference SHT_STRTAB".to_owned(),
                    )
                })?;
            (table, true)
        };

        Ok(Self {
            bytes,
            sections: SectionTable::new(raw_sections, strings),
            has_shstr,
        })
    }

    fn has_section_name(&self, sec: &ElfShdr, name: &str) -> bool {
        self.has_shstr && self.sections.section_name(LE, sec) == Ok(name.as_bytes())
    }

    fn section_bounds(&self, sec: &ElfShdr, label: &str) -> PatchResult<(u64, usize, usize)> {
        let (start, end) =
            checked_range(self.bytes.len(), sec.sh_offset(LE), sec.sh_size(LE), label)?;
        Ok((sec.sh_addr(LE), start, end - start))
    }

    /// Finds the first section matching sec_name regardless of section type or flags.
    pub fn section_by_name(&self, sec_name: &str, label: &str) -> PatchResult<ElfSection> {
        if !self.has_shstr {
            return Err(PatchError::InvalidArg(format!(
                "{label} ELF has no .shstrtab section"
            )));
        }
        self.sections
            .section_by_name(LE, sec_name.as_bytes())
            .map(|(_, sec)| ElfSection::from(sec))
            .ok_or_else(|| PatchError::NotFound(format!("{label} ELF missing {sec_name} section")))
    }

    fn find_progbits_bounds(
        &self,
        sec_name: &str,
        flag_mask: elf::SectionFlags,
        required_flags: elf::SectionFlags,
        label: &str,
        missing_desc: &str,
    ) -> PatchResult<(u64, usize, usize)> {
        let sec = self
            .sections
            .iter()
            .find(|sec| {
                sec.sh_type(LE) == elf::SHT_PROGBITS
                    && (sec.sh_flags(LE) & flag_mask) == required_flags
                    && self.has_section_name(sec, sec_name)
            })
            .ok_or_else(|| {
                PatchError::NotFound(format!("{label} ELF missing {missing_desc} section"))
            })?;
        self.section_bounds(sec, label)
    }

    /// Finds an executable SHT_PROGBITS section by name and returns (sh_addr, file_offset, len).
    pub fn exec_section(&self, sec_name: &str, label: &str) -> PatchResult<(u64, usize, usize)> {
        self.find_progbits_bounds(
            sec_name,
            elf::SHF_EXECINSTR,
            elf::SHF_EXECINSTR,
            label,
            &format!("executable {sec_name}"),
        )
    }

    fn rodata_bounds(&self, label: &str) -> PatchResult<(u64, usize, usize)> {
        self.find_progbits_bounds(
            ".rodata",
            elf::SHF_WRITE | elf::SHF_EXECINSTR,
            elf::SectionFlags(0),
            label,
            ".rodata",
        )
    }

    /// Locates the unique live .plt stub virtual address dispatching to symbol's JUMP_SLOT.
    pub fn live_plt_stub_vaddr(&self, symbol: &str, label: &str) -> PatchResult<u64> {
        let sym_idx = self.dyn_symbol_index(symbol, label)?;
        let (_gots, _target_idx, target_got) = self.plt_jump_slots(sym_idx, symbol, label)?;
        let (plt_va, plt_off, plt_len) = self.exec_section(".plt", label)?;
        let live = scan_live_plt_stubs(self.bytes, plt_va, plt_off, plt_len);
        let matches: Vec<&LivePltStub> = live
            .iter()
            .filter(|stub| stub.got_vaddr == target_got)
            .collect();
        if matches.len() != 1 {
            return Err(PatchError::NotFound(format!(
                "{label} expected 1 .plt stub for {symbol} (found {})",
                matches.len()
            )));
        }
        Ok(plt_va + (matches[0].stub_off - plt_off) as u64)
    }

    fn dynsym_table(
        &self,
        index: SectionIndex,
        dynsym: &ElfShdr,
        label: &str,
    ) -> PatchResult<SymbolTable<'a, ElfHeader>> {
        let entsize = dynsym.sh_entsize(LE);
        if entsize != size_of::<elf::Sym64<LE>>() as u64 {
            return Err(PatchError::InvalidArg(format!(
                "{label} .dynsym has invalid sh_entsize ({entsize})"
            )));
        }
        let link = SectionIndex(dynsym.sh_link(LE) as usize);
        if self
            .sections
            .section(link)
            .is_ok_and(|sec| sec.sh_type(LE) == elf::SHT_STRTAB)
        {
            return SymbolTable::parse(LE, self.bytes, &self.sections, index, dynsym)
                .map_err(|err| PatchError::InvalidArg(format!("{label} .dynsym: {err}")));
        }
        Err(PatchError::NotFound(format!(
            "{label} .dynsym sh_link does not reference .dynstr"
        )))
    }

    fn dynsym_sections(&self) -> impl Iterator<Item = (SectionIndex, &'a ElfShdr)> + '_ {
        self.sections
            .enumerate()
            .filter(|(_, sec)| sec.sh_type(LE) == elf::SHT_DYNSYM)
    }

    /// Returns the index of symbol inside the first SHT_DYNSYM section (defined or undefined).
    pub fn dyn_symbol_index(&self, symbol: &str, label: &str) -> PatchResult<u32> {
        let (sec_idx, dynsym) = self
            .dynsym_sections()
            .next()
            .ok_or_else(|| PatchError::NotFound(format!("{label} ELF missing .dynsym section")))?;
        let table = self.dynsym_table(sec_idx, dynsym, label)?;
        let target = symbol.as_bytes();
        for (idx, sym) in table.enumerate() {
            if sym.name(LE, table.strings()) == Ok(target) {
                return u32::try_from(idx.0).map_err(|_| {
                    PatchError::InvalidArg(format!("{label} symbol index overflow for {symbol}"))
                });
            }
        }
        Err(PatchError::NotFound(format!(
            "{label} ELF missing dynamic symbol {symbol}"
        )))
    }

    /// Finds a defined STT_FUNC dynamic symbol across all SHT_DYNSYM sections.
    pub fn find_dynsym_func(&self, symbol: &str, label: &str) -> PatchResult<ElfSymbol> {
        let target = symbol.as_bytes();
        for (sec_idx, dynsym) in self.dynsym_sections() {
            let table = self.dynsym_table(sec_idx, dynsym, label)?;
            for sym in table.iter() {
                if sym.st_type() == elf::STT_FUNC
                    && !sym.is_undefined(LE)
                    && sym.name(LE, table.strings()) == Ok(target)
                {
                    return Ok(ElfSymbol {
                        vaddr: sym.st_value(LE),
                        size: sym.st_size(LE),
                    });
                }
            }
        }
        Err(PatchError::NotFound(format!(
            "{label} ELF missing dynamic function symbol {symbol}"
        )))
    }

    /// Finds the index of an undefined (imported) dynamic symbol, returning Ok(None) when absent.
    pub fn find_undef_dynsym_index(&self, symbol: &str, label: &str) -> PatchResult<Option<u32>> {
        let target = symbol.as_bytes();
        for (sec_idx, dynsym) in self.dynsym_sections() {
            let table = self.dynsym_table(sec_idx, dynsym, label)?;
            // Skip index 0 (STN_UNDEF).
            for (idx, sym) in table.enumerate().skip(1) {
                if sym.is_undefined(LE) && sym.name(LE, table.strings()) == Ok(target) {
                    let sym_idx = u32::try_from(idx.0).map_err(|_| {
                        PatchError::InvalidArg(format!(
                            "{label} symbol index overflow for {symbol}"
                        ))
                    })?;
                    return Ok(Some(sym_idx));
                }
            }
        }
        Ok(None)
    }

    /// Collects all R_AARCH64_JUMP_SLOT GOT virtual addresses in .rela.plt and returns
    /// (all_got_vaddrs, target_slot_index, target_got_vaddr) for the unique entry matching sym_idx.
    pub fn plt_jump_slots(
        &self,
        sym_idx: u32,
        symbol: &str,
        label: &str,
    ) -> PatchResult<(Vec<u64>, usize, u64)> {
        let rela_sec = self
            .sections
            .iter()
            .find(|sec| sec.sh_type(LE) == elf::SHT_RELA && self.has_section_name(sec, ".rela.plt"))
            .ok_or_else(|| PatchError::NotFound(format!("{label} ELF missing .rela.plt")))?;
        if rela_sec.sh_entsize(LE) != ELF64_RELA_SIZE as u64 {
            return Err(PatchError::InvalidArg(format!(
                "{label} ELF .rela.plt has invalid sh_entsize {}",
                rela_sec.sh_entsize(LE)
            )));
        }
        let (relas, _) = rela_sec
            .rela(LE, self.bytes)
            .map_err(|err| PatchError::InvalidArg(format!("{label} ELF .rela.plt: {err}")))?
            .ok_or_else(|| PatchError::NotFound(format!("{label} ELF missing .rela.plt")))?;

        let mut gots = Vec::new();
        let mut matched = Vec::new();
        for rela in relas {
            if rela.r_type(LE, false) != elf::R_AARCH64_JUMP_SLOT {
                continue;
            }
            let r_offset = rela.r_offset(LE);
            let js_idx = gots.len();
            gots.push(r_offset);
            if rela.r_sym(LE, false) == sym_idx {
                matched.push((js_idx, r_offset));
            }
        }
        if matched.len() != 1 {
            return Err(PatchError::NotFound(format!(
                "{label} expected 1 R_AARCH64_JUMP_SLOT for {symbol} (found {})",
                matched.len()
            )));
        }
        Ok((gots, matched[0].0, matched[0].1))
    }
}

/// Returns virtual addresses of every occurrence of needle inside elf[sec_off..sec_off + sec_len]
/// that begins at sec_off or immediately follows a NUL byte.
pub fn find_standalone_cstr_vaddrs(
    elf: &[u8],
    sec_va: u64,
    sec_off: usize,
    sec_len: usize,
    needle: &[u8],
) -> Vec<u64> {
    let sec_end = sec_off + sec_len;
    let mut hits = Vec::new();
    let mut pos = sec_off;
    while pos + needle.len() <= sec_end {
        let Some(rel) = elf[pos..sec_end]
            .windows(needle.len())
            .position(|window| window == needle)
        else {
            break;
        };
        let hit = pos + rel;
        if hit == sec_off || elf[hit - 1] == 0 {
            hits.push(sec_va + (hit - sec_off) as u64);
        }
        pos = hit + needle.len();
    }
    hits
}

/// Decodes an unshifted 64-bit AArch64 ADD (immediate, shift == 0) into
/// (dest_reg, src_reg, imm12).
pub fn decode_add_uimm12(insn: u32) -> Option<(usize, usize, u64)> {
    // Bit 22 selects LSL #12; reject shifted immediates for strict page-offset callers.
    if (insn & 0xffc0_0000) != 0x9100_0000 {
        return None;
    }
    decode_add_x_imm(insn)
}

/// Decodes a 64-bit AArch64 ADD (immediate) with optional LSL #12 shift into
/// (dest_reg, src_reg, offset).
pub fn decode_add_x_imm(insn: u32) -> Option<(usize, usize, u64)> {
    if (insn & 0xff80_0000) != 0x9100_0000 {
        return None;
    }
    let shift = ((insn >> 22) & 0x1) * 12;
    Some((
        (insn & 0x1f) as usize,
        ((insn >> 5) & 0x1f) as usize,
        u64::from((insn >> 10) & 0xfff) << shift,
    ))
}

fn decode_uncond_branch(insn: u32, pc: u64, opcode: u32) -> Option<u64> {
    if (insn & 0xfc00_0000) != opcode {
        return None;
    }
    let imm26 = u64::from(insn & 0x03ff_ffff);
    let delta = ((imm26 << 38) as i64) >> 36;
    Some(pc.wrapping_add(delta as u64))
}

/// Decodes an AArch64 BL instruction into its target virtual address.
pub fn decode_bl(insn: u32, pc: u64) -> Option<u64> {
    decode_uncond_branch(insn, pc, 0x9400_0000)
}

/// Decodes an unconditional AArch64 B instruction into its target virtual address.
pub fn decode_b(insn: u32, pc: u64) -> Option<u64> {
    decode_uncond_branch(insn, pc, 0x1400_0000)
}

/// Encodes an unconditional AArch64 B instruction from pc to target_va if in range and aligned.
pub fn encode_b(pc: u64, target_va: u64) -> Option<u32> {
    let delta = i128::from(target_va) - i128::from(pc);
    if delta % 4 != 0 {
        return None;
    }
    let words = delta / 4;
    let limit = 1_i128 << 25;
    if !(-limit..limit).contains(&words) {
        return None;
    }
    Some(0x1400_0000 | ((words as u32) & 0x03ff_ffff))
}

fn decode_skip_if_w0_zero(insn: u32, pc: u64) -> Option<u64> {
    // TBZ w0, #0, label
    if (insn & 0xfff8_001f) == 0x3600_0000 {
        let imm14 = u64::from((insn >> 5) & 0x3fff);
        let delta = ((imm14 << 50) as i64) >> 48;
        return Some(pc.wrapping_add(delta as u64));
    }
    // CBZ w0, label
    if (insn & 0xff00_001f) == 0x3400_0000 {
        let imm19 = u64::from((insn >> 5) & 0x7_ffff);
        let delta = ((imm19 << 45) as i64) >> 43;
        return Some(pc.wrapping_add(delta as u64));
    }
    None
}

fn window_find_ref_vaddr(
    elf: &[u8],
    text_va: u64,
    text_off: usize,
    start_rel: usize,
    end_rel: usize,
    targets: &[u64],
    max_dest_reg: usize,
    stop_on_branch: bool,
) -> Option<u64> {
    let mut pages = [None::<u64>; 32];
    for rel in (start_rel..end_rel).step_by(4) {
        let insn = read_u32_le(elf, text_off + rel);
        let pc = text_va + rel as u64;
        let is_branch = decode_b(insn, pc).is_some() || decode_bl(insn, pc).is_some();
        if is_branch {
            if stop_on_branch {
                break;
            }
            pages = [None; 32];
            continue;
        }
        if let Some((rd, page)) = decode_adrp(insn, pc) {
            pages[rd] = Some(page);
            continue;
        }
        if let Some((rd, rn, imm12)) = decode_add_uimm12(insn) {
            let resolved = pages[rn].map(|page| page.wrapping_add(imm12));
            pages[rd] = None;
            if rd <= max_dest_reg
                && let Some(addr) = resolved
                && targets.contains(&addr)
            {
                return Some(addr);
            }
        }
    }
    None
}

enum RoGuardHit {
    Patched,
    Live(usize, u32),
}

fn inspect_ro_guard_at_call(
    elf: &[u8],
    text_va: u64,
    text_off: usize,
    text_limit: usize,
    bl_rel: usize,
    ro_prefix_vaddrs: &[u64],
    ro_err_vaddrs: &[u64],
) -> Option<RoGuardHit> {
    let pre_start = bl_rel.saturating_sub(RO_GUARD_PRE_WINDOW_BYTES);
    // Prefix argument to StartsWith(string_view, string_view) is passed in x0..=x3.
    window_find_ref_vaddr(
        elf,
        text_va,
        text_off,
        pre_start,
        bl_rel,
        ro_prefix_vaddrs,
        3,
        false,
    )?;

    let branch_start = bl_rel + 4;
    let branch_end = (branch_start + RO_GUARD_BRANCH_WINDOW_BYTES).min(text_limit);
    for branch_rel in (branch_start..branch_end).step_by(4) {
        let branch_pc = text_va + branch_rel as u64;
        let insn = read_u32_le(elf, text_off + branch_rel);
        let (target_va, is_live) = if let Some(target) = decode_skip_if_w0_zero(insn, branch_pc) {
            (target, true)
        } else if let Some(target) = decode_b(insn, branch_pc) {
            (target, false)
        } else if decode_bl(insn, branch_pc).is_some() {
            return None;
        } else {
            continue;
        };
        if target_va <= branch_pc {
            return None;
        }
        let err_start = branch_rel + 4;
        let target_rel = usize::try_from(target_va - text_va).unwrap_or(text_limit);
        let err_end = (err_start + RO_GUARD_ERR_WINDOW_BYTES)
            .min(target_rel)
            .min(text_limit);
        if window_find_ref_vaddr(
            elf,
            text_va,
            text_off,
            err_start,
            err_end,
            ro_err_vaddrs,
            30,
            true,
        )
        .is_none()
        {
            return None;
        }
        if !is_live {
            return Some(RoGuardHit::Patched);
        }
        let branch_insn = encode_b(branch_pc, target_va)?;
        return Some(RoGuardHit::Live(text_off + branch_rel, branch_insn));
    }
    None
}

// Locate PropertySet's StartsWith(name, "ro.") branch guarding the read-only error path.
// Patching only this branch keeps the shared "ro." literal intact so IsLegalPropertyValue
// still allows read-only properties longer than PROP_VALUE_MAX (such as build fingerprints).
// Returns Some((file_off, branch_insn)) when still live, or None when already patched.
fn find_init_ro_guard(elf: &[u8]) -> PatchResult<Option<(usize, u32)>> {
    let view = Elf64View::parse(elf)?;
    let (ro_va, ro_off, ro_len) = view.rodata_bounds(RECOVERY_INIT_CPIO_PATH)?;
    let prefix_vaddrs = find_standalone_cstr_vaddrs(elf, ro_va, ro_off, ro_len, RO_PREFIX_CSTR);
    if prefix_vaddrs.is_empty() {
        return Err(PatchError::NotFound(format!(
            "failed locating standalone \"ro.\" literal in {RECOVERY_INIT_CPIO_PATH} .rodata"
        )));
    }
    let ro_err_vaddrs =
        find_standalone_cstr_vaddrs(elf, ro_va, ro_off, ro_len, RO_ALREADY_SET_CSTR);
    if ro_err_vaddrs.is_empty() {
        return Err(PatchError::NotFound(format!(
            "failed locating read-only property error string in {RECOVERY_INIT_CPIO_PATH} .rodata"
        )));
    }
    let starts_with_va = view.live_plt_stub_vaddr(STARTS_WITH_SV_SYM, RECOVERY_INIT_CPIO_PATH)?;
    let (text_va, text_off, text_len) = view.exec_section(".text", RECOVERY_INIT_CPIO_PATH)?;
    let text_limit = text_len & !3;

    let mut hits = Vec::new();
    for rel in (0..text_limit).step_by(4) {
        let insn = read_u32_le(elf, text_off + rel);
        if decode_bl(insn, text_va + rel as u64) != Some(starts_with_va) {
            continue;
        }
        if let Some(hit) = inspect_ro_guard_at_call(
            elf,
            text_va,
            text_off,
            text_limit,
            rel,
            &prefix_vaddrs,
            &ro_err_vaddrs,
        ) {
            hits.push(hit);
        }
    }

    if hits.len() != 1 {
        let live_count = hits
            .iter()
            .filter(|hit| matches!(hit, RoGuardHit::Live(..)))
            .count();
        let patched_count = hits.len() - live_count;
        return Err(PatchError::NotFound(format!(
            "{RECOVERY_INIT_CPIO_PATH} expected 1 PropertySet \"ro.\" guard (found {live_count} live, {patched_count} patched)"
        )));
    }
    Ok(match hits.remove(0) {
        RoGuardHit::Patched => None,
        RoGuardHit::Live(file_off, branch_insn) => Some((file_off, branch_insn)),
    })
}

/// Bypasses PropertySet's StartsWith(name, "ro.") write-once rejection branch in recovery init
/// with an unconditional jump to the update path.
///
/// Init imports ro.boot.* (including ro.boot.verifiedbootstate) from cmdline/bootconfig before
/// loading /prop.default, so skipping this guard lets /prop.default override it to orange. Only
/// the branch is patched, leaving the shared "ro." literal intact so IsLegalPropertyValue still
/// allows read-only properties longer than PROP_VALUE_MAX (such as build fingerprints).
pub fn patch_recovery_init_aa_bytes(init_elf: &mut [u8]) -> PatchResult<bool> {
    let Some((file_off, branch_insn)) = find_init_ro_guard(init_elf)? else {
        return Ok(false);
    };
    write_u32_le(init_elf, file_off, branch_insn);
    Ok(true)
}

pub fn verify_recovery_init_aa_bytes(init_elf: &[u8]) -> PatchResult<()> {
    if find_init_ro_guard(init_elf)?.is_some() {
        return Err(PatchError::BadMessage(format!(
            "{RECOVERY_INIT_CPIO_PATH} still enforces \"ro.\" write-once guard"
        )));
    }
    Ok(())
}

/// Decodes an AArch64 ADRP instruction into (dest_reg, target_page_vaddr).
pub fn decode_adrp(insn: u32, pc: u64) -> Option<(usize, u64)> {
    if (insn & 0x9f00_0000) != 0x9000_0000 {
        return None;
    }
    let dest_reg = (insn & 0x1f) as usize;
    let combined = u64::from((insn >> 29) & 0x3) | (u64::from((insn >> 5) & 0x7_ffff) << 2);
    let pages = ((combined << 43) as i64) >> 43;
    Some((
        dest_reg,
        (pc & AARCH64_PAGE_MASK).wrapping_add((pages << 12) as u64),
    ))
}

/// Decodes a 64-bit AArch64 LDR (unsigned offset) into (dest_reg, base_reg, byte_offset).
pub fn decode_ldr_uimm64(insn: u32) -> Option<(usize, usize, u64)> {
    if (insn & 0xffc0_0000) != 0xf940_0000 {
        return None;
    }
    Some((
        (insn & 0x1f) as usize,
        ((insn >> 5) & 0x1f) as usize,
        u64::from((insn >> 10) & 0xfff) << 3,
    ))
}

struct LivePltStub {
    got_vaddr: u64,
    stub_off: usize,
    adrp_off: usize,
}

fn scan_live_plt_stubs(
    elf: &[u8],
    plt_va: u64,
    plt_off: usize,
    plt_len: usize,
) -> Vec<LivePltStub> {
    let limit = plt_len & !3;
    let mut stubs = Vec::new();
    for rel in (0..limit.saturating_sub(4)).step_by(4) {
        let abs = plt_off + rel;
        let pc = plt_va + rel as u64;
        let Some((16, page)) = decode_adrp(read_u32_le(elf, abs), pc) else {
            continue;
        };
        let Some((17, 16, imm)) = decode_ldr_uimm64(read_u32_le(elf, abs + 4)) else {
            continue;
        };
        let has_bti = rel >= 4 && read_u32_le(elf, abs - 4) == AARCH64_BTI_C;
        stubs.push(LivePltStub {
            got_vaddr: page.wrapping_add(imm),
            stub_off: if has_bti { abs - 4 } else { abs },
            adrp_off: abs,
        });
    }
    stubs
}

// Once a PLT stub is overwritten with mov w0, #0; ret, its GOT load is gone, so locate its slot
// from the uniform AArch64 .plt layout (32-byte PLT0 followed by one fixed-size entry per
// R_AARCH64_JUMP_SLOT) and confirm surviving live stubs lie on that same grid.
fn derive_expected_plt_stub_off(
    target_idx: usize,
    plt_off: usize,
    plt_len: usize,
    gots: &[u64],
    live_stubs: &[LivePltStub],
) -> Option<usize> {
    let entries_len = plt_len.checked_sub(AARCH64_PLT0_SIZE)?;
    if gots.is_empty() || target_idx >= gots.len() || !entries_len.is_multiple_of(gots.len()) {
        return None;
    }
    let stride = entries_len / gots.len();
    // Standard AArch64 PLT stubs are 16 bytes; BTI/PAC variants are 20, 24, or 32 bytes.
    if !matches!(stride, 16 | 20 | 24 | 32) {
        return None;
    }
    let first_off = plt_off.checked_add(AARCH64_PLT0_SIZE)?;
    let on_grid = gots.iter().enumerate().all(|(idx, &got)| {
        idx == target_idx
            || live_stubs
                .iter()
                .filter(|stub| stub.got_vaddr == got)
                .all(|stub| stub.stub_off == first_off + idx * stride)
    });
    on_grid.then(|| first_off + target_idx * stride)
}

fn plt_stub_returns_zero(elf: &[u8], stub_off: usize, plt_end: usize) -> bool {
    let has_bti = stub_off.checked_add(4).is_some_and(|e| e <= plt_end)
        && read_u32_le(elf, stub_off) == AARCH64_BTI_C;
    let body = if has_bti { stub_off + 4 } else { stub_off };
    body.checked_add(8).is_some_and(|e| e <= plt_end)
        && read_u32_le(elf, body) == AARCH64_MOV_W0_0
        && read_u32_le(elf, body + 4) == AARCH64_RET
}

fn find_plt_stub_patch_offset(elf: &[u8], symbol: &str, label: &str) -> PatchResult<Option<usize>> {
    let view = Elf64View::parse(elf)?;
    let sym_idx = view.dyn_symbol_index(symbol, label)?;
    let (gots, target_idx, target_got) = view.plt_jump_slots(sym_idx, symbol, label)?;
    let (plt_va, plt_off, plt_len) = view.exec_section(".plt", label)?;
    let plt_end = plt_off + plt_len;
    let live = scan_live_plt_stubs(elf, plt_va, plt_off, plt_len);

    let matches: Vec<&LivePltStub> = live.iter().filter(|s| s.got_vaddr == target_got).collect();
    if matches.len() > 1 {
        return Err(PatchError::BadMessage(format!(
            "{label} expected 1 .plt stub for {symbol} (found {})",
            matches.len()
        )));
    }
    if let Some(live_stub) = matches.first() {
        return Ok(Some(live_stub.adrp_off));
    }

    let expected = derive_expected_plt_stub_off(target_idx, plt_off, plt_len, &gots, &live)
        .ok_or_else(|| {
            PatchError::NotFound(format!("{label} unable to locate {symbol}@plt stub"))
        })?;
    if expected >= plt_off && plt_stub_returns_zero(elf, expected, plt_end) {
        return Ok(None);
    }
    Err(PatchError::BadMessage(format!(
        "{label} {symbol}@plt stub at {expected:#x} is neither live nor stubbed"
    )))
}

/// Stubs symbol@plt to mov w0, #0; ret, preserving any leading bti c landing pad so
/// indirect-branch targets stay valid on BTI-enabled binaries. Returns Ok(true) when patched or
/// Ok(false) when already stubbed.
pub fn patch_plt_stub_return_zero(elf: &mut [u8], symbol: &str, label: &str) -> PatchResult<bool> {
    let Some(adrp_off) = find_plt_stub_patch_offset(elf, symbol, label)? else {
        return Ok(false);
    };
    write_u32_le(elf, adrp_off, AARCH64_MOV_W0_0);
    write_u32_le(elf, adrp_off + 4, AARCH64_RET);
    Ok(true)
}

/// Stubs security_setenforce@plt to mov w0, #0; ret so recovery init leaves SELinux permissive
/// (including when an on-disk patched recovery is booted directly by ABL) and stock recovery
/// sepolicy cannot block root adbd or recovery maintenance. Preserves any leading bti c so
/// indirect-branch landing pads stay valid on BTI-enabled binaries.
pub fn patch_recovery_init_selinux_bytes(init_elf: &mut [u8]) -> PatchResult<bool> {
    patch_plt_stub_return_zero(init_elf, SECURITY_SETENFORCE_SYM, RECOVERY_INIT_CPIO_PATH)
}

pub fn verify_recovery_init_selinux_bytes(init_elf: &[u8]) -> PatchResult<()> {
    if find_plt_stub_patch_offset(init_elf, SECURITY_SETENFORCE_SYM, RECOVERY_INIT_CPIO_PATH)?
        .is_some()
    {
        return Err(PatchError::BadMessage(format!(
            "{RECOVERY_INIT_CPIO_PATH} {SECURITY_SETENFORCE_SYM}@plt still dispatches to GOT"
        )));
    }
    Ok(())
}

fn decode_mov_imm64(insn: u32) -> Option<(bool, usize, usize, u16)> {
    if (insn & 0xdf80_0000) != 0xd280_0000 {
        return None;
    }
    Some((
        (insn & 0x2000_0000) == 0,
        (insn & 0x1f) as usize,
        ((insn >> 21) & 0x3) as usize,
        ((insn >> 5) & 0xffff) as u16,
    ))
}

/// Neutralizes androidboot.force_normal_boot checks inside recovery FirstStageMain so launching
/// recovery /system/bin/init stays inside the unpacked recovery rootfs.
///
/// During a direct Volume Up handoff from a normal boot, ABL still passes
/// androidboot.force_normal_boot=1, which would otherwise make FirstStageMain switch-root into
/// /system. Because FirstStageMain mounts a fresh /proc and Clang inlines the parameter name as
/// movz/movk immediates rather than a .rodata string, rewriting "e_normal" to "X_normal" disables
/// both the cmdline and bootconfig comparisons in place.
pub fn patch_recovery_init_force_normal_boot(elf: &mut [u8]) -> PatchResult<bool> {
    let view = Elf64View::parse(elf)?;
    let (_va, text_off, text_len) = view.exec_section(".text", RECOVERY_INIT_CPIO_PATH)?;
    let limit = text_len & !3;

    let mut reg_chunks: [[Option<(usize, u16)>; 4]; 31] = [[None; 4]; 31];
    let mut companion_offs = Vec::new();
    let mut orig_candidates = Vec::new();
    let mut patched_candidates = Vec::new();

    for rel in (0..limit).step_by(4) {
        let abs = text_off + rel;
        let Some((is_movz, reg, hw, imm16)) = decode_mov_imm64(read_u32_le(elf, abs)) else {
            continue;
        };
        if reg >= 31 {
            continue;
        }
        if is_movz {
            reg_chunks[reg] = [None; 4];
        }
        reg_chunks[reg][hw] = Some((abs, imm16));

        let [Some(c0), Some(c1), Some(c2), Some(c3)] = reg_chunks[reg] else {
            continue;
        };
        let min_off = c0.0.min(c1.0).min(c2.0).min(c3.0);
        let max_off = c0.0.max(c1.0).max(c2.0).max(c3.0);
        if max_off - min_off > MOVK_MAX_SEQUENCE_SPAN {
            continue;
        }
        let chunks = [c0.1, c1.1, c2.1, c3.1];
        if chunks == FORCE_NORMAL_COMPANION {
            companion_offs.push(max_off);
            reg_chunks[reg] = [None; 4];
        } else if chunks == FORCE_NORMAL_TAIL_ORIG {
            orig_candidates.push((c0.0, max_off));
            reg_chunks[reg] = [None; 4];
        } else if chunks[0] == FORCE_NORMAL_TAIL_PATCHED_HW0
            && chunks[1..] == FORCE_NORMAL_TAIL_ORIG[1..]
        {
            patched_candidates.push((c0.0, max_off));
            reg_chunks[reg] = [None; 4];
        }
    }

    let filter_near = |cands: Vec<(usize, usize)>| {
        let mut out: Vec<usize> = cands
            .into_iter()
            .filter(|&(_, seq)| {
                companion_offs
                    .iter()
                    .any(|&comp| comp.abs_diff(seq) <= COMPANION_MAX_BYTE_DIST)
            })
            .map(|(hw0, _)| hw0)
            .collect();
        out.sort_unstable();
        out.dedup();
        out
    };
    let orig = filter_near(orig_candidates);
    let patched = filter_near(patched_candidates);
    let total = orig.len() + patched.len();

    if total > MAX_FORCE_NORMAL_MATCHES {
        return Err(PatchError::BadMessage(format!(
            "unexpectedly many force_normal_boot constant sequences in recovery init ({total})"
        )));
    }
    if !orig.is_empty() {
        for hw0_off in orig {
            let insn = read_u32_le(elf, hw0_off);
            let replaced =
                (insn & !(0xffff << 5)) | (u32::from(FORCE_NORMAL_TAIL_PATCHED_HW0) << 5);
            write_u32_le(elf, hw0_off, replaced);
        }
        return Ok(true);
    }
    if !patched.is_empty() {
        return Ok(false);
    }
    Err(PatchError::NotFound(
        "failed locating androidboot.force_normal_boot check in recovery FirstStageMain".to_owned(),
    ))
}
