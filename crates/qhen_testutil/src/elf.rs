//! Minimal AArch64 instruction encoders, ELF64 builders, and synthetic init ELF fixtures.

use qhen_sys::{write_u16_le, write_u32_le, write_u64_le};

pub const ELF64_EHDR_SIZE: usize = 64;
const ELF64_PHDR_SIZE: usize = 56;
const ELF64_SHDR_SIZE: usize = 64;
pub const ELF64_SYM_SIZE: usize = 24;
pub const ELF64_RELA_SIZE: usize = 24;

pub const ET_EXEC: u16 = 2;
pub const ET_DYN: u16 = 3;
pub const EM_AARCH64: u16 = 183;

pub const PT_LOAD: u32 = 1;
pub const PT_NOTE: u32 = 4;

pub const PF_X: u32 = 1;
pub const PF_W: u32 = 2;
pub const PF_R: u32 = 4;

pub const SHT_PROGBITS: u32 = 1;
pub const SHT_STRTAB: u32 = 3;
pub const SHT_RELA: u32 = 4;
pub const SHT_DYNSYM: u32 = 11;

pub const SHF_ALLOC: u64 = 0x2;
pub const SHF_EXECINSTR: u64 = 0x4;

/// Combined st_info byte for a global function symbol (STB_GLOBAL | STT_FUNC).
pub const STB_GLOBAL_STT_FUNC: u8 = (1 << 4) | 2;
/// AArch64 PLT relocation type R_AARCH64_JUMP_SLOT.
pub const R_AARCH64_JUMP_SLOT: u64 = 1026;

pub const AARCH64_NOP: u32 = 0xd503_201f;
pub const AARCH64_BTI_C: u32 = 0xd503_245f;
pub const AARCH64_RET: u32 = 0xd65f_03c0;
pub const AARCH64_BR_X17: u32 = 0xd61f_0220;
pub const AARCH64_OP_B: u32 = 0x1400_0000;
const AARCH64_OP_BL: u32 = 0x9400_0000;

const ELFCLASS64: u8 = 2;
const ELFDATA2LSB: u8 = 1;
const EV_CURRENT: u8 = 1;

const STARTS_WITH_SYM: &[u8] =
    b"_ZN7android4base10StartsWithENSt3__117basic_string_viewIcNS1_11char_traitsIcEEEES5_";

/// Encodes a 64-bit AArch64 MOVZ (is_movz = true) or MOVK (is_movz = false) instruction.
const fn encode_mov_imm64(is_movz: bool, dst_reg: u32, shift_slot: u32, imm16: u16) -> u32 {
    let base = if is_movz {
        0xd280_0000_u32 // MOVZ (64-bit)
    } else {
        0xf280_0000_u32 // MOVK (64-bit)
    };
    base | (shift_slot << 21) | ((imm16 as u32) << 5) | (dst_reg & 0x1f)
}

/// Encodes an AArch64 ADRP instruction addressing target_addr's 4 KiB page from pc.
pub const fn encode_adrp(dst_reg: u32, pc: u64, target_addr: u64) -> u32 {
    let pages = (((target_addr & !0xfff) as i64) - ((pc & !0xfff) as i64)) >> 12;
    let raw = pages as u32;
    0x9000_0000 | ((raw & 0x3) << 29) | (((raw >> 2) & 0x7_ffff) << 5) | (dst_reg & 0x1f)
}

/// Encodes an unshifted 64-bit AArch64 ADD (immediate) instruction.
pub const fn encode_add_uimm12(dst_reg: u32, src_reg: u32, imm12: u32) -> u32 {
    0x9100_0000 | ((imm12 & 0xfff) << 10) | ((src_reg & 0x1f) << 5) | (dst_reg & 0x1f)
}

/// Encodes a 64-bit AArch64 LDR (unsigned scaled offset) instruction: ldr xD, [xN, #byte_offset].
pub const fn encode_ldr_uimm64(dst_reg: u32, base_reg: u32, byte_offset: u32) -> u32 {
    assert!(byte_offset.is_multiple_of(8));
    let scaled = (byte_offset / 8) & 0xfff;
    0xf940_0000 | (scaled << 10) | ((base_reg & 0x1f) << 5) | (dst_reg & 0x1f)
}

/// Encodes a 26-bit PC-relative AArch64 branch (B or BL) using the given base opcode.
pub const fn encode_branch26(opcode: u32, pc: u64, target_va: u64) -> u32 {
    let words = ((target_va as i64) - (pc as i64)) / 4;
    opcode | ((words as u32) & 0x03ff_ffff)
}

/// Encodes an AArch64 BL instruction targeting target_va from pc.
pub const fn encode_bl(pc: u64, target_va: u64) -> u32 {
    encode_branch26(AARCH64_OP_BL, pc, target_va)
}

/// Encodes an AArch64 TBZ w0, #0 instruction targeting target_va from pc.
const fn encode_tbz_w0_bit0(pc: u64, target_va: u64) -> u32 {
    let words = ((target_va as i64) - (pc as i64)) / 4;
    0x3600_0000 | (((words as u32) & 0x3fff) << 5)
}

/// Appends a NUL-terminated byte string to table and returns its starting byte offset.
pub fn push_cstr(table: &mut Vec<u8>, text: &[u8]) -> u32 {
    let offset = table.len() as u32;
    table.extend_from_slice(text);
    table.push(0);
    offset
}

/// Zero-pads buf until its length is a multiple of align.
pub fn align_up_buf(buf: &mut Vec<u8>, align: usize) {
    let padded = buf.len().next_multiple_of(align);
    buf.resize(padded, 0);
}

/// Program header entry for a synthetic ELF64 image.
#[derive(Clone, Copy, Debug)]
pub struct Elf64Phdr {
    pub p_type: u32,
    pub flags: u32,
    pub offset: u64,
    pub vaddr: u64,
    pub filesz: u64,
}

impl Elf64Phdr {
    /// Creates a PT_LOAD program header with p_paddr = vaddr and p_memsz = filesz.
    pub const fn load(flags: u32, offset: u64, vaddr: u64, filesz: u64) -> Self {
        Self {
            p_type: PT_LOAD,
            flags,
            offset,
            vaddr,
            filesz,
        }
    }
}

/// Section header entry for a synthetic ELF64 image (SHT_NULL is prepended automatically).
#[derive(Clone, Copy, Debug, Default)]
pub struct Elf64Section<'a> {
    pub name: &'a str,
    pub sh_type: u32,
    pub flags: u64,
    pub addr: u64,
    pub offset: u64,
    pub size: u64,
    pub link: u32,
    pub entsize: u64,
}

/// Symbol table entry (Elf64_Sym) for a synthetic ELF64 image.
#[derive(Clone, Copy, Debug, Default)]
pub struct Elf64Sym {
    pub name_off: u32,
    pub info: u8,
    pub shndx: u16,
    pub value: u64,
    pub size: u64,
}

/// Appends an encoded 24-byte Elf64_Sym record to out.
pub fn push_elf64_sym(out: &mut Vec<u8>, sym: Elf64Sym) {
    let mut rec = [0_u8; ELF64_SYM_SIZE];
    write_u32_le(&mut rec, 0, sym.name_off);
    rec[4] = sym.info;
    write_u16_le(&mut rec, 6, sym.shndx);
    write_u64_le(&mut rec, 8, sym.value);
    write_u64_le(&mut rec, 16, sym.size);
    out.extend_from_slice(&rec);
}

/// Appends an encoded 24-byte R_AARCH64_JUMP_SLOT Elf64_Rela record to out.
pub fn push_elf64_jump_slot(out: &mut Vec<u8>, got_va: u64, sym_idx: u32) {
    let mut rec = [0_u8; ELF64_RELA_SIZE];
    write_u64_le(&mut rec, 0, got_va);
    write_u64_le(
        &mut rec,
        8,
        (u64::from(sym_idx) << 32) | R_AARCH64_JUMP_SLOT,
    );
    out.extend_from_slice(&rec);
}

fn push_elf64_shdr(out: &mut Vec<u8>, name_off: u32, section: &Elf64Section<'_>) {
    let mut rec = [0_u8; ELF64_SHDR_SIZE];
    write_u32_le(&mut rec, 0, name_off);
    write_u32_le(&mut rec, 4, section.sh_type);
    write_u64_le(&mut rec, 8, section.flags);
    write_u64_le(&mut rec, 16, section.addr);
    write_u64_le(&mut rec, 24, section.offset);
    write_u64_le(&mut rec, 32, section.size);
    write_u32_le(&mut rec, 40, section.link);
    write_u64_le(&mut rec, 56, section.entsize);
    out.extend_from_slice(&rec);
}

/// Writes the ELF64 little-endian AArch64 header at offset 0, writes phdrs starting at offset 64,
/// and (when sections is non-empty) appends an optional .shstrtab plus the section header table
/// prefixed by SHT_NULL so sections[i] lands at section index i + 1.
pub fn finalize_elf64(
    elf: &mut Vec<u8>,
    e_type: u16,
    phdrs: &[Elf64Phdr],
    sections: &[Elf64Section<'_>],
    with_shstrtab: bool,
) {
    let phdr_end = ELF64_EHDR_SIZE + phdrs.len() * ELF64_PHDR_SIZE;
    assert!(
        elf.len() >= phdr_end,
        "ELF buffer ({} B) smaller than header + phdrs ({phdr_end} B)",
        elf.len()
    );

    for (idx, phdr) in phdrs.iter().enumerate() {
        let base = ELF64_EHDR_SIZE + idx * ELF64_PHDR_SIZE;
        let slot = &mut elf[base..base + ELF64_PHDR_SIZE];
        slot.fill(0);
        write_u32_le(slot, 0, phdr.p_type);
        write_u32_le(slot, 4, phdr.flags);
        write_u64_le(slot, 8, phdr.offset);
        write_u64_le(slot, 16, phdr.vaddr);
        write_u64_le(slot, 24, phdr.vaddr); // p_paddr
        write_u64_le(slot, 32, phdr.filesz);
        write_u64_le(slot, 40, phdr.filesz); // p_memsz
    }

    let (shoff, shnum, shstrndx) = if sections.is_empty() {
        (0_u64, 0_u16, 0_u16)
    } else {
        let mut name_offsets = vec![0_u32; sections.len()];
        let shstr_section = if with_shstrtab {
            let mut shstrtab = vec![0_u8];
            for (slot, section) in name_offsets.iter_mut().zip(sections.iter()) {
                *slot = push_cstr(&mut shstrtab, section.name.as_bytes());
            }
            let self_name = push_cstr(&mut shstrtab, b".shstrtab");
            let shstr_off = elf.len() as u64;
            let shstr_size = shstrtab.len() as u64;
            elf.extend_from_slice(&shstrtab);
            Some((
                self_name,
                Elf64Section {
                    name: ".shstrtab",
                    sh_type: SHT_STRTAB,
                    offset: shstr_off,
                    size: shstr_size,
                    ..Elf64Section::default()
                },
            ))
        } else {
            None
        };

        align_up_buf(elf, 8);
        let table_off = elf.len() as u64;
        push_elf64_shdr(elf, 0, &Elf64Section::default());
        for (&name_off, section) in name_offsets.iter().zip(sections.iter()) {
            push_elf64_shdr(elf, name_off, section);
        }
        let mut count = 1 + sections.len();
        let strndx = if let Some((self_name, shstr)) = shstr_section {
            push_elf64_shdr(elf, self_name, &shstr);
            let idx = count;
            count += 1;
            idx as u16
        } else {
            0
        };
        (table_off, count as u16, strndx)
    };

    let hdr = &mut elf[..ELF64_EHDR_SIZE];
    hdr.fill(0);
    hdr[0..4].copy_from_slice(b"\x7fELF");
    hdr[4] = ELFCLASS64;
    hdr[5] = ELFDATA2LSB;
    hdr[6] = EV_CURRENT; // EI_VERSION
    write_u16_le(hdr, 16, e_type);
    write_u16_le(hdr, 18, EM_AARCH64);
    write_u32_le(hdr, 20, u32::from(EV_CURRENT)); // e_version
    if !phdrs.is_empty() {
        write_u64_le(hdr, 32, ELF64_EHDR_SIZE as u64); // e_phoff
        write_u16_le(hdr, 54, ELF64_PHDR_SIZE as u16); // e_phentsize
        write_u16_le(hdr, 56, phdrs.len() as u16); // e_phnum
    }
    if shnum > 0 {
        write_u64_le(hdr, 40, shoff); // e_shoff
        write_u16_le(hdr, 58, ELF64_SHDR_SIZE as u16); // e_shentsize
        write_u16_le(hdr, 60, shnum); // e_shnum
        write_u16_le(hdr, 62, shstrndx); // e_shstrndx
    }
    write_u16_le(hdr, 52, ELF64_EHDR_SIZE as u16); // e_ehsize
}

/// Builds a synthetic AArch64 ET_EXEC recovery init ELF containing a security_setenforce PLT stub,
/// a decoy and real PropertySet "ro." StartsWith guard, and androidboot.force_normal_boot MOVZ/MOVK
/// literals.
pub fn make_synthetic_init_elf(with_bti: bool) -> Vec<u8> {
    make_synthetic_init_elf_with_offsets(with_bti).0
}

/// Same as make_synthetic_init_elf, also returning (decoy_tbz_offset, guard_tbz_offset) in bytes.
///
/// Section indices are fixed: .rodata (1), .dynsym (2), .dynstr (3), .rela.plt (4), .plt (5),
/// .text (6), and .shstrtab (7). The .text section sits at vaddr 0x4000 with the guard TBZ at
/// 0x4028 targeting 0x4038.
pub fn make_synthetic_init_elf_with_offsets(with_bti: bool) -> (Vec<u8>, usize, usize) {
    let mut elf = vec![0_u8; ELF64_EHDR_SIZE];

    let rodata_va = 0x1000_u64;
    let rodata_off = elf.len();
    let mut rodata = Vec::new();
    let _ = push_cstr(&mut rodata, b"zero.");
    let ro_prefix_rel = push_cstr(&mut rodata, b"ro.");
    let ro_err_rel = push_cstr(&mut rodata, b"Read-only property was already set");
    let _ = push_cstr(&mut rodata, b"other");
    elf.extend_from_slice(&rodata);

    let dynstr_off = elf.len();
    let mut dynstr = vec![0_u8];
    let sym_other0 = push_cstr(&mut dynstr, b"other0");
    let sym_setenforce = push_cstr(&mut dynstr, b"security_setenforce");
    let sym_starts_with = push_cstr(&mut dynstr, STARTS_WITH_SYM);
    elf.extend_from_slice(&dynstr);

    // .dynsym: STN_UNDEF + other0 + security_setenforce + android::base::StartsWith.
    align_up_buf(&mut elf, 8);
    let dynsym_off = elf.len();
    push_elf64_sym(&mut elf, Elf64Sym::default());
    for name_off in [sym_other0, sym_setenforce, sym_starts_with] {
        push_elf64_sym(
            &mut elf,
            Elf64Sym {
                name_off,
                ..Elf64Sym::default()
            },
        );
    }
    let dynsym_len = elf.len() - dynsym_off;

    // .rela.plt: three R_AARCH64_JUMP_SLOT entries targeting GOT slots 0x10000, 0x10008, 0x10010.
    let got_base = 0x10000_u64;
    let rela_off = elf.len();
    for idx in 0..3_u32 {
        push_elf64_jump_slot(&mut elf, got_base + u64::from(idx) * 8, idx + 1);
    }
    let rela_len = elf.len() - rela_off;

    // .plt at vaddr 0x2000 (4 KiB-aligned): 32-byte PLT0 header followed by three 16-byte stubs.
    align_up_buf(&mut elf, 16);
    let plt_va = 0x2000_u64;
    let plt0_size = 32_usize;
    let stub_stride = 16_usize;
    let plt_off = elf.len();
    let mut plt = vec![0_u8; plt0_size + 3 * stub_stride];
    let adrp_x16 = encode_adrp(16, plt_va, got_base);
    let starts_with_stub_va = plt_va + (plt0_size + 2 * stub_stride) as u64;
    for stub_idx in 0..3_usize {
        let base = plt0_size + stub_idx * stub_stride;
        let body = if with_bti {
            write_u32_le(&mut plt, base, AARCH64_BTI_C);
            base + 4
        } else {
            base
        };
        write_u32_le(&mut plt, body, adrp_x16);
        write_u32_le(
            &mut plt,
            body + 4,
            encode_ldr_uimm64(17, 16, (stub_idx * 8) as u32),
        );
    }
    let plt_len = plt.len();
    elf.extend_from_slice(&plt);

    // .text: decoy IsLegalPropertyValue "ro." check, real PropertySet "ro." guard, and
    // MOVZ/MOVK sequences encoding the androidboot.force_normal_boot tail ("oot.forc", "e_normal").
    let text_va = 0x4000_u64;
    let text_off = elf.len();
    let ro_prefix_va = rodata_va + u64::from(ro_prefix_rel);
    let ro_err_va = rodata_va + u64::from(ro_err_rel);
    let decoy_tbz_off = text_off + 3 * 4;
    let guard_tbz_off = text_off + 10 * 4;
    let text_insns = [
        // Decoy site (must stay untouched to preserve long ro.* properties).
        encode_adrp(2, text_va, ro_prefix_va),
        encode_add_uimm12(2, 2, ro_prefix_rel),
        encode_bl(text_va + 0x08, starts_with_stub_va),
        encode_tbz_w0_bit0(text_va + 0x0c, text_va + 0x1c),
        AARCH64_NOP,
        AARCH64_NOP,
        AARCH64_NOP,
        // PropertySet guard (tbz w0, #0 is patched to an unconditional b).
        encode_adrp(2, text_va + 0x1c, ro_prefix_va),
        encode_add_uimm12(2, 2, ro_prefix_rel),
        encode_bl(text_va + 0x24, starts_with_stub_va),
        encode_tbz_w0_bit0(text_va + 0x28, text_va + 0x38),
        encode_adrp(1, text_va + 0x2c, ro_err_va),
        encode_add_uimm12(1, 1, ro_err_rel),
        AARCH64_NOP,
        // force_normal_boot companion ("oot.forc") and tail ("e_normal") 64-bit literals.
        encode_mov_imm64(true, 1, 0, 0x6f6f),
        encode_mov_imm64(false, 1, 1, 0x2e74),
        encode_mov_imm64(false, 1, 2, 0x6f66),
        encode_mov_imm64(false, 1, 3, 0x6372),
        encode_mov_imm64(true, 2, 0, 0x5f65),
        encode_mov_imm64(false, 2, 1, 0x6f6e),
        encode_mov_imm64(false, 2, 2, 0x6d72),
        encode_mov_imm64(false, 2, 3, 0x6c61),
    ];
    for insn in text_insns {
        elf.extend_from_slice(&insn.to_le_bytes());
    }
    let text_len = text_insns.len() * 4;

    let sections = [
        Elf64Section {
            name: ".rodata",
            sh_type: SHT_PROGBITS,
            flags: SHF_ALLOC,
            addr: rodata_va,
            offset: rodata_off as u64,
            size: rodata.len() as u64,
            ..Elf64Section::default()
        },
        Elf64Section {
            name: ".dynsym",
            sh_type: SHT_DYNSYM,
            flags: SHF_ALLOC,
            offset: dynsym_off as u64,
            size: dynsym_len as u64,
            link: 3, // .dynstr
            entsize: ELF64_SYM_SIZE as u64,
            ..Elf64Section::default()
        },
        Elf64Section {
            name: ".dynstr",
            sh_type: SHT_STRTAB,
            flags: SHF_ALLOC,
            offset: dynstr_off as u64,
            size: dynstr.len() as u64,
            ..Elf64Section::default()
        },
        Elf64Section {
            name: ".rela.plt",
            sh_type: SHT_RELA,
            flags: SHF_ALLOC,
            offset: rela_off as u64,
            size: rela_len as u64,
            link: 2, // .dynsym
            entsize: ELF64_RELA_SIZE as u64,
            ..Elf64Section::default()
        },
        Elf64Section {
            name: ".plt",
            sh_type: SHT_PROGBITS,
            flags: SHF_ALLOC | SHF_EXECINSTR,
            addr: plt_va,
            offset: plt_off as u64,
            size: plt_len as u64,
            ..Elf64Section::default()
        },
        Elf64Section {
            name: ".text",
            sh_type: SHT_PROGBITS,
            flags: SHF_ALLOC | SHF_EXECINSTR,
            addr: text_va,
            offset: text_off as u64,
            size: text_len as u64,
            ..Elf64Section::default()
        },
    ];
    finalize_elf64(&mut elf, ET_EXEC, &[], &sections, true);
    (elf, decoy_tbz_off, guard_tbz_off)
}
