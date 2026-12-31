//! Typed AArch64 instruction emitter for ELF trampoline caves.

use anyhow::{Result, bail};

pub const SP: u8 = 31;
pub const WZR: u8 = 31;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u32)]
pub enum Cond {
    Eq = 0,
    Ne = 1,
    Lo = 3,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Label(usize);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Target {
    Label(Label),
    Addr(u64),
}

impl From<Label> for Target {
    fn from(label: Label) -> Self {
        Self::Label(label)
    }
}

impl From<u64> for Target {
    fn from(addr: u64) -> Self {
        Self::Addr(addr)
    }
}

#[derive(Clone, Copy)]
enum FixupKind {
    Branch26,
    Branch19,
}

struct Fixup {
    word_idx: usize,
    target: Target,
    kind: FixupKind,
}

/// Encodes little-endian AArch64 instructions with local label and absolute VA branch resolution.
#[derive(Default)]
pub struct Arm64Emitter {
    words: Vec<u32>,
    labels: Vec<Option<usize>>,
    fixups: Vec<Fixup>,
}

impl Arm64Emitter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn label(&mut self) -> Label {
        let id = self.labels.len();
        self.labels.push(None);
        Label(id)
    }

    pub fn bind(&mut self, label: Label) -> &mut Self {
        assert!(self.labels[label.0].is_none(), "ARM64 label {} bound twice", label.0);
        self.labels[label.0] = Some(self.words.len());
        self
    }

    pub fn raw(&mut self, word: u32) -> &mut Self {
        self.words.push(word);
        self
    }

    pub fn space(&mut self, bytes: usize) -> &mut Self {
        assert!(bytes.is_multiple_of(4), "ARM64 space must be 4-byte aligned");
        self.words.resize(self.words.len() + bytes / 4, 0);
        self
    }

    pub fn nop(&mut self) -> &mut Self {
        self.raw(0xD503_201F)
    }

    pub fn ret(&mut self) -> &mut Self {
        self.raw(0xD65F_03C0)
    }

    pub fn b(&mut self, target: impl Into<Target>) -> &mut Self {
        self.emit_branch(0x1400_0000, target.into(), FixupKind::Branch26)
    }

    pub fn bl(&mut self, target: impl Into<Target>) -> &mut Self {
        self.emit_branch(0x9400_0000, target.into(), FixupKind::Branch26)
    }

    pub fn b_cond(&mut self, cond: Cond, target: impl Into<Target>) -> &mut Self {
        self.emit_branch(0x5400_0000 | (cond as u32), target.into(), FixupKind::Branch19)
    }

    pub fn b_eq(&mut self, target: impl Into<Target>) -> &mut Self {
        self.b_cond(Cond::Eq, target)
    }

    pub fn b_ne(&mut self, target: impl Into<Target>) -> &mut Self {
        self.b_cond(Cond::Ne, target)
    }

    pub fn b_lo(&mut self, target: impl Into<Target>) -> &mut Self {
        self.b_cond(Cond::Lo, target)
    }

    pub fn cbz_x(&mut self, rt: u8, target: impl Into<Target>) -> &mut Self {
        self.emit_cb(true, false, rt, target.into())
    }

    pub fn cbnz_w(&mut self, rt: u8, target: impl Into<Target>) -> &mut Self {
        self.emit_cb(false, true, rt, target.into())
    }

    pub fn cbnz_x(&mut self, rt: u8, target: impl Into<Target>) -> &mut Self {
        self.emit_cb(true, true, rt, target.into())
    }

    pub fn mov_w(&mut self, rd: u8, rm: u8) -> &mut Self {
        self.raw(0x2A00_03E0 | (reg(rm) << 16) | reg(rd))
    }

    pub fn mov_x(&mut self, rd: u8, rm: u8) -> &mut Self {
        self.raw(0xAA00_03E0 | (reg(rm) << 16) | reg(rd))
    }

    /// Encodes `MOVZ`/`MOVN` for any single-instruction 32-bit immediate.
    pub fn mov_w_imm(&mut self, rd: u8, imm: u32) -> &mut Self {
        assert!(rd < 31, "mov_w_imm requires writable W register");
        for (base_op, bits) in [(0x5280_0000_u32, imm), (0x1280_0000_u32, !imm)] {
            for hw in 0..2_u32 {
                let lane_mask = 0xFFFF_u32 << (hw * 16);
                if (bits & !lane_mask) == 0 {
                    let imm16 = (bits >> (hw * 16)) & 0xFFFF;
                    return self.raw(base_op | (hw << 21) | (imm16 << 5) | reg(rd));
                }
            }
        }
        panic!("Immediate 0x{imm:x} cannot be encoded as single MOVZ/MOVN");
    }

    pub fn movk_w(&mut self, rd: u8, imm16: u16, shift: u32) -> &mut Self {
        assert!(shift == 0 || shift == 16, "movk_w shift must be 0 or 16");
        let hw = shift / 16;
        self.raw(0x7280_0000 | (hw << 21) | (u32::from(imm16) << 5) | reg(rd))
    }

    pub fn fmov_w_s(&mut self, rd: u8, rn: u8) -> &mut Self {
        self.raw(0x1E26_0000 | (reg(rn) << 5) | reg(rd))
    }

    pub fn add_x_imm(&mut self, rd: u8, rn: u8, imm12: u16) -> &mut Self {
        self.raw(add_sub_imm(true, false, false, rd, rn, imm12, false))
    }

    pub fn add_x_imm_lsl12(&mut self, rd: u8, rn: u8, imm12: u16) -> &mut Self {
        self.raw(add_sub_imm(true, false, false, rd, rn, imm12, true))
    }

    pub fn subs_x_imm(&mut self, rd: u8, rn: u8, imm12: u16) -> &mut Self {
        self.raw(add_sub_imm(true, true, true, rd, rn, imm12, false))
    }

    pub fn cmp_w_imm(&mut self, rn: u8, imm12: u16) -> &mut Self {
        self.raw(add_sub_imm(false, true, true, 31, rn, imm12, false))
    }

    pub fn cmp_w_imm_lsl12(&mut self, rn: u8, imm12: u16) -> &mut Self {
        self.raw(add_sub_imm(false, true, true, 31, rn, imm12, true))
    }

    pub fn cmp_x_imm(&mut self, rn: u8, imm12: u16) -> &mut Self {
        self.raw(add_sub_imm(true, true, true, 31, rn, imm12, false))
    }

    pub fn cmp_w(&mut self, rn: u8, rm: u8) -> &mut Self {
        self.raw(0x6B00_001F | (reg(rm) << 16) | (reg(rn) << 5))
    }

    pub fn cmp_x(&mut self, rn: u8, rm: u8) -> &mut Self {
        self.raw(0xEB00_001F | (reg(rm) << 16) | (reg(rn) << 5))
    }

    pub fn and_w_imm(&mut self, rd: u8, rn: u8, imm: u32) -> &mut Self {
        self.raw(logical_imm32(0, rd, rn, imm))
    }

    pub fn tst_w_imm(&mut self, rn: u8, imm: u32) -> &mut Self {
        self.raw(logical_imm32(3, 31, rn, imm))
    }

    pub fn orr_w(&mut self, rd: u8, rn: u8, rm: u8) -> &mut Self {
        self.raw(0x2A00_0000 | (reg(rm) << 16) | (reg(rn) << 5) | reg(rd))
    }

    pub fn lsr_w(&mut self, rd: u8, rn: u8, shift: u32) -> &mut Self {
        assert!(shift < 32, "lsr_w shift {shift} out of range");
        self.raw(0x5300_7C00 | (shift << 16) | (reg(rn) << 5) | reg(rd))
    }

    pub fn lsl_x(&mut self, rd: u8, rn: u8, shift: u32) -> &mut Self {
        assert!(shift < 64, "lsl_x shift {shift} out of range");
        let immr = (64 - shift) % 64;
        let imms = 63 - shift;
        self.raw(0xD340_0000 | (immr << 16) | (imms << 10) | (reg(rn) << 5) | reg(rd))
    }

    pub fn csel_w(&mut self, rd: u8, rn: u8, rm: u8, cond: Cond) -> &mut Self {
        self.raw(0x1A80_0000 | (reg(rm) << 16) | ((cond as u32) << 12) | (reg(rn) << 5) | reg(rd))
    }

    pub fn csel_x(&mut self, rd: u8, rn: u8, rm: u8, cond: Cond) -> &mut Self {
        self.raw(0x9A80_0000 | (reg(rm) << 16) | ((cond as u32) << 12) | (reg(rn) << 5) | reg(rd))
    }

    pub fn ldrb_w(&mut self, rt: u8, base: u8, offset: u32) -> &mut Self {
        self.raw(ldst_uoff(0, false, true, rt, base, offset))
    }

    pub fn ldr_w(&mut self, rt: u8, base: u8, offset: u32) -> &mut Self {
        self.raw(ldst_uoff(2, false, true, rt, base, offset))
    }

    pub fn ldr_x(&mut self, rt: u8, base: u8, offset: u32) -> &mut Self {
        self.raw(ldst_uoff(3, false, true, rt, base, offset))
    }

    pub fn ldr_d(&mut self, rt: u8, base: u8, offset: u32) -> &mut Self {
        self.raw(ldst_uoff(3, true, true, rt, base, offset))
    }

    pub fn str_w(&mut self, rt: u8, base: u8, offset: u32) -> &mut Self {
        self.raw(ldst_uoff(2, false, false, rt, base, offset))
    }

    pub fn str_x(&mut self, rt: u8, base: u8, offset: u32) -> &mut Self {
        self.raw(ldst_uoff(3, false, false, rt, base, offset))
    }

    pub fn ldr_x_post(&mut self, rt: u8, base: u8, offset: i16) -> &mut Self {
        self.raw(ldst_x_indexed(true, false, rt, base, offset))
    }

    pub fn str_x_pre(&mut self, rt: u8, base: u8, offset: i16) -> &mut Self {
        self.raw(ldst_x_indexed(false, true, rt, base, offset))
    }

    pub fn ldp_x(&mut self, rt1: u8, rt2: u8, base: u8, offset: i16) -> &mut Self {
        assert!(offset % 8 == 0, "ldp_x offset {offset} must be 8-byte aligned");
        let scaled = offset / 8;
        assert!((-64..=63).contains(&scaled), "ldp_x offset {offset} out of range");
        let imm7 = (scaled as u32) & 0x7F;
        self.raw(0xA940_0000 | (imm7 << 15) | (reg(rt2) << 10) | (reg(base) << 5) | reg(rt1))
    }

    pub fn finish(mut self, base_va: u64) -> Result<Vec<u8>> {
        for fixup in self.fixups {
            let insn_va = base_va + (fixup.word_idx as u64) * 4;
            let target_va = match fixup.target {
                Target::Label(label) => {
                    let word_idx = self.labels[label.0]
                        .ok_or_else(|| anyhow::anyhow!("Unbound ARM64 label {}", label.0))?;
                    base_va + (word_idx as u64) * 4
                }
                Target::Addr(addr) => addr,
            };
            let delta = (target_va as i128) - (insn_va as i128);
            if delta % 4 != 0 {
                bail!("Unaligned ARM64 branch delta {delta}");
            }
            let word_delta = delta / 4;
            let base_word = self.words[fixup.word_idx];
            self.words[fixup.word_idx] = match fixup.kind {
                FixupKind::Branch26 => {
                    if !(-(1 << 25)..(1 << 25)).contains(&word_delta) {
                        bail!("Branch offset out of imm26 range: {delta}");
                    }
                    base_word | ((word_delta as u32) & 0x03FF_FFFF)
                }
                FixupKind::Branch19 => {
                    if !(-(1 << 18)..(1 << 18)).contains(&word_delta) {
                        bail!("Branch offset out of imm19 range: {delta}");
                    }
                    base_word | (((word_delta as u32) & 0x7_FFFF) << 5)
                }
            };
        }

        let mut out = Vec::with_capacity(self.words.len() * 4);
        for word in self.words {
            out.extend_from_slice(&word.to_le_bytes());
        }
        Ok(out)
    }

    fn emit_branch(&mut self, base_word: u32, target: Target, kind: FixupKind) -> &mut Self {
        let word_idx = self.words.len();
        self.words.push(base_word);
        self.fixups.push(Fixup { word_idx, target, kind });
        self
    }

    fn emit_cb(&mut self, is_64: bool, is_nz: bool, rt: u8, target: Target) -> &mut Self {
        let base_word = (u32::from(is_64) << 31) | 0x3400_0000 | (u32::from(is_nz) << 24) | reg(rt);
        self.emit_branch(base_word, target, FixupKind::Branch19)
    }
}

pub fn emit_arm64(base_va: u64, build: impl FnOnce(&mut Arm64Emitter)) -> Result<Vec<u8>> {
    let mut emitter = Arm64Emitter::new();
    build(&mut emitter);
    emitter.finish(base_va)
}

pub fn emit_arm64_bytes(build: impl FnOnce(&mut Arm64Emitter)) -> Vec<u8> {
    emit_arm64(0, build).expect("infallible local ARM64 sequence")
}

fn reg(index: u8) -> u32 {
    assert!(index <= 31, "ARM64 register index {index} out of range");
    u32::from(index)
}

fn add_sub_imm(
    is_64: bool,
    is_sub: bool,
    set_flags: bool,
    rd: u8,
    rn: u8,
    imm12: u16,
    lsl12: bool,
) -> u32 {
    assert!(imm12 < 4096, "add/sub/cmp immediate {imm12} out of u12 range");
    (u32::from(is_64) << 31)
        | (u32::from(is_sub) << 30)
        | (u32::from(set_flags) << 29)
        | 0x1100_0000
        | (u32::from(lsl12) << 22)
        | (u32::from(imm12) << 10)
        | (reg(rn) << 5)
        | reg(rd)
}

fn ldst_uoff(size_bits: u32, is_vec: bool, is_load: bool, rt: u8, base: u8, offset: u32) -> u32 {
    let scale = 1_u32 << size_bits;
    assert!(offset.is_multiple_of(scale), "Unaligned ldr/str offset {offset} for scale {scale}");
    let imm12 = offset / scale;
    assert!(imm12 < 4096, "ldr/str offset {offset} out of imm12 range");
    (size_bits << 30)
        | 0x3900_0000
        | (u32::from(is_vec) << 26)
        | (u32::from(is_load) << 22)
        | (imm12 << 10)
        | (reg(base) << 5)
        | reg(rt)
}

fn ldst_x_indexed(is_load: bool, is_pre: bool, rt: u8, base: u8, offset: i16) -> u32 {
    assert!((-256..=255).contains(&offset), "Indexed ldr/str offset {offset} out of simm9 range");
    let imm9 = (offset as u32) & 0x1FF;
    let idx_mode = if is_pre { 3_u32 } else { 1_u32 };
    0xF800_0000
        | (u32::from(is_load) << 22)
        | (imm9 << 12)
        | (idx_mode << 10)
        | (reg(base) << 5)
        | reg(rt)
}

fn encode_bitmask_imm32(value: u32) -> (u32, u32) {
    assert!(value != 0 && value != u32::MAX, "Immediate 0x{value:x} is not a valid 32-bit bitmask");
    for elem_bits in [2_u32, 4, 8, 16, 32] {
        let elem_mask = if elem_bits == 32 { u32::MAX } else { (1_u32 << elem_bits) - 1 };
        let pattern = value & elem_mask;
        let ones = pattern.count_ones();
        if ones == 0 || ones == elem_bits {
            continue;
        }
        let mut rebuilt = 0_u32;
        for shift in (0..32).step_by(elem_bits as usize) {
            rebuilt |= pattern << shift;
        }
        if rebuilt != value {
            continue;
        }
        let base_ones = (1_u32 << ones) - 1;
        for rot in 0..elem_bits {
            let rotated = if rot == 0 {
                base_ones
            } else {
                ((base_ones >> rot) | (base_ones << (elem_bits - rot))) & elem_mask
            };
            if rotated == pattern {
                let imms = ((!((elem_bits << 1) - 1)) & 0x3F) | (ones - 1);
                return (rot, imms);
            }
        }
    }
    panic!("Immediate 0x{value:x} is not a valid 32-bit AArch64 bitmask");
}

fn logical_imm32(opc: u32, rd: u8, rn: u8, imm: u32) -> u32 {
    let (immr, imms) = encode_bitmask_imm32(imm);
    (opc << 29) | 0x1200_0000 | (immr << 16) | (imms << 10) | (reg(rn) << 5) | reg(rd)
}
