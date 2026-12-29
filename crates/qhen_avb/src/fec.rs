//! Native dm-verity Forward Error Correction (RS(255, 255 - roots) interleaved).

use qhen_sys::round_up_u64;
use rayon::prelude::*;

use crate::error::{AvbError, AvbResult};

pub const FEC_RSM: usize = 255;
pub const FEC_MIN_ROOTS: u32 = 2;
pub const FEC_MAX_ROOTS: u32 = 24;
const FEC_GF_POLY: usize = 0x11d;
const FEC_SYM_SIZE: usize = 8;
const FEC_FCR: usize = 0;
const FEC_PRIM: usize = 1;

/// Precomputed GF(2^8) tables and generator polynomial for systematic Reed-Solomon encoding.
#[derive(Clone)]
pub struct RsCodec {
    field_size: usize,
    zero_sym: u8,
    num_roots: usize,
    alpha_to: [u8; 256],
    index_of: [u8; 256],
    gen_poly: Vec<u8>,
}

impl RsCodec {
    pub fn new(num_roots: u32) -> AvbResult<Self> {
        if !(FEC_MIN_ROOTS..=FEC_MAX_ROOTS).contains(&num_roots) {
            return Err(AvbError::InvalidArg);
        }
        let roots = num_roots as usize;
        let field_size = (1_usize << FEC_SYM_SIZE) - 1;
        let zero_sym = field_size as u8;

        let mut alpha_to = [0_u8; 256];
        let mut index_of = [0_u8; 256];
        index_of[0] = zero_sym;
        alpha_to[zero_sym as usize] = 0;

        let mut sr = 1_usize;
        for idx in 0..field_size {
            index_of[sr] = idx as u8;
            alpha_to[idx] = sr as u8;
            sr <<= 1;
            if (sr & (1_usize << FEC_SYM_SIZE)) != 0 {
                sr ^= FEC_GF_POLY;
            }
            sr &= field_size;
        }
        if sr != 1 {
            return Err(AvbError::InvalidArg);
        }

        let mut gen_poly = vec![0_u8; roots + 1];
        gen_poly[0] = 1;
        let mut root = FEC_FCR * FEC_PRIM;
        for idx in 0..roots {
            gen_poly[idx + 1] = 1;
            for deg in (1..=idx).rev() {
                if gen_poly[deg] != 0 {
                    let log_val =
                        (usize::from(index_of[usize::from(gen_poly[deg])]) + root) % field_size;
                    gen_poly[deg] = gen_poly[deg - 1] ^ alpha_to[log_val];
                } else {
                    gen_poly[deg] = gen_poly[deg - 1];
                }
            }
            let log0 = (usize::from(index_of[usize::from(gen_poly[0])]) + root) % field_size;
            gen_poly[0] = alpha_to[log0];
            root += FEC_PRIM;
        }
        for coeff in &mut gen_poly {
            *coeff = index_of[usize::from(*coeff)];
        }

        Ok(Self {
            field_size,
            zero_sym,
            num_roots: roots,
            alpha_to,
            index_of,
            gen_poly,
        })
    }

    pub fn encode(&self, data: &[u8], parity: &mut [u8]) {
        if parity.len() < self.num_roots {
            return;
        }
        parity[..self.num_roots].fill(0);
        for &sym in data {
            let feedback = self.index_of[usize::from(sym ^ parity[0])];
            if feedback != self.zero_sym {
                for root_idx in 1..self.num_roots {
                    let gen_idx = (usize::from(feedback)
                        + usize::from(self.gen_poly[self.num_roots - root_idx]))
                        % self.field_size;
                    parity[root_idx] ^= self.alpha_to[gen_idx];
                }
            }
            parity.copy_within(1..self.num_roots, 0);
            parity[self.num_roots - 1] = if feedback != self.zero_sym {
                let gen0_idx =
                    (usize::from(feedback) + usize::from(self.gen_poly[0])) % self.field_size;
                self.alpha_to[gen0_idx]
            } else {
                0
            };
        }
    }
}

pub fn fec_rs_dimensions(
    covered_size: u64,
    num_roots: u32,
    block_size: u64,
) -> AvbResult<(u64, u64, u64)> {
    if !(FEC_MIN_ROOTS..=FEC_MAX_ROOTS).contains(&num_roots)
        || block_size == 0
        || !block_size.is_multiple_of(512)
    {
        return Err(AvbError::InvalidArg);
    }
    let rsn = (FEC_RSM as u64) - u64::from(num_roots);
    let blocks = covered_size.div_ceil(block_size);
    let rounds = blocks.div_ceil(rsn);
    let fec_bytes = rounds
        .checked_mul(block_size)
        .and_then(|val| val.checked_mul(u64::from(num_roots)))
        .ok_or(AvbError::InvalidArg)?;
    Ok((blocks, rounds, fec_bytes))
}

/// Compute upper-bound FEC reservation size matching Android fec --print-fec-size.
pub fn fec_calc_max_data_size(image_size: u64, num_roots: u32, block_size: u64) -> AvbResult<u64> {
    let (_, _, fec_bytes) = fec_rs_dimensions(image_size, num_roots, block_size)?;
    let with_margin = fec_bytes
        .checked_add(block_size)
        .ok_or(AvbError::InvalidArg)?;
    Ok(round_up_u64(with_margin, block_size))
}

/// Encode dm-verity interleaved Reed-Solomon FEC parity covering [0..covered_size).
pub fn fec_encode_interleaved_stream<ReadAt>(
    read_at: &ReadAt,
    covered_size: u64,
    num_roots: u32,
    block_size: u64,
) -> AvbResult<Vec<u8>>
where
    ReadAt: Fn(u64, &mut [u8]) -> AvbResult<()> + Sync,
{
    let codec = RsCodec::new(num_roots)?;
    let (_, rounds, fec_bytes) = fec_rs_dimensions(covered_size, num_roots, block_size)?;
    let rsn = (FEC_RSM as u64) - u64::from(num_roots);
    let rsn_usize = rsn as usize;
    let roots_usize = num_roots as usize;
    let bsize_usize = usize::try_from(block_size).map_err(|_| AvbError::InvalidArg)?;
    let round_out_len = bsize_usize * roots_usize;
    let round_cols_len = rsn_usize
        .checked_mul(bsize_usize)
        .ok_or(AvbError::InvalidArg)?;

    let total_out_len = usize::try_from(fec_bytes).map_err(|_| AvbError::InvalidArg)?;
    let mut out = vec![0_u8; total_out_len];

    out.par_chunks_mut(round_out_len).enumerate().try_for_each(
        |(round_idx, round_out)| -> AvbResult<()> {
            let round_u64 = round_idx as u64;
            let mut sym_columns = vec![0_u8; round_cols_len];

            // For rs_offset = round * rsn * block_size + sym_idx, dm-verity's interleave
            // simplifies to (round + sym_idx * rounds) * block_size.
            for (sym_idx, column) in sym_columns.chunks_exact_mut(bsize_usize).enumerate() {
                let phys_off = (sym_idx as u64)
                    .checked_mul(rounds)
                    .and_then(|off| off.checked_add(round_u64))
                    .and_then(|blk| blk.checked_mul(block_size))
                    .ok_or(AvbError::InvalidArg)?;
                if phys_off < covered_size {
                    let valid_len = usize::try_from((covered_size - phys_off).min(block_size))
                        .map_err(|_| AvbError::InvalidArg)?;
                    read_at(phys_off, &mut column[..valid_len])?;
                }
            }

            let mut rs_codeword = vec![0_u8; rsn_usize];
            let mut parity = vec![0_u8; roots_usize];
            for byte_idx in 0..bsize_usize {
                for sym_idx in 0..rsn_usize {
                    rs_codeword[sym_idx] = sym_columns[sym_idx * bsize_usize + byte_idx];
                }
                codec.encode(&rs_codeword, &mut parity);
                let dst_off = byte_idx * roots_usize;
                round_out[dst_off..dst_off + roots_usize].copy_from_slice(&parity);
            }
            Ok(())
        },
    )?;

    Ok(out)
}

/// Verify that interleaved RS parity in fec_data matches read_at(0..covered_size).
pub fn fec_verify_interleaved_stream<ReadAt>(
    read_at: &ReadAt,
    covered_size: u64,
    num_roots: u32,
    block_size: u64,
    fec_data: &[u8],
) -> AvbResult<()>
where
    ReadAt: Fn(u64, &mut [u8]) -> AvbResult<()> + Sync,
{
    let expected = fec_encode_interleaved_stream(read_at, covered_size, num_roots, block_size)?;
    if expected != fec_data {
        return Err(AvbError::CorruptData);
    }
    Ok(())
}
