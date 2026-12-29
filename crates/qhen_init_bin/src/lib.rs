//! Embedded static aarch64-unknown-linux-musl PID 1 /init ELF binary.

pub const QHEN_INIT_BIN: &[u8] = include_bytes!(env!("QHEN_INIT_BIN"));
