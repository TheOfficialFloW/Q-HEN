//! Isolated early-boot PID 1 NO_AVB unlock shim library for bengal (< 8.0.0) only.
//!
//! Kept strictly separate from the qhen_init and qhen_init_bin crates so normal
//! installed images never carry QSEECom, RPMB, or GPT-mutation code.

pub mod devinfo;
pub mod qsee;
pub mod unlock;
