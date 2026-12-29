//! PlayStation Portal dual-slot Q-HEN installer and AVB signer library.

pub mod avb_verify;
pub mod cli;
pub(crate) mod common;
pub mod install;
pub mod platform;
pub mod slot_set;
pub mod status;

/// Reason written into the recovery --wipe_data BCB in misc.
pub const WIPE_DATA_BCB_REASON: &str = "qhen_unlock";
