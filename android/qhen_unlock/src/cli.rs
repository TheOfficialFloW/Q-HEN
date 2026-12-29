//! Command-line arguments for qhen_unlock.

use clap::{ArgGroup, Parser};

#[derive(Parser, Debug)]
#[command(
    name = "qhen_unlock",
    about = "PlayStation Portal dual-slot Q-HEN installer and AVB signer",
    override_usage = "qhen_unlock [OPTIONS] <--install|--status>",
    group = ArgGroup::new("action")
        .args(["install", "status"])
        .required(true)
        .multiple(false)
)]
pub struct Cli {
    #[arg(
        long,
        help = "Sync active slot to inactive slot, patch init_boot and recovery, sign AVB (rollback 0), and switch"
    )]
    pub install: bool,

    #[arg(long, help = "Inspect GPT, RPMB, and current slot install state")]
    pub status: bool,

    #[arg(
        long,
        conflicts_with_all = ["status"],
        help = "With --install, skip rebooting after installation completes"
    )]
    pub no_reboot: bool,

    #[arg(
        long,
        conflicts_with_all = ["status"],
        help = "With --install, always arm the recovery --wipe_data BCB in misc even when vbmeta_<cur> is already signed with testkey_rsa4096"
    )]
    pub wipe: bool,

    #[arg(
        long,
        conflicts_with_all = ["status"],
        help = "With --install, run full read-only preflight without writing"
    )]
    pub dry_run: bool,
}
