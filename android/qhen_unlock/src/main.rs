//! PlayStation Portal dual-slot Q-HEN installer and AVB signer CLI.

use std::process::ExitCode;

use clap::Parser;
use qhen_sys::{WakeLock, geteuid, read_prop};
use qhen_unlock::cli::Cli;
use qhen_unlock::platform::{UnlockBackend, validate_live_platform};

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    if geteuid() != 0 {
        return Err("qhen_unlock requires root (uid 0)".to_owned());
    }
    let vendor_device = read_prop("ro.product.vendor.device");
    let platform = validate_live_platform(Some(&vendor_device))?;
    let mutating = cli.install && !cli.dry_run;
    let _wake = WakeLock::acquire_if(mutating, "qhen_unlock");
    (UnlockBackend::for_platform(platform).run)(&cli)
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        eprintln!("[-] {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
