//! CLI entry point for qhen_pup_decrypt.

use std::process::ExitCode;

use clap::Parser;
use qhen_pup_decrypt::cli::{Cli, derive_output_path};
use qhen_pup_decrypt::secsrv::run_decrypt;

fn run() -> Result<(), String> {
    let cli = Cli::parse();
    let out = derive_output_path(&cli.input, cli.output.as_deref());
    run_decrypt(&cli.input, &out)
}

fn main() -> ExitCode {
    if let Err(err) = run() {
        eprintln!("[-] {err}");
        return ExitCode::FAILURE;
    }
    ExitCode::SUCCESS
}
