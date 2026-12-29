//! CLI entry point for qhen_validate.

use std::process::ExitCode;

use anyhow::Result;
use clap::Parser;
use qhen_validate::checks;
use qhen_validate::cli::Cli;
use qhen_validate::validator::Validator;

fn run(cli: Cli) -> Result<ExitCode> {
    let mut validator = Validator::new(cli.serial);
    checks::run_all(&mut validator)?;
    Ok(validator.print_summary())
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    match run(cli) {
        Ok(code) => code,
        Err(err) => {
            eprintln!("[-] {err:#}");
            ExitCode::FAILURE
        }
    }
}
