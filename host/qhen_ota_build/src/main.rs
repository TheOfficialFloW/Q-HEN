use std::process::ExitCode;

fn main() -> ExitCode {
    match qhen_ota_build::cli::run_cli() {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("[-] {err:#}");
            ExitCode::FAILURE
        }
    }
}
