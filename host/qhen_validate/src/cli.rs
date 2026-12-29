//! Command-line arguments for qhen_validate.

use clap::Parser;

#[derive(Parser, Debug)]
#[command(
    name = "qhen_validate",
    about = "Validate PlayStation Portal Q-HEN subsystems"
)]
pub struct Cli {
    #[arg(
        short = 's',
        long,
        value_name = "SERIAL",
        help = "ADB device serial (e.g. localhost:5555)"
    )]
    pub serial: Option<String>,
}
