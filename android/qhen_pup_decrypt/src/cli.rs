//! CLI argument parsing and output .zip path resolution.

use std::path::{Path, PathBuf};

use clap::Parser;

#[derive(Parser, Debug)]
#[command(
    name = "qhen_pup_decrypt",
    about = "PlayStation Portal PUP decryptor via libSecSrvWrapper.so (supports local files and \
             on-the-fly HTTP/HTTPS URL streaming)"
)]
pub struct Cli {
    #[arg(
        short = 'i',
        long,
        value_name = "INPUT",
        help = "Input .pup file path or http(s):// PUP URL"
    )]
    pub input: String,

    #[arg(
        short = 'o',
        long,
        value_name = "PATH",
        help = "Output decrypted .zip file path"
    )]
    pub output: Option<PathBuf>,
}

pub fn is_url(source: &str) -> bool {
    source
        .get(..7)
        .is_some_and(|p| p.eq_ignore_ascii_case("http://"))
        || source
            .get(..8)
            .is_some_and(|p| p.eq_ignore_ascii_case("https://"))
}

fn swap_pup_suffix_to_zip(name: &str) -> String {
    if name.len() > 4 && name[name.len() - 4..].eq_ignore_ascii_case(".pup") {
        format!("{}.zip", &name[..name.len() - 4])
    } else {
        format!("{name}.zip")
    }
}

pub fn derive_output_path(input: &str, explicit: Option<&Path>) -> PathBuf {
    if let Some(out) = explicit {
        return out.to_path_buf();
    }
    if is_url(input) {
        let stripped = input.split(['#', '?']).next().unwrap_or(input);
        let url_path = stripped
            .split_once("://")
            .and_then(|(_, rest)| rest.split_once('/').map(|(_, p)| p))
            .unwrap_or("");
        let base_name = url_path
            .rsplit('/')
            .find(|s| !s.is_empty())
            .unwrap_or("output.pup");
        return PathBuf::from(swap_pup_suffix_to_zip(base_name));
    }
    PathBuf::from(swap_pup_suffix_to_zip(input))
}
