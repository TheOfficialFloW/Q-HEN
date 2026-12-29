//! CLI options and host networking constants for `qhen_serve`.

use std::path::PathBuf;

use clap::{Parser, ValueEnum};

pub const TARGET_HOSTS: &[&str] = &["playstation.com"];
pub const SIGNIN_HOST: &str = "ca.account.sony.com";
pub const BLOCKED_HOSTS: &[&str] = &["bugsnag.com", "telemetry-web.api.playstation.com"];
pub const UPSTREAM_DNS: &[&str] = &["8.8.8.8", "8.8.4.4"];

pub const AP_CON_NAME: &str = "portal-mitm-ap";
pub const AP_GATEWAY_CIDR: &str = "10.42.0.1/24";
pub const AP_GATEWAY_IP: &str = "10.42.0.1";
pub const AP_SUBNET_CIDR: &str = "10.42.0.0/24";
pub const MITM_PORT: u16 = 8080;
pub const DEFAULT_WEB_DIR: &str = "web";

/// How `ca.account.sony.com` sign-in requests are handled.
#[derive(ValueEnum, Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum SigninMode {
    /// Serve the exploit page on the PSN OAuth sign-in WebView start URL.
    #[default]
    Page,
    /// Refuse sign-in requests with a 400 invalid_grant JSON response.
    Refuse,
}

#[derive(Parser, Debug, Clone)]
#[command(
    name = "qhen_serve",
    about = "Start a Wi-Fi AP or standalone HTTP/HTTPS proxy with eMudhra MITM for PlayStation Portal Q-HEN"
)]
pub struct Cli {
    #[arg(
        long = "proxy",
        conflicts_with = "password",
        help = "Run as a standalone HTTP/HTTPS proxy without creating a Wi-Fi AP"
    )]
    pub proxy: bool,

    #[arg(
        short = 'p',
        long = "port",
        default_value_t = MITM_PORT,
        help = "MITM listen port (AP transparent mode or --proxy mode)"
    )]
    pub port: u16,

    #[arg(
        short = 'i',
        long = "iface",
        help = "Network interface for hosting the AP (auto-detected if omitted) or binding in --proxy mode"
    )]
    pub iface: Option<String>,

    #[arg(
        short = 'w',
        long = "web-dir",
        default_value = DEFAULT_WEB_DIR,
        help = "Directory of static web assets to serve"
    )]
    pub web_dir: PathBuf,

    #[arg(
        long = "signin",
        value_enum,
        default_value_t = SigninMode::Page,
        help = "Sign-in WebView handling on ca.account.sony.com (page or refuse)"
    )]
    pub signin: SigninMode,

    #[arg(long = "ssid", default_value = "Q-HEN", help = "Wi-Fi AP SSID")]
    pub ssid: String,

    #[arg(
        long = "password",
        help = "Optional WPA-PSK passphrase (open AP if omitted)"
    )]
    pub password: Option<String>,

    #[arg(
        short = 'l',
        long = "log-file",
        help = "Also append timestamped session logs to this file"
    )]
    pub log_file: Option<PathBuf>,
}
