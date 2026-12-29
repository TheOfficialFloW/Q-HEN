//! Integration tests for `qhen_serve` CLI argument parsing.

use std::path::PathBuf;

use clap::Parser;
use qhen_serve::cli::{Cli, SigninMode};

#[test]
fn defaults_without_args() {
    let cli = Cli::try_parse_from(["qhen_serve"]).unwrap();
    assert!(!cli.proxy);
    assert_eq!(cli.port, 8080);
    assert_eq!(cli.iface, None);
    assert_eq!(cli.web_dir, PathBuf::from("web"));
    assert_eq!(cli.signin, SigninMode::Page);
    assert_eq!(cli.ssid, "Q-HEN");
    assert_eq!(cli.password, None);
    assert_eq!(cli.log_file, None);
}

#[test]
fn parses_optional_overrides() {
    let cli = Cli::try_parse_from([
        "qhen_serve",
        "-i",
        "wlan1",
        "-w",
        "/tmp/site",
        "--ssid",
        "MyAP",
        "--password",
        "secretpass",
        "-p",
        "8443",
        "-l",
        "/tmp/session.log",
    ])
    .unwrap();
    assert!(!cli.proxy);
    assert_eq!(cli.port, 8443);
    assert_eq!(cli.iface.as_deref(), Some("wlan1"));
    assert_eq!(cli.web_dir, PathBuf::from("/tmp/site"));
    assert_eq!(cli.ssid, "MyAP");
    assert_eq!(cli.password.as_deref(), Some("secretpass"));
    assert_eq!(cli.log_file, Some(PathBuf::from("/tmp/session.log")));

    let long_web = Cli::try_parse_from(["qhen_serve", "--web-dir", "/var/www"]).unwrap();
    assert_eq!(long_web.web_dir, PathBuf::from("/var/www"));

    let signin_refuse = Cli::try_parse_from(["qhen_serve", "--signin", "refuse"]).unwrap();
    assert_eq!(signin_refuse.signin, SigninMode::Refuse);
    let signin_page = Cli::try_parse_from(["qhen_serve", "--signin", "page"]).unwrap();
    assert_eq!(signin_page.signin, SigninMode::Page);

    let proxy = Cli::try_parse_from(["qhen_serve", "--proxy", "--port", "9090"]).unwrap();
    assert!(proxy.proxy);
    assert_eq!(proxy.port, 9090);

    let proxy_iface = Cli::try_parse_from(["qhen_serve", "--proxy", "-i", "wlan0"]).unwrap();
    assert!(proxy_iface.proxy);
    assert_eq!(proxy_iface.iface.as_deref(), Some("wlan0"));
    assert!(Cli::try_parse_from(["qhen_serve", "--proxy", "--password", "pw"]).is_err());
    assert!(Cli::try_parse_from(["qhen_serve", "--force"]).is_err());
}
