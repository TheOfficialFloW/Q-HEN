//! Integration tests for the `bengal` platform PUP policy (`dwc.dl.playstation.net`).

use std::fs;
use std::io::{Read, Write};
use std::net::{Shutdown, SocketAddr, TcpStream};

use qhen_serve::cli::SigninMode;
use qhen_serve::mitm::{MitmConfig, build_mitmdump_args};
use qhen_serve::platform::{BENGAL, profile_for_pup_host};
use qhen_serve::pup::{PupDecision, evaluate_pup_url, infer_update_versions_from_pup};
use qhen_serve::server::AssetServer;
use tempfile::tempdir;

fn send_raw_http(addr: SocketAddr, request: &str) -> String {
    let mut stream = TcpStream::connect(addr).unwrap();
    stream.write_all(request.as_bytes()).unwrap();
    stream.flush().unwrap();
    stream.shutdown(Shutdown::Write).unwrap();
    let mut response = String::new();
    stream.read_to_string(&mut response).unwrap();
    response
}

#[test]
fn bengal_profile_enforces_dwc_6_0_0_ceiling() {
    assert_eq!(BENGAL.name, "bengal");
    assert_eq!(BENGAL.pup_guard_hosts, &["dwc.dl.playstation.net"]);
    assert_eq!(BENGAL.max_pup_version, (6, 0, 0));
    assert_eq!(
        profile_for_pup_host("dwc.dl.playstation.net"),
        Some(&BENGAL)
    );

    let allowed_delta = "https://dwc.dl.playstation.net/dwc/prod/93rM7fmPV1EsxjyZBXguAQ0nONHDbiLJ/package/2025_1024/1b1259733d105db1361c8af5e38a068654cb89e82329519f16178a21c467a038/PS_Portal_remote_player_5.0.0_to_6.0.0.pup";
    assert_eq!(
        infer_update_versions_from_pup(allowed_delta),
        Some((Some("5.0.0".to_owned()), "6.0.0".to_owned()))
    );
    assert_eq!(
        evaluate_pup_url(allowed_delta),
        PupDecision::Allow {
            target_version: "6.0.0".to_owned(),
            max_version: "6.0.0".to_owned(),
        }
    );

    assert_eq!(
        evaluate_pup_url(
            "https://dwc.dl.playstation.net/dwc/prod/M1/PS_Portal_remote_player_6.0.0.pup"
        ),
        PupDecision::Allow {
            target_version: "6.0.0".to_owned(),
            max_version: "6.0.0".to_owned(),
        }
    );

    assert_eq!(
        evaluate_pup_url(
            "https://dwc.dl.playstation.net/dwc/prod/M1/PS_Portal_remote_player_6.0.0_to_6.0.1.pup"
        ),
        PupDecision::Block {
            target_version: Some("6.0.1".to_owned()),
            max_version: Some("6.0.0".to_owned()),
        }
    );

    assert_eq!(
        evaluate_pup_url(
            "https://dwc.dl.playstation.net/dwc/prod/M1/PS_Portal_remote_player_7.3.0_to_8.0.0.pup"
        ),
        PupDecision::Block {
            target_version: Some("8.0.0".to_owned()),
            max_version: Some("6.0.0".to_owned()),
        }
    );
}

#[test]
fn mitm_args_and_server_enforce_bengal_dwc_policy() {
    let args = build_mitmdump_args(&MitmConfig {
        conf_dir: "/tmp/conf".into(),
        listen_host: None,
        port: 8080,
        asset_server_port: 41234,
        proxy: false,
        signin: SigninMode::Page,
    });
    let allow_idx = args.iter().position(|arg| arg == "--allow-hosts").unwrap();
    assert!(args[allow_idx + 1].contains(r"dwc\.dl\.playstation\.net"));

    let dir = tempdir().unwrap();
    let log_file = dir.path().join("bengal.log");
    let server = AssetServer::spawn(None, Some(log_file.clone()), false).unwrap();

    let allow_resp = send_raw_http(
        server.addr(),
        "GET /__pup?url=https%3A%2F%2Fdwc.dl.playstation.net%2Fdwc%2Fprod%2FM1%2FPS_Portal_remote_player_5.0.0_to_6.0.0.pup HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert!(allow_resp.starts_with("HTTP/1.1 200 OK\r\n"));

    let block_resp = send_raw_http(
        server.addr(),
        "GET /__pup?url=https%3A%2F%2Fdwc.dl.playstation.net%2Fdwc%2Fprod%2FM1%2FPS_Portal_remote_player_7.3.0_to_8.0.0.pup HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n",
    );
    assert!(block_resp.starts_with("HTTP/1.1 403 Forbidden\r\n"));

    drop(server);
    let log_text = fs::read_to_string(&log_file).unwrap();
    assert!(log_text.contains(
        "[+] Allowing PUP targeting firmware 6.0.0 (max 6.0.0): https://dwc.dl.playstation.net/dwc/prod/M1/PS_Portal_remote_player_5.0.0_to_6.0.0.pup\n"
    ));
    assert!(log_text.contains(
        "[!] Blocked PUP targeting firmware 8.0.0 (max 6.0.0): https://dwc.dl.playstation.net/dwc/prod/M1/PS_Portal_remote_player_7.3.0_to_8.0.0.pup\n"
    ));
}
