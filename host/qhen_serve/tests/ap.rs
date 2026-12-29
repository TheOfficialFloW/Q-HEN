//! Integration tests for `dnsmasq` config handling, firewall rules, and timestamps.

use std::fs;
use std::os::unix::fs::PermissionsExt;

use qhen_serve::ap::{
    DnsmasqPaths, build_firewall_rules, detect_wifi_iface_in, install_dnsmasq_config,
    is_conflicting_dnsmasq_config, render_dnsmasq_config, restore_dnsmasq_config,
};
use qhen_serve::log::{format_hms_timestamp, format_iso_timestamp};
use tempfile::tempdir;

#[test]
fn detects_conflicting_dnsmasq_directives() {
    assert!(is_conflicting_dnsmasq_config("address=/#/10.42.0.1\n"));
    assert!(is_conflicting_dnsmasq_config("   address=/#/127.0.0.1\n"));
    assert!(is_conflicting_dnsmasq_config("no-resolv\n"));
    assert!(is_conflicting_dnsmasq_config("  no-resolv # comment\n"));
    assert!(is_conflicting_dnsmasq_config("no-resolv\r\n"));

    assert!(!is_conflicting_dnsmasq_config("# no-resolv\n"));
    assert!(!is_conflicting_dnsmasq_config("# address=/#/10.42.0.1\n"));
    assert!(!is_conflicting_dnsmasq_config("no-resolv-custom\n"));
    assert!(!is_conflicting_dnsmasq_config("no-resolv_extra\n"));
    assert!(!is_conflicting_dnsmasq_config("no-resolv2\n"));
    assert!(!is_conflicting_dnsmasq_config("server=1.1.1.1\n"));
    assert!(!is_conflicting_dnsmasq_config(
        "address=/example.com/1.2.3.4\n"
    ));
}

#[test]
fn renders_dnsmasq_config() {
    let rendered = render_dnsmasq_config(&["8.8.8.8", "1.1.1.1"]);
    assert!(rendered.contains("no-resolv\n"));
    assert!(!rendered.contains("log-queries"));
    assert!(rendered.contains("server=8.8.8.8\n"));
    assert!(rendered.contains("server=1.1.1.1\n"));
    assert_eq!(rendered.matches("server=").count(), 2);
    assert!(rendered.contains("address=/bugsnag.com/\n"));
    assert!(rendered.contains("address=/telemetry-web.api.playstation.com/\n"));
}

#[test]
fn firewall_rules_match_transparent_mode_and_ordering() {
    let rules = build_firewall_rules("wlan0", 8080);

    let forward_accept_idx = rules
        .iter()
        .position(|rule| {
            rule.table == "filter"
                && rule.chain == "FORWARD"
                && rule.spec == ["-i", "wlan0", "-j", "ACCEPT"]
        })
        .unwrap();
    let quic_reject_idx = rules
        .iter()
        .position(|rule| {
            rule.table == "filter"
                && rule.chain == "FORWARD"
                && rule.insert
                && rule.spec.contains(&"udp".to_owned())
                && rule.spec.contains(&"443".to_owned())
                && rule.spec.contains(&"REJECT".to_owned())
        })
        .unwrap();
    assert!(quic_reject_idx > forward_accept_idx);

    for dport in ["80", "443"] {
        let redirect = rules
            .iter()
            .find(|rule| {
                rule.table == "nat"
                    && rule.chain == "PREROUTING"
                    && rule.spec.contains(&dport.to_owned())
                    && rule.spec.contains(&"REDIRECT".to_owned())
            })
            .unwrap();
        assert!(!redirect.insert);
        assert_eq!(
            redirect.apply_args(),
            vec![
                "-t",
                "nat",
                "-A",
                "PREROUTING",
                "-i",
                "wlan0",
                "-p",
                "tcp",
                "--dport",
                dport,
                "-j",
                "REDIRECT",
                "--to-port",
                "8080",
            ]
        );
        assert_eq!(
            redirect.delete_args(),
            vec![
                "-t",
                "nat",
                "-D",
                "PREROUTING",
                "-i",
                "wlan0",
                "-p",
                "tcp",
                "--dport",
                dport,
                "-j",
                "REDIRECT",
                "--to-port",
                "8080",
            ]
        );
    }

    let first = &rules[0];
    assert!(first.insert);
    assert_eq!(
        &first.apply_args()[..5],
        ["-t", "filter", "-I", "INPUT", "1"]
    );
    assert_eq!(&first.delete_args()[..4], ["-t", "filter", "-D", "INPUT"]);
}

#[test]
fn install_and_restore_dnsmasq_config_round_trip() {
    let dir = tempdir().unwrap();
    let paths = DnsmasqPaths {
        conf_dir: dir.path().join("dnsmasq-shared.d"),
        conf_name: "99-portal-mitm.conf".to_owned(),
        backup_dir: dir.path().join("backup"),
    };
    fs::create_dir_all(&paths.conf_dir).unwrap();

    let conflict_wild = paths.conf_dir.join("10-captive.conf");
    let conflict_noresolv = paths.conf_dir.join("20-noresolv.conf");
    let benign = paths.conf_dir.join("30-benign.conf");
    let ignored_ext = paths.conf_dir.join("40-note.txt");

    fs::write(&conflict_wild, "address=/#/10.42.0.1\n").unwrap();
    fs::write(&conflict_noresolv, "no-resolv\nserver=9.9.9.9\n").unwrap();
    fs::write(&benign, "domain-needed\n").unwrap();
    fs::write(&ignored_ext, "no-resolv\n").unwrap();

    let mut moved = install_dnsmasq_config(&paths, &["8.8.8.8"]).unwrap();
    moved.sort();
    assert_eq!(moved, vec!["10-captive.conf", "20-noresolv.conf"]);

    assert!(!conflict_wild.exists());
    assert!(!conflict_noresolv.exists());
    assert!(benign.is_file());
    assert!(ignored_ext.is_file());
    assert!(paths.conf_file().is_file());
    assert!(paths.backup_dir.join("10-captive.conf").is_file());
    assert!(paths.backup_dir.join("20-noresolv.conf").is_file());

    restore_dnsmasq_config(&paths, true, &moved);
    assert!(!paths.conf_file().exists());
    assert!(conflict_wild.is_file());
    assert!(conflict_noresolv.is_file());
    assert!(benign.is_file());
    assert!(!paths.backup_dir.exists());

    // Pre-existing conf_file directory causes write failure; moved files must roll back.
    fs::create_dir_all(paths.conf_file()).unwrap();
    assert!(install_dnsmasq_config(&paths, &["8.8.8.8"]).is_err());
    assert!(conflict_wild.is_file());
    assert!(conflict_noresolv.is_file());
    let _ = fs::remove_dir(paths.conf_file());
    let _ = fs::set_permissions(&paths.conf_dir, fs::Permissions::from_mode(0o755));
}

#[test]
fn timestamp_formats_have_expected_shape() {
    let hms = format_hms_timestamp();
    assert_eq!(hms.len(), 8);
    assert_eq!(&hms[2..3], ":");
    assert_eq!(&hms[5..6], ":");

    let iso = format_iso_timestamp();
    assert_eq!(iso.len(), 19);
    assert_eq!(&iso[4..5], "-");
    assert_eq!(&iso[7..8], "-");
    assert_eq!(&iso[10..11], "T");
    assert_eq!(&iso[13..14], ":");
    assert_eq!(&iso[16..17], ":");
}

#[test]
fn detects_wifi_iface_in_sysfs_dir() {
    let dir = tempdir().unwrap();
    fs::create_dir_all(dir.path().join("lo")).unwrap();
    fs::create_dir_all(dir.path().join("eth0")).unwrap();
    let err = detect_wifi_iface_in(dir.path()).unwrap_err().to_string();
    assert!(err.contains("No wireless interface"));

    fs::create_dir_all(dir.path().join("wlx001122/wireless")).unwrap();
    assert_eq!(detect_wifi_iface_in(dir.path()).unwrap(), "wlx001122");

    fs::create_dir_all(dir.path().join("wlan0/phy80211")).unwrap();
    let err = detect_wifi_iface_in(dir.path()).unwrap_err().to_string();
    assert!(err.contains("wlan0, wlx001122"), "unexpected err: {err}");
}
