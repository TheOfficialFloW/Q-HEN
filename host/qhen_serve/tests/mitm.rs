//! Integration tests for `mitmdump` argument and rule construction.

use std::path::PathBuf;

use qhen_serve::cli::SigninMode;
use qhen_serve::mitm::{
    MitmConfig, PUP_WATCH_ADDON_NAME, build_allow_hosts_regex, build_blocked_hosts_regex,
    build_map_remote_rules, build_mitmdump_args, render_pup_watch_addon,
};

#[test]
fn allow_hosts_and_map_remote_rules_escape_dots() {
    let hosts = &["playstation.com", "dwc.dl.playstation.net"];
    assert_eq!(
        build_allow_hosts_regex(hosts),
        r"(?i)^(?:(?:.+\.)?(?:playstation\.com|dwc\.dl\.playstation\.net)(?::\d+)?|[^:]+:80)$"
    );

    let page_rules = build_map_remote_rules(&["playstation.com"], 41234, SigninMode::Page);
    assert_eq!(page_rules.len(), 6);
    assert!(page_rules[0].contains("/_report"));
    assert!(page_rules[0].contains(r"ca\.account\.sony\.com"));
    assert!(page_rules[0].ends_with("#http://127.0.0.1:41234\\2"));
    assert!(page_rules[1].starts_with('@'));
    assert!(page_rules[1].contains(r"dwc\.dl\.playstation\.net"));
    assert!(page_rules[1].contains(r"ca\.account\.sony\.com"));
    assert!(page_rules[1].contains(r"\.(?:js|mjs|wasm|json|css|bin|so|png|webp|svg|ico|txt)"));
    assert!(page_rules[1].ends_with("@http://127.0.0.1:41234\\2"));
    assert!(page_rules[2].starts_with("#~hq ^accept:.*text/html#"));
    assert!(page_rules[2].ends_with("#http://127.0.0.1:41234/__page/\\1\\2"));
    assert!(page_rules[3].starts_with("#~m ^GET$#"));
    assert!(page_rules[3].ends_with("#http://127.0.0.1:41234/__page/\\1/\\2"));
    assert!(page_rules[4].starts_with("#~m ^GET$#"));
    assert!(page_rules[4].contains(r"ca\.account\.sony\.com"));
    assert!(page_rules[4].contains(r"/api/authz/v3/oauth/authorize"));
    assert!(page_rules[4].ends_with("#http://127.0.0.1:41234/__page/\\1\\2"));
    assert!(page_rules[5].starts_with("#~m ^HEAD$#"));
    assert!(page_rules[5].contains(r"ca\.account\.sony\.com"));

    let refuse_rules = build_map_remote_rules(&["playstation.com"], 41234, SigninMode::Refuse);
    assert_eq!(refuse_rules.len(), 4);
    assert!(
        refuse_rules
            .iter()
            .all(|rule| !rule.contains(r"ca\.account\.sony\.com"))
    );
}

#[test]
fn builds_transparent_emudhra_args() {
    let config = MitmConfig {
        conf_dir: PathBuf::from("/tmp/conf"),
        listen_host: None,
        port: 8080,
        asset_server_port: 41234,
        proxy: false,
        signin: SigninMode::Page,
    };
    let args = build_mitmdump_args(&config);
    assert!(args.contains(&"--mode".to_owned()));
    assert!(args.contains(&"transparent".to_owned()));
    assert!(args.contains(&"--showhost".to_owned()));
    assert!(args.contains(&"--emudhra".to_owned()));
    assert!(args.contains(&"upstream_cert=false".to_owned()));
    assert!(!args.contains(&"stream_large_bodies=10m".to_owned()));
    assert!(args.contains(&"connection_strategy=lazy".to_owned()));
    assert!(args.contains(&"termlog_verbosity=warn".to_owned()));

    let script_idx = args
        .iter()
        .position(|arg| arg == "-s")
        .expect("missing -s addon arg");
    assert_eq!(
        args[script_idx + 1],
        format!("/tmp/conf/{PUP_WATCH_ADDON_NAME}")
    );

    let addon_src = render_pup_watch_addon(41234, 8080);
    assert!(addon_src.contains("http://127.0.0.1:41234"));
    assert!(addon_src.contains("PROXY_PORT = 8080"));
    assert!(addon_src.contains("def _is_self_proxy("));
    assert!(addon_src.contains("SIGNIN_HOST = \"ca.account.sony.com\""));
    assert!(addon_src.contains("SSO_REFUSED_BODY"));
    assert!(addon_src.contains("def _check_pup_allowed("));
    assert!(addon_src.contains("/__pup?"));
    assert!(addon_src.contains("/__req"));
    assert!(addon_src.contains("/__client"));
    assert!(addon_src.contains("def http_connect("));
    assert!(addon_src.contains("def next_layer("));
    assert!(addon_src.contains("class _DropLayer("));
    assert!(addon_src.contains(r"bugsnag\.com"));
    assert!(addon_src.contains(r"telemetry-web\.api\.playstation\.com"));
    assert!(addon_src.contains("def tls_failed_client("));
    assert!(addon_src.contains("TLS passthrough:"));
    assert!(addon_src.contains("lower_path.endswith(\"/info.json\")"));
    assert!(addon_src.contains("lower_path.endswith(\".pup\")"));
    assert!(addon_src.contains("X-QHen-Client"));

    let allow_idx = args
        .iter()
        .position(|arg| arg == "--allow-hosts")
        .expect("missing --allow-hosts");
    let allow_val = &args[allow_idx + 1];
    assert!(allow_val.contains(r"playstation\.com"));
    assert!(allow_val.contains(r"ca\.account\.sony\.com"));
    assert!(allow_val.contains(r"dwc\.dl\.playstation\.net"));
    assert!(allow_val.contains(r"[^:]+:80"));

    let map_rules: Vec<&String> = args
        .windows(2)
        .filter_map(|pair| (pair[0] == "--map-remote").then_some(&pair[1]))
        .collect();
    assert_eq!(map_rules.len(), 6);
    assert!(map_rules[0].contains("/_report"));
    assert!(map_rules[1].ends_with("@http://127.0.0.1:41234\\2"));
    assert!(map_rules[4].contains(r"ca\.account\.sony\.com"));
    assert!(map_rules[5].contains(r"ca\.account\.sony\.com"));
}

#[test]
fn builds_regular_proxy_emudhra_args() {
    let config = MitmConfig {
        conf_dir: PathBuf::from("/tmp/conf"),
        listen_host: Some("192.168.1.94".into()),
        port: 9090,
        asset_server_port: 41234,
        proxy: true,
        signin: SigninMode::Refuse,
    };
    let args = build_mitmdump_args(&config);
    assert!(args.windows(2).any(|pair| pair == ["--mode", "regular"]));
    assert!(args.windows(2).any(|pair| pair == ["-p", "9090"]));
    assert!(
        args.windows(2)
            .any(|pair| pair == ["--listen-host", "192.168.1.94"])
    );
    assert!(!args.contains(&"transparent".to_owned()));
    assert!(args.contains(&"--emudhra".to_owned()));
    assert!(args.contains(&"--allow-hosts".to_owned()));
}

#[test]
fn builds_blocked_hosts_regex_for_subdomains_and_ports() {
    let regex = build_blocked_hosts_regex(&["bugsnag.com", "telemetry-web.api.playstation.com"]);
    assert_eq!(
        regex,
        r"(?i)^(?:.+\.)?(?:bugsnag\.com|telemetry-web\.api\.playstation\.com)(?::\d+)?$"
    );
}
