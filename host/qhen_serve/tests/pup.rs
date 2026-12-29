//! Integration tests for generic `.pup` filename version parsing.

use qhen_serve::pup::{
    PupDecision, evaluate_pup_url, infer_target_version_from_pup, infer_update_versions_from_pup,
};

#[test]
fn parses_pup_target_versions() {
    assert_eq!(
        infer_update_versions_from_pup("http://example.com/pkg/firmware_6.0.0.pup"),
        Some((None, "6.0.0".to_owned()))
    );
    assert_eq!(
        infer_update_versions_from_pup("http://example.com/pkg/firmware_5.0.0_to_6.0.0.pup"),
        Some((Some("5.0.0".to_owned()), "6.0.0".to_owned()))
    );
    assert_eq!(
        infer_update_versions_from_pup("http://example.com/pkg/firmware-1.0.0-to-2.0.0.pup"),
        Some((Some("1.0.0".to_owned()), "2.0.0".to_owned()))
    );
    assert_eq!(
        infer_update_versions_from_pup(
            "http://example.com/pkg/firmware_5.0.0_to_5.1.0.pup?token=abc"
        ),
        Some((Some("5.0.0".to_owned()), "5.1.0".to_owned()))
    );
    assert_eq!(
        infer_target_version_from_pup("http://example.com/firmware_8.0.0.pup#frag"),
        Some("8.0.0".to_owned())
    );
    assert_eq!(
        infer_target_version_from_pup("http://example.com/firmware_06.0.0.pup"),
        None
    );
    assert_eq!(
        infer_target_version_from_pup("http://example.com/firmware_6.00.0.pup"),
        None
    );
    assert_eq!(
        infer_target_version_from_pup("http://example.com/firmware_5.0.0-.pup"),
        None
    );
    assert_eq!(
        infer_target_version_from_pup("http://example.com/pkg/info.json"),
        None
    );
    assert_eq!(
        infer_target_version_from_pup("example.com/pkg/firmware_7.3.0_to_8.0.0.pup?token=abc"),
        Some("8.0.0".to_owned())
    );
    assert_eq!(
        infer_target_version_from_pup("example.com/pkg/firmware_9.0.0-beta2.pup"),
        Some("9.0.0-beta2".to_owned())
    );
    assert_eq!(
        infer_target_version_from_pup("example.com/firmware_unknown.pup"),
        None
    );
    assert_eq!(
        infer_target_version_from_pup("https://example.com/firmware_6.0.0.PUP"),
        Some("6.0.0".to_owned())
    );
}

#[test]
fn blocks_unknown_pup_hosts() {
    assert_eq!(
        evaluate_pup_url("https://unknown.example.com/firmware_6.0.0.pup"),
        PupDecision::Block {
            target_version: Some("6.0.0".to_owned()),
            max_version: None,
        }
    );
    assert_eq!(
        evaluate_pup_url("https://unknown.example.com/firmware_unknown.pup"),
        PupDecision::Block {
            target_version: None,
            max_version: None,
        }
    );
}
