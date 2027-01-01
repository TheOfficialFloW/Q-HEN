//! Shared build property, init RC, SELinux, VINTF/MAC XML, WLAN INI, perf, and keylayout patchers
//! plus byte-preserving span-based XML helpers used by platform-specific patchers.

use std::borrow::Cow;
use std::collections::HashSet;
use std::ops::Range;
use std::path::Path;

use anyhow::{Context, Result, bail};
use qhen_avb::TESTKEY_X509_PEM;
use qhen_patch::apply_prop_overrides;
use qhen_sys::hex_encode;
use roxmltree::{Document, Node};

use crate::firmware::FirmwareSource;
use crate::gsi::config::{
    BUILD_PROP_OVERRIDES, COMMENTED_PLAT_PROPERTY_KEYS, QHEN_PROPERTY_CONTEXTS,
    QHEN_PROPERTY_CONTEXTS_MARKER, QHEN_SEPOLICY_CIL, QHEN_SEPOLICY_MARKER, QHEN_VERSION,
    normalize_lf,
};
use crate::ota::patch::{ADB_SEPOLICY_MARKER, patch_adb_sepolicy_cil_text};
use crate::ota::zip_sign::decode_pem_der;

const AB_OTA_PARTITIONS_KEY: &str = "ro.product.ab_ota_partitions";
// Copy stock security patch level into GSI build.prop files.
const COPIED_FIRMWARE_PROP_KEYS: &[&str] = &["ro.build.version.security_patch"];
const INIT_CONSOLE_TRIGGER: &str = "on init && property:ro.debuggable=1\n    start console\n";
const INIT_CONSOLE_DISABLED: &str = concat!(
    "on init && property:ro.debuggable=1\n",
    "    # Keep console disabled so SystemUI does not show the serial console warning.\n",
);
const INIT_PRE_UEVENTD_BEGIN: &str = "    # QHEN_PRE_UEVENTD_MOUNTS_BEGIN\n";
const INIT_PRE_UEVENTD_END: &str = "    # QHEN_PRE_UEVENTD_MOUNTS_END\n";
const INIT_START_UEVENTD_LINE: &str = "    start ueventd\n";
// WLAN INI keys forced to 0: no modem/IPA data path (vendor.ipacm stopped) and no firmware-log
// consumer (vendor.cnss_diag stopped).
const WCNSS_DISABLED_KEYS: &[&str] = &["gIPAConfig", "gEnablefwlog"];
const MEMPERFD_ENABLE_PROP_NAME: &str = "vendor.debug.enable.memperfd";
const DRM_HAL_NAME: &str = "android.hardware.drm";
const WFDHDCP_FQNAME_SUFFIX: &str = "/wfdhdcp";
const USB_DEVICE_OUTPUT_MIX_PORT: &str = "usb_device output";
const USB_DEVICE_INPUT_MIX_PORT: &str = "usb_device input";
const USB_OUTPUT_FLAG_FAST: &str = "AUDIO_OUTPUT_FLAG_FAST";
const USB_HEADSET_OUT_TAG: &str = "USB Headset Out";
const USB_HEADSET_IN_TAG: &str = "USB Headset In";

fn push_missing_usb_headset_device_ports(
    doc: &Document<'_>,
    bytes: &[u8],
    edits: &mut Vec<ByteEdit>,
) -> Result<()> {
    let device_ports = doc
        .descendants()
        .find(|node| node.has_tag_name("devicePorts"))
        .context("Missing <devicePorts> in usb_audio_policy_configuration.xml")?;

    let mut has_headset_out = false;
    let mut has_headset_in = false;
    for port in device_ports
        .children()
        .filter(|node| node.has_tag_name("devicePort"))
    {
        match port.attribute("tagName") {
            Some(USB_HEADSET_OUT_TAG) => {
                if has_headset_out {
                    bail!(
                        "Duplicate <devicePort tagName=\"USB Headset Out\"> in \
                         usb_audio_policy_configuration.xml"
                    );
                }
                if port.attribute("type") != Some("AUDIO_DEVICE_OUT_USB_HEADSET")
                    || port.attribute("role") != Some("sink")
                {
                    bail!(
                        "Unexpected attributes on <devicePort tagName=\"USB Headset Out\"> in \
                         usb_audio_policy_configuration.xml"
                    );
                }
                has_headset_out = true;
            }
            Some(USB_HEADSET_IN_TAG) => {
                if has_headset_in {
                    bail!(
                        "Duplicate <devicePort tagName=\"USB Headset In\"> in \
                         usb_audio_policy_configuration.xml"
                    );
                }
                if port.attribute("type") != Some("AUDIO_DEVICE_IN_USB_HEADSET")
                    || port.attribute("role") != Some("source")
                {
                    bail!(
                        "Unexpected attributes on <devicePort tagName=\"USB Headset In\"> in \
                         usb_audio_policy_configuration.xml"
                    );
                }
                has_headset_in = true;
            }
            _ => {}
        }
    }

    if has_headset_out && has_headset_in {
        return Ok(());
    }

    let mut additions = String::new();
    if !has_headset_out {
        additions.push_str(
            "        <devicePort tagName=\"USB Headset Out\" \
             type=\"AUDIO_DEVICE_OUT_USB_HEADSET\" role=\"sink\"/>\n",
        );
    }
    if !has_headset_in {
        additions.push_str(
            "        <devicePort tagName=\"USB Headset In\" \
             type=\"AUDIO_DEVICE_IN_USB_HEADSET\" role=\"source\"/>\n",
        );
    }
    push_child_xml_block(bytes, device_ports, "devicePorts", &additions, edits);
    Ok(())
}

fn push_usb_headset_routes(
    doc: &Document<'_>,
    bytes: &[u8],
    edits: &mut Vec<ByteEdit>,
) -> Result<()> {
    let routes = doc
        .descendants()
        .find(|node| node.has_tag_name("routes"))
        .context("Missing <routes> in usb_audio_policy_configuration.xml")?;

    let mut has_headset_out_route = false;
    let mut matched_usb_input_route = false;
    for route in routes.children().filter(|node| node.has_tag_name("route")) {
        match route.attribute("sink") {
            Some(USB_HEADSET_OUT_TAG) => {
                if has_headset_out_route {
                    bail!(
                        "Duplicate <route sink=\"USB Headset Out\"> in \
                         usb_audio_policy_configuration.xml"
                    );
                }
                let has_source = route.attribute("sources").is_some_and(|srcs| {
                    srcs.split(',')
                        .any(|tok| tok.trim() == USB_DEVICE_OUTPUT_MIX_PORT)
                });
                if !has_source {
                    bail!(
                        "<route sink=\"USB Headset Out\"> is missing usb_device output source in \
                         usb_audio_policy_configuration.xml"
                    );
                }
                has_headset_out_route = true;
            }
            Some(USB_DEVICE_INPUT_MIX_PORT) => {
                if matched_usb_input_route {
                    bail!(
                        "Duplicate <route sink=\"usb_device input\"> in \
                         usb_audio_policy_configuration.xml"
                    );
                }
                matched_usb_input_route = true;
                let sources_attr = route.attribute_node("sources").context(
                    "<route sink=\"usb_device input\"> is missing sources attribute in \
                     usb_audio_policy_configuration.xml",
                )?;
                let current_sources = sources_attr.value();
                let has_headset_in = current_sources
                    .split(',')
                    .any(|tok| tok.trim() == USB_HEADSET_IN_TAG);
                if !has_headset_in {
                    let trimmed = current_sources.trim();
                    let updated = if trimmed.is_empty() {
                        USB_HEADSET_IN_TAG.to_owned()
                    } else {
                        format!("{trimmed},{USB_HEADSET_IN_TAG}")
                    };
                    edits.push((sources_attr.range_value(), updated.into_bytes()));
                }
            }
            _ => {}
        }
    }

    if !matched_usb_input_route {
        bail!("Missing <route sink=\"usb_device input\"> in usb_audio_policy_configuration.xml");
    }

    if !has_headset_out_route {
        let route_xml = "        <route type=\"mix\" sink=\"USB Headset Out\" sources=\"usb_device output\"/>\n";
        push_child_xml_block(bytes, routes, "routes", route_xml, edits);
    }
    Ok(())
}

fn push_child_xml_block(
    bytes: &[u8],
    parent: Node<'_, '_>,
    tag: &str,
    block: &str,
    edits: &mut Vec<ByteEdit>,
) {
    if let Some(body) = xml_body_range(bytes, parent) {
        let insert_at = line_indent_start(bytes, body.end, body.start);
        edits.push((insert_at..insert_at, block.as_bytes().to_vec()));
        return;
    }
    let range = parent.range();
    let indent_start = line_indent_start(bytes, range.start, 0);
    let indent = std::str::from_utf8(&bytes[indent_start..range.start]).unwrap_or("    ");
    let expanded = format!(">\n{block}{indent}</{tag}>");
    edits.push((range.end - 2..range.end, expanded.into_bytes()));
}

/// Ensures usb_audio_policy_configuration.xml sets flags="AUDIO_OUTPUT_FLAG_FAST" on
/// usb_device output and exposes both USB Headset Out and USB Headset In ports and routes on
/// the USB audio module so digital USB-C headphones route through the AOSP USB audio HAL with
/// fast-track output. Idempotent.
pub fn patch_usb_audio_policy_config_xml(original: &str) -> Result<String> {
    let doc = parse_xml(original, "usb_audio_policy_configuration.xml")?;
    require_xml_tags(
        &doc,
        "usb_audio_policy_configuration.xml",
        &["module", "mixPorts", "devicePorts", "routes"],
    )?;

    let bytes = original.as_bytes();
    let mut matched_out = false;
    let mut matched_in = false;
    let mut edits = Vec::new();
    for port in doc
        .descendants()
        .filter(|node| node.has_tag_name("mixPort"))
    {
        match port.attribute("name") {
            Some(USB_DEVICE_OUTPUT_MIX_PORT) => {
                if matched_out {
                    bail!(
                        "Duplicate <mixPort name=\"usb_device output\"> in \
                         usb_audio_policy_configuration.xml"
                    );
                }
                if port.attribute("role") != Some("source") {
                    bail!(
                        "Expected role=\"source\" on <mixPort name=\"usb_device output\"> in \
                         usb_audio_policy_configuration.xml"
                    );
                }
                matched_out = true;
                if let Some(flags) = port.attribute("flags") {
                    if flags == USB_OUTPUT_FLAG_FAST {
                        continue;
                    }
                    bail!(
                        "Unexpected flags=\"{flags}\" on <mixPort name=\"usb_device output\"> in \
                         usb_audio_policy_configuration.xml"
                    );
                }
                edits.push(set_xml_attr_edit(
                    bytes,
                    port,
                    "flags",
                    USB_OUTPUT_FLAG_FAST,
                ));
            }
            Some(USB_DEVICE_INPUT_MIX_PORT) => {
                if matched_in {
                    bail!(
                        "Duplicate <mixPort name=\"usb_device input\"> in \
                         usb_audio_policy_configuration.xml"
                    );
                }
                if port.attribute("role") != Some("sink") {
                    bail!(
                        "Expected role=\"sink\" on <mixPort name=\"usb_device input\"> in \
                         usb_audio_policy_configuration.xml"
                    );
                }
                matched_in = true;
            }
            _ => {}
        }
    }
    if !matched_out {
        bail!("Missing <mixPort name=\"usb_device output\"> in usb_audio_policy_configuration.xml");
    }
    if !matched_in {
        bail!("Missing <mixPort name=\"usb_device input\"> in usb_audio_policy_configuration.xml");
    }

    push_missing_usb_headset_device_ports(&doc, bytes, &mut edits)?;
    push_usb_headset_routes(&doc, bytes, &mut edits)?;
    apply_str_edits(original, edits)
}

/// Non-overlapping replacement of a byte range within an XML source buffer.
pub(crate) type ByteEdit = (Range<usize>, Vec<u8>);

/// Extracts the leading base firmware version from stock ro.build.display.id
/// (e.g. "8.0.0-20261105.r1-relkey-pplexretail-rel" -> "8.0.0").
pub fn extract_firmware_version_label(display_id: &str) -> &str {
    let trimmed = display_id.trim();
    let without_prefix = trimmed.strip_prefix("sp_").unwrap_or(trimmed);
    without_prefix.split('-').next().unwrap_or(without_prefix)
}

/// Formats the user-visible ro.build.display.id shown under Settings -> About phone -> Build number
/// (e.g. "8.0.0 Q-HEN 1.0").
pub fn format_qhen_display_id(fw_display_id: &str, qhen_version: &str) -> String {
    let fw_version = extract_firmware_version_label(fw_display_id);
    let version = qhen_version.trim();
    format!("{fw_version} Q-HEN {version}")
}

/// Collects the required stock security patch level and display ID from system/build.prop together
/// with the target profile's ro.product.ab_ota_partitions value for propagation into GSI
/// build.prop files.
pub fn parse_firmware_build_props(
    firmware_dir: &Path,
    ab_ota_partitions: &str,
) -> Result<Vec<(String, String)>> {
    let system_props = FirmwareSource::new(firmware_dir).read_system_build_props();
    let mut collected = Vec::with_capacity(COPIED_FIRMWARE_PROP_KEYS.len() + 3);
    for &key in COPIED_FIRMWARE_PROP_KEYS {
        let value = system_props
            .get(key)
            .filter(|val| !val.trim().is_empty())
            .with_context(|| {
                format!(
                    "Stock firmware system/build.prop in {} is missing required {key}",
                    firmware_dir.display()
                )
            })?;
        collected.push((key.to_owned(), value.clone()));
    }
    collected.push((
        AB_OTA_PARTITIONS_KEY.to_owned(),
        ab_ota_partitions.to_owned(),
    ));
    let display_id = system_props
        .get("ro.build.display.id")
        .map(|val| val.trim())
        .filter(|val| !val.is_empty())
        .with_context(|| {
            format!(
                "Stock firmware system/build.prop in {} is missing required ro.build.display.id",
                firmware_dir.display()
            )
        })?;
    // Expose full stock ro.build.display.id as ro.build.display.fw for patched Sony APKs and set
    // GSI's ro.build.display.id to "<fw_version> Q-HEN <qhen_version>" for Settings -> About phone.
    collected.push(("ro.build.display.fw".to_owned(), display_id.to_owned()));
    collected.push((
        "ro.build.display.id".to_owned(),
        format_qhen_display_id(display_id, QHEN_VERSION),
    ));
    Ok(collected)
}

fn build_effective_overrides(extra_props: &[(String, String)]) -> Vec<(String, String)> {
    let mut ordered: Vec<(String, String)> = BUILD_PROP_OVERRIDES
        .iter()
        .map(|&(key, value)| (key.to_owned(), value.to_owned()))
        .collect();
    for (key, value) in extra_props {
        if let Some(existing) = ordered.iter_mut().find(|(entry_key, _)| entry_key == key) {
            existing.1.clone_from(value);
        } else {
            ordered.push((key.clone(), value.clone()));
        }
    }
    ordered
}

/// Applies BUILD_PROP_OVERRIDES (plus profile/system-only/firmware extra_props) in place,
/// appending any missing keys so Q-HEN's boot, ADB, display, audio, Bluetooth, and platform
/// settings take effect without duplicating existing entries.
pub fn patch_build_prop_text(original: &str, extra_props: &[(String, String)]) -> String {
    let ordered_overrides = build_effective_overrides(extra_props);
    let override_refs: Vec<(&str, &str)> = ordered_overrides
        .iter()
        .map(|(key, value)| (key.as_str(), value.as_str()))
        .collect();
    apply_prop_overrides(
        original,
        &override_refs,
        "\n",
        Some("# PlayStation Portal Q-HEN Overrides"),
    )
}

/// Prevents /system/etc/init/hw/init.rc from auto-starting the serial console on debuggable builds
/// so SystemUI does not show the serial console warning while ro.debuggable=1 is set. Fails loudly
/// if neither the stock nor the already-patched console trigger is present, or if any other
/// uncommented start console line remains. Idempotent.
pub fn patch_init_rc_text(original: &str) -> Result<String> {
    let updated = if original.contains(INIT_CONSOLE_TRIGGER) {
        original.replace(INIT_CONSOLE_TRIGGER, INIT_CONSOLE_DISABLED)
    } else if original.contains(INIT_CONSOLE_DISABLED) {
        original.to_owned()
    } else {
        bail!("init.rc is missing the expected debuggable 'start console' trigger");
    };
    if updated.lines().any(|line| line.trim() == "start console") {
        bail!("init.rc still contains an unexpected 'start console' command after patching");
    }
    Ok(updated)
}

/// Idempotently inserts or removes bind-mounts directly before start ueventd in
/// /system/etc/init/hw/init.rc. Used for MountPhase::PreUeventd overrides (such as a patched
/// vendor/etc/ueventd.rc) because qhen.rc's on early-init block runs after init.rc has already
/// started ueventd. When mounts is empty, any prior Q-HEN block is stripped without requiring a
/// start ueventd line.
pub fn patch_init_rc_pre_ueventd_mounts(original: &str, mounts: &[(&str, &str)]) -> Result<String> {
    let mut stripped = original.to_owned();
    while let Some(begin) = stripped.find(INIT_PRE_UEVENTD_BEGIN) {
        let search_from = begin + INIT_PRE_UEVENTD_BEGIN.len();
        let Some(rel_end) = stripped[search_from..].find(INIT_PRE_UEVENTD_END) else {
            bail!("init.rc has an unterminated QHEN_PRE_UEVENTD_MOUNTS_BEGIN block");
        };
        let end = search_from + rel_end + INIT_PRE_UEVENTD_END.len();
        stripped.replace_range(begin..end, "");
    }
    if stripped.contains(INIT_PRE_UEVENTD_END) {
        bail!("init.rc has a stray QHEN_PRE_UEVENTD_MOUNTS_END marker");
    }
    if mounts.is_empty() {
        return Ok(stripped);
    }

    let start_count = stripped
        .lines()
        .filter(|line| line.trim() == "start ueventd")
        .count();
    if start_count != 1 {
        bail!("init.rc must contain exactly one 'start ueventd' command (found {start_count})");
    }
    let insert_pos = if stripped.starts_with(INIT_START_UEVENTD_LINE) {
        0
    } else if let Some(rel) = stripped.find(&format!("\n{INIT_START_UEVENTD_LINE}")) {
        rel + 1
    } else {
        bail!("init.rc is missing the expected indented '    start ueventd' line");
    };

    let mut block = String::from(INIT_PRE_UEVENTD_BEGIN);
    for &(staged_path, target_path) in mounts {
        block.push_str(&format!(
            "    mount none {staged_path} {target_path} bind\n"
        ));
    }
    block.push_str(INIT_PRE_UEVENTD_END);
    stripped.insert_str(insert_pos, &block);
    Ok(stripped)
}

pub(crate) fn split_line_ending(segment: &str) -> (&str, &str) {
    if let Some(stripped) = segment.strip_suffix("\r\n") {
        (stripped, "\r\n")
    } else if let Some(stripped) = segment.strip_suffix('\n') {
        (stripped, "\n")
    } else {
        (segment, "")
    }
}

/// Idempotently rewrites uncommented "setprop <prop_key> 1" lines to "setprop <prop_key> 0" in
/// stock /vendor/bin/init.qti.display_boot.sh so unsupported display properties are never set to 1
/// during post-fs-data. Preserves indentation and line endings, and fails if no matching setprop
/// line exists or if a matching line assigns a value other than 0 or 1.
pub fn patch_display_boot_sh_prop(original: &str, prop_key: &str) -> Result<String> {
    let mut output = String::with_capacity(original.len());
    let mut matched = 0_usize;
    for segment in original.split_inclusive('\n') {
        let (body, ending) = split_line_ending(segment);
        let trimmed = body.trim_start();
        if trimmed.starts_with('#') {
            output.push_str(segment);
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if tokens.first() != Some(&"setprop") || tokens.get(1) != Some(&prop_key) {
            output.push_str(segment);
            continue;
        }
        if tokens.len() != 3 || !matches!(tokens[2], "0" | "1") {
            bail!("Unexpected init.qti.display_boot.sh assignment for {prop_key}: '{trimmed}'");
        }
        let indent = &body[..body.len() - trimmed.len()];
        output.push_str(indent);
        output.push_str("setprop ");
        output.push_str(prop_key);
        output.push_str(" 0");
        output.push_str(ending);
        matched += 1;
    }
    if matched == 0 {
        bail!("init.qti.display_boot.sh is missing expected 'setprop {prop_key}' line");
    }
    Ok(output)
}

/// Idempotently appends the Q-HEN SELinux additions, optional platform-specific
/// extra_sepolicy_cil rules, and permissive su / adbd transition rules to
/// /system/etc/selinux/plat_sepolicy.cil so Q-HEN components and root ADB operate under enforcing
/// SELinux.
pub fn patch_plat_sepolicy_cil(original: &str, extra_sepolicy_cil: &str) -> String {
    let normalized = original.replace("\r\n", "\n");
    let marker_offset = [QHEN_SEPOLICY_MARKER, ADB_SEPOLICY_MARKER]
        .into_iter()
        .filter_map(|marker| normalized.find(marker))
        .min();
    let base = marker_offset
        .map_or(normalized.as_str(), |index| &normalized[..index])
        .trim_end();

    let mut combined = String::new();
    if !base.is_empty() {
        combined.push_str(base);
        combined.push_str("\n\n");
    }
    let qhen_cil = normalize_lf(QHEN_SEPOLICY_CIL);
    combined.push_str(qhen_cil.trim_end());
    let extra_cil = normalize_lf(extra_sepolicy_cil);
    let extra = extra_cil.trim_end();
    if !extra.is_empty() {
        combined.push_str("\n\n");
        combined.push_str(extra);
    }
    combined.push('\n');
    patch_adb_sepolicy_cil_text(&combined)
}

/// Idempotently comments out plat_property_contexts entries listed in COMMENTED_PLAT_PROPERTY_KEYS
/// so matching vendor_property_contexts labels remain authoritative, and appends the Q-HEN control
/// property labels anchored by QHEN_PROPERTY_CONTEXTS_MARKER.
pub fn patch_plat_property_contexts(original: &str) -> String {
    let mut output_lines = Vec::new();
    for raw_line in original.lines() {
        let line = raw_line.trim_end_matches('\r');
        if line.trim() == QHEN_PROPERTY_CONTEXTS_MARKER {
            break;
        }
        let trimmed = line.trim_start();
        let should_comment = !trimmed.starts_with('#')
            && trimmed
                .split_whitespace()
                .next()
                .is_some_and(|key| COMMENTED_PLAT_PROPERTY_KEYS.contains(&key));
        if should_comment {
            output_lines.push(format!("#{line}"));
        } else {
            output_lines.push(line.to_owned());
        }
    }
    let joined = output_lines.join("\n");
    let base = joined.trim_end();
    let qhen_props_norm = normalize_lf(QHEN_PROPERTY_CONTEXTS);
    let qhen_props = qhen_props_norm.trim_end();
    if base.is_empty() {
        format!("{qhen_props}\n")
    } else {
        format!("{base}\n\n{qhen_props}\n")
    }
}

/// Returns a UTF-8 view of raw with identical byte offsets for roxmltree parsing. Valid UTF-8 is
/// borrowed directly; non-UTF-8 inputs (such as ISO-8859-1 vendor XML) replace each high byte with
/// a single ASCII placeholder so XML syntax delimiters stay intact and callers can slice raw
/// verbatim using the resulting byte ranges.
pub(crate) fn xml_parse_text(raw: &[u8]) -> Cow<'_, str> {
    if let Ok(text) = std::str::from_utf8(raw) {
        return Cow::Borrowed(text);
    }
    let projected: Vec<u8> = raw
        .iter()
        .map(|&byte| if byte.is_ascii() { byte } else { b'x' })
        .collect();
    Cow::Owned(String::from_utf8(projected).expect("projected bytes are strictly ASCII"))
}

/// Parses a complete XML document with roxmltree, attaching file_label on error.
pub(crate) fn parse_xml<'a>(text: &'a str, file_label: &str) -> Result<Document<'a>> {
    Document::parse(text).with_context(|| format!("Failed parsing XML in {file_label}"))
}

/// Returns the inner byte range (open_end..close_start) of an element node, or None when the
/// element is self-closing.
pub(crate) fn xml_body_range(raw: &[u8], node: Node<'_, '_>) -> Option<Range<usize>> {
    let range = node.range();
    if let (Some(first), Some(last)) = (node.first_child(), node.last_child()) {
        let open_end = first.range().start;
        let close_start = last.range().end;
        debug_assert_eq!(raw[open_end - 1], b'>');
        debug_assert_eq!(&raw[close_start..close_start + 2], b"</");
        return Some(open_end..close_start);
    }
    if raw[range.end - 2] == b'/' {
        return None;
    }
    let close_start = raw[range.start..range.end]
        .windows(2)
        .rposition(|pair| pair == b"</")
        .map(|rel| range.start + rel)
        .expect("non-self-closing XML element has a closing tag");
    Some(close_start..close_start)
}

/// Returns the raw unquoted bytes of an element attribute directly from raw (preserving any
/// non-UTF-8 bytes in ISO-8859-1 documents).
pub(crate) fn xml_attr_bytes<'a>(
    raw: &'a [u8],
    node: Node<'_, '_>,
    name: &str,
) -> Option<&'a [u8]> {
    node.attribute_node(name)
        .map(|attr| &raw[attr.range_value()])
}

/// Builds a byte edit setting or inserting name="value" on an element's opening tag, placing new
/// attributes before any trailing whitespace preceding '>' or '/>'.
pub(crate) fn set_xml_attr_edit(
    raw: &[u8],
    node: Node<'_, '_>,
    name: &str,
    value: &str,
) -> ByteEdit {
    if let Some(attr) = node.attribute_node(name) {
        return (attr.range_value(), value.as_bytes().to_vec());
    }
    let mut insert_at = match xml_body_range(raw, node) {
        Some(body) => body.start - 1,
        None => node.range().end - 2,
    };
    while insert_at > node.range().start && raw[insert_at - 1].is_ascii_whitespace() {
        insert_at -= 1;
    }
    (
        insert_at..insert_at,
        format!(" {name}=\"{value}\"").into_bytes(),
    )
}

/// Expands a byte span to include surrounding indentation and trailing newline when the element is
/// the only content on its line(s).
fn expand_whole_line_span(bytes: &[u8], range: Range<usize>) -> Range<usize> {
    let mut line_start = range.start;
    while line_start > 0 && matches!(bytes[line_start - 1], b' ' | b'\t') {
        line_start -= 1;
    }
    if line_start > 0 && bytes[line_start - 1] != b'\n' {
        return range;
    }

    let mut line_end = range.end;
    while line_end < bytes.len() && matches!(bytes[line_end], b' ' | b'\t') {
        line_end += 1;
    }
    if line_end < bytes.len() && bytes[line_end] == b'\r' {
        line_end += 1;
    }
    if line_end < bytes.len() && bytes[line_end] == b'\n' {
        return line_start..line_end + 1;
    }
    if line_end == bytes.len() {
        return line_start..line_end;
    }
    range
}

/// Builds a byte edit removing node, including indentation and trailing newline when it sits alone
/// on its line(s).
pub(crate) fn drop_xml_node(bytes: &[u8], node: Node<'_, '_>) -> ByteEdit {
    (expand_whole_line_span(bytes, node.range()), Vec::new())
}

/// Returns the start of the line containing pos when only horizontal whitespace precedes pos
/// (clamped to min_pos), or pos itself when non-whitespace shares the line.
pub(crate) fn line_indent_start(bytes: &[u8], pos: usize, min_pos: usize) -> usize {
    let mut line_start = pos;
    while line_start > min_pos && matches!(bytes[line_start - 1], b' ' | b'\t') {
        line_start -= 1;
    }
    if line_start > min_pos && bytes[line_start - 1] != b'\n' {
        return pos;
    }
    line_start
}

/// Applies non-overlapping byte edits in ascending (start, end) order. Stable sorting preserves
/// push order for multiple zero-length insertions at the same offset and emits insertions before a
/// deletion starting at that offset.
pub(crate) fn apply_byte_edits(source: &[u8], mut edits: Vec<ByteEdit>) -> Vec<u8> {
    if edits.is_empty() {
        return source.to_vec();
    }
    edits.sort_by_key(|(range, _)| (range.start, range.end));
    let mut out = Vec::with_capacity(source.len());
    let mut cursor = 0_usize;
    for (range, replacement) in edits {
        debug_assert!(
            range.start >= cursor && range.end >= range.start && range.end <= source.len()
        );
        out.extend_from_slice(&source[cursor..range.start]);
        out.extend_from_slice(&replacement);
        cursor = range.end;
    }
    out.extend_from_slice(&source[cursor..]);
    out
}

/// UTF-8 counterpart of apply_byte_edits.
pub(crate) fn apply_str_edits(source: &str, edits: Vec<ByteEdit>) -> Result<String> {
    String::from_utf8(apply_byte_edits(source.as_bytes(), edits))
        .context("XML rewrite produced invalid UTF-8")
}

/// Validates that every required XML element tag appears at least once in doc.
pub(crate) fn require_xml_tags(doc: &Document<'_>, file_label: &str, tags: &[&str]) -> Result<()> {
    for &tag in tags {
        if !doc.descendants().any(|node| node.has_tag_name(tag)) {
            bail!("{file_label} is missing a <{tag}> element");
        }
    }
    Ok(())
}

/// Returns the trimmed text of the first descendant element matching tag inside node, if present.
pub(crate) fn xml_descendant_text<'a>(
    source: &'a str,
    node: Node<'_, '_>,
    tag: &str,
) -> Option<&'a str> {
    let target = node
        .descendants()
        .skip(1)
        .find(|child| child.has_tag_name(tag))?;
    let Some(body) = xml_body_range(source.as_bytes(), target) else {
        return Some("");
    };
    Some(source[body].trim())
}

/// Removes /wfdhdcp DRM fqnames (dropping android.hardware.drm if empty) and every HAL listed in
/// dropped_hals from a vendor VINTF manifest so framework clients and VINTF do not stall waiting on
/// stopped or masked vendor services (such as Wi-Fi Display). Leaves all other entries
/// intact. Idempotent.
pub fn patch_vendor_vintf_manifest_xml(original: &str, dropped_hals: &[&str]) -> Result<String> {
    let doc = parse_xml(original, "vendor VINTF manifest")?;
    require_xml_tags(&doc, "Vendor VINTF manifest", &["manifest"])?;

    let bytes = original.as_bytes();
    let mut edits = Vec::new();
    for hal in doc.descendants().filter(|node| node.has_tag_name("hal")) {
        let hal_name = xml_descendant_text(original, hal, "name");
        if hal_name.is_some_and(|name| dropped_hals.contains(&name)) {
            edits.push(drop_xml_node(bytes, hal));
            continue;
        }
        if hal_name != Some(DRM_HAL_NAME) {
            continue;
        }

        let mut dropped_fqnames = Vec::new();
        let mut has_remaining_entry = false;
        for child in hal.descendants().skip(1) {
            if child.has_tag_name("interface") {
                has_remaining_entry = true;
            } else if child.has_tag_name("fqname") {
                let text = xml_body_range(bytes, child).map_or("", |body| original[body].trim());
                if text.ends_with(WFDHDCP_FQNAME_SUFFIX) {
                    dropped_fqnames.push(child);
                } else {
                    has_remaining_entry = true;
                }
            }
        }
        if has_remaining_entry {
            edits.extend(
                dropped_fqnames
                    .into_iter()
                    .map(|fqname| drop_xml_node(bytes, fqname)),
            );
        } else {
            edits.push(drop_xml_node(bytes, hal));
        }
    }
    apply_str_edits(original, edits)
}

/// Declares the AIDL IDrmFactory/widevine instance in a vendor VINTF manifest. Idempotent.
pub fn add_widevine_vintf_hal(original: &str) -> Result<String> {
    let doc = parse_xml(original, "vendor VINTF manifest")?;
    require_xml_tags(&doc, "Vendor VINTF manifest", &["manifest"])?;
    let declared = doc.descendants().any(|node| {
        node.has_tag_name("fqname")
            && node
                .text()
                .is_some_and(|text| text.trim() == "IDrmFactory/widevine")
    });
    if declared {
        return Ok(original.to_owned());
    }
    let end = original
        .rfind("</manifest>")
        .context("Vendor VINTF manifest has no closing </manifest> tag")?;
    let (head, tail) = original.split_at(end);
    Ok(format!(
        "{head}    <hal format=\"aidl\">\n        <name>{DRM_HAL_NAME}</name>\n        \
         <version>1</version>\n        <fqname>IDrmFactory/widevine</fqname>\n    </hal>\n{tail}"
    ))
}

/// Disables IPA offload (gIPAConfig=0) and WLAN firmware logging (gEnablefwlog=0) in stock
/// WCNSS_qcom_cfg.ini because there is no modem/IPA data path (vendor.ipacm is stopped) and no
/// firmware-log consumer (vendor.cnss_diag is stopped). Preserves line endings and comments;
/// rejects missing or duplicate entries for either key. Idempotent.
pub fn patch_wcnss_qcom_cfg_ini_text(original: &str) -> Result<String> {
    let mut output = String::with_capacity(original.len());
    let mut seen = HashSet::new();
    for raw_line in original.split_inclusive('\n') {
        let (line_no_nl, line_ending) = split_line_ending(raw_line);
        let trimmed = line_no_nl.trim_start();
        let matched_key = if trimmed.starts_with('#') {
            None
        } else {
            trimmed.split_once('=').and_then(|(key, _)| {
                let key = key.trim();
                WCNSS_DISABLED_KEYS
                    .iter()
                    .copied()
                    .find(|&target| target == key)
            })
        };
        let Some(key_name) = matched_key else {
            output.push_str(raw_line);
            continue;
        };
        if !seen.insert(key_name) {
            bail!("Duplicate {key_name} entry in WCNSS_qcom_cfg.ini");
        }
        let indent_len = line_no_nl.len() - trimmed.len();
        output.push_str(&line_no_nl[..indent_len]);
        output.push_str(key_name);
        output.push_str("=0");
        output.push_str(line_ending);
    }
    for &required_key in WCNSS_DISABLED_KEYS {
        if !seen.contains(required_key) {
            bail!("Missing {required_key} entry in WCNSS_qcom_cfg.ini");
        }
    }
    Ok(output)
}

/// Disables Qualcomm's QHDC telemetry collector module (libmemperfd.so) inside
/// /vendor/etc/perf/perfconfigstore.xml so perf HAL does not poll missing
/// vendor.qti.qhcp.IQHDC/default while awake. Idempotent.
pub fn patch_perfconfigstore_xml(original: &str) -> Result<String> {
    let doc = parse_xml(original, "perfconfigstore.xml")?;
    require_xml_tags(
        &doc,
        "perfconfigstore.xml",
        &["PerfConfigsStore", "PerfConfigs"],
    )?;

    let mut edits = Vec::new();
    for prop in doc.descendants().filter(|node| node.has_tag_name("Prop")) {
        if prop.attribute("Name") != Some(MEMPERFD_ENABLE_PROP_NAME) {
            continue;
        }
        let val_attr = prop
            .attribute_node("Value")
            .context("vendor.debug.enable.memperfd Prop is missing a Value attribute")?;
        let current_val = &original[val_attr.range_value()];
        if current_val != "true" && current_val != "false" {
            bail!("Unexpected vendor.debug.enable.memperfd Value=\"{current_val}\"");
        }
        edits.push((val_attr.range_value(), b"false".to_vec()));
    }
    if edits.is_empty() {
        bail!("perfconfigstore.xml is missing vendor.debug.enable.memperfd");
    }
    apply_str_edits(original, edits)
}

/// Idempotently appends a package-scoped seinfo=platform signer block to plat_mac_permissions.xml
/// for the supplied lowercase hex-encoded X.509 DER signing certificate so the embedded Q-HEN APK
/// runs in the platform_app SELinux domain (matching qhen_sepolicy.cil) without being signed by
/// the GSI platform key. Operates on raw bytes to preserve ISO-8859-1 content verbatim.
pub fn ensure_package_platform_signer_xml(
    mac_xml: &[u8],
    package_name: &str,
    cert_hex: &str,
) -> Result<Vec<u8>> {
    let valid_package = !package_name.is_empty()
        && package_name
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_'));
    if !valid_package {
        bail!("Invalid Android package name for MAC permissions entry: {package_name:?}");
    }
    let valid_hex = !cert_hex.is_empty()
        && cert_hex.len().is_multiple_of(2)
        && cert_hex
            .bytes()
            .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'));
    if !valid_hex {
        bail!("Expected non-empty even-length lowercase hex DER signing certificate");
    }

    let mac_text = xml_parse_text(mac_xml);
    let mac_doc = parse_xml(&mac_text, "GSI plat_mac_permissions.xml")?;
    let insert_pos = mac_doc
        .descendants()
        .find(|node| node.has_tag_name("policy"))
        .and_then(|node| xml_body_range(mac_xml, node))
        .map(|body| body.end)
        .context("GSI plat_mac_permissions.xml is missing a closing </policy> tag")?;
    let already_present = mac_doc
        .descendants()
        .filter(|node| node.has_tag_name("signer"))
        .any(|node| xml_attr_bytes(mac_xml, node, "signature") == Some(cert_hex.as_bytes()));
    if already_present {
        return Ok(mac_xml.to_vec());
    }

    let signer = format!(
        "<signer signature=\"{cert_hex}\">\
         <package name=\"{package_name}\"><seinfo value=\"platform\"/></package>\
         </signer>"
    );
    Ok(apply_byte_edits(
        mac_xml,
        vec![(insert_pos..insert_pos, signer.into_bytes())],
    ))
}

/// Decodes the embedded AOSP testkey X.509 certificate (used to sign Q-HEN APKs) to lowercase DER
/// hex for plat_mac_permissions.xml.
pub fn testkey_signing_cert_hex() -> Result<String> {
    let cert_der = decode_pem_der(TESTKEY_X509_PEM)
        .context("Failed decoding embedded TESTKEY_X509_PEM base64 body")?;
    // 0x30 is the ASN.1 DER SEQUENCE tag starting every X.509 certificate.
    if cert_der.first().copied() != Some(0x30) {
        bail!("Embedded TESTKEY_X509_PEM is not an ASN.1 DER SEQUENCE");
    }
    Ok(hex_encode(&cert_der))
}

/// Packages signed with the embedded AOSP testkey that require seinfo=platform in
/// plat_mac_permissions.xml (com.qhen plus resigned Sony host APKs).
pub const PLATFORM_SEINFO_PACKAGES: &[&str] = &[
    "com.qhen",
    "com.playstation.qlite.services.audioservicehost",
    "com.playstation.qlite.services.pushnotificationservicehost",
];

/// Merges Sony's platform signer blocks from stock firmware's plat_mac_permissions.xml and
/// registers `cert_hex` for `packages` with `seinfo=platform`.
pub fn merge_plat_mac_permissions_xml(
    gsi_mac: &[u8],
    stock_mac: Option<&[u8]>,
    packages: &[&str],
    cert_hex: &str,
) -> Result<Vec<u8>> {
    let gsi_text = xml_parse_text(gsi_mac);
    let gsi_doc = parse_xml(&gsi_text, "GSI plat_mac_permissions.xml")?;
    let insert_pos = gsi_doc
        .descendants()
        .find(|node| node.has_tag_name("policy"))
        .and_then(|node| xml_body_range(gsi_mac, node))
        .map(|body| body.end)
        .context("GSI plat_mac_permissions.xml is missing a closing </policy> tag")?;

    let mut existing_sigs: HashSet<Vec<u8>> = gsi_doc
        .descendants()
        .filter(|node| node.has_tag_name("signer"))
        .filter_map(|node| xml_attr_bytes(gsi_mac, node, "signature").map(|s| s.to_vec()))
        .collect();

    let mut inserted = Vec::new();
    if let Some(stock_bytes) = stock_mac {
        let stock_text = xml_parse_text(stock_bytes);
        let stock_doc = parse_xml(&stock_text, "stock plat_mac_permissions.xml")?;
        for node in stock_doc
            .descendants()
            .filter(|node| node.has_tag_name("signer"))
        {
            let Some(sig) = xml_attr_bytes(stock_bytes, node, "signature") else {
                continue;
            };
            if existing_sigs.insert(sig.to_vec()) {
                inserted.extend_from_slice(&stock_bytes[node.range()]);
            }
        }
    }

    if !cert_hex.is_empty()
        && !packages.is_empty()
        && existing_sigs.insert(cert_hex.as_bytes().to_vec())
    {
        let mut block = format!("<signer signature=\"{cert_hex}\">");
        for pkg in packages {
            block.push_str(&format!(
                "<package name=\"{pkg}\"><seinfo value=\"platform\"/></package>"
            ));
        }
        block.push_str("</signer>");
        inserted.extend_from_slice(block.as_bytes());
    }

    if inserted.is_empty() {
        return Ok(gsi_mac.to_vec());
    }
    Ok(apply_byte_edits(
        gsi_mac,
        vec![(insert_pos..insert_pos, inserted)],
    ))
}

/// Appends Sony SST and PSColorEmoji font families to /system/etc/fonts.xml if not already present.
pub fn patch_fonts_xml_text(original: &str) -> Result<String> {
    if original.contains("name=\"sst\"") {
        return Ok(original.to_owned());
    }
    let pos = original
        .rfind("</familyset>")
        .context("/system/etc/fonts.xml is missing closing </familyset>")?;
    let mut out =
        String::with_capacity(original.len() + super::config::SONY_FONTS_SNIPPET_XML.len());
    out.push_str(&original[..pos]);
    out.push_str(super::config::SONY_FONTS_SNIPPET_XML);
    out.push_str(&original[pos..]);
    Ok(out)
}

/// Grants RECORD_AUDIO by default to AudioServiceHost in Sony's default-permissions-qlite XML.
pub fn patch_default_permissions_qlite_xml(original: &str) -> Result<String> {
    const AUDIO_HOST_PKG: &str = "com.playstation.qlite.services.audioservicehost";
    if original.contains(AUDIO_HOST_PKG) && original.contains("android.permission.RECORD_AUDIO") {
        return Ok(original.to_owned());
    }
    let pos = original
        .rfind("</exceptions>")
        .context("default-permissions-qlite XML is missing closing </exceptions>")?;
    let snippet = concat!(
        "    <exception package=\"com.playstation.qlite.services.audioservicehost\">\n",
        "        <permission name=\"android.permission.RECORD_AUDIO\" fixed=\"false\" />\n",
        "    </exception>\n",
    );
    let mut out = String::with_capacity(original.len() + snippet.len());
    out.push_str(&original[..pos]);
    out.push_str(snippet);
    out.push_str(&original[pos..]);
    Ok(out)
}

// Matches the stock PlayStation Portal keylayout entry for the DualSense hardware mic-mute button
// (Linux KEY_MUTE, scancode 0x71 / 113), which AOSP's GSI copy omits.
const DUALSENSE_MUTE_KEY_LINE: &str = "key 0x71    MUTE";

fn is_dualsense_mute_key(tokens: &[&str]) -> bool {
    tokens.len() >= 3
        && tokens[0] == "key"
        && (tokens[1].eq_ignore_ascii_case("0x71") || tokens[1] == "113")
}

/// Drops requires_kernel_config gates so the keylayout loads regardless of kernel config checks,
/// strips extra modifiers (such as flat/fuzz overrides) from the four DualSense analog stick axis
/// mappings (X, Y, Z, RZ) so qhen.ko's kernel-configured deadzones take effect, and ensures Linux
/// KEY_MUTE (0x71 / 113) maps to Android KEYCODE_MUTE for QHenMuteKeyReceiver (omitted from
/// AOSP's GSI keylayout). Verifies all four axes are present. Idempotent.
pub fn patch_dualsense_keylayout_text(original: &str) -> Result<String> {
    let mut output_lines = Vec::new();
    let mut stick_axis_count = 0_usize;
    let mut has_mute_key = false;
    for raw_line in original.lines() {
        let line = raw_line.trim_end_matches('\r');
        let trimmed = line.trim();
        if trimmed.starts_with("requires_kernel_config") {
            continue;
        }
        let tokens: Vec<&str> = trimmed.split_whitespace().collect();
        if is_dualsense_mute_key(&tokens) {
            if !has_mute_key {
                output_lines.push(DUALSENSE_MUTE_KEY_LINE.to_owned());
                has_mute_key = true;
            }
            continue;
        }
        let expected_axis = if tokens.len() >= 3 && tokens[0] == "axis" {
            match tokens[1] {
                "0x00" => Some("X"),
                "0x01" => Some("Y"),
                "0x03" => Some("Z"),
                "0x04" => Some("RZ"),
                _ => None,
            }
        } else {
            None
        };
        if let Some(axis_name) = expected_axis
            && tokens[2] == axis_name
        {
            output_lines.push(format!("axis {}   {axis_name}", tokens[1]));
            stick_axis_count += 1;
            continue;
        }
        output_lines.push(line.to_owned());
    }
    if stick_axis_count != 4 {
        bail!("Expected 4 DualSense analog stick axes in keylayout, got {stick_axis_count}");
    }
    if !has_mute_key {
        output_lines.push("# Mic mute key".to_owned());
        output_lines.push(DUALSENSE_MUTE_KEY_LINE.to_owned());
    }
    let mut result = output_lines.join("\n");
    result.push('\n');
    Ok(result)
}
