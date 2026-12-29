//! Bengal-specific span-based XML patchers for HIDL audio policy and PAL single-mic configs.
//!
//! The three vendor audio XML patchers slice the original raw byte buffers using roxmltree byte
//! ranges so XML declarations, comments, formatting, UTF-8 characters, and ISO-8859-1 bytes are
//! preserved verbatim.

use std::collections::HashSet;

use anyhow::{Context, Result, bail};
use roxmltree::Node;

use crate::gsi::text_patches::{
    ByteEdit, apply_byte_edits, apply_str_edits, drop_xml_node, line_indent_start, parse_xml,
    patch_display_boot_sh_prop, require_xml_tags, set_xml_attr_edit, xml_attr_bytes,
    xml_body_range, xml_parse_text,
};

// Qualcomm PAL graph key/value identifiers from kvh2xml.h.
const PAL_KV_STREAM_TYPE_KEY: &[u8] = b"0xB1000000";
const PAL_KV_STREAM_PCM_RECORD: &[u8] = b"0xB1000001";
const PAL_KV_INSTANCE_KEY: &[u8] = b"0xAB000000";
const PAL_KV_INSTANCE_1: &[u8] = b"0x1";
const PAL_KV_DEVICETX_KEY: &[u8] = b"0xA3000000";
const PAL_KV_DEVICETX_SPEAKER_MIC: &[u8] = b"0xA3000001";
const PAL_KV_DEVICETX_HANDSET_MIC: &[u8] = b"0xA3000004";
const PAL_KV_DEVICEPP_TX_KEY: &[u8] = b"0xAD000000";
const PAL_KV_FLUENCE_SMECNS: &[u8] = b"0xAD000002";
const PAL_KV_VOIP_FLUENCE_ENDFIRE: &[u8] = b"0xAD00000D";
const PAL_KV_VOICE_REC_FLUENCE: &[u8] = b"0xAD000017";

const DROPPED_ATTACHED_DEVICES: &[&[u8]] = &[
    b"FM Tuner",
    b"Earpiece",
    b"Telephony Tx",
    b"Telephony Rx",
    b"Built-In Back Mic",
];
const DROPPED_PRIMARY_MIX_PORTS: &[&[u8]] = &[
    b"voice_tx",
    b"incall_music_uplink",
    b"voice_rx",
    b"compress_passthrough",
];
const DROPPED_PRIMARY_OUT_DEVICES: &[&[u8]] = &[
    b"Earpiece",
    b"Line",
    b"BT SCO",
    b"BT SCO Headset",
    b"BT SCO Car Kit",
    b"Telephony Tx",
    b"HDMI",
    b"Proxy",
    b"FM",
    b"USB Headset Out",
];
const DROPPED_PRIMARY_IN_DEVICES: &[&[u8]] = &[
    b"Built-In Back Mic",
    b"FM Tuner",
    b"BT SCO Headset Mic",
    b"Telephony Rx",
    b"USB Headset In",
];
const DROPPED_A2DP_SINKS: &[&[u8]] = &[b"BT A2DP Out", b"BT A2DP Headphones", b"BT A2DP Speaker"];
const DROPPED_PRIMARY_ROUTE_SINKS: &[&[u8]] = &[
    b"Earpiece",
    b"Line",
    b"BT SCO",
    b"BT SCO Headset",
    b"BT SCO Car Kit",
    b"Telephony Tx",
    b"HDMI",
    b"Proxy",
    b"FM",
    b"USB Headset Out",
    b"voice_rx",
    b"BT A2DP Out",
    b"BT A2DP Headphones",
    b"BT A2DP Speaker",
];
const DROPPED_PRIMARY_ROUTE_SOURCES: &[&[u8]] = &[
    b"Built-In Back Mic",
    b"FM Tuner",
    b"BT SCO Headset Mic",
    b"Telephony Rx",
    b"USB Headset In",
];

const BLUETOOTH_HAL_MODULE_XML: &str = include_str!("bluetooth_hal_module.xml");

/// Returns the horizontal whitespace indent of the line containing pos (when pos starts the line).
fn leading_indent(bytes: &[u8], pos: usize) -> &[u8] {
    let start = line_indent_start(bytes, pos, 0);
    &bytes[start..pos]
}

fn first_child<'a, 'input>(node: Node<'a, 'input>, tag: &str) -> Option<Node<'a, 'input>> {
    node.children().find(|child| child.has_tag_name(tag))
}

fn trimmed_body<'a>(raw: &'a [u8], node: Node<'_, '_>) -> &'a [u8] {
    xml_body_range(raw, node).map_or(&[], |body| raw[body].trim_ascii())
}

fn drop_descendants_by_attr(
    raw: &[u8],
    parent: Node<'_, '_>,
    tag: &str,
    attr_name: &str,
    dropped_values: &[&[u8]],
    edits: &mut Vec<ByteEdit>,
) -> usize {
    let mut removed = 0_usize;
    for node in parent
        .descendants()
        .skip(1)
        .filter(|child| child.has_tag_name(tag))
    {
        if xml_attr_bytes(raw, node, attr_name).is_some_and(|val| dropped_values.contains(&val)) {
            edits.push(drop_xml_node(raw, node));
            removed += 1;
        }
    }
    removed
}

fn rewrite_route_sources_edit(raw: &[u8], route: Node<'_, '_>) -> Option<ByteEdit> {
    let sources_attr = route.attribute_node("sources")?;
    let val_range = sources_attr.range_value();
    let val_bytes = &raw[val_range.clone()];
    let mut kept: Vec<&[u8]> = Vec::new();
    let mut changed = false;
    for token in val_bytes.split(|&byte| byte == b',') {
        let trimmed = token.trim_ascii();
        if trimmed.is_empty() || DROPPED_PRIMARY_ROUTE_SOURCES.contains(&trimmed) {
            changed = true;
            continue;
        }
        if trimmed.len() != token.len() {
            changed = true;
        }
        kept.push(trimmed);
    }
    if !changed {
        return None;
    }
    let mut joined = Vec::with_capacity(val_bytes.len());
    for (idx, part) in kept.iter().enumerate() {
        if idx > 0 {
            joined.push(b',');
        }
        joined.extend_from_slice(part);
    }
    Some((val_range, joined))
}

/// Patches bengal's /vendor/etc/audio/audio_policy_configuration_gaming.xml (bind-mounted over
/// /vendor/etc/audio_policy_configuration.xml): removes absent-hardware, unused BT SCO, and USB
/// Headset attachedDevices, mixPorts, devicePorts, and routes (Earpiece, BT SCO, Telephony Tx/Rx,
/// Built-In Back Mic, HDMI, Line, Proxy, FM, USB Headset Out/In, and the unused a2dp input
/// module) so digital USB-C headsets route through the AOSP USB audio module, strips trailing
/// commas from route source lists, clamps primary input and record_24 sink mixPorts to
/// maxOpenCount=1 and maxActiveCount=1 to prevent concurrent streams, and replaces the 3 BT A2DP
/// offload devicePorts and routes on primary with the software A2DP <module name="bluetooth"
/// halVersion="2.0"> because A2DP offload is disabled (persist.bluetooth.a2dp_offload.disabled=true).
/// Idempotent.
pub fn patch_audio_policy_configuration_gaming_xml(raw: &[u8]) -> Result<Vec<u8>> {
    let text = xml_parse_text(raw);
    let doc = parse_xml(&text, "audio_policy_configuration_gaming.xml")?;
    let modules = doc
        .descendants()
        .find(|node| node.has_tag_name("modules"))
        .context("Missing <modules> in audio_policy_configuration_gaming.xml")?;

    let mut primary_node = None;
    let mut a2dp_module_node = None;
    let mut has_bluetooth = false;
    for module in modules
        .children()
        .filter(|child| child.has_tag_name("module"))
    {
        match xml_attr_bytes(raw, module, "name") {
            Some(b"primary") if primary_node.is_none() => primary_node = Some(module),
            Some(b"a2dp") => a2dp_module_node = Some(module),
            Some(b"bluetooth") => has_bluetooth = true,
            _ => {}
        }
    }
    let primary = primary_node.context("Missing <module name=\"primary\"> in audio policy XML")?;

    let mut edits = Vec::new();
    if let Some(a2dp_mod) = a2dp_module_node {
        edits.push(drop_xml_node(raw, a2dp_mod));
    }
    if let Some(attached) = first_child(primary, "attachedDevices") {
        for item in attached
            .descendants()
            .skip(1)
            .filter(|child| child.has_tag_name("item"))
        {
            if DROPPED_ATTACHED_DEVICES.contains(&trimmed_body(raw, item)) {
                edits.push(drop_xml_node(raw, item));
            }
        }
    }
    if let Some(mix_ports) = first_child(primary, "mixPorts") {
        drop_descendants_by_attr(
            raw,
            mix_ports,
            "mixPort",
            "name",
            DROPPED_PRIMARY_MIX_PORTS,
            &mut edits,
        );
        for port in mix_ports
            .descendants()
            .skip(1)
            .filter(|child| child.has_tag_name("mixPort"))
        {
            let is_sink = xml_attr_bytes(raw, port, "role") == Some(b"sink");
            let is_target = matches!(
                xml_attr_bytes(raw, port, "name"),
                Some(b"primary input" | b"record_24")
            );
            if is_sink && is_target {
                edits.push(set_xml_attr_edit(raw, port, "maxOpenCount", "1"));
                edits.push(set_xml_attr_edit(raw, port, "maxActiveCount", "1"));
            }
        }
    }
    if let Some(dev_ports) = first_child(primary, "devicePorts") {
        drop_descendants_by_attr(
            raw,
            dev_ports,
            "devicePort",
            "tagName",
            DROPPED_PRIMARY_OUT_DEVICES,
            &mut edits,
        );
        drop_descendants_by_attr(
            raw,
            dev_ports,
            "devicePort",
            "tagName",
            DROPPED_PRIMARY_IN_DEVICES,
            &mut edits,
        );
    }
    if let Some(routes) = first_child(primary, "routes") {
        drop_descendants_by_attr(
            raw,
            routes,
            "route",
            "sink",
            DROPPED_PRIMARY_ROUTE_SINKS,
            &mut edits,
        );
        for route in routes
            .descendants()
            .skip(1)
            .filter(|child| child.has_tag_name("route"))
        {
            let is_dropped_sink = xml_attr_bytes(raw, route, "sink")
                .is_some_and(|sink| DROPPED_PRIMARY_ROUTE_SINKS.contains(&sink));
            if !is_dropped_sink && let Some(edit) = rewrite_route_sources_edit(raw, route) {
                edits.push(edit);
            }
        }
    }

    if !has_bluetooth {
        let removed_ports = first_child(primary, "devicePorts").map_or(0, |dev_ports| {
            drop_descendants_by_attr(
                raw,
                dev_ports,
                "devicePort",
                "tagName",
                DROPPED_A2DP_SINKS,
                &mut edits,
            )
        });
        if removed_ports != DROPPED_A2DP_SINKS.len() {
            bail!(
                "Expected {} BT A2DP devicePorts in primary module, got {removed_ports}",
                DROPPED_A2DP_SINKS.len()
            );
        }
        let primary_end = primary.range().end;
        let mut insertion = Vec::with_capacity(BLUETOOTH_HAL_MODULE_XML.len() + 2);
        insertion.extend_from_slice(b"\n\n");
        insertion.extend_from_slice(BLUETOOTH_HAL_MODULE_XML.trim_end().as_bytes());
        edits.push((primary_end..primary_end, insertion));
    }

    Ok(apply_byte_edits(raw, edits))
}

fn push_ec_rx_device_edits(raw: &[u8], ec_node: Node<'_, '_>, edits: &mut Vec<ByteEdit>) {
    let mut dropped = Vec::new();
    let mut remaining_ids = 0_usize;
    for id_node in ec_node.children().filter(|child| child.has_tag_name("id")) {
        if trimmed_body(raw, id_node) == b"PAL_DEVICE_OUT_SPEAKER" {
            dropped.push(id_node);
        } else {
            remaining_ids += 1;
        }
    }
    if remaining_ids > 0 {
        edits.extend(dropped.into_iter().map(|node| drop_xml_node(raw, node)));
        return;
    }
    let indent = leading_indent(raw, ec_node.range().start);
    let mut rebuilt = Vec::new();
    rebuilt.extend_from_slice(b"<ec_rx_device>\n");
    rebuilt.extend_from_slice(indent);
    rebuilt.extend_from_slice(b"    <id>PAL_DEVICE_OUT_HANDSET</id>\n");
    rebuilt.extend_from_slice(indent);
    rebuilt.extend_from_slice(b"</ec_rx_device>");
    edits.push((ec_node.range(), rebuilt));
}

fn build_voip_usecase_device_pp(raw: &[u8], pp_node: Node<'_, '_>) -> Vec<u8> {
    let indent = leading_indent(raw, pp_node.range().start);
    let mut rebuilt = Vec::new();
    rebuilt.extend_from_slice(b"<devicePP-metadata>\n");
    rebuilt.extend_from_slice(indent);
    rebuilt.extend_from_slice(b"    <kvpair key=\"");
    rebuilt.extend_from_slice(PAL_KV_DEVICEPP_TX_KEY);
    rebuilt.extend_from_slice(b"\" value=\"");
    rebuilt.extend_from_slice(PAL_KV_FLUENCE_SMECNS);
    rebuilt.extend_from_slice(b"\"/>\n");
    rebuilt.extend_from_slice(indent);
    rebuilt.extend_from_slice(b"</devicePP-metadata>");
    rebuilt
}

fn build_wired_low_latency_usecase(raw: &[u8], out_dev: Node<'_, '_>) -> Vec<u8> {
    let dev_indent = leading_indent(raw, out_dev.range().start);
    let child_indent = first_child(out_dev, "usecase")
        .map(|node| leading_indent(raw, node.range().start))
        .unwrap_or(dev_indent);
    let mut block = Vec::new();
    block.extend_from_slice(child_indent);
    block.extend_from_slice(b"<usecase>\n");
    block.extend_from_slice(child_indent);
    block.extend_from_slice(b"    <name>PAL_STREAM_LOW_LATENCY</name>\n");
    block.extend_from_slice(child_indent);
    block.extend_from_slice(b"</usecase>\n");
    block
}

/// Patches bengal's /vendor/etc/resourcemanager_bengal_qrd.xml for single-mic capture and wired
/// low-latency playback: switches PAL_DEVICE_IN_SPEAKER_MIC's snd_device_name to handset-mic,
/// removes PAL_DEVICE_OUT_SPEAKER from ec_rx_device (falling back to PAL_DEVICE_OUT_HANDSET when
/// empty) to decouple speaker protection from handset/speaker mic inputs, replaces
/// PAL_STREAM_VOIP_TX devicePP-metadata with single-mic Fluence SMECNS (0xAD000002) instead of
/// dual-mic endfire on both PAL_DEVICE_IN_HANDSET_MIC and PAL_DEVICE_IN_SPEAKER_MIC, and adds
/// PAL_STREAM_LOW_LATENCY to PAL_DEVICE_OUT_WIRED_HEADSET and PAL_DEVICE_OUT_WIRED_HEADPHONE so
/// wired fast-track audio routes through MultiMedia5 low-latency-playback. Preserves ISO-8859-1
/// bytes verbatim. Idempotent.
pub fn patch_resourcemanager_bengal_qrd_xml(raw: &[u8]) -> Result<Vec<u8>> {
    let text = xml_parse_text(raw);
    let doc = parse_xml(&text, "resourcemanager_bengal_qrd.xml")?;
    require_xml_tags(
        &doc,
        "resourcemanager_bengal_qrd.xml",
        &["resource_manager_info"],
    )?;

    let mut edits = Vec::new();
    let mut patched_voip = 0_usize;
    let mut patched_speaker_snd = false;
    let mut wired_ll_devices = 0_usize;
    for dev in doc
        .descendants()
        .filter(|node| node.has_tag_name("in-device"))
    {
        let Some(id_node) = first_child(dev, "id") else {
            continue;
        };
        let dev_id = trimmed_body(raw, id_node);
        if dev_id != b"PAL_DEVICE_IN_HANDSET_MIC" && dev_id != b"PAL_DEVICE_IN_SPEAKER_MIC" {
            continue;
        }

        if dev_id == b"PAL_DEVICE_IN_SPEAKER_MIC"
            && let Some(snd_node) = first_child(dev, "snd_device_name")
            && let Some(snd_body) = xml_body_range(raw, snd_node)
        {
            edits.push((snd_body, b"handset-mic".to_vec()));
            patched_speaker_snd = true;
        }

        if let Some(ec_node) = first_child(dev, "ec_rx_device") {
            push_ec_rx_device_edits(raw, ec_node, &mut edits);
        }

        for usecase in dev
            .descendants()
            .skip(1)
            .filter(|child| child.has_tag_name("usecase"))
        {
            let is_voip_tx = first_child(usecase, "name")
                .is_some_and(|name| trimmed_body(raw, name) == b"PAL_STREAM_VOIP_TX");
            if is_voip_tx && let Some(pp_node) = first_child(usecase, "devicePP-metadata") {
                edits.push((pp_node.range(), build_voip_usecase_device_pp(raw, pp_node)));
                patched_voip += 1;
            }
        }
    }

    for out_dev in doc
        .descendants()
        .filter(|node| node.has_tag_name("out-device"))
    {
        let Some(id_node) = first_child(out_dev, "id") else {
            continue;
        };
        let dev_id = trimmed_body(raw, id_node);
        if dev_id != b"PAL_DEVICE_OUT_WIRED_HEADSET" && dev_id != b"PAL_DEVICE_OUT_WIRED_HEADPHONE"
        {
            continue;
        }
        wired_ll_devices += 1;
        let has_ll = out_dev
            .children()
            .filter(|child| child.has_tag_name("usecase"))
            .any(|uc| {
                first_child(uc, "name")
                    .is_some_and(|name| trimmed_body(raw, name) == b"PAL_STREAM_LOW_LATENCY")
            });
        if !has_ll && let Some(body) = xml_body_range(raw, out_dev) {
            let insert_at = line_indent_start(raw, body.end, body.start);
            edits.push((
                insert_at..insert_at,
                build_wired_low_latency_usecase(raw, out_dev),
            ));
        }
    }

    if patched_voip < 2 || !patched_speaker_snd || wired_ll_devices < 2 {
        bail!(
            "Failed patching PAL devices in resourcemanager_bengal_qrd.xml \
             (voip: {patched_voip}, speaker_snd: {patched_speaker_snd}, wired_ll: {wired_ll_devices})"
        );
    }
    Ok(apply_byte_edits(raw, edits))
}

fn build_pcm_record_kv_body(indent: &[u8]) -> Vec<u8> {
    let mut body = Vec::new();
    body.push(b'\n');
    body.extend_from_slice(indent);
    body.extend_from_slice(b"    <graph_kv key=\"");
    body.extend_from_slice(PAL_KV_STREAM_TYPE_KEY);
    body.extend_from_slice(b"\" value=\"");
    body.extend_from_slice(PAL_KV_STREAM_PCM_RECORD);
    body.extend_from_slice(b"\"/>\n");
    body.extend_from_slice(indent);
    body.extend_from_slice(b"    <graph_kv key=\"");
    body.extend_from_slice(PAL_KV_INSTANCE_KEY);
    body.extend_from_slice(b"\" value=\"");
    body.extend_from_slice(PAL_KV_INSTANCE_1);
    body.extend_from_slice(b"\"/>\n");
    body.extend_from_slice(indent);
    body
}

/// Patches bengal's /vendor/etc/usecaseKvManager.xml to match the single-mic PAL configuration in
/// resourcemanager_bengal_qrd.xml: routes PAL_STREAM_VOIP_TX and PAL_STREAM_VOICE_RECOGNITION
/// through single-mic PCM record (0xB1000001, instance 0x1) and Fluence SMECNS (0xAD000002),
/// remapping speaker-mic (0xA3000001) to handset-mic (0xA3000004) on non-CustomConfig entries.
/// Preserves ISO-8859-1 bytes, comments, and formatting verbatim. Idempotent.
pub fn patch_usecase_kv_manager_xml(raw: &[u8]) -> Result<Vec<u8>> {
    let text = xml_parse_text(raw);
    let doc = parse_xml(&text, "usecaseKvManager.xml")?;
    require_xml_tags(&doc, "usecaseKvManager.xml", &["stream", "keys_and_values"])?;

    let mut edits = Vec::new();
    let mut replaced_kv_ids = HashSet::new();
    let mut patched_streams = 0_usize;
    for stream in doc.descendants().filter(|node| node.has_tag_name("stream")) {
        if !matches!(
            xml_attr_bytes(raw, stream, "type"),
            Some(b"PAL_STREAM_VOIP_TX" | b"PAL_STREAM_VOICE_RECOGNITION")
        ) {
            continue;
        }
        let Some(kv_node) = first_child(stream, "keys_and_values") else {
            continue;
        };
        let kv_range = kv_node.range();
        let new_inner = build_pcm_record_kv_body(leading_indent(raw, kv_range.start));
        replaced_kv_ids.insert(kv_node.id());
        patched_streams += 1;
        if let Some(kv_body) = xml_body_range(raw, kv_node) {
            edits.push((kv_body, new_inner));
            continue;
        }
        // Expand a self-closing <keys_and_values .../> by replacing the trailing "/>".
        let close_tag = b"</keys_and_values>";
        let mut suffix = Vec::with_capacity(1 + new_inner.len() + close_tag.len());
        suffix.push(b'>');
        suffix.extend_from_slice(&new_inner);
        suffix.extend_from_slice(close_tag);
        edits.push((kv_range.end - 2..kv_range.end, suffix));
    }

    let mut patched_voip_devs = 0_usize;
    let mut patched_vr_devs = 0_usize;
    for kv_node in doc
        .descendants()
        .filter(|node| node.has_tag_name("keys_and_values"))
    {
        if replaced_kv_ids.contains(&kv_node.id()) || kv_node.has_attribute("CustomConfig") {
            continue;
        }
        let stream_type = xml_attr_bytes(raw, kv_node, "StreamType");
        let is_voip = stream_type == Some(b"PAL_STREAM_VOIP_TX");
        let is_vr = stream_type == Some(b"PAL_STREAM_VOICE_RECOGNITION");
        if !is_voip && !is_vr {
            continue;
        }

        let mut dev_val_range = None;
        let mut pp_val_range = None;
        for gkv in kv_node
            .children()
            .filter(|child| child.has_tag_name("graph_kv"))
        {
            let (Some(key), Some(val_attr)) =
                (xml_attr_bytes(raw, gkv, "key"), gkv.attribute_node("value"))
            else {
                continue;
            };
            if key == PAL_KV_DEVICETX_KEY {
                dev_val_range = Some(val_attr.range_value());
            } else if key == PAL_KV_DEVICEPP_TX_KEY {
                pp_val_range = Some(val_attr.range_value());
            }
        }

        let (Some(dev_range), Some(pp_range)) = (dev_val_range, pp_val_range) else {
            continue;
        };
        let dev_val = &raw[dev_range.clone()];
        let pp_val = &raw[pp_range.clone()];
        let is_handset = dev_val == PAL_KV_DEVICETX_HANDSET_MIC;
        let is_speaker = dev_val == PAL_KV_DEVICETX_SPEAKER_MIC;
        let is_voip_pp = pp_val == PAL_KV_VOIP_FLUENCE_ENDFIRE || pp_val == PAL_KV_FLUENCE_SMECNS;
        let is_vr_pp = pp_val == PAL_KV_VOICE_REC_FLUENCE || pp_val == PAL_KV_FLUENCE_SMECNS;

        if is_voip && (is_handset || is_speaker) && is_voip_pp {
            edits.push((dev_range, PAL_KV_DEVICETX_HANDSET_MIC.to_vec()));
            edits.push((pp_range, PAL_KV_FLUENCE_SMECNS.to_vec()));
            patched_voip_devs += 1;
        } else if is_vr && is_vr_pp {
            if is_speaker {
                edits.push((dev_range, PAL_KV_DEVICETX_HANDSET_MIC.to_vec()));
            }
            edits.push((pp_range, PAL_KV_FLUENCE_SMECNS.to_vec()));
            patched_vr_devs += 1;
        }
    }

    if patched_streams < 2 || patched_voip_devs < 2 || patched_vr_devs < 5 {
        bail!(
            "Failed patching VoIP / voice recognition in usecaseKvManager.xml \
             (streams: {patched_streams}, voip_devs: {patched_voip_devs}, vr_devs: {patched_vr_devs})"
        );
    }
    Ok(apply_byte_edits(raw, edits))
}

/// Disables vendor.display.enable_rounded_corner in stock bengal init.qti.display_boot.sh for the
/// rectangular LCD panel before qti_display_boot runs in post-fs-data.
pub fn patch_bengal_display_boot_sh(original: &str) -> Result<String> {
    patch_display_boot_sh_prop(original, "vendor.display.enable_rounded_corner")
}

/// Fixes the invalid Node="no" typo on <SysNode Idx="0x6" ... /> in stock bengal
/// /vendor/etc/perf/targetsysnodesconfigs.xml by rewriting it to Supported="no" so libqti-perfd
/// skips the unsupported sysfs node instead of attempting open("no"). Idempotent.
pub fn patch_bengal_targetsysnodesconfigs_xml(original: &str) -> Result<String> {
    let doc = parse_xml(original, "targetsysnodesconfigs.xml")?;
    require_xml_tags(
        &doc,
        "targetsysnodesconfigs.xml",
        &["ResourceConfigs", "PerfResources"],
    )?;

    let mut matched = false;
    let mut edits = Vec::new();
    for node in doc
        .descendants()
        .filter(|node| node.has_tag_name("SysNode"))
    {
        if node.attribute("Idx") != Some("0x6") {
            continue;
        }
        if matched {
            bail!("Duplicate <SysNode Idx=\"0x6\"> in targetsysnodesconfigs.xml");
        }
        matched = true;
        if node.attribute("Supported") == Some("no") && node.attribute("Node").is_none() {
            continue;
        }
        if node.attribute("Node") != Some("no") || node.attribute("Supported").is_some() {
            bail!(
                "Unexpected attributes on <SysNode Idx=\"0x6\"> in targetsysnodesconfigs.xml \
                 (Node={:?}, Supported={:?})",
                node.attribute("Node"),
                node.attribute("Supported"),
            );
        }
        edits.push((
            node.range(),
            b"<SysNode Idx=\"0x6\" Supported=\"no\" />".to_vec(),
        ));
    }
    if !matched {
        bail!("Missing <SysNode Idx=\"0x6\"> in targetsysnodesconfigs.xml");
    }
    apply_str_edits(original, edits)
}

// MPCTLV3 opcodes in bengal's animation boost (Id="0x00001083", Target="bengal") that cap big and
// little cluster maximum frequencies below their 2400 MHz and 1900.8 MHz peak OPPs.
const ANIMATION_BOOST_ID: &str = "0x00001083";
const BENGAL_TARGET_NAME: &str = "bengal";
const OPCODE_CPUBOOST_MAX_FREQ_BIG: &str = "0x40804000";
const OPCODE_CPUBOOST_MAX_FREQ_LITTLE: &str = "0x40804100";
const STOCK_ANIM_BIG_MAX_CAP: &str = "2016";
const STOCK_ANIM_LITTLE_MAX_CAP: &str = "1804";
const UNCAPPED_CPU_MAX_FREQ: &str = "0xFFF";

fn uncap_bengal_animation_boost_resources(resources: &str) -> Result<Option<String>> {
    let mut tokens: Vec<&str> = resources
        .split(',')
        .map(str::trim)
        .filter(|tok| !tok.is_empty())
        .collect();
    if !tokens.len().is_multiple_of(2) {
        bail!("Odd number of MPCTLV3 tokens in bengal animation boost Resources: '{resources}'");
    }

    let mut saw_big_max = false;
    let mut saw_little_max = false;
    let mut changed = false;
    let mut idx = 0_usize;
    while idx < tokens.len() {
        let opcode = tokens[idx];
        let val = tokens[idx + 1];
        if opcode == OPCODE_CPUBOOST_MAX_FREQ_BIG {
            saw_big_max = true;
            if val == STOCK_ANIM_BIG_MAX_CAP {
                tokens[idx + 1] = UNCAPPED_CPU_MAX_FREQ;
                changed = true;
            } else if val != UNCAPPED_CPU_MAX_FREQ {
                bail!("Unexpected big max freq '{val}' in bengal animation boost");
            }
        } else if opcode == OPCODE_CPUBOOST_MAX_FREQ_LITTLE {
            saw_little_max = true;
            if val == STOCK_ANIM_LITTLE_MAX_CAP {
                tokens[idx + 1] = UNCAPPED_CPU_MAX_FREQ;
                changed = true;
            } else if val != UNCAPPED_CPU_MAX_FREQ {
                bail!("Unexpected little max freq '{val}' in bengal animation boost");
            }
        }
        idx += 2;
    }

    if !saw_big_max || !saw_little_max {
        bail!("Missing big/little CPUBOOST_MAX_FREQ opcodes in bengal animation boost");
    }
    Ok(changed.then(|| tokens.join(", ")))
}

/// Removes the artificial big/little CPU max frequency caps (2016/1804 MHz) from bengal's
/// animation boost (Id="0x00001083", Target="bengal") in /vendor/etc/perf/perfboostsconfig.xml by
/// setting 0x40804000 and 0x40804100 to 0xFFF so animations can reach peak 2400/1900.8 MHz OPPs.
/// Idempotent.
pub fn patch_bengal_perfboostsconfig_xml(original: &str) -> Result<String> {
    let doc = parse_xml(original, "perfboostsconfig.xml")?;
    require_xml_tags(&doc, "perfboostsconfig.xml", &["BoostConfigs", "PerfBoost"])?;

    let mut matched = false;
    let mut edits = Vec::new();
    for node in doc.descendants().filter(|node| node.has_tag_name("Config")) {
        if node.attribute("Id") != Some(ANIMATION_BOOST_ID)
            || node.attribute("Target") != Some(BENGAL_TARGET_NAME)
        {
            continue;
        }
        if matched {
            bail!("Duplicate animation boost <Config Id=\"0x00001083\" Target=\"bengal\">");
        }
        matched = true;
        let res_attr = node
            .attribute_node("Resources")
            .context("Missing Resources attribute on bengal animation boost <Config>")?;
        if let Some(updated) = uncap_bengal_animation_boost_resources(res_attr.value())? {
            edits.push((res_attr.range_value(), updated.into_bytes()));
        }
    }
    if !matched {
        bail!("Missing animation boost <Config Id=\"0x00001083\" Target=\"bengal\">");
    }
    apply_str_edits(original, edits)
}
