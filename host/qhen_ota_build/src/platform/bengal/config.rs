//! Bengal-specific staged override paths and HIDL Bluetooth VINTF manifest fragment.

/// Target bengal vendor manifest masked with PATCHED_VENDOR_VINTF_MANIFEST_PATH.
pub const TARGET_BENGAL_VENDOR_VINTF_MANIFEST_PATH: &str = "/vendor/etc/vintf/manifest.xml";

/// HIDL Bluetooth HAL framework VINTF manifest fragment (bengal).
pub const BLUETOOTH_HIDL_VINTF_HALS_XML: &str = include_str!("bluetooth_vintf_hals.xml");

/// Target bengal vendor WLAN INI overridden with PATCHED_WCNSS_QCOM_CFG_PATH.
pub const TARGET_BENGAL_WCNSS_QCOM_CFG_PATH: &str = "/vendor/etc/wifi/WCNSS_qcom_cfg.ini";

/// On-device path for the patched bengal HIDL audio policy configuration (derived from
/// audio_policy_configuration_gaming.xml, dropping absent FM Tuner/Earpiece, clamping input
/// mixPorts to 1, and replacing primary A2DP offload sinks with the software A2DP module).
pub const PATCHED_BENGAL_AUDIO_POLICY_CONFIG_PATH: &str =
    "/system/etc/qhen_audio_policy_configuration.xml";

/// Target bengal vendor audio policy configuration overridden with
/// PATCHED_BENGAL_AUDIO_POLICY_CONFIG_PATH.
pub const TARGET_BENGAL_AUDIO_POLICY_CONFIG_PATH: &str =
    "/vendor/etc/audio_policy_configuration.xml";

/// On-device path for the patched bengal PAL resourcemanager_bengal_qrd.xml (routes speaker-mic
/// to handset-mic and selects single-mic Fluence SMECNS for bengal's single-mic hardware).
pub const PATCHED_BENGAL_RESOURCE_MANAGER_PATH: &str =
    "/system/etc/qhen_resourcemanager_bengal_qrd.xml";

/// Target bengal vendor PAL resource manager XML.
pub const TARGET_BENGAL_RESOURCE_MANAGER_PATH: &str = "/vendor/etc/resourcemanager_bengal_qrd.xml";

/// On-device path for the patched bengal PAL usecaseKvManager.xml (pairs with the resource manager
/// patch to route VoIP TX and voice recognition through single-mic PCM record and SMECNS).
pub const PATCHED_BENGAL_USECASE_KV_MANAGER_PATH: &str = "/system/etc/qhen_usecaseKvManager.xml";

/// Target bengal vendor PAL usecaseKvManager.xml.
pub const TARGET_BENGAL_USECASE_KV_MANAGER_PATH: &str = "/vendor/etc/usecaseKvManager.xml";

/// Target bengal vendor USB audio policy configuration overridden with
/// PATCHED_USB_AUDIO_POLICY_CONFIG_PATH.
pub const TARGET_BENGAL_USB_AUDIO_POLICY_CONFIG_PATH: &str =
    "/vendor/etc/usb_audio_policy_configuration.xml";

/// On-device path for the patched bengal targetsysnodesconfigs.xml (fixes the Node="no" typo on
/// SysNode Idx="0x6" to Supported="no").
pub const PATCHED_BENGAL_PERF_SYSNODES_CONFIG_PATH: &str =
    "/system/etc/qhen_targetsysnodesconfigs.xml";

/// Target bengal vendor targetsysnodesconfigs.xml.
pub const TARGET_BENGAL_PERF_SYSNODES_CONFIG_PATH: &str =
    "/vendor/etc/perf/targetsysnodesconfigs.xml";
