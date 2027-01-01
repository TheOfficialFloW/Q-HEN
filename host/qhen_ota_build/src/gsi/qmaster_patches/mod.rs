//! Modular ZIP, AXML/ARSC resource, and Dalvik DEX patchers for GSI system and Sony host APKs.

mod dex;
mod qmaster;
mod services;
mod sony_apps;
mod zip_axml_arsc;

pub use qmaster::patch_qmaster_apk_bytes;
#[doc(hidden)]
pub use qmaster::{
    nop_qmaster_sleep_timeout_clobber, nop_qmaster_system_power_wakelocks,
    patch_qmaster_react_teardown_in_dex, patch_system_display_remove_listeners_in_dex,
};

#[doc(hidden)]
pub use services::{
    patch_display_policy_validate_dex, patch_phone_window_manager_dex,
    patch_phone_window_manager_mute_key_dex, patch_wm_session_dex,
};
pub use services::{
    patch_launcher3_apk_bytes_raw, patch_services_jar_bytes_raw,
    patch_settings_provider_apk_bytes_raw,
};

pub use sony_apps::{
    SystemUiPatchStats, patch_and_resign_sony_priv_apk,
    patch_audioservicehost_apk_open_device_guard, patch_audioservicehost_dex_open_device_guard,
    patch_authservicehost_apk_bytes, patch_systemui_apk_bytes, patch_systemui_dex_with_stats,
};
#[doc(hidden)]
pub use sony_apps::{patch_audioservice_dex_bytes_inner, patch_systemui_status_bar_unbind};

#[doc(hidden)]
pub use dex::{
    DexMethodEntry, DexTables, collect_dalvik_insn_offsets, get_method_insns, parse_dex_tables,
    read_i32_unit, read_u16, read_u16_unit, read_u32, read_uleb128, update_dex_hashes, write_u16,
    write_u32,
};
#[doc(hidden)]
pub use zip_axml_arsc::{
    find_qmaster_icon_paths_from_arsc, strip_axml_shared_user_id,
    strip_qmaster_boot_components_axml, strip_systemui_psbutton_perm_axml, try_pad_deflate_to_len,
};

// Binary XML (ResXMLTree) and ARSC (ResTable) constants.
#[doc(hidden)]
pub const AXML_FILE_MAGIC: u32 = 0x0008_0003;
#[doc(hidden)]
pub const AXML_CHUNK_RES_MAP: u16 = 0x0180;
#[doc(hidden)]
pub const AXML_CHUNK_START_ELEMENT: u16 = 0x0102;
#[doc(hidden)]
pub const AXML_CHUNK_END_ELEMENT: u16 = 0x0103;
#[doc(hidden)]
pub const AXML_UTF8_FLAG: u32 = 1 << 8;
#[doc(hidden)]
pub const ANDROID_ATTR_NAME: u32 = 0x0101_0003;
#[doc(hidden)]
pub const ANDROID_ATTR_PERMISSION: u32 = 0x0101_0006;
#[doc(hidden)]
pub const ANDROID_ATTR_SHARED_USER_ID: u32 = 0x0101_000B;

#[doc(hidden)]
pub const ARSC_CHUNK_STRING_POOL: u16 = 0x0001;
#[doc(hidden)]
pub const ARSC_CHUNK_TABLE_PACKAGE: u16 = 0x0200;
#[doc(hidden)]
pub const ARSC_CHUNK_TABLE_TYPE: u16 = 0x0201;

// Sony & AOSP class descriptors, package names, and constants shared across modules/tests.
#[doc(hidden)]
pub const QMASTER_PKG: &str = "com.playstation.qlite.qmaster";
#[doc(hidden)]
pub const QMASTER_NATIVE_PERF_CLS: &str =
    "Lcom/playstation/nativeperformance/NativePerformanceModule;";
#[doc(hidden)]
pub const PSW_USB_RECEIVER_CLS: &str =
    "Lcom/playstation/pswireless/usb/UsbAdapterNetwork$UsbReceiver;";

#[doc(hidden)]
pub const SYSTEM_UI_PS_RECEIVER_CLS: &str =
    "com.playstation.qlite.systemui.PSButtonBroadcastReceiver";
#[doc(hidden)]
pub const SYSTEM_UI_STATUS_BAR_RECEIVER_MANIFEST_CLS: &str =
    "com.playstation.qlite.systemui.StatusBarControlReceiver";
#[doc(hidden)]
pub const SYSTEM_UI_PROFILE_RECEIVER_CLS: &str = "androidx.profileinstaller.ProfileInstallReceiver";
#[doc(hidden)]
pub const SYSTEM_UI_SERVICE_CLS: &str = "Lcom/playstation/qlite/services/systemui/SystemUIService;";
#[doc(hidden)]
pub const SYSTEM_UI_OVERLAY_MANAGER_CLS: &str =
    "Lcom/playstation/qlite/services/rnoverlay/ReactOverlayManager;";
#[doc(hidden)]
pub const SYSTEM_UI_APP_STATE_MANAGER_CLS: &str =
    "Lcom/playstation/qlite/services/shared/appstate/AppStateManager;";
#[doc(hidden)]
pub const SYSTEM_UI_LOCK_STATE_HELPER_CLS: &str =
    "Lcom/playstation/qlite/services/systemui/LockStateHelperModule;";
#[doc(hidden)]
pub const SYSTEM_UI_SYSTEM_BTN_HANDLER_CLS: &str =
    "Lcom/playstation/qlite/services/audioservicehost/SystemButtonHandler;";
#[doc(hidden)]
pub const SYSTEM_UI_EXIT_GAME_LOG_STR: &str = "Exit third-party game: ";
#[doc(hidden)]
pub const SYSTEM_UI_PS_PRESS_LOG_STR: &str = "PS Button pressed: keyCode=";
#[doc(hidden)]
pub const SYSTEM_UI_OVERLAY_TYPE_SYSTEM: u16 = 2003;
#[doc(hidden)]
pub const SYSTEM_UI_OVERLAY_TYPE_APP: u16 = 2038;
#[doc(hidden)]
pub const KEYCODE_BUTTON_MODE: u16 = 110;

#[doc(hidden)]
pub const DISPLAY_POLICY_CLS: &str = "Lcom/android/server/wm/DisplayPolicy;";
#[doc(hidden)]
pub const DISPLAY_CONTENT_CLS: &str = "Lcom/android/server/wm/DisplayContent;";
#[doc(hidden)]
pub const WINDOW_STATE_CLS: &str = "Lcom/android/server/wm/WindowState;";
#[doc(hidden)]
pub const WINDOW_MANAGER_LAYOUT_PARAMS_CLS: &str = "Landroid/view/WindowManager$LayoutParams;";
#[doc(hidden)]
pub const PHONE_WINDOW_MANAGER_CLS: &str = "Lcom/android/server/policy/PhoneWindowManager;";
#[doc(hidden)]
pub const WM_SESSION_CLS: &str = "Lcom/android/server/wm/Session;";
#[doc(hidden)]
pub const WINDOW_PROCESS_CONTROLLER_CLS: &str = "Lcom/android/server/wm/WindowProcessController;";
#[doc(hidden)]
pub const WINDOW_MANAGER_SERVICE_CLS: &str = "Lcom/android/server/wm/WindowManagerService;";
#[doc(hidden)]
pub const WINDOW_MANAGER_FUNCS_CLS: &str =
    "Lcom/android/server/policy/WindowManagerPolicy$WindowManagerFuncs;";
#[doc(hidden)]
pub const ATM_SERVICE_CLS: &str = "Lcom/android/server/wm/ActivityTaskManagerService;";
#[doc(hidden)]
pub const APP_OPS_MANAGER_CLS: &str = "Landroid/app/AppOpsManager;";
#[doc(hidden)]
pub const ANDROID_CONTEXT_CLS: &str = "Landroid/content/Context;";
#[doc(hidden)]
pub const APPLICATION_INFO_CLS: &str = "Landroid/content/pm/ApplicationInfo;";
#[doc(hidden)]
pub const PRIVATE_FLAG_TRUSTED_OVERLAY_HIGH16: u16 = 0x2000;

// Dalvik bytecode opcodes exported for unit/integration tests and submodules.
#[doc(hidden)]
pub const DALVIK_OP_NOP: u16 = 0x0000;
#[doc(hidden)]
pub const DALVIK_OP_MOVE_RESULT: u8 = 0x0A;
#[doc(hidden)]
pub const DALVIK_OP_MOVE_RESULT_OBJECT: u16 = 0x0C;
#[doc(hidden)]
pub const DALVIK_OP_RETURN_VOID: u16 = 0x0E;
#[doc(hidden)]
pub const DALVIK_OP_RETURN: u16 = 0x0F;
#[doc(hidden)]
pub const DALVIK_OP_RETURN_OBJECT: u16 = 0x11;
#[doc(hidden)]
pub const DALVIK_OP_CONST_4: u16 = 0x12;
#[doc(hidden)]
pub const DALVIK_OP_CONST_16: u16 = 0x13;
#[doc(hidden)]
pub const DALVIK_OP_CONST_HIGH16: u16 = 0x15;
#[doc(hidden)]
pub const DALVIK_OP_CONST_STRING: u16 = 0x1A;
#[doc(hidden)]
pub const DALVIK_OP_NEW_INSTANCE: u16 = 0x22;
#[doc(hidden)]
pub const DALVIK_OP_GOTO_16: u16 = 0x0029;
#[doc(hidden)]
pub const DALVIK_OP_PACKED_SWITCH: u16 = 0x002B;
#[doc(hidden)]
pub const DALVIK_OP_IF_NE: u16 = 0x33;
#[doc(hidden)]
pub const DALVIK_OP_IF_LE: u16 = 0x37;
#[doc(hidden)]
pub const DALVIK_OP_IF_EQZ: u16 = 0x38;
#[doc(hidden)]
pub const DALVIK_OP_IF_NEZ: u16 = 0x39;
#[doc(hidden)]
pub const DALVIK_OP_AGET_BYTE: u16 = 0x48;
#[doc(hidden)]
pub const DALVIK_OP_IGET: u16 = 0x52;
#[doc(hidden)]
pub const DALVIK_OP_IGET_OBJECT: u16 = 0x54;
#[doc(hidden)]
pub const DALVIK_OP_IGET_BOOLEAN: u16 = 0x55;
#[doc(hidden)]
pub const DALVIK_OP_IPUT_OBJECT: u16 = 0x5B;
#[doc(hidden)]
pub const DALVIK_OP_IPUT_BOOLEAN: u16 = 0x5C;
#[doc(hidden)]
pub const DALVIK_OP_SGET_OBJECT: u16 = 0x62;
#[doc(hidden)]
pub const DALVIK_OP_INVOKE_VIRTUAL: u16 = 0x6E;
#[doc(hidden)]
pub const DALVIK_OP_INVOKE_VIRTUAL_1: u16 = 0x106E;
#[doc(hidden)]
pub const DALVIK_OP_INVOKE_STATIC_1: u16 = 0x1071;
#[doc(hidden)]
pub const DALVIK_OP_INVOKE_STATIC_3: u16 = 0x3071;
#[doc(hidden)]
pub const DALVIK_OP_INVOKE_INTERFACE_2: u16 = 0x2072;
#[doc(hidden)]
pub const DALVIK_OP_INVOKE_VIRTUAL_RANGE: u16 = 0x74;

macro_rules! some_or_false {
    ($expr:expr) => {
        match $expr {
            Some(val) => val,
            None => return Ok(false),
        }
    };
}
pub(super) use some_or_false;

pub(super) fn is_classes_dex(name: &str) -> bool {
    name.starts_with("classes") && name.ends_with(".dex")
}

pub(super) fn find_bytes(
    haystack: &[u8],
    needle: &[u8],
    start: usize,
    end: usize,
) -> Option<usize> {
    let clamped_end = end.min(haystack.len());
    if start >= clamped_end || needle.is_empty() {
        return None;
    }
    haystack[start..clamped_end]
        .windows(needle.len())
        .position(|window| window == needle)
        .map(|rel| start + rel)
}

pub(super) fn replace_bytes_all(buf: &mut [u8], needle: &[u8], repl: &[u8]) {
    if needle.is_empty() || needle.len() != repl.len() {
        return;
    }
    let mut pos = 0usize;
    while let Some(found) = find_bytes(buf, needle, pos, buf.len()) {
        buf[found..found + repl.len()].copy_from_slice(repl);
        pos = found + repl.len();
    }
}
