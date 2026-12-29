//! Per-platform unlock and inactive-slot installer backends for qhen_unlock.

use std::fmt;

use qhen_sys::Platform;

use crate::cli::Cli;

/// Static backend descriptor for one compiled-in hardware platform.
#[derive(Clone, Copy)]
pub struct UnlockBackend {
    pub platform: Platform,
    pub run: fn(&Cli) -> Result<(), String>,
}

impl fmt::Debug for UnlockBackend {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("UnlockBackend")
            .field("platform", &self.platform)
            .finish()
    }
}

/// Validates live ro.product.vendor.device against all compiled-in platforms.
pub fn validate_live_platform(vendor_device: Option<&str>) -> Result<Platform, String> {
    let device = vendor_device.map(str::trim).filter(|text| !text.is_empty());
    let supported = Platform::format_supported_vendor_devices();
    let Some(device) = device else {
        return Err(format!(
            "Cannot verify device identity: ro.product.vendor.device is empty (expected {supported})"
        ));
    };
    Platform::from_vendor_device(device)
        .ok_or_else(|| format!("Unsupported device '{device}': qhen_unlock supports {supported}"))
}

include!(concat!(env!("OUT_DIR"), "/unlock_platforms.rs"));
