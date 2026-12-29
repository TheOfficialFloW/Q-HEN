//! PUP CDN host and firmware ceiling policy for the `bengal` platform.

use crate::platform::PlatformProfile;

pub const PROFILE: PlatformProfile = PlatformProfile {
    name: "bengal",
    pup_guard_hosts: &["dwc.dl.playstation.net"],
    max_pup_version: (6, 0, 0),
};
