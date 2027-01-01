#!/system/bin/sh
# Runtime helper for qhen.rc: USB hub power/standby transitions, sysfs tuning,
# charge-limit permissions, and post-boot dexopt.

HUB_DIR=/sys/devices/platform/soc/soc:qcom,usb-hub-data
HUB_POWER_CTRL="$HUB_DIR/hubPowerCtrl"
HUB_ALL_POWER_CTRL="$HUB_DIR/hubAllPowerCtrl"
HUB_DETECT_SHOW="$HUB_DIR/detectShow"
BATTERY_CAPACITY_ALERT_MAX=/sys/class/power_supply/battery/capacity_alert_max
PACKAGES_LIST_PATH=/data/system/packages.list
QHEN_APP_PACKAGE=com.qhen
USB_ONLINE_PATH=/sys/class/power_supply/usb/online
HUB_LOCK_TIMEOUT_S=10
HUB_SLEEP_RETRIES=40
FTS_DRIVER_PREFIX=/sys/bus/i2c/drivers/fts_ts
USB_DEVICES_DIR=/sys/bus/usb/devices
USB_DRIVER_DIR=/sys/bus/usb/drivers/usb
BACKLIGHT_DIR=/sys/class/backlight/panel0-backlight
QHEN_SYSFS_DIR=/sys/kernel/qhen
DUALSENSE_DEV=/dev/dualsense
EXTRA_PART_DEV=/dev/block/mapper/extra
EXTRA_MOUNT_DIR=/data/media/0/Extra
FUSE_LOWER_DIR=/mnt/pass_through/0/emulated
FUSE_LOWER_RETRIES=100
# Optional lowercase hex VID/PID restricting USB port 1-1 matching when port 1-1
# can also host external devices. When empty, 1-1 is always treated as the
# dedicated internal hub.
INTERNAL_HUB_VID=""
INTERNAL_HUB_PID=""
# Optional sysfs flag path reading 1 while external USB host mode is active.
EXTERNAL_HOST_FLAG=""
GPU_DEVFREQ=/sys/class/kgsl/kgsl-3d0/devfreq
CPU_GOV_GLOB=/sys/devices/system/cpu/cpu*/cpufreq/scaling_governor
# Records "<governor path> <previous governor>" lines written by perf_on so
# perf_off can restore the exact governors that were active before.
PERF_STATE_FILE=/data/local/tmp/qhen_perf_state

# Serialize hub power transitions because the hub driver's hubAllPowerCtrl
# sysfs store has no internal locking. Locking the sysfs node directly avoids
# creating a lock file and releases automatically if the process exits or dies.
with_hub_lock() {
    if [ ! -r "$HUB_ALL_POWER_CTRL" ]; then
        "$@"
        return
    fi
    {
        # Clear mksh's close-on-exec flag so flock operates on the block's open
        # file description and stays held until the callback returns.
        timeout "$HUB_LOCK_TIMEOUT_S" flock -x 9 9<&9 2>/dev/null || return 1
        "$@"
    } 9< "$HUB_ALL_POWER_CTRL"
}

# Silence FocalTech touch coordinate logging.
silence_fts_logging() {
    for entry_path in "$FTS_DRIVER_PREFIX"*/*/fts_log_level; do
        [ -w "$entry_path" ] && echo 0 > "$entry_path" 2>/dev/null
    done
    return 0
}

# Early on-boot pass: silence touch logging (vendor 0777 sysfs modes are
# tightened directly by qhen.rc).
boot_sysfs() {
    silence_fts_logging
    return 0
}

# Grant com.qhen group-write access (system:<com.qhen uid>, mode 0664) to the
# stock charger's PMIC-SDAM-backed charge limit node so ChargeLimitActivity can
# read and write it directly while keeping all other apps blocked by DAC. Runs
# in tune_sysfs (after sys.boot_completed=1) so PackageManager has written
# packages.list, the battery power_supply has probed, and early vendor chown
# scripts (such as init.qti.chg_policy.sh) have already finished.
grant_charge_limit_access() {
    [ -e "$BATTERY_CAPACITY_ALERT_MAX" ] && [ -r "$PACKAGES_LIST_PATH" ] || return 0
    qhen_uid=""
    while read -r pkg_name pkg_uid _rest; do
        if [ "$pkg_name" = "$QHEN_APP_PACKAGE" ]; then
            qhen_uid="$pkg_uid"
            break
        fi
    done < "$PACKAGES_LIST_PATH"
    case "$qhen_uid" in
        ''|*[!0-9]*) return 0 ;;
    esac
    # Require a regular Android app UID (AID_APP_START = 10000) so a malformed
    # entry can never widen group ownership to a system or root GID.
    [ "$qhen_uid" -ge 10000 ] 2>/dev/null || return 0
    chown "system:$qhen_uid" "$BATTERY_CAPACITY_ALERT_MAX" 2>/dev/null || return 0
    chmod 0664 "$BATTERY_CAPACITY_ALERT_MAX" 2>/dev/null
    return 0
}

# Post-boot pass (after kernel-post-boot stops): silence touch logging and grant
# com.qhen access to capacity_alert_max.
tune_sysfs() {
    boot_sysfs
    grant_charge_limit_access
    return 0
}

is_mounted() {
    grep -q " $1 " /proc/mounts 2>/dev/null
}

# Wait until vold has bound /data/media to the FUSE daemon's lower directory. It
# does so about 0.2 s after ce_available is set and without MS_REC, so a partition
# mounted before that is missing there and apps only reach the empty directory
# underneath. One mounted after it propagates. Give up after 10 s (100 x 0.1 s).
wait_for_fuse_lower_dir() {
    retries_left=$FUSE_LOWER_RETRIES
    until is_mounted "$FUSE_LOWER_DIR"; do
        [ "$retries_left" -gt 0 ] || return 1
        sleep 0.1
        retries_left=$((retries_left - 1))
    done
}

# Auto-mount an optional user-created logical partition (/dev/block/mapper/extra)
# at /data/media/0/Extra (exposed to apps via FUSE as /sdcard/Extra). Never
# formats the device automatically; skips silently if absent or unformatted.
mount_extra_partition() {
    [ -b "$EXTRA_PART_DEV" ] || return 0
    [ -d /data/media/0 ] || return 0
    is_mounted "$EXTRA_MOUNT_DIR" && return 0
    wait_for_fuse_lower_dir
    mkdir -p "$EXTRA_MOUNT_DIR" 2>/dev/null || return 0
    if ! mount -t ext4 -o noatime,nosuid,nodev "$EXTRA_PART_DEV" "$EXTRA_MOUNT_DIR" 2>/dev/null \
        && ! mount -t f2fs -o noatime,nosuid,nodev "$EXTRA_PART_DEV" "$EXTRA_MOUNT_DIR" 2>/dev/null; then
        return 0
    fi
    chown 1023:1023 "$EXTRA_MOUNT_DIR" 2>/dev/null || true
    chmod 0775 "$EXTRA_MOUNT_DIR" 2>/dev/null || true
    chcon u:object_r:media_rw_data_file:s0 "$EXTRA_MOUNT_DIR" 2>/dev/null || true
    return 0
}

# Compile QHen.apk and DEX-patched system apps whose stale prebuilt OAT files
# were removed. Without -f, ART Service skips packages already compiled at or
# above the requested filter.
dexopt_patched_apps() {
    /system/bin/cmd package compile -m speed com.qhen >/dev/null 2>&1 || true
    for pkg_name in com.android.launcher3 com.android.settings; do
        /system/bin/cmd package compile -m speed-profile "$pkg_name" >/dev/null 2>&1 || true
    done
    return 0
}

get_hub_state() {
    getprop sys.qhen.hub_state 2>/dev/null
}

is_backlight_on() {
    bl_power=$(cat "$BACKLIGHT_DIR/bl_power" 2>/dev/null)
    case "$bl_power" in
        ""|0*) ;;
        *) return 1 ;;
    esac
    brightness=$(cat "$BACKLIGHT_DIR/brightness" 2>/dev/null)
    if [ -n "$brightness" ]; then
        [ "$brightness" -gt 0 ] 2>/dev/null || return 1
    fi
    return 0
}

is_hub_power_on() {
    case "$(cat "$HUB_ALL_POWER_CTRL" 2>/dev/null)" in
        0*) return 1 ;;
        *) return 0 ;;
    esac
}

is_usb_online() {
    case "$(cat "$USB_ONLINE_PATH" 2>/dev/null)" in
        1*) return 0 ;;
        *) return 1 ;;
    esac
}

is_usb_device_mode() {
    case "$(cat "$HUB_DETECT_SHOW" 2>/dev/null)" in
        1*) return 0 ;;
        *) return 1 ;;
    esac
}

is_usb_device_mode_selected() {
    [ "$(getprop sys.qhen.usb_device_mode 2>/dev/null)" = "1" ]
}

is_external_host_active() {
    [ -n "$EXTERNAL_HOST_FLAG" ] || return 1
    case "$(cat "$EXTERNAL_HOST_FLAG" 2>/dev/null)" in
        1*) return 0 ;;
        *) return 1 ;;
    esac
}

# Match the internal root hub at 1-1 (restricted to INTERNAL_HUB_VID/PID when
# configured).
is_internal_root_hub() {
    [ -z "$INTERNAL_HUB_VID" ] && return 0
    vendor_id=$(cat "$USB_DEVICES_DIR/1-1/idVendor" 2>/dev/null)
    [ "$vendor_id" = "$INTERNAL_HUB_VID" ] || return 1
    product_id=$(cat "$USB_DEVICES_DIR/1-1/idProduct" 2>/dev/null)
    [ "$product_id" = "$INTERNAL_HUB_PID" ]
}

should_sleep() {
    [ "$(get_hub_state)" = "sleep" ] && ! is_backlight_on
}

should_wake() {
    [ "$(get_hub_state)" = "on" ] || is_backlight_on
}

dualsense_needs_cycle() {
    [ "$had_dualsense" = "1" ] && [ ! -e "$DUALSENSE_DEV" ]
}

can_abort_sleep() {
    ! should_sleep && ! dualsense_needs_cycle
}

rebind_root_hub() {
    # Re-bind the internal root hub if an unbind was interrupted before power-off.
    is_external_host_active && return 0
    if [ -e "$USB_DEVICES_DIR/1-1" ] && [ ! -e "$USB_DEVICES_DIR/1-1/driver" ] \
        && is_internal_root_hub; then
        printf '%s' "1-1" > "$USB_DRIVER_DIR/bind" 2>/dev/null
    fi
}

wake_hub() {
    is_usb_device_mode_selected && return 0
    # Write unconditionally because device-mode sleep can power down internal
    # peripherals while leaving hubAllPowerCtrl reading 1. When already powered
    # on, the hub driver store is a no-op.
    echo 1 > "$HUB_ALL_POWER_CTRL" 2>/dev/null
    rebind_root_hub
}

wake_if_requested() {
    if [ "$(get_hub_state)" = "on" ]; then
        wake_hub
    fi
}

wake_if_lit() {
    if is_backlight_on; then
        wake_hub
    else
        echo 0 > "$QHEN_SYSFS_DIR/screen_on" 2>/dev/null
    fi
}

is_sony_internal_device() {
    dev_dir=$1
    vendor_id=$(cat "$dev_dir/idVendor" 2>/dev/null)
    [ "$vendor_id" = "054c" ] || return 1
    product_id=$(cat "$dev_dir/idProduct" 2>/dev/null)
    case "$product_id" in
        # DualSense, Portal controller, and PS Link adapters.
        0ce6|0e45|0ecc|0fa3) return 0 ;;
        *) return 1 ;;
    esac
}

append_bound_hub() {
    hub_id=$1
    [ -e "$USB_DRIVER_DIR/$hub_id" ] || return 0
    case " $bound_hubs " in
        *" $hub_id "*) ;;
        *) bound_hubs="$bound_hubs $hub_id" ;;
    esac
}

collect_internal_hubs() {
    bound_hubs=""
    # Keep external USB-C headsets, hubs, and controllers bound while external
    # USB host mode is active.
    is_external_host_active && return 0
    for dev_dir in "$USB_DEVICES_DIR"/*; do
        dev_name=${dev_dir##*/}
        case "$dev_name" in
            *:* ) continue ;;
            *.* ) ;;
            * ) continue ;;
        esac
        if is_sony_internal_device "$dev_dir"; then
            append_bound_hub "${dev_name%.*}"
        fi
    done
    if is_internal_root_hub; then
        append_bound_hub "1-1"
    fi
}

write_hub_driver_action() {
    action=$1
    for hub_id in $bound_hubs; do
        printf '%s' "$hub_id" > "$USB_DRIVER_DIR/$action" 2>/dev/null
    done
}

# Wait briefly for host-detect-gpio to leave device mode after a USB-C host is
# unplugged during sleep so writing 0 to hubAllPowerCtrl cuts the hub rails.
wait_for_host_mode_after_unplug() {
    [ -r "$HUB_DETECT_SHOW" ] || return 0
    is_external_host_active && return 0
    waited_for_host=0
    # Bound waiting to 5 s (20 polls at 0.25 s) for the host-detect GPIO and mux teardown.
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        should_sleep || return 1
        is_external_host_active && return 0
        is_usb_online && return 0
        is_usb_device_mode || break
        waited_for_host=1
        sleep 0.25
    done
    # Allow the hub driver's reset pulse to deassert before powering down the hub.
    if [ "$waited_for_host" = "1" ] && ! is_usb_device_mode; then
        sleep 0.05
    fi
    return 0
}

# Put the DualSense MCU to sleep, unbind internal USB hubs while clocks stay
# active, and drop hubAllPowerCtrl to allow s2idle. Host-mode wakeup protection
# lives in qhen.ko. Returns 1 if sleep was skipped or undone by a lit panel or a
# wake request.
enter_sleep() {
    should_sleep || return 1
    is_hub_power_on || return 0

    wait_for_host_mode_after_unplug || return 1

    had_dualsense=0
    if [ -e "$DUALSENSE_DEV" ]; then
        had_dualsense=1
        echo 1 > "$QHEN_SYSFS_DIR/sleep" 2>/dev/null
    fi
    # Once the sleep feature report disconnects the DualSense, keep going and
    # cycle hub power rather than returning early with the controller offline.
    can_abort_sleep && return 1

    collect_internal_hubs
    write_hub_driver_action unbind
    if can_abort_sleep; then
        write_hub_driver_action bind
        return 1
    fi

    echo 0 > "$HUB_ALL_POWER_CTRL" 2>/dev/null
    # Bring the hub straight back up if wake arrived during teardown (or after
    # forcing a power cycle to recover a disconnected DualSense).
    if should_wake; then
        wake_hub
        return 1
    fi
    return 0
}

# Retry a skipped sleep (panel still lit or hub lock timeout) because init does
# not re-trigger while hub_state stays "sleep", and a powered hub blocks suspend.
# Wait with the lock released so wake can take it, and poll faster than
# QHenPowerController's 800 ms sleep delay so a newer transition ends this loop.
sleep_hub() {
    retries_left=$HUB_SLEEP_RETRIES
    until with_hub_lock enter_sleep; do
        [ "$(get_hub_state)" = "sleep" ] || return 0
        [ "$retries_left" -gt 0 ] || return 1
        sleep 0.5
        retries_left=$((retries_left - 1))
    done
}

set_usb_device_mode() {
    mode=$1
    [ -w "$HUB_POWER_CTRL" ] && echo "$mode" > "$HUB_POWER_CTRL" 2>/dev/null
    if [ "$mode" = "1" ]; then
        if [ -e "$DUALSENSE_DEV" ]; then
            echo 1 > "$QHEN_SYSFS_DIR/sleep" 2>/dev/null
        fi
        collect_internal_hubs
        write_hub_driver_action unbind
        echo 0 > "$HUB_ALL_POWER_CTRL" 2>/dev/null
    elif should_wake; then
        wake_hub
    fi
    return 0
}

# Grant Qmaster/AudioServiceHost runtime permissions and com.qhen's usage-stats
# AppOp on boot so in-place GSI updates work without wiping /data.
# GRANT_RUNTIME_PERMISSIONS and MANAGE_APP_OPS_MODES are signature|installer|verifier
# (not signature|privileged), so a testkey-signed priv-app cannot hold them.
grant_runtime_perms() {
    appops set com.qhen GET_USAGE_STATS allow >/dev/null 2>&1 || true
    for pkg in com.playstation.qlite.services.audioservicehost com.playstation.qlite.qmaster; do
        pm path "$pkg" >/dev/null 2>&1 || continue
        pm grant "$pkg" android.permission.RECORD_AUDIO >/dev/null 2>&1 || true
    done
    if pm path com.playstation.qlite.qmaster >/dev/null 2>&1; then
        pm grant com.playstation.qlite.qmaster android.permission.ACCESS_FINE_LOCATION >/dev/null 2>&1 || true
        pm grant com.playstation.qlite.qmaster android.permission.ACCESS_COARSE_LOCATION >/dev/null 2>&1 || true
    fi
}

perf_on() {
    # Capture governors only on the first perf_on (no state file yet), so a
    # redundant perf_on never discards the governors perf_off must restore.
    capture=0
    [ -s "$PERF_STATE_FILE" ] || capture=1
    [ "$capture" = "1" ] && : > "$PERF_STATE_FILE" 2>/dev/null
    for g in $CPU_GOV_GLOB; do
        [ -w "$g" ] || continue
        cur_gov=$(cat "$g" 2>/dev/null)
        [ -n "$cur_gov" ] || continue
        [ "$cur_gov" = "performance" ] && continue
        if [ "$capture" = "1" ]; then
            printf '%s %s\n' "$g" "$cur_gov" >> "$PERF_STATE_FILE" 2>/dev/null || continue
        fi
        echo performance > "$g" 2>/dev/null
    done
    gpu_max=$(cat "$GPU_DEVFREQ/max_freq" 2>/dev/null)
    case "$gpu_max" in
        ''|*[!0-9]*) ;;
        *) [ -w "$GPU_DEVFREQ/min_freq" ] && echo "$gpu_max" > "$GPU_DEVFREQ/min_freq" 2>/dev/null ;;
    esac
    return 0
}

perf_off() {
    if [ -r "$PERF_STATE_FILE" ]; then
        while read -r g saved_gov; do
            [ -n "$g" ] && [ -n "$saved_gov" ] && [ -w "$g" ] || continue
            echo "$saved_gov" > "$g" 2>/dev/null
        done < "$PERF_STATE_FILE"
    fi
    gpu_min=$(tr -s ' \t\n' '\n' < "$GPU_DEVFREQ/available_frequencies" 2>/dev/null \
        | grep -E '^[0-9]+$' | sort -n | head -n 1)
    case "$gpu_min" in
        ''|*[!0-9]*) ;;
        *) [ -w "$GPU_DEVFREQ/min_freq" ] && echo "$gpu_min" > "$GPU_DEVFREQ/min_freq" 2>/dev/null ;;
    esac
    return 0
}

# Apply performance mode only while the screen is on. Overlapping jobs serialize
# on this script's own inode (not the hub lock, which sleep can hold for seconds)
# and read the properties once locked, so the last state wins.
sync_perf_mode() {
    {
        flock -x 9 9<&9 2>/dev/null || return 1
        if [ "$(getprop sys.qhen.perf_mode 2>/dev/null)" != "1" ]; then
            perf_off
            rm -f "$PERF_STATE_FILE" 2>/dev/null
        elif [ "$(get_hub_state)" = "on" ]; then
            perf_on
        else
            # Keep the saved governors while performance mode is only suspended.
            perf_off
        fi
    } 9< "$0"
}

case "$1" in
    usb-host)
        with_hub_lock set_usb_device_mode 0
        ;;
    usb-device)
        with_hub_lock set_usb_device_mode 1
        ;;
    perf-sync)
        sync_perf_mode
        ;;
    wake)
        with_hub_lock wake_if_requested
        ;;
    wake-if-lit)
        with_hub_lock wake_if_lit
        ;;
    sleep)
        sleep_hub
        ;;
    boot)
        boot_sysfs
        ;;
    tune)
        tune_sysfs
        ;;
    dexopt)
        dexopt_patched_apps
        ;;
    mount-extra)
        mount_extra_partition
        ;;
    grant-perms)
        grant_runtime_perms
        ;;
    *)
        exit 2
        ;;
esac
