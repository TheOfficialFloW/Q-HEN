/* SPDX-License-Identifier: GPL-2.0 */
#ifndef QHEN_H_
#define QHEN_H_

#include <linux/compiler.h>
#include <linux/device/bus.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/thermal.h>
#include <linux/types.h>
#include <linux/version.h>

#define USB_VENDOR_ID_SONY 0x054c

struct quiet_proxy_slot {
	const char *name;
	struct thermal_zone_device *tz;
};

/* Kernel symbol lookup helpers (ksyms.c). */
bool resolve_symbols(void);
u64 __nocfi ks_lookup(const char *name);
struct list_head *get_ps_devices_list(void);
struct mutex *get_ps_devices_lock(void);
struct bus_type *get_hid_bus_type(void);

/*
 * Linux 6.1+ uses kCFI (-fsanitize=kcfi), which emits a 4-byte type-ID hash
 * immediately before each address-taken function. Older kernels (such as 5.15)
 * use cross-DSO CFI jump tables with no preamble hash to compare.
 */
#if IS_ENABLED(CONFIG_CFI_CLANG) && LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
bool kcfi_check(const void *orig_fn, const void *hook_fn,
		const char *label, u32 *hash_out);
#else
static inline bool kcfi_check(const void *orig_fn, const void *hook_fn,
			      const char *label, u32 *hash_out)
{
	if (hash_out)
		*hash_out = 0;
	return true;
}
#endif

/*
 * DualSense force-feedback, stick deadzones, LEDs, and /sys/kernel/qhen
 * (dualsense.c).
 */
u32 dualsense_init(void);
bool dualsense_notifier_active(void);
bool dualsense_sysfs_active(void);
bool dualsense_screen_on(void);

/* Open-circuit thermistor proxying to a platform reference zone (thermal.c). */
u32 quiet_therm_init(const char *ref_zone, struct quiet_proxy_slot *slots,
		     unsigned int slot_count);

/* USB hub PM/wakelock coordination (platform/<platform>/usb_hub.c). */
bool hub_init(void);
bool hub_wakelock_active(void);

/* Platform-specific subsystem setup (platform/<platform>/platform.c). */
void platform_init(char *status_buf, size_t status_sz);

#endif /* QHEN_H_ */
