// SPDX-License-Identifier: GPL-2.0
#include <linux/device.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/thermal.h>
#include <linux/types.h>

#include "bengal.h"
#include "dualsense.h"
#include "qhen.h"

#define BENGAL_THERM_REF_ZONE "quiet-therm-usr"
#define BENGAL_VBAT_SRC_ZONE "vbat"
#define BENGAL_VBAT_PROXY_ZONE "pm7250b-vbat-lvl0"

static struct thermal_zone_device *g_vbat_src_tz;

/*
 * Unpopulated board thermistors reading open-circuit, including xo-therm which
 * HIDL ThermalHAL 2.0 maps to TYPE_SKIN.
 */
static struct quiet_proxy_slot g_quiet_slots[] = {
	{ .name = "xo-therm" },
	{ .name = "pa-therm0" },
	{ .name = "emmc-ufs-therm" },
};

static int proxy_vbat_get_temp(struct thermal_zone_device *tz, int *temp)
{
	if (!g_vbat_src_tz || !device_is_registered(&g_vbat_src_tz->device))
		return -ENODEV;

	return thermal_zone_get_temp(g_vbat_src_tz, temp);
}

static struct thermal_zone_device_ops g_vbat_ops = {
	.get_temp = proxy_vbat_get_temp,
};

static struct thermal_zone_params g_vbat_tzp = {
	.governor_name = "step_wise",
	.no_hwmon = true,
	.slope = 1,
	.offset = 0,
};

/*
 * Registers pm7250b-vbat-lvl0 as a proxy to the vbat thermal zone when the
 * board does not expose it natively, because HIDL ThermalHAL 2.0 queries
 * pm7250b-vbat-lvl0 to report BCL_VOLTAGE.
 */
static bool vbat_thermal_init(void)
{
	struct thermal_zone_device *existing, *src_tz, *proxy_tz;
	int rc;

	existing = thermal_zone_get_zone_by_name(BENGAL_VBAT_PROXY_ZONE);
	if (!IS_ERR(existing) || PTR_ERR(existing) == -EEXIST)
		return true;

	src_tz = thermal_zone_get_zone_by_name(BENGAL_VBAT_SRC_ZONE);
	if (IS_ERR(src_tz)) {
		pr_warn("[qhen] %s thermal zone unavailable (%ld)\n",
			BENGAL_VBAT_SRC_ZONE, PTR_ERR(src_tz));
		return false;
	}

	get_device(&src_tz->device);
	g_vbat_src_tz = src_tz;

	proxy_tz = thermal_zone_device_register(BENGAL_VBAT_PROXY_ZONE, 0, 0,
						NULL, &g_vbat_ops, &g_vbat_tzp,
						0, 0);
	if (IS_ERR(proxy_tz)) {
		pr_err("[qhen] Failed to register %s (%ld)\n",
		       BENGAL_VBAT_PROXY_ZONE, PTR_ERR(proxy_tz));
		put_device(&src_tz->device);
		g_vbat_src_tz = NULL;
		return false;
	}

	rc = thermal_zone_device_enable(proxy_tz);
	if (rc) {
		pr_err("[qhen] Failed to enable %s (rc %d)\n",
		       BENGAL_VBAT_PROXY_ZONE, rc);
		thermal_zone_device_unregister(proxy_tz);
		put_device(&src_tz->device);
		g_vbat_src_tz = NULL;
		return false;
	}

	pr_info("[qhen] Bridged %s (tz%d) -> %s (tz%d)\n",
		BENGAL_VBAT_PROXY_ZONE, proxy_tz->id,
		BENGAL_VBAT_SRC_ZONE, src_tz->id);
	return true;
}

void platform_init(char *status_buf, size_t status_sz)
{
	bool bt_ok;
	bool hub_pm_ok;
	bool vbat_ok;
	u32 quiet_count;

	hub_pm_ok = hub_init();
	bt_ok = bt_power_init();
	vbat_ok = vbat_thermal_init();
	quiet_count = quiet_therm_init(BENGAL_THERM_REF_ZONE,
					    g_quiet_slots,
					    ARRAY_SIZE(g_quiet_slots));

	scnprintf(status_buf, status_sz,
		  "hub_pm_fix: %d, hub_wl: %d, vbat_tz: %d, "
		  "quiet_therm_fix: %u, bt_power: %d",
		  hub_pm_ok ? 1 : 0,
		  hub_wakelock_active() ? 1 : 0,
		  vbat_ok ? 1 : 0, quiet_count, bt_ok ? 1 : 0);
}
