// SPDX-License-Identifier: GPL-2.0
/*
 * Proxies unpopulated board thermistors to a working reference thermal zone.
 * Unpopulated NTC channels read open-circuit (at or below -35 C), which feeds
 * bogus sub-zero temperatures into Android's thermal HAL (including zones
 * mapped to TYPE_SKIN). Redirecting only heap-cloned per-zone thermal_of
 * get_temp pointers avoids modifying rodata or the stock device tree.
 */
#include <linux/compiler.h>
#include <linux/device.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/mutex.h>
#include <linux/thermal.h>
#include <linux/types.h>

#include "qhen.h"

#define THERM_OPEN_CIRCUIT_MC (-35000)

static struct thermal_zone_device *g_quiet_src_tz;

static int proxy_quiet_get_temp(struct thermal_zone_device *tz, int *temp)
{
	struct thermal_zone_device *src_tz = READ_ONCE(g_quiet_src_tz);

	if (!src_tz || !device_is_registered(&src_tz->device))
		return -ENODEV;

	return thermal_zone_get_temp(src_tz, temp);
}

static bool shares_thermal_ops(const struct thermal_zone_device *tz,
			       const struct thermal_zone_device *quiet_tz,
			       const struct quiet_proxy_slot *slots,
			       unsigned int prefix_count)
{
	unsigned int idx;

	if (tz->ops == quiet_tz->ops)
		return true;
	for (idx = 0; idx < prefix_count; idx++) {
		if (slots[idx].tz && slots[idx].tz->ops == tz->ops)
			return true;
	}
	return false;
}

u32 quiet_therm_init(const char *ref_zone,
			  struct quiet_proxy_slot *slots,
			  unsigned int slot_count)
{
	struct thermal_zone_device *src_tz;
	unsigned int idx;
	u32 count = 0;

	if (!ref_zone || !slots || !slot_count)
		return 0;

	src_tz = thermal_zone_get_zone_by_name(ref_zone);
	if (IS_ERR(src_tz)) {
		pr_warn("[qhen] %s zone unavailable (%ld)\n",
			ref_zone, PTR_ERR(src_tz));
		return 0;
	}

	get_device(&src_tz->device);
	WRITE_ONCE(g_quiet_src_tz, src_tz);

	for (idx = 0; idx < slot_count; idx++) {
		struct quiet_proxy_slot *slot = &slots[idx];
		struct thermal_zone_device *tz =
			thermal_zone_get_zone_by_name(slot->name);
		int temp = 0;

		if (IS_ERR(tz)) {
			pr_warn("[qhen] %s thermal zone unavailable (%ld)\n",
				slot->name, PTR_ERR(tz));
			continue;
		}
		if (tz == src_tz)
			continue;
		if (thermal_zone_get_temp(tz, &temp) != 0 ||
		    temp > THERM_OPEN_CIRCUIT_MC)
			continue;

		mutex_lock(&tz->lock);
		/* Only patch per-zone heap-cloned ops (from thermal_of), never rodata. */
		if (!tz->ops || !virt_addr_valid(tz->ops) || !tz->ops->get_temp ||
		    tz->ops->get_temp == proxy_quiet_get_temp ||
		    shares_thermal_ops(tz, src_tz, slots, idx) ||
		    !kcfi_check(tz->ops->get_temp, proxy_quiet_get_temp,
				slot->name, NULL)) {
			mutex_unlock(&tz->lock);
			continue;
		}

		get_device(&tz->device);
		WRITE_ONCE(slot->tz, tz);
		smp_wmb();
		WRITE_ONCE(tz->ops->get_temp, proxy_quiet_get_temp);
		mutex_unlock(&tz->lock);

		thermal_zone_device_update(tz, THERMAL_EVENT_TEMP_SAMPLE);
		pr_info("[qhen] Bridged %s (tz%d) -> %s (tz%d)\n",
			slot->name, tz->id, ref_zone, src_tz->id);
		count++;
	}

	if (count == 0) {
		WRITE_ONCE(g_quiet_src_tz, NULL);
		put_device(&src_tz->device);
	}
	return count;
}
