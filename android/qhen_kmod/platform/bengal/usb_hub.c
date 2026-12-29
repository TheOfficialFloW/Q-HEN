// SPDX-License-Identifier: GPL-2.0
/*
 * Bengal-specific extcon-hub-gpio struct layout validation and stray-host
 * retry cancellation on top of usb_hub_core.
 */

#include <linux/build_bug.h>
#include <linux/compiler.h>
#include <linux/device.h>
#include <linux/kernel.h>
#include <linux/stddef.h>
#include <linux/types.h>
#include <linux/workqueue.h>

#include "qhen.h"
#include "usb_hub_core.h"

// Verified against vendor extcon-hub-gpio.ko DWARF layout (6.0.0, 7.3.2, and
// 8.0.0) for struct usb_hub_chip (size 0x2e0, bengal, 5.15.74-android13-8).
#define HUB_CHIP_DEV_OFF 0x0c8U
#define HUB_CHIP_DETECT_WORK_OFF 0x0f8U
#define HUB_CHIP_RETRY_WORK_OFF 0x180U
#define HUB_CHIP_RETRY_FLAG_OFF 0x278U
#define HUB_CHIP_PWR_ENABLE_OFF 0x2d8U

static struct delayed_work *g_bengal_retry_work;
static int *g_bengal_retry_flag;

static bool bengal_on_hub_pm_attached(struct device *hub_dev)
{
	u64 charge_chip_addr;
	u64 detect_jt_addr;
	u64 retry_jt_addr;
	struct delayed_work *detect_work;
	struct delayed_work *retry_work;
	struct device *chip_dev;
	const u8 *pwr_enable;
	int *retry_flag;
	void *charge_chip;
	void *drvdata;
	u8 *chip_base;
	int retry_val;

	BUILD_BUG_ON(sizeof(struct delayed_work) !=
		     HUB_CHIP_RETRY_WORK_OFF - HUB_CHIP_DETECT_WORK_OFF);
	BUILD_BUG_ON(offsetof(struct delayed_work, work.func) != 0x18U);

	charge_chip_addr = ks_lookup("extcon_hub_gpio:g_chargeChip");
	detect_jt_addr =
		ks_lookup("extcon_hub_gpio:usb_hub_detect_work.cfi_jt");
	retry_jt_addr =
		ks_lookup("extcon_hub_gpio:usb_hub_detect_retry_work.cfi_jt");
	if (!charge_chip_addr || !detect_jt_addr || !retry_jt_addr) {
		pr_warn("[qhen] Failed resolving extcon_hub_gpio chip symbols\n");
		return false;
	}

	drvdata = dev_get_drvdata(hub_dev);
	charge_chip = READ_ONCE(*(void *const *)charge_chip_addr);
	if (!drvdata || drvdata != charge_chip) {
		pr_warn("[qhen] Failed matching usb-hub chip drvdata\n");
		return false;
	}

	chip_base = (u8 *)drvdata;
	chip_dev = READ_ONCE(*(struct device **)(chip_base + HUB_CHIP_DEV_OFF));
	if (chip_dev != hub_dev) {
		pr_warn("[qhen] Failed matching usb-hub chip device pointer\n");
		return false;
	}

	detect_work = (struct delayed_work *)(chip_base +
					      HUB_CHIP_DETECT_WORK_OFF);
	if ((u64)(uintptr_t)READ_ONCE(detect_work->work.func) !=
	    detect_jt_addr) {
		pr_warn("[qhen] Unexpected hub_detect_work func (%ps)\n",
			detect_work->work.func);
		return false;
	}

	retry_work = (struct delayed_work *)(chip_base +
					     HUB_CHIP_RETRY_WORK_OFF);
	if ((u64)(uintptr_t)READ_ONCE(retry_work->work.func) != retry_jt_addr) {
		pr_warn("[qhen] Unexpected hub_detect_retry_work func (%ps)\n",
			retry_work->work.func);
		return false;
	}

	retry_flag = (int *)(chip_base + HUB_CHIP_RETRY_FLAG_OFF);
	retry_val = READ_ONCE(*retry_flag);
	pwr_enable = chip_base + HUB_CHIP_PWR_ENABLE_OFF;
	if ((retry_val != 0 && retry_val != 1) || READ_ONCE(*pwr_enable) > 1) {
		pr_warn("[qhen] Unexpected usb-hub chip flags (retry: %d, pwr: %u)\n",
			retry_val, READ_ONCE(*pwr_enable));
		return false;
	}

	WRITE_ONCE(g_bengal_retry_work, retry_work);
	WRITE_ONCE(g_bengal_retry_flag, retry_flag);
	hub_core_bind_chip_ptrs(detect_work, retry_work, pwr_enable);
	return false;
}

static void bengal_on_stray_host_cleanup(void)
{
	struct delayed_work *retry_work = READ_ONCE(g_bengal_retry_work);
	int *retry_flag = READ_ONCE(g_bengal_retry_flag);

	if (retry_work && retry_flag) {
		WRITE_ONCE(*retry_flag, 0);
		cancel_delayed_work(retry_work);
	}
}

static const struct qhen_hub_ops g_bengal_hub_ops = {
	.pm_ops_sym = "extcon_hub_gpio:usb_hub_pm_ops",
	.host_state_sym = "extcon_hub_gpio:g_getUsbHostState",
	.dev_state_sym = "extcon_hub_gpio:g_getUsbDeviceState",
	.on_hub_pm_attached = bengal_on_hub_pm_attached,
	.on_stray_host_cleanup = bengal_on_stray_host_cleanup,
};

bool hub_init(void)
{
	return hub_core_init(&g_bengal_hub_ops);
}
