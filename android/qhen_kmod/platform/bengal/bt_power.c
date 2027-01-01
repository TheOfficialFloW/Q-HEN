// SPDX-License-Identifier: GPL-2.0
/*
 * Minimal /dev/btpower for the WCN3990 Bluetooth core on bengal.
 *
 * The stock firmware describes the chip (soc:bt_wcn3990) but ships no driver
 * for it, so its supplies are only on while icnss powers them for Wi-Fi and
 * the vendor Bluetooth HAL cannot start with Wi-Fi off. This votes for the same
 * device tree supplies on behalf of the HAL, following Qualcomm's btpower.c.
 */
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/fs.h>
#include <linux/kernel.h>
#include <linux/miscdevice.h>
#include <linux/module.h>
#include <linux/mutex.h>
#include <linux/of.h>
#include <linux/platform_device.h>
#include <linux/regulator/consumer.h>
#include <linux/types.h>

#include "bengal.h"

/* ioctl numbers and power modes from Qualcomm's btpower.h. */
#define BT_CMD_PWR_CTRL 0xbfad
#define BT_CMD_CHIPSET_VERS 0xbfae
#define BT_POWER_DISABLE 0
#define BT_POWER_ENABLE 1
#define BT_POWER_RETENTION 2

struct bt_vreg {
	const char *supply;
	const char *config;
	struct regulator *reg;
	/* Min and max microvolts, load in microamps, and retention support. */
	u32 cfg[4];
};

/* Powered up in this order and down in reverse. */
static struct bt_vreg g_bt_vregs[] = {
	{ .supply = "qcom,bt-vdd-io", .config = "qcom,bt-vdd-io-config" },
	{ .supply = "qcom,bt-vdd-core", .config = "qcom,bt-vdd-core-config" },
	{ .supply = "qcom,bt-vdd-pa", .config = "qcom,bt-vdd-pa-config" },
	{ .supply = "qcom,bt-vdd-xtal", .config = "qcom,bt-vdd-xtal-config" },
};

static DEFINE_MUTEX(g_bt_lock);
static bool g_bt_powered;
static bool g_bt_ready;

static void bt_vreg_drop_vote(struct bt_vreg *vreg)
{
	regulator_set_load(vreg->reg, 0);
	regulator_set_voltage(vreg->reg, 0, vreg->cfg[1]);
}

static int bt_vreg_enable(struct bt_vreg *vreg)
{
	int rc;

	rc = regulator_set_voltage(vreg->reg, vreg->cfg[0], vreg->cfg[1]);
	if (rc == 0)
		rc = regulator_set_load(vreg->reg, vreg->cfg[2]);
	if (rc >= 0)
		rc = regulator_enable(vreg->reg);
	if (rc < 0) {
		pr_err("[qhen] Failed enabling %s (%d)\n", vreg->supply, rc);
		bt_vreg_drop_vote(vreg);
		return rc;
	}
	return 0;
}

static void bt_vregs_disable(unsigned int count)
{
	while (count-- > 0) {
		regulator_disable(g_bt_vregs[count].reg);
		bt_vreg_drop_vote(&g_bt_vregs[count]);
	}
}

/* Caller holds g_bt_lock. */
static int bt_set_power_locked(bool on)
{
	unsigned int idx;
	int rc;

	if (on == g_bt_powered)
		return 0;

	if (on) {
		for (idx = 0; idx < ARRAY_SIZE(g_bt_vregs); idx++) {
			rc = bt_vreg_enable(&g_bt_vregs[idx]);
			if (rc != 0) {
				bt_vregs_disable(idx);
				return rc;
			}
		}
	} else {
		bt_vregs_disable(ARRAY_SIZE(g_bt_vregs));
	}
	g_bt_powered = on;
	pr_info("[qhen] Bluetooth power %s\n", on ? "on" : "off");
	return 0;
}

static long bt_power_ioctl(struct file *file, unsigned int cmd,
			   unsigned long arg)
{
	int rc;

	switch (cmd) {
	case BT_CMD_PWR_CTRL:
		/* No supply on this board supports retention. */
		if (arg == BT_POWER_RETENTION)
			return 0;
		if (arg != BT_POWER_DISABLE && arg != BT_POWER_ENABLE)
			return -EINVAL;
		mutex_lock(&g_bt_lock);
		rc = bt_set_power_locked(arg == BT_POWER_ENABLE);
		mutex_unlock(&g_bt_lock);
		return rc;
	case BT_CMD_CHIPSET_VERS:
		return 0;
	default:
		return -ENOTTY;
	}
}

/*
 * The HAL closes the node after every ioctl, so power must outlive the file.
 */
static const struct file_operations g_bt_power_fops = {
	.owner = THIS_MODULE,
	.unlocked_ioctl = bt_power_ioctl,
};

static struct miscdevice g_bt_power_dev = {
	.minor = MISC_DYNAMIC_MINOR,
	.name = "btpower",
	.fops = &g_bt_power_fops,
};

static int bt_power_probe(struct platform_device *pdev)
{
	struct device *dev = &pdev->dev;
	unsigned int idx;
	int rc;

	for (idx = 0; idx < ARRAY_SIZE(g_bt_vregs); idx++) {
		struct bt_vreg *vreg = &g_bt_vregs[idx];

		rc = of_property_read_u32_array(dev->of_node, vreg->config,
						vreg->cfg,
						ARRAY_SIZE(vreg->cfg));
		if (rc != 0) {
			pr_warn("[qhen] Missing %s (%d)\n", vreg->config, rc);
			return rc;
		}
		vreg->reg = devm_regulator_get(dev, vreg->supply);
		if (IS_ERR(vreg->reg))
			return PTR_ERR(vreg->reg);
	}

	rc = misc_register(&g_bt_power_dev);
	if (rc != 0) {
		pr_warn("[qhen] Failed registering btpower (%d)\n", rc);
		return rc;
	}
	g_bt_ready = true;
	return 0;
}

static const struct of_device_id g_bt_power_match[] = {
	{ .compatible = "qcom,wcn3990" },
	{}
};

static struct platform_driver g_bt_power_driver = {
	.probe = bt_power_probe,
	.driver = {
		.name = "qhen_bt_power",
		.of_match_table = g_bt_power_match,
		.suppress_bind_attrs = true,
	},
};

bool bt_power_init(void)
{
	int rc = platform_driver_register(&g_bt_power_driver);

	if (rc != 0)
		pr_warn("[qhen] Failed registering Bluetooth power driver (%d)\n",
			rc);
	return g_bt_ready;
}
