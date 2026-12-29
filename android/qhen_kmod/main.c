// SPDX-License-Identifier: GPL-2.0
#include <linux/errno.h>
#include <linux/kernel.h>
#include <linux/module.h>
#include <linux/types.h>

#include "qhen.h"

static int __init qhen_module_init(void)
{
	char platform_status[128] = "";
	u32 retrofitted;

	if (!resolve_symbols()) {
		pr_err("[qhen] Failed to resolve kernel symbols\n");
		return -ENOENT;
	}

	retrofitted = dualsense_init();
	platform_init(platform_status, sizeof(platform_status));

	pr_info("[qhen] Loaded (retrofitted: %u, hid_nb: %d, sysfs: %d%s%s)\n",
		retrofitted, dualsense_notifier_active() ? 1 : 0,
		dualsense_sysfs_active() ? 1 : 0,
		platform_status[0] ? ", " : "", platform_status);
	return 0;
}

module_init(qhen_module_init);

MODULE_AUTHOR("Andy Nguyen");
MODULE_DESCRIPTION("PlayStation Portal Q-HEN Kernel Module");
MODULE_LICENSE("GPL");
