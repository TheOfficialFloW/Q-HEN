/* SPDX-License-Identifier: GPL-2.0 */
/* Internal declarations shared across the bengal platform files. */
#ifndef BENGAL_H_
#define BENGAL_H_

#include <linux/types.h>

/* Bluetooth supply control for the vendor HAL (bt_power.c). */
bool bt_power_init(void);

/* USB hub PM/wakelock coordination (usb_hub.c). */
bool hub_init(void);
bool hub_wakelock_active(void);

#endif /* BENGAL_H_ */
