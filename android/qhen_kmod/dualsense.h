/* SPDX-License-Identifier: GPL-2.0 */
/*
 * Mirrors of Linux drivers/hid/hid-playstation.c structs (GPL-2.0-or-later).
 * Copyright (c) 2020-2022 Sony Interactive Entertainment
 */
#ifndef DUALSENSE_H_
#define DUALSENSE_H_

#include <linux/device.h>
#include <linux/hid.h>
#include <linux/input.h>
#include <linux/led-class-multicolor.h>
#include <linux/leds.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/power_supply.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/workqueue.h>

#include "qhen.h"

/*
 * Internal DualSense stick deadzones: keep kernel defuzz disabled (0) so small
 * movements are never damped, and use a modest center flat (4 of 127.5, ~3.1%)
 * to absorb resting potentiometer offset/jitter without double-deadzoning
 * games.
 */
#define DS_STICK_FUZZ 0
#define DS_STICK_FLAT 4

#define USB_DEVICE_ID_SONY_PS5_CONTROLLER 0x0ce6
#define USB_DEVICE_ID_SONY_PS5_CONTROLLER_2 0x0df2
#define USB_DEVICE_ID_SONY_PORTAL_CONTROLLER 0x0e45

struct ps_device {
	struct list_head list;
	struct hid_device *hdev;
	spinlock_t lock;
	u32 player_id;
	struct power_supply_desc battery_desc;
	struct power_supply *battery;
	u8 battery_capacity;
	int battery_status;
	const char *input_dev_name;
	u8 mac_address[6];
	u32 hw_version;
	u32 fw_version;
	int (*parse_report)(struct ps_device *dev, struct hid_report *report,
			    u8 *data, int size);
	void (*remove)(struct ps_device *dev);
};

struct ps_calibration_data {
	int abs_code;
	short bias;
	int sens_numer;
	int sens_denom;
};

struct dualsense {
	struct ps_device base;
	struct input_dev *gamepad;
	struct input_dev *sensors;
	u16 update_version;
	struct ps_calibration_data accel_calib_data[3];
	struct ps_calibration_data gyro_calib_data[3];
	bool sensor_timestamp_initialized;
	u32 prev_sensor_timestamp;
	u32 sensor_timestamp_us;
	bool use_vibration_v2;
	bool update_rumble;
	u8 motor_left;
	u8 motor_right;
	struct led_classdev_mc lightbar;
	bool update_lightbar;
	u8 lightbar_red;
	u8 lightbar_green;
	u8 lightbar_blue;
	bool update_mic_mute;
	bool mic_muted;
	bool last_btn_mic_state;
	bool update_player_leds;
	u8 player_leds_state;
	struct led_classdev player_leds[5];
	struct work_struct output_worker;
	bool output_worker_initialized;
	void *output_report_dmabuf;
	u8 output_seq;
};

#include "qhen_platform.h"

static inline bool is_supported_ds_product(u32 product)
{
	return product == USB_DEVICE_ID_SONY_PS5_CONTROLLER ||
	       product == USB_DEVICE_ID_SONY_PORTAL_CONTROLLER ||
	       product == USB_DEVICE_ID_SONY_PS5_CONTROLLER_2;
}

static inline bool is_internal_ds_dev(const struct hid_device *hdev)
{
	if (!hdev || hdev->bus != INTERNAL_DS_BUS ||
	    hdev->vendor != USB_VENDOR_ID_SONY)
		return false;
	return hdev->product == USB_DEVICE_ID_SONY_PS5_CONTROLLER ||
	       hdev->product == USB_DEVICE_ID_SONY_PORTAL_CONTROLLER;
}

#ifdef HAS_PLATFORM_DS_HOOKS
void platform_ds_attach_locked(struct ps_device *ps_dev);
void platform_ds_rumble(u8 left, u8 right);
#else
static inline void platform_ds_attach_locked(struct ps_device *ps_dev) {}
static inline void platform_ds_rumble(u8 left, u8 right) {}
#endif

#ifdef HAS_PLATFORM_SYSFS
int platform_sysfs_init(struct kobject *kobj);
#else
static inline int platform_sysfs_init(struct kobject *kobj) { return 0; }
#endif

#endif /* DUALSENSE_H_ */
