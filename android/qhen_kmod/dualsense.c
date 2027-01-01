// SPDX-License-Identifier: GPL-2.0
/*
 * Retrofits DualSense input capabilities and exposes /sys/kernel/qhen controls
 * for the internal controller without replacing the stock hid-playstation
 * driver:
 *
 * - Attaches ff-memless FF_RUMBLE when Sony's hid-playstation leaves dev->ff
 *   unset, sets internal stick deadzones (DS_STICK_FUZZ / DS_STICK_FLAT), and
 *   emits KOBJ_REMOVE/KOBJ_ADD on the evdev child so Android's EventHub
 *   reopens the node and picks up the updated capabilities.
 * - Drives internal lightbar RGB, mic-mute LED, and the 0x80 sleep feature
 *   report in-kernel instead of from userspace via /dev/dualsense. Sony's
 *   hidraw.c drop_ref() dereferences hidraw->hid and clears dualsense_exist
 *   unconditionally on close(), risking a UAF on disconnect and duplicate
 *   device_create("dualsense") collisions; keeping this here also runs cleanly
 *   after dualsense_reset_leds() and keeps led_classdev state in sync.
 */
#include <linux/bitmap.h>
#include <linux/bitops.h>
#include <linux/compiler.h>
#include <linux/delay.h>
#include <linux/device.h>
#include <linux/device/bus.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/hid.h>
#include <linux/input.h>
#include <linux/kernel.h>
#include <linux/kobject.h>
#include <linux/leds.h>
#include <linux/list.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/power_supply.h>
#include <linux/slab.h>
#include <linux/spinlock.h>
#include <linux/string.h>
#include <linux/sysfs.h>
#include <linux/types.h>
#include <linux/version.h>
#include <linux/workqueue.h>

#include "dualsense.h"
#include "qhen.h"

#if INTERNAL_DS_BUS == BUS_USB
#include <linux/kprobes.h>
#include <linux/usb.h>
#endif

/* DualSense output report ID and HID descriptor lengths (in bytes). */
#define DS_REPORT_ID_USB_INPUT 0x01
#define DS_USB_INPUT_STATUS_OFF 53
/* Charging state FULL (0x2 << 4) | level 10 (0xA = 100%). */
#define DS_USB_BATTERY_STATUS_FULL 0x2a
#define INTERNAL_DS_USB_DEVPATH "1.1"
#define INTERNAL_HUB_VID 0x1a86
#define INTERNAL_HUB_PID 0x8091

#define DS_REPORT_ID_OUTPUT 0x02
#define DS_OUTPUT_REPORT_SIZE 48
#define DS_SLEEP_REPORT_SIZE 64

/* Byte offsets inside the 48-byte DualSense output report (ID at byte 0). */
#define DS_OUT_VALID_FLAG1 2
#define DS_OUT_MUTE_BUTTON_LED 9
#define DS_OUT_VALID_FLAG2 39
#define DS_OUT_LED_BRIGHTNESS 43
#define DS_OUT_LIGHTBAR_RED 45
#define DS_OUT_LIGHTBAR_GREEN 46
#define DS_OUT_LIGHTBAR_BLUE 47

#define DS_VALID_FLAG1_MUTE_LED BIT(0)
#define DS_VALID_FLAG1_LIGHTBAR BIT(2)
#define DS_VALID_FLAG2_LED_BRIGHTNESS BIT(0)

#define DS_SLEEP_ATTEMPTS 3
/* 6 * 50 ms covers one 256 ms USB hub status-change poll plus ps_remove(). */
#define DS_SLEEP_POLL_STEPS 6
#define DS_SLEEP_POLL_MS 50

#define DS_LED_INIT_BRIGHTNESS BIT(0)
#define DS_LED_APPLY_LIGHTBAR BIT(1)
#define DS_LED_APPLY_MUTE BIT(2)
#define DS_LED_FORCE_QMASTER_MUTE BIT(3)

struct ds_led_state {
	u8 lightbar_rgb[3];
	bool mic_muted;
	bool qmaster_fg;
	bool screen_on;
};

static bool g_hid_nb_active;
static struct workqueue_struct *g_attach_wq;
static struct work_struct g_attach_work;
static struct work_struct g_led_apply_work;
static struct kobject *g_sysfs_kobj;

static DEFINE_SPINLOCK(g_led_state_lock);
/* Keep the lightbar off until init replays persist.sys.qhen.lightbar. */
static struct ds_led_state g_led_state = {
	.lightbar_rgb = { 0, 0, 0 },
	.screen_on = true,
};
static unsigned int g_led_pending_flags;

#if LINUX_VERSION_CODE >= KERNEL_VERSION(6, 0, 0)
static int invoke_hid_output_report(struct hid_device *hdev, u8 *buf,
				    size_t len)
{
	return hid_hw_output_report(hdev, buf, len);
}

static int invoke_hid_raw_request(struct hid_device *hdev,
				  unsigned char report_id, u8 *buf, size_t len,
				  enum hid_report_type rtype,
				  enum hid_class_request reqtype)
{
	return hid_hw_raw_request(hdev, report_id, buf, len, rtype, reqtype);
}
#else
/*
 * Linux 5.15 defines hid_hw_output_report and hid_hw_raw_request as inline
 * calls through ll_driver pointers; invoke them with __nocfi so cross-DSO CFI
 * does not fault on transport drivers built in vmlinux or vendor modules.
 */
static int __nocfi invoke_hid_output_report(struct hid_device *hdev, u8 *buf,
					    size_t len)
{
	return hdev->ll_driver->output_report(hdev, buf, len);
}

static int __nocfi invoke_hid_raw_request(struct hid_device *hdev,
					  unsigned char report_id, u8 *buf,
					  size_t len, unsigned char rtype,
					  int reqtype)
{
	return hdev->ll_driver->raw_request(hdev, report_id, buf, len, rtype,
					    reqtype);
}
#endif

static bool has_intr_output_report(const struct hid_device *hdev)
{
	return hdev && hdev->ll_driver && hdev->ll_driver->output_report &&
	       !(hdev->quirks & HID_QUIRK_NO_OUTPUT_REPORTS_ON_INTR_EP);
}

/*
 * Queues rumble via hid-playstation's output_worker for transports exposing
 * ll_driver->output_report (USB/BT). When the internal controller transport
 * omits output_report, delegates motor state to the platform hook instead.
 */
static void latch_rumble_motors(struct dualsense *ds, u8 left, u8 right)
{
	unsigned long flags;

	if (!ds)
		return;

	if (!has_intr_output_report(ds->base.hdev)) {
		if (is_internal_ds_dev(ds->base.hdev))
			platform_ds_rumble(left, right);
		return;
	}

	spin_lock_irqsave(&ds->base.lock, flags);
	ds->update_rumble = true;
	ds->motor_left = left;
	ds->motor_right = right;
	if (ds->output_worker_initialized)
		schedule_work(&ds->output_worker);
	spin_unlock_irqrestore(&ds->base.lock, flags);
}

static int ds_play_ff_effect(struct input_dev *dev, void *data,
			     struct ff_effect *effect)
{
	struct hid_device *hdev;
	struct dualsense *ds;

	if (!dev || !effect || effect->type != FF_RUMBLE)
		return 0;

	hdev = input_get_drvdata(dev);
	ds = hdev ? hid_get_drvdata(hdev) : NULL;
	if (!ds)
		return 0;

	latch_rumble_motors(ds, (u8)(effect->u.rumble.strong_magnitude >> 8),
			    (u8)(effect->u.rumble.weak_magnitude >> 8));
	return 0;
}

/*
 * Prefix of drivers/input/evdev.c's private struct evdev up to dev.
 * Verified at runtime via handle.{dev,private,name} before locking mutex.
 */
struct evdev_view {
	int open;
	struct input_handle handle;
	void *grab;
	struct list_head client_list;
	spinlock_t client_lock;
	struct mutex mutex;
	struct device dev;
};

static int match_evdev_child(struct device *dev, void *data)
{
	const char *name = dev_name(dev);

	return name && strncmp(name, "event", 5) == 0 &&
	       name[5] >= '0' && name[5] <= '9';
}

static struct device *find_evdev_child(struct input_dev *dev)
{
	/* device_find_child() dereferences parent->p, set during device_add(). */
	if (!dev || !device_is_registered(&dev->dev))
		return NULL;

	return device_find_child(&dev->dev, NULL, match_evdev_child);
}

static struct evdev_view *get_evdev_view(struct input_dev *dev,
					 struct device *evdev_dev)
{
	struct evdev_view *evdev;

	if (!evdev_dev)
		return NULL;

	evdev = container_of(evdev_dev, struct evdev_view, dev);
	if (READ_ONCE(evdev->handle.dev) != dev ||
	    READ_ONCE(evdev->handle.private) != evdev ||
	    READ_ONCE(evdev->handle.name) != dev_name(evdev_dev)) {
		pr_warn("[qhen] Unexpected evdev layout; skipping FF retrofit\n");
		return NULL;
	}
	return evdev;
}

static void trigger_evdev_reopen(struct device *evdev_dev)
{
	if (!evdev_dev)
		return;

	/*
	 * Emit synthetic remove/add uevents so Android's EventHub reopens the
	 * evdev node and re-reads its EV_FF and absinfo state.
	 */
	if (device_is_registered(evdev_dev)) {
		kobject_uevent(&evdev_dev->kobj, KOBJ_REMOVE);
		kobject_uevent(&evdev_dev->kobj, KOBJ_ADD);
		evdev_dev->kobj.state_remove_uevent_sent = 0;
	}
}

static bool is_ds_sony_input(const struct input_dev *dev)
{
	return dev && dev->id.vendor == USB_VENDOR_ID_SONY &&
	       is_supported_ds_product(dev->id.product);
}

static bool is_ds_gamepad_dev(const struct input_dev *dev)
{
	if (!is_ds_sony_input(dev))
		return false;
	return !dev->name || (!strstr(dev->name, "Motion Sensors") &&
			      !strstr(dev->name, "Touchpad"));
}

static bool update_stick_deadzones(struct input_dev *dev, int fuzz, int flat)
{
	static const unsigned int axes[] = { ABS_X, ABS_Y, ABS_RX, ABS_RY };
	unsigned long flags;
	bool modified = false;
	unsigned int i;

	if (!dev->absinfo)
		return false;

	spin_lock_irqsave(&dev->event_lock, flags);
	for (i = 0; i < ARRAY_SIZE(axes); i++) {
		unsigned int axis = axes[i];

		if (!test_bit(axis, dev->absbit))
			continue;
		if (dev->absinfo[axis].fuzz != fuzz || dev->absinfo[axis].flat != flat) {
			dev->absinfo[axis].fuzz = fuzz;
			dev->absinfo[axis].flat = flat;
			modified = true;
		}
	}
	spin_unlock_irqrestore(&dev->event_lock, flags);
	return modified;
}

static bool is_internal_ds_input(struct input_dev *dev)
{
	return dev && dev->id.bustype == INTERNAL_DS_BUS &&
	       is_internal_ds_dev(input_get_drvdata(dev));
}

static int retrofit_gamepad_dev(struct input_dev *dev)
{
	struct device *evdev_dev;
	struct evdev_view *evdev;
	unsigned long flags;
	bool internal;
	bool dz_changed = false;
	bool ff_added = false;
	int fuzz = 0;
	int flat = 0;
	int rc = 0;

	if (!is_ds_gamepad_dev(dev))
		return -ENODEV;

	internal = is_internal_ds_input(dev);
	if (internal) {
		fuzz = DS_STICK_FUZZ;
		flat = DS_STICK_FLAT;
	}

	evdev_dev = find_evdev_child(dev);
	evdev = get_evdev_view(dev, evdev_dev);

	/*
	 * Serialize against evdev_do_ioctl() (EVIOCGEFFECTS, EVIOCSFF,
	 * EVIOCRMFF) and evdev_write() using evdev->mutex (lock order matching
	 * evdev_open_device(): evdev->mutex -> dev->mutex). input_ff_create()
	 * publishes dev->ff, dev->event, and EV_FF before
	 * input_ff_create_memless() finishes initializing ff->private and the
	 * memless callbacks, and input_ff_upload()/input_ff_erase() load
	 * dev->ff before testing EV_FF without an acquire barrier.
	 */
	if (evdev)
		mutex_lock(&evdev->mutex);
	mutex_lock(&dev->mutex);
	if (internal)
		dz_changed = update_stick_deadzones(dev, fuzz, flat);
	if (!dev->ff) {
		if (evdev_dev && !evdev) {
			rc = -EINVAL;
		} else {
			/*
			 * Only set FF_RUMBLE in ffbit before creating ff;
			 * input_ff_create() sets EV_FF once dev->ff exists.
			 */
			__set_bit(FF_RUMBLE, dev->ffbit);
			rc = input_ff_create_memless(dev, NULL,
						     ds_play_ff_effect);
			if (rc) {
				spin_lock_irqsave(&dev->event_lock, flags);
				__clear_bit(EV_FF, dev->evbit);
				bitmap_zero(dev->ffbit, FF_CNT);
				spin_unlock_irqrestore(&dev->event_lock, flags);
				pr_err("[qhen] input_ff_create_memless failed (rc %d)\n",
				       rc);
			} else {
				ff_added = true;
			}
		}
	}
	mutex_unlock(&dev->mutex);
	if (evdev)
		mutex_unlock(&evdev->mutex);

	if (dz_changed || ff_added) {
		pr_info("[qhen] Configured '%s' (internal: %d, ff: %d, fuzz: %d, flat: %d)\n",
			dev->name ? dev->name : "DualSense",
			internal ? 1 : 0, ff_added ? 1 : 0, fuzz, flat);
		trigger_evdev_reopen(evdev_dev);
	}
	put_device(evdev_dev);
	return rc;
}

static int internal_ds_battery_get_property(struct power_supply *psy,
					    enum power_supply_property psp,
					    union power_supply_propval *val)
{
	switch (psp) {
	case POWER_SUPPLY_PROP_STATUS:   val->intval = POWER_SUPPLY_STATUS_FULL; return 0;
	case POWER_SUPPLY_PROP_PRESENT:  val->intval = 1; return 0;
	case POWER_SUPPLY_PROP_CAPACITY: val->intval = 100; return 0;
	case POWER_SUPPLY_PROP_SCOPE:    val->intval = POWER_SUPPLY_SCOPE_DEVICE; return 0;
	default:                         return -EINVAL;
	}
}

/*
 * Idempotently configures every live hid-playstation DualSense entry under
 * ps_devices_lock (lock order: ps_devices_lock -> evdev->mutex -> dev->mutex).
 * Walking ps_devices_list skips hid-generic and uinput devices sharing a Sony
 * VID/PID and serializes against ps_remove().
 */
static u32 scan_existing_controllers(void)
{
	struct list_head *list = get_ps_devices_list();
	struct mutex *lock = get_ps_devices_lock();
	struct ps_device *ps_dev;
	u32 count = 0;

	if (!list || !lock)
		return 0;

	mutex_lock(lock);
	list_for_each_entry(ps_dev, list, list) {
		struct dualsense *ds;
		struct input_dev *gamepad;

		if (!ps_dev->hdev ||
		    ps_dev->hdev->vendor != USB_VENDOR_ID_SONY ||
		    !is_supported_ds_product(ps_dev->hdev->product))
			continue;
		ds = container_of(ps_dev, struct dualsense, base);
		if (is_internal_ds_dev(ps_dev->hdev) &&
		    !IS_ERR_OR_NULL(ps_dev->battery) &&
		    ps_dev->battery->desc == &ps_dev->battery_desc &&
		    ps_dev->battery_desc.get_property != internal_ds_battery_get_property) {
			WRITE_ONCE(ps_dev->battery_desc.get_property,
				   internal_ds_battery_get_property);
			power_supply_changed(ps_dev->battery);
		}
		platform_ds_attach_locked(ps_dev);
		gamepad = READ_ONCE(ds->gamepad);
		if (!IS_ERR_OR_NULL(gamepad) &&
		    device_is_registered(&gamepad->dev) &&
		    retrofit_gamepad_dev(gamepad) == 0)
			count++;
	}
	mutex_unlock(lock);
	return count;
}

static void attach_work_fn(struct work_struct *ws)
{
	scan_existing_controllers();
}

/*
 * Sends a DualSense output report through ll_driver->output_report when
 * available, falling back to SET_REPORT via raw_request (required when a
 * transport leaves output_report NULL). Caller holds ps_devices_lock in
 * sleepable context so ps_remove() cannot tear down the device mid-transfer.
 */
static void send_hid_output_report(struct hid_device *hdev, u8 *dma_buf,
				   size_t len)
{
	int rc;

	if (!hdev->ll_driver)
		return;

	if (has_intr_output_report(hdev)) {
		rc = invoke_hid_output_report(hdev, dma_buf, len);
		if (rc != -ENOSYS) {
			if (rc < 0)
				pr_warn("[qhen] HID output_report failed (rc %d)\n", rc);
			return;
		}
	}
	if (!hdev->ll_driver->raw_request)
		return;

	rc = invoke_hid_raw_request(hdev, dma_buf[0], dma_buf, len,
				    HID_OUTPUT_REPORT, HID_REQ_SET_REPORT);
	if (rc < 0)
		pr_warn("[qhen] HID output raw_request failed (rc %d)\n", rc);
}

static void send_lightbar_report(struct hid_device *hdev, u8 *dma_buf,
				 const u8 rgb[3])
{
	memset(dma_buf, 0, DS_OUTPUT_REPORT_SIZE);
	dma_buf[0] = DS_REPORT_ID_OUTPUT;
	dma_buf[DS_OUT_VALID_FLAG1] = DS_VALID_FLAG1_LIGHTBAR;
	dma_buf[DS_OUT_LIGHTBAR_RED] = rgb[0];
	dma_buf[DS_OUT_LIGHTBAR_GREEN] = rgb[1];
	dma_buf[DS_OUT_LIGHTBAR_BLUE] = rgb[2];
	send_hid_output_report(hdev, dma_buf, DS_OUTPUT_REPORT_SIZE);
}

static void send_mute_brightness(struct hid_device *hdev, u8 *dma_buf)
{
	memset(dma_buf, 0, DS_OUTPUT_REPORT_SIZE);
	dma_buf[0] = DS_REPORT_ID_OUTPUT;
	dma_buf[DS_OUT_VALID_FLAG2] = DS_VALID_FLAG2_LED_BRIGHTNESS;
	dma_buf[DS_OUT_LED_BRIGHTNESS] = 0x00; /* Full base brightness. */
	send_hid_output_report(hdev, dma_buf, DS_OUTPUT_REPORT_SIZE);
}

/*
 * Sends only the mute LED flag so power_save_control (unlike hid-playstation's
 * update_mic_mute path, which touches amp/power-save state) stays untouched.
 */
static void send_mute_led(struct hid_device *hdev, u8 *dma_buf, bool muted)
{
	memset(dma_buf, 0, DS_OUTPUT_REPORT_SIZE);
	dma_buf[0] = DS_REPORT_ID_OUTPUT;
	dma_buf[DS_OUT_VALID_FLAG1] = DS_VALID_FLAG1_MUTE_LED;
	dma_buf[DS_OUT_MUTE_BUTTON_LED] = muted ? 0x01 : 0x00;
	send_hid_output_report(hdev, dma_buf, DS_OUTPUT_REPORT_SIZE);
}

static void apply_lightbar_to_ds(struct dualsense *ds, u8 *dma_buf,
				 const u8 rgb[3])
{
	struct hid_device *hdev = ds->base.hdev;
	bool use_worker = has_intr_output_report(hdev);
	bool enabled = rgb[0] || rgb[1] || rgb[2];
	unsigned long flags;
	unsigned int idx;

	spin_lock_irqsave(&ds->base.lock, flags);
	if (ds->lightbar.subled_info && ds->lightbar.num_colors >= 3) {
		for (idx = 0; idx < 3; idx++) {
			ds->lightbar.subled_info[idx].intensity = rgb[idx];
			ds->lightbar.subled_info[idx].brightness = rgb[idx];
		}
	}
	ds->lightbar.led_cdev.brightness = enabled ? LED_FULL : LED_OFF;
	ds->lightbar_red = rgb[0];
	ds->lightbar_green = rgb[1];
	ds->lightbar_blue = rgb[2];
	if (use_worker) {
		ds->update_lightbar = true;
		if (ds->output_worker_initialized)
			schedule_work(&ds->output_worker);
	}
	spin_unlock_irqrestore(&ds->base.lock, flags);

	/* Bypass output_worker on transports without interrupt output_report. */
	if (!use_worker && dma_buf)
		send_lightbar_report(hdev, dma_buf, rgb);
}

static void led_apply_work_fn(struct work_struct *ws)
{
	static const u8 black[3] = { 0, 0, 0 };
	struct list_head *list = get_ps_devices_list();
	struct mutex *lock = get_ps_devices_lock();
	struct ds_led_state state;
	struct ps_device *ps_dev;
	unsigned int pending;
	unsigned long irq_flags;
	bool update_mute = false;
	bool mute_on = false;
	const u8 *rgb;
	u8 *dma_buf = NULL;

	if (!list || !lock)
		return;

	spin_lock_irqsave(&g_led_state_lock, irq_flags);
	state = g_led_state;
	pending = g_led_pending_flags;
	g_led_pending_flags = 0;
	spin_unlock_irqrestore(&g_led_state_lock, irq_flags);

	if (!pending)
		return;

	if (state.screen_on && state.qmaster_fg) {
		if (pending & DS_LED_FORCE_QMASTER_MUTE) {
			update_mute = true;
			mute_on = true;
		}
	} else if (pending & (DS_LED_APPLY_MUTE | DS_LED_FORCE_QMASTER_MUTE)) {
		update_mute = true;
		mute_on = state.screen_on && state.mic_muted;
	}

	if ((pending & (DS_LED_INIT_BRIGHTNESS | DS_LED_APPLY_LIGHTBAR)) ||
	    update_mute) {
		dma_buf = kmalloc(DS_OUTPUT_REPORT_SIZE, GFP_KERNEL);
		if (!dma_buf)
			pr_warn("[qhen] Failed allocating DualSense LED buffer\n");
	}

	rgb = state.screen_on ? state.lightbar_rgb : black;

	mutex_lock(lock);
	list_for_each_entry(ps_dev, list, list) {
		struct hid_device *hdev = ps_dev->hdev;
		struct dualsense *ds;
		bool internal;

		if (!hdev || !is_supported_ds_product(hdev->product))
			continue;
		ds = container_of(ps_dev, struct dualsense, base);
		internal = is_internal_ds_dev(hdev);

		if (dma_buf && internal && (pending & DS_LED_INIT_BRIGHTNESS))
			send_mute_brightness(hdev, dma_buf);
		/* Leave external USB/Bluetooth DualSense lightbars to Android/hid-playstation. */
		if (internal && (pending & DS_LED_APPLY_LIGHTBAR))
			apply_lightbar_to_ds(ds, dma_buf, rgb);
		if (dma_buf && internal && update_mute)
			send_mute_led(hdev, dma_buf, mute_on);
	}
	mutex_unlock(lock);
	kfree(dma_buf);
}

static void schedule_led_apply(unsigned int pending_flags)
{
	unsigned long irq_flags;

	if (!g_attach_wq)
		return;

	spin_lock_irqsave(&g_led_state_lock, irq_flags);
	g_led_pending_flags |= pending_flags;
	spin_unlock_irqrestore(&g_led_state_lock, irq_flags);
	queue_work(g_attach_wq, &g_led_apply_work);
}

static bool internal_ds_present_locked(struct list_head *list)
{
	struct ps_device *ps_dev;

	list_for_each_entry(ps_dev, list, list) {
		if (is_internal_ds_dev(ps_dev->hdev))
			return true;
	}
	return false;
}

static bool internal_ds_present(struct list_head *list, struct mutex *lock)
{
	bool present;

	mutex_lock(lock);
	present = internal_ds_present_locked(list);
	mutex_unlock(lock);
	return present;
}

static bool is_sleep_disconnect_err(int rc)
{
	return rc == -EPROTO || rc == -EILSEQ || rc == -ETIME ||
	       rc == -ENODEV || rc == -ESHUTDOWN || rc == -ENOENT ||
	       rc == -ECONNRESET || rc == -ETIMEDOUT;
}

static bool send_internal_ds_sleep_once(struct list_head *list,
					struct mutex *lock, u8 *dma_buf,
					int *out_rc)
{
	static const u8 payload[7] = { 0x80, 0x02, 0x01, 0xa7, 0x44, 0xc3, 0x75 };
	struct ps_device *ps_dev;
	bool sent = false;

	*out_rc = 0;
	mutex_lock(lock);
	list_for_each_entry(ps_dev, list, list) {
		struct hid_device *hdev = ps_dev->hdev;

		if (!is_internal_ds_dev(hdev))
			continue;
		if (!hdev->ll_driver || !hdev->ll_driver->raw_request)
			break;
		memset(dma_buf, 0, DS_SLEEP_REPORT_SIZE);
		memcpy(dma_buf, payload, sizeof(payload));
		*out_rc = invoke_hid_raw_request(hdev, dma_buf[0], dma_buf,
						 DS_SLEEP_REPORT_SIZE,
						 HID_FEATURE_REPORT,
						 HID_REQ_SET_REPORT);
		sent = true;
		break;
	}
	mutex_unlock(lock);
	return sent;
}

static bool wait_internal_ds_disconnect(struct list_head *list,
					struct mutex *lock)
{
	unsigned int step;

	for (step = 0; step < DS_SLEEP_POLL_STEPS; step++) {
		if (!internal_ds_present(list, lock))
			return true;
		msleep(DS_SLEEP_POLL_MS);
	}
	return !internal_ds_present(list, lock);
}

/*
 * Sends PlayStation Portal's CdbWrapperNative.goToSleep HID Feature Report
 * 0x80 to the internal DualSense, dropping ps_devices_lock while polling for
 * disconnect so ps_remove() can complete.
 */
static int send_internal_ds_sleep(void)
{
	struct list_head *list = get_ps_devices_list();
	struct mutex *lock = get_ps_devices_lock();
	bool disconnected = false;
	unsigned int attempt;
	int last_rc = 0;
	u8 *dma_buf;

	if (!list || !lock || !internal_ds_present(list, lock))
		return 0;

	dma_buf = kmalloc(DS_SLEEP_REPORT_SIZE, GFP_KERNEL);
	if (!dma_buf)
		return -ENOMEM;

	for (attempt = 0; attempt < DS_SLEEP_ATTEMPTS; attempt++) {
		int rc = 0;

		if (!send_internal_ds_sleep_once(list, lock, dma_buf, &rc)) {
			disconnected = !internal_ds_present(list, lock);
			break;
		}
		last_rc = rc;
		if (wait_internal_ds_disconnect(list, lock)) {
			disconnected = true;
			break;
		}
	}

	/*
	 * The USB DualSense MCU drops off the bus upon receiving the 0x80
	 * sleep report before ACKing the control-transfer status stage, so
	 * xHCI returns -EPROTO (or a disconnect errno on a retry racing hub
	 * teardown). Only warn when the controller stays attached or fails
	 * with a non-disconnect error.
	 */
	if (last_rc < 0 && !(disconnected && is_sleep_disconnect_err(last_rc)))
		pr_warn("[qhen] HID sleep feature report failed (rc %d)\n",
			last_rc);

	kfree(dma_buf);
	return 0;
}

/*
 * BUS_NOTIFY_BOUND_DRIVER fires with device_lock(dev) held strictly after
 * ps_probe() finishes registering gamepad, sensors, and lightbar (and running
 * dualsense_reset_leds()). Defer to the ordered workqueue so ps_devices_lock
 * is never acquired inside the bus notifier chain.
 */
static int hid_bus_notify(struct notifier_block *notifier,
			  unsigned long action, void *data)
{
	struct device *dev = data;
	struct hid_device *hdev;

	if (action != BUS_NOTIFY_BOUND_DRIVER || !dev || !g_attach_wq)
		return NOTIFY_DONE;

	hdev = to_hid_device(dev);
	if (hdev->vendor != USB_VENDOR_ID_SONY ||
	    !is_supported_ds_product(hdev->product))
		return NOTIFY_DONE;

	queue_work(g_attach_wq, &g_attach_work);
	if (is_internal_ds_dev(hdev))
		schedule_led_apply(DS_LED_INIT_BRIGHTNESS |
				   DS_LED_APPLY_LIGHTBAR | DS_LED_APPLY_MUTE);
	return NOTIFY_DONE;
}

static struct notifier_block g_hid_bus_nb = {
	.notifier_call = hid_bus_notify,
};

static ssize_t lightbar_show(struct kobject *kobj, struct kobj_attribute *attr,
			     char *buf)
{
	unsigned long irq_flags;
	u8 rgb[3];

	spin_lock_irqsave(&g_led_state_lock, irq_flags);
	memcpy(rgb, g_led_state.lightbar_rgb, sizeof(rgb));
	spin_unlock_irqrestore(&g_led_state_lock, irq_flags);
	return sysfs_emit(buf, "%u,%u,%u\n", rgb[0], rgb[1], rgb[2]);
}

static ssize_t lightbar_store(struct kobject *kobj, struct kobj_attribute *attr,
			      const char *buf, size_t count)
{
	unsigned long irq_flags;
	int red, green, blue;
	char trailing;

	if (sscanf(buf, " %d , %d , %d %c", &red, &green, &blue, &trailing) != 3)
		return -EINVAL;

	spin_lock_irqsave(&g_led_state_lock, irq_flags);
	g_led_state.lightbar_rgb[0] = (u8)clamp_t(int, red, 0, 255);
	g_led_state.lightbar_rgb[1] = (u8)clamp_t(int, green, 0, 255);
	g_led_state.lightbar_rgb[2] = (u8)clamp_t(int, blue, 0, 255);
	spin_unlock_irqrestore(&g_led_state_lock, irq_flags);

	schedule_led_apply(DS_LED_APPLY_LIGHTBAR);
	return count;
}

static ssize_t show_bool_state(const bool *field, char *buf)
{
	unsigned long irq_flags;
	bool val;

	spin_lock_irqsave(&g_led_state_lock, irq_flags);
	val = *field;
	spin_unlock_irqrestore(&g_led_state_lock, irq_flags);
	return sysfs_emit(buf, "%u\n", val ? 1U : 0U);
}

static ssize_t mic_muted_show(struct kobject *kobj, struct kobj_attribute *attr,
			      char *buf)
{
	return show_bool_state(&g_led_state.mic_muted, buf);
}

static ssize_t mic_muted_store(struct kobject *kobj,
			       struct kobj_attribute *attr, const char *buf,
			       size_t count)
{
	unsigned long irq_flags;
	bool muted;
	int rc;

	rc = kstrtobool(buf, &muted);
	if (rc)
		return rc;

	spin_lock_irqsave(&g_led_state_lock, irq_flags);
	g_led_state.mic_muted = muted;
	spin_unlock_irqrestore(&g_led_state_lock, irq_flags);

	schedule_led_apply(DS_LED_APPLY_MUTE);
	return count;
}

static ssize_t qmaster_fg_show(struct kobject *kobj,
			       struct kobj_attribute *attr, char *buf)
{
	return show_bool_state(&g_led_state.qmaster_fg, buf);
}

static ssize_t qmaster_fg_store(struct kobject *kobj,
				struct kobj_attribute *attr, const char *buf,
				size_t count)
{
	unsigned long irq_flags;
	bool in_fg, prev_fg;
	int rc;

	rc = kstrtobool(buf, &in_fg);
	if (rc)
		return rc;

	spin_lock_irqsave(&g_led_state_lock, irq_flags);
	prev_fg = g_led_state.qmaster_fg;
	g_led_state.qmaster_fg = in_fg;
	spin_unlock_irqrestore(&g_led_state_lock, irq_flags);

	if (in_fg && !prev_fg)
		schedule_led_apply(DS_LED_FORCE_QMASTER_MUTE);
	else if (!in_fg && prev_fg)
		schedule_led_apply(DS_LED_APPLY_LIGHTBAR | DS_LED_APPLY_MUTE);
	return count;
}

static ssize_t screen_on_show(struct kobject *kobj, struct kobj_attribute *attr,
			      char *buf)
{
	return show_bool_state(&g_led_state.screen_on, buf);
}

static ssize_t screen_on_store(struct kobject *kobj,
			       struct kobj_attribute *attr, const char *buf,
			       size_t count)
{
	unsigned long irq_flags;
	bool on;
	int rc;

	rc = kstrtobool(buf, &on);
	if (rc)
		return rc;

	spin_lock_irqsave(&g_led_state_lock, irq_flags);
	g_led_state.screen_on = on;
	spin_unlock_irqrestore(&g_led_state_lock, irq_flags);

	if (!on)
		platform_ds_rumble(0, 0);

	schedule_led_apply(DS_LED_APPLY_LIGHTBAR | DS_LED_APPLY_MUTE |
			   (on ? DS_LED_FORCE_QMASTER_MUTE : 0U));
	return count;
}

static ssize_t sleep_store(struct kobject *kobj, struct kobj_attribute *attr,
			   const char *buf, size_t count)
{
	bool trigger;
	int rc;

	rc = kstrtobool(buf, &trigger);
	if (rc)
		return rc;
	if (!trigger)
		return count;

	platform_ds_rumble(0, 0);
	rc = send_internal_ds_sleep();
	return rc ? rc : count;
}

static struct kobj_attribute g_attr_lightbar = __ATTR_RW(lightbar);
static struct kobj_attribute g_attr_mic_muted = __ATTR_RW(mic_muted);
static struct kobj_attribute g_attr_qmaster_fg = __ATTR_RW(qmaster_fg);
static struct kobj_attribute g_attr_screen_on = __ATTR_RW(screen_on);
static struct kobj_attribute g_attr_sleep = __ATTR_WO(sleep);

static struct attribute *g_sysfs_attrs[] = {
	&g_attr_lightbar.attr,
	&g_attr_mic_muted.attr,
	&g_attr_qmaster_fg.attr,
	&g_attr_screen_on.attr,
	&g_attr_sleep.attr,
	NULL,
};

static const struct attribute_group g_sysfs_attr_group = {
	.attrs = g_sysfs_attrs,
};

static void init_sysfs(void)
{
	struct kobject *kobj;
	int rc;

	kobj = kobject_create_and_add("qhen", kernel_kobj);
	if (!kobj) {
		pr_err("[qhen] Failed creating /sys/kernel/qhen\n");
		return;
	}
	rc = sysfs_create_group(kobj, &g_sysfs_attr_group);
	if (rc) {
		pr_err("[qhen] Failed registering /sys/kernel/qhen attrs (rc %d)\n", rc);
		kobject_put(kobj);
		return;
	}
	rc = platform_sysfs_init(kobj);
	if (rc) {
		pr_err("[qhen] Failed registering platform /sys/kernel/qhen attrs (rc %d)\n", rc);
		sysfs_remove_group(kobj, &g_sysfs_attr_group);
		kobject_put(kobj);
		return;
	}
	WRITE_ONCE(g_sysfs_kobj, kobj);
}

static void register_hid_bus_notifier(void)
{
	int rc = bus_register_notifier(get_hid_bus_type(), &g_hid_bus_nb);

	if (rc != 0) {
		pr_err("[qhen] bus_register_notifier(hid) failed (rc %d)\n", rc);
		return;
	}
	g_hid_nb_active = true;
}

#if INTERNAL_DS_BUS == BUS_USB
static struct kprobe g_ds_usb_urb_kp;

static bool is_internal_ds_usb_dev(const struct usb_device *udev)
{
	u16 vid, pid;

	if (!udev || !udev->parent)
		return false;
	vid = le16_to_cpu(udev->descriptor.idVendor);
	pid = le16_to_cpu(udev->descriptor.idProduct);
	if (vid != USB_VENDOR_ID_SONY ||
	    (pid != USB_DEVICE_ID_SONY_PS5_CONTROLLER &&
	     pid != USB_DEVICE_ID_SONY_PORTAL_CONTROLLER))
		return false;
	return le16_to_cpu(udev->parent->descriptor.idVendor) == INTERNAL_HUB_VID &&
	       le16_to_cpu(udev->parent->descriptor.idProduct) == INTERNAL_HUB_PID &&
	       strcmp(udev->devpath, INTERNAL_DS_USB_DEVPATH) == 0;
}

/*
 * Patches raw USB HID input report 0x01 from the Portal's internal DualSense
 * right after unmap_urb_for_dma() and before urb->complete() in
 * __usb_hcd_giveback_urb(). The internal MCU has no battery of its own and
 * reports 0x00 in byte 53 (which SDL/Steam Link renders as 5% when claiming
 * the controller directly over usbfs, bypassing hid-playstation's
 * power_supply hook).
 */
static int ds_usb_urb_giveback_pre(struct kprobe *kp, struct pt_regs *regs)
{
	struct urb *urb = (struct urb *)regs->regs[0];
	u8 *buf;

	/*
	 * __usb_hcd_giveback_urb() invokes usb_unanchor_urb() after
	 * unmap_urb_for_dma() and before assigning urb->status = urb->unlinked,
	 * so a successful URB still has urb->status == -EINPROGRESS here.
	 */
	if (!urb || urb->unlinked != 0 ||
	    urb->actual_length <= DS_USB_INPUT_STATUS_OFF)
		return 0;
	if (!usb_pipein(urb->pipe) ||
	    (!usb_pipeint(urb->pipe) && !usb_pipebulk(urb->pipe)))
		return 0;
	if (!is_internal_ds_usb_dev(urb->dev))
		return 0;

	buf = urb->transfer_buffer;
	if (!buf || buf[0] != DS_REPORT_ID_USB_INPUT)
		return 0;

	buf[DS_USB_INPUT_STATUS_OFF] = DS_USB_BATTERY_STATUS_FULL;
	return 0;
}

static void register_internal_ds_usb_probe(void)
{
	int rc;

	g_ds_usb_urb_kp.symbol_name = "usb_unanchor_urb";
	g_ds_usb_urb_kp.pre_handler = ds_usb_urb_giveback_pre;
	rc = register_kprobe(&g_ds_usb_urb_kp);
	if (rc)
		pr_warn("[qhen] usb_unanchor_urb kprobe failed (rc %d)\n", rc);
}
#else
static inline void register_internal_ds_usb_probe(void) {}
#endif

u32 dualsense_init(void)
{
	u32 count;

	INIT_WORK(&g_attach_work, attach_work_fn);
	INIT_WORK(&g_led_apply_work, led_apply_work_fn);
	g_attach_wq = alloc_ordered_workqueue("qhen_ff_wq", 0);
	if (!g_attach_wq)
		pr_err("[qhen] Failed to allocate DualSense workqueue\n");

	init_sysfs();
	register_internal_ds_usb_probe();

	/*
	 * Register the HID bus notifier before the initial scan so a controller
	 * finishing ps_probe() concurrently cannot be missed.
	 */
	if (g_attach_wq)
		register_hid_bus_notifier();

	count = scan_existing_controllers();
	if (g_attach_wq)
		schedule_led_apply(DS_LED_INIT_BRIGHTNESS |
				   DS_LED_APPLY_LIGHTBAR | DS_LED_APPLY_MUTE);
	return count;
}

bool dualsense_notifier_active(void)
{
	return g_hid_nb_active;
}

bool dualsense_sysfs_active(void)
{
	return READ_ONCE(g_sysfs_kobj) != NULL;
}

bool dualsense_screen_on(void)
{
	unsigned long irq_flags;
	bool on;

	spin_lock_irqsave(&g_led_state_lock, irq_flags);
	on = g_led_state.screen_on;
	spin_unlock_irqrestore(&g_led_state_lock, irq_flags);
	return on;
}
