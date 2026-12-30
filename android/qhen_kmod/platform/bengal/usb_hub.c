// SPDX-License-Identifier: GPL-2.0
/*
 * Coordinates USB hub power management and host-mode wakeup protection across
 * extcon-hub-gpio and dwc3-msm on bengal:
 *
 * - Attaches a dev_pm_domain on soc:qcom,usb-hub-data to preempt
 *   usb_hub_pm_ops without modifying rodata, avoiding permanent s2idle
 *   deadlocks. usb_hub_resume() runs from dpm_resume() while dwc3_msm's
 *   ordered WQ_FREEZABLE workqueue (k_sm_usb) is still frozen, and calls
 *   extcon_set_state_sync() whenever g_getUsbHostState or g_getUsbDeviceState
 *   is set (using g_extconUsbGpioState, which starts at -1 and is only updated
 *   by usb_hub_detect_work, not hub_all_power_switch). When that changes
 *   extcon state, dwc3_msm's notifier bounces the role to NONE, sleeps 150 ms,
 *   and blocks forever in flush_delayed_work(&mdwc->sm_work).
 * - Aborts suspend in PM_SUSPEND_PREPARE and the suspend/suspend_late/
 *   suspend_noirq callbacks whenever usb_hub_detect_work is pending or
 *   running, usb_hub_detect_retry_work is running, or a deferred extcon replay
 *   is waiting. Both vendor workers run on the non-freezable
 *   system_power_efficient_wq.
 * - Stops extcon notifications arriving between PM_SUSPEND_PREPARE and
 *   PM_POST_SUSPEND ahead of dwc3_msm's priority-0 notifiers and replays them
 *   with extcon_sync() after workqueues thaw. Linux 5.15's
 *   extcon_set_state_sync() returns early when edev->state is already updated,
 *   so replay must call extcon_sync() directly.
 * - Holds a kernel wakeup source while EXTCON_USB_HOST is asserted and across
 *   EXTCON_USB / hub_detect_work transitions (using hard wakeup events so
 *   in-progress s2idle entries abort), and clears spurious EXTCON_USB_HOST
 *   assertions (plus their queued hub_detect_retry_work) fired by
 *   usb_hub_detect_work() while hub_pwr_enable is false.
 *
 * Lock ordering (strictly outer to inner; never inverted):
 *   g_hub_attach_lock -> device_lock(dev) -> g_hub_ws_lock (irqsave leaf)
 *
 * hub_bus_notify() runs under device_lock(dev) and the platform bus notifier
 * rwsem; it never takes g_hub_attach_lock, and bus_register_notifier() is
 * called with no module mutex held.
 */

#include <linux/build_bug.h>
#include <linux/compiler.h>
#include <linux/device.h>
#include <linux/device/bus.h>
#include <linux/err.h>
#include <linux/errno.h>
#include <linux/extcon.h>
#include <linux/extcon-provider.h>
#include <linux/jiffies.h>
#include <linux/kernel.h>
#include <linux/mutex.h>
#include <linux/notifier.h>
#include <linux/platform_device.h>
#include <linux/pm_domain.h>
#include <linux/pm_wakeup.h>
#include <linux/spinlock.h>
#include <linux/stddef.h>
#include <linux/string.h>
#include <linux/suspend.h>
#include <linux/types.h>
#include <linux/workqueue.h>

#include "bengal.h"
#include "qhen.h"

#define HUB_PLATFORM_DEV_NAME "soc:qcom,usb-hub-data"
#define HUB_WAKEUP_SOURCE_NAME "qhen_usb_hub"

/*
 * Covers the 150 ms sleeps in dwc3_msm_id_notifier and dwc3_msm_vbus_notifier
 * during hub_all_power_switch(0) plus sm_work teardown (and the brief host-off
 * bounce inside usb_hub_detect_retry_work's DEVICE_ALL_NOTFOUND branch).
 */
#define HUB_HOST_OFF_GRACE_MS 1000U
/*
 * Covers dwc3_msm_vbus_notifier(1)'s 150 ms sleep and sm_work pickup until
 * 4e00000.ssusb takes its own pm_stay_awake() hold in dwc3_msm_resume().
 */
#define HUB_DEV_ON_GRACE_MS 1000U
/*
 * Covers USB_HUB_RESET_MS (20 ms), the 150 ms notifier sleeps, and
 * USB_HUB_RESET_EXCUTE_MS (2500 ms) plus margin for the second
 * usb_hub_detect_work pass, dwc3_msm pickup, and QHenPowerController's
 * unplug-triggered sleep delay.
 */
#define HUB_RESET_GRACE_MS 3500U
/*
 * Exceeds dwc3_msm_id_notifier's 150 ms sleep so a spurious host-on notifier
 * completes before cleanup emits EXTCON_USB_HOST=false, avoiding inversion.
 */
#define HUB_STRAY_HOST_CLEANUP_MS 250U
/* Retry delay when deferring extcon replay behind a running hub worker. */
#define HUB_REPLAY_RETRY_MS 50U

/*
 * Verified against vendor extcon-hub-gpio.ko DWARF layout (6.0.0, 7.3.2, and
 * 8.0.0) for struct usb_hub_chip (size 0x2e0, bengal, 5.15.74-android13-8).
 */
#define HUB_CHIP_DEV_OFF 0x0c8U
#define HUB_CHIP_DETECT_WORK_OFF 0x0f8U
#define HUB_CHIP_RETRY_WORK_OFF 0x180U
#define HUB_CHIP_RETRY_FLAG_OFF 0x278U
#define HUB_CHIP_PWR_ENABLE_OFF 0x2d8U

enum hub_attach_status {
	HUB_ATTACH_OK,
	HUB_ATTACH_RETRY,
	HUB_ATTACH_FAIL,
};

/* Serializes initial and deferred attach attempts. */
static DEFINE_MUTEX(g_hub_attach_lock);
static struct device *g_hub_dev;
static bool g_hub_pm_failed;
static bool g_hub_extcon_failed;
static bool g_attach_done_logged;

/* Published before g_hub_pm_domain and extcon notifiers are armed. */
static const struct dev_pm_ops *g_expected_hub_pm_ops;
static bool *g_usb_host_state;
static bool *g_usb_device_state;
static const u8 *g_hub_pwr_enable;
static int *g_hub_retry_flag;
static struct delayed_work *g_hub_detect_work;
static struct delayed_work *g_hub_retry_work;

/*
 * Leaf spinlock protecting wakeup source, tracked extcon states, bound work
 * pointers, and suspend-deferral flags.
 */
static DEFINE_SPINLOCK(g_hub_ws_lock);
static struct extcon_dev *g_hub_extcon;
static struct wakeup_source *g_hub_ws;
static bool g_host_nb_registered;
static bool g_dev_nb_registered;
static bool g_host_event_seen;
static bool g_dev_event_seen;
static bool g_host_active;
static bool g_dev_active;
static bool g_suspending;
static bool g_deferred_host_sync;
static bool g_deferred_dev_sync;

static void hub_stray_host_cleanup(struct work_struct *work);
static void hub_extcon_replay_work(struct work_struct *work);
static void hub_attach_work_fn(struct work_struct *work);
static DECLARE_DELAYED_WORK(g_host_cleanup_work, hub_stray_host_cleanup);
static DECLARE_DELAYED_WORK(g_replay_work, hub_extcon_replay_work);
static DECLARE_WORK(g_attach_work, hub_attach_work_fn);

static bool is_hub_powered_on(void)
{
	const u8 *pwr_enable = READ_ONCE(g_hub_pwr_enable);

	return pwr_enable && READ_ONCE(*pwr_enable) != 0;
}

/*
 * Returns true if usb_hub_detect_work is currently executing, queued, or has
 * its timer armed. Do not check g_resetFlag here: hub_all_power_switch(0) can
 * cancel hub_detect_work while g_resetFlag is still true, which would leave
 * suspend blocked indefinitely. Caller holds g_hub_ws_lock.
 */
static bool is_hub_detect_busy_locked(void)
{
	struct delayed_work *detect_work = g_hub_detect_work;

	if (!detect_work)
		return false;
	/*
	 * Re-check delayed_work_pending() after work_busy() to also catch a
	 * self-requeue completing between work_busy()'s pending and running
	 * checks.
	 */
	return work_busy(&detect_work->work) != 0 ||
	       delayed_work_pending(detect_work);
}

/*
 * Returns true if either usb_hub_detect_work or usb_hub_detect_retry_work is
 * actively executing. Pending retry timers are intentionally excluded because
 * EXTCON_USB_HOST holds qhen_usb_hub while the hub is active and
 * hub_all_power_switch(0) cancels the retry timer on sleep. Caller holds
 * g_hub_ws_lock.
 */
static bool is_hub_work_running_locked(void)
{
	struct delayed_work *detect_work = g_hub_detect_work;
	struct delayed_work *retry_work = g_hub_retry_work;

	if (detect_work &&
	    (work_busy(&detect_work->work) & WORK_BUSY_RUNNING) != 0)
		return true;
	if (retry_work &&
	    (work_busy(&retry_work->work) & WORK_BUSY_RUNNING) != 0)
		return true;
	return false;
}

static bool is_hub_work_running(void)
{
	unsigned long flags;
	bool running;

	spin_lock_irqsave(&g_hub_ws_lock, flags);
	running = is_hub_work_running_locked();
	spin_unlock_irqrestore(&g_hub_ws_lock, flags);
	return running;
}

static bool is_hub_work_busy_locked(void)
{
	return is_hub_detect_busy_locked() || is_hub_work_running_locked();
}

static bool is_hub_work_busy(void)
{
	unsigned long flags;
	bool busy;

	spin_lock_irqsave(&g_hub_ws_lock, flags);
	busy = is_hub_work_busy_locked();
	spin_unlock_irqrestore(&g_hub_ws_lock, flags);
	return busy;
}

static bool is_suspend_blocked_locked(void)
{
	return is_hub_work_busy_locked() || g_deferred_host_sync ||
	       g_deferred_dev_sync;
}

/*
 * Arms or extends a hard wakeup grace window while holding g_hub_ws_lock.
 * Never call pm_wakeup_ws_event() while g_host_active is true because it
 * would replace __pm_stay_awake()'s indefinite hold with an expiring timer.
 */
static void arm_hub_grace_locked(unsigned int msec)
{
	if (!g_hub_ws)
		return;
	if (g_host_active) {
		__pm_stay_awake(g_hub_ws);
		pm_system_wakeup();
		return;
	}
	pm_wakeup_ws_event(g_hub_ws, msec, true);
}

/*
 * Aborts suspend when usb_hub_detect_work is pending or running,
 * usb_hub_detect_retry_work is running, or a deferred extcon replay is
 * waiting, so s2idle cannot freeze with a pending reset timer or enter
 * suspend_device_irqs() while a hub worker is inside dwc3_msm.
 */
static int hub_pm_suspend_guard(struct device *dev)
{
	const struct dev_pm_ops *expected_ops;
	unsigned long flags;
	bool busy;

	expected_ops = READ_ONCE(g_expected_hub_pm_ops);
	if (!dev->driver || dev->driver->pm != expected_ops)
		return 0;

	spin_lock_irqsave(&g_hub_ws_lock, flags);
	busy = is_suspend_blocked_locked();
	if (busy)
		arm_hub_grace_locked(HUB_RESET_GRACE_MS);
	spin_unlock_irqrestore(&g_hub_ws_lock, flags);

	if (busy) {
		pr_info_ratelimited(
			"[qhen] Deferring suspend while USB hub transition is active\n");
		return -EBUSY;
	}
	return 0;
}

/*
 * Preempts usb_hub_resume() so it cannot trigger a synchronous role bounce on
 * frozen k_sm_usb during dpm_resume(). Caller holds device_lock(dev).
 */
static int hub_pm_resume_skip(struct device *dev)
{
	const struct dev_pm_ops *expected_ops;
	bool host_active;
	bool device_active;

	expected_ops = READ_ONCE(g_expected_hub_pm_ops);
	if (!dev->driver || dev->driver->pm != expected_ops)
		return 0;

	host_active = g_usb_host_state && READ_ONCE(*g_usb_host_state);
	device_active = g_usb_device_state && READ_ONCE(*g_usb_device_state);
	if (host_active || device_active) {
		pr_info_ratelimited(
			"[qhen] Skipped usb_hub_resume (host: %d, dev: %d)\n",
			host_active ? 1 : 0, device_active ? 1 : 0);
	}
	return 0;
}

/*
 * Covers all three callback pairs populated by SIMPLE_DEV_PM_OPS plus the
 * late and noirq suspend phases to catch host_detect_irq edges arriving after
 * dpm_suspend() starts. Stock usb_hub_suspend() is a no-op returning 0.
 */
static struct dev_pm_domain g_hub_pm_domain = {
	.ops = {
		.suspend = hub_pm_suspend_guard,
		.resume = hub_pm_resume_skip,
		.freeze = hub_pm_suspend_guard,
		.thaw = hub_pm_resume_skip,
		.poweroff = hub_pm_suspend_guard,
		.restore = hub_pm_resume_skip,
		.suspend_late = hub_pm_suspend_guard,
		.freeze_late = hub_pm_suspend_guard,
		.poweroff_late = hub_pm_suspend_guard,
		.suspend_noirq = hub_pm_suspend_guard,
		.freeze_noirq = hub_pm_suspend_guard,
		.poweroff_noirq = hub_pm_suspend_guard,
	},
};

static void end_suspend_window(bool always_arm_grace)
{
	unsigned long flags;
	bool need_extcon_replay;

	spin_lock_irqsave(&g_hub_ws_lock, flags);
	g_suspending = false;
	need_extcon_replay = g_deferred_host_sync || g_deferred_dev_sync;
	if (always_arm_grace || need_extcon_replay)
		arm_hub_grace_locked(HUB_RESET_GRACE_MS);
	spin_unlock_irqrestore(&g_hub_ws_lock, flags);

	if (need_extcon_replay)
		mod_delayed_work(system_freezable_wq, &g_replay_work, 0);
}

/*
 * Brackets [suspend_freeze_processes, suspend_thaw_processes] with
 * g_suspending so extcon transitions arriving while k_sm_usb may be frozen are
 * deferred before dwc3_msm's synchronous flush_delayed_work(&mdwc->sm_work)
 * and replayed after thaw.
 */
static int hub_pm_notify(struct notifier_block *notifier, unsigned long event,
			 void *data)
{
	unsigned long flags;

	switch (event) {
	case PM_SUSPEND_PREPARE:
	case PM_HIBERNATION_PREPARE:
		spin_lock_irqsave(&g_hub_ws_lock, flags);
		if (is_suspend_blocked_locked()) {
			arm_hub_grace_locked(HUB_RESET_GRACE_MS);
			spin_unlock_irqrestore(&g_hub_ws_lock, flags);
			return notifier_from_errno(-EBUSY);
		}
		g_suspending = true;
		spin_unlock_irqrestore(&g_hub_ws_lock, flags);

		/*
		 * Re-check after publishing g_suspending so a hub worker that
		 * started concurrently cannot enter dwc3_msm unguarded. On an
		 * error return, pm_notifier_call_chain_robust() does not
		 * invoke PM_POST_SUSPEND for this notifier, so roll back here.
		 */
		if (!is_hub_work_busy())
			return NOTIFY_OK;

		end_suspend_window(true);
		return notifier_from_errno(-EBUSY);

	case PM_POST_SUSPEND:
	case PM_POST_HIBERNATION:
		end_suspend_window(false);
		return NOTIFY_OK;

	default:
		return NOTIFY_DONE;
	}
}

static struct notifier_block g_hub_pm_nb = {
	.notifier_call = hub_pm_notify,
};

/*
 * Updates the host wakeup source while holding g_hub_ws_lock.
 * __pm_stay_awake() cancels any pending grace timer; pm_wakeup_ws_event()
 * switches an active indefinite hold to a bounded timer on disconnect without
 * shortening an already-longer timer.
 */
static void sync_host_wakeup_locked(bool host_active, unsigned int off_grace_ms,
				    bool hard_on)
{
	if (!g_hub_ws)
		return;
	if (host_active) {
		__pm_stay_awake(g_hub_ws);
		if (hard_on)
			pm_system_wakeup();
	} else if (off_grace_ms > 0) {
		pm_wakeup_ws_event(g_hub_ws, off_grace_ms, true);
	} else {
		__pm_relax(g_hub_ws);
	}
}

static void release_host_wakeup_source(void)
{
	struct wakeup_source *wakeup_src;
	unsigned long flags;

	spin_lock_irqsave(&g_hub_ws_lock, flags);
	wakeup_src = g_hub_ws;
	g_hub_ws = NULL;
	spin_unlock_irqrestore(&g_hub_ws_lock, flags);

	if (wakeup_src) {
		__pm_relax(wakeup_src);
		wakeup_source_unregister(wakeup_src);
	}
}

/*
 * usb_hub_detect_work() reasserts EXTCON_USB_HOST and queues
 * hub_detect_retry_work after a host-detect GPIO edge returns to host mode
 * while asleep (for example after toggling hubPowerCtrl), even though
 * hub_pwr_enable is still 0. Cancel the queued retry worker so it cannot call
 * usb_hub_all_power_on() 5 s later, then clear the stale host role on
 * system_freezable_wq so qhen_usb_hub releases and s2idle resumes.
 */
static void hub_stray_host_cleanup(struct work_struct *work)
{
	struct extcon_dev *extcon = READ_ONCE(g_hub_extcon);
	const u8 *pwr_enable = READ_ONCE(g_hub_pwr_enable);
	struct delayed_work *retry_work;
	int *retry_flag;

	if (!extcon || !pwr_enable)
		return;
	if (READ_ONCE(*pwr_enable) != 0)
		return;
	if (extcon_get_state(extcon, EXTCON_USB_HOST) <= 0)
		return;
	/*
	 * Emitting EXTCON_USB_HOST=false invokes dwc3_msm_set_role(NONE),
	 * which would also tear down an active USB-C device connection.
	 */
	if (extcon_get_state(extcon, EXTCON_USB) > 0)
		return;
	/*
	 * Avoid interleaving with an in-flight hub worker inside
	 * dwc3_msm_id_notifier(1)'s 150 ms sleep, which could invert roles.
	 */
	if (is_hub_work_running()) {
		queue_delayed_work(system_freezable_wq, &g_host_cleanup_work,
				   msecs_to_jiffies(HUB_STRAY_HOST_CLEANUP_MS));
		return;
	}
	if (READ_ONCE(*pwr_enable) != 0)
		return;

	retry_work = READ_ONCE(g_hub_retry_work);
	retry_flag = READ_ONCE(g_hub_retry_flag);
	if (retry_work && retry_flag) {
		WRITE_ONCE(*retry_flag, 0);
		cancel_delayed_work(retry_work);
	}

	pr_info("[qhen] Dropping stray USB host mode while hub powered off\n");
	if (g_usb_host_state)
		WRITE_ONCE(*g_usb_host_state, false);
	extcon_set_state_sync(extcon, EXTCON_USB_HOST, false);
}

/*
 * Replays extcon notifications stopped during [PM_SUSPEND_PREPARE,
 * PM_POST_SUSPEND] once k_sm_usb is thawed. Calls extcon_sync() rather than
 * extcon_set_state_sync() because extcon_set_state() already updated
 * edev->state before NOTIFY_STOP, and Linux 5.15's extcon_set_state_sync()
 * skips extcon_sync() when is_extcon_changed() is false. Detach events are
 * emitted before attach events so dwc3_msm_set_role(NONE) cannot tear down the
 * active cable.
 */
static void hub_extcon_replay_work(struct work_struct *work)
{
	struct extcon_dev *extcon = READ_ONCE(g_hub_extcon);
	unsigned long flags;
	bool replay_host;
	bool replay_dev;
	bool allow_host;
	bool host_on;
	bool dev_on;

	if (!extcon)
		return;

	spin_lock_irqsave(&g_hub_ws_lock, flags);
	if (g_suspending || (!g_deferred_host_sync && !g_deferred_dev_sync)) {
		spin_unlock_irqrestore(&g_hub_ws_lock, flags);
		return;
	}
	if (is_hub_work_running_locked()) {
		spin_unlock_irqrestore(&g_hub_ws_lock, flags);
		queue_delayed_work(system_freezable_wq, &g_replay_work,
				   msecs_to_jiffies(HUB_REPLAY_RETRY_MS));
		return;
	}
	replay_host = g_deferred_host_sync;
	replay_dev = g_deferred_dev_sync;
	g_deferred_host_sync = false;
	g_deferred_dev_sync = false;
	spin_unlock_irqrestore(&g_hub_ws_lock, flags);

	host_on = extcon_get_state(extcon, EXTCON_USB_HOST) > 0;
	dev_on = extcon_get_state(extcon, EXTCON_USB) > 0;
	allow_host = !READ_ONCE(g_hub_pwr_enable) || is_hub_powered_on();

	/*
	 * Skip a deferred detach if the opposite cable is already active and
	 * is not itself being replayed, so set_role(NONE) does not drop it.
	 */
	if (replay_host && !host_on && (!dev_on || replay_dev))
		extcon_sync(extcon, EXTCON_USB_HOST);
	if (replay_dev && !dev_on && (!host_on || replay_host))
		extcon_sync(extcon, EXTCON_USB);
	/*
	 * Skip replaying a stray host attach while the hub is powered off;
	 * g_host_cleanup_work is already scheduled to clear it.
	 */
	if (replay_host && host_on && allow_host)
		extcon_sync(extcon, EXTCON_USB_HOST);
	if (replay_dev && dev_on)
		extcon_sync(extcon, EXTCON_USB);
}

static void record_host_state_locked(bool host_active,
				     unsigned int off_grace_ms, bool hard_on)
{
	const u8 *pwr_enable = READ_ONCE(g_hub_pwr_enable);

	g_host_active = host_active;
	sync_host_wakeup_locked(host_active, off_grace_ms, hard_on);
	if (host_active && pwr_enable && READ_ONCE(*pwr_enable) == 0) {
		mod_delayed_work(system_freezable_wq, &g_host_cleanup_work,
				 msecs_to_jiffies(HUB_STRAY_HOST_CLEANUP_MS));
	} else {
		cancel_delayed_work(&g_host_cleanup_work);
	}
}

static int hub_host_extcon_notify(struct notifier_block *notifier,
				  unsigned long event, void *data)
{
	unsigned int grace_ms;
	unsigned long flags;
	bool defer = false;

	spin_lock_irqsave(&g_hub_ws_lock, flags);
	if (is_hub_detect_busy_locked())
		grace_ms = HUB_RESET_GRACE_MS;
	else
		grace_ms = HUB_HOST_OFF_GRACE_MS;
	g_host_event_seen = true;
	record_host_state_locked(event != 0, grace_ms, true);
	if (g_suspending) {
		g_deferred_host_sync = true;
		arm_hub_grace_locked(HUB_RESET_GRACE_MS);
		defer = true;
	}
	spin_unlock_irqrestore(&g_hub_ws_lock, flags);

	if (defer) {
		pr_info_ratelimited(
			"[qhen] Deferred EXTCON_USB_HOST (state: %lu) until post-suspend\n",
			event);
		return NOTIFY_STOP;
	}
	return NOTIFY_DONE;
}

/*
 * Holds a bounded hard wakeup window across EXTCON_USB transitions:
 * - Attach: covers dwc3_msm_vbus_notifier(1) until 4e00000.ssusb stays awake.
 * - Detach during usb_hub_detect_work or from an active device link: covers
 *   the 2500 ms reset delay before pass 2 runs (or QHenPowerController's
 *   unplug-triggered sleep).
 * - Other detach: short grace only so normal screen-off enters s2idle promptly.
 */
static int hub_dev_extcon_notify(struct notifier_block *notifier,
				 unsigned long event, void *data)
{
	unsigned long flags;
	unsigned int grace_ms;
	bool has_detect_work;
	bool detect_busy;
	bool was_dev_active;
	bool defer = false;

	spin_lock_irqsave(&g_hub_ws_lock, flags);
	has_detect_work = (g_hub_detect_work != NULL);
	detect_busy = is_hub_detect_busy_locked();
	was_dev_active = g_dev_active;
	g_dev_event_seen = true;
	g_dev_active = (event != 0);

	if (event != 0) {
		cancel_delayed_work(&g_host_cleanup_work);
		grace_ms = HUB_DEV_ON_GRACE_MS;
	} else if (detect_busy || was_dev_active || !has_detect_work) {
		grace_ms = HUB_RESET_GRACE_MS;
	} else {
		grace_ms = HUB_HOST_OFF_GRACE_MS;
	}
	arm_hub_grace_locked(grace_ms);

	if (g_suspending) {
		g_deferred_dev_sync = true;
		arm_hub_grace_locked(HUB_RESET_GRACE_MS);
		defer = true;
	}
	spin_unlock_irqrestore(&g_hub_ws_lock, flags);

	if (defer) {
		pr_info_ratelimited(
			"[qhen] Deferred EXTCON_USB (state: %lu) until post-suspend\n",
			event);
		return NOTIFY_STOP;
	}
	return NOTIFY_DONE;
}

/* Run ahead of dwc3_msm_{id,vbus}_notifier (priority 0). */
static struct notifier_block g_hub_host_nb = {
	.notifier_call = hub_host_extcon_notify,
	.priority = 1,
};

static struct notifier_block g_hub_dev_nb = {
	.notifier_call = hub_dev_extcon_notify,
	.priority = 1,
};

/*
 * Validates the live struct usb_hub_chip instance against the 5.15 DWARF
 * layout and records the work items and hub_pwr_enable flag without mutating
 * work.func. Under 5.15 cross-DSO CFI without canonical jump tables,
 * INIT_DELAYED_WORK() stores each callback's .cfi_jt trampoline address.
 * Caller holds g_hub_attach_lock and device_lock(hub_dev).
 */
static void bind_hub_chip_locked(struct device *hub_dev)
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
	unsigned long flags;
	int retry_val;

	BUILD_BUG_ON(sizeof(struct delayed_work) !=
		     HUB_CHIP_RETRY_WORK_OFF - HUB_CHIP_DETECT_WORK_OFF);
	/* Matches qpnp_usb_hub_probe storing work.func at +0x110 and +0x198. */
	BUILD_BUG_ON(offsetof(struct delayed_work, work.func) != 0x18U);

	charge_chip_addr = ks_lookup("extcon_hub_gpio:g_chargeChip");
	detect_jt_addr =
		ks_lookup("extcon_hub_gpio:usb_hub_detect_work.cfi_jt");
	retry_jt_addr =
		ks_lookup("extcon_hub_gpio:usb_hub_detect_retry_work.cfi_jt");
	if (!charge_chip_addr || !detect_jt_addr || !retry_jt_addr) {
		pr_warn("[qhen] Failed resolving extcon_hub_gpio chip symbols\n");
		return;
	}

	drvdata = dev_get_drvdata(hub_dev);
	charge_chip = READ_ONCE(*(void *const *)charge_chip_addr);
	if (!drvdata || drvdata != charge_chip) {
		pr_warn("[qhen] Failed matching usb-hub chip drvdata\n");
		return;
	}

	chip_base = (u8 *)drvdata;
	chip_dev = READ_ONCE(*(struct device **)(chip_base + HUB_CHIP_DEV_OFF));
	if (chip_dev != hub_dev) {
		pr_warn("[qhen] Failed matching usb-hub chip device pointer\n");
		return;
	}

	detect_work = (struct delayed_work *)(chip_base +
					      HUB_CHIP_DETECT_WORK_OFF);
	if ((u64)(uintptr_t)READ_ONCE(detect_work->work.func) !=
	    detect_jt_addr) {
		pr_warn("[qhen] Unexpected hub_detect_work func (%ps)\n",
			detect_work->work.func);
		return;
	}

	retry_work = (struct delayed_work *)(chip_base +
					     HUB_CHIP_RETRY_WORK_OFF);
	if ((u64)(uintptr_t)READ_ONCE(retry_work->work.func) != retry_jt_addr) {
		pr_warn("[qhen] Unexpected hub_detect_retry_work func (%ps)\n",
			retry_work->work.func);
		return;
	}

	retry_flag = (int *)(chip_base + HUB_CHIP_RETRY_FLAG_OFF);
	retry_val = READ_ONCE(*retry_flag);
	pwr_enable = chip_base + HUB_CHIP_PWR_ENABLE_OFF;
	if ((retry_val != 0 && retry_val != 1) || READ_ONCE(*pwr_enable) > 1) {
		pr_warn("[qhen] Unexpected usb-hub chip flags (retry: %d, pwr: %u)\n",
			retry_val, READ_ONCE(*pwr_enable));
		return;
	}

	spin_lock_irqsave(&g_hub_ws_lock, flags);
	WRITE_ONCE(g_hub_detect_work, detect_work);
	WRITE_ONCE(g_hub_retry_work, retry_work);
	WRITE_ONCE(g_hub_retry_flag, retry_flag);
	WRITE_ONCE(g_hub_pwr_enable, pwr_enable);
	spin_unlock_irqrestore(&g_hub_ws_lock, flags);
}

/* Caller holds g_hub_attach_lock. */
static enum hub_attach_status attach_hub_pm_domain_locked(void)
{
	u64 pm_ops_addr = ks_lookup("extcon_hub_gpio:usb_hub_pm_ops");
	u64 host_addr = ks_lookup("extcon_hub_gpio:g_getUsbHostState");
	u64 device_addr = ks_lookup("extcon_hub_gpio:g_getUsbDeviceState");
	const struct dev_pm_ops *expected_ops;
	enum hub_attach_status status = HUB_ATTACH_FAIL;
	struct device *hub_dev;

	if (!pm_ops_addr)
		return HUB_ATTACH_RETRY;

	hub_dev = bus_find_device_by_name(&platform_bus_type, NULL,
					  HUB_PLATFORM_DEV_NAME);
	if (!hub_dev)
		return HUB_ATTACH_RETRY;

	expected_ops = (const struct dev_pm_ops *)pm_ops_addr;
	device_lock(hub_dev);
	if (g_hub_dev) {
		status = HUB_ATTACH_OK;
		goto out_put;
	}
	if (!hub_dev->driver) {
		status = HUB_ATTACH_RETRY;
		goto out_put;
	}
	if (hub_dev->driver->pm != expected_ops) {
		pr_warn("[qhen] Failed matching %s PM ops\n",
			HUB_PLATFORM_DEV_NAME);
		goto out_put;
	}
	if (hub_dev->pm_domain) {
		pr_warn("[qhen] Failed attaching %s PM domain (already set)\n",
			HUB_PLATFORM_DEV_NAME);
		goto out_put;
	}

	WRITE_ONCE(g_expected_hub_pm_ops, expected_ops);
	WRITE_ONCE(g_usb_host_state, (bool *)host_addr);
	WRITE_ONCE(g_usb_device_state, (bool *)device_addr);
	bind_hub_chip_locked(hub_dev);
	/*
	 * Assign directly instead of calling dev_pm_domain_set() to avoid its
	 * WARN on bound devices. Both usb_hub_pm_ops and g_hub_pm_domain have
	 * populated sleep callbacks, so power.no_pm_callbacks stays false.
	 */
	WRITE_ONCE(hub_dev->pm_domain, &g_hub_pm_domain);
	WRITE_ONCE(g_hub_dev, hub_dev);
	device_unlock(hub_dev);
	return HUB_ATTACH_OK;

out_put:
	device_unlock(hub_dev);
	put_device(hub_dev);
	return status;
}

/* Caller holds g_hub_attach_lock. */
static enum hub_attach_status register_hub_extcon_notifiers_locked(void)
{
	struct extcon_dev *extcon = READ_ONCE(g_hub_extcon);
	struct wakeup_source *wakeup_src;
	unsigned long flags;
	int initial_state;
	int rc;

	if (g_host_nb_registered && g_dev_nb_registered)
		return HUB_ATTACH_OK;
	if (g_hub_extcon_failed)
		return HUB_ATTACH_FAIL;

	if (!extcon)
		extcon = extcon_get_extcon_dev(HUB_PLATFORM_DEV_NAME);
	if (IS_ERR_OR_NULL(extcon)) {
		pr_warn("[qhen] Extcon %s unavailable on bound device\n",
			HUB_PLATFORM_DEV_NAME);
		g_hub_extcon_failed = true;
		return HUB_ATTACH_FAIL;
	}
	WRITE_ONCE(g_hub_extcon, extcon);

	if (!g_hub_ws) {
		wakeup_src = wakeup_source_register(NULL,
						    HUB_WAKEUP_SOURCE_NAME);
		if (!wakeup_src) {
			pr_warn("[qhen] Failed registering %s wakeup source\n",
				HUB_WAKEUP_SOURCE_NAME);
			WRITE_ONCE(g_hub_extcon, NULL);
			g_hub_extcon_failed = true;
			return HUB_ATTACH_FAIL;
		}
		spin_lock_irqsave(&g_hub_ws_lock, flags);
		g_hub_ws = wakeup_src;
		g_host_event_seen = false;
		g_dev_event_seen = false;
		g_host_active = false;
		g_dev_active = false;
		spin_unlock_irqrestore(&g_hub_ws_lock, flags);
	}

	if (!g_host_nb_registered) {
		rc = extcon_register_notifier(extcon, EXTCON_USB_HOST,
					      &g_hub_host_nb);
		if (rc != 0) {
			pr_warn("[qhen] Failed registering %s host notifier (%d)\n",
				HUB_PLATFORM_DEV_NAME, rc);
			WRITE_ONCE(g_hub_extcon, NULL);
			release_host_wakeup_source();
			g_hub_extcon_failed = true;
			return HUB_ATTACH_FAIL;
		}
		WRITE_ONCE(g_host_nb_registered, true);

		/*
		 * Snapshot live state after registration so no transition is
		 * missed. Skip if a callback already updated the wakeup source
		 * to avoid cancelling an active disconnect grace timer.
		 */
		spin_lock_irqsave(&g_hub_ws_lock, flags);
		initial_state = extcon_get_state(extcon, EXTCON_USB_HOST);
		if (!g_host_event_seen)
			record_host_state_locked(initial_state > 0, 0, false);
		spin_unlock_irqrestore(&g_hub_ws_lock, flags);
	}

	if (!g_dev_nb_registered) {
		rc = extcon_register_notifier(extcon, EXTCON_USB,
					      &g_hub_dev_nb);
		if (rc != 0) {
			pr_warn("[qhen] Failed registering %s device notifier (%d)\n",
				HUB_PLATFORM_DEV_NAME, rc);
			g_hub_extcon_failed = true;
			return HUB_ATTACH_FAIL;
		}
		WRITE_ONCE(g_dev_nb_registered, true);

		spin_lock_irqsave(&g_hub_ws_lock, flags);
		initial_state = extcon_get_state(extcon, EXTCON_USB);
		if (!g_dev_event_seen)
			g_dev_active = (initial_state > 0);
		spin_unlock_irqrestore(&g_hub_ws_lock, flags);
	}

	return HUB_ATTACH_OK;
}

/*
 * Attempts PM domain attachment before arming extcon notifiers so
 * g_hub_pwr_enable and g_hub_detect_work are in place first. Returns true if
 * attachment should be retried after the platform device binds. Caller holds
 * g_hub_attach_lock.
 */
static bool try_attach_hub_locked(void)
{
	enum hub_attach_status status;

	if (!READ_ONCE(g_hub_dev) && !READ_ONCE(g_hub_pm_failed)) {
		status = attach_hub_pm_domain_locked();
		if (status == HUB_ATTACH_RETRY)
			return true;
		if (status == HUB_ATTACH_FAIL)
			WRITE_ONCE(g_hub_pm_failed, true);
	}

	status = register_hub_extcon_notifiers_locked();
	return status == HUB_ATTACH_RETRY;
}

static int hub_bus_notify(struct notifier_block *notifier, unsigned long action,
			  void *data)
{
	struct device *dev = data;
	const char *name;

	if (action != BUS_NOTIFY_BOUND_DRIVER || !dev)
		return NOTIFY_DONE;
	name = dev_name(dev);
	if (!name || strcmp(name, HUB_PLATFORM_DEV_NAME) != 0)
		return NOTIFY_DONE;

	queue_work(system_wq, &g_attach_work);
	return NOTIFY_DONE;
}

static struct notifier_block g_hub_bus_nb = {
	.notifier_call = hub_bus_notify,
};

static void hub_attach_work_fn(struct work_struct *work)
{
	bool pending;

	mutex_lock(&g_hub_attach_lock);
	pending = try_attach_hub_locked();
	if (!pending && !READ_ONCE(g_attach_done_logged)) {
		WRITE_ONCE(g_attach_done_logged, true);
		pr_info("[qhen] Deferred USB attach finished "
			"(hub_pm_fix: %d, hub_wl: %d)\n",
			READ_ONCE(g_hub_dev) ? 1 : 0,
			READ_ONCE(g_host_nb_registered) ? 1 : 0);
	}
	mutex_unlock(&g_hub_attach_lock);
}

bool hub_init(void)
{
	bool need_retry;
	bool pm_ok;
	int rc;

	rc = register_pm_notifier(&g_hub_pm_nb);
	if (rc != 0)
		pr_warn("[qhen] Failed registering PM notifier (%d)\n", rc);

	/*
	 * Register the bus notifier (with no module mutex held) before the
	 * first probe so concurrent deferred-probe binds cannot be missed.
	 */
	rc = bus_register_notifier(&platform_bus_type, &g_hub_bus_nb);
	if (rc != 0)
		pr_warn("[qhen] Failed registering platform bus notifier (%d)\n",
			rc);

	mutex_lock(&g_hub_attach_lock);
	need_retry = try_attach_hub_locked();
	WRITE_ONCE(g_attach_done_logged, !need_retry);
	if (need_retry)
		pr_info("[qhen] Deferring USB hub attach until driver binds\n");
	pm_ok = (READ_ONCE(g_hub_dev) != NULL);
	mutex_unlock(&g_hub_attach_lock);

	return pm_ok;
}

bool hub_wakelock_active(void)
{
	return READ_ONCE(g_host_nb_registered);
}
