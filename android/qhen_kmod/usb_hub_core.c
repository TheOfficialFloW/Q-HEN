// SPDX-License-Identifier: GPL-2.0
/*
 * Shared USB hub power management, suspend deferral, wakeup source
 * management, extcon replay, and bus notifier logic.
 */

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
#include <linux/string.h>
#include <linux/suspend.h>
#include <linux/types.h>
#include <linux/workqueue.h>

#include "dualsense.h"
#include "qhen.h"
#include "usb_hub_core.h"

#define HUB_WAKEUP_SOURCE_NAME "qhen_usb_hub"

static DEFINE_MUTEX(g_hub_attach_lock);
static const struct qhen_hub_ops *g_hub_ops;
static struct device *g_hub_dev;
static bool g_hub_pm_failed;
static bool g_hub_extcon_failed;
static bool g_attach_done_logged;

static const struct dev_pm_ops *g_expected_hub_pm_ops;
static bool *g_usb_host_state;
static bool *g_usb_device_state;
static const u8 *g_hub_pwr_enable;
static struct delayed_work *g_hub_detect_work;
static struct delayed_work *g_hub_retry_work;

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

// Caller holds g_hub_ws_lock.
static bool is_extcon_suppressed_locked(void)
{
	return g_hub_ops && g_hub_ops->is_extcon_suppressed_locked &&
	       g_hub_ops->is_extcon_suppressed_locked();
}

static bool is_extcon_suppressed(void)
{
	unsigned long flags;
	bool suppressed;

	if (!g_hub_ops || !g_hub_ops->is_extcon_suppressed_locked)
		return false;
	spin_lock_irqsave(&g_hub_ws_lock, flags);
	suppressed = g_hub_ops->is_extcon_suppressed_locked();
	spin_unlock_irqrestore(&g_hub_ws_lock, flags);
	return suppressed;
}

bool hub_core_is_powered_on(void)
{
	const u8 *pwr_enable = READ_ONCE(g_hub_pwr_enable);

	return pwr_enable && READ_ONCE(*pwr_enable) != 0;
}

bool hub_core_is_detect_busy_locked(void)
{
	struct delayed_work *detect_work = g_hub_detect_work;

	if (!detect_work)
		return false;
	return work_busy(&detect_work->work) != 0 ||
	       delayed_work_pending(detect_work);
}

bool hub_core_is_detect_busy(void)
{
	unsigned long flags;
	bool busy;

	spin_lock_irqsave(&g_hub_ws_lock, flags);
	busy = hub_core_is_detect_busy_locked();
	spin_unlock_irqrestore(&g_hub_ws_lock, flags);
	return busy;
}

bool hub_core_is_work_running_locked(void)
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

bool hub_core_is_work_running(void)
{
	unsigned long flags;
	bool running;

	spin_lock_irqsave(&g_hub_ws_lock, flags);
	running = hub_core_is_work_running_locked();
	spin_unlock_irqrestore(&g_hub_ws_lock, flags);
	return running;
}

static bool is_hub_work_busy_locked(void)
{
	return hub_core_is_detect_busy_locked() ||
	       hub_core_is_work_running_locked();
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

bool hub_core_is_suspending(void)
{
	unsigned long flags;
	bool suspending;

	spin_lock_irqsave(&g_hub_ws_lock, flags);
	suspending = g_suspending;
	spin_unlock_irqrestore(&g_hub_ws_lock, flags);
	return suspending;
}

void hub_core_bind_chip_ptrs(struct delayed_work *detect_work,
			     struct delayed_work *retry_work,
			     const u8 *pwr_enable)
{
	unsigned long flags;

	spin_lock_irqsave(&g_hub_ws_lock, flags);
	WRITE_ONCE(g_hub_detect_work, detect_work);
	WRITE_ONCE(g_hub_retry_work, retry_work);
	WRITE_ONCE(g_hub_pwr_enable, pwr_enable);
	spin_unlock_irqrestore(&g_hub_ws_lock, flags);
}

static bool is_suspend_blocked_locked(void)
{
	if (is_hub_work_busy_locked() || g_deferred_host_sync ||
	    g_deferred_dev_sync)
		return true;
	if (g_hub_ops && g_hub_ops->extra_suspend_blocked_locked &&
	    g_hub_ops->extra_suspend_blocked_locked())
		return true;
	return false;
}

void hub_core_arm_grace_locked(unsigned int msec)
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
		hub_core_arm_grace_locked(HUB_RESET_GRACE_MS);
	spin_unlock_irqrestore(&g_hub_ws_lock, flags);

	if (busy) {
		pr_info_ratelimited(
			"[qhen] Deferring suspend while USB hub transition is active\n");
		return -EBUSY;
	}
	return 0;
}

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

static void end_suspend_window(bool reset_retries, bool always_arm_grace)
{
	unsigned long flags;
	bool need_extcon_replay;

	spin_lock_irqsave(&g_hub_ws_lock, flags);
	g_suspending = false;
	need_extcon_replay = g_deferred_host_sync || g_deferred_dev_sync;
	if (always_arm_grace || need_extcon_replay)
		hub_core_arm_grace_locked(HUB_RESET_GRACE_MS);
	spin_unlock_irqrestore(&g_hub_ws_lock, flags);

	if (need_extcon_replay)
		mod_delayed_work(system_freezable_wq, &g_replay_work, 0);
	if (g_hub_ops && g_hub_ops->on_suspend_window_end)
		g_hub_ops->on_suspend_window_end(reset_retries,
						 always_arm_grace);
}

static int hub_pm_notify(struct notifier_block *notifier, unsigned long event,
			 void *data)
{
	unsigned long flags;

	switch (event) {
	case PM_SUSPEND_PREPARE:
	case PM_HIBERNATION_PREPARE:
		spin_lock_irqsave(&g_hub_ws_lock, flags);
		if (is_suspend_blocked_locked()) {
			hub_core_arm_grace_locked(HUB_RESET_GRACE_MS);
			spin_unlock_irqrestore(&g_hub_ws_lock, flags);
			return notifier_from_errno(-EBUSY);
		}
		g_suspending = true;
		spin_unlock_irqrestore(&g_hub_ws_lock, flags);

		if (!is_hub_work_busy())
			return NOTIFY_OK;

		end_suspend_window(false, true);
		return notifier_from_errno(-EBUSY);

	case PM_POST_SUSPEND:
	case PM_POST_HIBERNATION:
		end_suspend_window(true, false);
		return NOTIFY_OK;

	default:
		return NOTIFY_DONE;
	}
}

static struct notifier_block g_hub_pm_nb = {
	.notifier_call = hub_pm_notify,
};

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

static void hub_stray_host_cleanup(struct work_struct *work)
{
	struct extcon_dev *extcon = READ_ONCE(g_hub_extcon);
	const u8 *pwr_enable = READ_ONCE(g_hub_pwr_enable);

	if (!extcon || !pwr_enable)
		return;
	if (is_extcon_suppressed())
		return;
	if (READ_ONCE(*pwr_enable) != 0)
		return;
	if (extcon_get_state(extcon, EXTCON_USB_HOST) <= 0)
		return;
	if (extcon_get_state(extcon, EXTCON_USB) > 0)
		return;
	if (hub_core_is_work_running()) {
		if (!is_extcon_suppressed()) {
			queue_delayed_work(
				system_freezable_wq, &g_host_cleanup_work,
				msecs_to_jiffies(HUB_STRAY_HOST_CLEANUP_MS));
		}
		return;
	}
	if (READ_ONCE(*pwr_enable) != 0 || is_extcon_suppressed())
		return;

	if (g_hub_ops && g_hub_ops->on_stray_host_cleanup)
		g_hub_ops->on_stray_host_cleanup();

	pr_info("[qhen] Dropping stray USB host mode while hub powered off\n");
	if (g_usb_host_state)
		WRITE_ONCE(*g_usb_host_state, false);
	extcon_set_state_sync(extcon, EXTCON_USB_HOST, false);
}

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
	if (is_extcon_suppressed_locked()) {
		g_deferred_host_sync = false;
		g_deferred_dev_sync = false;
		spin_unlock_irqrestore(&g_hub_ws_lock, flags);
		return;
	}
	if (g_suspending || (!g_deferred_host_sync && !g_deferred_dev_sync)) {
		spin_unlock_irqrestore(&g_hub_ws_lock, flags);
		return;
	}
	if (hub_core_is_work_running_locked()) {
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
	allow_host = !READ_ONCE(g_hub_pwr_enable) || hub_core_is_powered_on();

	if (replay_host && !host_on && (!dev_on || replay_dev))
		extcon_set_state_sync(extcon, EXTCON_USB_HOST, false);
	if (replay_dev && !dev_on && (!host_on || replay_host))
		extcon_set_state_sync(extcon, EXTCON_USB, false);
	if (replay_host && host_on && allow_host)
		extcon_set_state_sync(extcon, EXTCON_USB_HOST, true);
	if (replay_dev && dev_on)
		extcon_set_state_sync(extcon, EXTCON_USB, true);
}

void hub_core_record_host_state_locked(bool host_active,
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

void hub_core_record_dev_state_locked(bool dev_active)
{
	g_dev_active = dev_active;
}

void hub_core_note_deferred_sync_locked(bool defer_host, bool defer_dev)
{
	if (defer_host)
		g_deferred_host_sync = true;
	if (defer_dev)
		g_deferred_dev_sync = true;
}

void hub_core_kick_replay(void)
{
	mod_delayed_work(system_freezable_wq, &g_replay_work, 0);
}

void hub_core_sync_wakeup_locked(bool host_active, unsigned int off_grace_ms,
				 bool hard_on)
{
	sync_host_wakeup_locked(host_active, off_grace_ms, hard_on);
}

void hub_core_set_extcon_suppressed_locked(bool suppressed,
					   bool clear_deferred)
{
	if (clear_deferred) {
		g_deferred_host_sync = false;
		g_deferred_dev_sync = false;
		g_host_active = false;
		g_dev_active = false;
	}
	if (suppressed)
		cancel_delayed_work(&g_host_cleanup_work);
}

void hub_core_cancel_stray_cleanup_sync(void)
{
	cancel_delayed_work_sync(&g_host_cleanup_work);
}

void hub_core_cancel_replay_sync(void)
{
	cancel_delayed_work_sync(&g_replay_work);
}

struct extcon_dev *hub_core_get_extcon(void)
{
	return READ_ONCE(g_hub_extcon);
}

spinlock_t *hub_core_ws_lock(void)
{
	return &g_hub_ws_lock;
}

bool hub_core_host_active_locked(void)
{
	return g_host_active;
}

bool hub_core_dev_active_locked(void)
{
	return g_dev_active;
}

bool hub_core_notifiers_registered(void)
{
	return READ_ONCE(g_host_nb_registered) &&
	       READ_ONCE(g_dev_nb_registered);
}

void hub_core_queue_attach(void)
{
	queue_work(system_wq, &g_attach_work);
}

static int hub_host_extcon_notify(struct notifier_block *notifier,
				  unsigned long event, void *data)
{
	bool hub_powered = hub_core_is_powered_on();
	bool screen_on = dualsense_screen_on();
	unsigned int grace_ms;
	unsigned long flags;
	bool defer = false;

	if (is_extcon_suppressed())
		return NOTIFY_STOP;

	spin_lock_irqsave(&g_hub_ws_lock, flags);
	if (is_extcon_suppressed_locked()) {
		spin_unlock_irqrestore(&g_hub_ws_lock, flags);
		return NOTIFY_STOP;
	}
	if (hub_core_is_detect_busy_locked() &&
	    !(event == 0 && !g_host_active && g_hub_ops &&
	      g_hub_ops->suppress_host_reset_grace &&
	      g_hub_ops->suppress_host_reset_grace(g_host_active, g_dev_active,
						   hub_powered, screen_on))) {
		grace_ms = HUB_RESET_GRACE_MS;
	} else {
		grace_ms = HUB_HOST_OFF_GRACE_MS;
	}
	g_host_event_seen = true;
	hub_core_record_host_state_locked(event != 0, grace_ms, true);
	if (g_suspending) {
		g_deferred_host_sync = true;
		hub_core_arm_grace_locked(HUB_RESET_GRACE_MS);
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

static int hub_dev_extcon_notify(struct notifier_block *notifier,
				 unsigned long event, void *data)
{
	bool hub_powered = hub_core_is_powered_on();
	bool screen_on = dualsense_screen_on();
	unsigned long flags;
	unsigned int grace_ms;
	bool has_detect_work;
	bool detect_busy;
	bool was_dev_active;
	bool defer = false;

	if (is_extcon_suppressed())
		return NOTIFY_STOP;

	spin_lock_irqsave(&g_hub_ws_lock, flags);
	if (is_extcon_suppressed_locked()) {
		spin_unlock_irqrestore(&g_hub_ws_lock, flags);
		return NOTIFY_STOP;
	}
	has_detect_work = (g_hub_detect_work != NULL);
	detect_busy = hub_core_is_detect_busy_locked();
	was_dev_active = g_dev_active;
	g_dev_event_seen = true;
	g_dev_active = (event != 0);

	if (event != 0) {
		cancel_delayed_work(&g_host_cleanup_work);
		if (g_hub_ops && g_hub_ops->on_dev_attach_event)
			g_hub_ops->on_dev_attach_event();
		grace_ms = HUB_DEV_ON_GRACE_MS;
	} else if (g_hub_ops && g_hub_ops->should_defer_dev_detach &&
		   g_hub_ops->should_defer_dev_detach(
			   was_dev_active, hub_powered, screen_on,
			   g_suspending)) {
		grace_ms = HUB_HOST_OFF_GRACE_MS;
	} else if (detect_busy || was_dev_active || !has_detect_work) {
		grace_ms = HUB_RESET_GRACE_MS;
	} else {
		grace_ms = HUB_HOST_OFF_GRACE_MS;
	}
	hub_core_arm_grace_locked(grace_ms);

	if (g_suspending) {
		g_deferred_dev_sync = true;
		hub_core_arm_grace_locked(HUB_RESET_GRACE_MS);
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

static struct notifier_block g_hub_host_nb = {
	.notifier_call = hub_host_extcon_notify,
	.priority = 1,
};

static struct notifier_block g_hub_dev_nb = {
	.notifier_call = hub_dev_extcon_notify,
	.priority = 1,
};

// Caller holds g_hub_attach_lock.
static enum hub_attach_status attach_hub_pm_domain_locked(bool *need_post_hook)
{
	u64 pm_ops_addr = ks_lookup(g_hub_ops->pm_ops_sym);
	u64 host_addr = ks_lookup(g_hub_ops->host_state_sym);
	u64 device_addr = ks_lookup(g_hub_ops->dev_state_sym);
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
	if (g_hub_ops->on_hub_pm_attached)
		*need_post_hook = g_hub_ops->on_hub_pm_attached(hub_dev);
	WRITE_ONCE(hub_dev->pm_domain, &g_hub_pm_domain);
	WRITE_ONCE(g_hub_dev, hub_dev);
	device_unlock(hub_dev);
	return HUB_ATTACH_OK;

out_put:
	device_unlock(hub_dev);
	put_device(hub_dev);
	return status;
}

// Caller holds g_hub_attach_lock.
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

		spin_lock_irqsave(&g_hub_ws_lock, flags);
		initial_state = extcon_get_state(extcon, EXTCON_USB_HOST);
		if (!g_host_event_seen)
			hub_core_record_host_state_locked(initial_state > 0, 0,
							  false);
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

	if (g_hub_ops && g_hub_ops->on_hub_notifiers_ready)
		g_hub_ops->on_hub_notifiers_ready();

	return HUB_ATTACH_OK;
}

// Caller holds g_hub_attach_lock.
static bool try_attach_all_locked(void)
{
	enum hub_attach_status hub_status;
	bool need_post_hook = false;
	bool extra_retry = false;

	if (!READ_ONCE(g_hub_dev) && !READ_ONCE(g_hub_pm_failed)) {
		hub_status = attach_hub_pm_domain_locked(&need_post_hook);
		if (hub_status == HUB_ATTACH_RETRY) {
			if (g_hub_ops && g_hub_ops->extra_attach_locked)
				g_hub_ops->extra_attach_locked(false);
			return true;
		}
		if (hub_status == HUB_ATTACH_FAIL)
			WRITE_ONCE(g_hub_pm_failed, true);
		else if (need_post_hook && g_hub_ops->post_hub_pm_attached)
			g_hub_ops->post_hub_pm_attached();
	}

	hub_status = register_hub_extcon_notifiers_locked();
	if (g_hub_ops && g_hub_ops->extra_attach_locked)
		extra_retry = g_hub_ops->extra_attach_locked(true);
	return hub_status == HUB_ATTACH_RETRY || extra_retry;
}

static int hub_bus_notify(struct notifier_block *notifier, unsigned long action,
			  void *data)
{
	struct device *dev = data;
	const char *name;
	bool watched;

	if (action != BUS_NOTIFY_BOUND_DRIVER || !dev)
		return NOTIFY_DONE;
	name = dev_name(dev);
	if (!name)
		return NOTIFY_DONE;

	if (g_hub_ops && g_hub_ops->is_watched_dev)
		watched = g_hub_ops->is_watched_dev(name);
	else
		watched = strcmp(name, HUB_PLATFORM_DEV_NAME) == 0;
	if (!watched)
		return NOTIFY_DONE;

	hub_core_queue_attach();
	return NOTIFY_DONE;
}

static struct notifier_block g_hub_bus_nb = {
	.notifier_call = hub_bus_notify,
};

static void hub_attach_work_fn(struct work_struct *work)
{
	bool pending;
	bool pm_ok;
	bool wl_ok;

	mutex_lock(&g_hub_attach_lock);
	pending = try_attach_all_locked();
	if (!pending && !READ_ONCE(g_attach_done_logged)) {
		WRITE_ONCE(g_attach_done_logged, true);
		pm_ok = (READ_ONCE(g_hub_dev) != NULL);
		wl_ok = READ_ONCE(g_host_nb_registered);
		if (g_hub_ops && g_hub_ops->log_attach_done)
			g_hub_ops->log_attach_done(pm_ok, wl_ok);
		else
			pr_info("[qhen] Deferred USB attach finished "
				"(hub_pm_fix: %d, hub_wl: %d)\n",
				pm_ok ? 1 : 0, wl_ok ? 1 : 0);
	}
	mutex_unlock(&g_hub_attach_lock);
}

bool hub_core_init(const struct qhen_hub_ops *ops)
{
	bool need_retry;
	bool pm_ok;
	int rc;

	g_hub_ops = ops;
	if (ops && ops->pre_init)
		ops->pre_init();

	rc = register_pm_notifier(&g_hub_pm_nb);
	if (rc != 0)
		pr_warn("[qhen] Failed registering PM notifier (%d)\n", rc);

	rc = bus_register_notifier(&platform_bus_type, &g_hub_bus_nb);
	if (rc != 0)
		pr_warn("[qhen] Failed registering platform bus notifier (%d)\n",
			rc);

	mutex_lock(&g_hub_attach_lock);
	need_retry = try_attach_all_locked();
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
