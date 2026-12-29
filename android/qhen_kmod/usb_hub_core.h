/* SPDX-License-Identifier: GPL-2.0 */
#ifndef USB_HUB_CORE_H_
#define USB_HUB_CORE_H_

#include <linux/device.h>
#include <linux/extcon.h>
#include <linux/spinlock.h>
#include <linux/types.h>
#include <linux/workqueue.h>

#define HUB_PLATFORM_DEV_NAME "soc:qcom,usb-hub-data"

// Covers the 150 ms sleeps in dwc3_msm_id_notifier and dwc3_msm_vbus_notifier
// during hub_all_power_switch(0) plus sm_work teardown.
#define HUB_HOST_OFF_GRACE_MS 1000U
// Covers dwc3_msm_vbus_notifier(1)'s 150 ms sleep and sm_work pickup until
// ssusb takes its own pm_stay_awake() hold in dwc3_msm_resume().
#define HUB_DEV_ON_GRACE_MS 1000U
// Covers USB_HUB_RESET_MS (20 ms), the 150 ms notifier sleeps, and
// USB_HUB_RESET_EXCUTE_MS (2500 ms) plus margin for pass 2 and dwc3 pickup.
#define HUB_RESET_GRACE_MS 3500U
// Exceeds dwc3_msm_id_notifier's 150 ms sleep so a spurious host-on notifier
// completes before cleanup emits EXTCON_USB_HOST=false, avoiding inversion.
#define HUB_STRAY_HOST_CLEANUP_MS 250U
// Retry delay when deferring extcon replay behind a running hub worker.
#define HUB_REPLAY_RETRY_MS 50U

enum hub_attach_status {
	HUB_ATTACH_OK,
	HUB_ATTACH_RETRY,
	HUB_ATTACH_FAIL,
};

struct qhen_hub_ops {
	const char *pm_ops_sym;
	const char *host_state_sym;
	const char *dev_state_sym;
	bool (*on_hub_pm_attached)(struct device *hub_dev);
	void (*post_hub_pm_attached)(void);
	void (*on_hub_notifiers_ready)(void);
	void (*on_stray_host_cleanup)(void);
	bool (*is_extcon_suppressed_locked)(void);
	bool (*extra_suspend_blocked_locked)(void);
	void (*on_suspend_window_end)(bool reset_retries,
				      bool always_arm_grace);
	void (*on_dev_attach_event)(void);
	bool (*should_defer_dev_detach)(bool was_dev_active, bool hub_powered,
					bool screen_on, bool is_suspending);
	bool (*suppress_host_reset_grace)(bool host_active, bool dev_active,
					  bool hub_powered, bool screen_on);
	bool (*is_watched_dev)(const char *name);
	bool (*extra_attach_locked)(bool hub_done);
	void (*pre_init)(void);
	void (*log_attach_done)(bool pm_ok, bool wl_ok);
};

bool hub_core_init(const struct qhen_hub_ops *ops);
bool hub_core_is_powered_on(void);
bool hub_core_is_detect_busy_locked(void);
bool hub_core_is_detect_busy(void);
bool hub_core_is_work_running_locked(void);
bool hub_core_is_work_running(void);
bool hub_core_is_suspending(void);

void hub_core_bind_chip_ptrs(struct delayed_work *detect_work,
			     struct delayed_work *retry_work,
			     const u8 *pwr_enable);
void hub_core_arm_grace_locked(unsigned int msec);
void hub_core_sync_wakeup_locked(bool host_active, unsigned int off_grace_ms,
				 bool hard_on);
void hub_core_set_extcon_suppressed_locked(bool suppressed,
					   bool clear_deferred);
void hub_core_cancel_stray_cleanup_sync(void);
void hub_core_cancel_replay_sync(void);
void hub_core_record_host_state_locked(bool host_active,
				       unsigned int off_grace_ms, bool hard_on);
void hub_core_record_dev_state_locked(bool dev_active);
void hub_core_note_deferred_sync_locked(bool defer_host, bool defer_dev);
void hub_core_kick_replay(void);
void hub_core_queue_attach(void);

struct extcon_dev *hub_core_get_extcon(void);
spinlock_t *hub_core_ws_lock(void);
bool hub_core_host_active_locked(void);
bool hub_core_dev_active_locked(void);
bool hub_core_notifiers_registered(void);

#endif /* USB_HUB_CORE_H_ */
