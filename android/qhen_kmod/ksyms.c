// SPDX-License-Identifier: GPL-2.0
/*
 * Resolves unexported kernel symbols needed to patch stock drivers without
 * rebuilding vmlinux or vendor modules. Linux 5.7+ no longer exports
 * kallsyms_lookup_name, so a disabled kprobe recovers its address cleanly
 * without installing a breakpoint.
 */
#include <linux/kernel.h>
#include <linux/kprobes.h>
#include <linux/uaccess.h>

#include "qhen.h"

typedef unsigned long (*kallsyms_fn)(const char *name);

static kallsyms_fn g_kallsyms_lookup;
static struct list_head *g_ps_devices_list;
static struct mutex *g_ps_devices_lock;
static struct bus_type *g_hid_bus_type;

u64 __nocfi ks_lookup(const char *name)
{
	return g_kallsyms_lookup ? (u64)g_kallsyms_lookup(name) : 0;
}

struct list_head *get_ps_devices_list(void)
{
	return g_ps_devices_list;
}

struct mutex *get_ps_devices_lock(void)
{
	return g_ps_devices_lock;
}

struct bus_type *get_hid_bus_type(void)
{
	return g_hid_bus_type;
}

static kallsyms_fn probe_kallsyms_lookup(void)
{
	struct kprobe kp = {
		.symbol_name = "kallsyms_lookup_name",
		.flags = KPROBE_FLAG_DISABLED,
	};
	u64 addr;
	int rc;

	rc = register_kprobe(&kp);
	addr = (u64)kp.addr;
	if (rc == 0)
		unregister_kprobe(&kp);

	return (kallsyms_fn)addr;
}

bool resolve_symbols(void)
{
	g_kallsyms_lookup = probe_kallsyms_lookup();
	if (!g_kallsyms_lookup)
		return false;

	g_ps_devices_list = (struct list_head *)ks_lookup("ps_devices_list");
	g_ps_devices_lock = (struct mutex *)ks_lookup("ps_devices_lock");
	g_hid_bus_type = (struct bus_type *)ks_lookup("hid_bus_type");

	return g_ps_devices_list && g_ps_devices_lock && g_hid_bus_type;
}

#if IS_ENABLED(CONFIG_CFI_CLANG) && LINUX_VERSION_CODE >= KERNEL_VERSION(6, 1, 0)
/*
 * Reads the kCFI type-ID hash emitted immediately before orig_fn and hook_fn
 * using a fault-safe copy, returning true only when both reads succeed and the
 * hashes match.
 */
bool kcfi_check(const void *orig_fn, const void *hook_fn,
		const char *label, u32 *hash_out)
{
	const u8 *orig_ptr = orig_fn;
	const u8 *hook_ptr = hook_fn;
	u32 orig_hash = 0;
	u32 hook_hash = 0;
	long orig_rc;
	long hook_rc;

	orig_rc = copy_from_kernel_nofault(&orig_hash,
					   orig_ptr - sizeof(orig_hash),
					   sizeof(orig_hash));
	hook_rc = copy_from_kernel_nofault(&hook_hash,
					   hook_ptr - sizeof(hook_hash),
					   sizeof(hook_hash));
	if (orig_rc == 0 && hook_rc == 0 && orig_hash == hook_hash) {
		if (hash_out)
			*hash_out = hook_hash;
		return true;
	}

	pr_warn("[qhen] %s kCFI mismatch (orig: 0x%08x, hook: 0x%08x)\n",
		label, orig_hash, hook_hash);
	return false;
}
#endif
