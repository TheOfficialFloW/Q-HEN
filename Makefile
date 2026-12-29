# Build orchestration for Q-HEN.

.DEFAULT_GOAL := all

# Preserve the caller's ANDROID_NDK_HOME before mk/toolchain.mk resolves and
# exports the repo-default API 33 NDK (r26d), so standalone Turnip builds keep
# preferring their pinned NDK release.
CALLER_ANDROID_NDK_HOME := $(strip $(ANDROID_NDK_HOME))

QHEN_ROOT := $(abspath $(dir $(lastword $(MAKEFILE_LIST))))
include mk/toolchain.mk

# Propagate --offline to nested builds spawned by crates/qhen_init_bin/build.rs
# and android/qhen_unlock/build.rs.
ifneq (,$(filter --offline,$(CARGO_FLAGS)))
export CARGO_NET_OFFLINE := true
endif

# Discover on-device Android Rust binaries (excluding the static musl PID 1 shims).
ANDROID_RUST_CRATES := $(sort $(filter-out qhen_init qhen_unlock_init,\
	$(patsubst android/%/Cargo.toml,%,$(wildcard android/qhen_*/Cargo.toml))))
KMOD_PLATFORMS := $(sort $(patsubst mk/kbuild/%/profile.mk,%,$(wildcard mk/kbuild/*/profile.mk)))
INIT_SRC := target/nested-init/aarch64-unknown-linux-musl/init/qhen_init
INIT_DST := android/qhen_init/qhen_init
UNLOCK_INIT_SRC := target/nested-unlock-init/aarch64-unknown-linux-musl/init/qhen_unlock_init
UNLOCK_INIT_DST := android/qhen_unlock_init/qhen_unlock_init

APK_DIRS := \
	android/apps/qhen_app \
	android/apps/qhen_fw_overlay \
	android/apps/qhen_settings_provider_overlay \
	android/apps/qhen_sysui_overlay \
	android/apps/qhen_wifi_overlay

EXTRA_HOST_DEPS :=
EXTRA_TEST_DEPS :=
EXTRA_CLEAN_DIRS :=
EXTRA_EXPORT_FILES :=
EXTRA_APT_PACKAGES :=

# Optional per-platform build hooks (extra targets, deps, exports, and clean dirs).
-include $(sort $(wildcard mk/platform/*.mk))

FW_OVERLAY_APKS := $(sort $(patsubst android/apps/qhen_fw_overlay/res-%,\
	android/apps/qhen_fw_overlay/QHenFrameworksOverlay_%.apk,\
	$(wildcard android/apps/qhen_fw_overlay/res-*)))

EXPORT_DIR ?=
EXPORT_FILES := \
	$(foreach bin,$(ANDROID_RUST_CRATES),android/$(bin)/$(bin)) \
	$(INIT_DST) \
	$(UNLOCK_INIT_DST) \
	android/apps/qhen_app/QHen.apk \
	$(FW_OVERLAY_APKS) \
	android/apps/qhen_settings_provider_overlay/QHenSettingsProviderOverlay.apk \
	android/apps/qhen_sysui_overlay/QHenSystemUIOverlay.apk \
	android/apps/qhen_wifi_overlay/QHenWifiOverlay.apk \
	$(foreach platform,$(KMOD_PLATFORMS),android/qhen_kmod/build/$(platform)/qhen.ko) \
	host/qhen_ota_build/qhen_ota_build \
	host/qhen_serve/qhen_serve \
	host/qhen_validate/qhen_validate \
	$(EXTRA_EXPORT_FILES)

.PHONY: all rust apks kmod $(addprefix kmod-,$(KMOD_PLATFORMS)) host test export print-apt-packages clean clean-kbuild

all: rust host

apks:
	@for dir in $(APK_DIRS); do \
		$(MAKE) -C "$$dir" all || exit $$?; \
	done

kmod:
	$(MAKE) -C android/qhen_kmod all

$(addprefix kmod-,$(KMOD_PLATFORMS)): kmod-%:
	$(MAKE) -C android/qhen_kmod $*

rust:
	"$(CARGO)" build $(CARGO_FLAGS) --release --target "$(ANDROID_TARGET)" \
		-p qhen_init_bin $(addprefix -p ,$(ANDROID_RUST_CRATES))
	@for bin in $(ANDROID_RUST_CRATES); do \
		src="target/$(ANDROID_TARGET)/release/$$bin"; \
		dst="android/$$bin/$$bin"; \
		if ! cmp -s "$$src" "$$dst"; then \
			cp "$$src" "$$dst.tmp.$$$$" && mv -f "$$dst.tmp.$$$$" "$$dst"; \
		fi; \
	done
	@if [ -f "$(INIT_SRC)" ] && ! cmp -s "$(INIT_SRC)" "$(INIT_DST)"; then \
		cp "$(INIT_SRC)" "$(INIT_DST).tmp.$$$$" && mv -f "$(INIT_DST).tmp.$$$$" "$(INIT_DST)"; \
	fi
	@if [ -f "$(UNLOCK_INIT_SRC)" ] && ! cmp -s "$(UNLOCK_INIT_SRC)" "$(UNLOCK_INIT_DST)"; then \
		cp "$(UNLOCK_INIT_SRC)" "$(UNLOCK_INIT_DST).tmp.$$$$" && mv -f "$(UNLOCK_INIT_DST).tmp.$$$$" "$(UNLOCK_INIT_DST)"; \
	fi

host: rust $(EXTRA_HOST_DEPS) apks kmod
	$(MAKE) -C host/qhen_ota_build all
	$(MAKE) -C host/qhen_serve all
	$(MAKE) -C host/qhen_validate all
	@if [ -f "$(INIT_SRC)" ] && ! cmp -s "$(INIT_SRC)" "$(INIT_DST)"; then \
		cp "$(INIT_SRC)" "$(INIT_DST).tmp.$$$$" && mv -f "$(INIT_DST).tmp.$$$$" "$(INIT_DST)"; \
	fi

# Run integration tests only (all tests live under tests/, zero doc-tests).
# Use /dev/shm when unset and at least 256 MiB is free so fsync/O_SYNC stay in RAM
# without overflowing small container /dev/shm mounts (such as Docker's 64 MiB default).
test: $(EXTRA_TEST_DEPS)
	@tmpdir="$${TMPDIR:-}"; \
	if [ -z "$$tmpdir" ] && [ -d /dev/shm ] && [ -w /dev/shm ]; then \
		avail_kb="$$(df -Pk /dev/shm 2>/dev/null | awk 'NR==2 {print $$4}')"; \
		if [ -n "$$avail_kb" ] && [ "$$avail_kb" -ge 262144 ]; then \
			tmpdir=/dev/shm; \
		fi; \
	fi; \
	if [ -n "$$tmpdir" ]; then \
		TMPDIR="$$tmpdir" "$(CARGO)" test $(CARGO_FLAGS) --workspace --test '*'; \
	else \
		"$(CARGO)" test $(CARGO_FLAGS) --workspace --test '*'; \
	fi
	$(MAKE) -C android/apps/qhen_app test

# Stage all built artifacts into EXPORT_DIR, preserving repo-relative paths.
export:
	@test -n "$(strip $(EXPORT_DIR))" || { echo "ERROR: EXPORT_DIR is not set" >&2; exit 1; }
	@rm -rf "$(EXPORT_DIR)" && mkdir -p "$(EXPORT_DIR)"
	@set -e; for file in $(EXPORT_FILES); do \
		test -f "$$file" || { echo "ERROR: missing build artifact: $$file" >&2; exit 1; }; \
		mkdir -p "$(EXPORT_DIR)/$$(dirname "$$file")"; \
		cp -p "$$file" "$(EXPORT_DIR)/$$file"; \
	done

# Print optional platform-requested Debian packages for container builds.
print-apt-packages:
	@printf '%s\n' "$(strip $(EXTRA_APT_PACKAGES))"

clean:
	"$(CARGO)" clean
	@rm -f $(foreach bin,$(ANDROID_RUST_CRATES),android/$(bin)/$(bin)) \
		"$(INIT_DST)" "$(UNLOCK_INIT_DST)" $(EXTRA_EXPORT_FILES)
	@for dir in $(EXTRA_CLEAN_DIRS); do \
		$(MAKE) -C "$$dir" clean || exit $$?; \
	done
	$(MAKE) -C android/qhen_kmod clean
	$(MAKE) -C host/qhen_ota_build clean
	$(MAKE) -C host/qhen_serve clean
	$(MAKE) -C host/qhen_validate clean

clean-kbuild: clean
	@rm -rf .kbuild
