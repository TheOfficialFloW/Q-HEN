.DEFAULT_GOAL := all
QHEN_ROOT := $(abspath ../..)
include $(QHEN_ROOT)/mk/toolchain.mk

TARGET := qhen_ota_build
HOST_OUT := $(QHEN_ROOT)/target/release/$(TARGET)
STAGE_DIR := $(QHEN_ROOT)/build/host
STAGE_OUT := $(STAGE_DIR)/$(TARGET)
HOST_RUSTFLAGS ?= -C target-cpu=native
APK_DIRS := \
	$(QHEN_ROOT)/android/apps/qhen_app \
	$(QHEN_ROOT)/android/apps/qhen_fw_overlay \
	$(QHEN_ROOT)/android/apps/qhen_settings_provider_overlay \
	$(QHEN_ROOT)/android/apps/qhen_sysui_overlay \
	$(QHEN_ROOT)/android/apps/qhen_wifi_overlay

EXTRA_HOST_DEPS :=
EXTRA_TEST_DEPS :=
EXTRA_CLEAN_DIRS :=
-include $(sort $(wildcard $(QHEN_ROOT)/mk/platform/*.mk))

ifneq ($(filter --offline,$(CARGO_FLAGS)),)
export CARGO_NET_OFFLINE := true
endif

.PHONY: all host apks overlays build-host test clean

all: host

host: $(TARGET)

apks:
	@for dir in $(APK_DIRS); do \
		$(MAKE) -C "$$dir" all || exit $$?; \
	done

overlays: apks

$(TARGET): build-host
	@mkdir -p "$(STAGE_DIR)"
	@cmp -s "$(HOST_OUT)" "$(STAGE_OUT)" || { cp "$(HOST_OUT)" "$(STAGE_OUT).tmp" && mv -f "$(STAGE_OUT).tmp" "$(STAGE_OUT)"; }

build-host: apks $(EXTRA_HOST_DEPS)
	RUSTFLAGS="$(HOST_RUSTFLAGS)" "$(CARGO)" build $(CARGO_FLAGS) --release -p "$(TARGET)"

test: $(EXTRA_TEST_DEPS)
	"$(CARGO)" test $(CARGO_FLAGS) -p "$(TARGET)"

clean:
	@for dir in $(APK_DIRS); do \
		$(MAKE) -C "$$dir" clean || exit $$?; \
	done
	"$(CARGO)" clean -p "$(TARGET)"
	@rm -f "$(STAGE_OUT)"
