.DEFAULT_GOAL := all
QHEN_ROOT := $(abspath ../..)
include $(QHEN_ROOT)/mk/toolchain.mk

TARGET := qhen_ota_build
HOST_OUT := $(QHEN_ROOT)/target/release/$(TARGET)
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
	@cmp -s "$(HOST_OUT)" "$(TARGET)" || cp "$(HOST_OUT)" "$(TARGET)"

build-host: apks $(EXTRA_HOST_DEPS)
	RUSTFLAGS="$(HOST_RUSTFLAGS)" "$(CARGO)" build $(CARGO_FLAGS) --release -p "$(TARGET)"

test: $(EXTRA_TEST_DEPS)
	"$(CARGO)" test $(CARGO_FLAGS) -p "$(TARGET)"

clean:
	@for dir in $(APK_DIRS); do \
		$(MAKE) -C "$$dir" clean || exit $$?; \
	done
	"$(CARGO)" clean -p "$(TARGET)"
	@rm -f "$(TARGET)"
