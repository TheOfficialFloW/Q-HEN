QHEN_ROOT := $(abspath ../..)
PLATFORMS := $(sort $(patsubst platform/%/sources.mk,%,$(wildcard platform/*/sources.mk)))

COMMON_SRCS := main.c ksyms.c dualsense.c thermal.c usb_hub_core.c
COMMON_HDRS := qhen.h dualsense.h usb_hub_core.h

upper = $(shell printf '%s' '$(1)' | tr '[:lower:]' '[:upper:]')
kheaders_var = KHEADERS_$(call upper,$(1))
has_platform = $(or $(strip $($(call kheaders_var,$(1)))),$(wildcard $(QHEN_ROOT)/mk/kbuild/$(1)/kheaders.tar.xz),$(wildcard $(QHEN_ROOT)/.kbuild/$(1)/headers/include/generated/autoconf.h))

ifneq ($(strip $(PLATFORM)),)
ifeq ($(filter $(PLATFORM),$(PLATFORMS)),)
$(error Unknown PLATFORM '$(PLATFORM)'; expected one of: $(PLATFORMS))
endif
PLATFORM_SRCS :=
PLATFORM_HDRS :=
include platform/$(PLATFORM)/sources.mk
SRCS := $(COMMON_SRCS) $(PLATFORM_SRCS)
HDRS := $(COMMON_HDRS) $(PLATFORM_HDRS)
KMOD_LOCAL_INCLUDES := -I. -Iplatform/$(PLATFORM)
include $(QHEN_ROOT)/mk/kmod.mk
else
ENABLED_PLATFORMS := $(foreach platform,$(PLATFORMS),$(if $(call has_platform,$(platform)),$(platform)))
SKIPPED_PLATFORMS := $(filter-out $(ENABLED_PLATFORMS),$(PLATFORMS))

.PHONY: all $(PLATFORMS) clean clean-kbuild

all: $(ENABLED_PLATFORMS)
	@for platform in $(SKIPPED_PLATFORMS); do \
		upper_platform=$$(printf '%s' "$$platform" | tr '[:lower:]' '[:upper:]'); \
		echo "Note: skipping $$platform (set KHEADERS_$$upper_platform to build)"; \
	done

$(PLATFORMS):
	$(MAKE) PLATFORM=$@ KHEADERS="$($(call kheaders_var,$@))" all

clean:
	@rm -rf build .mod_build qhen.ko

clean-kbuild: clean
	@rm -rf "$(QHEN_ROOT)/.kbuild"
endif
