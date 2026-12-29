# Builds per-platform QHenFrameworksOverlay APKs sharing res/values/config.xml
# with each device's res-<platform>/xml/power_profile.xml.

PLATFORMS := $(sort $(patsubst res-%,%,$(wildcard res-*)))

ifneq ($(strip $(PLATFORM)),)
ifeq ($(filter $(PLATFORM),$(PLATFORMS)),)
$(error Unknown qhen_fw_overlay PLATFORM '$(PLATFORM)'; expected one of: $(PLATFORMS))
endif
TARGET := QHenFrameworksOverlay_$(PLATFORM).apk
RES_DIRS := res res-$(PLATFORM)
BUILD_DIR := .apk_build/$(PLATFORM)
include ../../../mk/android_apk.mk
else
.PHONY: all $(PLATFORMS) clean

all: $(PLATFORMS)

$(PLATFORMS):
	$(MAKE) PLATFORM=$@ all

clean:
	@rm -rf $(foreach platform,$(PLATFORMS),QHenFrameworksOverlay_$(platform).apk QHenFrameworksOverlay_$(platform).apk.idsig) \
		QHenFrameworksOverlay.apk QHenFrameworksOverlay.apk.idsig .apk_build
endif
