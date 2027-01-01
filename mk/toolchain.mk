# Toolchain, SDK/NDK, Cargo, and APK signing configuration for Q-HEN.

QHEN_ROOT ?= $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
include $(QHEN_ROOT)/mk/version.mk
export QHEN_VERSION

# Shared cache root matching qhen_ota_build ($XDG_CACHE_HOME/qhen or ~/.cache/qhen).
CACHE_ROOT := $(or $(strip $(XDG_CACHE_HOME)),$(if $(strip $(HOME)),$(strip $(HOME))/.cache))
CACHE_DIR ?= $(if $(CACHE_ROOT),$(CACHE_ROOT)/qhen)

HOST_ARCH_TAG := linux-x86_64
ANDROID_TARGET := aarch64-linux-android
ANDROID_API ?= 33
ANDROID_CC := aarch64-linux-android$(ANDROID_API)-clang

BUILD_TOOLS_VERSION ?= 34.0.0
ANDROID_PLATFORM ?= android-34
ANDROID_NDK_VERSION ?= 26.3.11579264

SDK_ROOT := $(firstword \
	$(if $(and $(strip $(ANDROID_HOME)),$(wildcard $(ANDROID_HOME)/build-tools/$(BUILD_TOOLS_VERSION))),$(ANDROID_HOME)) \
	$(if $(wildcard $(HOME)/Android/Sdk/build-tools/$(BUILD_TOOLS_VERSION)),$(HOME)/Android/Sdk) \
	$(if $(strip $(ANDROID_HOME)),$(ANDROID_HOME)))

ifneq ($(strip $(SDK_ROOT)),)
export ANDROID_HOME := $(SDK_ROOT)
BUILD_TOOLS_DIR ?= $(SDK_ROOT)/build-tools/$(BUILD_TOOLS_VERSION)
ANDROID_JAR ?= $(SDK_ROOT)/platforms/$(ANDROID_PLATFORM)/android.jar
export PATH := $(BUILD_TOOLS_DIR):$(PATH)
endif

NDK_BIN_REL := toolchains/llvm/prebuilt/$(HOST_ARCH_TAG)/bin
ENV_NDK_ROOT := $(strip $(ANDROID_NDK_HOME))
SDK_NDK_ROOT := $(ANDROID_HOME)/ndk/$(ANDROID_NDK_VERSION)
HOME_NDK_ROOT := $(HOME)/android-ndk/android-ndk-r26d

# Prefer explicit ANDROID_NDK_HOME, then ANDROID_HOME/ndk, then ~/android-ndk/android-ndk-r26d.
NDK_ROOT := $(firstword \
	$(if $(and $(ENV_NDK_ROOT),$(wildcard $(ENV_NDK_ROOT)/$(NDK_BIN_REL)/$(ANDROID_CC))),$(ENV_NDK_ROOT)) \
	$(if $(and $(strip $(ANDROID_HOME)),$(wildcard $(SDK_NDK_ROOT)/$(NDK_BIN_REL)/$(ANDROID_CC))),$(SDK_NDK_ROOT)) \
	$(if $(wildcard $(HOME_NDK_ROOT)/$(NDK_BIN_REL)/$(ANDROID_CC)),$(HOME_NDK_ROOT)))

ifneq ($(strip $(NDK_ROOT)),)
export ANDROID_NDK_HOME := $(NDK_ROOT)
export PATH := $(PATH):$(NDK_ROOT)/$(NDK_BIN_REL)
endif

export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER ?= $(ANDROID_CC)
export CC_aarch64_linux_android ?= $(ANDROID_CC)
export AR_aarch64_linux_android ?= llvm-ar

AAPT2 ?= aapt2
D8 ?= d8
ZIPALIGN ?= zipalign
APKSIGNER ?= apksigner
JAVAC ?= javac
JAVA ?= java
JAR ?= jar
CARGO ?= cargo
CARGO_FLAGS ?= --offline

# Shared AOSP testkey used to sign all Q-HEN APKs identically across builds.
APK_SIGN_KEY := $(QHEN_ROOT)/crates/qhen_avb/data/testkey.pk8
APK_SIGN_CERT := $(QHEN_ROOT)/crates/qhen_avb/data/testkey.x509.pem
