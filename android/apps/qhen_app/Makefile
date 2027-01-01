TARGET := QHen.apk
GEN_DIR := .apk_gen
GEN_EXT_SRC := $(GEN_DIR)/com/qhen/QHenExtensions.java
PLATFORM_SRCS := $(sort $(wildcard src-*/com/qhen/*.java src-*/com/qhen/*/*.java))
EXT_CLASSES := $(sort $(basename $(notdir $(wildcard src-*/com/qhen/*Extension.java src-*/com/qhen/*/*Extension.java))))
JAVA_SRCS := $(sort $(wildcard src/com/qhen/*.java src/com/qhen/*/*.java)) $(PLATFORM_SRCS) $(GEN_EXT_SRC)
STUB_SRCS := stub/android/app/ActivityManager.java stub/android/os/SystemProperties.java
MIN_API := 33

include ../../../mk/android_apk.mk

TEST_BUILD_DIR := .test_build
TEST_LIB_SRCS := \
	src/com/qhen/pslink/PsLinkReports.java \
	src/com/qhen/pslink/PsLinkState.java \
	src/com/qhen/pslink/PsLinkCdcCodec.java \
	src/com/qhen/pslink/PsLinkCdcSession.java \
	src/com/qhen/pslink/PsLinkFirmwareUpdater.java \
	src/com/qhen/system/SleepWifiPolicy.java
TEST_SRCS := $(sort $(wildcard tests/com/qhen/*.java tests/com/qhen/*/*.java))

.PHONY: test clean-gen
FORCE:

test:
	@rm -rf "$(TEST_BUILD_DIR)" && mkdir -p "$(TEST_BUILD_DIR)"
	"$(JAVAC)" -Xlint:-options --release 8 -d "$(TEST_BUILD_DIR)" $(TEST_LIB_SRCS) $(TEST_SRCS)
	"$(JAVA)" -ea -cp "$(TEST_BUILD_DIR)" com.qhen.pslink.PsLinkCdcTest
	"$(JAVA)" -ea -cp "$(TEST_BUILD_DIR)" com.qhen.system.SleepWifiPolicyTest
	@rm -rf "$(TEST_BUILD_DIR)"

$(GEN_EXT_SRC): FORCE
	@mkdir -p "$(dir $@)"
	@{ \
		printf 'package com.qhen;\n\n'; \
		printf 'import android.content.Context;\n'; \
		printf 'import com.qhen.system.*;\n\n'; \
		printf '/** Build-time registry of discovered QHenExtension implementations. */\n'; \
		printf 'final class QHenExtensions {\n'; \
		printf '  private QHenExtensions() {}\n\n'; \
		printf '  static QHenExtension[] createAll(Context context) {\n'; \
		printf '    return new QHenExtension[] {\n'; \
		for cls in $(EXT_CLASSES); do \
			printf '      new %s(context),\n' "$$cls"; \
		done; \
		printf '    };\n'; \
		printf '  }\n'; \
		printf '}\n'; \
	} > "$@.tmp"
	@if [ -f "$@" ] && cmp -s "$@.tmp" "$@"; then \
		rm -f "$@.tmp"; \
	else \
		mv "$@.tmp" "$@"; \
	fi

clean: clean-gen
clean-gen:
	@rm -rf "$(GEN_DIR)" "$(TEST_BUILD_DIR)"
