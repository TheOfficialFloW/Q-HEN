# Reusable APK compilation and v1/v2/v3 signing rules.
# Callers provide TARGET and optionally RES_DIRS, JAVA_SRCS, STUB_SRCS, and MIN_API.

QHEN_ROOT ?= $(abspath $(dir $(lastword $(MAKEFILE_LIST)))/..)
include $(QHEN_ROOT)/mk/toolchain.mk

BUILD_DIR ?= .apk_build
MIN_API ?= 31
RES_DIRS ?= res
RES_FILES := $(sort $(foreach dir,$(RES_DIRS),$(wildcard $(dir)/*/*)))
JAR_DATE := 2008-01-01T00:00:00Z

.PHONY: all clean

all: $(TARGET)

$(TARGET): AndroidManifest.xml $(RES_FILES) $(JAVA_SRCS) $(STUB_SRCS) $(APK_SIGN_KEY) $(APK_SIGN_CERT) $(QHEN_ROOT)/mk/android_apk.mk
	@test -f "$(ANDROID_JAR)" || { echo "ERROR: android.jar not found (set ANDROID_HOME or ANDROID_JAR)"; exit 1; }
	@rm -rf "$(BUILD_DIR)" && mkdir -p "$(BUILD_DIR)/gen" "$(BUILD_DIR)/res"
	@for res_dir in $(RES_DIRS); do cp -R "$$res_dir"/. "$(BUILD_DIR)/res/"; done
	"$(AAPT2)" compile --dir "$(BUILD_DIR)/res" -o "$(BUILD_DIR)/compiled_res.zip"
ifneq ($(strip $(JAVA_SRCS)),)
	"$(AAPT2)" link -o "$(BUILD_DIR)/unsigned.apk" -I "$(ANDROID_JAR)" \
		--manifest AndroidManifest.xml --java "$(BUILD_DIR)/gen" \
		"$(BUILD_DIR)/compiled_res.zip"
	@mkdir -p "$(BUILD_DIR)/classes"
ifneq ($(strip $(STUB_SRCS)),)
	@mkdir -p "$(BUILD_DIR)/stub_classes"
	"$(JAVAC)" -Xlint:-options --release 8 -d "$(BUILD_DIR)/stub_classes" $(STUB_SRCS)
	"$(JAR)" --create --date="$(JAR_DATE)" --file="$(BUILD_DIR)/stub.jar" -C "$(BUILD_DIR)/stub_classes" .
	"$(JAVAC)" -Xlint:-options --release 8 \
		-classpath "$(BUILD_DIR)/stub.jar:$(ANDROID_JAR)" \
		-d "$(BUILD_DIR)/classes" $(JAVA_SRCS) $$(find "$(BUILD_DIR)/gen" -name '*.java' | LC_ALL=C sort)
	"$(JAR)" --create --date="$(JAR_DATE)" --file="$(BUILD_DIR)/app.jar" -C "$(BUILD_DIR)/classes" .
	"$(D8)" --classpath "$(BUILD_DIR)/stub.jar" --lib "$(ANDROID_JAR)" \
		--min-api $(MIN_API) --output "$(BUILD_DIR)" "$(BUILD_DIR)/app.jar"
else
	"$(JAVAC)" -Xlint:-options --release 8 \
		-classpath "$(ANDROID_JAR)" \
		-d "$(BUILD_DIR)/classes" $(JAVA_SRCS) $$(find "$(BUILD_DIR)/gen" -name '*.java' | LC_ALL=C sort)
	"$(JAR)" --create --date="$(JAR_DATE)" --file="$(BUILD_DIR)/app.jar" -C "$(BUILD_DIR)/classes" .
	"$(D8)" --lib "$(ANDROID_JAR)" \
		--min-api $(MIN_API) --output "$(BUILD_DIR)" "$(BUILD_DIR)/app.jar"
endif
	"$(JAR)" --update --date="$(JAR_DATE)" --file="$(BUILD_DIR)/unsigned.apk" -C "$(BUILD_DIR)" classes.dex
else
	"$(AAPT2)" link -o "$(BUILD_DIR)/unsigned.apk" -I "$(ANDROID_JAR)" \
		--manifest AndroidManifest.xml "$(BUILD_DIR)/compiled_res.zip"
endif
	"$(ZIPALIGN)" -f -p 4 "$(BUILD_DIR)/unsigned.apk" "$(BUILD_DIR)/aligned.apk"
	"$(APKSIGNER)" sign --min-sdk-version 29 \
		--key "$(APK_SIGN_KEY)" --cert "$(APK_SIGN_CERT)" \
		--v1-signing-enabled true --v2-signing-enabled true \
		--v3-signing-enabled true --out "$(BUILD_DIR)/signed.apk" \
		"$(BUILD_DIR)/aligned.apk"
	@mv "$(BUILD_DIR)/signed.apk" "$@"
	@rm -rf "$@.idsig" "$(BUILD_DIR)"

clean:
	@rm -rf "$(TARGET)" "$(TARGET).idsig" "$(BUILD_DIR)"
