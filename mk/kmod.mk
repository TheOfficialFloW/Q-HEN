# Standalone out-of-tree arm64 Android GKI kernel module build rules.
# Builds directly against generated headers from kheaders.tar.xz or an
# extracted headers directory.
# Callers define PLATFORM, SRCS, and optional HDRS and KMOD_LOCAL_INCLUDES.

KMOD_MK   := $(abspath $(lastword $(MAKEFILE_LIST)))
QHEN_ROOT ?= $(abspath $(dir $(KMOD_MK))/..)
include $(QHEN_ROOT)/mk/toolchain.mk

ifeq ($(strip $(PLATFORM)),)
$(error PLATFORM is not set)
endif

PROFILE_DIR := $(QHEN_ROOT)/mk/kbuild/$(PLATFORM)
PROFILE_MK  := $(PROFILE_DIR)/profile.mk
ifeq ($(wildcard $(PROFILE_MK)),)
$(error Unknown PLATFORM '$(PLATFORM)'; missing $(PROFILE_MK))
endif

# Keep the built-in kernel module name constant across all platforms.
MOD_NAME := qhen
PYTHON3  ?= python3
UNAME_S  := $(shell uname -s)

KMOD_BASE_REQUIRE_CONFIGS := \
	CONFIG_MODVERSIONS \
	CONFIG_DEBUG_INFO_BTF \
	CONFIG_DEBUG_INFO_BTF_MODULES \
	CONFIG_CFI_CLANG \
	CONFIG_SHADOW_CALL_STACK \
	CONFIG_ARM64_PTR_AUTH_KERNEL
KMOD_EXPECT_VERMAGIC_SUFFIX := SMP preempt mod_unload modversions aarch64
KMOD_EXPECT_LTO_NOTE        := 1

include $(PROFILE_MK)

MODULE_SYMVERS ?= $(PROFILE_DIR)/Module.symvers
MODULE_LDS     ?= $(PROFILE_DIR)/module.lds
GEN_MOD        := $(QHEN_ROOT)/mk/kbuild/gen_mod.py
KBUILD_DIR     ?= $(QHEN_ROOT)/.kbuild/$(PLATFORM)
HEADERS_DIR    ?= $(KBUILD_DIR)/headers
HEADERS_STAMP  := $(KBUILD_DIR)/.headers.stamp
MOD_BUILD_DIR  ?= .mod_build/$(PLATFORM)
OUT_DIR        ?= build/$(PLATFORM)
TARGET         := $(OUT_DIR)/$(MOD_NAME).ko
OBJS           := $(patsubst %.c,$(MOD_BUILD_DIR)/%.o,$(SRCS))

BUNDLED_KHEADERS  := $(abspath $(wildcard $(PROFILE_DIR)/kheaders.tar.xz))
_HEADERS_READY    := $(wildcard $(HEADERS_DIR)/include/generated/autoconf.h)
_HEADERS_RECORDED := $(if $(wildcard $(HEADERS_STAMP)),$(strip $(shell cat "$(HEADERS_STAMP)" 2>/dev/null)))

# Prefer an explicit KHEADERS / KHEADERS_<PLATFORM> override. Otherwise reuse
# any previously cached custom headers, or fall back to the bundled archive
# (and keep tracking its mtime when the cache came from it).
_EXPLICIT_KHEADERS := $(strip $(or $(KHEADERS),$($(KHEADERS_VAR))))
_DEFAULT_KHEADERS  := $(if $(_HEADERS_READY),$(if $(filter $(BUNDLED_KHEADERS),$(_HEADERS_RECORDED)),$(BUNDLED_KHEADERS)),$(BUNDLED_KHEADERS))
KHEADERS_SRC       := $(or $(_EXPLICIT_KHEADERS),$(_DEFAULT_KHEADERS))
KHEADERS_SRC_ABS   := $(if $(KHEADERS_SRC),$(abspath $(patsubst ~%,$(HOME)%,$(KHEADERS_SRC))))
_HEADERS_FILE_DEP  := $(if $(and $(KHEADERS_SRC_ABS),$(wildcard $(KHEADERS_SRC_ABS)),$(if $(wildcard $(KHEADERS_SRC_ABS)/.),,1)),$(KHEADERS_SRC_ABS))

_HEADERS_FORCE :=
ifeq ($(_HEADERS_READY),)
_HEADERS_FORCE := FORCE
else ifneq ($(KHEADERS_SRC_ABS),)
ifneq ($(KHEADERS_SRC_ABS),$(_HEADERS_RECORDED))
_HEADERS_FORCE := FORCE
endif
endif

# Resolve TSK_STACK_CANARY from generated asm-offsets.h once headers exist.
CANARY_OFFSET = $(shell awk '/^#define TSK_STACK_CANARY /{print $$3; exit}' \
	"$(HEADERS_DIR)/include/generated/asm-offsets.h")

KMOD_INCLUDES = \
	-nostdinc \
	$(KMOD_LOCAL_INCLUDES) \
	$(KMOD_EXTRA_INCLUDES) \
	-I$(HEADERS_DIR)/arch/arm64/include \
	-I$(HEADERS_DIR)/arch/arm64/include/generated \
	-I$(HEADERS_DIR)/include \
	-I$(HEADERS_DIR)/arch/arm64/include/uapi \
	-I$(HEADERS_DIR)/arch/arm64/include/generated/uapi \
	-I$(HEADERS_DIR)/include/uapi \
	-I$(HEADERS_DIR)/include/generated/uapi \
	-include $(HEADERS_DIR)/include/linux/compiler-version.h \
	-include $(HEADERS_DIR)/include/linux/kconfig.h \
	-include $(HEADERS_DIR)/include/linux/compiler_types.h

# Shared arm64 kernel ABI flags; platform-specific CFI/LTO/SCS/ISA flags come
# from KMOD_PROFILE_CFLAGS (and KMOD_SRC_CFLAGS for module sources only).
KMOD_CFLAGS = \
	--target=aarch64-linux-gnu \
	-O2 \
	-Wall \
	-Wextra \
	-Wno-unused-parameter \
	-Wno-sign-compare \
	-Wno-pointer-sign \
	-Wno-missing-field-initializers \
	-D__KERNEL__ \
	-DMODULE \
	-DKBUILD_MODNAME='"$(MOD_NAME)"' \
	-DKBUILD_BASENAME='"$(basename $(notdir $<))"' \
	-D__KBUILD_MODNAME=kmod_$(MOD_NAME) \
	-mgeneral-regs-only \
	-mlittle-endian \
	-fno-PIE \
	-fno-strict-aliasing \
	-fno-common \
	-fshort-wchar \
	-fno-delete-null-pointer-checks \
	-fno-omit-frame-pointer \
	-fno-optimize-sibling-calls \
	-fno-strict-overflow \
	-fno-stack-check \
	-ffixed-x18 \
	-fstack-protector-strong \
	-mstack-protector-guard=sysreg \
	-mstack-protector-guard-reg=sp_el0 \
	-mstack-protector-guard-offset=$(CANARY_OFFSET) \
	-ftrivial-auto-var-init=zero \
	-ffile-prefix-map=$(CURDIR)/= \
	-fmacro-prefix-map=$(CURDIR)/= \
	$(KMOD_PROFILE_CFLAGS) \
	$(KMOD_INCLUDES)

.PHONY: all clean clean-kbuild FORCE
FORCE:

ifeq ($(UNAME_S),Linux)
all: $(TARGET)

$(HEADERS_STAMP): $(_HEADERS_FILE_DEP) $(_HEADERS_FORCE)
	@set -e; \
	if [ -n "$(KHEADERS_SRC_ABS)" ]; then \
		if [ ! -e "$(KHEADERS_SRC_ABS)" ]; then \
			echo "ERROR: $(KHEADERS_VAR) does not exist: $(KHEADERS_SRC_ABS)" >&2; \
			exit 1; \
		elif [ -d "$(KHEADERS_SRC_ABS)" ]; then \
			if [ ! -f "$(KHEADERS_SRC_ABS)/include/generated/autoconf.h" ]; then \
				echo "ERROR: $(KHEADERS_VAR) directory is missing include/generated/autoconf.h: $(KHEADERS_SRC_ABS)" >&2; \
				exit 1; \
			fi; \
			mkdir -p "$(KBUILD_DIR)"; \
			rm -rf "$(HEADERS_DIR)"; \
			ln -s "$(KHEADERS_SRC_ABS)" "$(HEADERS_DIR)"; \
		else \
			mkdir -p "$(KBUILD_DIR)"; \
			rm -rf "$(HEADERS_DIR).tmp"; \
			mkdir -p "$(HEADERS_DIR).tmp"; \
			if ! tar -xf "$(KHEADERS_SRC_ABS)" -C "$(HEADERS_DIR).tmp"; then \
				rm -rf "$(HEADERS_DIR).tmp"; \
				exit 1; \
			fi; \
			if [ ! -f "$(HEADERS_DIR).tmp/include/generated/autoconf.h" ]; then \
				rm -rf "$(HEADERS_DIR).tmp"; \
				echo "ERROR: $(KHEADERS_VAR) archive is missing include/generated/autoconf.h: $(KHEADERS_SRC_ABS)" >&2; \
				exit 1; \
			fi; \
			rm -rf "$(HEADERS_DIR)"; \
			mv "$(HEADERS_DIR).tmp" "$(HEADERS_DIR)"; \
		fi; \
		printf '%s\n' "$(KHEADERS_SRC_ABS)" > "$@"; \
	elif [ -f "$(HEADERS_DIR)/include/generated/autoconf.h" ]; then \
		mkdir -p "$(KBUILD_DIR)"; \
		printf '%s\n' "cached" > "$@"; \
	else \
		echo "ERROR: $(KHEADERS_VAR) is not set and no cached headers exist for $(PLATFORM); pass $(KHEADERS_VAR)=/path/to/($(KHEADERS_HINT))" >&2; \
		exit 1; \
	fi

ifeq ($(KMOD_LTO),1)
LLVM_STAMP     := $(MOD_BUILD_DIR)/.llvm.stamp
_LLVM_KEY      := $(KMOD_CC)|$(KMOD_LD)|$(KMOD_AR)|$(KMOD_NM)|$(KMOD_STRIP)
_LLVM_RECORDED := $(if $(wildcard $(LLVM_STAMP)),$(strip $(shell cat "$(LLVM_STAMP)" 2>/dev/null)))
_LLVM_FORCE    :=
ifneq ($(_LLVM_KEY),$(_LLVM_RECORDED))
_LLVM_FORCE    := FORCE
endif

$(LLVM_STAMP): $(_LLVM_FORCE)
	@set -e; \
	mkdir -p "$(MOD_BUILD_DIR)"; \
	cc_ver=$$("$(KMOD_CC)" --version | sed -nE 's/.*(version|LLD) ([0-9]+)\..*/\2/p' | head -n 1); \
	if [ -z "$$cc_ver" ]; then \
		echo "ERROR: failed to detect LLVM major version for $(KMOD_CC)" >&2; \
		exit 1; \
	fi; \
	for tool in "$(KMOD_LD)" "$(KMOD_AR)" "$(KMOD_NM)" "$(KMOD_STRIP)"; do \
		tool_ver=$$("$$tool" --version | sed -nE 's/.*(version|LLD) ([0-9]+)\..*/\2/p' | head -n 1); \
		if [ "$$tool_ver" != "$$cc_ver" ]; then \
			echo "ERROR: $(PLATFORM) LTO requires matching LLVM major versions ($(KMOD_CC): $$cc_ver, $$tool: $${tool_ver:-unknown})" >&2; \
			exit 1; \
		fi; \
	done; \
	printf '%s\n' "$(_LLVM_KEY)" > "$@"
else
LLVM_STAMP :=
endif

$(MOD_BUILD_DIR)/%.o: %.c $(HDRS) $(PROFILE_MK) $(KMOD_MK) $(HEADERS_STAMP) $(LLVM_STAMP)
	@mkdir -p "$(dir $@)"
	$(if $(CANARY_OFFSET),,$(error Failed reading TSK_STACK_CANARY from $(HEADERS_DIR)/include/generated/asm-offsets.h))
	"$(KMOD_CC)" $(KMOD_CFLAGS) $(KMOD_SRC_CFLAGS) -c "$<" -o "$@"

ifeq ($(KMOD_LTO),1)
LINKED_OBJ := $(MOD_BUILD_DIR)/$(MOD_NAME).lto.o

$(MOD_BUILD_DIR)/$(MOD_NAME).o: $(OBJS) $(PROFILE_MK) $(KMOD_MK)
	@rm -f "$@"
	"$(KMOD_AR)" cDPrsT "$@" $(OBJS)

$(LINKED_OBJ): $(MOD_BUILD_DIR)/$(MOD_NAME).o $(PROFILE_MK) $(KMOD_MK)
	"$(KMOD_LD)" $(KMOD_LDFLAGS_LTO) -o "$@" --whole-archive "$<"
else
LINKED_OBJ := $(MOD_BUILD_DIR)/$(MOD_NAME).o

$(LINKED_OBJ): $(OBJS) $(PROFILE_MK) $(KMOD_MK)
	"$(KMOD_LD)" $(KMOD_LDFLAGS_OBJ) -o "$@" $(OBJS)
endif

$(MOD_BUILD_DIR)/$(MOD_NAME).mod.c: $(LINKED_OBJ) $(MODULE_SYMVERS) $(GEN_MOD)
	"$(PYTHON3)" "$(GEN_MOD)" gen-mod \
		--obj "$<" \
		--symvers "$(MODULE_SYMVERS)" \
		--nm "$(KMOD_NM)" \
		--out "$@"

$(MOD_BUILD_DIR)/$(MOD_NAME).mod.o: $(MOD_BUILD_DIR)/$(MOD_NAME).mod.c $(PROFILE_MK) $(KMOD_MK) $(HEADERS_STAMP) $(LLVM_STAMP)
	"$(KMOD_CC)" $(KMOD_CFLAGS) -c "$<" -o "$@"

$(MOD_BUILD_DIR)/$(MOD_NAME).ko: $(LINKED_OBJ) $(MOD_BUILD_DIR)/$(MOD_NAME).mod.o $(MODULE_LDS) $(PROFILE_MK) $(KMOD_MK)
	"$(KMOD_LD)" $(KMOD_LDFLAGS_KO) -T "$(MODULE_LDS)" \
		-o "$@" "$(LINKED_OBJ)" "$(MOD_BUILD_DIR)/$(MOD_NAME).mod.o"

KMOD_VALIDATE_ARGS = \
	--name "$(MOD_NAME)" \
	--autoconf "$(HEADERS_DIR)/include/generated/autoconf.h" \
	--asm-offsets "$(HEADERS_DIR)/include/generated/asm-offsets.h" \
	--symvers "$(MODULE_SYMVERS)" \
	--expect-this-module-size "$(KMOD_EXPECT_THIS_MODULE_SIZE)" \
	--expect-init-offset "$(KMOD_EXPECT_INIT_OFFSET)" \
	$(if $(KMOD_EXPECT_CANARY_OFFSET),--expect-canary-offset "$(KMOD_EXPECT_CANARY_OFFSET)") \
	$(if $(KMOD_EXPECT_VERMAGIC_PREFIX),--expect-vermagic-prefix "$(KMOD_EXPECT_VERMAGIC_PREFIX)") \
	$(if $(KMOD_EXPECT_VERMAGIC_SUFFIX),--expect-vermagic-suffix "$(KMOD_EXPECT_VERMAGIC_SUFFIX)") \
	$(if $(KMOD_EXPECT_LTO_NOTE),--expect-lto-note "$(KMOD_EXPECT_LTO_NOTE)") \
	$(if $(KMOD_REQUIRE_TEXT_ALIGN),--require-text-align "$(KMOD_REQUIRE_TEXT_ALIGN)") \
	$(foreach cfg,$(KMOD_BASE_REQUIRE_CONFIGS) $(KMOD_REQUIRE_CONFIGS),--require-config "$(cfg)") \
	$(foreach feat,$(KMOD_REQUIRE_AARCH64_FEATURES),--require-aarch64-feature "$(feat)") \
	$(foreach sec,$(KMOD_REQUIRE_SECTIONS),--require-section "$(sec)") \
	$(foreach sec,$(KMOD_FORBID_SECTIONS),--forbid-section "$(sec)") \
	$(foreach sym,$(KMOD_REQUIRE_SYMBOLS),--require-symbol "$(sym)") \
	$(foreach spec,$(KMOD_EXPECT_SYMBOL_VALUES),--expect-symbol-value "$(spec)") \
	$(foreach spec,$(KMOD_EXPECT_SYMBOL_PREFIX_U32),--expect-symbol-prefix-u32 "$(spec)")

$(TARGET): $(MOD_BUILD_DIR)/$(MOD_NAME).ko $(GEN_MOD) $(PROFILE_MK) $(MODULE_SYMVERS)
	@mkdir -p "$(OUT_DIR)"
	"$(KMOD_STRIP)" --strip-debug "$<" -o "$@.tmp"
	@if ! "$(PYTHON3)" "$(GEN_MOD)" validate --ko "$@.tmp" $(KMOD_VALIDATE_ARGS); then \
		rm -f "$@.tmp"; \
		exit 1; \
	fi
	@mv -f "$@.tmp" "$@"

clean:
	@rm -rf "$(OUT_DIR)" "$(MOD_BUILD_DIR)"
	@rmdir build .mod_build 2>/dev/null || true
else
all: $(TARGET)
	@test -f "$(TARGET)" || { echo "ERROR: $(TARGET) must be built on Linux"; exit 1; }

clean:
	@rm -rf "$(MOD_BUILD_DIR)"
	@rmdir .mod_build 2>/dev/null || true
endif

clean-kbuild: clean
	@rm -rf "$(KBUILD_DIR)"
