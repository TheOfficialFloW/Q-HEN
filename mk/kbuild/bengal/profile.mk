# Kernel module ABI profile for bengal (arm64 Android 13 GKI 5.15.74).
# Uses FullLTO, cross-DSO CFI (sources only, omitted for <module>.mod.c),
# static SCS, PAC+BTI, and a two-step archive + LTO relocatable link.

KHEADERS_VAR  := KHEADERS_BENGAL
KHEADERS_HINT := kheaders.tar.xz or extracted headers directory

# FullLTO bitcode requires matching LLVM major versions across all tools.
# Derive the version suffix from KMOD_CC when KMOD_LLVM_SUFFIX is unset.
KMOD_LLVM_SUFFIX ?=
KMOD_CC          ?= clang$(KMOD_LLVM_SUFFIX)
_KMOD_CC_SUFFIX  := $(if $(KMOD_LLVM_SUFFIX),$(KMOD_LLVM_SUFFIX),$(patsubst clang%,%,$(filter clang-%,$(notdir $(KMOD_CC)))))
KMOD_LD          ?= ld.lld$(_KMOD_CC_SUFFIX)
KMOD_AR          ?= llvm-ar$(_KMOD_CC_SUFFIX)
KMOD_NM          ?= llvm-nm$(_KMOD_CC_SUFFIX)
KMOD_STRIP       ?= llvm-strip$(_KMOD_CC_SUFFIX)

KMOD_LTO            := 1
KMOD_CLANG_INC       = $(shell "$(KMOD_CC)" -print-file-name=include)
KMOD_EXTRA_INCLUDES  = -isystem $(KMOD_CLANG_INC)

KMOD_PROFILE_CFLAGS := \
	-fintegrated-as \
	-std=gnu89 \
	-Wdeclaration-after-statement \
	-Wvla \
	-Wno-gnu \
	-Wno-unused-const-variable \
	-Wno-initializer-overrides \
	-Wno-tautological-constant-out-of-range-compare \
	-Wno-cast-function-type-strict \
	-DQHEN_PLATFORM_BENGAL \
	-DCONFIG_CC_HAS_K_CONSTRAINT=1 \
	-DARM64_ASM_ARCH='"armv8.5-a"' \
	-Wa,-march=armv8.5-a \
	-fno-asynchronous-unwind-tables \
	-fno-unwind-tables \
	-fno-stack-clash-protection \
	-mno-global-merge \
	-mbranch-protection=pac-ret+leaf+bti \
	-fsanitize=shadow-call-stack \
	-flto \
	-fvisibility=default \
	-fsanitize=array-bounds \
	-fsanitize=local-bounds \
	-fsanitize-undefined-trap-on-error

# Applied to module sources only; <module>.mod.c must keep -flto and
# -fvisibility=default without cross-DSO CFI instrumentation.
KMOD_SRC_CFLAGS := \
	-fsanitize=cfi \
	-fsanitize-cfi-cross-dso \
	-fno-sanitize-cfi-canonical-jump-tables \
	-fno-sanitize-trap=cfi \
	-fno-sanitize-ignorelist

KMOD_LDFLAGS_LTO := -EL -maarch64elf -z norelro -mllvm -import-instr-limit=5 -z noexecstack -r
KMOD_LDFLAGS_KO  := -r -EL -maarch64elf -z norelro -mllvm -import-instr-limit=5 -z noexecstack --build-id=sha1

# Post-link ABI validation expectations matched against stock bengal 5.15.74 modules.
KMOD_REQUIRE_CONFIGS := \
	CONFIG_LTO_CLANG_FULL \
	CONFIG_ARM64_BTI_KERNEL
KMOD_EXPECT_CANARY_OFFSET    := 1504
KMOD_EXPECT_THIS_MODULE_SIZE := 0x3c0
KMOD_EXPECT_INIT_OFFSET      := 0x178
KMOD_EXPECT_VERMAGIC_PREFIX  := 5.15.74-android13-8-
KMOD_REQUIRE_AARCH64_FEATURES := bti pac
# Linux 5.15 cross-DSO CFI requires __cfi_check page-aligned at offset 0 of .text.
KMOD_REQUIRE_TEXT_ALIGN      := 4096
KMOD_REQUIRE_SYMBOLS         := __cfi_check __cfi_check_fail __cfi_jt_init_module
KMOD_EXPECT_SYMBOL_VALUES    := __cfi_check=0x0
