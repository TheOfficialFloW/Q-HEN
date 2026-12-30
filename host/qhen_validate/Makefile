QHEN_ROOT := $(abspath ../..)
include $(QHEN_ROOT)/mk/toolchain.mk

TARGET := qhen_validate
HOST_OUT := $(QHEN_ROOT)/target/release/$(TARGET)
STAGE_DIR := $(QHEN_ROOT)/build/host
STAGE_OUT := $(STAGE_DIR)/$(TARGET)

.PHONY: all test clean build

all: $(TARGET)

$(TARGET): build
	@mkdir -p "$(STAGE_DIR)"
	@cmp -s "$(HOST_OUT)" "$(STAGE_OUT)" || { cp "$(HOST_OUT)" "$(STAGE_OUT).tmp" && mv -f "$(STAGE_OUT).tmp" "$(STAGE_OUT)"; }

build:
	"$(CARGO)" build $(CARGO_FLAGS) --release -p "$(TARGET)"

test:
	"$(CARGO)" test $(CARGO_FLAGS) -p "$(TARGET)"

clean:
	"$(CARGO)" clean -p "$(TARGET)"
	@rm -f "$(STAGE_OUT)"
