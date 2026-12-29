include ../../mk/toolchain.mk

TARGET := qhen_serve
HOST_OUT := ../../target/release/$(TARGET)

.PHONY: all test clean build

all: $(TARGET)

$(TARGET): build
	@cmp -s "$(HOST_OUT)" "$(TARGET)" || { cp "$(HOST_OUT)" "$(TARGET).tmp" && mv -f "$(TARGET).tmp" "$(TARGET)"; }

build:
	"$(CARGO)" build $(CARGO_FLAGS) --release -p "$(TARGET)"

test:
	"$(CARGO)" test $(CARGO_FLAGS) -p "$(TARGET)"

clean:
	"$(CARGO)" clean -p "$(TARGET)"
	@rm -f "$(TARGET)"
