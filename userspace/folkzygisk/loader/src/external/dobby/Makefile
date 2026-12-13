NDK_PATH ?= $(HOME)/Android/Sdk/ndk/29.0.13113456
API_LEVEL ?= 25
ARCH ?= arm64-v8a
BUILD_TYPE ?= release
out ?= build/$(BUILD_TYPE)/$(ARCH)

CMAKE ?= cmake
NINJA ?= ninja

ifeq ($(OS),Windows_NT)
	HOST_TAG = windows-x86_64
else
	UNAME_S := $(shell uname -s)
	ifeq ($(UNAME_S),Darwin)
		HOST_TAG = darwin-x86_64
	else
		HOST_TAG = linux-x86_64
	endif
endif

TOOLCHAIN_FILE = $(NDK_PATH)/build/cmake/android.toolchain.cmake
CMAKE_BUILD_TYPE = $(if $(filter release,$(BUILD_TYPE)),Release,Debug)
CMAKE_DIR = $(out)/cmake
STATIC_LIB = $(out)/libdobby.a

.PHONY: all clean

all: $(STATIC_LIB)

$(STATIC_LIB): $(CMAKE_DIR)/.configured
	@mkdir -p $(dir $@)
	$(CMAKE) --build $(CMAKE_DIR) --target dobby_static --parallel
	@lib=$$(find $(CMAKE_DIR) -name libdobby.a | head -n 1); \
		test -n "$$lib"; \
		cp "$$lib" $@

$(CMAKE_DIR)/.configured:
	@mkdir -p $(CMAKE_DIR)
	@if command -v ninja >/dev/null 2>&1; then gen=Ninja; else gen="Unix Makefiles"; fi; \
	$(CMAKE) -S . -B $(CMAKE_DIR) -G "$$gen" \
		-DCMAKE_TOOLCHAIN_FILE=$(TOOLCHAIN_FILE) \
		-DANDROID_ABI=$(ARCH) \
		-DANDROID_PLATFORM=android-$(API_LEVEL) \
		-DANDROID_STL=c++_static \
		-DANDROID_NDK=$(NDK_PATH) \
		-DCMAKE_BUILD_TYPE=$(CMAKE_BUILD_TYPE) \
		-DDOBBY_DEBUG=OFF \
		-DDOBBY_BUILD_EXAMPLE=OFF \
		-DDOBBY_BUILD_TEST=OFF \
		-DNearBranch=ON \
		-DPlugin.SymbolResolver=ON
	@touch $@

clean:
	rm -rf build
