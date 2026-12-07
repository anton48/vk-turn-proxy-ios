BUILDDIR ?= $(CURDIR)/build
DESTDIR ?= $(BUILDDIR)

# iOS SDK paths
IOS_SDK := $(shell xcrun --sdk iphoneos --show-sdk-path 2>/dev/null)
IOS_SIM_SDK := $(shell xcrun --sdk iphonesimulator --show-sdk-path 2>/dev/null)
IOS_MIN_VERSION := 15.0

# Go settings
export CGO_ENABLED := 1
export GOARCH := arm64

# The build reads go.mod and go.sum and NEVER writes them: where they need an
# update it stops and says so (`go mod tidy` is the answer), and a module whose
# sum is not in go.sum is refused, not fetched.
#
# -mod=readonly is spelled out ON THE COMMAND LINE, not left to the go
# command's default: a GOFLAGS=-mod=mod in the caller's environment is a
# default too, and it wins over the built-in one — the same build then updates
# both files by itself and reports success. A flag given here wins over GOFLAGS.
GO_BUILD_FLAGS := -buildmode=c-archive -trimpath -tags ios -mod=readonly
GO_LDFLAGS := -s -w

# Patched GOROOT: replaces mach_absolute_time with mach_continuous_time
# so that Go timers keep ticking while the iOS device is asleep.
REAL_GOROOT := $(shell go env GOROOT 2>/dev/null)
PATCHED_GOROOT := $(BUILDDIR)/goroot

.PHONY: all clean ios-device ios-simulator xcframework goroot

all: xcframework

$(BUILDDIR):
	mkdir -p $(BUILDDIR)

# build/ lies INSIDE this Go module, and the patched GOROOT in it is a tree of
# Go packages. With no go.mod of its own it is part of the module: `go mod
# tidy`, `go list ./...` and `go vet ./...` walk into it and fail on the Go
# tests' relative imports — so this module's go.mod and go.sum went untidied.
# A go.mod is a module boundary: the go command leaves what lies under it
# alone. Nothing is built with it — the toolchain is found by GOROOT, not by
# this file.
BUILD_BOUNDARY := $(BUILDDIR)/go.mod

$(BUILD_BOUNDARY): | $(BUILDDIR)
	@printf '%s\n' \
		'// Written by the Makefile: keeps build/ out of the WireGuardBridge module.' \
		'module github.com/cacggghp/vk-turn-proxy/ios/WireGuardBridge/build' > $@

# Create a patched copy of GOROOT with boottime monotonic clock
goroot: $(BUILDDIR) $(BUILD_BOUNDARY)
	@if [ ! -f "$(PATCHED_GOROOT)/.patched" ]; then \
		echo "==> Creating patched GOROOT (boottime monotonic clock)..."; \
		rm -rf "$(PATCHED_GOROOT)"; \
		mkdir -p "$(PATCHED_GOROOT)"; \
		rsync -a --delete --exclude=pkg/obj/go-build "$(REAL_GOROOT)/" "$(PATCHED_GOROOT)/"; \
		cd "$(PATCHED_GOROOT)" && patch -p1 -f -N -r- < "$(CURDIR)/goruntime-boottime-over-monotonic.diff"; \
		touch "$(PATCHED_GOROOT)/.patched"; \
		echo "==> GOROOT patched successfully"; \
	else \
		echo "==> Using cached patched GOROOT"; \
	fi

# Build for iOS device (arm64)
# CRITICAL: GOOS=ios (not darwin!) enables iOS-specific signal handling
# in the Go runtime, preventing "non-Go code disabled sigaltstack" crashes
# in Network Extension threads.
ios-device: goroot
	@echo "==> Building for iOS device (arm64) with GOOS=ios..."
	GOROOT="$(PATCHED_GOROOT)" \
	CGO_CFLAGS="-isysroot $(IOS_SDK) -arch arm64 -miphoneos-version-min=$(IOS_MIN_VERSION)" \
	CGO_LDFLAGS="-isysroot $(IOS_SDK) -arch arm64 -miphoneos-version-min=$(IOS_MIN_VERSION)" \
	GOARCH=arm64 \
	GOOS=ios \
	CGO_ENABLED=1 \
	CC="$(shell xcrun --sdk iphoneos -f clang) -isysroot $(IOS_SDK) -arch arm64 -miphoneos-version-min=$(IOS_MIN_VERSION)" \
	go build $(GO_BUILD_FLAGS) -ldflags "$(GO_LDFLAGS)" -o $(BUILDDIR)/libwg-turn-ios-arm64.a .
	@echo "==> Done: $(BUILDDIR)/libwg-turn-ios-arm64.a"

# Build for iOS Simulator (arm64 for Apple Silicon)
ios-simulator: goroot
	@echo "==> Building for iOS Simulator (arm64)..."
	GOROOT="$(PATCHED_GOROOT)" \
	CGO_CFLAGS="-isysroot $(IOS_SIM_SDK) -arch arm64 -miphonesimulator-version-min=$(IOS_MIN_VERSION)" \
	CGO_LDFLAGS="-isysroot $(IOS_SIM_SDK) -arch arm64 -miphonesimulator-version-min=$(IOS_MIN_VERSION)" \
	GOARCH=arm64 \
	GOOS=ios \
	CGO_ENABLED=1 \
	CC="$(shell xcrun --sdk iphonesimulator -f clang) -isysroot $(IOS_SIM_SDK) -arch arm64 -miphonesimulator-version-min=$(IOS_MIN_VERSION)" \
	go build $(GO_BUILD_FLAGS) -ldflags "$(GO_LDFLAGS)" -o $(BUILDDIR)/libwg-turn-sim-arm64.a .
	@echo "==> Done: $(BUILDDIR)/libwg-turn-sim-arm64.a"

# Create XCFramework from both architectures
xcframework: ios-device ios-simulator
	@echo "==> Creating XCFramework..."
	rm -rf $(DESTDIR)/WireGuardTURN.xcframework
	xcodebuild -create-xcframework \
		-library $(BUILDDIR)/libwg-turn-ios-arm64.a -headers $(CURDIR)/include \
		-library $(BUILDDIR)/libwg-turn-sim-arm64.a -headers $(CURDIR)/include \
		-output $(DESTDIR)/WireGuardTURN.xcframework
	@echo "==> Done: $(DESTDIR)/WireGuardTURN.xcframework"

clean:
	rm -rf $(BUILDDIR)
	rm -rf $(DESTDIR)/WireGuardTURN.xcframework
