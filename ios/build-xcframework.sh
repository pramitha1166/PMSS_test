#!/usr/bin/env bash
# ============================================================
# PMSS iOS SDK — XCFramework Builder
# ============================================================
# Builds the PMSS SPM package into an XCFramework containing
# all modules as static libraries with Swift module interfaces.
#
# Output: dist/ios/PMSS.xcframework
# ============================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
IOS_DIR="$SCRIPT_DIR"
BUILD_DIR="/tmp/pmss-xcframework-build"
DIST_DIR="$PROJECT_ROOT/dist/ios"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${YELLOW}PMSS iOS SDK — XCFramework Builder${NC}"

# Clean
rm -rf "$BUILD_DIR"
rm -rf "$DIST_DIR/PMSS.xcframework"
mkdir -p "$BUILD_DIR" "$DIST_DIR"

cd "$IOS_DIR"

# Step 1: Build for iOS device (arm64)
echo -e "${YELLOW}Building for iOS device (arm64)...${NC}"
xcodebuild build \
    -scheme PMSS \
    -destination 'generic/platform=iOS' \
    -derivedDataPath "$BUILD_DIR/device" \
    -configuration Release \
    BUILD_LIBRARY_FOR_DISTRIBUTION=YES \
    SWIFT_OPTIMIZATION_LEVEL=-O \
    GCC_OPTIMIZATION_LEVEL=s \
    STRIP_INSTALLED_PRODUCT=YES \
    STRIP_SWIFT_SYMBOLS=YES \
    -quiet 2>&1 || true

# Step 2: Build for iOS Simulator (arm64)
echo -e "${YELLOW}Building for iOS Simulator (arm64)...${NC}"
xcodebuild build \
    -scheme PMSS \
    -destination 'generic/platform=iOS Simulator' \
    -derivedDataPath "$BUILD_DIR/simulator" \
    -configuration Release \
    BUILD_LIBRARY_FOR_DISTRIBUTION=YES \
    SWIFT_OPTIMIZATION_LEVEL=-O \
    GCC_OPTIMIZATION_LEVEL=s \
    STRIP_INSTALLED_PRODUCT=YES \
    STRIP_SWIFT_SYMBOLS=YES \
    -quiet 2>&1 || true

# Step 3: Find the built static libraries and module maps
echo -e "${YELLOW}Collecting build artifacts...${NC}"

DEVICE_BUILD="$BUILD_DIR/device/Build/Products/Release-iphoneos"
SIM_BUILD="$BUILD_DIR/simulator/Build/Products/Release-iphonesimulator"

# The SPM build produces static libraries per module
# We need to combine them into a single fat library

MODULES="Core AppShield DeviceShield OverlayShield RATShield CryptoShield AuthShield BiometricShield Orchestration PMSSNativeProbe"

# Create combined static libraries
echo -e "${YELLOW}Creating combined static library for device...${NC}"
DEVICE_LIBS=""
for mod in $MODULES; do
    LIB="$DEVICE_BUILD/lib${mod}.a"
    if [[ -f "$LIB" ]]; then
        DEVICE_LIBS="$DEVICE_LIBS $LIB"
        echo "  Found: lib${mod}.a"
    fi
done

if [[ -n "$DEVICE_LIBS" ]]; then
    mkdir -p "$BUILD_DIR/combined/device"
    libtool -static -o "$BUILD_DIR/combined/device/libPMSS.a" $DEVICE_LIBS 2>/dev/null
    echo -e "${GREEN}  Combined device library: $(du -h "$BUILD_DIR/combined/device/libPMSS.a" | cut -f1)${NC}"

    # Copy Swift module interfaces
    mkdir -p "$BUILD_DIR/combined/device/modules"
    for mod in $MODULES; do
        SWIFTMODULE="$DEVICE_BUILD/${mod}.swiftmodule"
        if [[ -d "$SWIFTMODULE" ]]; then
            cp -R "$SWIFTMODULE" "$BUILD_DIR/combined/device/modules/"
        fi
    done
fi

echo -e "${YELLOW}Creating combined static library for simulator...${NC}"
SIM_LIBS=""
for mod in $MODULES; do
    LIB="$SIM_BUILD/lib${mod}.a"
    if [[ -f "$LIB" ]]; then
        SIM_LIBS="$SIM_LIBS $LIB"
    fi
done

if [[ -n "$SIM_LIBS" ]]; then
    mkdir -p "$BUILD_DIR/combined/simulator"
    libtool -static -o "$BUILD_DIR/combined/simulator/libPMSS.a" $SIM_LIBS 2>/dev/null
    echo -e "${GREEN}  Combined simulator library: $(du -h "$BUILD_DIR/combined/simulator/libPMSS.a" | cut -f1)${NC}"

    mkdir -p "$BUILD_DIR/combined/simulator/modules"
    for mod in $MODULES; do
        SWIFTMODULE="$SIM_BUILD/${mod}.swiftmodule"
        if [[ -d "$SWIFTMODULE" ]]; then
            cp -R "$SWIFTMODULE" "$BUILD_DIR/combined/simulator/modules/"
        fi
    done
fi

# Step 4: Create module map for the umbrella framework
cat > "$BUILD_DIR/module.modulemap" << 'MODULEMAP'
framework module PMSS {
    umbrella header "PMSS.h"
    export *
    module * { export * }
}
MODULEMAP

cat > "$BUILD_DIR/PMSS.h" << 'HEADER'
// PMSS - PayMedia Mobile Security Suite
// Umbrella header for XCFramework distribution
#import <Foundation/Foundation.h>
HEADER

# Step 5: Create framework bundles
for PLATFORM in device simulator; do
    COMBINED_DIR="$BUILD_DIR/combined/$PLATFORM"
    if [[ ! -f "$COMBINED_DIR/libPMSS.a" ]]; then
        continue
    fi

    FW_DIR="$BUILD_DIR/frameworks/$PLATFORM/PMSS.framework"
    mkdir -p "$FW_DIR/Headers" "$FW_DIR/Modules"

    cp "$COMBINED_DIR/libPMSS.a" "$FW_DIR/PMSS"
    cp "$BUILD_DIR/module.modulemap" "$FW_DIR/Modules/"
    cp "$BUILD_DIR/PMSS.h" "$FW_DIR/Headers/"

    # Copy Swift module interfaces
    if [[ -d "$COMBINED_DIR/modules" ]]; then
        for SWIFTMOD in "$COMBINED_DIR/modules/"*.swiftmodule; do
            if [[ -d "$SWIFTMOD" ]]; then
                cp -R "$SWIFTMOD" "$FW_DIR/Modules/"
            fi
        done
    fi

    # Create Info.plist
    cat > "$FW_DIR/Info.plist" << PLIST
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleDevelopmentRegion</key>
    <string>en</string>
    <key>CFBundleExecutable</key>
    <string>PMSS</string>
    <key>CFBundleIdentifier</key>
    <string>lk.paymedia.pmss</string>
    <key>CFBundleName</key>
    <string>PMSS</string>
    <key>CFBundlePackageType</key>
    <string>FMWK</string>
    <key>CFBundleShortVersionString</key>
    <string>1.0.0</string>
    <key>CFBundleVersion</key>
    <string>1</string>
    <key>MinimumOSVersion</key>
    <string>14.0</string>
</dict>
</plist>
PLIST

    echo -e "${GREEN}  Framework bundle created: $PLATFORM${NC}"
done

# Step 6: Create XCFramework
echo -e "${YELLOW}Creating XCFramework...${NC}"

XCFRAMEWORK_ARGS=""
if [[ -d "$BUILD_DIR/frameworks/device/PMSS.framework" ]]; then
    XCFRAMEWORK_ARGS="$XCFRAMEWORK_ARGS -framework $BUILD_DIR/frameworks/device/PMSS.framework"
fi
if [[ -d "$BUILD_DIR/frameworks/simulator/PMSS.framework" ]]; then
    XCFRAMEWORK_ARGS="$XCFRAMEWORK_ARGS -framework $BUILD_DIR/frameworks/simulator/PMSS.framework"
fi

if [[ -n "$XCFRAMEWORK_ARGS" ]]; then
    xcodebuild -create-xcframework \
        $XCFRAMEWORK_ARGS \
        -output "$DIST_DIR/PMSS.xcframework" 2>&1

    echo ""
    echo -e "${GREEN}XCFramework created successfully!${NC}"
    echo ""
    du -sh "$DIST_DIR/PMSS.xcframework"
else
    echo -e "${RED}No framework bundles found to create XCFramework${NC}"
    exit 1
fi

# Cleanup
rm -rf "$BUILD_DIR"
echo -e "${GREEN}Done.${NC}"
