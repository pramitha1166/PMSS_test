#!/usr/bin/env bash
# ============================================================
# PMSS iOS SDK — Release Build Script
# ============================================================
# Builds all SDK modules as XCFrameworks (device + simulator).
# The XCFramework format supports both arm64 devices and
# x86_64/arm64 simulators in a single bundle.
#
# Usage:
#   ./build-ios-release.sh
#
# Output:
#   dist/ios/PMSS.xcframework
# ============================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
IOS_DIR="$PROJECT_ROOT/ios"
DIST_DIR="$PROJECT_ROOT/dist/ios"
BUILD_DIR="$PROJECT_ROOT/build/ios-release"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${YELLOW}PMSS iOS SDK — Release Build${NC}"
echo "Project: $IOS_DIR"
echo ""

# Check prerequisites
if ! command -v xcodebuild &>/dev/null; then
    echo -e "${RED}xcodebuild not found. Install Xcode.${NC}"
    exit 1
fi

# Clean previous builds
rm -rf "$BUILD_DIR"
rm -rf "$DIST_DIR/PMSS.xcframework"
mkdir -p "$DIST_DIR" "$BUILD_DIR"

SCHEME="PMSS"

# Build for iOS device (arm64)
echo -e "${YELLOW}Building for iOS device (arm64)...${NC}"
xcodebuild build \
    -scheme "$SCHEME" \
    -destination 'generic/platform=iOS' \
    -derivedDataPath "$BUILD_DIR/device" \
    -configuration Release \
    BUILD_LIBRARY_FOR_DISTRIBUTION=YES \
    SKIP_INSTALL=NO \
    SWIFT_OPTIMIZATION_LEVEL=-O \
    GCC_OPTIMIZATION_LEVEL=s \
    STRIP_INSTALLED_PRODUCT=YES \
    STRIP_SWIFT_SYMBOLS=YES \
    -quiet 2>&1 || {
        echo -e "${RED}Device build failed${NC}"
        exit 1
    }

# Build for iOS Simulator (arm64 + x86_64)
echo -e "${YELLOW}Building for iOS Simulator (arm64 + x86_64)...${NC}"
xcodebuild build \
    -scheme "$SCHEME" \
    -destination 'generic/platform=iOS Simulator' \
    -derivedDataPath "$BUILD_DIR/simulator" \
    -configuration Release \
    BUILD_LIBRARY_FOR_DISTRIBUTION=YES \
    SKIP_INSTALL=NO \
    SWIFT_OPTIMIZATION_LEVEL=-O \
    GCC_OPTIMIZATION_LEVEL=s \
    STRIP_INSTALLED_PRODUCT=YES \
    STRIP_SWIFT_SYMBOLS=YES \
    -quiet 2>&1 || {
        echo -e "${RED}Simulator build failed${NC}"
        exit 1
    }

# Find the built frameworks
DEVICE_FW=$(find "$BUILD_DIR/device" -name "PMSS.framework" -path "*/Release-iphoneos/*" | head -1)
SIM_FW=$(find "$BUILD_DIR/simulator" -name "PMSS.framework" -path "*/Release-iphonesimulator/*" | head -1)

if [[ -z "$DEVICE_FW" || -z "$SIM_FW" ]]; then
    echo -e "${RED}Could not find built frameworks${NC}"
    echo "Device: $DEVICE_FW"
    echo "Simulator: $SIM_FW"
    exit 1
fi

# Create XCFramework
echo -e "${YELLOW}Creating XCFramework...${NC}"
xcodebuild -create-xcframework \
    -framework "$DEVICE_FW" \
    -framework "$SIM_FW" \
    -output "$DIST_DIR/PMSS.xcframework" 2>&1

echo ""
echo -e "${GREEN}✓ XCFramework created:${NC}"
ls -lhR "$DIST_DIR/PMSS.xcframework" | head -10
echo ""

# Clean build artifacts
rm -rf "$BUILD_DIR"

echo -e "${YELLOW}Next steps:${NC}"
echo "1. Copy dist/ios/PMSS.xcframework to flutter/ios/Frameworks/"
echo "2. Run: ./build-flutter-dist.sh"
