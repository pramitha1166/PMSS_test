#!/usr/bin/env bash
# ============================================================
# PMSS Android SDK — Release Build Script
# ============================================================
# Builds all SDK modules as release AARs with R8 obfuscation.
# Outputs a single fat AAR or individual module AARs.
#
# Usage:
#   ./build-android-release.sh              # Build all modules
#   ./build-android-release.sh --fat-aar    # Merge into single AAR
#
# Output:
#   dist/android/pmss-core-release.aar
#   dist/android/pmss-appshield-release.aar
#   dist/android/pmss-deviceshield-release.aar
#   dist/android/pmss-overlayshield-release.aar
#   dist/android/pmss-ratshield-release.aar
# ============================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
ANDROID_DIR="$PROJECT_ROOT/android"
DIST_DIR="$PROJECT_ROOT/dist/android"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${YELLOW}PMSS Android SDK — Release Build${NC}"
echo "Project: $ANDROID_DIR"
echo ""

# Check prerequisites
if ! command -v java &>/dev/null; then
    echo -e "${RED}Java not found. Install JDK 21.${NC}"
    exit 1
fi

# Create dist directory
mkdir -p "$DIST_DIR"

# Build all modules in release mode
echo -e "${YELLOW}Building release AARs...${NC}"
cd "$ANDROID_DIR"

./gradlew clean assembleRelease \
    -p . \
    --no-daemon \
    --console=plain \
    -x test \
    -x connectedCheck

# Collect AARs
MODULES=("core" "appshield" "deviceshield" "overlayshield" "ratshield")

echo ""
echo -e "${GREEN}Release AARs:${NC}"
for module in "${MODULES[@]}"; do
    AAR_PATH="$ANDROID_DIR/$module/build/outputs/aar/${module}-release.aar"
    if [[ -f "$AAR_PATH" ]]; then
        cp "$AAR_PATH" "$DIST_DIR/pmss-${module}-release.aar"
        SIZE=$(du -h "$DIST_DIR/pmss-${module}-release.aar" | cut -f1)
        echo -e "  ${GREEN}✓${NC} pmss-${module}-release.aar ($SIZE)"
    else
        echo -e "  ${RED}✗${NC} $module AAR not found at $AAR_PATH"
    fi
done

echo ""
echo -e "${GREEN}Output directory: $DIST_DIR${NC}"
echo ""
echo -e "${YELLOW}Next steps:${NC}"
echo "1. Copy dist/android/*.aar to flutter/android/libs/"
echo "2. Run: ./build-flutter-dist.sh"
ls -lh "$DIST_DIR/"
