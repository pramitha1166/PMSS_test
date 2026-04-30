#!/usr/bin/env bash
# ============================================================
# PMSS Flutter Plugin — Distribution Package Builder
# ============================================================
# Packages the Flutter plugin with pre-built native binaries
# for distribution to app developers.
#
# Prerequisites:
#   Run these first:
#     ./build-android-release.sh    → produces dist/android/*.aar
#     ./build-ios-release.sh        → produces dist/ios/PMSS.xcframework
#
# Usage:
#   ./build-flutter-dist.sh
#
# Output:
#   dist/pmss-flutter-1.0.0.zip
#     ├── pmss/
#     │   ├── lib/                    ← Dart source (thin bridge)
#     │   ├── android/
#     │   │   ├── libs/*.aar          ← Compiled Android modules
#     │   │   ├── src/.../Plugin.kt   ← Flutter bridge (not security code)
#     │   │   └── build.gradle.kts
#     │   ├── ios/
#     │   │   ├── Frameworks/PMSS.xcframework  ← Compiled iOS SDK
#     │   │   ├── Classes/Plugin.swift ← Flutter bridge (not security code)
#     │   │   └── pmss_flutter.podspec
#     │   ├── pubspec.yaml
#     │   ├── INTEGRATION.md
#     │   └── LICENSE
# ============================================================

set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
PROJECT_ROOT="$(cd "$SCRIPT_DIR/../.." && pwd)"
FLUTTER_DIR="$PROJECT_ROOT/flutter"
DIST_DIR="$PROJECT_ROOT/dist"
ANDROID_DIST="$DIST_DIR/android"
IOS_DIST="$DIST_DIR/ios"
VERSION="1.0.0"
PACKAGE_NAME="pmss-flutter-${VERSION}"
STAGING_DIR="$DIST_DIR/staging/$PACKAGE_NAME"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
NC='\033[0m'

echo -e "${YELLOW}PMSS Flutter Plugin — Distribution Packager${NC}"
echo ""

# Verify prerequisites
MISSING=0
if [[ ! -d "$ANDROID_DIST" ]] || [[ -z "$(ls -A "$ANDROID_DIST"/*.aar 2>/dev/null)" ]]; then
    echo -e "${RED}Missing: Android AARs in dist/android/${NC}"
    echo "  Run: ./build-android-release.sh first"
    MISSING=1
fi

if [[ ! -d "$IOS_DIST/PMSS.xcframework" ]]; then
    echo -e "${RED}Missing: iOS XCFramework in dist/ios/${NC}"
    echo "  Run: ./build-ios-release.sh first"
    MISSING=1
fi

if [[ $MISSING -eq 1 ]]; then
    echo ""
    echo -e "${YELLOW}Continuing with available artifacts...${NC}"
fi

# Clean staging
rm -rf "$STAGING_DIR"
mkdir -p "$STAGING_DIR"

# Copy Dart source
echo "Copying Dart source..."
mkdir -p "$STAGING_DIR/lib/models"
cp "$FLUTTER_DIR/lib/pmss.dart" "$STAGING_DIR/lib/"
cp "$FLUTTER_DIR/lib/pmss_platform_interface.dart" "$STAGING_DIR/lib/"
cp "$FLUTTER_DIR/lib/pmss_method_channel.dart" "$STAGING_DIR/lib/"
cp "$FLUTTER_DIR/lib/models/"*.dart "$STAGING_DIR/lib/models/"

# Copy pubspec
cp "$FLUTTER_DIR/pubspec.yaml" "$STAGING_DIR/"

# Copy integration docs
cp "$FLUTTER_DIR/INTEGRATION.md" "$STAGING_DIR/"
if [[ -f "$FLUTTER_DIR/PMSS_Flutter_SDK_Integration_Guide_v1.0.pdf" ]]; then
    cp "$FLUTTER_DIR/PMSS_Flutter_SDK_Integration_Guide_v1.0.pdf" "$STAGING_DIR/"
fi

# Copy Android plugin bridge + pre-built AARs
echo "Copying Android artifacts..."
mkdir -p "$STAGING_DIR/android/src/main/kotlin/lk/paymedia/pmss/flutter"
mkdir -p "$STAGING_DIR/android/libs"
cp "$FLUTTER_DIR/android/build.gradle.kts" "$STAGING_DIR/android/"
cp "$FLUTTER_DIR/android/src/main/kotlin/lk/paymedia/pmss/flutter/PMSSFlutterPlugin.kt" \
   "$STAGING_DIR/android/src/main/kotlin/lk/paymedia/pmss/flutter/"

# Structure AARs as a local Maven repository
# Layout: libs/lk/paymedia/pmss/<module>/1.0.0/<module>-1.0.0.aar + .pom
if [[ -d "$ANDROID_DIST" ]]; then
    GROUP_PATH="$STAGING_DIR/android/libs/lk/paymedia/pmss"

    for MODULE in core appshield deviceshield overlayshield ratshield; do
        SRC_AAR="$ANDROID_DIST/pmss-${MODULE}-release.aar"
        if [[ -f "$SRC_AAR" ]]; then
            DEST_DIR="$GROUP_PATH/$MODULE/1.0.0"
            mkdir -p "$DEST_DIR"
            cp "$SRC_AAR" "$DEST_DIR/${MODULE}-1.0.0.aar"

            # Generate a minimal POM file so Gradle recognises this as a Maven artifact
            cat > "$DEST_DIR/${MODULE}-1.0.0.pom" <<POMEOF
<?xml version="1.0" encoding="UTF-8"?>
<project xmlns="http://maven.apache.org/POM/4.0.0">
  <modelVersion>4.0.0</modelVersion>
  <groupId>lk.paymedia.pmss</groupId>
  <artifactId>${MODULE}</artifactId>
  <version>1.0.0</version>
  <packaging>aar</packaging>
</project>
POMEOF
        fi
    done
fi

# Copy iOS plugin bridge + pre-built XCFramework
echo "Copying iOS artifacts..."
mkdir -p "$STAGING_DIR/ios/Classes"
mkdir -p "$STAGING_DIR/ios/Frameworks"
cp "$FLUTTER_DIR/ios/pmss_flutter.podspec" "$STAGING_DIR/ios/"
cp "$FLUTTER_DIR/ios/Classes/PMSSFlutterPlugin.swift" "$STAGING_DIR/ios/Classes/"

# Copy pre-built XCFramework
if [[ -d "$IOS_DIST/PMSS.xcframework" ]]; then
    cp -R "$IOS_DIST/PMSS.xcframework" "$STAGING_DIR/ios/Frameworks/"
fi

# Copy example app
echo "Copying example app..."
mkdir -p "$STAGING_DIR/example/lib"
cp "$FLUTTER_DIR/example/pubspec.yaml" "$STAGING_DIR/example/"
cp "$FLUTTER_DIR/example/lib/main.dart" "$STAGING_DIR/example/lib/"

# Create LICENSE
cat > "$STAGING_DIR/LICENSE" << 'EOF'
Copyright (c) 2025 PayMedia (Pvt) Ltd. All rights reserved.

This software is proprietary and confidential. Unauthorized copying,
distribution, modification, or use of this software, via any medium,
is strictly prohibited.

The PMSS SDK is licensed per-application via activation tokens issued
through the PMSS Admin Console. Contact engineering@paymedia.lk for
licensing inquiries.
EOF

# Create ZIP archive
echo ""
echo -e "${YELLOW}Creating distribution archive...${NC}"
cd "$DIST_DIR/staging"
zip -r "$DIST_DIR/$PACKAGE_NAME.zip" "$PACKAGE_NAME/" -x "*.DS_Store" > /dev/null

# Summary
echo ""
echo -e "${GREEN}Distribution package created:${NC}"
echo ""
ls -lh "$DIST_DIR/$PACKAGE_NAME.zip"
echo ""
echo -e "${GREEN}Contents:${NC}"
cd "$STAGING_DIR" && find . -type f | sort | while read f; do
    SIZE=$(du -h "$f" | cut -f1 | xargs)
    echo "  $f ($SIZE)"
done

echo ""
echo -e "${YELLOW}What developers receive:${NC}"
echo "  - Dart source (thin bridge — no security logic)"
echo "  - Android AARs (R8 obfuscated, no source)"
echo "  - iOS XCFramework (compiled + stripped, no source)"
echo "  - Integration guide (PDF + Markdown)"
echo "  - Example app"
echo ""
echo -e "${YELLOW}What developers DO NOT receive:${NC}"
echo "  - Native Kotlin source code"
echo "  - Native Swift source code"
echo "  - Native C/assembly source code"
echo "  - ProGuard rules"
echo "  - Internal detection logic"

# Clean staging
rm -rf "$DIST_DIR/staging"
