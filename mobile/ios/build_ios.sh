#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.4.1}"
VERSION="${VERSION#v}"
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IOS_DIR="$REPO_ROOT/mobile/ios"
DIST_DIR="$REPO_ROOT/dist"

mkdir -p "$DIST_DIR"
cd "$REPO_ROOT"

cargo build --release --locked -p shuddhi-ffi --target aarch64-apple-ios
cargo build --release --locked -p shuddhi-ffi --target aarch64-apple-ios-sim
cargo build --release --locked -p shuddhi-ffi --target x86_64-apple-ios

GEN_DIR="$IOS_DIR/Generated"
rm -rf "$GEN_DIR" "$IOS_DIR/ShuddhiFFI.xcframework" "$IOS_DIR/build"
mkdir -p "$GEN_DIR"

cargo run --manifest-path tools/uniffi-bindgen/Cargo.toml --release -- generate \
  --library "target/aarch64-apple-ios/release/libshuddhi_ffi.a" \
  --language swift \
  --no-format \
  --out-dir "$GEN_DIR"

DEV_HDR="$IOS_DIR/build/headers-device"
SIM_HDR="$IOS_DIR/build/headers-sim"
mkdir -p "$DEV_HDR" "$SIM_HDR"
cp "$GEN_DIR/shuddhi_ffiFFI.h" "$DEV_HDR/"
cp "$GEN_DIR/shuddhi_ffiFFI.modulemap" "$DEV_HDR/module.modulemap"
cp "$GEN_DIR/shuddhi_ffiFFI.h" "$SIM_HDR/"
cp "$GEN_DIR/shuddhi_ffiFFI.modulemap" "$SIM_HDR/module.modulemap"

SIM_FAT="$IOS_DIR/build/libshuddhi_ffi_sim.a"
lipo -create \
  "target/aarch64-apple-ios-sim/release/libshuddhi_ffi.a" \
  "target/x86_64-apple-ios/release/libshuddhi_ffi.a" \
  -output "$SIM_FAT"

xcodebuild -create-xcframework \
  -library "target/aarch64-apple-ios/release/libshuddhi_ffi.a" -headers "$DEV_HDR" \
  -library "$SIM_FAT" -headers "$SIM_HDR" \
  -output "$IOS_DIR/ShuddhiFFI.xcframework"

cd "$IOS_DIR"
xcodegen generate

DERIVED="$IOS_DIR/build/DerivedData"
xcodebuild \
  -project "Shuddhi.xcodeproj" \
  -scheme "Shuddhi" \
  -configuration Release \
  -sdk iphoneos \
  -derivedDataPath "$DERIVED" \
  MARKETING_VERSION="$VERSION" \
  CODE_SIGN_IDENTITY="" \
  CODE_SIGNING_REQUIRED=NO \
  CODE_SIGNING_ALLOWED=NO \
  build

APP_PATH="$DERIVED/Build/Products/Release-iphoneos/Shuddhi.app"
PAYLOAD_DIR="$IOS_DIR/build/ipa/Payload"
rm -rf "$PAYLOAD_DIR"
mkdir -p "$PAYLOAD_DIR"
cp -R "$APP_PATH" "$PAYLOAD_DIR/Shuddhi.app"
(cd "$IOS_DIR/build/ipa" && zip -r "$DIST_DIR/Shuddhi-${VERSION}-ios-unsigned.ipa" Payload)

SDK_STAGE="$DIST_DIR/shuddhi-ios-sdk-${VERSION}"
rm -rf "$SDK_STAGE"
mkdir -p "$SDK_STAGE"
cp -R ShuddhiFFI.xcframework Package.swift project.yml App ShareExtension SafariExtension Shortcuts Generated "$SDK_STAGE/"
(cd "$DIST_DIR" && zip -r "Shuddhi-${VERSION}-ios-xcframework-swift.zip" "shuddhi-ios-sdk-${VERSION}")
rm -rf "$SDK_STAGE" "$IOS_DIR/build"

echo "Built iOS unsigned IPA and XCFramework SDK in $DIST_DIR"
