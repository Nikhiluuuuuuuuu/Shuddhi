#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.5.0}"
VERSION="${VERSION#v}"
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
ANDROID_DIR="$REPO_ROOT/mobile/android"
DIST_DIR="$REPO_ROOT/dist"

mkdir -p "$DIST_DIR"

SDK_ROOT="${ANDROID_HOME:-${ANDROID_SDK_ROOT:-/usr/local/lib/android/sdk}}"
NDK_ROOT="${ANDROID_NDK_HOME:-}"
if [ -z "$NDK_ROOT" ] && [ -d "$SDK_ROOT/ndk" ]; then
  NDK_VER="$(ls -1 "$SDK_ROOT/ndk" | sort -V | tail -n 1)"
  NDK_ROOT="$SDK_ROOT/ndk/$NDK_VER"
fi
if [ -z "$NDK_ROOT" ] || [ ! -d "$NDK_ROOT" ]; then
  echo "Android NDK not found under $SDK_ROOT/ndk" >&2
  exit 1
fi

HOST_OS="$(uname -s | tr '[:upper:]' '[:lower:]')"
PREBUILT_TAG="${HOST_OS}-x86_64"
TOOLCHAIN_BIN="$NDK_ROOT/toolchains/llvm/prebuilt/$PREBUILT_TAG/bin"

export CC_aarch64_linux_android="$TOOLCHAIN_BIN/aarch64-linux-android26-clang"
export AR_aarch64_linux_android="$TOOLCHAIN_BIN/llvm-ar"
export CARGO_TARGET_AARCH64_LINUX_ANDROID_LINKER="$TOOLCHAIN_BIN/aarch64-linux-android26-clang"

export CC_armv7_linux_androideabi="$TOOLCHAIN_BIN/armv7a-linux-androideabi26-clang"
export AR_armv7_linux_androideabi="$TOOLCHAIN_BIN/llvm-ar"
export CARGO_TARGET_ARMV7_LINUX_ANDROIDEABI_LINKER="$TOOLCHAIN_BIN/armv7a-linux-androideabi26-clang"

export CC_x86_64_linux_android="$TOOLCHAIN_BIN/x86_64-linux-android26-clang"
export AR_x86_64_linux_android="$TOOLCHAIN_BIN/llvm-ar"
export CARGO_TARGET_X86_64_LINUX_ANDROID_LINKER="$TOOLCHAIN_BIN/x86_64-linux-android26-clang"

cd "$REPO_ROOT"
cargo build --release --locked -p shuddhi-ffi
cargo build --release --locked -p shuddhi-ffi --target aarch64-linux-android
cargo build --release --locked -p shuddhi-ffi --target armv7-linux-androideabi
cargo build --release --locked -p shuddhi-ffi --target x86_64-linux-android

HOST_FFI_DIR="${CARGO_TARGET_DIR:-$REPO_ROOT/target}/release"

JNI_DIR="$ANDROID_DIR/app/src/main/jniLibs"
rm -rf "$JNI_DIR"
mkdir -p "$JNI_DIR/arm64-v8a" "$JNI_DIR/armeabi-v7a" "$JNI_DIR/x86_64"
cp "target/aarch64-linux-android/release/libshuddhi_ffi.so" "$JNI_DIR/arm64-v8a/libshuddhi_ffi.so"
cp "target/armv7-linux-androideabi/release/libshuddhi_ffi.so" "$JNI_DIR/armeabi-v7a/libshuddhi_ffi.so"
cp "target/x86_64-linux-android/release/libshuddhi_ffi.so" "$JNI_DIR/x86_64/libshuddhi_ffi.so"

KT_OUT="$ANDROID_DIR/app/src/main/java"
rm -rf "$KT_OUT/uniffi"
cargo run --manifest-path tools/uniffi-bindgen/Cargo.toml --release -- generate \
  --library "target/aarch64-linux-android/release/libshuddhi_ffi.so" \
  --language kotlin \
  --no-format \
  --out-dir "$KT_OUT"

cd "$ANDROID_DIR"
export ANDROID_HOME="$SDK_ROOT"
export ANDROID_SDK_ROOT="$SDK_ROOT"
gradle --no-daemon testDebugUnitTest -PshuddhiVersion="$VERSION" -PshuddhiHostFfiDir="$HOST_FFI_DIR"
gradle --no-daemon assembleRelease -PshuddhiVersion="$VERSION"

APK_OUT="$ANDROID_DIR/app/build/outputs/apk/release/app-release.apk"
if [ ! -f "$APK_OUT" ]; then
  APK_OUT="$ANDROID_DIR/app/build/outputs/apk/release/app-release-unsigned.apk"
fi
cp "$APK_OUT" "$DIST_DIR/Shuddhi-${VERSION}-android-universal.apk"

SDK_STAGE="$DIST_DIR/shuddhi-android-sdk-${VERSION}"
rm -rf "$SDK_STAGE"
mkdir -p "$SDK_STAGE/jniLibs" "$SDK_STAGE/kotlin"
cp -R "$JNI_DIR/." "$SDK_STAGE/jniLibs/"
cp -R "$KT_OUT/uniffi" "$SDK_STAGE/kotlin/"
cp "$ANDROID_DIR/AndroidManifest.xml" "$SDK_STAGE/" 2>/dev/null || cp "$ANDROID_DIR/app/src/main/AndroidManifest.xml" "$SDK_STAGE/"
(cd "$DIST_DIR" && zip -r "Shuddhi-${VERSION}-android-ffi-sdk.zip" "shuddhi-android-sdk-${VERSION}")
rm -rf "$SDK_STAGE"

echo "Built Android APK and FFI SDK in $DIST_DIR"
