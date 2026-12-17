#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.4.1}"
VERSION="${VERSION#v}"
TARGET="${2:-}"
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DIST_DIR="$REPO_ROOT/dist"

cd "$REPO_ROOT"
mkdir -p "$DIST_DIR"

build_macos_binary() {
  local rust_target="$1"
  cargo build --release --locked --target "$rust_target" >&2
  echo "$REPO_ROOT/target/$rust_target/release/shuddhi"
}

if [ "$TARGET" = "universal" ] || [ "$TARGET" = "universal-apple-darwin" ]; then
  ARCH_LABEL="universal"
  ARM_BIN="$(build_macos_binary aarch64-apple-darwin)"
  X64_BIN="$(build_macos_binary x86_64-apple-darwin)"
  BIN_PATH="$DIST_DIR/shuddhi-universal-bin"
  lipo -create -output "$BIN_PATH" "$ARM_BIN" "$X64_BIN"
  chmod +x "$BIN_PATH"
elif [ -n "$TARGET" ]; then
  case "$TARGET" in
    aarch64-apple-darwin) ARCH_LABEL="arm64" ;;
    x86_64-apple-darwin)  ARCH_LABEL="x64" ;;
    *)                    ARCH_LABEL="$TARGET" ;;
  esac
  BIN_PATH="$(build_macos_binary "$TARGET")"
else
  RAW_ARCH="$(uname -m)"
  if [ "$RAW_ARCH" = "x86_64" ]; then
    ARCH_LABEL="x64"
  elif [ "$RAW_ARCH" = "arm64" ] || [ "$RAW_ARCH" = "aarch64" ]; then
    ARCH_LABEL="arm64"
  else
    ARCH_LABEL="$RAW_ARCH"
  fi
  cargo build --release --locked >&2
  BIN_PATH="$REPO_ROOT/target/release/shuddhi"
fi

APP_BUNDLE="$DIST_DIR/Shuddhi.app"
rm -rf "$APP_BUNDLE"
mkdir -p "$APP_BUNDLE/Contents/MacOS" "$APP_BUNDLE/Contents/Resources"

cp "$BIN_PATH" "$APP_BUNDLE/Contents/MacOS/shuddhi"
sed -E "s|<string>[0-9]+\.[0-9]+\.[0-9]+</string>|<string>${VERSION}</string>|g" \
  "$REPO_ROOT/packaging/macos/Info.plist" > "$APP_BUNDLE/Contents/Info.plist"
chmod +x "$APP_BUNDLE/Contents/MacOS/shuddhi"

if [ "$ARCH_LABEL" = "universal" ]; then
  rm -f "$BIN_PATH"
fi

if command -v sips >/dev/null 2>&1; then
  sips -s format icns "assets/icons/shuddhi.png" --out "$APP_BUNDLE/Contents/Resources/shuddhi.icns" >/dev/null 2>&1 || true
fi

if command -v codesign >/dev/null 2>&1; then
  SIGN_ID="${APPLE_DEV_ID_IDENTITY:--}"
  codesign --force --deep --options runtime --entitlements "$REPO_ROOT/packaging/macos/entitlements.plist" --sign "$SIGN_ID" "$APP_BUNDLE" || true
fi

STAGE_DIR="$DIST_DIR/macos_stage_${ARCH_LABEL}"
rm -rf "$STAGE_DIR"
mkdir -p "$STAGE_DIR/Applications" "$STAGE_DIR/usr/local/bin"
cp -R "$APP_BUNDLE" "$STAGE_DIR/Applications/Shuddhi.app"
ln -sf "/Applications/Shuddhi.app/Contents/MacOS/shuddhi" "$STAGE_DIR/usr/local/bin/shuddhi"

if command -v pkgbuild >/dev/null 2>&1; then
  SCRIPTS_DIR="$DIST_DIR/macos_scripts_${ARCH_LABEL}"
  rm -rf "$SCRIPTS_DIR"
  mkdir -p "$SCRIPTS_DIR"
  cat > "$SCRIPTS_DIR/postinstall" <<'EOF'
#!/bin/sh
CONSOLE_USER=$(stat -f "%Su" /dev/console)
if [ -n "$CONSOLE_USER" ] && [ "$CONSOLE_USER" != "root" ]; then
  su - "$CONSOLE_USER" -c "/Applications/Shuddhi.app/Contents/MacOS/shuddhi install" || true
fi
exit 0
EOF
  chmod +x "$SCRIPTS_DIR/postinstall"

  pkgbuild \
    --root "$STAGE_DIR" \
    --scripts "$SCRIPTS_DIR" \
    --identifier "dev.shuddhi.pkg" \
    --version "$VERSION" \
    "$DIST_DIR/Shuddhi-Setup-${VERSION}-macos-${ARCH_LABEL}.pkg"
  rm -rf "$SCRIPTS_DIR"
fi

TAR_STAGE="$DIST_DIR/shuddhi-${VERSION}-macos-${ARCH_LABEL}"
rm -rf "$TAR_STAGE"
mkdir -p "$TAR_STAGE"
cp -R "$APP_BUNDLE" "$TAR_STAGE/Shuddhi.app"
cp "packaging/macos/install.sh" "$TAR_STAGE/install.sh"
cp "LICENSE" "$TAR_STAGE/LICENSE"
cp "README.md" "$TAR_STAGE/README.md"
chmod +x "$TAR_STAGE/install.sh"
tar -czf "$DIST_DIR/shuddhi-${VERSION}-macos-${ARCH_LABEL}.tar.gz" -C "$DIST_DIR" "shuddhi-${VERSION}-macos-${ARCH_LABEL}"

rm -rf "$STAGE_DIR" "$TAR_STAGE" "$APP_BUNDLE"
echo "Built macOS (${ARCH_LABEL}) packages in $DIST_DIR"
