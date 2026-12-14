#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
APP_DEST="$HOME/Applications"
BIN_DEST="$HOME/.local/bin"

mkdir -p "$APP_DEST" "$BIN_DEST"
rm -rf "$APP_DEST/Shuddhi.app"
cp -R "$SCRIPT_DIR/Shuddhi.app" "$APP_DEST/Shuddhi.app"
chmod +x "$APP_DEST/Shuddhi.app/Contents/MacOS/shuddhi"
ln -sf "$APP_DEST/Shuddhi.app/Contents/MacOS/shuddhi" "$BIN_DEST/shuddhi"

if command -v codesign >/dev/null 2>&1; then
  codesign --force --deep --sign - "$APP_DEST/Shuddhi.app" || true
fi

"$APP_DEST/Shuddhi.app/Contents/MacOS/shuddhi" install
echo "Shuddhi installed! Ensure $BIN_DEST is in your PATH (e.g., export PATH=\"\$HOME/.local/bin:\$PATH\")."
