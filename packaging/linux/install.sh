#!/usr/bin/env bash
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
BIN_DEST="$HOME/.local/bin"
ICON_DEST="${XDG_DATA_HOME:-$HOME/.local/share}/icons/hicolor/256x256/apps"

mkdir -p "$BIN_DEST" "$ICON_DEST"
cp "$SCRIPT_DIR/shuddhi" "$BIN_DEST/shuddhi"
chmod +x "$BIN_DEST/shuddhi"
if [ -f "$SCRIPT_DIR/shuddhi.png" ]; then
  cp "$SCRIPT_DIR/shuddhi.png" "$ICON_DEST/shuddhi.png"
fi

"$BIN_DEST/shuddhi" install
echo "Shuddhi installed! Ensure $BIN_DEST is in your PATH (e.g., export PATH=\"\$HOME/.local/bin:\$PATH\")."
