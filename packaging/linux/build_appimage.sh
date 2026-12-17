#!/usr/bin/env bash
set -euo pipefail

# Builds a self-contained AppImage bundle for Shuddhi on Linux x86_64 / aarch64.
# Note: Under sandboxed Wayland portals (Flatpak/restricted AppImage containers), global clipboard
# monitoring requires either `ext-data-control-v1` / `zwlr-data-control-manager-v1` socket access
# or OS Link-Broker mode (`shuddhi link-broker enable`).

VERSION="${1:-0.4.1}"
VERSION="${VERSION#v}"
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DIST_DIR="$REPO_ROOT/dist"
ARCH="$(uname -m)"
APPDIR="$DIST_DIR/Shuddhi.AppDir"

cd "$REPO_ROOT"
cargo build --release --locked

rm -rf "$APPDIR"
mkdir -p "$APPDIR/usr/bin" "$APPDIR/usr/share/applications" "$APPDIR/usr/share/icons/hicolor/256x256/apps"
cp "target/release/shuddhi" "$APPDIR/usr/bin/shuddhi"
chmod 0755 "$APPDIR/usr/bin/shuddhi"
cp "assets/icons/shuddhi.png" "$APPDIR/usr/share/icons/hicolor/256x256/apps/shuddhi.png"
cp "assets/icons/shuddhi.png" "$APPDIR/shuddhi.png"

cat > "$APPDIR/AppRun" <<'EOF'
#!/usr/bin/env bash
HERE="$(dirname "$(readlink -f "$0")")"
exec "$HERE/usr/bin/shuddhi" "$@"
EOF
chmod 0755 "$APPDIR/AppRun"

cat > "$APPDIR/shuddhi.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Shuddhi
Comment=Intelligent URL privacy tray utility & link broker
Exec=shuddhi daemon
Icon=shuddhi
Terminal=false
Categories=Utility;Security;
EOF
cp "$APPDIR/shuddhi.desktop" "$APPDIR/usr/share/applications/shuddhi.desktop"

if command -v appimagetool >/dev/null 2>&1; then
  ARCH="$ARCH" appimagetool "$APPDIR" "$DIST_DIR/Shuddhi-${VERSION}-linux-${ARCH}.AppImage"
  echo "Built AppImage: $DIST_DIR/Shuddhi-${VERSION}-linux-${ARCH}.AppImage"
else
  echo "Staged AppDir at $APPDIR (install appimagetool to package final .AppImage)"
fi
