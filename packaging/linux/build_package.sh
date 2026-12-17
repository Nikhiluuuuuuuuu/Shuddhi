#!/usr/bin/env bash
set -euo pipefail

VERSION="${1:-0.3.0}"
VERSION="${VERSION#v}"
TARGET="${2:-}"
REPO_ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
DIST_DIR="$REPO_ROOT/dist"

cd "$REPO_ROOT"
mkdir -p "$DIST_DIR"

if [ -n "$TARGET" ]; then
  cargo build --release --locked --target "$TARGET"
  BIN_PATH="$REPO_ROOT/target/$TARGET/release/shuddhi"
  case "$TARGET" in
    aarch64-*) ARCH="aarch64"; DEB_ARCH="arm64"; RPM_ARCH="aarch64"; TAR_ARCH="arm64" ;;
    x86_64-*)  ARCH="x86_64";  DEB_ARCH="amd64"; RPM_ARCH="x86_64";  TAR_ARCH="x64" ;;
    *)         ARCH="$TARGET"; DEB_ARCH="$TARGET"; RPM_ARCH="$TARGET"; TAR_ARCH="$TARGET" ;;
  esac
else
  cargo build --release --locked
  BIN_PATH="$REPO_ROOT/target/release/shuddhi"
  ARCH="$(uname -m)"
  if [ "$ARCH" = "aarch64" ] || [ "$ARCH" = "arm64" ]; then
    DEB_ARCH="arm64"; RPM_ARCH="aarch64"; TAR_ARCH="arm64"
  else
    DEB_ARCH="amd64"; RPM_ARCH="x86_64"; TAR_ARCH="x64"
  fi
fi

# 1. Portable Linux tarball with install.sh (works across Arch, NixOS, Alpine, Fedora, Ubuntu, headless servers)
TAR_NAME="shuddhi-${VERSION}-linux-${TAR_ARCH}"
TAR_STAGE="$DIST_DIR/${TAR_NAME}"
rm -rf "$TAR_STAGE"
mkdir -p "$TAR_STAGE"
cp "$BIN_PATH" "$TAR_STAGE/shuddhi"
cp "assets/icons/shuddhi.png" "$TAR_STAGE/shuddhi.png"
cp "packaging/linux/install.sh" "$TAR_STAGE/install.sh"
cp "LICENSE" "$TAR_STAGE/LICENSE"
cp "README.md" "$TAR_STAGE/README.md"
chmod +x "$TAR_STAGE/shuddhi" "$TAR_STAGE/install.sh"
tar -czf "$DIST_DIR/${TAR_NAME}.tar.gz" -C "$DIST_DIR" "$TAR_NAME"
rm -rf "$TAR_STAGE"

# 2. Native .deb package (Debian, Ubuntu 20.04/22.04/24.04+, Pop!_OS, Linux Mint, Kali)
if command -v dpkg-deb >/dev/null 2>&1; then
  DEB_ROOT="$DIST_DIR/deb_stage_${DEB_ARCH}"
  rm -rf "$DEB_ROOT"
  mkdir -p \
    "$DEB_ROOT/DEBIAN" \
    "$DEB_ROOT/usr/bin" \
    "$DEB_ROOT/usr/lib/systemd/user" \
    "$DEB_ROOT/etc/xdg/autostart" \
    "$DEB_ROOT/usr/share/applications" \
    "$DEB_ROOT/usr/share/icons/hicolor/256x256/apps"

  cp "$BIN_PATH" "$DEB_ROOT/usr/bin/shuddhi"
  chmod 0755 "$DEB_ROOT/usr/bin/shuddhi"
  cp "assets/icons/shuddhi.png" "$DEB_ROOT/usr/share/icons/hicolor/256x256/apps/shuddhi.png"

  sed 's|%h/.local/bin/shuddhi daemon|/usr/bin/shuddhi daemon|g' \
    "packaging/linux/shuddhi.service" > "$DEB_ROOT/usr/lib/systemd/user/shuddhi.service"

  cat > "$DEB_ROOT/etc/xdg/autostart/shuddhi.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Shuddhi
Exec=/usr/bin/shuddhi daemon
Icon=shuddhi
Terminal=false
Hidden=false
NoDisplay=true
X-GNOME-Autostart-enabled=true
EOF

  cat > "$DEB_ROOT/usr/share/applications/shuddhi.desktop" <<'EOF'
[Desktop Entry]
Type=Application
Name=Shuddhi
Comment=Intelligent clipboard URL privacy tray utility
Exec=/usr/bin/shuddhi daemon
Icon=shuddhi
Terminal=false
Categories=Utility;Security;
EOF

  cat > "$DEB_ROOT/DEBIAN/control" <<EOF
Package: shuddhi
Version: ${VERSION}
Section: utils
Priority: optional
Architecture: ${DEB_ARCH}
Depends: libc6, libgtk-3-0t64 | libgtk-3-0
Recommends: libayatana-appindicator3-1 | libappindicator3-1, libxdo3
Maintainer: Nikhil Sai Pagidimarri <nikhilsai384@gmail.com>
Homepage: https://github.com/Nikhiluuuuuuuuu/shuddhi
Description: Zero-config intelligent system tray URL purifier and CLI.
EOF

  dpkg-deb --build "$DEB_ROOT" "$DIST_DIR/shuddhi_${VERSION}_linux_${DEB_ARCH}.deb"
  rm -rf "$DEB_ROOT"
fi

# 3. Native .rpm package (Fedora, RHEL, Rocky, AlmaLinux, openSUSE)
if command -v rpmbuild >/dev/null 2>&1; then
  RPM_TOP="$DIST_DIR/rpmbuild_${RPM_ARCH}"
  rm -rf "$RPM_TOP"
  mkdir -p "$RPM_TOP"/{BUILD,RPMS,SOURCES,SPECS,SRPMS}

  cat > "$RPM_TOP/SPECS/shuddhi.spec" <<EOF
Name:           shuddhi
Version:        ${VERSION}
Release:        1%{?dist}
Summary:        Zero-config intelligent system tray URL purifier and CLI
License:        MIT
URL:            https://github.com/Nikhiluuuuuuuuu/shuddhi
BuildArch:      ${RPM_ARCH}

%define _build_id_links none

%description
Ultra-lightweight Rust clipboard URL sanitizer and hidden tray daemon that
automatically strips tracking parameters and redirect wrappers in microseconds.

%install
mkdir -p %{buildroot}/usr/bin
mkdir -p %{buildroot}/usr/lib/systemd/user
mkdir -p %{buildroot}/etc/xdg/autostart
mkdir -p %{buildroot}/usr/share/applications
mkdir -p %{buildroot}/usr/share/icons/hicolor/256x256/apps

install -m 0755 "${BIN_PATH}" %{buildroot}/usr/bin/shuddhi
install -m 0644 "${REPO_ROOT}/assets/icons/shuddhi.png" %{buildroot}/usr/share/icons/hicolor/256x256/apps/shuddhi.png
sed 's|%h/.local/bin/shuddhi daemon|/usr/bin/shuddhi daemon|g' \
  "${REPO_ROOT}/packaging/linux/shuddhi.service" > %{buildroot}/usr/lib/systemd/user/shuddhi.service

cat > %{buildroot}/etc/xdg/autostart/shuddhi.desktop <<'DESK'
[Desktop Entry]
Type=Application
Name=Shuddhi
Exec=/usr/bin/shuddhi daemon
Icon=shuddhi
Terminal=false
Hidden=false
NoDisplay=true
X-GNOME-Autostart-enabled=true
DESK

cat > %{buildroot}/usr/share/applications/shuddhi.desktop <<'APP'
[Desktop Entry]
Type=Application
Name=Shuddhi
Comment=Intelligent clipboard URL privacy tray utility
Exec=/usr/bin/shuddhi daemon
Icon=shuddhi
Terminal=false
Categories=Utility;Security;
APP

%files
/usr/bin/shuddhi
/usr/lib/systemd/user/shuddhi.service
/etc/xdg/autostart/shuddhi.desktop
/usr/share/applications/shuddhi.desktop
/usr/share/icons/hicolor/256x256/apps/shuddhi.png
EOF

  rpmbuild --define "_topdir ${RPM_TOP}" --target "${RPM_ARCH}" -bb "$RPM_TOP/SPECS/shuddhi.spec"
  find "$RPM_TOP/RPMS" -name '*.rpm' -exec cp {} "$DIST_DIR/shuddhi-${VERSION}-1.${RPM_ARCH}.rpm" \;
  rm -rf "$RPM_TOP"
fi

echo "Built Linux (${ARCH}) packages in $DIST_DIR"
