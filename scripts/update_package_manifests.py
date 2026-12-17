#!/usr/bin/env python3
"""Updates Winget, Scoop, and Homebrew manifests cleanly from a real SHA256SUMS.txt file."""

from __future__ import annotations

import argparse
from pathlib import Path
import re


def parse_sums(sums_path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    for line in sums_path.read_text(encoding="utf-8").splitlines():
        parts = line.strip().split()
        if len(parts) >= 2:
            digest = parts[0].strip().lower()
            name = Path(parts[-1].lstrip("*")).name
            if len(digest) == 64:
                out[name] = digest
    return out


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--version", required=True, help="Release version (e.g. 0.5.0)")
    parser.add_argument("--sha256sums", required=True, help="Path to SHA256SUMS.txt")
    args = parser.parse_args()

    version = args.version.strip().lstrip("v")
    sums = parse_sums(Path(args.sha256sums))
    repo_root = Path(__file__).resolve().parent.parent

    x64_setup = f"Shuddhi-Setup-{version}-windows-x64.exe"
    arm64_setup = f"Shuddhi-Setup-{version}-windows-arm64.exe"
    x64_zip = f"shuddhi-{version}-windows-x64-portable.zip"
    arm64_zip = f"shuddhi-{version}-windows-arm64-portable.zip"
    mac_pkg = f"Shuddhi-Setup-{version}-macos-universal.pkg"

    winget_path = repo_root / "packaging" / "winget" / "Shuddhi.yaml"
    winget = winget_path.read_text(encoding="utf-8")
    winget = re.sub(r"PackageVersion: .*", f"PackageVersion: {version}", winget)
    if x64_setup in sums:
        winget = winget.replace(
            winget.split("Architecture: x64")[1].split("InstallerSha256:")[1].splitlines()[0],
            f" {sums[x64_setup].upper()}",
            1,
        )
    if arm64_setup in sums:
        winget = winget.replace(
            winget.split("Architecture: arm64")[1].split("InstallerSha256:")[1].splitlines()[0],
            f" {sums[arm64_setup].upper()}",
            1,
        )
    winget = re.sub(r"releases/download/v[^/]+/Shuddhi-Setup-[^-\s]+-windows", f"releases/download/v{version}/Shuddhi-Setup-{version}-windows", winget)
    winget_path.write_text(winget, encoding="utf-8")

    scoop_path = repo_root / "packaging" / "scoop" / "shuddhi.json"
    scoop = scoop_path.read_text(encoding="utf-8")
    scoop = re.sub(r'"version":\s*"[^"]+"', f'"version": "{version}"', scoop)
    scoop = re.sub(r"releases/download/v[^/]+/shuddhi-[^-\s]+-windows", f"releases/download/v{version}/shuddhi-{version}-windows", scoop)
    if x64_zip in sums:
        scoop = re.sub(r'("64bit":\s*\{[^}]*"hash":\s*")[^"]+"', rf'\g<1>{sums[x64_zip]}"', scoop, flags=re.S)
    if arm64_zip in sums:
        scoop = re.sub(r'("arm64":\s*\{[^}]*"hash":\s*")[^"]+"', rf'\g<1>{sums[arm64_zip]}"', scoop, flags=re.S)
    scoop_path.write_text(scoop, encoding="utf-8")

    brew_path = repo_root / "packaging" / "homebrew" / "shuddhi.rb"
    brew = brew_path.read_text(encoding="utf-8")
    brew = re.sub(r'version\s+"[^"]+"', f'version "{version}"', brew)
    if mac_pkg in sums:
        brew = re.sub(r'sha256\s+"[^"]+"', f'sha256 "{sums[mac_pkg]}"', brew)
    brew_path.write_text(brew, encoding="utf-8")

    print(f"Updated package manager manifests cleanly for v{version}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
