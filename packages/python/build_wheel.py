#!/usr/bin/env python3
"""Builds self-contained platform wheels for `shuddhi` bundling the native `shuddhi_ffi` binary."""

from __future__ import annotations

import argparse
import os
from pathlib import Path
import shutil
import subprocess
import sys
import zipfile


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--lib", required=True, help="Path to shuddhi_ffi.dll / .so / .dylib")
    parser.add_argument(
        "--plat-name",
        default="",
        help="Optional PEP 427 platform tag (e.g. win_amd64, manylinux_2_17_x86_64, macosx_11_0_universal2)",
    )
    parser.add_argument("--outdir", required=True, help="Output directory for the built .whl")
    args = parser.parse_args()

    lib_path = Path(args.lib).resolve()
    if not lib_path.is_file():
        raise FileNotFoundError(f"Native FFI library not found: {lib_path}")

    py_root = Path(__file__).resolve().parent
    pkg_dir = py_root / "shuddhi"
    outdir = Path(args.outdir).resolve()
    outdir.mkdir(parents=True, exist_ok=True)

    staged = pkg_dir / lib_path.name
    shutil.copy2(lib_path, staged)
    try:
        env = os.environ.copy()
        if args.plat_name:
            env["SHUDDHI_PLAT_NAME"] = args.plat_name
        cmd = [sys.executable, "setup.py", "bdist_wheel", "--dist-dir", str(outdir)]
        if args.plat_name:
            cmd.extend(["--plat-name", args.plat_name])
        subprocess.run(cmd, cwd=str(py_root), env=env, check=True)
    finally:
        if staged.exists():
            staged.unlink()
        for temp_dir in (py_root / "build", py_root / "shuddhi.egg-info"):
            if temp_dir.exists():
                shutil.rmtree(temp_dir, ignore_errors=True)

    built_wheels = sorted(outdir.glob("*.whl"), key=lambda p: p.stat().st_mtime, reverse=True)
    if not built_wheels:
        raise RuntimeError("No wheel produced by setup.py bdist_wheel")
    whl = built_wheels[0]
    with zipfile.ZipFile(whl, "r") as zf:
        names = zf.namelist()
    expected_suffix = f"shuddhi/{lib_path.name}"
    if not any(n == expected_suffix or n.endswith(f"/{expected_suffix}") for n in names):
        raise RuntimeError(f"Wheel {whl.name} missing bundled native library {expected_suffix} in {names}")
    print(f"Verified self-contained wheel: {whl.name} (includes {expected_suffix})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
