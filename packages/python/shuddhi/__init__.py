"""Python SDK bindings for Shuddhi powered by native `shuddhi_ffi` C-ABI (or CLI fallback)."""

from __future__ import annotations

import ctypes
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
from typing import Any, Optional

__version__ = "0.4.0"
__all__ = ["clean_url", "clean_text", "ShuddhiError"]


class ShuddhiError(ValueError):
    """Raised when an input URL is invalid or purification fails."""


def _find_native_library() -> Optional[Path]:
    env_path = os.environ.get("SHUDDHI_FFI_LIB")
    if env_path and Path(env_path).is_file():
        return Path(env_path)

    if sys.platform == "win32":
        names = ["shuddhi_ffi.dll"]
    elif sys.platform == "darwin":
        names = ["libshuddhi_ffi.dylib"]
    else:
        names = ["libshuddhi_ffi.so"]

    pkg_dir = Path(__file__).resolve().parent
    repo_root = pkg_dir.parent.parent.parent
    search_dirs = [
        pkg_dir,
        repo_root / "target" / "release",
        repo_root / "target" / "debug",
    ]
    for d in search_dirs:
        for name in names:
            cand = d / name
            if cand.is_file():
                return cand
    return None


class _NativeBridge:
    def __init__(self, lib_path: Path) -> None:
        self._lib = ctypes.CDLL(str(lib_path))
        self._lib.shuddhi_clean_url_json.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        self._lib.shuddhi_clean_url_json.restype = ctypes.c_void_p
        self._lib.shuddhi_clean_text_json.argtypes = [ctypes.c_char_p, ctypes.c_char_p]
        self._lib.shuddhi_clean_text_json.restype = ctypes.c_void_p
        self._lib.shuddhi_free_c_string.argtypes = [ctypes.c_void_p]
        self._lib.shuddhi_free_c_string.restype = None

    def call_url(self, raw_url: str, preset: str) -> dict[str, Any]:
        ptr = self._lib.shuddhi_clean_url_json(
            raw_url.encode("utf-8"), preset.encode("utf-8")
        )
        return self._consume(ptr)

    def call_text(self, raw_text: str, preset: str) -> dict[str, Any]:
        ptr = self._lib.shuddhi_clean_text_json(
            raw_text.encode("utf-8"), preset.encode("utf-8")
        )
        return self._consume(ptr)

    def _consume(self, ptr: int) -> dict[str, Any]:
        if not ptr:
            raise ShuddhiError("Null response pointer from shuddhi_ffi")
        try:
            raw = ctypes.cast(ptr, ctypes.c_char_p).value
            decoded = raw.decode("utf-8") if raw else "{}"
            payload = json.loads(decoded)
        finally:
            self._lib.shuddhi_free_c_string(ptr)
        if not payload.get("ok"):
            raise ShuddhiError(payload.get("error", "Unknown Shuddhi FFI error"))
        return payload["outcome"]


_BRIDGE: Optional[_NativeBridge] = None


def _get_bridge() -> Optional[_NativeBridge]:
    global _BRIDGE
    if _BRIDGE is None:
        lib = _find_native_library()
        if lib is not None:
            _BRIDGE = _NativeBridge(lib)
    return _BRIDGE


def clean_url(url: str, preset: str = "balanced") -> dict[str, Any]:
    """Purify a single URL offline and return structured `CleaningOutcome` dictionary."""
    bridge = _get_bridge()
    if bridge is not None:
        return bridge.call_url(url, preset)

    bin_path = shutil.which("shuddhi")
    if not bin_path:
        raise ShuddhiError("Neither shuddhi_ffi native library nor `shuddhi` CLI binary found")
    out = subprocess.check_output(
        [bin_path, "clean", "--offline", "--json", url],
        text=True,
        encoding="utf-8",
    )
    data = json.loads(out)
    reports = data.get("reports") or []
    return reports[0] if reports else data


def clean_text(text: str, preset: str = "balanced") -> dict[str, Any]:
    """Scan arbitrary text and clean all embedded HTTP/HTTPS URLs offline."""
    bridge = _get_bridge()
    if bridge is not None:
        return bridge.call_text(text, preset)

    bin_path = shutil.which("shuddhi")
    if not bin_path:
        raise ShuddhiError("Neither shuddhi_ffi native library nor `shuddhi` CLI binary found")
    out = subprocess.check_output(
        [bin_path, "clean", "--offline", "--json", text],
        text=True,
        encoding="utf-8",
    )
    return json.loads(out)
