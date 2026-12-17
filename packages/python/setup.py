from __future__ import annotations

import os
from pathlib import Path
from setuptools import Distribution, setup

try:
    from setuptools.command.bdist_wheel import bdist_wheel as _bdist_wheel
except ImportError:  # pragma: no cover
    from wheel.bdist_wheel import bdist_wheel as _bdist_wheel


class NativeDistribution(Distribution):
    def has_ext_modules(self) -> bool:
        has_native = any(
            Path(__file__).resolve().parent.joinpath("shuddhi").glob(pat)
            for pat in ("*.dll", "*.so", "*.dylib")
        )
        return bool(os.environ.get("SHUDDHI_PLAT_NAME") or has_native)


class PlatformWheel(_bdist_wheel):
    """Marks native-bundled wheels with explicit OS/arch platform tags rather than py3-none-any."""

    def finalize_options(self) -> None:
        super().finalize_options()
        self.root_is_pure = not self.distribution.has_ext_modules()

    def get_tag(self) -> tuple[str, str, str]:
        python, abi, plat = super().get_tag()
        forced_plat = os.environ.get("SHUDDHI_PLAT_NAME")
        if forced_plat:
            return ("py3", "none", forced_plat)
        if not self.root_is_pure:
            return ("py3", "none", plat)
        return (python, abi, plat)


setup(distclass=NativeDistribution, cmdclass={"bdist_wheel": PlatformWheel})
