"""Packaging guards: the ``configs`` extra must resolve, and both packages must carry one version.

``interactly-configs`` is not published to an index, so ``interactly-configs>=X`` in the extra made
``pip install "interactly[configs]"`` fail to resolve (found while pinning the SDK from a downstream project). The extra is
therefore a direct reference to this repository at the tag that matches the version being built. A tag pin to itself
is fine: the release commit carries the pin and the tag points at that commit.
"""

from __future__ import annotations

import re
import sys
from pathlib import Path

if sys.version_info >= (3, 11):
    import tomllib
else:  # Python 3.10: the backport is in the `dev` extra
    import tomli as tomllib

ROOT = Path(__file__).resolve().parents[2]
_PIN = re.compile(
    r"^interactly-configs @ git\+https://github\.com/interactly-ai/workflow-sdk\.git"
    r"@v(?P<tag>\d+\.\d+\.\d+)#subdirectory=configs$"
)


def _version(path: str) -> str:
    match = re.search(r'__version__ = "([^"]+)"', (ROOT / path).read_text())
    assert match, f"no __version__ in {path}"
    return match.group(1)


def _pyproject() -> dict:
    return tomllib.loads((ROOT / "pyproject.toml").read_text())


def test_the_configs_extra_is_one_direct_reference_to_this_repository():
    extra = _pyproject()["project"]["optional-dependencies"]["configs"]
    assert len(extra) == 1 and _PIN.match(extra[0]), extra


def test_the_pin_names_the_tag_of_the_version_being_built():
    extra = _pyproject()["project"]["optional-dependencies"]["configs"][0]
    assert _PIN.match(extra).group("tag") == _version("src/interactly/_version.py")


def test_both_packages_carry_the_same_version():
    assert _version("src/interactly/_version.py") == _version("configs/src/interactly_configs/_version.py")


def test_hatch_may_build_a_direct_reference():
    assert _pyproject()["tool"]["hatch"]["metadata"]["allow-direct-references"] is True
