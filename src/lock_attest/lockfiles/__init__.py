"""Lockfile parsers. The format is chosen from the file name alone (DESIGN.md §2.1)."""

from __future__ import annotations

import re
from pathlib import Path

from lock_attest.lockfiles import pylock, requirements, uvlock
from lock_attest.model import BadInput, Lockfile

_PYLOCK_NAME = re.compile(r"pylock(\.[^.]+)?\.toml")


def load(path: Path) -> Lockfile:
    name = path.name
    if name == "uv.lock":
        return uvlock.parse(path)
    if _PYLOCK_NAME.fullmatch(name):
        return pylock.parse(path)
    if name.endswith(".txt"):
        return requirements.parse(path)
    raise BadInput(
        f"{path}: cannot tell the lockfile format from the name {name!r} "
        "(expected pylock.toml, pylock.<name>.toml, uv.lock or *.txt)"
    )
