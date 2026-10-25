"""Helpers shared by the lockfile parsers."""

from __future__ import annotations

import tomllib
from pathlib import Path, PurePosixPath
from typing import Any
from urllib.parse import unquote, urlsplit

from lock_attest.model import BadInput


def read_text(path: Path) -> str:
    try:
        return path.read_text(encoding="utf-8")
    except (OSError, UnicodeDecodeError) as exc:
        raise BadInput(f"{path}: cannot read: {exc}") from exc


def load_toml(path: Path) -> dict[str, Any]:
    try:
        return tomllib.loads(read_text(path))
    except tomllib.TOMLDecodeError as exc:
        raise BadInput(f"{path}: not valid TOML: {exc}") from exc


def table(value: object, where: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        raise BadInput(f"{where}: expected a table, got {type(value).__name__}")
    return value


def array_of_tables(value: object, where: str) -> list[dict[str, Any]]:
    if not isinstance(value, list):
        raise BadInput(f"{where}: expected an array of tables, got {type(value).__name__}")
    return [table(item, f"{where}[{i}]") for i, item in enumerate(value)]


def string(value: object, where: str) -> str:
    if not isinstance(value, str) or not value:
        raise BadInput(f"{where}: expected a non-empty string, got {value!r}")
    return value


def optional_string(value: object, where: str) -> str | None:
    return None if value is None else string(value, where)


def basename(url_or_path: str) -> str:
    """The last path segment of a URL or path, percent-decoded for URLs."""
    if "://" in url_or_path:
        return unquote(PurePosixPath(urlsplit(url_or_path).path).name)
    return PurePosixPath(url_or_path.replace("\\", "/")).name
