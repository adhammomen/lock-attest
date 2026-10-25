"""uv's ``uv.lock``.

uv's lockfile is not a standard, so only the keys this tool needs are read, and unknown keys
are not warned about. The shape relied on (recorded from uv 0.12.19, lock ``version = 1``):

    [[package]]
    name = "sampleproject"
    version = "4.0.0"
    source = { registry = "https://pypi.org/simple" }
    sdist = { url = "...", hash = "sha256:...", size = 5760 }
    wheels = [{ url = "...", hash = "sha256:...", size = 4661 }]

``source`` is exactly one of ``registry``, ``git``, ``path``, ``directory``, ``url``,
``editable`` or ``virtual``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any

from lock_attest.lockfiles._common import (
    array_of_tables,
    basename,
    load_toml,
    optional_string,
    string,
    table,
)
from lock_attest.model import (
    BadInput,
    LockedFile,
    LockedPackage,
    Lockfile,
    LockFormat,
    SourceKind,
    check_sha256,
    normalize_name,
)

_SOURCES = {
    "registry": SourceKind.INDEX,
    "git": SourceKind.VCS,
    "path": SourceKind.PATH,
    "directory": SourceKind.DIRECTORY,
    "url": SourceKind.URL,
    "editable": SourceKind.EDITABLE,
    "virtual": SourceKind.VIRTUAL,
}


def parse(path: Path) -> Lockfile:
    doc = load_toml(path)
    version = doc.get("version")
    if version != 1:
        raise BadInput(f"{path}: unsupported uv.lock version {version!r} (1 is supported)")
    if "package" not in doc:
        raise BadInput(f"{path}: no [[package]] entries")
    packages = tuple(
        _package(pkg, f"package[{i}]")
        for i, pkg in enumerate(array_of_tables(doc["package"], "package"))
    )
    return Lockfile(format=LockFormat.UV, packages=packages)


def _package(pkg: dict[str, Any], where: str) -> LockedPackage:
    name = normalize_name(string(pkg.get("name"), f"{where}.name"))
    where = f"{where} ({name})"
    version = optional_string(pkg.get("version"), f"{where}.version")

    source = table(pkg.get("source"), f"{where}.source")
    if len(source) != 1 or next(iter(source)) not in _SOURCES:
        raise BadInput(f"{where}.source: expected exactly one of {sorted(_SOURCES)}, got {source}")
    source_key, source_value = next(iter(source.items()))
    kind = _SOURCES[source_key]

    if kind is not SourceKind.INDEX:
        return LockedPackage(
            name=name, version=version, source=kind, indexes=(), files=(), location=where
        )

    registry = string(source_value, f"{where}.source.registry")
    files: list[LockedFile] = []
    if "sdist" in pkg:
        files.append(_file(table(pkg["sdist"], f"{where}.sdist"), f"{where}.sdist"))
    if "wheels" in pkg:
        wheels = array_of_tables(pkg["wheels"], f"{where}.wheels")
        files.extend(_file(w, f"{where}.wheels[{i}]") for i, w in enumerate(wheels))
    if not files:
        raise BadInput(f"{where}: registry package with neither sdist nor wheels")
    return LockedPackage(
        name=name,
        version=version,
        source=SourceKind.INDEX,
        indexes=(registry,),
        files=tuple(files),
        location=where,
    )


def _file(entry: dict[str, Any], where: str) -> LockedFile:
    url = optional_string(entry.get("url"), f"{where}.url")
    local = optional_string(entry.get("path"), f"{where}.path")
    if url is None and local is None:
        raise BadInput(f"{where}: needs url or path")
    filename = basename(url if url is not None else str(local))
    if not filename:
        raise BadInput(f"{where}: cannot derive a file name")

    raw_hash = optional_string(entry.get("hash"), f"{where}.hash")
    if raw_hash is None:
        return LockedFile(filename=filename, url=url, sha256=None, path=local)
    algorithm, sep, digest = raw_hash.partition(":")
    if not sep:
        raise BadInput(f"{where}.hash: expected 'algorithm:hex', got {raw_hash!r}")
    if algorithm != "sha256":
        return LockedFile(
            filename=filename, url=url, sha256=None, other_hashes=(algorithm,), path=local
        )
    return LockedFile(
        filename=filename, url=url, sha256=check_sha256(digest, f"{where}.hash"), path=local
    )
