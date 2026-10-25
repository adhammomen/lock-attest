"""PEP 751 ``pylock.toml``.

Spec: https://packaging.python.org/en/latest/specifications/pylock-toml/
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
    AttestationIdentity,
    BadInput,
    LockedFile,
    LockedPackage,
    Lockfile,
    LockFormat,
    SourceKind,
    check_sha256,
    normalize_name,
)

_TOP_KEYS = frozenset(
    {
        "lock-version",
        "environments",
        "requires-python",
        "extras",
        "dependency-groups",
        "default-groups",
        "created-by",
        "packages",
        "tool",
    }
)
_PACKAGE_KEYS = frozenset(
    {
        "name",
        "version",
        "marker",
        "requires-python",
        "dependencies",
        "index",
        "vcs",
        "directory",
        "archive",
        "sdist",
        "wheels",
        "attestation-identities",
        "tool",
    }
)
_NON_INDEX_SOURCES = {
    "vcs": SourceKind.VCS,
    "directory": SourceKind.DIRECTORY,
    "archive": SourceKind.ARCHIVE,
}


def parse(path: Path) -> Lockfile:
    doc = load_toml(path)
    warnings: list[str] = []

    raw_version = doc.get("lock-version")
    if not isinstance(raw_version, str):
        raise BadInput(f"{path}: missing or non-string lock-version")
    major, _, minor = raw_version.partition(".")
    if major != "1":
        # The spec: "If a tool doesn't support a major version, it MUST raise an error."
        raise BadInput(f"{path}: unsupported lock-version {raw_version!r} (major 1 is supported)")
    if minor not in ("0", ""):
        warnings.append(f"lock-version {raw_version!r} is newer than 1.0; unknown keys ignored")
    warnings.extend(f"unknown top-level key {k!r} ignored" for k in sorted(doc.keys() - _TOP_KEYS))

    packages = tuple(
        _package(pkg, f"packages[{i}]", warnings)
        for i, pkg in enumerate(array_of_tables(doc.get("packages", []), "packages"))
    )
    return Lockfile(format=LockFormat.PYLOCK, packages=packages, warnings=tuple(warnings))


def _package(pkg: dict[str, Any], where: str, warnings: list[str]) -> LockedPackage:
    name = normalize_name(string(pkg.get("name"), f"{where}.name"))
    where = f"{where} ({name})"
    version = optional_string(pkg.get("version"), f"{where}.version")
    index = optional_string(pkg.get("index"), f"{where}.index")
    warnings.extend(
        f"{where}: unknown key {k!r} ignored" for k in sorted(pkg.keys() - _PACKAGE_KEYS)
    )

    identities = tuple(
        _identity(entry, f"{where}.attestation-identities[{i}]")
        for i, entry in enumerate(
            array_of_tables(
                pkg.get("attestation-identities", []), f"{where}.attestation-identities"
            )
        )
    )

    present = [key for key in ("vcs", "directory", "archive", "sdist", "wheels") if key in pkg]
    non_index = [key for key in present if key in _NON_INDEX_SOURCES]
    if not present:
        raise BadInput(f"{where}: no source (vcs, directory, archive, sdist or wheels)")
    if non_index and len(present) > 1:
        raise BadInput(f"{where}: {', '.join(present)} are mutually exclusive")

    if non_index:
        return LockedPackage(
            name=name,
            version=version,
            source=_NON_INDEX_SOURCES[non_index[0]],
            indexes=(index,) if index else (),
            files=(),
            location=where,
            identities=identities,
        )

    files: list[LockedFile] = []
    if "sdist" in pkg:
        files.append(_file(table(pkg["sdist"], f"{where}.sdist"), f"{where}.sdist"))
    if "wheels" in pkg:
        wheels = array_of_tables(pkg["wheels"], f"{where}.wheels")
        files.extend(_file(w, f"{where}.wheels[{i}]") for i, w in enumerate(wheels))
    if not files:
        raise BadInput(f"{where}: wheels is empty and there is no sdist")
    return LockedPackage(
        name=name,
        version=version,
        source=SourceKind.INDEX,
        indexes=(index,) if index else (),
        files=tuple(files),
        location=where,
        identities=identities,
    )


def _file(entry: dict[str, Any], where: str) -> LockedFile:
    url = optional_string(entry.get("url"), f"{where}.url")
    local = optional_string(entry.get("path"), f"{where}.path")
    if url is None and local is None:
        raise BadInput(f"{where}: needs url or path")
    fetched = basename(url if url is not None else str(local))
    named = optional_string(entry.get("name"), f"{where}.name")
    filename = named if named is not None else fetched
    if not filename:
        raise BadInput(f"{where}: cannot derive a file name")

    hashes = table(entry.get("hashes"), f"{where}.hashes")
    if not hashes:
        raise BadInput(f"{where}.hashes: the spec requires at least one entry")
    # Keys are kept exactly as written: TOML treats "sha256" and "SHA256" as two keys, and an
    # installer reads the one it knows. Only the key "sha256" supplies the digest checked here.
    sha256 = hashes.get("sha256")
    return LockedFile(
        filename=filename,
        url=url,
        sha256=None if sha256 is None else check_sha256(string(sha256, where), where),
        other_hashes=tuple(sorted(str(k) for k in hashes if k != "sha256")),
        path=local,
        fetched_name=fetched if named is not None else None,
    )


def _identity(entry: dict[str, Any], where: str) -> AttestationIdentity:
    kind = string(entry.get("kind"), f"{where}.kind")
    fields = tuple(
        sorted((str(k), string(v, f"{where}.{k}")) for k, v in entry.items() if k != "kind")
    )
    return AttestationIdentity(kind=kind, fields=fields)
