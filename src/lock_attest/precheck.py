"""Step 1 of the per-file pipeline (DESIGN.md §4): can this lock entry be checked against PyPI?

Every package in the lock yields at least one entry, so the report's denominator is the whole
lock. A package from a non-index source is one entry with no file.
"""

from __future__ import annotations

from dataclasses import dataclass
from urllib.parse import urlsplit

from lock_attest.model import (
    PYPI_FILES_HOST,
    LockedFile,
    LockedPackage,
    Lockfile,
    Reason,
    SourceKind,
)


@dataclass(frozen=True)
class Entry:
    package: LockedPackage
    file: LockedFile | None
    # Set when step 1 already decided the result; None means "go on to the API".
    reason: Reason | None


def is_pypi_index(url: str) -> bool:
    parts = urlsplit(url)
    return (
        parts.scheme == "https"
        and (parts.hostname or "") == "pypi.org"
        and parts.port is None
        and not parts.username
        and parts.path.rstrip("/") == "/simple"
        and not parts.query
        and not parts.fragment
    )


def _on_pypi_files_host(url: str) -> bool:
    parts = urlsplit(url)
    return (
        parts.scheme == "https"
        and (parts.hostname or "") == PYPI_FILES_HOST
        and parts.port is None
        and not parts.username
    )


def entries(lock: Lockfile) -> list[Entry]:
    out: list[Entry] = []
    for package in lock.packages:
        if package.source is SourceKind.UNPINNED:
            out.append(Entry(package, None, Reason.NOT_PINNED))
            continue
        if package.source is not SourceKind.INDEX:
            out.append(Entry(package, None, Reason.NOT_FROM_INDEX))
            continue
        out.extend(Entry(package, f, _file_reason(package, f)) for f in package.files)
    return out


def _file_reason(package: LockedPackage, file: LockedFile) -> Reason | None:
    if package.indexes:
        if len(package.indexes) != 1 or not is_pypi_index(package.indexes[0]):
            return Reason.UNSUPPORTED_INDEX
        if file.url is not None and not _on_pypi_files_host(file.url):
            return Reason.URL_NOT_ON_INDEX
        if file.url is None and file.path is not None:
            # A local file the lock says came from PyPI: the installer reads the path, whatever
            # PyPI serves, so nothing ties those bytes to the index.
            return Reason.URL_NOT_ON_INDEX
    elif file.url is None or not _on_pypi_files_host(file.url):
        # No index named: only a PyPI file URL says where the file comes from.
        return Reason.UNSUPPORTED_INDEX
    if file.fetched_name is not None and file.fetched_name != file.filename:
        return Reason.FILENAME_CONFLICT
    if package.version is None:
        return Reason.NOT_PINNED
    if ambiguous_hash_keys(file):
        return Reason.AMBIGUOUS_HASH
    if file.sha256 is None:
        return Reason.UNCHECKED_HASH if file.other_hashes else Reason.NO_SHA256
    return None


def ambiguous_hash_keys(file: LockedFile) -> list[str]:
    """Hash labels that differ only in case ("sha256" and "SHA256"): installers disagree on
    which one they read, so the lock does not say which bytes it installs."""
    keys = [*file.other_hashes, *(["sha256"] if file.sha256 is not None else [])]
    folded = [k.casefold() for k in keys]
    return sorted(k for k, f in zip(keys, folded, strict=True) if folded.count(f) > 1)
