"""The report vocabulary (DESIGN.md §1, §5) and what a parsed lockfile holds."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from enum import Enum, StrEnum


class State(StrEnum):
    ATTESTED = "attested"
    IDENTITY_MISMATCH = "identity-mismatch"
    UNATTESTED = "unattested"
    UNVERIFIABLE = "unverifiable"


class ReasonClass(Enum):
    NONE = "none"
    FINDING = "finding"
    CONTRADICTION = "contradiction"
    UNKNOWN = "unknown"


class Reason(StrEnum):
    VERIFIED = "verified"
    # identity-mismatch
    REPOSITORY_DIFFERS = "repository-differs"
    LOCKFILE_IDENTITY_DIFFERS = "lockfile-identity-differs"
    PINNED_IDENTITY_UNATTESTED = "pinned-identity-unattested"
    CLAIMED_REPOSITORY_INVALID = "claimed-repository-invalid"
    # unattested
    NO_PROVENANCE = "no-provenance"
    # unverifiable, contradiction: the evidence disagrees with itself
    SIGNATURE_INVALID = "signature-invalid"
    DIGEST_MISMATCH = "digest-mismatch"
    HASH_NOT_IN_RELEASE = "hash-not-in-release"
    AMBIGUOUS_HASH = "ambiguous-hash"
    FILENAME_CONFLICT = "filename-conflict"
    INCONSISTENT_RELEASE = "inconsistent-release"
    # unverifiable, unknown: nothing to compare, or we could not look
    NOT_FROM_INDEX = "not-from-index"
    UNSUPPORTED_INDEX = "unsupported-index"
    URL_NOT_ON_INDEX = "url-not-on-index"
    NO_SHA256 = "no-sha256"
    UNCHECKED_HASH = "unchecked-hash"
    NOT_PINNED = "not-pinned"
    RELEASE_NOT_FOUND = "release-not-found"
    FILE_NOT_IN_RELEASE = "file-not-in-release"
    API_ERROR = "api-error"
    MALFORMED_PROVENANCE = "malformed-provenance"
    EMPTY_PROVENANCE = "empty-provenance"
    NO_CLAIMED_REPOSITORY = "no-claimed-repository"
    AMBIGUOUS_CLAIMED_REPOSITORY = "ambiguous-claimed-repository"
    CLAIMED_HOST_DIFFERS = "claimed-host-differs"
    PUBLISHER_KIND_UNSUPPORTED = "publisher-kind-unsupported"

    @property
    def state(self) -> State:
        return _STATE[self]

    @property
    def reason_class(self) -> ReasonClass:
        if self in _CONTRADICTIONS:
            return ReasonClass.CONTRADICTION
        if self.state is State.IDENTITY_MISMATCH:
            return ReasonClass.FINDING
        if self.state is State.UNVERIFIABLE:
            return ReasonClass.UNKNOWN
        return ReasonClass.NONE


_CONTRADICTIONS = frozenset(
    {
        Reason.SIGNATURE_INVALID,
        Reason.DIGEST_MISMATCH,
        Reason.HASH_NOT_IN_RELEASE,
        Reason.AMBIGUOUS_HASH,
        Reason.FILENAME_CONFLICT,
        Reason.INCONSISTENT_RELEASE,
    }
)
_STATE: dict[Reason, State] = {
    Reason.VERIFIED: State.ATTESTED,
    Reason.REPOSITORY_DIFFERS: State.IDENTITY_MISMATCH,
    Reason.LOCKFILE_IDENTITY_DIFFERS: State.IDENTITY_MISMATCH,
    Reason.PINNED_IDENTITY_UNATTESTED: State.IDENTITY_MISMATCH,
    Reason.CLAIMED_REPOSITORY_INVALID: State.IDENTITY_MISMATCH,
    Reason.NO_PROVENANCE: State.UNATTESTED,
}
for _r in Reason:
    _STATE.setdefault(_r, State.UNVERIFIABLE)


class LockFormat(StrEnum):
    PYLOCK = "pylock.toml"
    UV = "uv.lock"
    REQUIREMENTS = "requirements.txt"


class SourceKind(StrEnum):
    """Where a locked package comes from. Only INDEX can be checked against PyPI."""

    INDEX = "index"
    VCS = "vcs"
    DIRECTORY = "directory"
    ARCHIVE = "archive"
    PATH = "path"
    URL = "url"
    EDITABLE = "editable"
    VIRTUAL = "virtual"
    UNPINNED = "unpinned"


PYPI_SIMPLE = "https://pypi.org/simple"
PYPI_FILES_HOST = "files.pythonhosted.org"

_NAME_SEP = re.compile(r"[-_.]+")
_SHA256 = re.compile(r"[0-9a-f]{64}")


def normalize_name(name: str) -> str:
    """PEP 503 normalisation."""
    return _NAME_SEP.sub("-", name).lower()


class BadInput(Exception):
    """The lockfile is unreadable, of an unknown format, or structurally invalid (exit 3)."""


def check_sha256(value: str, where: str) -> str:
    """Lower-case a SHA-256 hex digest, refusing anything that is not one."""
    lowered = value.strip().lower()
    if not _SHA256.fullmatch(lowered):
        raise BadInput(f"{where}: not a SHA-256 hex digest: {value!r}")
    return lowered


@dataclass(frozen=True)
class LockedFile:
    """One distribution file the lock pins.

    ``filename`` is None only for requirements.txt, where the lock names a hash and PyPI's
    JSON API supplies the filename later.

    ``sha256`` comes only from a hash the lock labels exactly ``sha256``. Every other hash label
    the lock gives for the same file is kept, as written, in ``other_hashes``: an installer may
    check any of them, so none may be dropped (DESIGN.md §2).
    """

    filename: str | None
    url: str | None
    sha256: str | None
    other_hashes: tuple[str, ...] = ()
    # A local path the lock gives instead of (or besides) a URL.
    path: str | None = None
    # The last segment of ``url`` (or ``path``), when the lock also names the file explicitly.
    fetched_name: str | None = None


@dataclass(frozen=True)
class AttestationIdentity:
    """A pylock ``[[packages.attestation-identities]]`` entry: ``kind`` plus its other keys."""

    kind: str
    fields: tuple[tuple[str, str], ...]

    def get(self, key: str) -> str | None:
        return dict(self.fields).get(key)


@dataclass(frozen=True)
class LockedPackage:
    name: str
    version: str | None
    source: SourceKind
    # Every index the files may come from. Empty when the lock names none.
    indexes: tuple[str, ...]
    files: tuple[LockedFile, ...]
    # Where in the lockfile this came from, for the report ("line 12", "packages[3]").
    location: str
    identities: tuple[AttestationIdentity, ...] = ()


@dataclass(frozen=True)
class Lockfile:
    format: LockFormat
    packages: tuple[LockedPackage, ...]
    warnings: tuple[str, ...] = field(default=())
