"""Steps 2-6 of the per-file pipeline (DESIGN.md §4). Step 1 is ``precheck``.

Each step either continues or ends with a reason. A later step never runs on evidence an earlier
step rejected, and nothing reaches ``verified`` except through every step.
"""

from __future__ import annotations

import json
from collections.abc import Iterator, Mapping
from contextlib import contextmanager
from dataclasses import dataclass
from functools import cache
from importlib import resources
from typing import Any

import pypi_attestations._impl
import sigstore.errors
from pydantic import ValidationError
from pypi_attestations import AttestationBundle, AttestationError, Distribution
from sigstore.models import TrustedRoot
from sigstore.verify import Verifier

from lock_attest.identity import (
    GITHUB,
    Publisher,
    Verdict,
    claimed_repositories,
    judge,
    rejected_claims,
)
from lock_attest.model import Lockfile, Reason, ReasonClass, State
from lock_attest.precheck import Entry, ambiguous_hash_keys, entries
from lock_attest.pypi import Client, Response, TransportError

# The publisher kinds pypi-attestations can turn into a verification policy. Any other kind cannot
# be verified at all, let alone matched.
_VERIFIABLE_KINDS = frozenset({"GitHub", "GitLab", "Google", "CircleCI"})


@dataclass(frozen=True)
class Result:
    package: str
    version: str | None
    filename: str | None
    sha256: str | None
    location: str
    reason: Reason
    detail: str
    # Set once verification has run: the repository of each verified GitHub publisher
    # ("github.com/owner/repo", as signed), and the release metadata's normalised claims.
    signed_by: tuple[str, ...] = ()
    claimed: tuple[str, ...] = ()
    # Hash labels the lock gives for this file that could not be bound to the attested bytes.
    unchecked_hashes: tuple[str, ...] = ()

    @property
    def state(self) -> State:
        return self.reason.state


class _Stop(Exception):
    """A step decided the result."""

    def __init__(self, reason: Reason, detail: str) -> None:
        super().__init__(detail)
        self.reason = reason
        self.detail = detail


# Precedence when a file's attestations disagree with each other: a contradiction outranks a
# finding, which outranks an unknown, which outranks a positive result (DESIGN.md §3.3, §6).
_RANK = {
    ReasonClass.CONTRADICTION: 0,
    ReasonClass.FINDING: 1,
    ReasonClass.UNKNOWN: 2,
    ReasonClass.NONE: 3,
}


def check(lock: Lockfile, client: Client) -> list[Result]:
    return [_check_entry(entry, client) for entry in entries(lock)]


_STEP1_DETAIL = {
    Reason.NOT_FROM_INDEX: "not installed from a package index",
    Reason.NOT_PINNED: "no exact version pin",
    Reason.UNSUPPORTED_INDEX: "the index is not https://pypi.org/simple, or more than one index",
    Reason.URL_NOT_ON_INDEX: "the lock says PyPI but the file URL is not on files.pythonhosted.org",
    Reason.NO_SHA256: "the lock has no SHA-256 for this file",
    Reason.FILENAME_CONFLICT: "the lock names this file one thing and fetches another",
}


def _check_entry(entry: Entry, client: Client) -> Result:
    pkg, file = entry.package, entry.file

    def result(
        reason: Reason,
        detail: str,
        filename: str | None = None,
        signed_by: tuple[str, ...] = (),
        claimed: tuple[str, ...] = (),
    ) -> Result:
        return Result(
            package=pkg.name,
            version=pkg.version,
            filename=filename or (file.filename if file else None),
            sha256=file.sha256 if file else None,
            location=pkg.location,
            reason=reason,
            detail=detail,
            signed_by=signed_by,
            claimed=claimed,
            unchecked_hashes=file.other_hashes if file else (),
        )

    if entry.reason is Reason.FILENAME_CONFLICT and file is not None:
        return result(
            entry.reason,
            f"the lock names the file {file.filename!r} but fetches {file.fetched_name!r}",
        )
    if entry.reason is Reason.AMBIGUOUS_HASH and file is not None:
        keys = ", ".join(ambiguous_hash_keys(file))
        return result(
            entry.reason,
            f"the lock gives hashes labelled {keys} for one file; installers disagree on which "
            "label they read",
        )
    if entry.reason is Reason.UNCHECKED_HASH and file is not None:
        return result(entry.reason, _unchecked_detail(file.other_hashes))
    if entry.reason is not None:
        return result(entry.reason, _STEP1_DETAIL[entry.reason])
    # precheck guarantees these for an entry it passes on.
    assert file is not None and file.sha256 is not None and pkg.version is not None
    filename = file.filename
    try:
        release = _release(client, pkg.name, pkg.version)
        filename = _file_in_release(release, filename, file.sha256)
        bundles = _provenance(client, pkg.name, pkg.version, filename, bool(pkg.identities))
        publishers, unsupported = _verify(bundles, filename, file.sha256)
    except _Stop as stop:
        stopped = Verdict(stop.reason, stop.detail)
        if file.other_hashes:
            stopped = _with_unchecked(stopped, file.other_hashes)
        return result(stopped.reason, stopped.detail, filename)

    info = release.get("info")
    info = info if isinstance(info, Mapping) else {}
    claims = claimed_repositories(info)
    rejected = rejected_claims(info)
    verdicts = [judge(p, claims, pkg.identities, rejected) for p in publishers]
    verdicts += [
        Verdict(
            Reason.PUBLISHER_KIND_UNSUPPORTED,
            f"a bundle signed by publisher kind {kind!r}, which this tool cannot verify",
        )
        for kind in unsupported
    ]
    worst = min(verdicts, key=lambda v: _RANK[v.reason.reason_class])
    if file.other_hashes:
        worst = _with_unchecked(worst, file.other_hashes)
    signed_by = sorted(
        {f"{GITHUB}/{p.get('repository')}" for p in publishers if p.kind == "GitHub"}
    )
    return result(
        worst.reason,
        worst.detail,
        filename,
        signed_by=tuple(signed_by),
        claimed=tuple(str(c) for c in sorted(claims)),
    )


def _unchecked_detail(labels: tuple[str, ...]) -> str:
    return (
        f"the lock also lists a hash labelled {', '.join(labels)} for this file; PyPI publishes "
        "no such digest to bind it to the attested bytes, and an installer may check that hash "
        "instead of the SHA-256"
    )


def _with_unchecked(verdict: Verdict, labels: tuple[str, ...]) -> Verdict:
    """A hash nobody checked outranks a positive result or a known absence, never a finding."""
    unchecked = Verdict(Reason.UNCHECKED_HASH, _unchecked_detail(labels))
    if _RANK[verdict.reason.reason_class] <= _RANK[ReasonClass.UNKNOWN]:
        return verdict
    return unchecked


def _json(url: str, response: Response) -> Any:
    try:
        return json.loads(response.body)
    except ValueError:
        raise _Stop(Reason.API_ERROR, f"GET {url}: body is not JSON") from None


def _release(client: Client, name: str, version: str) -> Mapping[str, Any]:
    try:
        url, response = client.release(name, version)
    except TransportError as err:
        raise _Stop(Reason.API_ERROR, str(err)) from None
    if response.status == 404:
        raise _Stop(
            Reason.RELEASE_NOT_FOUND,
            f"GET {url}: 404; PyPI does not serve this release (never published, deleted, "
            "or quarantined)",
        )
    if response.status != 200:
        raise _Stop(Reason.API_ERROR, f"GET {url}: HTTP {response.status}")
    doc = _json(url, response)
    if not isinstance(doc, dict) or not isinstance(doc.get("urls"), list):
        raise _Stop(Reason.API_ERROR, f"GET {url}: not a release document (no 'urls' list)")
    return doc


def _release_files(release: Mapping[str, Any]) -> Iterator[tuple[str, str | None]]:
    for item in release["urls"]:
        if not isinstance(item, dict) or not isinstance(item.get("filename"), str):
            continue
        digests = item.get("digests")
        sha = digests.get("sha256") if isinstance(digests, dict) else None
        yield item["filename"], sha.lower() if isinstance(sha, str) else None


def _file_in_release(release: Mapping[str, Any], filename: str | None, sha256: str) -> str:
    """Step 3: find the lock's file in the release, by name when the lock names it."""
    files = list(_release_files(release))
    if filename is None:
        found = next((name for name, sha in files if sha == sha256), None)
        if found is None:
            raise _Stop(
                Reason.HASH_NOT_IN_RELEASE,
                f"no file in this release has SHA-256 {sha256}; the lock pins bytes PyPI does "
                "not serve for it",
            )
        filename = found
    listed = {sha for name, sha in files if name == filename}
    if len(listed) > 1:
        raise _Stop(
            Reason.INCONSISTENT_RELEASE,
            f"PyPI lists {filename} more than once with different digests",
        )
    if not listed:
        raise _Stop(Reason.FILE_NOT_IN_RELEASE, f"PyPI lists no {filename} in this release")
    sha = listed.pop()
    if sha != sha256:
        raise _Stop(
            Reason.DIGEST_MISMATCH,
            f"the lock pins SHA-256 {sha256}, PyPI serves {filename} with {sha}",
        )
    return filename


def _provenance(
    client: Client, name: str, version: str, filename: str, pinned: bool
) -> list[tuple[str, dict[str, Any]]]:
    """Step 4: the provenance's bundles, as (publisher kind, raw bundle)."""
    try:
        url, response = client.provenance(name, version, filename)
    except TransportError as err:
        raise _Stop(Reason.API_ERROR, str(err)) from None
    if response.status == 404:
        if pinned:
            # The lock says who must have signed; a file nobody signed is the downgrade that
            # pin exists to catch.
            raise _Stop(
                Reason.PINNED_IDENTITY_UNATTESTED,
                f"GET {url}: 404; the lock pins attestation-identities for this package, but "
                "PyPI holds no provenance for the file",
            )
        raise _Stop(Reason.NO_PROVENANCE, f"GET {url}: 404; PyPI holds no provenance for the file")
    if response.status != 200:
        raise _Stop(Reason.API_ERROR, f"GET {url}: HTTP {response.status}")
    doc = _json(url, response)
    bundles = doc.get("attestation_bundles") if isinstance(doc, dict) else None
    format_version = doc.get("version") if isinstance(doc, dict) else None
    # type() rather than ==, so that JSON true (== 1 in Python) is not version 1.
    if type(format_version) is not int or format_version != 1 or not isinstance(bundles, list):
        raise _Stop(
            Reason.MALFORMED_PROVENANCE,
            f"GET {url}: not a version-1 provenance object with an attestation_bundles list",
        )
    out: list[tuple[str, dict[str, Any]]] = []
    for i, bundle in enumerate(bundles):
        publisher = bundle.get("publisher") if isinstance(bundle, dict) else None
        kind = publisher.get("kind") if isinstance(publisher, dict) else None
        attestations = bundle.get("attestations") if isinstance(bundle, dict) else None
        if not isinstance(kind, str) or not isinstance(attestations, list):
            raise _Stop(
                Reason.MALFORMED_PROVENANCE,
                f"GET {url}: bundle {i} has no publisher kind or no attestations list",
            )
        assert isinstance(bundle, dict)
        out.append((kind, bundle))
    if not out or any(not b["attestations"] for _, b in out):
        raise _Stop(Reason.EMPTY_PROVENANCE, f"GET {url}: a provenance with nothing in it")
    return out


def _verify(
    bundles: list[tuple[str, dict[str, Any]]], filename: str, sha256: str
) -> tuple[list[Publisher], list[str]]:
    """Step 5: every attestation in every bundle verifies, or the file is a contradiction.

    Returns the verified publishers, and the kinds of any bundle that cannot be verified at all.

    ``sha256`` is the lockfile's digest, so the statement is bound to the bytes the lock installs.
    The trust root is the one shipped inside the installed ``sigstore`` package (see
    ``_pinned_trust_root``); no TUF refresh is made and no cache is read or written.
    """
    try:
        dist = Distribution(name=filename, digest=sha256)
    except ValueError:
        raise _Stop(
            Reason.MALFORMED_PROVENANCE,
            f"{filename!r} is not a valid distribution filename, so no attestation can name it",
        ) from None
    publishers: list[Publisher] = []
    unsupported: list[str] = []
    for kind, raw in bundles:
        if kind not in _VERIFIABLE_KINDS:
            unsupported.append(kind)
            continue
        try:
            bundle = AttestationBundle.model_validate(raw)
        except ValidationError as err:
            raise _Stop(
                Reason.MALFORMED_PROVENANCE,
                f"a {kind} bundle does not validate as PEP 740: {err.error_count()} error(s)",
            ) from None
        for n, attestation in enumerate(bundle.attestations):
            try:
                with _pinned_trust_root():
                    attestation.verify(bundle.publisher, dist, offline=True)
            except (AttestationError, ValueError, sigstore.errors.Error) as err:
                raise _Stop(
                    Reason.SIGNATURE_INVALID,
                    f"attestation {n} of the {kind} bundle does not verify for {filename} "
                    f"with the lock's SHA-256: {err}",
                ) from None
        fields = bundle.publisher.model_dump(exclude={"kind"})
        publishers.append(
            Publisher(kind, {k: v if v is None else str(v) for k, v in fields.items()})
        )
    return publishers, unsupported


# Sigstore's production TUF repository, as sigstore names its embedded copy.
_SIGSTORE_TUF = "https%3A%2F%2Ftuf-repo-cdn.sigstore.dev"


@cache
def _embedded_trusted_root() -> TrustedRoot:
    """The production trusted root shipped inside the installed (exactly pinned) sigstore."""
    asset = resources.files("sigstore._store").joinpath(_SIGSTORE_TUF, "trusted_root.json")
    return TrustedRoot.from_file(str(asset))


class _EmbeddedRootVerifier(Verifier):
    @classmethod
    def production(cls, *, offline: bool = False) -> Verifier:
        return Verifier(trusted_root=_embedded_trusted_root())


_FACTORY = "Verifier"


@contextmanager
def _pinned_trust_root() -> Iterator[None]:
    """Make ``Attestation.verify`` use the embedded trusted root.

    ``pypi-attestations`` builds its verifier with ``Verifier.production(offline=True)``, which
    reads ``trusted_root.json`` from the user's cache directory, unverified, and writes it there
    on first use. A trust anchor any process of the user can replace cannot back an ``attested``
    verdict, so for the length of one call the verifier is built from the package's own copy.
    Both packages are pinned exactly, and tests/test_trust_root.py fails if this stops taking
    effect.
    """
    impl = pypi_attestations._impl
    if getattr(impl, _FACTORY, None) is not Verifier:
        # pypi-attestations no longer builds its verifier the way this relies on: refuse rather
        # than silently fall back to the cache.
        raise RuntimeError("pypi_attestations._impl.Verifier is not sigstore's Verifier")
    setattr(impl, _FACTORY, _EmbeddedRootVerifier)
    try:
        yield
    finally:
        setattr(impl, _FACTORY, Verifier)
