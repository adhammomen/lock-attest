"""The identity rule (DESIGN.md §3): does a verified publisher match the claimed source?

Everything here is pure: it takes the publisher that ``pypi-attestations`` has already verified
against the certificate, the release's PyPI metadata and the lock's pinned identities, and
returns a reason. Nothing is looked up, and edit distance never forgives a difference.
"""

from __future__ import annotations

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from urllib.parse import urlsplit

from lock_attest.model import AttestationIdentity, Reason

GITHUB = "github.com"
GITLAB = "gitlab.com"

# project_urls labels that name a repository, after lower-casing and dropping non-alphanumerics.
_CLAIM_LABELS = frozenset(
    {"source", "sourcecode", "repository", "repo", "code", "github", "gitlab", "homepage"}
)
_NON_ALNUM = re.compile(r"[^a-z0-9]")
_SEGMENT = re.compile(r"[A-Za-z0-9._-]+")


@dataclass(frozen=True, order=True)
class Repo:
    """A claimed repository: host plus owner/repo (GitHub) or group/.../project (GitLab)."""

    host: str
    path: str  # case-folded

    def __str__(self) -> str:
        return f"{self.host}/{self.path}"


@dataclass(frozen=True)
class Publisher:
    """The fields of a PEP 740 publisher that the rule reads."""

    kind: str
    fields: Mapping[str, str | None]

    def get(self, key: str) -> str | None:
        return self.fields.get(key)


@dataclass(frozen=True)
class Verdict:
    reason: Reason
    detail: str


@dataclass(frozen=True)
class RejectedClaim:
    """A github.com or gitlab.com URL under a repository label that no repository can have."""

    url: str
    why: str


def _parse_claim(url: str) -> Repo | RejectedClaim | None:
    """DESIGN.md §3.2 steps 1-5. None means "not a repository claim"."""
    url = url.strip()
    if "\\" in url:
        # Browsers read "\\" as "/" in an http(s) URL, so the host they reach is not the one
        # urlsplit reports.
        return None
    try:
        parts = urlsplit(url)
    except ValueError:
        return None
    if parts.scheme.lower() not in {"http", "https"}:
        return None
    # The whole authority must be the host: no userinfo ("evil@github.com") and no port.
    host = parts.netloc.lower().removeprefix("www.")
    if host not in {GITHUB, GITLAB}:
        return None
    segments = [s for s in parts.path.split("/") if s]
    if host == GITHUB:
        segments = segments[:2]
    elif "-" in segments:
        segments = segments[: segments.index("-")]
    if len(segments) < 2:
        return None
    segments[-1] = segments[-1].removesuffix(".git")
    # A URL on a repository host that fails step 4 still claims a repository; it just cannot be
    # the one that signed, so it is reported instead of dropped.
    if not all(s.isascii() for s in segments):
        return RejectedClaim(url, "has a non-ASCII segment")
    if any(s in {".", ".."} for s in segments):
        return RejectedClaim(url, "has a '.' or '..' segment")
    if not all(_SEGMENT.fullmatch(s) for s in segments):
        return RejectedClaim(url, "has a segment outside [A-Za-z0-9._-]")
    return Repo(host, "/".join(segments).casefold())


def normalize_repo_url(url: str) -> Repo | None:
    """The repository a URL claims, or None (not a claim, or a rejected one)."""
    parsed = _parse_claim(url)
    return parsed if isinstance(parsed, Repo) else None


def _claim_urls(info: Mapping[str, object]) -> list[str]:
    urls: list[str] = []
    project_urls = info.get("project_urls")
    if isinstance(project_urls, Mapping):
        for label, url in project_urls.items():
            if (
                isinstance(label, str)
                and isinstance(url, str)
                and _NON_ALNUM.sub("", label.lower()) in _CLAIM_LABELS
            ):
                urls.append(url)
    home_page = info.get("home_page")
    if isinstance(home_page, str):
        urls.append(home_page)
    return urls


def claimed_repositories(info: Mapping[str, object]) -> set[Repo]:
    """The distinct repositories a release's ``info`` block claims (DESIGN.md §3.2)."""
    return {repo for url in _claim_urls(info) if (repo := normalize_repo_url(url)) is not None}


def rejected_claims(info: Mapping[str, object]) -> list[RejectedClaim]:
    """The claim URLs that fail §3.2 step 4, in metadata order."""
    return [r for url in _claim_urls(info) if isinstance(r := _parse_claim(url), RejectedClaim)]


def _lock_entry_matches(entry: AttestationIdentity, publisher: Publisher) -> bool:
    """Every key the lock entry gives must equal the publisher's (DESIGN.md §3.3).

    ``repository`` compares case-folded, everything else exactly. A key the publisher does not
    have is a non-match, and an entry that does not name a repository matches nothing: a bare
    ``kind = "GitHub"`` must not pin "any GitHub repository".
    """
    if entry.kind != publisher.kind or entry.get("repository") is None:
        return False
    for key, want in entry.fields:
        have = publisher.get(key)
        if have is None:
            return False
        if key == "repository":
            if have.casefold() != want.casefold():
                return False
        elif have != want:
            return False
    return True


def judge(
    publisher: Publisher,
    claims: set[Repo],
    lock_identities: Sequence[AttestationIdentity],
    rejected: Sequence[RejectedClaim] = (),
) -> Verdict:
    """DESIGN.md §3.3 for one verified publisher."""
    if publisher.kind != "GitHub":
        return Verdict(
            Reason.PUBLISHER_KIND_UNSUPPORTED,
            f"publisher kind {publisher.kind!r}; only GitHub publishers are checked",
        )
    repository = publisher.get("repository") or ""
    signer = f"{GITHUB}/{repository} ({publisher.get('workflow')})"

    if lock_identities and not any(_lock_entry_matches(e, publisher) for e in lock_identities):
        return Verdict(
            Reason.LOCKFILE_IDENTITY_DIFFERS,
            f"signed by {signer}; the lockfile pins {_describe(lock_identities)}",
        )
    if rejected:
        # No publisher repository can equal it, so this is a mismatch, not a missing claim.
        first = rejected[0]
        return Verdict(
            Reason.CLAIMED_REPOSITORY_INVALID,
            f"signed by {signer}; the claimed repository URL {first.url!a} {first.why}, "
            "so it names no repository",
        )
    if not claims:
        if lock_identities:
            return Verdict(Reason.VERIFIED, f"signed by {signer}, as the lockfile pins")
        return Verdict(
            Reason.NO_CLAIMED_REPOSITORY,
            f"signed by {signer}; the release metadata names no GitHub or GitLab repository",
        )
    if len(claims) > 1:
        return Verdict(
            Reason.AMBIGUOUS_CLAIMED_REPOSITORY,
            f"signed by {signer}; the metadata claims {', '.join(map(str, sorted(claims)))}",
        )
    (claim,) = claims
    if claim.host != GITHUB:
        return Verdict(
            Reason.CLAIMED_HOST_DIFFERS,
            f"signed by {signer}; the metadata claims {claim}, on another host",
        )
    if repository.casefold() != claim.path:
        # Said, never forgiven: a separate release repository under the same owner is a common,
        # deliberate setup, and the reader should not have to spot it (DESIGN.md §3.5).
        same_owner = repository.casefold().split("/")[0] == claim.path.split("/")[0]
        note = " (same owner, different repository)" if same_owner else ""
        return Verdict(
            Reason.REPOSITORY_DIFFERS, f"signed by {signer}; the metadata claims {claim}{note}"
        )
    return Verdict(Reason.VERIFIED, f"signed by {signer}, the claimed repository")


def _describe(identities: Sequence[AttestationIdentity]) -> str:
    return "; ".join(", ".join([e.kind, *(f"{k}={v}" for k, v in e.fields)]) for e in identities)
