"""The identity rule of DESIGN.md §3, on synthetic publishers (no cryptography here).

The end-to-end versions, where the publisher comes out of a real verified attestation, are in
test_tamper.py. Only the claim can be tampered there, because the publisher is bound to the
signing certificate. So the look-alike and fork signers are tested here, on the pure rule.
"""

from __future__ import annotations

import pytest

from lock_attest.identity import (
    Publisher,
    Repo,
    claimed_repositories,
    judge,
    normalize_repo_url,
    rejected_claims,
)
from lock_attest.model import AttestationIdentity, Reason


def gh(repository: str, workflow: str = "release.yml", environment: str | None = None) -> Publisher:
    return Publisher(
        "GitHub", {"repository": repository, "workflow": workflow, "environment": environment}
    )


def claim(path: str, host: str = "github.com") -> set[Repo]:
    return {Repo(host, path)}


def pin(**fields: str) -> AttestationIdentity:
    kind = fields.pop("kind", "GitHub")
    return AttestationIdentity(kind, tuple(sorted(fields.items())))


# --- §3.2 normalisation -----------------------------------------------------------------------


@pytest.mark.parametrize(
    ("url", "expected"),
    [
        ("https://github.com/psf/requests", Repo("github.com", "psf/requests")),
        ("https://github.com/PSF/Requests", Repo("github.com", "psf/requests")),
        ("http://www.github.com/psf/requests/", Repo("github.com", "psf/requests")),
        ("https://GitHub.com/psf/requests.git", Repo("github.com", "psf/requests")),
        ("https://github.com/psf/requests/tree/main/src", Repo("github.com", "psf/requests")),
        ("https://github.com/psf/requests#readme", Repo("github.com", "psf/requests")),
        ("https://gitlab.com/group/sub/proj", Repo("gitlab.com", "group/sub/proj")),
        ("https://gitlab.com/group/sub/proj/-/tree/main", Repo("gitlab.com", "group/sub/proj")),
        # Not claims:
        ("https://github.com/psf", None),  # an organisation page
        ("https://requests.readthedocs.io", None),  # a documentation site
        ("https://github.co/psf/requests", None),  # a look-alike host
        ("https://raw.githubusercontent.com/psf/requests/main/README.md", None),
        ("https://github.com.evil.example/psf/requests", None),
        ("git+https://github.com/psf/requests", None),  # not http(s)
        ("ssh://git@github.com/psf/requests", None),
        ("https://github.com/psf/req%20uests", None),  # outside [A-Za-z0-9._-]
        ("https://github.com/../requests", None),
        ("not a url", None),
        ("https://[::1", None),  # urlsplit raises
    ],
)
def test_normalize_repo_url(url: str, expected: Repo | None) -> None:
    assert normalize_repo_url(url) == expected


def test_claims_come_from_repository_labels_and_home_page() -> None:
    info = {
        "project_urls": {
            "Source Code": "https://github.com/psf/requests",
            "Documentation": "https://github.com/someone/else",  # not a repository label
            "Home-Page": "https://requests.readthedocs.io",  # a label, but not a repository
        },
        "home_page": "https://github.com/PSF/requests.git",
    }
    assert claimed_repositories(info) == claim("psf/requests")


def test_claims_ignore_malformed_metadata() -> None:
    assert claimed_repositories({"project_urls": None, "home_page": None}) == set()
    assert claimed_repositories({"project_urls": ["https://github.com/a/b"]}) == set()
    assert claimed_repositories({"project_urls": {"Source": 3}}) == set()


def test_a_github_url_that_fails_the_segment_rule_is_a_rejected_claim() -> None:
    info = {
        "project_urls": {
            "Source": "https://github.com/psf/reque\u0455ts",  # U+0455, a Cyrillic look-alike of s
            "Repository": "https://github.com/psf/../requests",
            "Documentation": "https://github.com/psf/r\u00e9quests",  # not a repository label
        },
        "home_page": "https://github.com/psf/requests",
    }
    assert claimed_repositories(info) == claim("psf/requests")
    assert [(r.url, r.why) for r in rejected_claims(info)] == [
        ("https://github.com/psf/reque\u0455ts", "has a non-ASCII segment"),
        ("https://github.com/psf/../requests", "has a '.' or '..' segment"),
    ]


@pytest.mark.parametrize(
    "url",
    [
        "https://github.com/psf",  # an organisation page: not a claim, not a rejected one
        "https://github.co/psf/re\u0071uests",
        "https://requests.readthedocs.io/\u00e9",
        "ssh://git@github.com/psf/reque\u0455ts",
    ],
)
def test_only_repository_hosts_give_rejected_claims(url: str) -> None:
    assert rejected_claims({"project_urls": {"Source": url}}) == []


# --- §3.3 comparison against the release metadata ---------------------------------------------


def test_same_repository_any_case_is_verified() -> None:
    assert judge(gh("PSF/Requests"), claim("psf/requests"), []).reason is Reason.VERIFIED


def test_look_alike_signer_is_a_mismatch() -> None:
    # One transposed letter. Edit distance never forgives a difference.
    assert judge(gh("psf/reqeusts"), claim("psf/requests"), []).reason is Reason.REPOSITORY_DIFFERS


def test_fork_signer_is_a_mismatch() -> None:
    # A fork has the same repository name and a different owner: a different repository.
    verdict = judge(gh("someone/requests"), claim("psf/requests"), [])
    assert verdict.reason is Reason.REPOSITORY_DIFFERS
    assert "someone/requests" in verdict.detail and "psf/requests" in verdict.detail


def test_same_owner_release_repository_is_a_mismatch_and_says_so() -> None:
    # The pattern numpy, scipy and scikit-learn use: wheels are signed in a separate repository
    # of the same owner. Still a mismatch; the detail names the pattern so it is not misread.
    verdict = judge(gh("numpy/numpy-release"), claim("numpy/numpy"), [])
    assert verdict.reason is Reason.REPOSITORY_DIFFERS
    assert verdict.detail.endswith("(same owner, different repository)")
    fork = judge(gh("someone/requests"), claim("psf/requests"), [])
    assert "same owner" not in fork.detail


def test_no_claim_is_unverifiable_not_a_pass() -> None:
    assert judge(gh("psf/requests"), set(), []).reason is Reason.NO_CLAIMED_REPOSITORY


def test_a_rejected_claim_is_a_mismatch_even_beside_a_matching_one() -> None:
    (rejected,) = rejected_claims(
        {"project_urls": {"Source": "https://github.com/psf/reque\u0455ts"}}
    )
    for claims in (set(), claim("psf/requests")):
        verdict = judge(gh("psf/requests"), claims, [], [rejected])
        assert verdict.reason is Reason.CLAIMED_REPOSITORY_INVALID
        assert verdict.detail == (
            "signed by github.com/psf/requests (release.yml); the claimed repository URL "
            "'https://github.com/psf/reque\\u0455ts' has a non-ASCII segment, so it names no "
            "repository"
        )


def test_two_claimed_repositories_are_ambiguous() -> None:
    claims = claim("psf/requests") | claim("someone/requests")
    assert judge(gh("psf/requests"), claims, []).reason is Reason.AMBIGUOUS_CLAIMED_REPOSITORY


def test_a_gitlab_claim_signed_on_github_is_unverifiable() -> None:
    reason = judge(gh("group/proj"), claim("group/proj", "gitlab.com"), []).reason
    assert reason is Reason.CLAIMED_HOST_DIFFERS


@pytest.mark.parametrize("kind", ["GitLab", "Google", "ActiveState", "CircleCI"])
def test_non_github_publishers_are_unsupported(kind: str) -> None:
    publisher = Publisher(kind, {"repository": "psf/requests"})
    assert judge(publisher, claim("psf/requests"), []).reason is Reason.PUBLISHER_KIND_UNSUPPORTED


def test_publisher_with_no_repository_is_a_mismatch_not_a_crash() -> None:
    publisher = Publisher("GitHub", {"workflow": "release.yml"})
    assert judge(publisher, claim("psf/requests"), []).reason is Reason.REPOSITORY_DIFFERS


# --- §3.3 comparison against the lockfile's attestation-identities -----------------------------


def test_lock_pin_matches_case_folded_repository_and_exact_workflow() -> None:
    pins = [pin(repository="psf/Requests", workflow="release.yml")]
    assert judge(gh("PSF/requests"), claim("psf/requests"), pins).reason is Reason.VERIFIED


def test_lock_pin_alone_is_enough_without_a_metadata_claim() -> None:
    pins = [pin(repository="psf/requests")]
    assert judge(gh("psf/requests"), set(), pins).reason is Reason.VERIFIED


def test_both_claims_must_match() -> None:
    pins = [pin(repository="psf/requests")]
    reason = judge(gh("psf/requests"), claim("someone/requests"), pins).reason
    assert reason is Reason.REPOSITORY_DIFFERS


@pytest.mark.parametrize(
    "pinned",
    [
        pin(repository="psf/reqeusts"),  # look-alike
        pin(repository="someone/requests"),  # fork
        pin(repository="psf/requests", workflow="Release.yml"),  # workflow names are exact
        pin(repository="psf/requests", environment="pypi"),  # publisher has no environment
        pin(repository="psf/requests", branch="main"),  # a key the publisher does not have
        pin(kind="GitLab", repository="psf/requests"),
        pin(),  # a bare kind pins nothing, so it matches nothing
    ],
)
def test_lock_pin_mismatches(pinned: AttestationIdentity) -> None:
    reason = judge(gh("psf/requests"), claim("psf/requests"), [pinned]).reason
    assert reason is Reason.LOCKFILE_IDENTITY_DIFFERS


def test_any_matching_lock_pin_is_enough() -> None:
    pins = [pin(repository="someone/requests"), pin(repository="psf/requests")]
    assert judge(gh("psf/requests"), claim("psf/requests"), pins).reason is Reason.VERIFIED


def test_lock_pin_environment_compared_exactly() -> None:
    pins = [pin(repository="psf/requests", environment="release")]
    assert judge(gh("psf/requests", environment="release"), set(), pins).reason is Reason.VERIFIED
    reason = judge(gh("psf/requests", environment="Release"), set(), pins).reason
    assert reason is Reason.LOCKFILE_IDENTITY_DIFFERS
