"""Tamper tests: the recorded evidence, altered in one named way, yields the documented state,
reason and exit code (DESIGN.md §4-§6).

Every test copies the real PyPI responses recorded under tests/fixtures/pypi into a temporary
directory, changes exactly what its name says, and runs the command line on it. The untampered
case comes first, so a tamper test can only pass by detecting the change it makes.
"""

from __future__ import annotations

import base64
import json
import shutil
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest

from conftest import FIXTURES
from lock_attest.cli import main
from lock_attest.pypi import provenance_url, recording_path, release_url

RECORDED = FIXTURES / "pypi"
LOCKS = FIXTURES / "lockfiles" / "recorded"

SP, V = "sampleproject", "4.0.0"
WHL = "sampleproject-4.0.0-py3-none-any.whl"
SDIST = "sampleproject-4.0.0.tar.gz"
WHL_SHA = "c23e447ea90d796d1e645c35c4b2de125040add12a845825546f91c93f391b6b"
WHL_URL = (
    "https://files.pythonhosted.org/packages/d7/73/"
    "c16e5f3f0d37c60947e70865c255a58dc408780a6474de0523afd0ec553a/" + WHL
)
OTHER_SHA = "0" * 64

REL = release_url(SP, V)
PROV = provenance_url(SP, V, WHL)
PROV_SDIST = provenance_url(SP, V, SDIST)

Outcome = tuple[int, list[tuple[str, str]]]


@pytest.fixture
def pypi(tmp_path: Path) -> Path:
    root = tmp_path / "pypi"
    shutil.copytree(RECORDED, root)
    return root


def edit(root: Path, url: str, change: Callable[[dict[str, Any]], None]) -> None:
    """Apply ``change`` to the recorded response for ``url``: {"status", "json" | "text", ...}."""
    path = recording_path(root, url)
    doc = json.loads(path.read_text())
    change(doc)
    path.write_text(json.dumps(doc))


def respond(status: int, body: Any = None) -> Callable[[dict[str, Any]], None]:
    def change(doc: dict[str, Any]) -> None:
        doc["status"] = status
        doc.pop("json", None)
        doc.pop("text", None)
        if isinstance(body, str):
            doc["text"] = body
        else:
            doc["json"] = body if body is not None else {"message": "tampered"}

    return change


def first_attestation(doc: dict[str, Any]) -> dict[str, Any]:
    att: dict[str, Any] = doc["json"]["attestation_bundles"][0]["attestations"][0]
    return att


def flip_byte(b64: str, index: int) -> str:
    raw = bytearray(base64.b64decode(b64))
    raw[index] ^= 0x01
    return base64.b64encode(bytes(raw)).decode()


def lock(tmp_path: Path, sha: str = WHL_SHA, name: str = WHL, identities: str = "") -> Path:
    """A pylock.toml pinning only the sampleproject wheel, as uv exported it."""
    path = tmp_path / "pylock.toml"
    path.write_text(
        f"""lock-version = "1.0"
created-by = "uv"
requires-python = ">=3.12"

[[packages]]
name = "{SP}"
version = "{V}"
index = "https://pypi.org/simple"
wheels = [{{ url = "{WHL_URL.replace(WHL, name)}", hashes = {{ sha256 = "{sha}" }} }}]
{identities}"""
    )
    return path


def run(lockfile: Path, root: Path, capsys: pytest.CaptureFixture[str]) -> Outcome:
    code = main([str(lockfile), "--responses", str(root), "--format", "json"])
    out = capsys.readouterr().out
    if not out:
        return code, []
    doc = json.loads(out)
    assert doc["exit"]["code"] == code
    return code, [(r["state"], r["reason"]) for r in doc["results"]]


ATTESTED = (0, [("attested", "verified")])


# The exit code each reason must produce, written out (DESIGN.md §6) rather than computed with
# the code under test: contradictions exit 1, a known absence 5, anything unknown 4.
EXIT = {
    "signature-invalid": 1,
    "digest-mismatch": 1,
    "hash-not-in-release": 1,
    "ambiguous-hash": 1,
    "filename-conflict": 1,
    "inconsistent-release": 1,
    "no-provenance": 5,
}


def outcome(state: str, reason: str) -> Outcome:
    return EXIT.get(reason, 4), [(state, reason)]


# --- the untampered baseline ------------------------------------------------------------------


def test_untampered_wheel_is_attested(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    assert run(lock(tmp_path), pypi, capsys) == ATTESTED


def test_recorded_locks_end_to_end(capsys: Any) -> None:
    expected = [
        ("attested", "verified"),
        ("attested", "verified"),
        ("unattested", "no-provenance"),
        ("unattested", "no-provenance"),
        ("attested", "verified"),
        ("attested", "verified"),
    ]
    assert run(LOCKS / "pylock.toml", RECORDED, capsys) == (5, expected)
    assert run(LOCKS / "requirements.txt", RECORDED, capsys) == (5, expected)
    # uv.lock also lists the project being locked, which is not from an index: exit 4, not 5.
    code, rows = run(LOCKS / "uv.lock", RECORDED, capsys)
    assert (code, rows) == (4, [*expected[:2], ("unverifiable", "not-from-index"), *expected[2:]])


# --- the bundle: altered bytes and substituted bundles -> contradiction, exit 1 ---------------


def test_signature_altered_by_one_byte(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    def change(doc: dict[str, Any]) -> None:
        env = first_attestation(doc)["envelope"]
        env["signature"] = flip_byte(env["signature"], 20)

    edit(pypi, PROV, change)
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "signature-invalid")


def test_statement_altered_by_one_byte(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    def change(doc: dict[str, Any]) -> None:
        env = first_attestation(doc)["envelope"]
        env["statement"] = flip_byte(env["statement"], 40)

    edit(pypi, PROV, change)
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "signature-invalid")


def test_certificate_altered_by_one_byte(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    def change(doc: dict[str, Any]) -> None:
        vm = first_attestation(doc)["verification_material"]
        vm["certificate"] = flip_byte(vm["certificate"], 300)

    edit(pypi, PROV, change)
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "signature-invalid")


def test_transparency_log_entry_altered(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    def change(doc: dict[str, Any]) -> None:
        entry = first_attestation(doc)["verification_material"]["transparency_entries"][0]
        entry["integratedTime"] = str(int(entry["integratedTime"]) + 1)

    edit(pypi, PROV, change)
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "signature-invalid")


def test_bundle_for_a_sibling_file_of_the_same_release(
    tmp_path: Path, pypi: Path, capsys: Any
) -> None:
    # A genuine, valid attestation, but for the sdist: it names another file and another digest.
    sdist_body = json.loads(recording_path(pypi, PROV_SDIST).read_text())["json"]
    edit(pypi, PROV, lambda doc: doc.update(json=sdist_body))
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "signature-invalid")


def test_bundle_from_another_project(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    other = provenance_url("certifi", "2026.7.22", "certifi-2026.7.22-py3-none-any.whl")
    body = json.loads(recording_path(pypi, other).read_text())["json"]
    edit(pypi, PROV, lambda doc: doc.update(json=body))
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "signature-invalid")


@pytest.mark.parametrize(
    ("key", "value"),
    [
        ("repository", "pypa/sampleprojcet"),  # a look-alike of the real signer
        ("repository", "someone/sampleproject"),  # a fork of the real signer
        ("workflow", "publish.yml"),
    ],
)
def test_provenance_claims_a_different_publisher(
    tmp_path: Path, pypi: Path, capsys: Any, key: str, value: str
) -> None:
    # The publisher object is PyPI's JSON, but the certificate must bear it out. Rewriting it
    # does not move the identity; it breaks verification.
    edit(
        pypi,
        PROV,
        lambda doc: doc["json"]["attestation_bundles"][0]["publisher"].update({key: value}),
    )
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "signature-invalid")


def test_publisher_environment_is_not_bound_by_the_certificate(
    tmp_path: Path, pypi: Path, capsys: Any
) -> None:
    # Documented limit (DESIGN.md §3.3): Fulcio certificates carry no GitHub environment, so the
    # environment is PyPI's word. Changing it alone still verifies.
    edit(
        pypi,
        PROV,
        lambda doc: doc["json"]["attestation_bundles"][0]["publisher"].update(environment="x"),
    )
    assert run(lock(tmp_path), pypi, capsys) == ATTESTED


def test_one_bad_attestation_among_good_ones(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    def change(doc: dict[str, Any]) -> None:
        bundle = doc["json"]["attestation_bundles"][0]
        bad = json.loads(json.dumps(bundle["attestations"][0]))
        bad["envelope"]["signature"] = flip_byte(bad["envelope"]["signature"], 5)
        bundle["attestations"].append(bad)

    edit(pypi, PROV, change)
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "signature-invalid")


# --- the lockfile disagrees with PyPI ---------------------------------------------------------


def test_lock_hash_differs_from_the_file_pypi_serves(
    tmp_path: Path, pypi: Path, capsys: Any
) -> None:
    assert run(lock(tmp_path, sha=OTHER_SHA), pypi, capsys) == outcome(
        "unverifiable", "digest-mismatch"
    )


def test_lock_hash_differs_from_the_attested_hash(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    # Even if the JSON API were made to agree with the lock, the attestation is checked against
    # the lock's digest, so it cannot vouch for bytes it does not name.
    def change(doc: dict[str, Any]) -> None:
        for item in doc["json"]["urls"]:
            if item["filename"] == WHL:
                item["digests"]["sha256"] = OTHER_SHA

    edit(pypi, REL, change)
    assert run(lock(tmp_path, sha=OTHER_SHA), pypi, capsys) == outcome(
        "unverifiable", "signature-invalid"
    )


def test_requirements_hash_not_in_release(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text(f"sampleproject==4.0.0 --hash=sha256:{OTHER_SHA}\n")
    assert run(req, pypi, capsys) == outcome("unverifiable", "hash-not-in-release")


def test_requirements_single_hash_is_attested(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text(f"sampleproject==4.0.0 --hash=sha256:{WHL_SHA}\n")
    assert run(req, pypi, capsys) == ATTESTED


def test_file_not_in_release(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    other = "sampleproject-4.0.0-py2-none-any.whl"
    assert run(lock(tmp_path, name=other), pypi, capsys) == outcome(
        "unverifiable", "file-not-in-release"
    )


# --- the API answers badly: unverifiable, never unattested ------------------------------------


@pytest.mark.parametrize("status", [500, 503, 429, 403, 301])
def test_provenance_api_error(tmp_path: Path, pypi: Path, capsys: Any, status: int) -> None:
    edit(pypi, PROV, respond(status))
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "api-error")


@pytest.mark.parametrize("status", [500, 301])
def test_release_api_error(tmp_path: Path, pypi: Path, capsys: Any, status: int) -> None:
    edit(pypi, REL, respond(status))
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "api-error")


def test_provenance_404_is_unattested(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    edit(pypi, PROV, respond(404, {"message": "No provenance available"}))
    assert run(lock(tmp_path), pypi, capsys) == outcome("unattested", "no-provenance")


def test_release_404_is_unverifiable_not_unattested(
    tmp_path: Path, pypi: Path, capsys: Any
) -> None:
    # A deleted or quarantined release: we cannot see the file, so we cannot say it is unattested.
    edit(pypi, REL, respond(404, {"message": "Not Found"}))
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "release-not-found")


def test_no_recorded_response(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    recording_path(pypi, PROV).unlink()
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "api-error")


def test_recording_for_another_url_is_refused(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    edit(pypi, PROV, lambda doc: doc.update(url=PROV_SDIST))
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "api-error")


@pytest.mark.parametrize("url", [REL, PROV])
def test_body_is_not_json(tmp_path: Path, pypi: Path, capsys: Any, url: str) -> None:
    edit(pypi, url, respond(200, "<html>maintenance</html>"))
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "api-error")


@pytest.mark.parametrize(
    ("body", "reason"),
    [
        ({"version": 2, "attestation_bundles": []}, "malformed-provenance"),
        ({"version": 1}, "malformed-provenance"),
        ([], "malformed-provenance"),
        ({"version": 1, "attestation_bundles": [{"attestations": []}]}, "malformed-provenance"),
        ({"version": 1, "attestation_bundles": []}, "empty-provenance"),
    ],
)
def test_provenance_shape(tmp_path: Path, pypi: Path, capsys: Any, body: Any, reason: str) -> None:
    edit(pypi, PROV, respond(200, body))
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", reason)


def test_bundle_with_no_attestations_is_empty(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    edit(pypi, PROV, lambda doc: first_bundle(doc).update(attestations=[]))
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "empty-provenance")


def test_github_publisher_missing_repository_is_malformed(
    tmp_path: Path, pypi: Path, capsys: Any
) -> None:
    edit(pypi, PROV, lambda doc: first_bundle(doc)["publisher"].pop("repository"))
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "malformed-provenance")


def first_bundle(doc: dict[str, Any]) -> dict[str, Any]:
    bundle: dict[str, Any] = doc["json"]["attestation_bundles"][0]
    return bundle


def test_unknown_publisher_kind_is_unsupported(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    edit(pypi, PROV, lambda doc: first_bundle(doc)["publisher"].update(kind="ActiveState"))
    assert run(lock(tmp_path), pypi, capsys) == outcome(
        "unverifiable", "publisher-kind-unsupported"
    )


def test_extra_unsupported_bundle_is_not_ignored(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    def change(doc: dict[str, Any]) -> None:
        extra = json.loads(json.dumps(first_bundle(doc)))
        extra["publisher"] = {"kind": "ActiveState", "organization": "x"}
        doc["json"]["attestation_bundles"].append(extra)

    edit(pypi, PROV, change)
    assert run(lock(tmp_path), pypi, capsys) == outcome(
        "unverifiable", "publisher-kind-unsupported"
    )


def test_duplicated_good_bundle_is_still_attested(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    edit(pypi, PROV, lambda doc: doc["json"]["attestation_bundles"].append(first_bundle(doc)))
    assert run(lock(tmp_path), pypi, capsys) == ATTESTED


# --- the claimed source: identity rule on a real verified publisher (pypa/sampleproject) ------


def set_claims(
    project_urls: dict[str, str] | None, home_page: str | None = None
) -> Callable[[dict[str, Any]], None]:
    def change(doc: dict[str, Any]) -> None:
        doc["json"]["info"]["project_urls"] = project_urls
        doc["json"]["info"]["home_page"] = home_page

    return change


@pytest.mark.parametrize(
    "source",
    [
        "https://github.com/pypa/sampleprojcet",  # the metadata names a look-alike
        "https://github.com/someone/sampleproject",  # the metadata names a fork
    ],
)
def test_claim_names_another_repository(
    tmp_path: Path, pypi: Path, capsys: Any, source: str
) -> None:
    edit(pypi, REL, set_claims({"Source": source}))
    assert run(lock(tmp_path), pypi, capsys) == (1, [("identity-mismatch", "repository-differs")])


@pytest.mark.parametrize(
    ("project_urls", "home_page"),
    [
        # U+0435, a Cyrillic look-alike of "e": no repository can have that name.
        ({"Source": "https://github.com/pypa/sampleproj\u0435ct"}, None),
        # The same look-alike beside the real repository does not cancel it out.
        (
            {"Source": "https://github.com/pypa/sampleproj\u0435ct"},
            "https://github.com/pypa/sampleproject",
        ),
        ({"Source": "https://github.com/pypa/sample%20project"}, None),
    ],
)
def test_claim_that_cannot_name_a_repository_is_a_mismatch(
    tmp_path: Path,
    pypi: Path,
    capsys: Any,
    project_urls: dict[str, str],
    home_page: str | None,
) -> None:
    edit(pypi, REL, set_claims(project_urls, home_page))
    assert run(lock(tmp_path), pypi, capsys) == (
        1,
        [("identity-mismatch", "claimed-repository-invalid")],
    )


def test_claim_in_another_case_is_the_same_repository(
    tmp_path: Path, pypi: Path, capsys: Any
) -> None:
    edit(pypi, REL, set_claims({"Source": "https://github.com/PyPA/SampleProject.git"}))
    assert run(lock(tmp_path), pypi, capsys) == ATTESTED


def test_no_claimed_repository(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    edit(pypi, REL, set_claims({"Documentation": "https://packaging.python.org"}))
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "no-claimed-repository")


def test_ambiguous_claim(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    edit(
        pypi,
        REL,
        set_claims(
            {"Source": "https://github.com/pypa/sampleproject"},
            home_page="https://github.com/someone/sampleproject",
        ),
    )
    assert run(lock(tmp_path), pypi, capsys) == outcome(
        "unverifiable", "ambiguous-claimed-repository"
    )


def test_gitlab_claim_for_a_github_signer(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    edit(pypi, REL, set_claims({"Source": "https://gitlab.com/pypa/sampleproject"}))
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "claimed-host-differs")


# --- pylock attestation-identities ------------------------------------------------------------

PIN = """
[[packages.attestation-identities]]
kind = "GitHub"
repository = "{repository}"
workflow = "{workflow}"
"""


def test_lock_pin_matches(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    pinned = PIN.format(repository="PyPA/sampleproject", workflow="release.yml")
    assert run(lock(tmp_path, identities=pinned), pypi, capsys) == ATTESTED


def test_lock_pin_is_enough_without_metadata(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    edit(pypi, REL, set_claims(None))
    pinned = PIN.format(repository="pypa/sampleproject", workflow="release.yml")
    assert run(lock(tmp_path, identities=pinned), pypi, capsys) == ATTESTED


@pytest.mark.parametrize(
    ("repository", "workflow"),
    [("pypa/sampleproject", "publish.yml"), ("someone/sampleproject", "release.yml")],
)
def test_lock_pin_differs(
    tmp_path: Path, pypi: Path, capsys: Any, repository: str, workflow: str
) -> None:
    pinned = PIN.format(repository=repository, workflow=workflow)
    assert run(lock(tmp_path, identities=pinned), pypi, capsys) == (
        1,
        [("identity-mismatch", "lockfile-identity-differs")],
    )


# --- every hash the lock lists is bound, or the run cannot exit 0 -----------------------------
# An installer may check any hash the lock gives for a file (uv picked sha512 over sha256 in the
# case that found this; pip accepts a match on any --hash). A hash this tool cannot tie to the
# attested bytes is reported, never dropped.


def wheel_lock(tmp_path: Path, file_table: str, identities: str = "") -> Path:
    """A pylock.toml pinning the sampleproject wheel with a hand-written file table."""
    path = tmp_path / "pylock.toml"
    path.write_text(
        f"""lock-version = "1.0"
created-by = "hand"

[[packages]]
name = "{SP}"
version = "{V}"
index = "https://pypi.org/simple"
wheels = [{{ {file_table} }}]
{identities}"""
    )
    return path


SHA512_ELSEWHERE = "e" * 128


def test_sha512_beside_the_attested_sha256_is_unchecked(
    tmp_path: Path, pypi: Path, capsys: Any
) -> None:
    table = f'url = "{WHL_URL}", hashes = {{ sha256 = "{WHL_SHA}", sha512 = "{SHA512_ELSEWHERE}" }}'
    assert run(wheel_lock(tmp_path, table), pypi, capsys) == outcome(
        "unverifiable", "unchecked-hash"
    )


def test_upper_case_key_does_not_stand_in_for_sha256(
    tmp_path: Path, pypi: Path, capsys: Any
) -> None:
    table = f'url = "{WHL_URL}", hashes = {{ SHA256 = "{WHL_SHA}" }}'
    assert run(wheel_lock(tmp_path, table), pypi, capsys) == outcome(
        "unverifiable", "unchecked-hash"
    )


@pytest.mark.parametrize(
    "hashes",
    [
        f'sha256 = "{OTHER_SHA}", SHA256 = "{WHL_SHA}"',  # the lower-case key installs other bytes
        f'sha256 = "{WHL_SHA}", SHA256 = "{OTHER_SHA}"',
    ],
)
def test_case_variant_hash_keys_are_a_contradiction(
    tmp_path: Path, pypi: Path, capsys: Any, hashes: str
) -> None:
    table = f'url = "{WHL_URL}", hashes = {{ {hashes} }}'
    assert run(wheel_lock(tmp_path, table), pypi, capsys) == outcome(
        "unverifiable", "ambiguous-hash"
    )


def test_unchecked_hash_never_hides_a_contradiction(
    tmp_path: Path, pypi: Path, capsys: Any
) -> None:
    table = (
        f'url = "{WHL_URL}", hashes = {{ sha256 = "{OTHER_SHA}", sha512 = "{SHA512_ELSEWHERE}" }}'
    )
    assert run(wheel_lock(tmp_path, table), pypi, capsys) == outcome(
        "unverifiable", "digest-mismatch"
    )


def test_unchecked_hash_outranks_a_known_absence(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    # "PyPI has no provenance for the sha256 file" says nothing about the sha512 one.
    edit(pypi, PROV, respond(404))
    table = f'url = "{WHL_URL}", hashes = {{ sha256 = "{WHL_SHA}", sha512 = "{SHA512_ELSEWHERE}" }}'
    assert run(wheel_lock(tmp_path, table), pypi, capsys) == outcome(
        "unverifiable", "unchecked-hash"
    )


def test_requirements_every_hash_is_an_entry(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    req = tmp_path / "requirements.txt"
    req.write_text(
        f"sampleproject==4.0.0 --hash=sha256:{WHL_SHA} --hash=sha512:{SHA512_ELSEWHERE}\n"
    )
    assert run(req, pypi, capsys) == (
        4,
        [("attested", "verified"), ("unverifiable", "unchecked-hash")],
    )


def test_unchecked_hash_is_named_in_the_json(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    table = f'url = "{WHL_URL}", hashes = {{ sha256 = "{WHL_SHA}", sha512 = "{SHA512_ELSEWHERE}" }}'
    main([str(wheel_lock(tmp_path, table)), "--responses", str(pypi), "--format", "json"])
    (result,) = json.loads(capsys.readouterr().out)["results"]
    assert result["unchecked_hashes"] == ["sha512"]
    assert "sha512" in result["detail"]


# --- the lock must be consistent with itself --------------------------------------------------


def test_local_path_under_the_pypi_index(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    table = f'path = "vendor/{WHL}", hashes = {{ sha256 = "{WHL_SHA}" }}'
    assert run(wheel_lock(tmp_path, table), pypi, capsys) == outcome(
        "unverifiable", "url-not-on-index"
    )


def test_uv_local_path_under_the_pypi_registry(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    path = tmp_path / "uv.lock"
    path.write_text(
        f"""version = 1
[[package]]
name = "{SP}"
version = "{V}"
source = {{ registry = "https://pypi.org/simple" }}
wheels = [{{ path = "{WHL}", hash = "sha256:{WHL_SHA}" }}]
"""
    )
    assert run(path, pypi, capsys) == outcome("unverifiable", "url-not-on-index")


def test_explicit_name_disagrees_with_the_url(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    other_url = WHL_URL.replace(WHL, "totally-different-9.9.tar.gz")
    table = f'name = "{WHL}", url = "{other_url}", hashes = {{ sha256 = "{WHL_SHA}" }}'
    assert run(wheel_lock(tmp_path, table), pypi, capsys) == outcome(
        "unverifiable", "filename-conflict"
    )


def test_explicit_name_agreeing_with_the_url_is_attested(
    tmp_path: Path, pypi: Path, capsys: Any
) -> None:
    table = f'name = "{WHL}", url = "{WHL_URL}", hashes = {{ sha256 = "{WHL_SHA}" }}'
    assert run(wheel_lock(tmp_path, table), pypi, capsys) == ATTESTED


# --- PyPI disagrees with itself, or answers in a shape that is not quite right ----------------


def test_release_lists_the_file_twice_with_different_digests(
    tmp_path: Path, pypi: Path, capsys: Any
) -> None:
    def change(doc: dict[str, Any]) -> None:
        urls = doc["json"]["urls"]
        twin = json.loads(json.dumps(next(u for u in urls if u["filename"] == WHL)))
        twin["digests"]["sha256"] = OTHER_SHA
        urls.insert(0, twin)

    edit(pypi, REL, change)
    req = tmp_path / "requirements.txt"
    req.write_text(f"sampleproject==4.0.0 --hash=sha256:{WHL_SHA}\n")
    assert run(req, pypi, capsys) == outcome("unverifiable", "inconsistent-release")
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "inconsistent-release")


def test_provenance_version_true_is_not_version_1(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    def change(doc: dict[str, Any]) -> None:
        doc["json"]["version"] = True

    edit(pypi, PROV, change)
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "malformed-provenance")


def test_incompatible_log_entry_is_not_an_internal_error(
    tmp_path: Path, pypi: Path, capsys: Any
) -> None:
    def change(doc: dict[str, Any]) -> None:
        entry = first_attestation(doc)["verification_material"]["transparency_entries"][0]
        entry["kindVersion"] = {"kind": "x", "version": "y"}

    edit(pypi, PROV, change)
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "signature-invalid")


# --- a pinned identity turns a missing attestation into a finding -----------------------------


def test_pinned_identity_with_no_provenance(tmp_path: Path, pypi: Path, capsys: Any) -> None:
    edit(pypi, PROV, respond(404))
    pinned = PIN.format(repository="pypa/sampleproject", workflow="release.yml")
    assert run(lock(tmp_path, identities=pinned), pypi, capsys) == (
        1,
        [("identity-mismatch", "pinned-identity-unattested")],
    )


# --- claim URLs a browser would send elsewhere are not claims ---------------------------------


@pytest.mark.parametrize(
    "source",
    [
        "https://evil.example\\@github.com/pypa/sampleproject",
        "https://evil.example@github.com/pypa/sampleproject",
        "https://github.com:99999/pypa/sampleproject",
        "https://github.com:443/pypa/sampleproject",
    ],
)
def test_claim_url_with_userinfo_backslash_or_port(
    tmp_path: Path, pypi: Path, capsys: Any, source: str
) -> None:
    edit(pypi, REL, set_claims({"Source": source}))
    assert run(lock(tmp_path), pypi, capsys) == outcome("unverifiable", "no-claimed-repository")
