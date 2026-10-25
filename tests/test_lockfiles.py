"""The three lockfile parsers and step 1 of the pipeline (DESIGN.md §2.1, §4 step 1).

Each fixture is summarised as (package, filename, step-1 reason). None means "go on to the API".
"""

from __future__ import annotations

import shutil
from pathlib import Path

import pytest

from conftest import FIXTURES
from lock_attest.lockfiles import load
from lock_attest.model import AttestationIdentity, BadInput, LockFormat, Reason, SourceKind
from lock_attest.precheck import entries, is_pypi_index

LOCKS = FIXTURES / "lockfiles"
REC = LOCKS / "recorded"

Row = tuple[str, str | None, Reason | None]

SAMPLE_WHL = "sampleproject-4.0.0-py3-none-any.whl"
SAMPLE_SDIST = "sampleproject-4.0.0.tar.gz"
SAMPLE_WHL_SHA = "c23e447ea90d796d1e645c35c4b2de125040add12a845825546f91c93f391b6b"
SAMPLE_SDIST_SHA = "0ace7980f82c5815ede4cd7bf9f6693684cec2ae47b9b7ade9add533b8627c6b"

RECORDED_FILES: list[Row] = [
    ("certifi", "certifi-2026.7.22.tar.gz", None),
    ("certifi", "certifi-2026.7.22-py3-none-any.whl", None),
    ("peppercorn", "peppercorn-0.6.tar.gz", None),
    ("peppercorn", "peppercorn-0.6-py3-none-any.whl", None),
    ("sampleproject", SAMPLE_SDIST, None),
    ("sampleproject", SAMPLE_WHL, None),
]


def rows(path: Path) -> list[Row]:
    return [
        (e.package.name, e.file.filename if e.file else None, e.reason) for e in entries(load(path))
    ]


# --- the recorded lockfiles -------------------------------------------------------------------


def test_recorded_pylock() -> None:
    lock = load(REC / "pylock.toml")
    assert lock.format is LockFormat.PYLOCK
    assert lock.warnings == ()
    assert rows(REC / "pylock.toml") == RECORDED_FILES


def test_recorded_uv_lock_reports_the_workspace_root_too() -> None:
    lock = load(REC / "uv.lock")
    assert lock.format is LockFormat.UV
    # The project being locked is an entry: the denominator is every entry in the lock.
    assert rows(REC / "uv.lock") == [
        *RECORDED_FILES[:2],
        ("demo", None, Reason.NOT_FROM_INDEX),
        *RECORDED_FILES[2:],
    ]
    demo = next(p for p in lock.packages if p.name == "demo")
    assert demo.source is SourceKind.VIRTUAL


def test_recorded_requirements_names_hashes_not_files() -> None:
    lock = load(REC / "requirements.txt")
    assert lock.format is LockFormat.REQUIREMENTS
    got = [(e.package.name, e.package.version, e.file and e.file.sha256) for e in entries(lock)]
    assert ("sampleproject", "4.0.0", SAMPLE_SDIST_SHA) in got
    assert ("sampleproject", "4.0.0", SAMPLE_WHL_SHA) in got
    assert len(got) == 6
    assert all(e.file is not None and e.file.filename is None for e in entries(lock))
    assert all(e.reason is None for e in entries(lock))


def test_all_three_formats_pin_the_same_files() -> None:
    by_format = {}
    for name in ("pylock.toml", "uv.lock", "requirements.txt"):
        lock = load(REC / name)
        by_format[name] = sorted(
            (p.name, p.version, f.sha256) for p in lock.packages for f in p.files
        )
    assert by_format["pylock.toml"] == by_format["uv.lock"] == by_format["requirements.txt"]


def test_file_details_survive_parsing() -> None:
    lock = load(REC / "uv.lock")
    sample = next(p for p in lock.packages if p.name == "sampleproject")
    assert sample.version == "4.0.0"
    assert sample.indexes == ("https://pypi.org/simple",)
    whl = next(f for f in sample.files if f.filename == SAMPLE_WHL)
    assert whl.sha256 == SAMPLE_WHL_SHA
    assert whl.url is not None and whl.url.startswith("https://files.pythonhosted.org/")


# --- pylock.toml edges --------------------------------------------------------------------------


def test_pylock_non_pypi_index() -> None:
    assert rows(LOCKS / "pylock.nonpypi.toml") == [
        (
            "torch",
            "torch-2.8.0+cpu-cp312-cp312-manylinux_2_28_x86_64.whl",
            Reason.UNSUPPORTED_INDEX,
        ),
        ("sampleproject", SAMPLE_WHL, None),  # trailing "/" on the PyPI index is accepted
    ]


def test_pylock_edges() -> None:
    assert rows(LOCKS / "pylock.edges.toml") == [
        ("from-git", None, Reason.NOT_FROM_INDEX),
        ("from-dir", None, Reason.NOT_FROM_INDEX),
        ("from-archive", None, Reason.NOT_FROM_INDEX),
        ("sample-project", SAMPLE_SDIST, Reason.UNCHECKED_HASH),
        ("certifi", "certifi-2026.7.22-py3-none-any.whl", Reason.URL_NOT_ON_INDEX),
        ("peppercorn", "peppercorn-0.6-py3-none-any.whl", None),
        ("no-version", "no_version-1.0-py3-none-any.whl", Reason.NOT_PINNED),
        ("upper-key", "upper_key-1.0-py3-none-any.whl", Reason.UNCHECKED_HASH),
        ("case-twins", "case_twins-1.0-py3-none-any.whl", Reason.AMBIGUOUS_HASH),
        ("two-algorithms", "two_algorithms-1.0-py3-none-any.whl", None),
        ("local-path", "local_path-1.0-py3-none-any.whl", Reason.URL_NOT_ON_INDEX),
        ("name-conflict", "name_conflict-1.0-py3-none-any.whl", Reason.FILENAME_CONFLICT),
    ]


def test_pylock_edge_details() -> None:
    lock = load(LOCKS / "pylock.edges.toml")
    assert lock.warnings == (
        "unknown top-level key 'future-top-level-key' ignored",
        "packages[3] (sample-project): unknown key 'future-package-key' ignored",
    )
    sample = next(p for p in lock.packages if p.name == "sample-project")
    assert sample.files[0].other_hashes == ("sha512",)
    upper = next(p for p in lock.packages if p.name == "upper-key")
    assert (upper.files[0].sha256, upper.files[0].other_hashes) == (None, ("SHA256",))
    twins = next(p for p in lock.packages if p.name == "case-twins")
    assert twins.files[0].other_hashes == ("SHA256",)
    pepper = next(p for p in lock.packages if p.name == "peppercorn")
    # An upper-case digest is normalised; the key itself must be exactly "sha256".
    assert pepper.files[0].sha256 == (
        "46125cad688a9cf3b08e463bcb797891ee73ece93602a8ea6f14e40d1042d454"
    )
    assert pepper.identities == (
        AttestationIdentity(
            kind="GitHub",
            fields=(("repository", "Pylons/peppercorn"), ("workflow", "release.yml")),
        ),
    )


def test_pylock_unknown_major_version_is_bad_input() -> None:
    with pytest.raises(BadInput, match=r"unsupported lock-version '2\.0'"):
        load(LOCKS / "pylock.v2.toml")


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ('lock-version = "1.0"\n[[packages]]\nname = "x"\nversion = "1"\n', "no source"),
        (
            'lock-version = "1.0"\n[[packages]]\nname = "x"\n'
            'sdist = { url = "https://files.pythonhosted.org/x-1.tar.gz", hashes = {} }\n',
            "at least one entry",
        ),
        (
            'lock-version = "1.0"\n[[packages]]\nname = "x"\n'
            'sdist = { url = "https://files.pythonhosted.org/x-1.tar.gz", '
            'hashes = { sha256 = "abc" } }\n',
            "not a SHA-256",
        ),
        (
            'lock-version = "1.0"\n[[packages]]\nname = "x"\n'
            '[packages.directory]\npath = "."\n[packages.sdist]\nurl = "https://x/x.tar.gz"\n'
            "hashes = { sha256 = "
            '"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" }\n',
            "mutually exclusive",
        ),
        ('created-by = "x"\n', "missing or non-string lock-version"),
        ("this is = not toml [", "not valid TOML"),
    ],
)
def test_pylock_structural_errors(tmp_path: Path, body: str, message: str) -> None:
    lock = tmp_path / "pylock.toml"
    lock.write_text(body)
    with pytest.raises(BadInput, match=message):
        load(lock)


# --- uv.lock edges ------------------------------------------------------------------------------


def test_uv_non_pypi_registry() -> None:
    assert rows(LOCKS / "uv-nonpypi" / "uv.lock") == [
        ("internal-lib", "internal_lib-1.2.3-py3-none-any.whl", Reason.UNSUPPORTED_INDEX),
    ]


def test_uv_sources_and_missing_hash() -> None:
    assert rows(LOCKS / "uv-sources" / "uv.lock") == [
        ("app", None, Reason.NOT_FROM_INDEX),
        ("from-git", None, Reason.NOT_FROM_INDEX),
        ("from-path", None, Reason.NOT_FROM_INDEX),
        ("from-url", None, Reason.NOT_FROM_INDEX),
        ("sampleproject", SAMPLE_SDIST, Reason.NO_SHA256),
        ("sampleproject", SAMPLE_WHL, None),
    ]
    kinds = {p.name: p.source for p in load(LOCKS / "uv-sources" / "uv.lock").packages}
    assert kinds == {
        "app": SourceKind.EDITABLE,
        "from-git": SourceKind.VCS,
        "from-path": SourceKind.PATH,
        "from-url": SourceKind.URL,
        "sampleproject": SourceKind.INDEX,
    }


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("version = 2\n[[package]]\n", "unsupported uv.lock version 2"),
        ("version = 1\n", r"no \[\[package\]\] entries"),
        (
            'version = 1\n[[package]]\nname = "x"\nversion = "1"\n'
            'source = { registry = "https://pypi.org/simple", git = "https://x" }\n',
            "expected exactly one of",
        ),
        (
            'version = 1\n[[package]]\nname = "x"\nversion = "1"\n'
            'source = { registry = "https://pypi.org/simple" }\n',
            "neither sdist nor wheels",
        ),
        (
            'version = 1\n[[package]]\nname = "x"\nversion = "1"\n'
            'source = { registry = "https://pypi.org/simple" }\n'
            'sdist = { url = "https://files.pythonhosted.org/x-1.tar.gz", hash = "deadbeef" }\n',
            "expected 'algorithm:hex'",
        ),
    ],
)
def test_uv_structural_errors(tmp_path: Path, body: str, message: str) -> None:
    lock = tmp_path / "uv.lock"
    lock.write_text(body)
    with pytest.raises(BadInput, match=message):
        load(lock)


# --- requirements.txt edges ---------------------------------------------------------------------


def test_requirements_without_hashes_are_unverifiable() -> None:
    assert rows(LOCKS / "no-hashes.txt") == [
        ("sampleproject", None, Reason.NO_SHA256),
        ("peppercorn", None, Reason.NO_SHA256),
    ]


def test_requirements_extra_index_makes_every_entry_unsupported() -> None:
    assert rows(LOCKS / "extra-index.txt") == [("sampleproject", None, Reason.UNSUPPORTED_INDEX)]


def test_requirements_last_index_url_wins() -> None:
    lock = load(LOCKS / "custom-index.txt")
    assert lock.packages[0].indexes == ("https://pypi.internal.example.invalid/simple",)
    assert rows(LOCKS / "custom-index.txt") == [("sampleproject", None, Reason.UNSUPPORTED_INDEX)]


def test_requirements_include_is_bad_input() -> None:
    with pytest.raises(BadInput, match="includes are not followed"):
        load(LOCKS / "include.txt")


def test_requirements_edges() -> None:
    lock = load(LOCKS / "edges.txt")
    assert rows(LOCKS / "edges.txt") == [
        ("sample-project", None, None),
        ("sample-project", None, None),
        ("peppercorn", None, Reason.UNCHECKED_HASH),
        ("pair", None, None),
        ("pair", None, Reason.UNCHECKED_HASH),
        ("pair", None, Reason.UNCHECKED_HASH),
        ("certifi", None, Reason.NOT_PINNED),
        ("wildcard", None, Reason.NOT_PINNED),
        ("direct", None, Reason.NOT_FROM_INDEX),
        ("./local-package", None, Reason.NOT_FROM_INDEX),
        ("./vendor/local_wheel-1.0-py3-none-any.whl", None, Reason.NOT_FROM_INDEX),
    ]
    sample = lock.packages[0]
    # The continuation lines were joined, the duplicate hash counted once, case normalised.
    assert [f.sha256 for f in sample.files] == [SAMPLE_WHL_SHA, SAMPLE_SDIST_SHA]
    assert sample.version == "4.0.0"
    assert sample.location == "line 6 (sample-project)"
    assert lock.packages[1].version == "0.6"  # "===" is an exact pin
    assert [f.other_hashes for f in lock.packages[2].files] == [(), ("sha512",), ("SHA256",)]
    assert lock.warnings == ()


def test_requirements_trusted_host_is_warned_about(tmp_path: Path) -> None:
    path = tmp_path / "requirements.txt"
    path.write_text(
        f"--trusted-host pypi.org\nsampleproject==4.0.0 --hash=sha256:{SAMPLE_WHL_SHA}\n"
    )
    lock = load(path)
    assert lock.warnings == (
        "line 1: --trusted-host pypi.org turns off TLS certificate checks for that host in pip; "
        "the hashes still bind the files",
    )
    assert rows(path) == [("sampleproject", None, None)]


@pytest.mark.parametrize(
    ("body", "message"),
    [
        ("--no-such-option\n", "unsupported option '--no-such-option'"),
        ("-c constraints.txt\n", "includes are not followed"),
        ("x==1 --config-settings=a=b\n", "unsupported per-requirement option"),
        ("x==1 --hash=sha256:abc\n", "not a SHA-256"),
        ("x==1 --hash=abc\n", "expects 'algorithm:hex'"),
        ("--index-url\n", "needs a value"),
        ("!!! not a requirement\n", "not a requirement"),
    ],
)
def test_requirements_structural_errors(tmp_path: Path, body: str, message: str) -> None:
    lock = tmp_path / "requirements.txt"
    lock.write_text(body)
    with pytest.raises(BadInput, match=message):
        load(lock)


def test_requirements_no_index(tmp_path: Path) -> None:
    lock = tmp_path / "requirements.txt"
    lock.write_text(
        f"--no-index\n--find-links ./wheels\nsampleproject==4.0.0 --hash=sha256:{SAMPLE_WHL_SHA}\n"
    )
    assert rows(lock) == [("sampleproject", None, Reason.UNSUPPORTED_INDEX)]


# --- format detection and the index rule --------------------------------------------------------


@pytest.mark.parametrize("name", ["poetry.lock", "Pipfile.lock", "pylock.toml.bak", "lock.toml"])
def test_unknown_names_are_bad_input(tmp_path: Path, name: str) -> None:
    target = tmp_path / name
    shutil.copy(REC / "pylock.toml", target)
    with pytest.raises(BadInput, match="cannot tell the lockfile format"):
        load(target)


def test_named_pylock_is_recognised(tmp_path: Path) -> None:
    target = tmp_path / "pylock.dev.toml"
    shutil.copy(REC / "pylock.toml", target)
    assert load(target).format is LockFormat.PYLOCK


def test_unreadable_file_is_bad_input(tmp_path: Path) -> None:
    with pytest.raises(BadInput, match="cannot read"):
        load(tmp_path / "uv.lock")


@pytest.mark.parametrize(
    ("url", "ok"),
    [
        ("https://pypi.org/simple", True),
        ("https://pypi.org/simple/", True),
        ("https://PyPI.org/simple", True),  # hosts are case-insensitive
        ("http://pypi.org/simple", False),
        ("https://pypi.org.evil.example/simple", False),
        ("https://evil.example/pypi.org/simple", False),
        ("https://user@pypi.org/simple", False),
        ("https://pypi.org:8443/simple", False),
        ("https://test.pypi.org/simple", False),
        ("https://pypi.org/simple?x=1", False),
    ],
)
def test_pypi_index_rule(url: str, ok: bool) -> None:
    assert is_pypi_index(url) is ok
