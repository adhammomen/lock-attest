"""The Sigstore trust root is the copy inside the installed ``sigstore`` package.

Left alone, ``pypi-attestations`` verifies with ``Verifier.production(offline=True)``, which reads
``trusted_root.json`` unverified from the user cache directory and writes it there on first use.
These tests plant a broken root where that code would look, and check that the verdict does not
change and that nothing is written. (The cache location comes from XDG variables on Linux, where
CI runs.)
"""

from __future__ import annotations

import json
import os
from importlib import resources
from pathlib import Path
from typing import Any

import pypi_attestations._impl
import pytest
from sigstore.verify import Verifier

from conftest import FIXTURES
from lock_attest.cli import main

LOCK = FIXTURES / "lockfiles" / "recorded" / "pylock.toml"
RECORDED = FIXTURES / "pypi"
TUF = "https%3A%2F%2Ftuf-repo-cdn.sigstore.dev"


def summary(capsys: Any) -> tuple[int, dict[str, int]]:
    code = main([str(LOCK), "--responses", str(RECORDED), "--format", "json"])
    doc = json.loads(capsys.readouterr().out)
    return code, doc["summary"]["states"]


EXPECTED = (5, {"attested": 4, "identity-mismatch": 0, "unattested": 2, "unverifiable": 0})


def files_under(root: Path) -> list[str]:
    return sorted(str(p.relative_to(root)) for p in root.rglob("*") if p.is_file())


def test_a_planted_cache_root_is_not_read(capsys: Any) -> None:
    cache = Path(os.environ["XDG_CACHE_HOME"]) / "sigstore-python" / "tuf" / TUF
    cache.mkdir(parents=True)
    embedded = resources.files("sigstore._store").joinpath(TUF, "trusted_root.json")
    root = json.loads(embedded.read_text())
    root["tlogs"] = []  # a root with no transparency log: verification cannot use it
    (cache / "trusted_root.json").write_text(json.dumps(root))
    assert summary(capsys) == EXPECTED


def test_verification_writes_nothing(capsys: Any) -> None:
    dirs = [Path(os.environ[v]) for v in ("XDG_CACHE_HOME", "XDG_DATA_HOME")]
    assert summary(capsys) == EXPECTED
    assert [files_under(d) for d in dirs] == [[], []]


def test_the_verifier_factory_is_restored(capsys: Any) -> None:
    summary(capsys)
    assert vars(pypi_attestations._impl)["Verifier"] is Verifier


def test_an_unexpected_factory_is_refused(monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    # If pypi-attestations stops building its verifier this way, fail rather than fall back to
    # the cache.
    monkeypatch.setattr(pypi_attestations._impl, "Verifier", object)
    assert main([str(LOCK), "--responses", str(RECORDED)]) == 70
    assert "internal error" in capsys.readouterr().err
