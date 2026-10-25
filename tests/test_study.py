"""The coverage page is a pure function of the recordings, and ``--check`` notices any drift.

These run under the suite's socket guard, so they also show the study needs no network.
"""

from __future__ import annotations

import shutil
from pathlib import Path
from typing import Any

import pytest

import study

PAGE = study.RESULTS
RESPONSES = study.RESPONSES


def test_committed_page_matches_the_recordings(capsys: Any) -> None:
    assert study.main(["--check"]) == 0
    assert "matches the recordings" in capsys.readouterr().out


def test_readme_table_is_the_page_table() -> None:
    # The README repeats the summary table; every row of it must be a row of the generated page.
    readme = (PAGE.parents[2] / "README.md").read_text(encoding="utf-8")
    section = readme.split("## The coverage study", 1)[1].split("\n## ", 1)[0]
    rows = [line for line in section.splitlines() if line.startswith("| `")]
    assert len(rows) == 4
    page = PAGE.read_text(encoding="utf-8").splitlines()
    assert all(row in page for row in rows), rows


def test_every_number_is_regenerated(tmp_path: Path, capsys: Any) -> None:
    # Change one count on a copy of the page: --check must fail and show the line.
    page = PAGE.read_text(encoding="utf-8")
    edited = page.replace("| `attested` | 12 (29.3%)", "| `attested` | 13 (31.7%)", 1)
    assert edited != page
    out = tmp_path / "coverage.md"
    out.write_text(edited, encoding="utf-8")
    assert study.main(["--check", "--output", str(out)]) == 1
    printed = capsys.readouterr().out
    assert "-| `attested` | 13 (31.7%)" in printed
    assert "+| `attested` | 12 (29.3%)" in printed


@pytest.fixture
def responses(tmp_path: Path) -> Path:
    copy = tmp_path / "responses"
    shutil.copytree(RESPONSES, copy)
    return copy


def test_a_recording_no_request_uses_fails_the_check(responses: Path, capsys: Any) -> None:
    stray = responses / "pypi.org" / "pypi" / "requests" / "2.0.0" / "json.json"
    stray.parent.mkdir(parents=True)
    stray.write_text("{}", encoding="utf-8")
    assert study.main(["--check", "--responses", str(responses)]) == 1
    assert "1 recording(s) no request uses" in capsys.readouterr().out


def test_a_missing_recording_is_unverifiable_and_fails_the_check(
    responses: Path, tmp_path: Path, capsys: Any
) -> None:
    # Lose pandas' provenance for one wheel: that file becomes unverifiable/api-error, never
    # unattested, and the page no longer matches.
    wheel = next((responses / "pypi.org" / "integrity" / "pandas").rglob("*.whl"))
    shutil.rmtree(wheel)
    out = tmp_path / "coverage.md"
    assert study.main(["--responses", str(responses), "--output", str(out)]) == 0
    page = out.read_text(encoding="utf-8")
    assert "| pandas | 3.0.6 | 58 | mixed: 57 attested, 1 unverifiable | `mixed` |" in page
    assert "| `unattested` | 25 (61.0%) | 188 (42.2%) |" in page
    capsys.readouterr()
    assert study.main(["--check", "--responses", str(responses)]) == 1
