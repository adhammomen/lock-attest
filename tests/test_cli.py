"""The command line, the exit-code table (DESIGN.md §6), and the transports behind --responses,
--live and --record."""

from __future__ import annotations

import json
import socket
from pathlib import Path
from typing import Any, NoReturn

import pytest

from conftest import FIXTURES
from lock_attest import cli
from lock_attest.model import Reason
from lock_attest.pypi import (
    INTEGRITY_ACCEPT,
    JSON_ACCEPT,
    UNRECORDED,
    Client,
    LiveTransport,
    RecordedTransport,
    RecordingTransport,
    Response,
    TransportError,
    provenance_url,
    recording_path,
    release_url,
)
from lock_attest.report import Exit, exit_code
from lock_attest.verify import Result

RECORDED = FIXTURES / "pypi"
STUDY_RESPONSES = Path(__file__).resolve().parent.parent / "eval" / "responses"
PYLOCK = FIXTURES / "lockfiles" / "recorded" / "pylock.toml"


def res(reason: Reason) -> Result:
    return Result("p", "1", "p-1.tar.gz", None, "x", reason, "")


# --- exit codes -------------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("reasons", "code"),
    [
        ([Reason.VERIFIED, Reason.VERIFIED], Exit.ALL_ATTESTED),
        ([Reason.VERIFIED, Reason.NO_PROVENANCE], Exit.UNATTESTED),
        ([Reason.NO_PROVENANCE] * 3, Exit.UNATTESTED),  # never 0 short of every file verified
        ([Reason.NO_PROVENANCE, Reason.API_ERROR], Exit.INCOMPLETE),
        ([Reason.API_ERROR, Reason.REPOSITORY_DIFFERS], Exit.FINDING),
        ([Reason.NO_PROVENANCE, Reason.SIGNATURE_INVALID], Exit.FINDING),
        ([Reason.VERIFIED, Reason.LOCKFILE_IDENTITY_DIFFERS], Exit.FINDING),
        ([Reason.VERIFIED, Reason.NOT_FROM_INDEX], Exit.INCOMPLETE),
        ([], Exit.INCOMPLETE),  # an empty lock verified nothing
    ],
)
def test_exit_code_precedence(reasons: list[Reason], code: Exit) -> None:
    assert exit_code([res(r) for r in reasons]) is code


def test_every_reason_has_a_nonzero_exit_except_verified() -> None:
    for reason in Reason:
        code = exit_code([res(reason)])
        assert (code is Exit.ALL_ATTESTED) == (reason is Reason.VERIFIED), reason


# --- the command line -------------------------------------------------------------------------


@pytest.mark.parametrize(
    "argv",
    [
        [str(PYLOCK)],  # neither --responses nor --live: we never guess which evidence to use
        [str(PYLOCK), "--live", "--responses", str(RECORDED)],
        [str(PYLOCK), "--responses", str(RECORDED), "--record", "x"],
        [str(PYLOCK), "--responses", str(PYLOCK)],  # not a directory
        [str(PYLOCK), "--responses", str(RECORDED), "--format", "xml"],
        [],
    ],
)
def test_usage_errors_exit_2(argv: list[str], capsys: Any) -> None:
    assert cli.main(argv) == Exit.USAGE
    assert capsys.readouterr().err


@pytest.mark.parametrize(
    "lockfile",
    [
        FIXTURES / "lockfiles" / "missing" / "pylock.toml",
        FIXTURES / "lockfiles" / "README.md",  # a name that is no lockfile format
        FIXTURES / "lockfiles" / "pylock.v2.toml",
        FIXTURES / "lockfiles" / "include.txt",
    ],
)
def test_bad_input_exits_3(lockfile: Path, capsys: Any) -> None:
    assert cli.main([str(lockfile), "--responses", str(RECORDED)]) == Exit.BAD_INPUT
    captured = capsys.readouterr()
    assert captured.out == "" and "bad input" in captured.err


def test_internal_error_exits_70(monkeypatch: pytest.MonkeyPatch, capsys: Any) -> None:
    def broken(*args: Any) -> None:
        raise KeyError("a bug")

    monkeypatch.setattr(cli, "check", broken)
    assert cli.main([str(PYLOCK), "--responses", str(RECORDED)]) == Exit.INTERNAL
    captured = capsys.readouterr()
    assert captured.out == "" and "not a verdict" in captured.err


def test_help_and_version_exit_0(capsys: Any) -> None:
    assert cli.main(["--help"]) == 0
    assert "exit codes" in capsys.readouterr().out
    assert cli.main(["--version"]) == 0


def test_table_output(capsys: Any) -> None:
    assert cli.main([str(PYLOCK), "--responses", str(RECORDED)]) == Exit.UNATTESTED
    out = capsys.readouterr().out
    assert "6 files: 4 attested, 0 identity-mismatch, 2 unattested, 0 unverifiable" in out
    assert "offline: PyPI responses recorded 2026-09-27" in out
    assert "peppercorn peppercorn-0.6.tar.gz: GET https://pypi.org/integrity/" in out
    assert out.rstrip().endswith("exit 5 (UNATTESTED)")


def test_json_output_is_complete(capsys: Any) -> None:
    cli.main([str(PYLOCK), "--responses", str(RECORDED), "--format", "json"])
    doc = json.loads(capsys.readouterr().out)
    assert doc["mode"] == "recorded" and doc["retrieved"] == ["2026-09-27"]
    assert doc["summary"]["states"] == {
        "attested": 4,
        "identity-mismatch": 0,
        "unattested": 2,
        "unverifiable": 0,
    }
    assert doc["exit"] == {"code": 5, "name": "UNATTESTED"}
    first = doc["results"][0]
    assert set(first) == {
        "package", "version", "filename", "sha256", "location", "state", "reason", "class",
        "detail", "signed_by", "claimed", "unchecked_hashes",
    }  # fmt: skip
    by_file = {r["filename"]: r for r in doc["results"]}
    certifi = by_file["certifi-2026.7.22-py3-none-any.whl"]
    assert certifi["signed_by"] == ["github.com/certifi/python-certifi"]
    assert certifi["claimed"] == ["github.com/certifi/python-certifi"]
    assert certifi["unchecked_hashes"] == []
    # No provenance: nothing was verified, so nobody signed it.
    assert by_file["peppercorn-0.6.tar.gz"]["signed_by"] == []


@pytest.fixture
def unreachable(monkeypatch: pytest.MonkeyPatch) -> list[str]:
    """A network that refuses every connection, as a real outage would, recording each host."""
    attempts: list[str] = []

    def refuse(address: tuple[str, int], *args: Any, **kwargs: Any) -> NoReturn:
        attempts.append(address[0])
        raise ConnectionRefusedError(f"refused: {address}")

    monkeypatch.setattr(socket, "create_connection", refuse)
    return attempts


def test_live_outage_is_unverifiable_never_unattested(unreachable: list[str], capsys: Any) -> None:
    code = cli.main([str(PYLOCK), "--live", "--format", "json"])
    doc = json.loads(capsys.readouterr().out)
    assert code == Exit.INCOMPLETE
    assert {(r["state"], r["reason"]) for r in doc["results"]} == {("unverifiable", "api-error")}
    # One release document per package, each asked once, and only of PyPI.
    assert unreachable == ["pypi.org"] * 3


def test_recorded_mode_never_opens_a_connection(unreachable: list[str], capsys: Any) -> None:
    assert cli.main([str(PYLOCK), "--responses", str(RECORDED)]) == Exit.UNATTESTED
    assert unreachable == []


# --- transports -------------------------------------------------------------------------------


def test_urls() -> None:
    assert (
        release_url("Sample_Project", "4.0.0") == "https://pypi.org/pypi/sample-project/4.0.0/json"
    )
    assert provenance_url("a", "1.0+local", "a-1.0+local.tar.gz") == (
        "https://pypi.org/integrity/a/1.0%2Blocal/a-1.0%2Blocal.tar.gz/provenance"
    )


def test_recording_path_round_trips_and_refuses_traversal(tmp_path: Path) -> None:
    url = provenance_url("a", "1.0+local", "a-1.0+local.tar.gz")
    assert recording_path(tmp_path, url) == (
        tmp_path / "pypi.org/integrity/a/1.0+local/a-1.0+local.tar.gz/provenance.json"
    )
    with pytest.raises(TransportError):
        recording_path(tmp_path, "https://pypi.org/pypi/a/%2E%2E/json")
    with pytest.raises(TransportError):
        recording_path(tmp_path, "https://pypi.org/pypi/a%2Fb/1/json")


def test_live_transport_refuses_non_pypi_urls() -> None:
    with pytest.raises(ValueError, match="non-PyPI"):
        LiveTransport().get("https://pypi.org.evil.example/pypi/a/1/json", JSON_ACCEPT)


def test_live_transport_network_failure_is_a_transport_error(unreachable: list[str]) -> None:
    with pytest.raises(TransportError, match="refused"):
        LiveTransport().get(release_url("a", "1"), JSON_ACCEPT)
    assert unreachable == ["pypi.org"]


class FakeTransport:
    def __init__(self, responses: dict[str, Response]) -> None:
        self.responses = responses
        self.calls: list[tuple[str, str]] = []

    def get(self, url: str, accept: str) -> Response:
        self.calls.append((url, accept))
        return self.responses[url]


def test_recording_round_trips_through_recorded_transport(tmp_path: Path) -> None:
    rel, prov = release_url("a", "1"), provenance_url("a", "1", "a-1.tar.gz")
    fake = FakeTransport(
        {rel: Response(200, b'{"urls": []}'), prov: Response(503, b"<html>busy</html>")}
    )
    recorder = RecordingTransport(fake, tmp_path)
    assert recorder.get(rel, JSON_ACCEPT) == Response(200, b'{"urls": []}')
    recorder.get(prov, INTEGRITY_ACCEPT)
    doc = json.loads(recording_path(tmp_path, rel).read_text())
    assert doc["url"] == rel and doc["accept"] == JSON_ACCEPT and doc["retrieved"]
    replay = RecordedTransport(tmp_path)
    assert json.loads(replay.get(rel, JSON_ACCEPT).body) == {"urls": []}
    assert replay.get(prov, INTEGRITY_ACCEPT) == Response(503, b"<html>busy</html>")
    with pytest.raises(TransportError, match="not a response to"):
        replay.get(rel, INTEGRITY_ACCEPT)  # right URL, wrong Accept


def test_recorder_leaves_out_the_fields_nothing_reads(tmp_path: Path) -> None:
    rel, prov = release_url("a", "1"), provenance_url("a", "1", "a-1.tar.gz")
    served = {
        "info": {"name": "a", "description": "# a\nThe README.", "downloads": {"last_day": -1}},
        "urls": [{"filename": "a-1.tar.gz", "downloads": -1}],
        "vulnerabilities": [],
    }
    # A provenance is recorded whole, even if it happened to carry a key of the same name.
    attested = {"version": 1, "vulnerabilities": "kept"}
    fake = FakeTransport(
        {
            rel: Response(200, json.dumps(served).encode()),
            prov: Response(200, json.dumps(attested).encode()),
        }
    )
    recorder = RecordingTransport(fake, tmp_path)
    # The caller still gets the body PyPI served; only the file on disk is trimmed.
    assert json.loads(recorder.get(rel, JSON_ACCEPT).body) == served
    recorder.get(prov, INTEGRITY_ACCEPT)
    doc = json.loads(recording_path(tmp_path, rel).read_text())
    assert doc["json"] == {"info": {"name": "a"}, "urls": [{"filename": "a-1.tar.gz"}]}
    assert doc["dropped"] == list(UNRECORDED)
    kept = json.loads(recording_path(tmp_path, prov).read_text())
    assert kept["json"] == attested and "dropped" not in kept


def _keys(value: Any) -> set[str]:
    if isinstance(value, dict):
        return set(value).union(*(_keys(v) for v in value.values()))
    if isinstance(value, list):
        return set().union(*(_keys(v) for v in value))
    return set()


@pytest.mark.parametrize("root", [RECORDED, STUDY_RESPONSES], ids=["fixtures", "study"])
def test_no_recording_holds_a_field_the_recorder_leaves_out(root: Path) -> None:
    unread = {path.rsplit(".", 1)[-1] for path in UNRECORDED}
    files = sorted(root.rglob("json.json"))
    assert files
    for path in files:
        body = json.loads(path.read_text())["json"]
        assert not unread & _keys(body), path


def test_client_asks_each_url_once() -> None:
    rel = release_url("a", "1")
    fake = FakeTransport({rel: Response(200, b"{}")})
    client = Client(fake)
    client.release("a", "1")
    client.release("A", "1")
    assert fake.calls == [(rel, JSON_ACCEPT)]


def test_every_recorded_fixture_names_its_request_and_date() -> None:
    files = sorted(RECORDED.rglob("*.json"))
    assert files
    for path in files:
        doc = json.loads(path.read_text())
        assert recording_path(RECORDED, doc["url"]) == path
        assert doc["accept"] in {JSON_ACCEPT, INTEGRITY_ACCEPT}
        assert isinstance(doc["status"], int) and doc["retrieved"] == "2026-09-27"
