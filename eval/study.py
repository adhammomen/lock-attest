"""Regenerate ``results/coverage.md`` from the PyPI responses recorded under ``responses/``.

    python eval/study.py            write results/coverage.md (no network)
    python eval/study.py --check    exit 1 unless results/coverage.md is exactly what the
                                    recordings give, and every recording is used (no network)
    python eval/study.py --record   ask PyPI now, replace responses/, then write

Every number in the page comes from running lock-attest's own pipeline over the locks in
``locks/``, plus two release probes for the litellm versions no lock can pin (their files are
gone, so there is no hash to lock). ``--record`` is the only network step, and it only reads.
"""

from __future__ import annotations

import argparse
import difflib
import logging
import shutil
import statistics
import sys
import tempfile
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass, field
from pathlib import Path

from packaging.version import Version

from lock_attest.lockfiles import load
from lock_attest.model import State, normalize_name
from lock_attest.pypi import (
    Client,
    LiveTransport,
    RecordedTransport,
    RecordingTransport,
    Response,
    Transport,
    TransportError,
    recording_path,
)
from lock_attest.verify import Result, check

EVAL = Path(__file__).resolve().parent
STUDY_IN = EVAL / "study.in"
STUDY_LOCK = EVAL / "locks" / "study.txt"
LITELLM_LOCKS = ("1.82.5", "1.82.6", "1.83.0")
# Quarantined after the March 2026 incident (BerriAI/litellm#24518). No lock can pin them, so the
# study asks PyPI directly, for the release and for the two filenames every neighbouring release
# used.
LITELLM_REMOVED = ("1.82.7", "1.82.8")
RESULTS = EVAL / "results" / "coverage.md"
RESPONSES = EVAL / "responses"

STATES = tuple(State)


@dataclass
class Tracking:
    """A transport wrapper that remembers every URL it was asked for."""

    inner: Transport
    urls: set[str] = field(default_factory=set)

    def get(self, url: str, accept: str) -> Response:
        self.urls.add(url)
        return self.inner.get(url, accept)


@dataclass(frozen=True)
class Probe:
    url: str
    answer: str  # "HTTP 404", or the transport error


@dataclass(frozen=True)
class Study:
    categories: tuple[tuple[str, tuple[str, ...]], ...]  # (category, package names in order)
    results: tuple[Result, ...]
    litellm: tuple[tuple[str, tuple[Result, ...]], ...]  # (version, results)
    probes: tuple[tuple[str, tuple[Probe, ...]], ...]  # (version, probes)
    retrieved: tuple[str, ...]


def read_categories(path: Path) -> tuple[tuple[str, tuple[str, ...]], ...]:
    out: list[tuple[str, list[str]]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.startswith("## "):
            out.append((line[3:].strip(), []))
        elif line.strip() and not line.startswith("#"):
            if not out:
                raise SystemExit(f"{path}: a package before the first '## <category>' line")
            out[-1][1].append(normalize_name(line.split("==")[0].strip()))
    return tuple((c, tuple(names)) for c, names in out)


def run(transport: Transport) -> Study:
    client = Client(transport)
    results = tuple(check(load(STUDY_LOCK), client))
    litellm = tuple(
        (v, tuple(check(load(EVAL / "locks" / f"litellm-{v}.txt"), client))) for v in LITELLM_LOCKS
    )
    probes = tuple((v, tuple(_probe_removed(client, v))) for v in LITELLM_REMOVED)
    return Study(read_categories(STUDY_IN), results, litellm, probes, ())


def _probe_removed(client: Client, version: str) -> list[Probe]:
    def ask(filename: str | None) -> Probe:
        try:
            if filename is None:
                url, response = client.release("litellm", version)
            else:
                url, response = client.provenance("litellm", version, filename)
        except TransportError as err:
            return Probe(filename or f"litellm {version}", f"no answer: {err}")
        return Probe(url, f"HTTP {response.status}")

    return [
        ask(None),
        ask(f"litellm-{version}-py3-none-any.whl"),
        ask(f"litellm-{version}.tar.gz"),
    ]


# --- rendering ------------------------------------------------------------------------------


def _pct(n: int, total: int) -> str:
    return f"{100 * n / total:.1f}%" if total else "n/a"


def _release_state(results: Sequence[Result]) -> str:
    states = Counter(r.state.value for r in results)
    if len(states) == 1:
        return next(iter(states))
    return "mixed: " + ", ".join(f"{n} {s}" for s, n in sorted(states.items()))


def _release_reason(results: Sequence[Result]) -> str:
    reasons = {r.reason.value for r in results}
    return reasons.pop() if len(reasons) == 1 else "mixed"


def _signers(results: Sequence[Result]) -> str:
    return ", ".join(sorted({s for r in results for s in r.signed_by})) or "-"


def _claims(results: Sequence[Result]) -> str:
    return ", ".join(sorted({c for r in results for c in r.claimed})) or "-"


def _owner(repo: str) -> str:
    # "github.com/owner/repo" -> "owner"
    return repo.split("/")[1].casefold()


def render(study: Study) -> str:
    by_pkg: dict[str, list[Result]] = {}
    for r in study.results:
        by_pkg.setdefault(normalize_name(r.package), []).append(r)
    listed = [name for _, names in study.categories for name in names]
    if sorted(listed) != sorted(by_pkg):
        raise SystemExit(
            f"study.in and {STUDY_LOCK.name} name different packages: "
            f"{sorted(set(listed) ^ set(by_pkg))}"
        )
    files = len(study.results)
    releases = len(by_pkg)
    file_states = Counter(r.state for r in study.results)
    release_states = Counter(_release_state(rs) for rs in by_pkg.values())
    reasons = Counter(r.reason.value for r in study.results)
    when = ", ".join(study.retrieved)

    out: list[str] = [
        "# Attestation coverage of an AI/ML Python stack",
        "",
        "<!-- Generated by `python eval/study.py`; do not edit. `--check` regenerates and "
        "compares. -->",
        "",
        f"Snapshot: PyPI responses recorded {when}, stored under `eval/responses/`. The package "
        "list and how it was chosen are in `eval/study.in`: "
        f"{releases} releases, named by hand in five categories, each pinned at the version PyPI "
        "listed as current when the list was written. The recordings hold only per-release "
        "documents, so `--check` confirms the pins' results, not that they were the newest. It "
        "is a named list, not a sample, so these numbers describe these releases and nothing "
        "wider.",
        "",
        "`unattested` does not mean compromised: it means PyPI holds no PEP 740 provenance for "
        "the file. `attested` does not mean safe: it means the file was published by a Trusted "
        "Publisher workflow in the repository its metadata names. `identity-mismatch` means a "
        "valid signature from a repository other than the one the metadata names. It is not a "
        "verdict of malice (see below).",
        "",
        "## Summary",
        "",
        f"| State | Releases (of {releases}) | Files (of {files}) |",
        "|---|---:|---:|",
    ]
    for s in STATES:
        n_rel = release_states.get(s.value, 0)
        n_files = file_states.get(s, 0)
        out.append(
            f"| `{s.value}` | {n_rel} ({_pct(n_rel, releases)}) | "
            f"{n_files} ({_pct(n_files, files)}) |"
        )
    mixed = sum(n for k, n in release_states.items() if k.startswith("mixed"))
    big_name = max(by_pkg, key=lambda n: (len(by_pkg[n]), n))
    biggest = by_pkg[big_name][0]
    median_files = statistics.median(len(rs) for rs in by_pkg.values())
    out += [
        "",
        f"A release counts under a state when every one of its files has that state. "
        f"{mixed} release(s) have files in more than one state. The file column is weighted by "
        f"how many wheels a project builds: {biggest.package} has {len(by_pkg[big_name])} files, "
        f"the median release {median_files}. The release column is the fairer view of the "
        "projects.",
        "",
        "Files by reason:",
        "",
        "| Reason | Files |",
        "|---|---:|",
        *(f"| `{reason}` | {n} |" for reason, n in sorted(reasons.items())),
        "",
        "## Per release",
        "",
    ]
    for category, names in study.categories:
        out += [
            f"### {category}",
            "",
            "| Package | Version | Files | State | Reason | Signed by | Metadata claims |",
            "|---|---|---:|---|---|---|---|",
        ]
        for name in names:
            rs = by_pkg[name]
            out.append(
                f"| {rs[0].package} | {rs[0].version} | {len(rs)} | {_release_state(rs)} | "
                f"`{_release_reason(rs)}` | {_signers(rs)} | {_claims(rs)} |"
            )
        out.append("")

    out += _mismatch_section(by_pkg)
    out += _unverifiable_section(by_pkg)
    out += _litellm_section(study, by_pkg.get("litellm", []))
    out += [
        "## What this does not show",
        "",
        "- Anything about packages not on the list, or about other versions of these packages.",
        "- Whether any file is safe or malicious. Provenance says where a file was built, not "
        "what it does.",
        "- Anything after the recording date. PyPI's answers change as projects adopt Trusted "
        "Publishing. `python eval/study.py --record` re-asks.",
        "- Dependencies. The locks pin the named packages only (`--no-deps`), because the "
        "question is about these projects, not about a resolver's choices.",
        "",
    ]
    return "\n".join(out)


def _mismatch_section(by_pkg: dict[str, list[Result]]) -> list[str]:
    rows = [
        (rs[0].package, s, c)
        for rs in by_pkg.values()
        if any(r.state is State.IDENTITY_MISMATCH for r in rs)
        for s in [_signers(rs)]
        for c in [_claims(rs)]
    ]
    if not rows:
        return []
    same = [p for p, s, c in rows if {_owner(x) for x in s.split(", ")} == {_owner(c)}]
    out = [
        "## Why the identity mismatches are not attacks",
        "",
        "| Package | Signed by | Metadata claims | Same owner |",
        "|---|---|---|---|",
        *(f"| {p} | {s} | {c} | {'yes' if p in same else 'no'} |" for p, s, c in rows),
        "",
        f"In {len(same)} of {len(rows)}, the signer is another repository under the same owner "
        "as the one the metadata names: a separate release repository, a known way to keep "
        "publishing credentials out of the main repository. The records show only that the owner "
        "is the same, not why. The identity rule "
        "(DESIGN.md §3.5) does not exempt the same owner, because nothing in PyPI's metadata says "
        "which of an owner's repositories may publish. So the tool reports what it can prove and "
        "no more. A reader who trusts the owner can accept these; the tool will not do it for "
        "them.",
        "",
    ]
    return out


def _unverifiable_section(by_pkg: dict[str, list[Result]]) -> list[str]:
    rows = [
        (rs[0].package, r.reason.value, r.detail)
        for rs in by_pkg.values()
        for r in rs[:1]
        if all(x.state is State.UNVERIFIABLE for x in rs)
    ]
    if not rows:
        return []
    return [
        "## Unverifiable releases",
        "",
        *(f"- **{p}** `{reason}`: {detail}." for p, reason, detail in rows),
        "",
        "Unverifiable is its own state. It is never counted as attested or as unattested.",
        "",
    ]


def _litellm_section(study: Study, latest: Sequence[Result]) -> list[str]:
    out = [
        "## The litellm incident (March 2026)",
        "",
        "On 24 March 2026, litellm 1.82.7 and 1.82.8 were published with an exfiltrated upload "
        "token, as reported in BerriAI/litellm#24518. PyPI accepts attestations only with a "
        "Trusted Publishing upload, so a token upload carries none. The question is whether those "
        "two releases stand out, unattested, among attested neighbours.",
        "",
        "| Release | Files | State | What PyPI answered |",
        "|---|---:|---|---|",
    ]
    before: list[str] = []
    after: list[tuple[str, tuple[Result, ...]]] = []
    rows: list[tuple[Version, str]] = []
    for version, results in study.litellm:
        if Version(version) < Version(LITELLM_REMOVED[0]):
            before.append(_release_state(results))
        else:
            after.append((version, results))
        rows.append(
            (
                Version(version),
                f"| {version} | {len(results)} | {_release_state(results)} | "
                f"`{_release_reason(results)}`; {results[0].detail} |"
                if results
                else f"| {version} | 0 | - | the lock pins nothing |",
            )
        )
    cant_tell = []
    for version, probes in study.probes:
        answers = "; ".join(f"{p.url} → {p.answer}" for p in probes)
        gone = all(p.answer == "HTTP 404" for p in probes)
        cant_tell.append(gone)
        verdict = "CAN'T TELL" if gone else "see answers"
        rows.append((Version(version), f"| {version} | - | {verdict} | {answers} |"))
    out += [row for _, row in sorted(rows)]
    if latest:
        out.append(
            f"| {latest[0].version} (the study lock's pin) | {len(latest)} | "
            f"{_release_state(latest)} | `{_release_reason(latest)}` |"
        )
    out.append("")
    notes: list[str] = []
    if all(cant_tell):
        notes.append(
            "**1.82.7 and 1.82.8: CAN'T TELL.** PyPI no longer serves either release, and the "
            "Integrity API answers 404 for their files. A 404 for a removed file says nothing "
            "about whether it ever had provenance, so the study makes no claim about them."
        )
    if before and all(s == State.UNATTESTED.value for s in before):
        notes.append(
            "The two releases just before the incident have no provenance either, so, judged by "
            "provenance alone, the malicious uploads would not stand out against them."
        )
    for version, results in after:
        if results and all(r.signed_by for r in results):
            notes.append(
                f"{version}, the later release checked, carries attestations that verify, "
                f"signed by {_signers(results)}. It is `{_release_state(results)}` under the "
                "identity rule: the same-owner release-repository pattern described above."
                if any(r.state is State.IDENTITY_MISMATCH for r in results)
                else f"{version}, the later release checked, is attested by {_signers(results)}."
            )
    if latest and all(r.state is State.UNATTESTED for r in latest):
        notes.append(
            f"The release the study pins, {latest[0].version}, has none again. Coverage is not a "
            "one-way ratchet: a project can stop attesting, and a verifier has to check every "
            "release."
        )
    for note in notes:
        out += [note, ""]
    return out


# --- entry point ----------------------------------------------------------------------------


def generate(responses: Path) -> tuple[str, set[str]]:
    recorded = RecordedTransport(responses)
    tracking = Tracking(recorded)
    study = run(tracking)
    study = Study(
        study.categories,
        study.results,
        study.litellm,
        study.probes,
        tuple(sorted(recorded.retrieved)),
    )
    return render(study), tracking.urls


def unused_recordings(responses: Path, urls: set[str]) -> list[str]:
    used = {recording_path(responses, u) for u in urls}
    return sorted(str(p.relative_to(responses)) for p in responses.rglob("*.json") if p not in used)


def main(argv: Sequence[str] | None = None) -> int:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    mode = p.add_mutually_exclusive_group()
    mode.add_argument("--check", action="store_true")
    mode.add_argument("--record", action="store_true")
    p.add_argument("--responses", type=Path, default=RESPONSES, help=argparse.SUPPRESS)
    p.add_argument("--output", type=Path, default=RESULTS, help=argparse.SUPPRESS)
    args = p.parse_args(argv)
    # The same bundled-trust-root notice the CLI silences (DESIGN.md §7): intended, not news.
    logging.getLogger("sigstore._internal.tuf").setLevel(logging.ERROR)

    if args.record:
        fresh = Path(tempfile.mkdtemp(prefix="responses-", dir=args.responses.parent))
        run(RecordingTransport(LiveTransport(), fresh))
        shutil.rmtree(args.responses, ignore_errors=True)
        fresh.rename(args.responses)

    page, urls = generate(args.responses)
    unused = unused_recordings(args.responses, urls)
    if args.check:
        on_disk = args.output.read_text(encoding="utf-8") if args.output.exists() else ""
        ok = True
        if on_disk != page:
            ok = False
            sys.stdout.writelines(
                difflib.unified_diff(
                    on_disk.splitlines(keepends=True),
                    page.splitlines(keepends=True),
                    str(args.output),
                    "regenerated",
                )
            )
            print(f"study: {args.output} is not what the recordings give")
        if unused:
            ok = False
            print(f"study: {len(unused)} recording(s) no request uses: {unused[:5]}")
        if ok:
            print(f"study: {args.output} matches the recordings ({len(urls)} responses)")
        return 0 if ok else 1
    if unused:
        print(f"study: warning: {len(unused)} recording(s) no request uses", file=sys.stderr)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(page, encoding="utf-8")
    print(f"study: wrote {args.output} from {len(urls)} recorded responses")
    return 0


if __name__ == "__main__":
    sys.exit(main())
