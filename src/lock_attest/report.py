"""The report: per-file results, the coverage summary, and the exit code (DESIGN.md §1, §5, §6)."""

from __future__ import annotations

import json
from collections import Counter
from collections.abc import Sequence
from dataclasses import dataclass
from enum import IntEnum

from lock_attest.model import Lockfile, ReasonClass, State
from lock_attest.verify import Result


class Exit(IntEnum):
    ALL_ATTESTED = 0
    FINDING = 1
    USAGE = 2
    BAD_INPUT = 3
    INCOMPLETE = 4
    UNATTESTED = 5
    INTERNAL = 70


def exit_code(results: Sequence[Result]) -> Exit:
    """The lowest applicable of 1, 4, 5; 0 only when every file is attested.

    An empty lock is not "all attested": nothing was verified, so it is INCOMPLETE.
    """
    if not results:
        return Exit.INCOMPLETE
    classes = {r.reason.reason_class for r in results}
    if classes & {ReasonClass.FINDING, ReasonClass.CONTRADICTION}:
        return Exit.FINDING
    if ReasonClass.UNKNOWN in classes:
        return Exit.INCOMPLETE
    if any(r.state is State.UNATTESTED for r in results):
        return Exit.UNATTESTED
    assert all(r.state is State.ATTESTED for r in results)
    return Exit.ALL_ATTESTED


@dataclass(frozen=True)
class Report:
    lockfile: str
    lock: Lockfile
    mode: str  # "live" or "recorded"
    responses: str | None  # the recordings directory, in recorded mode
    retrieved: tuple[str, ...]  # retrieval dates of the recordings used
    results: tuple[Result, ...]

    @property
    def exit(self) -> Exit:
        return exit_code(self.results)

    def summary(self) -> dict[str, object]:
        states = Counter(r.state.value for r in self.results)
        reasons = Counter(r.reason.value for r in self.results)
        return {
            "files": len(self.results),
            "states": {s.value: states.get(s.value, 0) for s in State},
            "reasons": dict(sorted(reasons.items())),
            "contradictions": sum(
                r.reason.reason_class is ReasonClass.CONTRADICTION for r in self.results
            ),
        }

    def to_json(self) -> str:
        doc = {
            "lockfile": self.lockfile,
            "format": self.lock.format.value,
            "mode": self.mode,
            "responses": self.responses,
            "retrieved": list(self.retrieved),
            "warnings": list(self.lock.warnings),
            "results": [
                {
                    "package": r.package,
                    "version": r.version,
                    "filename": r.filename,
                    "sha256": r.sha256,
                    "location": r.location,
                    "state": r.state.value,
                    "reason": r.reason.value,
                    "class": r.reason.reason_class.value,
                    "detail": r.detail,
                    "signed_by": list(r.signed_by),
                    "claimed": list(r.claimed),
                    "unchecked_hashes": list(r.unchecked_hashes),
                }
                for r in self.results
            ],
            "summary": self.summary(),
            "exit": {"code": int(self.exit), "name": self.exit.name},
        }
        return json.dumps(doc, indent=2) + "\n"

    def to_table(self) -> str:
        head = ("STATE", "REASON", "PACKAGE", "FILE")
        rows = [
            (
                r.state.value,
                r.reason.value,
                f"{r.package} {r.version or '?'}",
                r.filename or "-",
            )
            for r in self.results
        ]
        widths = [max(len(row[i]) for row in [head, *rows]) for i in range(3)]
        lines = [
            "  ".join(cell.ljust(w) for cell, w in zip(row[:3], widths, strict=True))
            + "  "
            + row[3]
            for row in [head, *rows]
        ]
        details = [
            f"  {r.package} {r.filename or r.version or ''}: {r.detail}"
            for r in self.results
            if r.state is not State.ATTESTED
        ]
        s = self.summary()
        states = s["states"]
        assert isinstance(states, dict)
        out = [*lines, ""]
        if details:
            out += ["Why each file is not attested:", *details, ""]
        out.append(
            f"{s['files']} files: "
            + ", ".join(f"{n} {state}" for state, n in states.items())
            + f" ({s['contradictions']} contradiction(s))"
        )
        for w in self.lock.warnings:
            out.append(f"warning: {w}")
        if self.mode == "recorded":
            when = ", ".join(self.retrieved) or "no recordings used"
            out.append(f"offline: PyPI responses recorded {when}, read from {self.responses}")
        else:
            out.append("live: PyPI responses fetched now")
        out.append(f"exit {int(self.exit)} ({self.exit.name})")
        return "\n".join(out) + "\n"
