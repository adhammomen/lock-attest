"""``lock-attest LOCKFILE [--live [--record DIR] | --responses DIR] [--format table|json]``."""

from __future__ import annotations

import argparse
import logging
import sys
import traceback
from collections.abc import Sequence
from pathlib import Path

from lock_attest import __version__
from lock_attest.lockfiles import load
from lock_attest.model import BadInput
from lock_attest.pypi import Client, LiveTransport, RecordedTransport, RecordingTransport, Transport
from lock_attest.report import Exit, Report
from lock_attest.verify import check


def _parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="lock-attest",
        description=(
            "Check every file pinned in a Python lockfile against its PEP 740 attestation and "
            "the Trusted Publisher the project claims. Offline by default: PyPI's answers are "
            "read from recorded responses (--responses). --live asks PyPI instead."
        ),
        epilog=(
            "exit codes: 0 every file attested; 1 finding (identity mismatch or contradiction); "
            "2 usage; 3 bad lockfile; 4 incomplete (something unverifiable); "
            "5 some file unattested; 70 internal error"
        ),
    )
    p.add_argument("lockfile", type=Path, help="pylock.toml, pylock.<name>.toml, uv.lock or *.txt")
    source = p.add_mutually_exclusive_group(required=True)
    source.add_argument(
        "--responses",
        type=Path,
        metavar="DIR",
        help="read PyPI's answers from responses recorded in DIR (no network)",
    )
    source.add_argument(
        "--live", action="store_true", help="ask PyPI's JSON and Integrity APIs (read-only)"
    )
    p.add_argument(
        "--record",
        type=Path,
        metavar="DIR",
        help="with --live, also save every response into DIR in the --responses format",
    )
    p.add_argument("--format", choices=("table", "json"), default="table")
    p.add_argument("--version", action="version", version=f"lock-attest {__version__}")
    return p


def main(argv: Sequence[str] | None = None) -> int:
    parser = _parser()
    try:
        args = parser.parse_args(argv)
    except SystemExit as exc:
        # argparse exits 2 on a bad command line and 0 for --help/--version.
        return int(exc.code) if isinstance(exc.code, int) else int(Exit.USAGE)
    if args.record is not None and not args.live:
        parser.print_usage(sys.stderr)
        print("lock-attest: error: --record needs --live", file=sys.stderr)
        return int(Exit.USAGE)
    if args.responses is not None and not args.responses.is_dir():
        print(f"lock-attest: error: --responses {args.responses}: not a directory", file=sys.stderr)
        return int(Exit.USAGE)
    try:
        return _run(args)
    except BadInput as err:
        print(f"lock-attest: bad input: {err}", file=sys.stderr)
        return int(Exit.BAD_INPUT)
    except Exception:
        traceback.print_exc()
        print("lock-attest: internal error; this is a bug, not a verdict", file=sys.stderr)
        return int(Exit.INTERNAL)


def _run(args: argparse.Namespace) -> int:
    # Verification always uses sigstore's bundled trust root without a TUF refresh (DESIGN.md §7),
    # and sigstore warns about that on every attestation. It is the intended mode, not news.
    logging.getLogger("sigstore._internal.tuf").setLevel(logging.ERROR)
    lock = load(args.lockfile)
    recorded: RecordedTransport | None = None
    transport: Transport
    if args.live:
        transport = LiveTransport()
        if args.record is not None:
            transport = RecordingTransport(transport, args.record)
    else:
        transport = recorded = RecordedTransport(args.responses)
    results = check(lock, Client(transport))
    report = Report(
        lockfile=str(args.lockfile),
        lock=lock,
        mode="live" if args.live else "recorded",
        responses=str(args.responses) if recorded else None,
        retrieved=tuple(sorted(recorded.retrieved)) if recorded else (),
        results=tuple(results),
    )
    sys.stdout.write(report.to_json() if args.format == "json" else report.to_table())
    return int(report.exit)


def entry_point() -> None:
    sys.exit(main())
