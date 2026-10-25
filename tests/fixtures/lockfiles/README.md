# Lockfile fixtures

`recorded/` holds real lockfiles, produced on 2026-09-26 by uv 0.12.19 from `recorded/pyproject.toml`
(`sampleproject==4.0.0`, `certifi==2026.7.22`, and `peppercorn 0.6` pulled in by sampleproject):

    uv lock
    uv export --format pylock.toml -o pylock.toml
    uv export --format requirements-txt --no-emit-project -o requirements.txt

They are not edited. Resolving them read PyPI's simple index; nothing else touched the network.

Every other file here is hand-written, each to exercise one rule of DESIGN.md §2.1. The
comment at the top of each file names that rule. Hashes in hand-written files are real ones
copied from `recorded/`, or obviously synthetic (`aaaa…`) where the file is never meant to
reach PyPI.
