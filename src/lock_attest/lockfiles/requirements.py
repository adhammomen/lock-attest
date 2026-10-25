"""A hashed, fully pinned ``requirements.txt`` (the subset of pip's format that is a lockfile).

pip's format is large. What is not understood here is refused (bad input) rather than skipped,
because a report that silently dropped part of the lock would claim more than it checked.
The rules are in DESIGN.md §2.1.
"""

from __future__ import annotations

import re
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from packaging.requirements import InvalidRequirement, Requirement

from lock_attest.lockfiles._common import read_text
from lock_attest.model import (
    PYPI_SIMPLE,
    BadInput,
    LockedFile,
    LockedPackage,
    Lockfile,
    LockFormat,
    SourceKind,
    check_sha256,
    normalize_name,
)

_COMMENT = re.compile(r"(^|\s+)#.*$")
# Options that do not change which bytes a hashed requirement resolves to, so they are accepted
# and not acted on. --trusted-host also turns off TLS checks for that host in pip; the hashes
# still bind the bytes, but the report warns about it.
_IGNORED_FLAGS = frozenset({"--require-hashes", "--pre", "--prefer-binary"})
_IGNORED_WITH_VALUE = frozenset({"--only-binary", "--no-binary", "--trusted-host", "--use-feature"})
_INCLUDES = frozenset({"-r", "--requirement", "-c", "--constraint"})


@dataclass
class _Options:
    index_url: str = PYPI_SIMPLE
    extra_index_urls: list[str] = field(default_factory=list)
    find_links: list[str] = field(default_factory=list)
    no_index: bool = False
    warnings: list[str] = field(default_factory=list)

    def indexes(self) -> tuple[str, ...]:
        if self.no_index:
            return tuple(f"find-links:{f}" for f in self.find_links)
        return (
            self.index_url,
            *self.extra_index_urls,
            *(f"find-links:{f}" for f in self.find_links),
        )


def parse(path: Path) -> Lockfile:
    options = _Options()
    # Requirements are collected first: pip applies index options to the whole file,
    # wherever they appear, so indexes are only known at the end.
    pending: list[tuple[str, int, list[str]]] = []  # (kind, line number, tokens)
    for lineno, logical in _logical_lines(read_text(path)):
        tokens = logical.split()
        if tokens[0].startswith("-"):
            _global_options(tokens, lineno, options, pending)
        else:
            pending.append(("requirement", lineno, tokens))

    indexes = options.indexes()
    packages = tuple(_entry(kind, lineno, tokens, indexes) for kind, lineno, tokens in pending)
    return Lockfile(
        format=LockFormat.REQUIREMENTS, packages=packages, warnings=tuple(options.warnings)
    )


def _logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """Join backslash continuations, strip comments, drop blank lines. Yields the first line
    number of each logical line."""
    buffer: list[str] = []
    start = 0
    for number, raw in enumerate(text.splitlines(), start=1):
        if not buffer:
            start = number
        line = raw.rstrip()
        if line.endswith("\\") and not _COMMENT.fullmatch(line):
            buffer.append(line[:-1])
            continue
        buffer.append(line)
        joined = _COMMENT.sub("", " ".join(buffer)).strip()
        buffer = []
        if joined:
            yield start, joined
    if buffer:
        joined = _COMMENT.sub("", " ".join(buffer)).strip()
        if joined:
            yield start, joined


def _split_option(token: str) -> tuple[str, str | None]:
    """Split "--name=value" into (name, value); a token without "=" has no inline value."""
    name, eq, inline = token.partition("=")
    return name, inline if eq else None


def _take_value(
    tokens: list[str], i: int, name: str, inline: str | None, lineno: int
) -> tuple[str, int]:
    if inline is not None:
        return inline, i
    if i >= len(tokens):
        raise BadInput(f"line {lineno}: {name} needs a value")
    return tokens[i], i + 1


def _global_options(
    tokens: list[str],
    lineno: int,
    options: _Options,
    pending: list[tuple[str, int, list[str]]],
) -> None:
    i = 0
    while i < len(tokens):
        name, inline = _split_option(tokens[i])
        i += 1
        # Short options may be glued to their value ("-ihttps://…", "-e./pkg").
        if len(name) > 2 and name[1] != "-" and inline is None:
            name, inline = name[:2], name[2:]
        if name in _INCLUDES:
            raise BadInput(
                f"line {lineno}: {name} includes another file; includes are not followed, "
                "so the lock cannot be checked completely"
            )
        if name in ("-e", "--editable"):
            value, i = _take_value(tokens, i, name, inline, lineno)
            pending.append(("editable", lineno, [value]))
        elif name in ("-i", "--index-url"):
            options.index_url, i = _take_value(tokens, i, name, inline, lineno)
        elif name == "--extra-index-url":
            value, i = _take_value(tokens, i, name, inline, lineno)
            options.extra_index_urls.append(value)
        elif name in ("-f", "--find-links"):
            value, i = _take_value(tokens, i, name, inline, lineno)
            options.find_links.append(value)
        elif name == "--no-index":
            options.no_index = True
        elif name in _IGNORED_FLAGS:
            pass
        elif name in _IGNORED_WITH_VALUE:
            value, i = _take_value(tokens, i, name, inline, lineno)
            if name == "--trusted-host":
                options.warnings.append(
                    f"line {lineno}: --trusted-host {value} turns off TLS certificate checks "
                    "for that host in pip; the hashes still bind the files"
                )
        else:
            raise BadInput(f"line {lineno}: unsupported option {name!r}")


def _entry(kind: str, lineno: int, tokens: list[str], indexes: tuple[str, ...]) -> LockedPackage:
    where = f"line {lineno}"
    if kind == "editable":
        return LockedPackage(
            name=tokens[0], version=None, source=SourceKind.EDITABLE, indexes=(),
            files=(), location=where,
        )  # fmt: skip

    # Everything before the first "--" token is the requirement; after it, only --hash.
    split = next((i for i, t in enumerate(tokens) if t.startswith("--")), len(tokens))
    text = " ".join(tokens[:split])
    sha256s: list[str] = []
    other: list[str] = []
    i = split
    while i < len(tokens):
        name, inline = _split_option(tokens[i])
        i += 1
        if name != "--hash":
            raise BadInput(f"{where}: unsupported per-requirement option {name!r}")
        value, i = _take_value(tokens, i, name, inline, lineno)
        algorithm, sep, digest = value.partition(":")
        if not sep:
            raise BadInput(f"{where}: --hash expects 'algorithm:hex', got {value!r}")
        if algorithm == "sha256":
            sha256s.append(check_sha256(digest, where))
        else:
            other.append(algorithm)

    try:
        req = Requirement(text)
    except InvalidRequirement as exc:
        if "/" in text or text.startswith("."):
            return LockedPackage(
                name=text, version=None, source=SourceKind.PATH, indexes=(), files=(),
                location=where,
            )  # fmt: skip
        raise BadInput(f"{where}: not a requirement: {exc}") from exc

    name = normalize_name(req.name)
    where = f"{where} ({name})"
    if req.url is not None:
        return LockedPackage(
            name=name, version=None, source=SourceKind.URL, indexes=(), files=(), location=where
        )
    specs = list(req.specifier)
    if len(specs) != 1 or specs[0].operator not in ("==", "===") or specs[0].version.endswith(".*"):
        return LockedPackage(
            name=name, version=None, source=SourceKind.UNPINNED, indexes=indexes, files=(),
            location=where,
        )  # fmt: skip

    # pip accepts a file that matches any one --hash, so every hash is its own locked file. A
    # hash with a label other than "sha256" cannot be bound to an attested file and stays in the
    # report as unchecked, never dropped (DESIGN.md §2.1).
    files = tuple(
        LockedFile(filename=None, url=None, sha256=h) for h in dict.fromkeys(sha256s)
    ) + tuple(LockedFile(filename=None, url=None, sha256=None, other_hashes=(a,)) for a in other)
    if not files:
        files = (LockedFile(filename=None, url=None, sha256=None),)
    return LockedPackage(
        name=name,
        version=specs[0].version,
        source=SourceKind.INDEX,
        indexes=indexes,
        files=files,
        location=where,
    )
