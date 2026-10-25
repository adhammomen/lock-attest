"""Switch each safeguard off in turn and require the test suite to go red.

Every mutant replaces exactly one snippet of the source, runs the suite, and restores the file,
whether or not the run succeeded. Exit 0 only when every mutant is killed.

    python scripts/mutants.py
"""

from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
SRC = ROOT / "src" / "lock_attest"
VERIFY, IDENTITY, REPORT, PYPI, PRECHECK = (
    SRC / name for name in ("verify.py", "identity.py", "report.py", "pypi.py", "precheck.py")
)
PYLOCK, REQUIREMENTS = (SRC / "lockfiles" / name for name in ("pylock.py", "requirements.py"))

# (what the mutant does, file, original snippet, replacement)
MUTANTS: list[tuple[str, Path, str, str]] = [
    (
        "skip the signature check",
        VERIFY,
        "                attestation.verify(bundle.publisher, dist, offline=True)",
        "                pass",
    ),
    (
        "verify only the first attestation",
        VERIFY,
        "        for n, attestation in enumerate(bundle.attestations):",
        "        for n, attestation in enumerate(bundle.attestations[:1]):",
    ),
    (
        "ignore a lock/PyPI digest disagreement",
        VERIFY,
        "    if sha != sha256:",
        "    if False:",
    ),
    (
        "fold provenance API errors into unattested",
        VERIFY,
        '        raise _Stop(Reason.API_ERROR, f"GET {url}: HTTP {response.status}")\n'
        "    doc = _json(url, response)\n    bundles",
        '        raise _Stop(Reason.NO_PROVENANCE, "x")\n'
        "    doc = _json(url, response)\n    bundles",
    ),
    (
        "treat a missing release as unattested",
        VERIFY,
        "            Reason.RELEASE_NOT_FOUND,",
        "            Reason.NO_PROVENANCE,",
    ),
    (
        "drop bundles of unsupported publisher kinds",
        VERIFY,
        "            unsupported.append(kind)\n",
        "",
    ),
    (
        "forgive a transposed letter",
        IDENTITY,
        "    if repository.casefold() != claim.path:",
        "    if sorted(repository.casefold()) != sorted(claim.path):",
    ),
    (
        "ignore the lockfile's pinned identities",
        IDENTITY,
        "    if lock_identities and not any(",
        "    if False and not any(",
    ),
    (
        "let a bare kind pin match any repository",
        IDENTITY,
        'if entry.kind != publisher.kind or entry.get("repository") is None:',
        "if entry.kind != publisher.kind:",
    ),
    (
        "accept a GitLab claim for a GitHub signer",
        IDENTITY,
        "    if claim.host != GITHUB:",
        "    if False:",
    ),
    (
        "exit 0 for an unattested file",
        REPORT,
        "        return Exit.UNATTESTED",
        "        return Exit.ALL_ATTESTED",
    ),
    (
        "exit 0 for an empty lock",
        REPORT,
        "        return Exit.INCOMPLETE\n    classes",
        "        return Exit.ALL_ATTESTED\n    classes",
    ),
    (
        "serve a recording made for another URL",
        PYPI,
        'doc.get("url") != url or ',
        "",
    ),
    (
        "fold pylock hash keys case-insensitively",
        PYLOCK,
        '    sha256 = hashes.get("sha256")',
        '    sha256 = {str(k).lower(): v for k, v in hashes.items()}.get("sha256")',
    ),
    (
        "ignore hash keys that differ only in case",
        PRECHECK,
        "    if ambiguous_hash_keys(file):",
        "    if False:",
    ),
    (
        "drop a hash that cannot be bound once the SHA-256 verifies",
        VERIFY,
        "    if file.other_hashes:\n        worst = _with_unchecked(worst, file.other_hashes)",
        "    if False:\n        worst = _with_unchecked(worst, file.other_hashes)",
    ),
    (
        "drop requirements.txt hashes other than sha256",
        REQUIREMENTS,
        "sha256=None, other_hashes=(a,)) for a in other)",
        "sha256=None, other_hashes=(a,)) for a in other[:0])",
    ),
    (
        "trust a local path under the PyPI index",
        PRECHECK,
        "        if file.url is None and file.path is not None:",
        "        if False:",
    ),
    (
        "ignore a pylock name that disagrees with the URL",
        PRECHECK,
        "    if file.fetched_name is not None and file.fetched_name != file.filename:",
        "    if False:",
    ),
    (
        "accept a release that lists one file with two digests",
        VERIFY,
        "    if len(listed) > 1:",
        "    if False:",
    ),
    (
        "read the Sigstore trust root from the user cache",
        VERIFY,
        "    setattr(impl, _FACTORY, _EmbeddedRootVerifier)",
        "    pass",
    ),
    (
        "treat a pinned identity with no provenance as merely unattested",
        VERIFY,
        "        if pinned:",
        "        if False:",
    ),
    (
        "let userinfo or a port through in a claimed URL",
        IDENTITY,
        '    host = parts.netloc.lower().removeprefix("www.")',
        '    host = (parts.hostname or "").lower().removeprefix("www.")',
    ),
    (
        "drop a claimed URL that fails the segment rule",
        VERIFY,
        "    rejected = rejected_claims(info)",
        "    rejected = rejected_claims({})",
    ),
    (
        "record release fields nothing reads",
        PYPI,
        "            dropped = _drop_unrecorded(body) if accept == JSON_ACCEPT else []",
        "            dropped: list[str] = []",
    ),
]


def run_suite() -> subprocess.CompletedProcess[str]:
    command = [
        sys.executable,
        "-m",
        "pytest",
        "-q",
        "-x",
        "-o",
        "addopts=",
        "-p",
        "no:cacheprovider",
    ]
    return subprocess.run(command, cwd=ROOT, capture_output=True, text=True, check=False)


def main() -> int:
    survived = 0
    for name, path, old, new in MUTANTS:
        source = path.read_text()
        if source.count(old) != 1:
            print(f"STALE    {name}: the snippet occurs {source.count(old)} times in {path.name}")
            survived += 1
            continue
        path.write_text(source.replace(old, new))
        try:
            result = run_suite()
        finally:
            path.write_text(source)
        killed = result.returncode != 0
        first = next((line for line in result.stdout.splitlines() if line.startswith("FAILED")), "")
        print(f"{'KILLED  ' if killed else 'SURVIVED'} {name}  {first[:100]}")
        survived += not killed
    print(f"{len(MUTANTS) - survived}/{len(MUTANTS)} killed")
    return 1 if survived else 0


if __name__ == "__main__":
    sys.exit(main())
