# SURVEY — does this already exist?

Searched 2026-09-26, before any code was written. The question: is there a tool that takes a Python
lockfile and, for every pinned file, verifies its PEP 740 attestation and checks that the signing
Trusted Publisher is the repository the project claims?

**Result: yes, one does.** `trustcheck` (below) reads `pylock.toml`, `uv.lock` and
`requirements.txt`, verifies PyPI provenance and compares the Trusted Publisher repository with the
project's declared repository. The idea for this project assumed that "nothing does
lockfile-wide verification with identity matching". That was wrong by the time of this survey, and
this project does not claim it.

| Candidate | What it does | Lockfile-wide? | Identity vs claimed source? |
|---|---|---|---|
| `pypi/pypi-attestations` 0.0.30 | Library and CLI: converts Sigstore bundles to and from PEP 740 attestations. Verifies **one** attestation against a publisher identity, with the distribution's filename and SHA-256 as the statement subject. | No | Only against an identity you pass in. |
| `trailofbits/pip-plugin-pep740` (5★, last push 2026-09-17, not on PyPI) | A `pre_download` hook for a pip plugin architecture that pip has not shipped (pypa/pip#12766, open). Fetches provenance via the simple API and calls `verify(bundle.publisher, …)`. | Per install | No. It verifies against the publisher **PyPI reports**, which proves self-consistency, not that the publisher is the project's repository. A file with no provenance returns silently, so it is allowed. |
| `trailofbits/are-we-pep740-yet` | A dashboard of attestation coverage for a fixed list of popular packages. | No | No. Coverage only. |
| pip / uv | Install from lockfiles; hash-checking. | — | No. uv's "Incorporate PEP 740" (astral-sh/uv#9122) is open; pydevtools documents that neither pip nor uv checks `attestation-identities` from a `pylock.toml`. |
| **`Halfblood-Prince/trustcheck`** 2.2.3 (79★, first release 2026-04-03, last push 2026-09-25) | A broad trust-evidence CLI: vulnerability intelligence, PyPI provenance, Sigstore attestations, Trusted Publisher identity, repository matching, hashes, private-index origin checks, static artifact inspection, policy evaluation, a GitHub Action, SARIF/CycloneDX/SPDX export. Reads `requirements.txt`, `pylock.toml`, `uv.lock`, `poetry.lock`, `pdm.lock`, `Pipfile.lock`. | **Yes** | **Yes**, against declared repository metadata (it normalises GitHub/GitLab URLs, lower-cased). A grep of its source tree (main, 2026-09-26) finds no use of `pylock.toml`'s `attestation-identities`. **Licence: "Trustcheck Personal Use License". No redistribution, no modified versions, no commercial use.** It is not open source, so nothing from it can be reused, and this survey read its README and grepped its tree without copying code. |
| `DataDog/go-attestations-verifier` (2★) | Go library that verifies npm and PyPI Sigstore attestations. | No | Library-level. |
| `jflacker/baleen` (0★) | A policy-enforcing PyPI proxy that mentions PEP 740/Sigstore verification. | Proxy | Not evaluated (0 stars, proxy architecture). |
| `kpcyrd/pypi-provenance-auth` (1★, 2024) | "Highly experimental" tool to infer trust in a git commit from PyPI attestations. | No | Different direction (commit → package). |

## What is left for this project, stated honestly

`trustcheck` covers the core idea. What this project still contributes:

1. **A small, auditable, open-source verifier** (MIT). It does one thing, with a written
   four-state contract (`DESIGN.md` §1). `unverifiable` is kept apart from `unattested`, and the
   exit code outranks "we could not tell" over "nothing to verify". A reader can check the whole
   identity rule in one page. trustcheck's licence forbids reuse or modification by anyone.
2. **The lockfile's own pins.** `pylock.toml` can carry `attestation-identities` per package: the
   locker's statement of who must have signed. Checking the verified publisher against those
   pins is the check the PEP 751 author's own write-up (snarky.ca, below) gives as the reason the
   field exists. No tool found checks them.
3. **A tamper suite as the deliverable**: one-byte-altered bundle, a bundle for a sibling file,
   lockfile hash ≠ attested hash, a different publisher, a look-alike repository, a fork, API
   500/404. Each case is pinned to a documented state and exit code.
4. **A reproducible study**: attestation coverage across a named list of AI/ML-stack packages
   at pinned versions, regenerated from recorded responses with `--check`.

The litellm 24 March 2026 compromise (v1.82.7 and v1.82.8, published with an exfiltrated
token; BerriAI/litellm#24518) motivated the idea. On 2026-09-26 the JSON API answers **404** for
`litellm/1.82.7` and `litellm/1.82.8`, and the Integrity API answers 404 for the 1.82.7 wheel's
provenance. `litellm/1.82.6` answers 200. Those releases are gone from the index, so the tool
cannot say anything about their attestations. Per `DESIGN.md` §4 step 2 they are
`unverifiable/release-not-found`, not `unattested`. The incident therefore cannot be the
study's headline. The study reports the coverage table and lists the removed releases as CAN'T
TELL.

## Searches run

- Web: "verify PEP 740 attestations lockfile uv.lock pylock.toml trusted publisher identity tool";
  "pip plugin verify attestations provenance install \"pep 740\" 2026".
- GitHub API: repositories matching `pypi attestations` (sorted by stars) and `pep740 verify`.
  Issues in `astral-sh/uv` matching `attestation`, and in `pypa/pip` matching `pep 740`.
- Direct reads: the `pip-plugin-pep740` implementation (`_impl.py`); the `trustcheck` README,
  LICENSE, file list and a grep of its source tarball for `attestation-identities`,
  `pylock` and `--hash`; the `pypi-attestations` 0.0.30 `verify` implementation.
- API probes (read-only): `pypi.org/pypi/litellm/{1.82.6,1.82.7,1.82.8}/json`,
  `pypi.org/integrity/litellm/1.82.7/litellm-1.82.7-py3-none-any.whl/provenance`,
  `pypi.org/integrity/sampleproject/4.0.0/sampleproject-4.0.0-py3-none-any.whl/provenance`.

Sources:
- https://github.com/pypi/pypi-attestations
- https://github.com/trailofbits/pip-plugin-pep740
- https://github.com/pypa/pip/issues/12766
- https://trailofbits.github.io/are-we-pep740-yet/
- https://github.com/astral-sh/uv/issues/9122
- https://pydevtools.com/handbook/explanation/why-pylock-toml-includes-digital-attestations/
- https://snarky.ca/why-pylock-toml-includes-digital-attestations/
- https://github.com/Halfblood-Prince/trustcheck
- https://pypi.org/project/trustcheck/
- https://github.com/DataDog/go-attestations-verifier
- https://docs.pypi.org/api/integrity/
- https://packaging.python.org/en/latest/specifications/pylock-toml/
- https://peps.python.org/pep-0740/
