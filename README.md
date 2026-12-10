# lock-attest

Checks every file pinned in a Python lockfile (`pylock.toml`, `uv.lock`, or a hashed
`requirements.txt`) and answers three questions for each. Does PyPI hold a PEP 740 attestation for
exactly this file? Does it verify? Was it signed by the Trusted Publisher repository the project
itself claims? Anything not positively verified fails closed.

> **`unattested` does not mean compromised.** It means PyPI holds no provenance for the file. Most
> of PyPI predates PEP 740, and many projects still upload with API tokens.
>
> **`attested` does not mean safe.** It means this exact file was built and uploaded by a GitHub
> Actions workflow in the repository the project names. A compromised workflow in the right
> repository produces a perfectly `attested` file.

## The four states

| State | Meaning |
|---|---|
| `attested` | The attestation verifies for the lockfile's SHA-256, and the signing repository is the claimed one. |
| `identity-mismatch` | The attestation verifies, but it was signed from a repository or workflow other than the claimed one. |
| `unattested` | The file exists on PyPI with exactly the lockfile's hash, and PyPI answered 404 for its provenance. |
| `unverifiable` | Anything else: API error, non-PyPI index or source, no SHA-256, a second hash the tool cannot check, a signature that does not verify, a lock hash PyPI does not serve, no claimed repository, a non-GitHub publisher. |

`unverifiable` is never folded into `unattested`. "PyPI says there is none" and "we could not find
out" are different facts. Every result also carries a reason code. An `unverifiable` whose evidence
contradicts itself (`signature-invalid`, `digest-mismatch`, `ambiguous-hash`, …) is a finding,
not an outage, and exits like one.

Every hash the lock gives for a file must be bound to the attested bytes, because an installer
may check any of them (pip accepts a match on any `--hash`; uv may prefer a `sha512`). Only a
hash labelled `sha256` can be checked against PyPI and the attestation, so a file that also lists a
`sha512`, or an upper-case `SHA256`, is `unverifiable/unchecked-hash` and the run cannot exit 0.
The full contract is in [DESIGN.md](DESIGN.md).

## Quickstart (no network)

Python 3.11 or newer. The tests and this quickstart read PyPI responses recorded under
`tests/fixtures/pypi/`, so no network is needed.

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e ".[dev]"
lock-attest tests/fixtures/lockfiles/recorded/uv.lock --responses tests/fixtures/pypi
```

```
STATE         REASON          PACKAGE              FILE
attested      verified        certifi 2026.7.22    certifi-2026.7.22.tar.gz
attested      verified        certifi 2026.7.22    certifi-2026.7.22-py3-none-any.whl
unverifiable  not-from-index  demo 0.0.0           -
unattested    no-provenance   peppercorn 0.6       peppercorn-0.6.tar.gz
unattested    no-provenance   peppercorn 0.6       peppercorn-0.6-py3-none-any.whl
attested      verified        sampleproject 4.0.0  sampleproject-4.0.0.tar.gz
attested      verified        sampleproject 4.0.0  sampleproject-4.0.0-py3-none-any.whl

Why each file is not attested:
  demo 0.0.0: not installed from a package index
  peppercorn peppercorn-0.6.tar.gz: GET https://pypi.org/integrity/peppercorn/0.6/peppercorn-0.6.tar.gz/provenance: 404; PyPI holds no provenance for the file
  peppercorn peppercorn-0.6-py3-none-any.whl: GET https://pypi.org/integrity/peppercorn/0.6/peppercorn-0.6-py3-none-any.whl/provenance: 404; PyPI holds no provenance for the file

7 files: 4 attested, 0 identity-mismatch, 2 unattested, 1 unverifiable (0 contradiction(s))
offline: PyPI responses recorded 2026-09-27, read from tests/fixtures/pypi
exit 4 (INCOMPLETE)
```

`demo` is the project the lock belongs to. It is a local source, not a file from an index, so there
is nothing to check and it is `unverifiable`, which is why the lock exits 4 rather than 5.

To see a finding, change one letter of the repository certifi's metadata claims (a look-alike) in
a copy of the recordings:

```sh
d=$(mktemp -d) && cp -r tests/fixtures/pypi "$d/" &&
python -c 'import pathlib, sys; p = pathlib.Path(sys.argv[1]); p.write_text(p.read_text(encoding="utf-8").replace("certifi/python-certifi\"", "certifi/python-certifl\""), encoding="utf-8")' "$d/pypi/pypi.org/pypi/certifi/2026.7.22/json.json" &&
lock-attest tests/fixtures/lockfiles/recorded/pylock.toml --responses "$d/pypi"
```

```
identity-mismatch  repository-differs  certifi 2026.7.22    certifi-2026.7.22.tar.gz
...
  certifi certifi-2026.7.22.tar.gz: signed by github.com/certifi/python-certifi (release.yml); the metadata claims github.com/certifi/python-certifl (same owner, different repository)
...
6 files: 2 attested, 2 identity-mismatch, 2 unattested, 0 unverifiable (0 contradiction(s))
exit 1 (FINDING)
```

`--format json` prints the same report as one JSON document (per-file state, reason, detail,
`signed_by`, `claimed`, `unchecked_hashes`, a summary, and the exit code).

### Live mode

```sh
lock-attest path/to/uv.lock --live                       # ask PyPI now
lock-attest path/to/uv.lock --live --record snapshots/   # ...and save what it answered
lock-attest path/to/uv.lock --responses snapshots/       # re-check later, offline
```

`--live` sends GET requests to two PyPI APIs only: `https://pypi.org/pypi/{name}/{version}/json`
and `https://pypi.org/integrity/{name}/{version}/{filename}/provenance`. It needs no key, writes
nothing and follows no redirects. There is no default: you pass exactly one of `--responses` or
`--live`, so which evidence a verdict rests on is always your explicit choice. Signature
verification always uses the Sigstore trusted root shipped inside the installed `sigstore`
package (pinned to 4.5.0). It never fetches one, and never reads or writes sigstore's cache under
`~/.cache`, which `pypi-attestations` would otherwise trust unverified. A trust-root rotation
therefore makes verification fail closed until `sigstore` is upgraded.

## Exit codes

| Code | Meaning |
|---:|---|
| 0 | Every file in the lock is `attested`. |
| 1 | Finding: at least one `identity-mismatch`, or an `unverifiable` whose evidence contradicts itself. |
| 2 | Bad command line. |
| 3 | The lockfile is unreadable, of an unknown format, or structurally invalid. |
| 4 | Incomplete: no finding, but something is `unverifiable`. Also an empty lock. |
| 5 | No finding and nothing unverifiable, but some file is `unattested`. |
| 70 | Internal error. |

The lowest non-zero code of 1, 4 and 5 wins. Nothing short of every file verified exits 0.

## The identity rule, in brief

The claimed repository comes from the release's own PyPI metadata (`project_urls` labelled
Source, Repository, Code, Homepage and similar, plus `home_page`), and from a `pylock.toml`'s
`attestation-identities` when present (when both exist, both must match; a lock pin alone is
enough). Only `github.com` and `gitlab.com` URLs count, with no userinfo, port or `\` in them.
The host is lower-cased and `www.` stripped. The path is reduced to `owner/repo`, with `.git` and
anything after the repository dropped, then case-folded. The signer is taken from the
publisher `pypi-attestations` verified the certificate against, never from unverified JSON.

- Look-alike (`psf/reqeusts` for `psf/requests`): `identity-mismatch`. Identifiers are compared
  exactly. Edit distance never forgives a difference.
- Fork (`someone/requests`): `identity-mismatch`. A fork is a different repository with different
  owners.
- No claimed repository, more than one, a GitLab claim for a GitHub signer (a mirror), a
  non-GitHub publisher: `unverifiable`.

Every rule and every exception is in [DESIGN.md §3](DESIGN.md#3-the-identity-rule).

## The coverage study

41 AI/ML-stack releases, named by hand in five categories and each pinned at the version PyPI listed
as current on 2026-12-10, locked with every file of each release and checked by this tool's own
pipeline. Every number regenerates from the recorded responses in `eval/responses/`:
`python eval/study.py --check` exits 1 on any drift. Full page, per-release table and method:
[eval/results/coverage.md](eval/results/coverage.md).

| State | Releases (of 41) | Files (of 451) |
|---|---:|---:|
| `attested` | 13 (31.7%) | 110 (24.4%) |
| `identity-mismatch` | 4 (9.8%) | 172 (38.1%) |
| `unattested` | 23 (56.1%) | 167 (37.0%) |
| `unverifiable` | 1 (2.4%) | 2 (0.4%) |

A named list, not a sample: the numbers describe only these releases. Two need reading carefully:

- **The four mismatches are not attacks.** numpy, scipy, scikit-learn and litellm sign from a
  separate release repository of the same owner (`numpy/numpy-release`,
  `BerriAI/project-releaser`, …), while their metadata names the main repository. The rule does
  not exempt the same owner, because nothing in PyPI's metadata says which of an owner's
  repositories may publish. The detail line names the pattern instead. numpy and scipy build many
  wheels, so the file column over-weights them.
- **litellm, March 2026.** 1.82.7 and 1.82.8, the releases uploaded with a stolen token
  (BerriAI/litellm#24518), no longer exist on PyPI. Both APIs answer 404, so the study says
  CAN'T TELL for them. The releases just before them are unattested too, so provenance alone would
  not have singled them out.

The first snapshot (2026-09-27) had 12 attested releases, 3 mismatches and 25 unattested. Between
the two, tokenizers began attesting, and litellm went from a pinned release with no provenance
(1.102.1) to one signed from `BerriAI/project-releaser` (1.113.1).

## The tamper suite

`tests/test_tamper.py` runs the CLI against altered copies of the real recordings. Each case asserts
the state, the reason and the exit code:

- one byte changed in the signature, the signed statement, the certificate, or the transparency-log
  entry → `unverifiable/signature-invalid`, exit 1;
- the bundle of a sibling file of the same release, or of another project → exit 1;
- the lockfile hash differs from what PyPI serves, or from what the attestation names → exit 1;
- the provenance names a different publisher (look-alike, fork, other workflow) → verification
  fails, exit 1; the metadata claims a look-alike or a fork → `identity-mismatch`, exit 1, and so
  does a claimed github.com URL no repository can have (a non-ASCII letter, `%20`);
- one bad attestation among good ones → exit 1 (every attestation must verify);
- `sha256` and `SHA256` keys for one file → `ambiguous-hash`, exit 1; a `sha512` beside the
  attested `sha256`, an upper-case `SHA256` alone, or a requirements line with an extra
  `--hash=sha512:` → `unchecked-hash`, exit 4;
- a local `path` under the PyPI index → exit 4; a pylock `name` that disagrees with its URL, or a
  release listing one file twice with different digests → exit 1;
- a lock that pins `attestation-identities` for a file PyPI holds no provenance for →
  `identity-mismatch`, exit 1;
- API 500 / 503 / 429 / 403 / redirect → `unverifiable/api-error`, exit 4;
- provenance 404 → `unattested`, exit 5; release 404 → `unverifiable`, never `unattested`;
- a missing or misaddressed recording, a non-JSON body, a malformed or empty provenance, an
  unsupported publisher kind → `unverifiable`.

`tests/test_trust_root.py` plants a broken trusted root in sigstore's cache directory and checks
the verdicts do not move and nothing is written there.

`python scripts/mutants.py` checks that the tests guard the rules. It switches 25 safeguards off
in the source one at a time (skip the signature check, verify only the first attestation, fold
hash keys case-insensitively, read the trust root from the cache, forgive a transposed letter,
exit 0 on unattested, …), runs the suite for each, restores the file, and fails unless every one
turns the suite red. [docs/SECURITY-REVIEW.md](docs/SECURITY-REVIEW.md) lists what an adversarial
review of the tool found and the test that now holds each fix.

## Limitations

- **GitHub publishers only.** GitLab, Google and other Trusted Publisher kinds are reported as
  `unverifiable/publisher-kind-unsupported`. The GitLab normalisation is written down, but it is not
  enabled until a GitLab-published package can be tested against.
- **PyPI only.** Any other index, `--extra-index-url`, direct URLs, paths and VCS sources are
  `unverifiable`. `requirements.txt` includes (`-r`, `-c`) are refused, not half-checked.
- **The claim is uploader-written.** Whoever can upload can also edit `project_urls`. The rule
  catches a signature from the wrong place. It cannot catch an attacker who controls both the
  upload and the repository.
- **Renamed or transferred repositories, and same-owner release repositories, show as
  mismatches.** Redirects are not followed.
- **Identity is compared by name.** The tool compares `owner/repo` as text, not the numeric
  repository and owner IDs the signing certificate also carries. So if a repository or owner is
  deleted and someone else registers the same name, releases signed there still match a claim
  that names it; only PyPI's own Trusted Publisher configuration stands in the way.
- **Fixtures are snapshots,** taken on 2026-09-27 under `tests/fixtures/` and on 2026-12-10
  under `eval/responses/`, each with its request URL and retrieval date. The recorder leaves out
  release fields nothing reads (long description, download counts, vulnerabilities). `--live` may
  disagree with them.
- **Offline is enforced in-process.** The tests refuse sockets in Python (`socket.connect`,
  `create_connection`, `getaddrinfo`). This is not a network namespace.
- **Only SHA-256 is checked.** PyPI publishes no SHA-384 or SHA-512 digest, so a lock that also
  lists one can never reach `attested`, even when it is honest.
- **The trust-root pin reaches into `pypi-attestations`.** It swaps the verifier that library
  builds, for the length of each call, and refuses to run if the library stops building it that
  way. Both packages are pinned exactly for that reason.
- **The GitHub environment is taken on PyPI's word.** Sigstore certificates for GitHub Actions do
  not carry it, so it is not cryptographically checked.
- **The lock is not the install.** Every file the lock lists is judged. Which of them an installer
  picks is not modelled.

## Prior art

[SURVEY.md](SURVEY.md) covers it. `pypi-attestations` verifies one attestation, and this tool uses
it for all the cryptography. `are-we-pep740-yet` tracks coverage. `trustcheck` already does
lockfile-wide provenance with repository matching, under a personal-use licence. This project does
not claim to be first. It is a small, MIT-licensed verifier with a one-page identity rule, a
four-state fail-closed contract, a check of `pylock.toml`'s `attestation-identities`, a tamper
suite, and a coverage study you can regenerate.

## Development

```sh
pip install --require-hashes -r requirements-dev.txt && pip install --no-deps --no-build-isolation .
ruff check . && ruff format --check . && mypy && pytest && python eval/study.py --check
python scripts/mutants.py    # slower: runs the suite once per mutant
```

`requirements-dev.txt` pins every dependency, including the build backend, with hashes. CI
installs from it and runs the same checks on Python 3.11 to 3.13, with both actions pinned by
commit. `mypy` is strict over `src`, `tests` and `eval`. A socket guard in `tests/conftest.py`
fails any test that opens a connection.

MIT licence.
