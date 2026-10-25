# DESIGN — lock-attest

`lock-attest LOCKFILE (--responses DIR | --live [--record DIR]) [--format table|json]`

For every distribution file pinned in a Python lockfile, answer three questions: does PyPI hold a
PEP 740 attestation for exactly this file (same filename, same SHA-256); does it verify; and was
it signed by a Trusted Publisher whose repository is the one the project claims as its source?
The answer for each file is one of four states. Anything not positively verified is never
`attested`.

This file was written before the code. Where the code and this file disagree, the code is wrong.

## 1. The four states

| State | Meaning | What had to be true |
|---|---|---|
| `attested` | Verified, and the signing identity is the claimed source. | Every check in §4 passed. |
| `identity-mismatch` | Verified, but signed from somewhere other than the claimed source. | The cryptographic checks passed; the identity rule (§3) found a different repository or workflow. |
| `unattested` | PyPI positively has no provenance for this file. | The file exists on PyPI with exactly the lockfile's SHA-256, and the Integrity API answered 404 for its provenance. |
| `unverifiable` | Could not decide. | Anything else: API error, unsupported index or source, no SHA-256, a file PyPI does not serve, a signature that does not verify, no claimed repository, an unsupported publisher. |

`unverifiable` is never folded into `unattested`. "PyPI says there is no attestation" and "we could
not find out" are different facts. Only the first is `unattested`.

Every result carries a machine-readable **reason** (§5), so one state can be split further. In
particular, `unverifiable` separates two kinds of reason:

- **contradiction**: the evidence disagrees with itself. The signature does not verify, the
  lockfile hash is not the hash PyPI serves for that filename, or the attestation names a
  different file. Something is wrong, even if we cannot say what.
- **unknown**: we could not look, or had nothing to compare. The API failed, the source is not
  PyPI, or there is no claimed repository.

Contradictions are reported with `unverifiable`, not a fifth state. The four states answer "is
this file attested by its claimed source?", and for a contradiction the honest answer is "cannot
say". The exit code (§6) still treats a contradiction as a finding, so it cannot pass quietly.

### What the states do NOT mean

- `unattested` does **not** mean compromised. Most files on PyPI predate PEP 740 (November 2024),
  and many projects still upload with API tokens. It means only that no provenance exists.
- `attested` does **not** mean safe. It proves that this exact file was built and uploaded by
  a workflow in the claimed repository. It says nothing about whether that repository's code, its
  maintainers or its CI were trustworthy. A compromised workflow in the right repository produces
  a perfectly `attested` file.
- `identity-mismatch` does **not** mean malicious. Repositories get renamed and transferred,
  projects move organisations, and `project_urls` go stale (§3.5). It means the two facts
  disagree and a person should look.

## 2. Inputs

### 2.1 Lockfiles

The format is detected from the file name alone. Content is never sniffed, so a file cannot be
read as a format it does not claim to be. A name that matches no format, or a file that violates
its format's required structure, is **bad input** (exit 3). No per-file report
is produced, because nothing was checked. Within a recognised format, an entry that cannot be
evaluated (a git source, a local path, a missing hash) is reported as one `unverifiable` result.
It never aborts the run, and it is never skipped.

| Format | Recognised by | Per file we extract |
|---|---|---|
| `pylock.toml` (PEP 751) | name `pylock.toml` or `pylock.*.toml`; `lock-version` major `1` | package name, version, `index`, each of `sdist` / `wheels[]`: filename (explicit `name`, else last URL/path segment), URL, `hashes`; `attestation-identities` |
| `uv.lock` | name `uv.lock`; top-level `version = 1` and `[[package]]` | package name, version, `source`, each of `sdist` / `wheels[]`: URL, `hash` (`sha256:…`) |
| `requirements.txt` with hashes | any `*.txt` | per requirement line: name, `==` version, every `--hash`; the `--index-url` in force |

Rules shared by all three:

- **Names** are normalised per PEP 503 (`re.sub(r"[-_.]+", "-", name).lower()`).
- **Only PyPI** is supported: the index must be `https://pypi.org/simple` (a trailing `/` is
  accepted). A file URL must be on `files.pythonhosted.org`. Any other index →
  `unverifiable/unsupported-index`. A URL on another host while the index claims PyPI, or a file
  given only as a local `path`, → `unverifiable/url-not-on-index`: the installer reads those
  bytes from somewhere PyPI does not vouch for.
- **A pylock `name` must agree with its URL.** When a file gives both an explicit `name` and a
  `url` (or `path`) whose last segment differs → `unverifiable/filename-conflict` (a
  contradiction). PyPI's file URLs always end in the file name.
- **Every hash the lock lists is bound, or the file is not `attested`.** An installer may check any
  of the hashes the lock gives for a file: uv checked a `sha512` in preference to a `sha256` in the
  case that led to this rule, and pip accepts a file matching any one `--hash`. So:
  - Only a hash labelled exactly `sha256` (lower case, as the specs define the names) supplies the
    digest that is checked against PyPI and the attestation. PEP 740 subjects carry SHA-256, and
    PyPI publishes no SHA-384 or SHA-512 to compare another algorithm with.
  - Any other label (`sha512`, `md5`, or `SHA256` written in upper case) is **unchecked**. It is
    never folded into `sha256` and never dropped. A file whose only hashes are unchecked →
    `unverifiable/unchecked-hash`. A file with a checked `sha256` *and* an unchecked hash goes
    through the whole pipeline, and then any positive result (`attested`) or known absence
    (`unattested`) becomes `unverifiable/unchecked-hash`. A finding or a contradiction stands.
    The report lists the labels (`unchecked_hashes` in JSON).
  - Two labels that differ only in case (`sha256` and `SHA256`) in one file's table →
    `unverifiable/ambiguous-hash` (a contradiction): TOML reads them as two keys, and which one an
    installer honours decides which bytes it installs.
  - A file with no hashes at all → `unverifiable/no-sha256`.
- **Non-index sources** (pylock `vcs`, `directory`, `archive`; uv `git`, `path`, `directory`,
  `url`, `editable`, `virtual`) → one `unverifiable/not-from-index` result for the package.
  The uv workspace root (`virtual`/`editable = "."`) is the project being locked. It is still
  reported, so the coverage denominator counts every entry in the lock.
- **Unsupported lock versions.** pylock `lock-version` with major ≠ 1 → bad input (the spec says a
  tool MUST error). uv `version` ≠ 1 → bad input. A known major version with an unknown key: the
  key is ignored and listed as a warning.

`requirements.txt` specifics. pip's format is large, and only the hashed, fully pinned subset is a
lockfile:

- Logical lines are joined on a trailing `\`. `#` starts a comment when at line start or after
  whitespace.
- A requirement line is `name[extras]==version [; marker] --hash=alg:hex ...`. `===` is accepted
  as an exact pin.
- A requirement with no `==`/`===` pin, a URL or path requirement, or `-e` → one
  `unverifiable/not-pinned` or `unverifiable/not-from-index` result (the raw line is kept).
- `-i` / `--index-url` sets the index for the whole file. pip applies the last one; so do we.
  `--extra-index-url` → every requirement is `unverifiable/unsupported-index`, because pip may
  fetch any file from either index.
- Each `--hash` is its own entry, because pip accepts a file that matches any one of them. A
  `--hash=sha256:` value goes through the pipeline. Any other algorithm (pip allows `sha384`
  and `sha512`) is one `unverifiable/unchecked-hash` entry, so a run cannot exit 0 while the lock
  allows a digest nobody checked.
- `--require-hashes`, `--pre`, `--prefer-binary`, `--only-binary`, `--no-binary`, `--use-feature`
  and `--trusted-host` are accepted and not acted on: none changes which bytes a hashed
  requirement resolves to. `--trusted-host` also turns off TLS certificate checks for that host
  in pip, so the report carries a warning for it.
- `-r` / `-c` (includes) and any other option → bad input. We do not follow includes. A report
  that silently skipped half the lock would be worse than no report.
- The lockfile does not name the files, only their hashes. Each hash is mapped to a filename by
  the JSON API (§4 step 2). A hash PyPI does not serve for that release →
  `unverifiable/hash-not-in-release` (a contradiction).

### 2.2 PyPI APIs (read-only, no key)

| Request | Used for |
|---|---|
| `GET https://pypi.org/pypi/{name}/{version}/json` | the release's files (`filename`, `digests.sha256`) and the project's claimed URLs (`info.project_urls`, `info.home_page`) |
| `GET https://pypi.org/integrity/{name}/{version}/{filename}/provenance` with `Accept: application/vnd.pypi.integrity.v1+json` | the PEP 740 provenance: `attestation_bundles[]`, each with a `publisher` and `attestations[]` |

The per-version JSON document is used, not the project's latest. We are judging the release in the
lock, so we use that release's own metadata.

Offline mode reads the same responses from a directory of recordings (`--responses DIR`, §7).
`--live` makes the requests, and `--live --record DIR` also saves every response in that format.
One of `--responses` or `--live` is required: the tool never picks a snapshot on its own, because
which evidence a verdict rests on is the user's choice.

Any status other than 200 and 404 is an API error. That includes a redirect, which is not followed:
the two URLs are canonical (the name is PEP 503-normalised before the request), so a redirect is
not an answer.

## 3. The identity rule

### 3.1 What is compared

The **publisher identity** is the Trusted Publisher that signed the attestation. It is taken from
the provenance's `publisher` object **only after** `pypi-attestations` has verified the attestation
against exactly that publisher. The verifier checks the Sigstore certificate's Source Repository
URI and Build Config URI (`https://github.com/OWNER/REPO/.github/workflows/WORKFLOW@REF`)
against it. So a `publisher` that the certificate does not bear out fails verification (a
contradiction). It is never compared as unverified JSON.

The **claimed source** is, in order:

1. The lockfile's `attestation-identities` for the package (pylock only), when present. The
   locker pinned these on purpose; they are the strongest claim available.
2. The project's claimed repository from the release's PyPI metadata (§3.2).

When both exist, both must match. When only the first exists, it is enough on its own.

### 3.2 Extracting the claimed repository from PyPI metadata

Candidate URLs are `info.project_urls` values whose label, lower-cased with every
non-alphanumeric character removed, is one of `source`, `sourcecode`, `repository`, `repo`,
`code`, `github`, `gitlab`, `homepage`, plus the legacy `info.home_page`. Of those, only URLs on
`github.com` or `gitlab.com` are repository claims. A documentation site under `Homepage` is not a
claim; it is ignored.

Normalisation of a claim:

1. The scheme must be `http` or `https`. Anything else is ignored.
2. The whole authority (the part between `//` and the path) is lower-cased, and a leading `www.`
   is removed. It must then be exactly `github.com` or `gitlab.com`: no userinfo
   (`evil.example@github.com`) and no port. A URL containing `\` is ignored, because browsers
   read `\` as `/` and would reach another host. Look-alike hosts (`github.co`,
   `githubusercontent.com`) are not claims.
3. The path is split on `/`. Empty segments are dropped, and a trailing `.git` on the last kept
   segment is removed.
   - GitHub: the first two segments are `owner/repo`
     (`github.com/Owner/Repo/tree/main/src` → `owner/repo`). Fewer than two → ignored (an
     organisation page is not a repository).
   - GitLab: the segments before a `-` segment
     (`gitlab.com/group/sub/proj/-/tree/main` → `group/sub/proj`). With no `-` segment, all
     segments. Fewer than two → ignored.
4. Every kept segment must match `[A-Za-z0-9._-]+` and must not be `.` or `..`. A URL that got
   this far but fails here (a non-ASCII look-alike letter, `%20`, `..`) names a repository host
   and a path no repository can have. It is a *rejected claim*, not ignored: the result is
   `identity-mismatch/claimed-repository-invalid` (exit 1) whatever else the metadata claims,
   because no publisher can match it and a look-alike beside the real URL must not be dropped.
5. The comparison key is `(host, path)` with the path case-folded. GitHub and GitLab resolve
   owner and repository names case-insensitively, so `PyPA/SampleProject` and
   `pypa/sampleproject` are the same repository.

The distinct keys that remain form the claim set:

| Claim set | Result |
|---|---|
| empty | `unverifiable/no-claimed-repository` |
| more than one distinct repository | `unverifiable/ambiguous-claimed-repository` |
| exactly one | compared with the publisher (§3.3) |

### 3.3 Comparison

| Publisher `kind` | Rule |
|---|---|
| `GitHub` | Host must be `github.com`. Claim host `gitlab.com` → `unverifiable/claimed-host-differs`: a GitHub copy of a GitLab project is a mirror we cannot tell from an impostor. Otherwise `publisher.repository`, case-folded, must equal the claim's path. Equal → match. Different → `identity-mismatch/repository-differs`. |
| `GitLab`, `Google`, `ActiveState`, `CircleCI`, anything else | `unverifiable/publisher-kind-unsupported`. Only GitHub is supported in this version. The rule for GitLab is written in §3.2, but no GitLab-published package was recorded to test it against, and an untested identity rule is exactly the silent failure this tool exists to prevent. |

For a lockfile `attestation-identities` claim, the entry must have the same `kind`. For `GitHub`,
`repository` is compared case-folded and `workflow` exactly (a workflow filename is
case-sensitive on the runner). If the lock entry has an `environment`, it must equal the
publisher's `environment` exactly. Any other key the entry gives must equal the publisher's field
of that name, and a key the publisher does not have is a non-match. An entry with no `repository`
matches nothing: a bare `kind = "GitHub"` does not pin "any GitHub repository". Keys the lock entry
does not give are not compared. No entry matches → `identity-mismatch/lockfile-identity-differs`.

The `environment` is weaker evidence than the repository and workflow. Sigstore certificates for
GitHub Actions do not carry the deployment environment, so `pypi-attestations` cannot check it
against the certificate. It is PyPI's record of the Trusted Publisher, taken on PyPI's word. A test
changes only the environment in a recorded provenance and shows the file still verifies.

Every attestation in every bundle must verify, and every bundle's publisher must match. A file
whose attestations were signed by two different identities is judged on each. The file gets the
worst verdict: a contradiction outranks a mismatch, which outranks an unknown, which outranks
`verified`. A bundle whose publisher kind `pypi-attestations` cannot turn into a verification policy
at all (for example `ActiveState`) is not verified. It counts as `publisher-kind-unsupported` in
that ranking. It is never skipped.

### 3.4 Cases that are deliberately mismatches

- **Look-alike repository** (`psf/reqeusts` signing a file of a project whose Source is
  `psf/requests`): the repository differs, so it is `identity-mismatch`. The rule compares
  normalised identifiers exactly. Edit distance is never used to forgive a difference.
- **Fork** (`someone/requests`, a GitHub fork of `psf/requests`): `identity-mismatch`. A fork is
  a different repository with different owners. We do not ask GitHub about fork relationships,
  and a fork should not be forgiven even if we did.

### 3.5 Known false-positive sources (documented, not hidden)

- A repository **renamed or transferred** after publishing: the certificate names the old slug,
  the metadata the new one → `identity-mismatch`. GitHub redirects old names, but we do not follow
  redirects (that would need the GitHub API, and a redirect can be re-registered by someone else).
- A **separate release repository under the same owner**. Several large projects build and sign
  their wheels in a dedicated repository (on 2026-09-26: numpy from `numpy/numpy-release`, scipy
  from `scipy/scipy-release`, scikit-learn from `scikit-learn/scikit-learn-release`, while each
  project's metadata names the main repository). This is a deliberate hardening, and under this
  rule it is `identity-mismatch`. The rule does not exempt the same owner. Which repositories of an
  owner may publish a project is the owner's statement to make, and PyPI's metadata has no field
  for it. An owner-wide exemption would also pass any new repository created in a compromised
  organisation. The detail says "(same owner, different repository)" so the case is visible
  rather than hidden.
- Metadata that **points at a mirror or a monorepo parent**.
- The claim comes from **metadata the uploader wrote**. Someone who can upload can also change
  `project_urls`. The rule catches a signature from the wrong place. It cannot catch an attacker
  who controls both the upload and the repository.

## 4. The per-file pipeline

Each step either continues or ends with a state and a reason. The order matters: a later step
never runs on evidence an earlier step rejected.

1. **Lock entry.** Supported source and index, a consistent file name, a version, unambiguous hash
   labels and a SHA-256 present (§2.1). Otherwise `unverifiable/{not-from-index,
   unsupported-index, url-not-on-index, filename-conflict, not-pinned, ambiguous-hash,
   unchecked-hash, no-sha256}`.
2. **Release on PyPI** (JSON API). 404 → `unverifiable/release-not-found`. That covers a release
   that was deleted or quarantined; it is **not** `unattested`, because we cannot see the file.
   Any other non-200, a network error, or malformed JSON → `unverifiable/api-error`.
3. **File in release.** Find the file by filename (pylock, uv.lock) or by SHA-256
   (requirements.txt).
   - filename not in the release → `unverifiable/file-not-in-release`
   - filename present with a different SHA-256 → `unverifiable/digest-mismatch` (contradiction)
   - SHA-256 not in the release → `unverifiable/hash-not-in-release` (contradiction)
   - the release lists the file more than once with different digests →
     `unverifiable/inconsistent-release` (contradiction)
4. **Provenance** (Integrity API). 404 → `unattested/no-provenance`, unless the lock pins
   `attestation-identities` for the package: then the locker said who must have signed, and a file
   nobody signed is `identity-mismatch/pinned-identity-unattested` (a finding). Any other non-200, a network
   error, or malformed JSON → `unverifiable/api-error`. A response that does not validate as a
   PEP 740 provenance object → `unverifiable/malformed-provenance`. Zero bundles or zero
   attestations → `unverifiable/empty-provenance`.
5. **Cryptographic verification**, delegated to `pypi-attestations`: `Attestation.verify(publisher,
   Distribution(filename, sha256_from_lockfile))` for every attestation, against Sigstore's
   production trusted root as shipped inside the installed `sigstore` package. This checks the signature, the certificate chain, the transparency-log
   inclusion, the certificate's identity against `publisher`, and that the statement's single
   subject is exactly this filename and this digest. Failure, including a bundle sigstore rejects
   as malformed, → `unverifiable/signature-invalid` (contradiction). The digest passed in is **the lockfile's**, not PyPI's, so the attestation is
   bound to the bytes the lock will install. A filename that is not a valid distribution filename
   → `unverifiable/malformed-provenance`, because no attestation can name it.

   Verification always runs with `offline=True`, in `--live` mode too, and the trusted root is
   read from the `sigstore` package's own files (`sigstore/_store/…/trusted_root.json`).
   `sigstore` is pinned exactly (4.5.0). Left alone, `pypi-attestations` would build its verifier
   with `Verifier.production(offline=True)`, which reads `trusted_root.json` unverified from the
   user cache directory (`~/.cache/sigstore-python/…` on Linux) and writes it there on first use.
   A trust anchor any process of the user can replace cannot back an `attested` verdict, so for
   the length of each `verify` call the tool substitutes a verifier built from the embedded root
   (`verify._pinned_trust_root`). It refuses to run, rather than fall back to the cache, if
   `pypi-attestations` stops building its verifier that way. Nothing is read from or written to
   the cache, and no TUF refresh is made, so the only network traffic the tool ever makes is the
   two PyPI GETs of §2.2. The cost: if Sigstore rotates its roots after that `sigstore` release,
   verification fails closed (`signature-invalid`) until the dependency is upgraded. It never
   passes quietly.
6. **Identity** (§3). → `attested`, `identity-mismatch/*`, or `unverifiable/*` (no claim, ambiguous
   claim, host differs, publisher kind unsupported).

Signature verification is not reimplemented anywhere in this project. Steps 1–4 and 6 are ours
and are tested.

## 5. Reasons

| State | Reason | Class |
|---|---|---|
| `attested` | `verified` | — |
| `identity-mismatch` | `repository-differs`, `lockfile-identity-differs`, `pinned-identity-unattested`, `claimed-repository-invalid` | finding |
| `unattested` | `no-provenance` | — |
| `unverifiable` | `signature-invalid`, `digest-mismatch`, `hash-not-in-release`, `ambiguous-hash`, `filename-conflict`, `inconsistent-release` | contradiction |
| `unverifiable` | `not-from-index`, `unsupported-index`, `url-not-on-index`, `no-sha256`, `unchecked-hash`, `not-pinned`, `release-not-found`, `file-not-in-release`, `api-error`, `malformed-provenance`, `empty-provenance`, `no-claimed-repository`, `ambiguous-claimed-repository`, `claimed-host-differs`, `publisher-kind-unsupported` | unknown |

## 6. Exit codes

| Code | Name | When |
|---:|---|---|
| 0 | `ALL_ATTESTED` | Every file in the lock is `attested`. |
| 1 | `FINDING` | At least one `identity-mismatch`, or an `unverifiable` with a contradiction reason. |
| 2 | `USAGE` | Bad command line. |
| 3 | `BAD_INPUT` | The lockfile is unreadable, of an unknown format, or structurally invalid. |
| 4 | `INCOMPLETE` | No finding, but at least one file is `unverifiable` (unknown). |
| 5 | `UNATTESTED` | No finding and nothing unverifiable, but at least one file is `unattested`. |
| 70 | `INTERNAL` | A bug. Never 0, never mistaken for a verdict. |

When several apply, the lowest non-zero code among 1, 4, 5 wins. A lock with no entries at all
exits 4: nothing was verified, so it cannot be "every file attested". A finding outranks an unknown,
and an unknown outranks a known absence. A lock that is entirely `unattested` exits 5, not 0: the
tool never exits 0 for anything short of every file verified.

## 7. Offline-first

- Every test runs on responses recorded from the real API into `tests/fixtures/pypi/`, by the
  tool's own `--live --record`. Each file sits at `<host>/<url path>.json` and records the request
  URL, the `Accept` header, the HTTP status, the retrieval date and the body (`json` when it
  parses, else `text`). Before writing, the recorder removes the release fields nothing here
  reads (`info.description`, `info.downloads`, `urls[].downloads`, `vulnerabilities`) and lists
  the ones it removed under `dropped`: the description is the project's README under that
  project's licence, and the rest is other services' data that goes stale. A test fails if any
  of them is found in a recording. A recording whose URL or `Accept` differs from the request is
  refused (`api-error`), and so is a request with no recording. Nothing is guessed. A test that
  tampers with a response copies a recorded one and changes exactly what it names.
- The test session installs a socket guard: any attempt to open a network connection fails the
  test, and points the user cache and data directories at empty temporary ones. Sigstore
  verification runs with `offline=True` against the trusted root inside the `sigstore` package
  (no cache, no TUF refresh); a test plants a broken root in the cache and checks the verdict does
  not move and nothing is written. The transparency-log inclusion proof is inside the bundle, so no network is needed.
- `--live` is the only code path that opens a socket. It only issues the two GETs in §2.2, only to
  `https://pypi.org`, and with a 30 s timeout. A network failure is `unverifiable/api-error`,
  never `unattested`.

## 8. What this proves, and what it cannot

Proves, per file, when the result is `attested`: the bytes whose SHA-256 is in your lockfile are
the bytes a Sigstore-verified statement names, and the lock lists no other hash for that file
that an installer could check instead. That statement was signed by a GitHub Actions
workflow in the repository the project claims (or the lock pins), and it was logged in Sigstore's
transparency log.

Cannot prove:

- That the repository, its workflow or its dependencies were not compromised (§1).
- Anything about a file that is not `attested`. In particular, `unattested` is not evidence of
  tampering.
- That the claimed repository is the "real" one. It is whatever the release metadata or the lock
  says (§3.5).
- That the lock is what you will install. Resolution markers, platform selection and `--no-binary`
  are the installer's business. We judge every file the lock lists.
- Anything about indexes other than PyPI.
