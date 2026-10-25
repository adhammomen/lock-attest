# Security review: findings and fixes

An adversarial review of lock-attest, made on 2026-09-26 once the README, the tamper suite and the
coverage study existed. It read the code and docs, ran every README command, and then tried to
make the tool say `attested` about bytes an installer would not check against the attestation,
using hand-written lockfiles and altered copies of the recorded responses. It found **2 blockers,
2 major, 9 minor and 5 small issues**. All of them are fixed except the two noted under m9.

Each entry says what was wrong, what the tool does now, and the tests that fail without the fix.
Fixes that change a safeguard also have a mutant in `scripts/mutants.py`, which switches the
safeguard off and requires the suite to go red.

## What the review confirmed before finding anything

- The README quickstart and the look-alike demo printed what the README shows.
- Every number on the coverage page recomputed from the per-release table, and the study lock
  pins every file of all 41 releases (446 files).
- Response-side tampering failed closed as documented: one byte changed in the signature,
  statement, certificate or log entry; a publisher repository with different case; a bundle
  from another file or project; status 204 or a string status; `info: null`; 100,000
  `project_urls` entries.
- Index checks refused `pypi.org:443`, `pypi.org.`, a look-alike files host and `${VAR}` in an
  index URL.
- Running `scripts/mutants.py` left the source tree byte-identical.

## Blockers: a hash the installer checks was not bound to the attested bytes

The contract is that `attested` means "the bytes your lockfile pins are the bytes a verified
Sigstore statement names". Both blockers broke it.

**B1. pylock: a file's non-SHA-256 hashes were ignored.** PEP 751 lets `hashes` hold several
algorithms, and uv 0.12.19 checked the `sha512` while the tool checked only `sha256`. The review
built a pylock with `sha256 = <the real certifi wheel>` and `sha512 = <a different wheel>`: the
tool exited 0, and `uv pip install` installed the other wheel.
*Now:* every hash a lock lists is kept. Only a hash labelled exactly `sha256` can be checked
against PyPI and the attestation. Any other label makes the file `unverifiable/unchecked-hash`
(exit 4), even after a verified `sha256`, and the label is named in the detail line and in the
JSON (`unchecked_hashes`). DESIGN §2.1 states the rule.
*Tests:* `test_sha512_beside_the_attested_sha256_is_unchecked`,
`test_unchecked_hash_outranks_a_known_absence`, `test_unchecked_hash_never_hides_a_contradiction`,
`test_unchecked_hash_is_named_in_the_json`, `test_pylock_edges[two-algorithms]`.

**B2. pylock: hash keys were lower-cased, last one wins.** TOML treats `sha256` and `SHA256` as
different keys, and uv reads the lowercase one. With `sha256 = <anything>` followed by
`SHA256 = <real>`, the tool exited 0. Without the upper-case key the same lock exited 1.
*Now:* keys are read exactly as written. `sha256` and `SHA256` on one file is
`unverifiable/ambiguous-hash`, a contradiction (exit 1). A lone `SHA256` is unchecked (exit 4).
*Tests:* `test_case_variant_hash_keys_are_a_contradiction` (both orders),
`test_upper_case_key_does_not_stand_in_for_sha256`, `test_pylock_edges[case-twins]`,
`test_pylock_edges[upper-key]`.

Both, run from the repository root against the recorded responses:

```sh
d=$(mktemp -d); lock=tests/fixtures/lockfiles/recorded/pylock.toml
W=62f22742b58a1a33014a2b6b706588a8d7e2a88ae7bd1a6ebe8c992928483775  # the attested certifi wheel
S=741e2c3b351ddf169a738da9f2c048608ff7f2c5cc02f1ebc6b118bb090d5d55  # certifi's sdist
X=$(printf other | sha512sum | cut -d' ' -f1)
sed "s/hashes = { sha256 = \"$W\" }/hashes = { sha256 = \"$W\", sha512 = \"$X\" }/" $lock > $d/pylock.toml
lock-attest $d/pylock.toml --responses tests/fixtures/pypi | grep -E '^\S+ +\S+ +certifi.*whl$|^exit'
sed "s/hashes = { sha256 = \"$W\" }/hashes = { sha256 = \"$S\", SHA256 = \"$W\" }/" $lock > $d/pylock.toml
lock-attest $d/pylock.toml --responses tests/fixtures/pypi | grep -E '^\S+ +\S+ +certifi.*whl$|^exit'
```

```
unverifiable  unchecked-hash  certifi 2026.7.22    certifi-2026.7.22-py3-none-any.whl
exit 4 (INCOMPLETE)
unverifiable  ambiguous-hash  certifi 2026.7.22    certifi-2026.7.22-py3-none-any.whl
exit 1 (FINDING)
```

Run against the source as it was before the fix, both commands print `attested  verified` for
the certifi wheel. The whole lock still exits 5 there, only because peppercorn, also in this
lock, has no provenance; the review's certifi-only lock exited 0.

## Major

**M1. The Sigstore trust root came from a user-writable cache.** With `offline=True`, sigstore
4.5.0 reads `trusted_root.json` from `$XDG_CACHE_HOME/sigstore-python/` without verifying it, and
writes it there on first use. The README said the root was the one bundled with the package and
that the tool writes nothing. Replacing the cached file changed the outcome, and `sigstore`
itself was only range-pinned through `pypi-attestations`.
*Now:* for the length of each `Attestation.verify` call, the verifier `pypi-attestations` builds
is replaced with one made from `trusted_root.json` inside the installed `sigstore` package. If
that library stops building its verifier the way this relies on, the tool refuses to run rather
than fall back. `sigstore==4.5.0` and `pydantic` are declared directly, and the test session
points `XDG_CACHE_HOME` and `XDG_DATA_HOME` at empty temporary directories.
*Tests* (`tests/test_trust_root.py`): `test_a_planted_cache_root_is_not_read` (a root with no
transparency logs is planted and the verdicts do not move), `test_verification_writes_nothing`,
`test_the_verifier_factory_is_restored`, `test_an_unexpected_factory_is_refused`.

**M2. requirements.txt: `--hash=sha512:` next to a SHA-256 was dropped.** pip accepts a file
that matches any one `--hash`, so an unchecked digest is an allowed file.
*Now:* each `--hash` is its own entry, and a non-`sha256` one is `unchecked-hash`, so the run
cannot exit 0.

```sh
d=$(mktemp -d)
printf 'certifi==2026.7.22 --hash=sha256:%s --hash=sha512:%s\n' \
  62f22742b58a1a33014a2b6b706588a8d7e2a88ae7bd1a6ebe8c992928483775 \
  "$(printf evil | sha512sum | cut -d' ' -f1)" > $d/m2.txt
lock-attest $d/m2.txt --responses tests/fixtures/pypi | tail -1    # exit 0 before the fix
```

```
exit 4 (INCOMPLETE)
```

*Tests:* `test_requirements_every_hash_is_an_entry`, `test_requirements_edges[pair]`.

## Minor

- **m1. A local `path` under a PyPI index was `attested`.** This is what made B1 and B2 work
  offline. *Now:* `url-not-on-index` for pylock and uv.lock.
  `test_local_path_under_the_pypi_index`, `test_uv_local_path_under_the_pypi_registry`.
- **m2. A pylock `name` was never compared with its URL.** A file named as the certifi wheel with
  a URL ending in another archive was `attested`. *Now:* `filename-conflict`, a contradiction.
  `test_explicit_name_disagrees_with_the_url`, `test_explicit_name_agreeing_with_the_url_is_attested`.
- **m3. Claimed-repository URLs with userinfo, a backslash or a port.** `https://evil.example\@github.com/…`
  was read as a GitHub claim, though a browser goes to `evil.example`. The signer was still
  verified, so this was contract drift, not a forged signer. *Now:* the whole authority must be
  exactly `[www.]github.com` or `gitlab.com`. `test_claim_url_with_userinfo_backslash_or_port`.
- **m4. Some malformed bundles crashed (exit 70).** An unsupported log-entry version raised
  sigstore's own error type. *Now:* `signature-invalid`.
  `test_incompatible_log_entry_is_not_an_internal_error`.
- **m5. A pinned `attestation-identities` whose provenance is 404 was plain `unattested`.** The
  pin says who must have signed, so "nobody signed" is the downgrade it exists to catch. *Now:*
  `identity-mismatch/pinned-identity-unattested`, exit 1. `test_pinned_identity_with_no_provenance`.
- **m6. DESIGN said other hash algorithms were reported; they were not.** Fixed with B1.
- **m7. "Latest version" was not backed by any recording, and the lock command was misquoted.**
  *Now:* the study says "the version PyPI listed as current when the list was written" and that
  `--check` does not re-verify it; `eval/README.md` quotes the command with `--exclude-newer`.
  No number changed.
- **m8. Seven requirements.txt options were accepted silently while DESIGN said "bad input".**
  *Now:* DESIGN §2.1 lists them and why each is harmless, and `--trusted-host` prints a warning.
  `test_requirements_trusted_host_is_warned_about`.
- **m9. The project's own supply chain was unlocked.** *Now:* `requirements-dev.txt` pins every
  dependency, the build backend included, with hashes; CI installs it with `--require-hashes`,
  runs with `permissions: contents: read`, and pins both actions by commit. Not done: running
  lock-attest on its own lock, which would need about 200 more recordings of large wheels.

## Small

- `"version": true` in a provenance passed as version 1 (`True == 1` in Python). *Now:* the
  version must be the integer 1. `test_provenance_version_true_is_not_version_1`.
- A release listing one filename twice with different digests went unnoticed on the
  requirements path. *Now:* `inconsistent-release`, a contradiction, on both lookup paths.
  `test_release_lists_the_file_twice_with_different_digests`.
- The README read as if a lock pin always needed a metadata claim too. *Now:* "when both exist,
  both must match; a lock pin alone is enough", as DESIGN §3.1 and the code say.
- Two wordings in the README and SURVEY referred to working notes rather than to anything in the
  repository. Reworded.

## What the mutation check missed, and why it has more mutants now

Before this review, none of the mutants touched hash-table handling, which is how B1, B2 and M2
got through a suite where every mutant was killed. The fixes added ten: folding pylock hash keys
case-insensitively, ignoring case-twin keys, dropping an unbindable hash after the SHA-256
verifies, dropping extra requirements.txt hashes, trusting a local path under the index,
ignoring a name/URL conflict, accepting a release that lists a file twice, reading the trust
root from the cache, treating a pinned identity with no provenance as unattested, and letting
userinfo or a port through in a claim URL.
