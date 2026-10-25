# Recorded PyPI responses

Snapshots of PyPI's JSON API and Integrity API, taken on 2026-09-27. The tool itself recorded
them, in the format `--responses` reads back:

    lock-attest tests/fixtures/lockfiles/recorded/pylock.toml --live --record tests/fixtures/pypi
    lock-attest tests/fixtures/lockfiles/recorded/uv.lock --live --record tests/fixtures/pypi
    lock-attest tests/fixtures/lockfiles/recorded/requirements.txt --live --record tests/fixtures/pypi

Each file is `pypi.org/<url path>.json` and holds the request URL, the `Accept` header, the HTTP
status, the retrieval date and the body. The recorder leaves out the release fields nothing reads
(`info.description`, which is the project's README under its own licence, the download counts and
`vulnerabilities`) and lists those it removed under `dropped`. Nothing else is edited after
recording. Tests that tamper with a response
copy this directory to a temporary one first and change exactly what the test's name says.

What they contain, as of that date:

| Release | Files | Provenance |
|---|---|---|
| sampleproject 4.0.0 | sdist, wheel | 200, GitHub `pypa/sampleproject`, `release.yml` |
| certifi 2026.7.22 | sdist, wheel | 200, GitHub `certifi/python-certifi`, `release.yml`, environment `release` |
| peppercorn 0.6 | sdist, wheel | 404 (uploaded 2018, before PEP 740) |

These are snapshots. PyPI can change later (a release yanked, a project's metadata edited), and
`--live` will then give a different answer than these files do.
