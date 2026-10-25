# The coverage study

Which of a named list of AI/ML-stack releases carry PEP 740 attestations that verify and match
the repository their metadata names? The answer is in [`results/coverage.md`](results/coverage.md).

- `study.in`: the package list, the rule used to choose it, and the pinned versions.
- `locks/study.txt`: the hashed lock of those releases, made with
  `uv pip compile --generate-hashes --no-deps --universal --python-version 3.12 --exclude-newer 2026-09-26T00:00:00Z` (uv 0.12.19).
  It pins every file of each release, not only one platform's.
- `locks/litellm-*.txt`: one lock per litellm release around the March 2026 incident. A
  requirements file cannot pin two versions of one package, so each release has its own lock.
- `responses/`: PyPI's answers, recorded on 2026-09-27. They are snapshots: each file holds the
  request URL, the `Accept` header, the status, the retrieval date and the body. The recorder
  leaves out the release fields nothing reads (`info.description`, the download counts,
  `vulnerabilities`) and lists them under `dropped`.
- `study.py`: runs lock-attest's own pipeline over the locks and the recordings and writes the
  page. The two quarantined litellm releases have no files left to lock, so the script asks PyPI
  for the release and for the two filenames their neighbours used, and reports the answers.

```sh
python eval/study.py --check    # regenerate in memory and compare; no network; exit 1 on drift
python eval/study.py            # rewrite results/coverage.md from the recordings
python eval/study.py --record   # read PyPI now (GET only), replace responses/, rewrite the page
```

`--check` also fails when a recording is no longer used by any request, so the snapshot holds
exactly the evidence the page rests on.
