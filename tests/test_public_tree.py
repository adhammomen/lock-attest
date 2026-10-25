"""What ships describes the engineering, not how the repository was worked on.

No shipped file names unpublished working files or build-process terms, and none carries a
host path or a commit trailer. The terms are held only as sha256 digests of their lowercased
token runs, and file names are checked as well as contents, so this file is scanned like every
other and spells none of them itself.
"""

from __future__ import annotations

import functools
import hashlib
import importlib.util
import re
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent

# Files tracked beside the source that the published tree does not contain, by the digest of
# their lowercased path.
NOT_SHIPPED = frozenset(
    {
        "12680dc716b00eb0b8bfebcc6c0395eb6b06194c1566489d626dcd0b9a229a0c",
        "22c2a3755137d3855db905740872b5b57673166f657825f7b3b97046867d51e0",
        "cbb5787865ca58a358b7bd4bcc729b95e18610df36adf4516ddf0a6b4657e474",
    }
)

# Digests of banned token runs. A line is lowercased and cut at every punctuation mark other
# than a hyphen, a full stop or a slash; each piece is tokenised into words, digit runs (each
# normalised to `#`), hyphens, full stops and slashes; every run of one to four consecutive
# tokens within a piece, joined by single spaces, is hashed and looked up here.
BANNED = frozenset(
    {
        "013d426819a5cd93d518009f3053258614768e890d62662beab80f5602879d38",
        "09cf980b5ff304ac11b7f6d2c5c263da2a867425798ef5cc5d2ebcf55c4fcd23",
        "0eac387649ed731c6fa3b9f92bee8919a01f0845013f7edd5c8f8ffb717bada5",
        "2a09eb92d4d3611d8a96496be7b9bc728ffeb545590ee8b9b28c65ee6ad2ea2c",
        "2aa3828b81f6c29cb323f44cdc3eb50989a9a7614aa3016c78d815bd11898c4e",
        "30f70ea187c4d53001caf1fd2431b9cbf6852daf454b46c89eee9884569afe7c",
        "59458508a0827cff5f80ed091ebd8808fbe67c97357b58ca00a278e7359dec20",
        "6a83f9222c780a1d2078c3827941447c6e31cf12d68dfdb62c1b847d496d885a",
        "6caf478de5dc7edd3f52963a47802c95a71fa387bab113d517b7f6c42ce9937d",
        "8f383ccddc6f17eb57a96c711523e4a8072d8e791b4a773ea0153e0d993d03e1",
        "a3753ffa4d5baad8e09b1baff517753d47e37dd5eb3f177ee01392dddc0fc36f",
        "aa82c33012cb406130158c841ae4f553ab23f6209852fe2aa7464e0b29970c9e",
        "ab573e8139691e9cd11b24bc78f1d689c3d703129d0f21f278291dfae3b00f22",
        "afbe2109460dfab3b3b77429a75f76e44ae2204c1147e005339157ddc8a7774d",
        "c57cf8bfbe57ffba55e050a2bceec7a46c64d0fc0f4e24d93eea42fd80d92ddf",
        "f3c0bfb9c2c8ee1156b86774d244893368ce97638d19374eee22487f37825cc4",
        "f771c95127690d40a773992a4fe69ac08b40f4d60a48bd80d6934e0c6eccbcef",
    }
)
TOKEN = re.compile(r"[a-z]+|\d+|[-./]")
BREAK = re.compile(r"[^\w\s./-]")
LONGEST = 4


@functools.cache
def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def banned_in(line: str, banned: frozenset[str] = BANNED) -> bool:
    for piece in BREAK.split(line.lower()):
        tokens = ["#" if t.isdigit() else t for t in TOKEN.findall(piece)]
        for n in range(1, LONGEST + 1):
            for i in range(len(tokens) - n + 1):
                if digest(" ".join(tokens[i : i + n])) in banned:
                    return True
    return False


def tracked_files() -> list[str]:
    try:
        out = subprocess.run(
            ["git", "ls-files", "-z"], cwd=ROOT, check=True, capture_output=True
        ).stdout
        return [p for p in out.decode("utf-8", "surrogateescape").split("\0") if p]
    except (OSError, subprocess.CalledProcessError):  # pragma: no cover - no git, no index
        rel = []
        for path in ROOT.rglob("*"):
            parts = path.relative_to(ROOT).parts
            hidden = any(p.startswith(".") and p not in {".github", ".gitignore"} for p in parts)
            generated = any(p in {"__pycache__", "build", "dist"} for p in parts)
            if path.is_file() and not hidden and not generated:
                rel.append(path.relative_to(ROOT).as_posix())
        return rel


def published_files() -> list[Path]:
    return sorted(
        ROOT / rel
        for rel in tracked_files()
        if digest(rel.lower()) not in NOT_SHIPPED and (ROOT / rel).is_file()
    )


def test_the_scan_covers_the_published_tree_and_itself() -> None:
    files = published_files()
    assert ROOT / "README.md" in files and ROOT / ".gitignore" in files
    assert ROOT / ".github" / "workflows" / "ci.yml" in files
    assert Path(__file__).resolve() in files, "this guard must scan itself"
    assert len(NOT_SHIPPED) == 3


def test_the_tokeniser_sees_terms_across_case_hyphens_and_numbers() -> None:
    # Built from neutral words, so the check of the mechanism names nothing it guards.
    banned = frozenset({digest("alpha - beta"), digest("gamma #"), digest("/ delta /")})
    assert banned_in("see ALPHA-beta.txt", banned)
    assert banned_in("in Gamma 12 we", banned)
    assert banned_in("under /delta/x", banned)
    assert not banned_in("alpha beta", banned)
    assert not banned_in("gamma-12", banned)
    assert not banned_in("per gamma — 12 of them", banned)


def test_published_files_hold_no_working_note_vocabulary() -> None:
    hits = []
    for path in published_files():
        rel = path.relative_to(ROOT).as_posix()
        if banned_in(rel):
            hits.append(f"{rel}: in the file name")
        text = path.read_bytes().decode("utf-8", errors="replace")
        for n, line in enumerate(text.splitlines(), 1):
            if banned_in(line):
                # The line number only: echoing the line would print the term being guarded.
                hits.append(f"{rel}:{n}")
    assert not hits, "a banned term in a published file, at:\n" + "\n".join(hits)


def test_ci_actions_are_pinned_by_commit() -> None:
    workflows = sorted((ROOT / ".github" / "workflows").glob("*.yml"))
    assert workflows
    for workflow in workflows:
        uses = re.findall(r"^\s*-?\s*uses:\s*(\S+)", workflow.read_text(), re.MULTILINE)
        assert uses
        for ref in uses:
            assert re.fullmatch(r"[\w.-]+/[\w.-]+@[0-9a-f]{40}", ref), f"{workflow.name}: {ref}"


def test_readme_mutant_count_is_the_script_count() -> None:
    spec = importlib.util.spec_from_file_location("mutants", ROOT / "scripts" / "mutants.py")
    assert spec and spec.loader
    mutants = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mutants)
    readme = (ROOT / "README.md").read_text(encoding="utf-8")
    claimed = re.findall(r"switches (\d+) safeguards", readme)
    assert claimed == [str(len(mutants.MUTANTS))]
