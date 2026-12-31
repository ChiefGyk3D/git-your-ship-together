"""Unit and integration tests for scripts/splitcheck.py (issue #181)."""

from __future__ import annotations

import importlib.util
import os
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "splitcheck.py"
DOCMOVE_SCRIPT = REPO / "scripts" / "docmove.py"

spec = importlib.util.spec_from_file_location("splitcheck", SCRIPT)
assert spec is not None and spec.loader is not None
splitcheck = importlib.util.module_from_spec(spec)
sys.modules["splitcheck"] = splitcheck
spec.loader.exec_module(splitcheck)


def _git(repo: Path, *args: str) -> subprocess.CompletedProcess[str]:
    res = subprocess.run(
        ["git", *args],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
        timeout=20,
    )
    assert res.returncode == 0, f"git {' '.join(args)} failed: {res.stderr}"
    return res


def _init_repo(tmp_path: Path, files: dict[str, str]) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "Initial commit")
    return repo


def _run_cli(*args: str, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT), *args],
        cwd=cwd,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


# ---------------------------------------------------------------------------
# Direct mode (--source/--out and --before/--after)
# ---------------------------------------------------------------------------


def test_clean_split_into_multiple_pages_passes(tmp_path: Path) -> None:
    src = tmp_path / "source.md"
    out1 = tmp_path / "part1.md"
    out2 = tmp_path / "part2.md"
    src.write_text("# Big Doc\n\nAlpha fact.\n\nBeta fact.\n\nGamma fact.\n", encoding="utf-8")
    out1.write_text("# Big Doc\n\n## New Heading Added\n\nGamma fact.\n\nAlpha fact.\n", encoding="utf-8")
    out2.write_text("# Part Two\n\nBeta fact.\n", encoding="utf-8")
    res = _run_cli("--source", str(src), "--out", str(out1), str(out2))
    assert res.returncode == 0, res.stdout + res.stderr
    assert "splitcheck: OK" in res.stdout


def test_before_after_aliases_and_multi_source_merge(tmp_path: Path) -> None:
    a = tmp_path / "a.md"
    b = tmp_path / "b.md"
    merged = tmp_path / "merged.md"
    a.write_text("Line A1.\nLine A2.\n", encoding="utf-8")
    b.write_text("Line B1.\nLine B2.\n", encoding="utf-8")
    merged.write_text(
        "<!-- docmove: source=a.md -->\nLine A1.\nLine A2.\n\n<!-- docmove: source=b.md -->\nLine B1.\nLine B2.\n",
        encoding="utf-8",
    )
    res = _run_cli("--before", str(a), str(b), "--after", str(merged))
    assert res.returncode == 0, res.stdout + res.stderr


def test_missing_line_fails_with_line_number(tmp_path: Path) -> None:
    src = tmp_path / "source.md"
    out = tmp_path / "out.md"
    src.write_text("# Title\n\nLine one.\nLost crucial fact.\nLine three.\n", encoding="utf-8")
    out.write_text("# Title\n\nLine one.\nLine three.\n", encoding="utf-8")
    res = _run_cli("--source", str(src), "--out", str(out))
    assert res.returncode == 1
    assert "MISSING" in res.stdout
    assert ":4" in res.stdout
    assert "Lost crucial fact." in res.stdout


def test_duplicated_line_across_split_pages_fails_unless_allowed(tmp_path: Path) -> None:
    src = tmp_path / "source.md"
    p1 = tmp_path / "p1.md"
    p2 = tmp_path / "p2.md"
    src.write_text("# Doc\n\nUnique fact.\nOther fact.\n", encoding="utf-8")
    p1.write_text("# Doc\n\nUnique fact.\n", encoding="utf-8")
    p2.write_text("Unique fact.\nOther fact.\n", encoding="utf-8")

    res = _run_cli("--source", str(src), "--out", str(p1), str(p2))
    assert res.returncode == 1
    assert "DUPLICATED" in res.stdout
    assert "Unique fact." in res.stdout

    res_allow = _run_cli("--source", str(src), "--out", str(p1), str(p2), "--allow-duplicates")
    assert res_allow.returncode == 0, res_allow.stdout + res_allow.stderr


def test_multiset_counts_for_repeated_source_lines(tmp_path: Path) -> None:
    src = tmp_path / "source.md"
    p1 = tmp_path / "p1.md"
    p2 = tmp_path / "p2.md"
    src.write_text("---\nFact A.\n---\nFact B.\n", encoding="utf-8")
    p1.write_text("---\nFact A.\n", encoding="utf-8")
    p2.write_text("---\nFact B.\n", encoding="utf-8")
    assert _run_cli("--source", str(src), "--out", str(p1), str(p2)).returncode == 0

    # Drop one of the two '---' lines -> MISSING
    p2.write_text("Fact B.\n", encoding="utf-8")
    res_miss = _run_cli("--source", str(src), "--out", str(p1), str(p2))
    assert res_miss.returncode == 1
    assert "MISSING" in res_miss.stdout

    # Add an extra third '---' line -> DUPLICATED
    p2.write_text("---\n---\nFact B.\n", encoding="utf-8")
    res_dup = _run_cli("--source", str(src), "--out", str(p1), str(p2))
    assert res_dup.returncode == 1
    assert "DUPLICATED" in res_dup.stdout


def test_link_only_edits_and_provenance_comments_pass(tmp_path: Path) -> None:
    src = tmp_path / "source.md"
    out = tmp_path / "out.md"
    src.write_text(
        "Read [Install](../docs/install.md#steps) and [[Old-Wiki|Guide]] and [[a]b.md]].\n\n"
        "[ref1]: ../docs/a.md\n"
        "[ref2]:\n"
        "  ../docs/b.md\n",
        encoding="utf-8",
    )
    out.write_text(
        "<!-- docmove: source=source.md -->\n"
        'Read [Install](Install-Guide.md#steps "Install") and [[New-Wiki|Guide]] and [[New-Bracket.md]].\n\n'
        "<!-- multi-line\n"
        "provenance note -->\n"
        "[ref1]: Page-A.md\n"
        "[ref2]:\n"
        "  Page-B.md\n",
        encoding="utf-8",
    )
    res = _run_cli("--source", str(src), "--out", str(out))
    assert res.returncode == 0, res.stdout + res.stderr


def test_code_block_link_or_comment_corruption_is_caught(tmp_path: Path) -> None:
    src = tmp_path / "source.md"
    out = tmp_path / "out.md"
    src.write_text(
        "```markdown\n"
        "<!-- keep comment -->\n"
        "[keep](docs/old.md)\n"
        "```\n\n"
        "    [keep-indented](docs/old.md)\n\n"
        "Inline `[keep-inline](docs/old.md)` text.\n",
        encoding="utf-8",
    )
    # Corrupting a link inside the fenced block MUST fail splitcheck!
    out.write_text(
        "```markdown\n"
        "<!-- keep comment -->\n"
        "[keep](wiki/New.md)\n"
        "```\n\n"
        "    [keep-indented](docs/old.md)\n\n"
        "Inline `[keep-inline](docs/old.md)` text.\n",
        encoding="utf-8",
    )
    res = _run_cli("--source", str(src), "--out", str(out))
    assert res.returncode == 1
    assert "[keep](docs/old.md)" in res.stdout

    # Corrupting the indented code block MUST fail splitcheck!
    out.write_text(
        "```markdown\n"
        "<!-- keep comment -->\n"
        "[keep](docs/old.md)\n"
        "```\n\n"
        "    [keep-indented](wiki/New.md)\n\n"
        "Inline `[keep-inline](docs/old.md)` text.\n",
        encoding="utf-8",
    )
    res2 = _run_cli("--source", str(src), "--out", str(out))
    assert res2.returncode == 1
    assert "[keep-indented](docs/old.md)" in res2.stdout

    # Corrupting inline code MUST fail splitcheck!
    out.write_text(
        "```markdown\n"
        "<!-- keep comment -->\n"
        "[keep](docs/old.md)\n"
        "```\n\n"
        "    [keep-indented](docs/old.md)\n\n"
        "Inline `[keep-inline](wiki/New.md)` text.\n",
        encoding="utf-8",
    )
    res3 = _run_cli("--source", str(src), "--out", str(out))
    assert res3.returncode == 1


# ---------------------------------------------------------------------------
# Registry-driven git-ref mode & docmove integration
# ---------------------------------------------------------------------------


def test_registry_git_ref_mode_verifies_docmove_and_split_into(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "docs/one.md": "# One\n\nFact 1.\n",
            "docs/two.md": "# Two\n\nFact 2.\n",
            "docs/big.md": "# Big\n\nSection A line.\nSection B line.\n",
        },
    )
    reg = tmp_path / "registry.csv"
    reg.write_text(
        "repo_path,section,page,action,order\n"
        "docs/one.md,,Merged,merge-into,1\n"
        "docs/two.md,,Merged,merge-into,2\n"
        "docs/big.md,1-2,Split-A,split-into,\n"
        "docs/big.md,3-4,Split-B,split-into,\n",
        encoding="utf-8",
    )
    dm = subprocess.run(
        [sys.executable, "-I", str(DOCMOVE_SCRIPT), "--repo", str(repo), "--map", str(reg)],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert dm.returncode == 0, dm.stderr

    # Writer writes split pages for docs/big.md
    (repo / "wiki/Split-A.md").write_text("# Big\n\nSection A line.\n", encoding="utf-8")
    (repo / "wiki/Split-B.md").write_text("Section B line.\n", encoding="utf-8")

    res = _run_cli("--repo", str(repo), "--map", str(reg), "--ref", "HEAD")
    assert res.returncode == 0, res.stdout + res.stderr

    # Drop a line from Split-B -> exit 1!
    (repo / "wiki/Split-B.md").write_text("# Empty\n", encoding="utf-8")
    res_fail = _run_cli("--repo", str(repo), "--map", str(reg), "--ref", "HEAD")
    assert res_fail.returncode == 1
    assert "Section B line." in res_fail.stdout


def test_registry_mode_rejects_bad_git_ref_and_git_symlink_blob(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"docs/real.md": "# Real\n"})
    (repo / "docs/sym.md").symlink_to("real.md")
    _git(repo, "add", "docs/sym.md")
    _git(repo, "commit", "-m", "Track symlink")
    reg = tmp_path / "registry.csv"
    reg.write_text("repo_path,page,action,order\ndocs/sym.md,Sym,move,\n", encoding="utf-8")
    (repo / "wiki").mkdir()
    (repo / "wiki/Sym.md").write_text("# Real\n", encoding="utf-8")

    # Bad ref (flag injection)
    res_ref = _run_cli("--repo", str(repo), "--map", str(reg), "--ref", "--exec=id")
    assert res_ref.returncode == 2

    # Symlink blob in git tree (mode 120000) refused
    res_sym = _run_cli("--repo", str(repo), "--map", str(reg), "--ref", "HEAD")
    assert res_sym.returncode == 2
    assert "not a regular file blob" in res_sym.stderr


# ---------------------------------------------------------------------------
# Security, confinement, error handling, and ReDoS timing
# ---------------------------------------------------------------------------


def test_confined_repo_mode_rejects_traversal_symlinks_and_flags(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"a.md": "hello\n", "b.md": "hello\n"})
    outside = tmp_path / "outside.md"
    outside.write_text("hello\n", encoding="utf-8")
    (repo / "sym.md").symlink_to(outside)

    # Valid confined call passes
    assert _run_cli("--repo", str(repo), "--source", "a.md", "--out", "b.md").returncode == 0
    # Traversal refused
    assert _run_cli("--repo", str(repo), "--source", "../outside.md", "--out", "b.md").returncode == 2
    # Absolute path in confined mode refused
    assert _run_cli("--repo", str(repo), "--source", str(outside), "--out", "b.md").returncode == 2
    # Symlink inside repo refused
    assert _run_cli("--repo", str(repo), "--source", "sym.md", "--out", "b.md").returncode == 2
    # .git access refused
    assert _run_cli("--repo", str(repo), "--source", ".git/HEAD", "--out", "b.md").returncode == 2


def test_rejects_fifo_and_binary_and_oversize_files(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    good = tmp_path / "good.md"
    good.write_text("hello\n", encoding="utf-8")
    fifo = tmp_path / "pipe.md"
    os.mkfifo(fifo)
    res_fifo = _run_cli("--source", str(fifo), "--out", str(good))
    assert res_fifo.returncode == 2

    binary = tmp_path / "bin.md"
    binary.write_bytes(b"abc\x00def")
    res_bin = _run_cli("--source", str(binary), "--out", str(good))
    assert res_bin.returncode == 2

    big = tmp_path / "big.md"
    big.write_text("a" * 2048 + "\n", encoding="utf-8")
    monkeypatch.setattr(splitcheck, "MAX_FILE_BYTES", 512)
    with pytest.raises(splitcheck.SplitCheckError, match="exceeds size limit"):
        splitcheck.read_standalone_file(str(big), max_bytes=splitcheck.MAX_FILE_BYTES, label="source")


def test_cli_mode_validation_and_control_char_sanitization(tmp_path: Path) -> None:
    src = tmp_path / "src.md"
    out = tmp_path / "out.md"
    src.write_text("safe line\nbad\x1b[31mred\u202eline\n", encoding="utf-8")
    out.write_text("safe line\n", encoding="utf-8")
    res = _run_cli("--source", str(src), "--out", str(out))
    assert res.returncode == 1
    assert "\x1b" not in res.stdout
    assert "\u202e" not in res.stdout

    # Missing arguments / mixed modes -> exit 2
    assert _run_cli().returncode == 2
    assert _run_cli("--source", str(src)).returncode == 2
    assert _run_cli("--source", str(src), "--out", str(out), "--map", str(src)).returncode == 2


@pytest.mark.parametrize(
    ("name", "hostile"),
    [
        ("unclosed-parens", "]((" * 70_000),
        ("trailing-paren", "]((" * 70_000 + ")"),
        ("unclosed-wikilinks", "[[a" * 70_000),
        ("trailing-wikilink-close", "[[a" * 70_000 + "]]"),
        ("unmatched-backticks", "` " * 100_000),
        ("unclosed-comments", "<!-- " * 40_000),
    ],
    ids=lambda val: val if isinstance(val, str) and len(val) < 30 else "",
)
def test_redos_linear_time_on_200kb_hostile_markdown(name: str, hostile: str) -> None:
    start = time.monotonic()
    res = splitcheck.compare_documents([("src.md", hostile)], [("out.md", hostile)])
    elapsed = time.monotonic() - start
    assert elapsed < 1.0, f"splitcheck ({name}) took {elapsed:.3f}s on hostile input"
    assert res.ok


def test_ref_label_followed_by_heading_does_not_mask_changed_content(tmp_path: Path) -> None:
    src = tmp_path / "src.md"
    out = tmp_path / "out.md"
    src.write_text("[ref]:\n# Critical requirement\n", encoding="utf-8")
    out.write_text("[ref]:\n# Replaced\n", encoding="utf-8")
    res = _run_cli("--source", str(src), "--out", str(out))
    assert res.returncode == 1
    assert "MISSING" in res.stdout
    assert "# Critical requirement" in res.stdout


def test_ref_dest_unbalanced_parens_does_not_mask_changed_content(tmp_path: Path) -> None:
    src = tmp_path / "src.md"
    out = tmp_path / "out.md"
    src.write_text("[ref]:\nfoo)\n", encoding="utf-8")
    out.write_text("[ref]:\nbar)\n", encoding="utf-8")
    res = _run_cli("--source", str(src), "--out", str(out))
    assert res.returncode == 1
    assert "MISSING" in res.stdout
    assert "foo)" in res.stdout

    # Balanced parentheses in a bare destination remain valid link destinations.
    src.write_text("[ref]:\ndocs/note(1).md\n", encoding="utf-8")
    out.write_text("[ref]:\nwiki/Note(1).md\n", encoding="utf-8")
    res_ok = _run_cli("--source", str(src), "--out", str(out))
    assert res_ok.returncode == 0, res_ok.stdout + res_ok.stderr

    # Escaped ASCII control character in bare or angle-bracket destination is rejected.
    src.write_text("[ref]:\nfoo\\\x01\n", encoding="utf-8")
    out.write_text("[ref]:\nbar\\\x01\n", encoding="utf-8")
    res_ctrl = _run_cli("--source", str(src), "--out", str(out))
    assert res_ctrl.returncode == 1
    assert "MISSING" in res_ctrl.stdout


def test_prose_wrapped_in_code_fence_or_code_unwrapped_fails(tmp_path: Path) -> None:
    src = tmp_path / "src.md"
    out = tmp_path / "out.md"

    # Prose line accidentally wrapped inside a fenced code block must fail!
    src.write_text("important\n", encoding="utf-8")
    out.write_text("```\nimportant\n```\n", encoding="utf-8")
    res_fenced = _run_cli("--source", str(src), "--out", str(out))
    assert res_fenced.returncode == 1
    assert "MISSING" in res_fenced.stdout
    assert "important" in res_fenced.stdout

    # Prose line accidentally indented into a code block must fail!
    out.write_text("    important\n", encoding="utf-8")
    res_indented = _run_cli("--source", str(src), "--out", str(out))
    assert res_indented.returncode == 1
    assert "MISSING" in res_indented.stdout

    # Code block line accidentally unwrapped into prose must fail!
    src.write_text("```\nimportant\n```\n", encoding="utf-8")
    out.write_text("important\n", encoding="utf-8")
    res_unwrapped = _run_cli("--source", str(src), "--out", str(out))
    assert res_unwrapped.returncode == 1
    assert "MISSING" in res_unwrapped.stdout


@pytest.mark.parametrize(
    ("csv_body", "err_match"),
    [
        (
            "repo_path,page,action,order\ndocs/a.md,Same,move,\ndocs/b.md,Same,move,\n",
            "multiple sources cannot 'move'",
        ),
        (
            "repo_path,page,action,order\ndocs/a.md,Same,move,\ndocs/b.md,Same,merge-into,1\n",
            "incompatible actions",
        ),
        (
            "repo_path,page,action,order\ndocs/a.md,Same,merge-into,\ndocs/b.md,Same,merge-into,2\n",
            "explicit positive integer 'order'",
        ),
        (
            "repo_path,page,action,order\ndocs/a.md,Same,merge-into,1\ndocs/b.md,Same,merge-into,1\n",
            "duplicate order",
        ),
        (
            "repo_path,page,action,order\ndocs/a.md,One,move,\ndocs/a.md,Two,move,\n",
            "ambiguous multiple non-split rows",
        ),
        (
            "repo_path,page,action,order\ndocs/a.md,Same,move,\ndocs/b.md,Same,split-into,\n",
            "collides",
        ),
    ],
)
def test_registry_mode_enforces_docmove_action_and_order_validation(
    tmp_path: Path, csv_body: str, err_match: str
) -> None:
    repo = _init_repo(tmp_path, {"docs/a.md": "# A\n", "docs/b.md": "# B\n"})
    (repo / "wiki").mkdir()
    (repo / "wiki/Same.md").write_text("# A\n# B\n", encoding="utf-8")
    reg = tmp_path / "registry.csv"
    reg.write_text(csv_body, encoding="utf-8")
    res = _run_cli("--repo", str(repo), "--map", str(reg), "--ref", "HEAD")
    assert res.returncode == 2
    assert err_match in res.stderr.lower()
