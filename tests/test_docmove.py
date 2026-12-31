"""Unit and integration tests for scripts/docmove.py (issue #181)."""

from __future__ import annotations

import importlib.util
import os
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "docmove.py"

spec = importlib.util.spec_from_file_location("docmove", SCRIPT)
assert spec is not None and spec.loader is not None
docmove = importlib.util.module_from_spec(spec)
sys.modules["docmove"] = docmove
spec.loader.exec_module(docmove)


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


def _init_repo(tmp_path: Path, files: dict[str, str | bytes], *, executables: set[str] | None = None) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True)
    _git(repo, "init", "-b", "main")
    _git(repo, "config", "user.name", "Test User")
    _git(repo, "config", "user.email", "test@example.com")
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
        if executables and rel in executables:
            path.chmod(0o755)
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
# Core moves, merges, archives, stubs, report, dry-run, strict
# ---------------------------------------------------------------------------


def test_single_move_page_column_preserves_git_mv(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "docs/guide.md": "# Guide\n\nSee [README](../README.md).\n",
            "README.md": "# Repo\n\nRead the [guide](docs/guide.md).\n",
        },
    )
    reg = tmp_path / "registry.csv"
    reg.write_text(
        "repo_path,section,page,action,order\ndocs/guide.md,,Install-Guide,move,\nREADME.md,,,keep,\n",
        encoding="utf-8",
    )
    res = _run_cli("--repo", str(repo), "--map", str(reg), "--subfolder", "wiki")
    assert res.returncode == 0, res.stderr
    assert not (repo / "docs/guide.md").exists()
    assert (repo / "wiki/Install-Guide.md").is_file()
    assert "[README](../README.md)" in (repo / "wiki/Install-Guide.md").read_text(encoding="utf-8")
    assert "[guide](wiki/Install-Guide.md)" in (repo / "README.md").read_text(encoding="utf-8")
    status = _git(repo, "status", "--porcelain").stdout
    assert "R  docs/guide.md -> wiki/Install-Guide.md" in status


def test_move_new_path_column_and_empty_subfolder(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"old/a.md": "# A\n\nHello.\n", "old/b.md": "# B\n\nSee [A](a.md).\n"})
    reg = tmp_path / "map.csv"
    reg.write_text(
        "repo_path,new_path,action,order\nold/a.md,guides/alpha.md,move,\nold/b.md,beta.md,move,\n",
        encoding="utf-8",
    )
    res = _run_cli("--repo", str(repo), "--map", str(reg), "--subfolder", "")
    assert res.returncode == 0, res.stderr
    assert (repo / "guides/alpha.md").is_file()
    assert "[A](guides/alpha.md)" in (repo / "beta.md").read_text(encoding="utf-8")


def test_merge_into_deterministic_order_and_per_source_relative_links(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "docs/sub/part2.md": "## Part Two\n\nSee [script](../../scripts/run.sh).\n",
            "docs/part1.md": "# Part One\n\nSee [part two](sub/part2.md) and [part three](../extra/part3.md).\n",
            "extra/part3.md": "## Part Three\n\nSee [part one](../docs/part1.md#top).\n",
            "scripts/run.sh": "#!/bin/sh\necho ok\n",
        },
    )
    reg = tmp_path / "registry.csv"
    # Intentionally out of order in CSV: 2, 3, 1 -> must merge as 1, 2, 3.
    reg.write_text(
        "repo_path,page,action,order\n"
        "docs/sub/part2.md,Combined-Page,merge-into,2\n"
        "extra/part3.md,Combined-Page,merge-into,3\n"
        "docs/part1.md,Combined-Page,merge-into,1\n",
        encoding="utf-8",
    )
    res = _run_cli("--repo", str(repo), "--map", str(reg))
    assert res.returncode == 0, res.stderr
    merged = (repo / "wiki/Combined-Page.md").read_text(encoding="utf-8")
    p1 = merged.index("# Part One")
    p2 = merged.index("## Part Two")
    p3 = merged.index("## Part Three")
    assert p1 < p2 < p3
    assert "<!-- docmove: source=docs/part1.md -->" in merged
    assert "<!-- docmove: source=docs/sub/part2.md -->" in merged
    assert "<!-- docmove: source=extra/part3.md -->" in merged
    # Relative link from docs/sub/part2.md to scripts/run.sh adjusted to wiki/ -> ../scripts/run.sh
    assert "[script](../scripts/run.sh)" in merged
    assert "[part two](Combined-Page.md)" in merged
    assert "[part one](Combined-Page.md#top)" in merged
    assert not (repo / "docs/part1.md").exists()
    assert not (repo / "docs/sub/part2.md").exists()
    assert not (repo / "extra/part3.md").exists()


def test_archive_into_multi_source_and_merge_into_self(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "wiki/Archive-Old.md": "# Existing Archive\n",
            "docs/legacy1.md": "Legacy note one.\n",
            "docs/legacy2.md": "Legacy note two.\n",
        },
    )
    reg = tmp_path / "registry.csv"
    reg.write_text(
        "repo_path,page,action,order\n"
        "wiki/Archive-Old.md,Archive-Old,archive-into,1\n"
        "docs/legacy1.md,Archive-Old,archive-into,2\n"
        "docs/legacy2.md,Archive-Old,archive-into,3\n",
        encoding="utf-8",
    )
    res = _run_cli("--repo", str(repo), "--map", str(reg))
    assert res.returncode == 0, res.stderr
    text = (repo / "wiki/Archive-Old.md").read_text(encoding="utf-8")
    assert text.index("# Existing Archive") < text.index("Legacy note one.") < text.index("Legacy note two.")


def test_merge_into_existing_secondary_source_preserves_order(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "docs/intro.md": "# Intro First\n",
            "wiki/Target.md": "## Existing Second\n",
        },
    )
    reg = tmp_path / "registry.csv"
    reg.write_text(
        "repo_path,page,action,order\ndocs/intro.md,Target,merge-into,1\nwiki/Target.md,Target,merge-into,2\n",
        encoding="utf-8",
    )
    res = _run_cli("--repo", str(repo), "--map", str(reg))
    assert res.returncode == 0, res.stderr
    text = (repo / "wiki/Target.md").read_text(encoding="utf-8")
    assert text.index("# Intro First") < text.index("## Existing Second")
    assert not (repo / "docs/intro.md").exists()


def test_chained_moves_succeed_via_toposort(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"docs/a.md": "# A\n", "docs/b.md": "# B\n"})
    reg = tmp_path / "registry.csv"
    reg.write_text(
        "repo_path,new_path,action,order\ndocs/a.md,docs/b.md,move,\ndocs/b.md,wiki/B.md,move,\n",
        encoding="utf-8",
    )
    res = _run_cli("--repo", str(repo), "--map", str(reg))
    assert res.returncode == 0, res.stderr
    assert (repo / "docs/b.md").read_text(encoding="utf-8") == "# A\n"
    assert (repo / "wiki/B.md").read_text(encoding="utf-8") == "# B\n"


def test_cyclic_moves_fail_closed_without_mutating(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"docs/a.md": "# A\n", "docs/b.md": "# B\n"})
    reg = tmp_path / "registry.csv"
    reg.write_text(
        "repo_path,new_path,action,order\ndocs/a.md,docs/b.md,move,\ndocs/b.md,docs/a.md,move,\n",
        encoding="utf-8",
    )
    res = _run_cli("--repo", str(repo), "--map", str(reg))
    assert res.returncode == 2
    assert "cyclic" in res.stderr.lower()
    assert (repo / "docs/a.md").read_text(encoding="utf-8") == "# A\n"
    assert (repo / "docs/b.md").read_text(encoding="utf-8") == "# B\n"


def test_dry_run_makes_no_changes(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "docs/a.md": "# A\n\nBody.\n",
            "README.md": "Link [A](docs/a.md).\n",
        },
    )
    reg = tmp_path / "registry.csv"
    reg.write_text(
        "repo_path,page,action,order\ndocs/a.md,Page-A,move,\n",
        encoding="utf-8",
    )
    res = _run_cli("--repo", str(repo), "--map", str(reg), "--dry-run", "--report", "where-did-it-go.md")
    assert res.returncode == 0, res.stderr
    assert "dry-run" in res.stdout
    assert (repo / "docs/a.md").exists()
    assert not (repo / "wiki/Page-A.md").exists()
    assert not (repo / "where-did-it-go.md").exists()
    assert _git(repo, "status", "--porcelain").stdout == ""


def test_deterministic_report_and_stubs(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "docs/old.md": "# Old\n\nContent.\n",
            "docs/big.md": "# Big\n\nPart 1.\n",
            "README.md": "# Root\n",
        },
    )
    reg = tmp_path / "registry.csv"
    reg.write_text(
        "repo_path,section,page,action,order,notes\n"
        "docs/old.md,,New-Page,move,,moved\n"
        "docs/old.md,,New-Page,stub,,redirect\n"
        "docs/big.md,1-10,Split-One,split-into,,writer\n"
        "docs/big.md,11-20,Split-Two,split-into,,writer\n"
        "README.md,,,keep,,root\n",
        encoding="utf-8",
    )
    res = _run_cli("--repo", str(repo), "--map", str(reg), "--report", "where-did-it-go.md", "--strict")
    assert res.returncode == 0, res.stderr
    report = (repo / "where-did-it-go.md").read_text(encoding="utf-8")
    assert "Source files accounted for: 3" in report
    assert "| `docs/old.md` | `wiki/New-Page.md` | `move` | - |" in report
    assert "| `docs/big.md` | `wiki/Split-One.md` | `split-into` | - |" in report
    # Stub created at vacated old path
    stub_text = (repo / "docs/old.md").read_text(encoding="utf-8")
    assert stub_text == "Moved to [New-Page](../wiki/New-Page.md).\n"
    # split-into source was NOT moved mechanically
    assert (repo / "docs/big.md").is_file()


def test_strict_rejects_unmapped_markdown_and_broken_links(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "docs/a.md": "# A\n\nSee [missing](nowhere.md).\n",
            "docs/unmapped.md": "# Unmapped\n",
        },
    )
    reg = tmp_path / "registry.csv"
    reg.write_text("repo_path,page,action,order\ndocs/a.md,Page-A,move,\n", encoding="utf-8")
    res = _run_cli("--repo", str(repo), "--map", str(reg), "--strict")
    assert res.returncode == 2
    assert "missing from registry" in res.stderr

    # Now map unmapped.md, so --strict fails on the broken relative link instead.
    reg.write_text(
        "repo_path,page,action,order\ndocs/a.md,Page-A,move,\ndocs/unmapped.md,Page-U,move,\n",
        encoding="utf-8",
    )
    res2 = _run_cli("--repo", str(repo), "--map", str(reg), "--strict")
    assert res2.returncode == 2
    assert "broken relative link" in res2.stderr
    assert (repo / "docs/a.md").exists()  # failed closed before touching disk


# ---------------------------------------------------------------------------
# Markdown link rewriting & code preservation
# ---------------------------------------------------------------------------


def test_inline_links_fragments_titles_images_nested_and_angle_brackets() -> None:
    move_map = {
        "docs/target.md": "wiki/Target-Page.md",
        "docs/with space.md": "wiki/With-Space.md",
        "docs/note(1).md": "wiki/Note-One.md",
        "docs/src.md": "wiki/Source-Page.md",
    }
    post = frozenset(set(move_map.values()) | {"assets/logo.png"})
    md = (
        'See [Target](target.md#sec-1 "Title") and ![Logo](../assets/logo.png).\n'
        "Nested: [![Icon](../assets/logo.png)](target.md?v=1#top)\n"
        "Angle: [Spaced](<with space.md> 'Quoted')\n"
        "Parens: [Paren](note(1).md)\n"
        "Self: [Here](src.md#here) and [Anchor](#local) and [Web](https://example.com/target.md)\n"
        "Mail: [Email](mailto:user@example.com) and Abs: [Abs](/target.md)\n"
    )
    rewritten, broken = docmove.rewrite_markdown(
        md,
        old_rel_path="docs/src.md",
        new_rel_path="wiki/Source-Page.md",
        move_map=move_map,
        post_move_files=post,
        subfolder="wiki",
        strict=True,
    )
    assert broken == []
    assert '[Target](Target-Page.md#sec-1 "Title")' in rewritten
    assert "![Logo](../assets/logo.png)" in rewritten
    assert "[![Icon](../assets/logo.png)](Target-Page.md?v=1#top)" in rewritten
    assert "[Spaced](<With-Space.md> 'Quoted')" in rewritten
    assert "[Paren](Note-One.md)" in rewritten
    assert "[Here](Source-Page.md#here)" in rewritten
    assert "[Anchor](#local)" in rewritten
    assert "[Web](https://example.com/target.md)" in rewritten
    assert "[Email](mailto:user@example.com)" in rewritten
    assert "[Abs](/target.md)" in rewritten


def test_reference_links_single_line_and_two_line_definitions() -> None:
    move_map = {
        "docs/a.md": "wiki/Page-A.md",
        "docs/b.md": "wiki/Page-B.md",
        "docs/c.md": "wiki/Page-C.md",
        "docs/d.md": "wiki/Page-D.md",
    }
    post = frozenset(move_map.values())
    md = (
        "Read [Guide A]\n"
        "[ref-a] and [Guide B][ref-b].\n\n"
        '[ref-a]: docs/a.md#intro "Intro"\n'
        "[ref-b]:\n"
        "  docs/b.md#step-2\n"
        "[ref-c]:\n"
        "  <docs/c.md>\n"
        '  "Title C"\n'
        "[multi\n"
        "line]: docs/d.md\n"
    )
    rewritten, broken = docmove.rewrite_markdown(
        md,
        old_rel_path="README.md",
        new_rel_path="README.md",
        move_map=move_map,
        post_move_files=post,
        subfolder="wiki",
        strict=True,
    )
    assert broken == []
    assert '[ref-a]: wiki/Page-A.md#intro "Intro"' in rewritten
    assert "[ref-b]:\n  wiki/Page-B.md#step-2" in rewritten
    assert '[ref-c]:\n  <wiki/Page-C.md>\n  "Title C"' in rewritten
    assert "[multi\nline]: wiki/Page-D.md" in rewritten
    assert "Read [Guide A]\n[ref-a]" in rewritten


def test_wiki_style_name_links_extensionless_and_double_bracket() -> None:
    move_map = {
        "wiki/Old-Name.md": "wiki/New-Name.md",
        "wiki/a]b.md": "wiki/New-Bracket.md",
        "wiki/Home.md": "wiki/Home.md",
    }
    post = frozenset(move_map.values())
    md = (
        "See [Old](Old-Name) and [Sec](Old-Name#details).\n"
        "Wiki: [[Old-Name]], [[Old-Name#top]], [[Old-Name|Friendly]], [[Old-Name#top|Friendly]], [[a]b.md]].\n"
        "Code: `[[Old-Name]]` and `[Old](Old-Name)`.\n"
    )
    rewritten, broken = docmove.rewrite_markdown(
        md,
        old_rel_path="wiki/Home.md",
        new_rel_path="wiki/Home.md",
        move_map=move_map,
        post_move_files=post,
        subfolder="wiki",
        strict=True,
    )
    assert broken == []
    assert "See [Old](New-Name) and [Sec](New-Name#details)." in rewritten
    assert (
        "Wiki: [[New-Name]], [[New-Name#top]], [[New-Name|Friendly]], [[New-Name#top|Friendly]], [[New-Bracket.md]]."
        in rewritten
    )
    assert "Code: `[[Old-Name]]` and `[Old](Old-Name)`." in rewritten


def test_fenced_code_blocks_backtick_tilde_nested_and_blockquote_untouched() -> None:
    move_map = {"docs/old.md": "wiki/New.md"}
    post = frozenset(move_map.values())
    md = (
        "Before [real](docs/old.md).\n\n"
        "```markdown\n"
        "[inside-backtick](docs/old.md)\n"
        "[ref]: docs/old.md\n"
        "```\n\n"
        "~~~markdown\n"
        "[inside-tilde](docs/old.md)\n"
        "```\n"
        "[still-in-tilde](docs/old.md)\n"
        "~~~\n\n"
        "````markdown\n"
        "```\n"
        "[inside-four-backtick](docs/old.md)\n"
        "```\n"
        "````\n\n"
        "> ```\n"
        "> [in-quote-fence](docs/old.md)\n"
        "> ```\n\n"
        "After [real2](docs/old.md).\n"
    )
    rewritten, _ = docmove.rewrite_markdown(
        md,
        old_rel_path="README.md",
        new_rel_path="README.md",
        move_map=move_map,
        post_move_files=post,
        subfolder="wiki",
    )
    assert "Before [real](wiki/New.md)." in rewritten
    assert "After [real2](wiki/New.md)." in rewritten
    assert "[inside-backtick](docs/old.md)" in rewritten
    assert "[ref]: docs/old.md" in rewritten
    assert "[inside-tilde](docs/old.md)" in rewritten
    assert "[still-in-tilde](docs/old.md)" in rewritten
    assert "[inside-four-backtick](docs/old.md)" in rewritten
    assert "> [in-quote-fence](docs/old.md)" in rewritten


def test_inline_code_spans_multi_backtick_and_unmatched_backtick() -> None:
    move_map = {"docs/old.md": "wiki/New.md"}
    post = frozenset(move_map.values())
    md = (
        "Single: `[no](docs/old.md)` and [yes](docs/old.md).\n"
        "Double: ``[no2](docs/old.md) with ` single`` and [yes2](docs/old.md).\n"
        "Label code: [see `docs/old.md`](docs/old.md).\n"
        "Unmatched ` backtick then [yes3](docs/old.md).\n"
    )
    rewritten, _ = docmove.rewrite_markdown(
        md,
        old_rel_path="README.md",
        new_rel_path="README.md",
        move_map=move_map,
        post_move_files=post,
        subfolder="wiki",
    )
    assert "Single: `[no](docs/old.md)` and [yes](wiki/New.md)." in rewritten
    assert "Double: ``[no2](docs/old.md) with ` single`` and [yes2](wiki/New.md)." in rewritten
    assert "Label code: [see `docs/old.md`](wiki/New.md)." in rewritten
    assert "Unmatched ` backtick then [yes3](wiki/New.md)." in rewritten


def test_indented_code_blocks_untouched_but_lists_and_continuations_rewritten() -> None:
    move_map = {"docs/old.md": "wiki/New.md"}
    post = frozenset(move_map.values())
    md = (
        "    [top-indented](docs/old.md)\n\n"
        "Intro paragraph\n"
        "    [para-continuation](docs/old.md)\n\n"
        "    [four-space-code](docs/old.md)\n"
        "    [ref-indented]: docs/old.md\n\n"
        "    [still-indented-after-blank](docs/old.md)\n\n"
        "\t[tab-indented](docs/old.md)\n\n"
        "- list item\n"
        "    - [nested-list](docs/old.md)\n"
        "        [indented-code-in-list](docs/old.md)\n"
    )
    rewritten, _ = docmove.rewrite_markdown(
        md,
        old_rel_path="README.md",
        new_rel_path="README.md",
        move_map=move_map,
        post_move_files=post,
        subfolder="wiki",
    )
    assert "    [top-indented](docs/old.md)" in rewritten
    assert "    [para-continuation](wiki/New.md)" in rewritten
    assert "    [four-space-code](docs/old.md)" in rewritten
    assert "    [ref-indented]: docs/old.md" in rewritten
    assert "    [still-indented-after-blank](docs/old.md)" in rewritten
    assert "\t[tab-indented](docs/old.md)" in rewritten
    assert "    - [nested-list](wiki/New.md)" in rewritten
    # 8 spaces inside a 4-space list continuation (list_indent=2 -> 2+4=6 <= 8): code!
    # Note: nested list marker "    - " has list_indent=6, so 8 < 10; test 10 spaces separately below.


def test_indented_code_inside_list_item_untouched() -> None:
    move_map = {"docs/old.md": "wiki/New.md"}
    post = frozenset(move_map.values())
    md = "- item\n\n      [code-in-list](docs/old.md)\n"
    rewritten, _ = docmove.rewrite_markdown(
        md,
        old_rel_path="README.md",
        new_rel_path="README.md",
        move_map=move_map,
        post_move_files=post,
        subfolder="wiki",
    )
    assert "      [code-in-list](docs/old.md)" in rewritten


# ---------------------------------------------------------------------------
# Literal path rewriting in non-Markdown files
# ---------------------------------------------------------------------------


def test_literal_path_rewrite_preserves_exec_mode_and_skips_gitleaksignore_and_binaries(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "docs/setup.md": "# Setup\n",
            "scripts/install.sh": (
                "#!/bin/sh\n"
                'echo "See docs/setup.md and ./docs/setup.md#top"\n'
                'echo "Ignore my_docs/setup.md and docs/setup.md.bak and /docs/setup.md"\n'
            ),
            ".gitleaksignore": "abc123:docs/setup.md:generic-api-key:1\n",
            "assets/blob.bin": b"\x00\x01docs/setup.md\xff\xfe",
            "docs-migration/registry.csv": "repo_path,page,action,order\ndocs/setup.md,Install-Setup,move,\n",
        },
        executables={"scripts/install.sh"},
    )
    res = _run_cli("--repo", str(repo), "--map", str(repo / "docs-migration/registry.csv"))
    assert res.returncode == 0, res.stderr
    sh_path = repo / "scripts/install.sh"
    sh_text = sh_path.read_text(encoding="utf-8")
    assert 'echo "See wiki/Install-Setup.md and ./wiki/Install-Setup.md#top"' in sh_text
    assert 'echo "Ignore my_docs/setup.md and docs/setup.md.bak and /docs/setup.md"' in sh_text
    # Executable bit preserved!
    assert stat.S_IMODE(sh_path.stat().st_mode) & 0o111 != 0
    # .gitleaksignore, binary file, and tracked registry CSV untouched!
    assert (repo / ".gitleaksignore").read_text(encoding="utf-8") == "abc123:docs/setup.md:generic-api-key:1\n"
    assert (repo / "assets/blob.bin").read_bytes() == b"\x00\x01docs/setup.md\xff\xfe"
    assert "docs/setup.md,Install-Setup,move," in (repo / "docs-migration/registry.csv").read_text(encoding="utf-8")


# ---------------------------------------------------------------------------
# Security, confinement, ambiguity, and hostile input refusals
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_path",
    [
        "../escape.md",
        "docs/../../etc/passwd",
        "/etc/passwd",
        "-rf.md",
        "--force.md",
        ":(top)docs/a.md",
        "docs\\a.md",
        "C:docs/a.md",
        ".git/config",
        "docs/.git/HEAD",
        "docs//a.md",
        "docs/./a.md",
        "docs/a.md/",
        "docs/a\x00.md",
        "docs/a\n.md",
        "docs/a\u202e.md",
    ],
)
def test_validate_relpath_rejects_hostile_paths(bad_path: str) -> None:
    with pytest.raises(docmove.DocMoveError):
        docmove.validate_relpath(bad_path)


def test_rejects_flag_injection_filename_in_registry(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"docs/a.md": "# A\n"})
    reg = tmp_path / "registry.csv"
    reg.write_text("repo_path,new_path,action,order\ndocs/a.md,--exec.md,move,\n", encoding="utf-8")
    res = _run_cli("--repo", str(repo), "--map", str(reg))
    assert res.returncode == 2
    assert (repo / "docs/a.md").exists()


def test_rejects_symlink_repo_root_and_symlink_map(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"docs/a.md": "# A\n"})
    reg = tmp_path / "registry.csv"
    reg.write_text("repo_path,page,action,order\ndocs/a.md,Page-A,move,\n", encoding="utf-8")

    sym_repo = tmp_path / "sym-repo"
    sym_repo.symlink_to(repo)
    res1 = _run_cli("--repo", str(sym_repo), "--map", str(reg))
    assert res1.returncode == 2

    sym_reg = tmp_path / "sym-reg.csv"
    sym_reg.symlink_to(reg)
    res2 = _run_cli("--repo", str(repo), "--map", str(sym_reg))
    assert res2.returncode == 2


def test_rejects_symlink_source_and_symlink_destination_parent(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"docs/a.md": "# A\n", "docs/real.md": "# Real\n"})
    # Tracked symlink source (git mode 120000)
    (repo / "docs/link.md").symlink_to("real.md")
    _git(repo, "add", "docs/link.md")
    _git(repo, "commit", "-m", "Add symlink")
    reg = tmp_path / "registry.csv"
    reg.write_text("repo_path,page,action,order\ndocs/link.md,Page-L,move,\n", encoding="utf-8")
    res1 = _run_cli("--repo", str(repo), "--map", str(reg))
    assert res1.returncode == 2

    # Symlink destination parent directory pointing outside repo
    outside = tmp_path / "outside"
    outside.mkdir()
    (repo / "wiki").symlink_to(outside)
    reg2 = tmp_path / "registry2.csv"
    reg2.write_text("repo_path,page,action,order\ndocs/a.md,Page-A,move,\n", encoding="utf-8")
    res2 = _run_cli("--repo", str(repo), "--map", str(reg2))
    assert res2.returncode == 2
    assert not (outside / "Page-A.md").exists()


def test_rejects_fifo_map_without_hanging(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"docs/a.md": "# A\n"})
    fifo = tmp_path / "fifo.csv"
    os.mkfifo(fifo)
    res = _run_cli("--repo", str(repo), "--map", str(fifo))
    assert res.returncode == 2


def test_rejects_case_colliding_destinations(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"docs/a.md": "# A\n", "docs/b.md": "# B\n"})
    reg = tmp_path / "registry.csv"
    reg.write_text(
        "repo_path,page,action,order\ndocs/a.md,Guide-Page,move,\ndocs/b.md,guide-page,move,\n",
        encoding="utf-8",
    )
    res = _run_cli("--repo", str(repo), "--map", str(reg))
    assert res.returncode == 2
    assert "case-colliding" in res.stderr.lower()


@pytest.mark.parametrize(
    ("csv_body", "err_match"),
    [
        ("", "empty"),
        ("repo_path,page,action\n", "no data rows"),
        ("repo_path,page,action,extra_col\ndocs/a.md,A,move,x\n", "unknown column"),
        ("repo_path,page,page,action\ndocs/a.md,A,A,move\n", "duplicate column"),
        ("repo_path,action\ndocs/a.md,move\n", "page"),
        ("repo_path,page,action\ndocs/a.md,A,delete\n", "invalid action"),
        ("repo_path,page,action,order\ndocs/a.md,A,move,0\n", "positive integer"),
        ("repo_path,page,action,order\ndocs/a.md,A,move,-1\n", "positive integer"),
        ("repo_path,page,action\ndocs/a.md,A,move,extra\n", "expected 3 columns"),
        ("repo_path,page,action\ndocs/a.md,Same,move\ndocs/b.md,Same,move\n", "multiple sources cannot 'move'"),
        (
            "repo_path,page,action,order\ndocs/a.md,Same,merge-into,\ndocs/b.md,Same,merge-into,2\n",
            "explicit positive integer 'order'",
        ),
        (
            "repo_path,page,action,order\ndocs/a.md,Same,merge-into,1\ndocs/b.md,Same,merge-into,1\n",
            "duplicate order",
        ),
        (
            "repo_path,page,action,order\ndocs/a.md,Same,move,\ndocs/b.md,Same,merge-into,1\n",
            "incompatible actions",
        ),
        ("repo_path,page,action\ndocs/a.md,Different-Page,keep\n", "cannot specify different page"),
        ("repo_path,page,action\ndocs/untracked.md,U,move\n", "not a git-tracked file"),
    ],
)
def test_rejects_malformed_or_ambiguous_registries(tmp_path: Path, csv_body: str, err_match: str) -> None:
    repo = _init_repo(tmp_path, {"docs/a.md": "# A\n", "docs/b.md": "# B\n"})
    (repo / "docs/untracked.md").write_text("# Untracked\n", encoding="utf-8")
    reg = tmp_path / "registry.csv"
    reg.write_text(csv_body, encoding="utf-8")
    res = _run_cli("--repo", str(repo), "--map", str(reg))
    assert res.returncode == 2
    assert err_match in res.stderr.lower()


def test_rejects_overwriting_existing_unmoved_destination_and_stub(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"docs/a.md": "# A\n", "wiki/Page-A.md": "# Existing\n"})
    reg = tmp_path / "registry.csv"
    reg.write_text("repo_path,page,action,order\ndocs/a.md,Page-A,move,\n", encoding="utf-8")
    res1 = _run_cli("--repo", str(repo), "--map", str(reg))
    assert res1.returncode == 2
    assert "already exists" in res1.stderr

    reg2 = tmp_path / "registry2.csv"
    reg2.write_text("repo_path,page,action,order\nwiki/Page-A.md,Other,stub,\n", encoding="utf-8")
    res2 = _run_cli("--repo", str(repo), "--map", str(reg2))
    assert res2.returncode == 2
    assert "already exists" in res2.stderr


def test_rejects_report_collision_with_registry(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"docs/a.md": "# A\n"})
    reg = tmp_path / "registry.csv"
    reg.write_text("repo_path,page,action,order\ndocs/a.md,Page-A,move,\n", encoding="utf-8")
    res = _run_cli("--repo", str(repo), "--map", str(reg), "--report", "wiki/Page-A.md")
    assert res.returncode == 2
    assert "collides" in res.stderr


def test_rejects_oversized_source_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo = _init_repo(tmp_path, {"docs/big.md": "x" * 2048 + "\n"})
    reg = tmp_path / "registry.csv"
    reg.write_text("repo_path,page,action,order\ndocs/big.md,Big,move,\n", encoding="utf-8")
    monkeypatch.setattr(docmove, "MAX_FILE_BYTES", 512)
    with pytest.raises(docmove.DocMoveError, match="exceeds size limit"):
        docmove.execute_docmove(repo, str(reg))


def test_lossless_check_catches_dropped_line() -> None:
    with pytest.raises(docmove.DocMoveError, match="lossless check failed"):
        docmove.verify_no_lines_lost(
            ["# Title\n\nImportant fact.\nAnother line.\n"],
            "# Title\n\nAnother line.\n",
            destination="wiki/Out.md",
        )


@pytest.mark.parametrize(
    ("name", "hostile", "expected"),
    [
        ("unclosed-parens", "]((" * 70_000, "]((" * 70_000),
        ("trailing-paren", "]((" * 70_000 + ")", "]((" * 70_000 + ")"),
        ("unclosed-wikilinks", "[[a" * 70_000, "[[a" * 70_000),
        ("trailing-wikilink-close", "[[a" * 70_000 + "]]", "[[a" * 69_999 + "[[A]]"),
        ("unmatched-backticks", "` " * 100_000, "` " * 100_000),
        ("unclosed-ref-brackets", "[\n" * 100_000, "[\n" * 100_000),
        ("unclosed-titles", "[a](b " + '"x' * 50_000, "[a](b " + '"x' * 50_000),
    ],
    ids=lambda val: val if isinstance(val, str) and len(val) < 30 else "",
)
def test_redos_linear_time_on_200kb_hostile_markdown(name: str, hostile: str, expected: str) -> None:
    start = time.monotonic()
    out, broken = docmove.rewrite_markdown(
        hostile,
        old_rel_path="docs/a.md",
        new_rel_path="wiki/A.md",
        move_map={"docs/a.md": "wiki/A.md"},
        post_move_files=frozenset({"wiki/A.md"}),
        subfolder="wiki",
        strict=False,
    )
    elapsed = time.monotonic() - start
    assert elapsed < 1.0, f"rewrite_markdown ({name}) took {elapsed:.3f}s on hostile input"
    assert broken == []
    assert out == expected


def test_rejects_file_directory_prefix_collision_before_mutation(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"docs/a.md": "# A\n", "docs/b.md": "# B\n"})
    reg = tmp_path / "registry.csv"
    reg.write_text(
        "repo_path,new_path,action,order\ndocs/a.md,out/a.md,move,\ndocs/b.md,out/a.md/child.md,move,\n",
        encoding="utf-8",
    )
    res = _run_cli("--repo", str(repo), "--map", str(reg))
    assert res.returncode == 2
    assert "prefix collision" in res.stderr.lower()
    # Neither file moved; repository stayed completely clean!
    assert (repo / "docs/a.md").is_file()
    assert (repo / "docs/b.md").is_file()
    assert not (repo / "out").exists()
    assert _git(repo, "status", "--porcelain").stdout == ""


def test_strict_rejects_unresolved_wikilink_and_allows_anchor_wikilink(tmp_path: Path) -> None:
    repo = _init_repo(
        tmp_path,
        {
            "docs/a.md": "# A\n\nSee [[Missing-Page]] and [[#local]].\n",
        },
    )
    reg = tmp_path / "registry.csv"
    reg.write_text("repo_path,page,action,order\ndocs/a.md,Page-A,move,\n", encoding="utf-8")
    res = _run_cli("--repo", str(repo), "--map", str(reg), "--strict")
    assert res.returncode == 2
    assert "unresolved wikilink" in res.stderr
    assert (repo / "docs/a.md").exists()

    # Pure local heading anchor wikilink passes --strict
    (repo / "docs/a.md").write_text("# A\n\nSee [[#local]] and [[Page-A]].\n", encoding="utf-8")
    _git(repo, "add", "docs/a.md")
    _git(repo, "commit", "-m", "Fix wikilink")
    res_ok = _run_cli("--repo", str(repo), "--map", str(reg), "--strict")
    assert res_ok.returncode == 0, res_ok.stderr


def test_stub_url_encodes_hash_question_percent_and_spaces() -> None:
    stub = docmove._build_stub_content("docs/old.md", "wiki/New#Page?v%1 (final).md")
    assert stub == "Moved to [New#Page?v%1 (final)](../wiki/New%23Page%3Fv%251%20%28final%29.md).\n"


def test_stub_escapes_link_label_brackets_and_backslashes() -> None:
    stub = docmove._build_stub_content("docs/old.md", "wiki/A]B[C.md")
    assert stub == "Moved to [A\\]B\\[C](../wiki/A%5DB%5BC.md).\n"


def test_rejects_existing_on_disk_report_file_tracked_or_untracked(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"docs/a.md": "# A\n", "existing.md": "# Keep Me\n"})
    (repo / "untracked-report.md").write_text("# Untracked\n", encoding="utf-8")
    reg = tmp_path / "registry.csv"
    reg.write_text("repo_path,page,action,order\ndocs/a.md,Page-A,move,\n", encoding="utf-8")

    res_tracked = _run_cli("--repo", str(repo), "--map", str(reg), "--report", "existing.md")
    assert res_tracked.returncode == 2
    assert "already exists" in res_tracked.stderr
    assert (repo / "existing.md").read_text(encoding="utf-8") == "# Keep Me\n"
    assert (repo / "docs/a.md").is_file()

    res_untracked = _run_cli("--repo", str(repo), "--map", str(reg), "--report", "untracked-report.md")
    assert res_untracked.returncode == 2
    assert "already exists" in res_untracked.stderr
    assert (repo / "untracked-report.md").read_text(encoding="utf-8") == "# Untracked\n"
    assert (repo / "docs/a.md").is_file()


def test_moving_source_with_stub_and_report_are_staged_in_git_index(tmp_path: Path) -> None:
    repo = _init_repo(tmp_path, {"docs/old.md": "# Old\n\nBody.\n"})
    reg = tmp_path / "registry.csv"
    reg.write_text(
        "repo_path,page,action,order\ndocs/old.md,New-Page,move,\ndocs/old.md,New-Page,stub,\n",
        encoding="utf-8",
    )
    res = _run_cli("--repo", str(repo), "--map", str(reg), "--report", "where-did-it-go.md")
    assert res.returncode == 0, res.stderr

    tracked_files = set(_git(repo, "ls-files").stdout.splitlines())
    assert "docs/old.md" in tracked_files
    assert "wiki/New-Page.md" in tracked_files
    assert "where-did-it-go.md" in tracked_files

    status = _git(repo, "status", "--porcelain").stdout
    assert "?? docs/old.md" not in status
    assert "?? where-did-it-go.md" not in status
    cached_diff = _git(repo, "diff", "--cached", "--", "docs/old.md").stdout
    assert "+Moved to [New-Page](../wiki/New-Page.md)." in cached_diff


def test_rollback_restores_working_tree_and_git_index_on_mid_migration_failure(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Case A: git update-index fails after files were written to working tree.
    repo_a = _init_repo(
        tmp_path / "case_a",
        {
            "docs/a.md": "# A\n",
            "README.md": "See [A](docs/a.md).\n",
        },
    )
    reg_a = tmp_path / "reg_a.csv"
    reg_a.write_text("repo_path,page,action,order\ndocs/a.md,Page-A,move,\n", encoding="utf-8")

    def _boom_index(*_args: object, **_kwargs: object) -> None:
        raise docmove.DocMoveError("simulated index write error")

    monkeypatch.setattr(docmove, "update_git_index", _boom_index)
    with pytest.raises(docmove.DocMoveError, match="simulated index write error"):
        docmove.execute_docmove(repo_a, str(reg_a), report_path="where-did-it-go.md")

    assert (repo_a / "docs/a.md").read_text(encoding="utf-8") == "# A\n"
    assert (repo_a / "README.md").read_text(encoding="utf-8") == "See [A](docs/a.md).\n"
    assert not (repo_a / "wiki/Page-A.md").exists()
    assert not (repo_a / "wiki").exists()
    assert not (repo_a / "where-did-it-go.md").exists()
    assert _git(repo_a, "status", "--porcelain").stdout == ""
    monkeypatch.undo()

    # Case B: unlink_confined fails on the second source AFTER git index was updated and first source unlinked.
    repo_b = _init_repo(
        tmp_path / "case_b",
        {
            "docs/a.md": "# A\n",
            "docs/b.md": "# B\n",
            "README.md": "Links: [A](docs/a.md) and [B](docs/b.md).\n",
        },
    )
    reg_b = tmp_path / "reg_b.csv"
    reg_b.write_text(
        "repo_path,page,action,order\ndocs/a.md,Page-A,move,\ndocs/b.md,Page-B,move,\n",
        encoding="utf-8",
    )

    real_unlink = docmove.unlink_confined
    calls = {"count": 0}

    def _fail_second_unlink(root_fd: int, rel_path: str) -> None:
        calls["count"] += 1
        if calls["count"] == 2:
            raise docmove.DocMoveError("simulated unlink failure")
        real_unlink(root_fd, rel_path)

    monkeypatch.setattr(docmove, "unlink_confined", _fail_second_unlink)
    with pytest.raises(docmove.DocMoveError, match="simulated unlink failure"):
        docmove.execute_docmove(repo_b, str(reg_b))

    assert (repo_b / "docs/a.md").read_text(encoding="utf-8") == "# A\n"
    assert (repo_b / "docs/b.md").read_text(encoding="utf-8") == "# B\n"
    assert (repo_b / "README.md").read_text(encoding="utf-8") == "Links: [A](docs/a.md) and [B](docs/b.md).\n"
    assert not (repo_b / "wiki/Page-A.md").exists()
    assert not (repo_b / "wiki/Page-B.md").exists()
    assert _git(repo_b, "status", "--porcelain").stdout == ""
    monkeypatch.undo()

    # Case C: Pre-existing empty wiki/ directory is preserved on rollback (never deleted).
    repo_c = _init_repo(tmp_path / "case_c", {"docs/a.md": "# A\n"})
    (repo_c / "wiki").mkdir()
    reg_c = tmp_path / "reg_c.csv"
    reg_c.write_text("repo_path,page,action,order\ndocs/a.md,Page-A,move,\n", encoding="utf-8")
    monkeypatch.setattr(docmove, "update_git_index", _boom_index)
    with pytest.raises(docmove.DocMoveError, match="simulated index write error"):
        docmove.execute_docmove(repo_c, str(reg_c))
    assert (repo_c / "wiki").is_dir()
    assert not (repo_c / "wiki/Page-A.md").exists()
    monkeypatch.undo()

    # Case D: Directory fsync error AFTER os.replace still rolls back the replaced destination.
    repo_d = _init_repo(tmp_path / "case_d", {"docs/a.md": "# A\n"})
    reg_d = tmp_path / "reg_d.csv"
    reg_d.write_text("repo_path,page,action,order\ndocs/a.md,Page-A,move,\n", encoding="utf-8")
    real_fsync = os.fsync
    fsync_calls = {"count": 0}

    def _fail_dir_fsync(fd: int) -> None:
        fsync_calls["count"] += 1
        # Call 1 is the temp file fsync; call 2 is the parent directory fsync after os.replace.
        if fsync_calls["count"] == 2:
            raise OSError(5, "simulated dir fsync I/O error")
        real_fsync(fd)

    monkeypatch.setattr(os, "fsync", _fail_dir_fsync)
    with pytest.raises(docmove.DocMoveError, match="simulated dir fsync I/O error"):
        docmove.execute_docmove(repo_d, str(reg_d))
    assert not (repo_d / "wiki/Page-A.md").exists()
    assert not (repo_d / "wiki").exists()
    assert (repo_d / "docs/a.md").read_text(encoding="utf-8") == "# A\n"
    monkeypatch.undo()


def test_exclusive_report_write_refuses_concurrently_created_report(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo = _init_repo(tmp_path, {"docs/a.md": "# A\n"})
    reg = tmp_path / "registry.csv"
    reg.write_text("repo_path,page,action,order\ndocs/a.md,Page-A,move,\n", encoding="utf-8")

    real_link = os.link
    linked = {"called": False}

    def _plant_at_publish(
        src: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        dst: str | bytes | os.PathLike[str] | os.PathLike[bytes],
        *,
        src_dir_fd: int | None = None,
        dst_dir_fd: int | None = None,
        follow_symlinks: bool = True,
    ) -> None:
        # Plant the external report AFTER lstat() and temp-file write, right before os.link() publication.
        if dst == "where-did-it-go.md":
            linked["called"] = True
            (repo / "where-did-it-go.md").write_text("# Concurrent External File\n", encoding="utf-8")
        real_link(src, dst, src_dir_fd=src_dir_fd, dst_dir_fd=dst_dir_fd, follow_symlinks=follow_symlinks)

    monkeypatch.setattr(os, "link", _plant_at_publish)
    with pytest.raises(docmove.DocMoveError, match="refusing to overwrite existing path"):
        docmove.execute_docmove(repo, str(reg), report_path="where-did-it-go.md")

    assert linked["called"] is True
    # External report file stays completely intact, temp file cleaned up, and earlier move rolled back!
    assert (repo / "where-did-it-go.md").read_text(encoding="utf-8") == "# Concurrent External File\n"
    assert not list(repo.glob(".docmove-*.tmp"))
    assert not (repo / "wiki/Page-A.md").exists()
    assert (repo / "docs/a.md").read_text(encoding="utf-8") == "# A\n"


def test_lossless_check_rejects_unbalanced_paren_ref_dest_masking() -> None:
    with pytest.raises(docmove.DocMoveError, match="lossless check failed"):
        docmove.verify_no_lines_lost(["[ref]:\nfoo)\n"], "[ref]:\nbar)\n", destination="wiki/Out.md")
    with pytest.raises(docmove.DocMoveError, match="lossless check failed"):
        docmove.verify_no_lines_lost(["[ref]:\nfoo\\\x01\n"], "[ref]:\nbar\\\x01\n", destination="wiki/Out.md")
    with pytest.raises(docmove.DocMoveError, match="lossless check failed"):
        docmove.verify_no_lines_lost(["important\n"], "```\nimportant\n```\n", destination="wiki/Out.md")


def test_execute_docmove_never_invokes_git_mv_or_git_rm(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Prove all working-tree writes/unlinks stay descriptor-confined (no git mv/rm path traversal)."""
    repo = _init_repo(tmp_path, {"docs/a.md": "# A\n\nHello.\n"})
    reg = tmp_path / "registry.csv"
    reg.write_text("repo_path,page,action,order\ndocs/a.md,Page-A,move,\n", encoding="utf-8")

    real_run_git = docmove.run_git
    seen_subcmds: list[str] = []

    def _spy_run_git(
        git_bin: str,
        repo_path: Path,
        args: list[str],
        *,
        max_bytes: int = docmove.MAX_GIT_OUTPUT_BYTES,
        stdin_data: bytes | None = None,
    ) -> bytes:
        if args:
            seen_subcmds.append(args[0])
        return real_run_git(git_bin, repo_path, args, max_bytes=max_bytes, stdin_data=stdin_data)

    monkeypatch.setattr(docmove, "run_git", _spy_run_git)
    docmove.execute_docmove(repo, str(reg))
    assert "mv" not in seen_subcmds
    assert "rm" not in seen_subcmds
    assert "update-index" in seen_subcmds
    status = _git(repo, "status", "--porcelain").stdout
    assert "R  docs/a.md -> wiki/Page-A.md" in status
