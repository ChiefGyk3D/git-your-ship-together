# SPDX-License-Identifier: Apache-2.0
"""Offline unit and security tests for scripts/wiki_build.py (issue #167)."""

from __future__ import annotations

import ast
import contextlib
import importlib.util
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from types import ModuleType

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "wiki_build.py"
SHA = "0123456789abcdef0123456789abcdef01234567"
REPO_URL = "https://github.com/example-org/example-repo"


def _load_script() -> ModuleType:
    spec = importlib.util.spec_from_file_location("wiki_build", SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    sys.modules["wiki_build"] = module
    spec.loader.exec_module(module)
    return module


wb = _load_script()

HOME = """# Home

## Read in this order

- [Zed](zed.md): last alphabetically, first in the list.
- [Board yaml](board-yaml.md#fields): a fragment.

Done.
"""


def make_repo(tmp_path: Path, pages: dict[str, str] | None = None, *, source: str = "docs") -> Path:
    repo = tmp_path / "repo"
    docs = repo / source
    docs.mkdir(parents=True)
    default_pages = {
        "home.md": HOME,
        "zed.md": "# Zed\n",
        "board-yaml.md": "# B\n",
        "alpha.md": "# Alpha\n",
    }
    for name, text in (default_pages if pages is None else pages).items():
        (docs / name).write_text(text, encoding="utf-8")
    return repo


def make_config(
    repo: Path,
    *,
    out: Path | None = None,
    source: str = "docs",
    commit: str | None = SHA,
    repo_url: str | None = REPO_URL,
    branch: str | None = None,
    drop_h1: bool = False,
    strip_frontmatter: bool = True,
    include_notice: bool = True,
    max_file_bytes: int = wb.MAX_FILE_BYTES,
    max_total_bytes: int = wb.MAX_TOTAL_BYTES,
    max_files: int = wb.MAX_FILES,
    max_walk_entries: int = wb.MAX_WALK_ENTRIES,
) -> object:
    return wb.BuildConfig(
        root=repo,
        source=Path(source),
        out=repo / "wiki-out" if out is None else out,
        commit=commit,
        repo_url=repo_url,
        branch=branch,
        drop_h1=drop_h1,
        strip_frontmatter=strip_frontmatter,
        include_notice=include_notice,
        max_file_bytes=max_file_bytes,
        max_total_bytes=max_total_bytes,
        max_files=max_files,
        max_walk_entries=max_walk_entries,
    )


def run_build(
    repo: Path,
    *,
    out: Path | None = None,
    source: str = "docs",
    commit: str | None = SHA,
    repo_url: str | None = REPO_URL,
    branch: str | None = None,
    drop_h1: bool = False,
    strip_frontmatter: bool = True,
    include_notice: bool = True,
) -> dict[str, str]:
    target = repo / "wiki-out" if out is None else out
    cfg = make_config(
        repo,
        out=target,
        source=source,
        commit=commit,
        repo_url=repo_url,
        branch=branch,
        drop_h1=drop_h1,
        strip_frontmatter=strip_frontmatter,
        include_notice=include_notice,
    )
    wb.generate(cfg)
    actual_dir = target if target.is_absolute() else repo / target
    return {p.name: p.read_text(encoding="utf-8") for p in sorted(actual_dir.iterdir())}


def home_with(tmp_path: Path, body: str, extra: dict[str, bytes] | None = None) -> Path:
    repo = make_repo(tmp_path, {"home.md": f"# H\n\n{body}\n", "alpha.md": "# A\n"})
    for rel, data in (extra or {}).items():
        (repo / rel).parent.mkdir(parents=True, exist_ok=True)
        (repo / rel).write_bytes(data)
    return repo


def render_home(tmp_path: Path, body: str) -> str:
    repo = make_repo(tmp_path, {"home.md": f"# H\n\n{body}", "alpha.md": "# A\n"})
    return run_build(repo)["Home.md"]


def snapshot(directory: Path) -> dict[str, bytes]:
    return {str(p.relative_to(directory)): p.read_bytes() for p in sorted(directory.rglob("*")) if p.is_file()}


def make_external(tmp_path: Path, *, nested: bool) -> Path:
    external = tmp_path / "external"
    target = external / "wiki-out" if nested else external
    target.mkdir(parents=True)
    for name in ("Home.md", "Zed.md", "_Sidebar.md"):
        (target / name).write_bytes(b"PRECIOUS " + name.encode())
    return external


# ---------------------------------------------------------------------------
# Stdlib-only and basic rendering
# ---------------------------------------------------------------------------


def test_wiki_build_uses_only_python_stdlib() -> None:
    tree = ast.parse(SCRIPT.read_text(encoding="utf-8"), filename=str(SCRIPT))
    imported: set[str] = set()
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            for alias in node.names:
                imported.add(alias.name.split(".", 1)[0])
        elif isinstance(node, ast.ImportFrom) and node.module:
            imported.add(node.module.split(".", 1)[0])
    assert imported, "expected stdlib imports"
    non_stdlib = sorted(imported - sys.stdlib_module_names)
    assert non_stdlib == [], f"third-party imports are forbidden in wiki_build.py: {non_stdlib}"


def test_names_map_home_and_title_case_hyphenated(tmp_path: Path) -> None:
    got = run_build(make_repo(tmp_path))
    assert set(got) == {"Home.md", "Zed.md", "Board-yaml.md", "Alpha.md", "_Sidebar.md"}


def test_capitalized_home_md_is_also_accepted(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, {"Home.md": "# Welcome\n", "alpha.md": "# Alpha\n"})
    got = run_build(repo)
    assert set(got) == {"Home.md", "Alpha.md", "_Sidebar.md"}
    assert got["Home.md"].startswith("> Generated from docs/Home.md at 0123456.")


def test_unpublished_subdirectories_are_not_published(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    (repo / "docs" / "superpowers" / "specs").mkdir(parents=True)
    (repo / "docs" / "superpowers" / "specs" / "plan.md").write_text("# secret plan\n", encoding="utf-8")
    got = run_build(repo)
    assert not any("plan" in n.lower() for n in got) and "Superpowers.md" not in got
    assert all("secret plan" not in t for t in got.values())


def test_each_page_starts_with_one_line_notice_and_can_omit_it(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    got = run_build(repo)
    assert got["Zed.md"].startswith(
        "> Generated from docs/zed.md at 0123456. Edit the repository file, not the wiki.\n\n# Zed\n"
    )
    assert got["Home.md"].startswith("> Generated from docs/home.md at 0123456.")

    plain = run_build(repo, out=repo / "wiki-plain", include_notice=False)
    assert plain["Zed.md"] == "# Zed\n"


def test_custom_nested_source_directory(tmp_path: Path) -> None:
    repo = make_repo(
        tmp_path,
        {"home.md": "# H\n[a](alpha.md) [r](../../README.md)\n", "alpha.md": "# A\n"},
        source="docs/wiki",
    )
    (repo / "README.md").write_text("# Root\n", encoding="utf-8")
    got = run_build(repo, source="docs/wiki")
    assert got["Home.md"].startswith("> Generated from docs/wiki/home.md at 0123456.")
    assert "[a](Alpha)" in got["Home.md"]
    assert f"[r]({REPO_URL}/blob/{SHA}/README.md)" in got["Home.md"]


def test_frontmatter_and_drop_h1_handling(tmp_path: Path) -> None:
    pages = {
        "home.md": "---\ntitle: Custom Home\nauthor: test\n---\n\nBody without H1 linking [alpha](alpha.md).\n",
        "alpha.md": "---\ntitle: Front Alpha\n---\n\n# Heading Alpha\n\nParagraph.\n",
        "rule.md": "---\n\nNot front-matter.\n\n---\n",
    }
    repo = make_repo(tmp_path, pages)
    got = run_build(repo, drop_h1=True)
    assert "---" not in got["Home.md"]
    assert "Body without H1 linking [alpha](Alpha)." in got["Home.md"]
    assert "# Heading Alpha" not in got["Alpha.md"]
    assert "Paragraph.\n" in got["Alpha.md"]
    assert "---\n\nNot front-matter.\n\n---\n" in got["Rule.md"]
    sidebar = got["_Sidebar.md"]
    assert "- [Custom Home](Home)" in sidebar
    assert "- [Heading Alpha](Alpha)" in sidebar

    kept = run_build(repo, out=repo / "wiki-kept", strip_frontmatter=False)
    assert "title: Custom Home" in kept["Home.md"]


def test_crlf_is_normalized_and_bare_cr_is_refused(tmp_path: Path) -> None:
    repo = make_repo(tmp_path / "crlf", {"home.md": "# H\r\n[a](alpha.md)\r\n", "alpha.md": "# A\r\n"})
    got = run_build(repo)
    assert "\r" not in got["Home.md"] and "[a](Alpha)" in got["Home.md"]

    bad = make_repo(tmp_path / "cr", {"home.md": "# H\n"})
    (bad / "docs" / "home.md").write_bytes(b"# H\rLine\n")
    with pytest.raises(wb.WikiError, match="carriage return"):
        wb.render(make_config(bad))


def test_golden_safo_shape_parity(tmp_path: Path) -> None:
    """Golden test verifying unchanged SAFO gen_wiki.py output shape (offline, self-contained)."""
    repo = make_repo(
        tmp_path,
        {
            "home.md": (
                "# SAFO\n\n"
                "See [Board YAML](board-yaml.md#schema) and [example](../examples/board.yaml).\n\n"
                "```sh\n# [not-a-link](missing.md)\n```\n"
            ),
            "board-yaml.md": "# Board YAML\n\nBack to [Home](home.md).\n",
            "extra.md": "# Extra\n",
            "_sidebar.md": ("<!-- comment -->\n## Start\n- [Overview](home.md)\n- [Board config](board-yaml.md)\n"),
        },
    )
    (repo / "examples").mkdir()
    (repo / "examples" / "board.yaml").write_text("project: 1\n", encoding="utf-8")

    got = run_build(
        repo,
        commit=SHA,
        repo_url="https://github.com/ChiefGyk3D/scrum-around-and-find-out",
    )
    assert got["Home.md"] == (
        "> Generated from docs/home.md at 0123456. Edit the repository file, not the wiki.\n\n"
        "# SAFO\n\n"
        "See [Board YAML](Board-yaml#schema) and "
        f"[example](https://github.com/ChiefGyk3D/scrum-around-and-find-out/blob/{SHA}/examples/board.yaml).\n\n"
        "```sh\n# [not-a-link](missing.md)\n```\n"
    )
    assert got["Board-yaml.md"] == (
        "> Generated from docs/board-yaml.md at 0123456. Edit the repository file, not the wiki.\n\n"
        "# Board YAML\n\nBack to [Home](Home).\n"
    )
    assert got["_Sidebar.md"] == (
        "**Start**\n\n- [Overview](Home)\n- [Board config](Board-yaml)\n\n**More**\n\n- [Extra](Extra)\n"
    )


# ---------------------------------------------------------------------------
# Sidebar generation and validation
# ---------------------------------------------------------------------------


def test_sidebar_is_home_then_reading_order_then_alphabetical_rest(tmp_path: Path) -> None:
    repo = make_repo(
        tmp_path,
        {
            "home.md": HOME,
            "zed.md": "# Zed\n",
            "board-yaml.md": "# B\n",
            "alpha.md": "# Alpha\n",
            "beta.md": "# Beta\n",
        },
    )
    sidebar = run_build(repo)["_Sidebar.md"]
    assert re.findall(r"\]\((\S+)\)", sidebar) == ["Home", "Zed", "Board-yaml", "Alpha", "Beta"]
    assert sidebar.splitlines()[0] == "- [Home](Home)"


def test_reading_order_deduplicates_and_follows_titled_and_angle_links(tmp_path: Path) -> None:
    home = (
        "# H\n\n## Read in this order\n\n"
        '- [Z](<zed.md> "t")\n'
        "- [Z again](zed.md#x)\n"
        "- [A](alpha.md 'x')\n"
        "- [B](board-yaml.md#f)\n"
    )
    repo = make_repo(tmp_path, {"home.md": home, "zed.md": "# Zed\n", "alpha.md": "# A\n", "board-yaml.md": "# B\n"})
    assert re.findall(r"\]\((\S+)\)", run_build(repo)["_Sidebar.md"]) == ["Home", "Zed", "Alpha", "Board-yaml"]


def test_grouped_sidebar_errors_fail_closed(tmp_path: Path) -> None:
    bad_sidebars = [
        "- [Home](home.md)\n",
        "## Group\n- [Missing](missing.md)\n",
        "## Group\n- [Self](_sidebar.md)\n",
        "## Group\n- [Home](home.md)\n- [Home again](home.md)\n",
        "## Group\nplain text not allowed\n",
    ]
    for idx, content in enumerate(bad_sidebars):
        repo = make_repo(tmp_path / str(idx), {"home.md": "# H\n", "_sidebar.md": content})
        with pytest.raises(wb.WikiError, match=r"_sidebar\.md"):
            wb.render(make_config(repo))


def test_hostile_heading_cannot_forge_sidebar_link_or_inject_controls(tmp_path: Path) -> None:
    repo = make_repo(tmp_path, {"home.md": "# H\n", "zed.md": "# Safe](https://attacker.invalid) <b>`x`|y\x1b[31m\n"})
    sidebar = run_build(repo)["_Sidebar.md"]
    line = sidebar.splitlines()[1]
    assert re.fullmatch(r"- \[((?:\\.|[^\]\\])*)\]\(Zed\)", line), line
    assert "<b>" not in line and "\\]" in line and "\x1b" not in line
    assert re.findall(r"(?<!\\)\]\(([^)]*)\)", line) == ["Zed"]


def test_heading_titles_are_read_correctly(tmp_path: Path) -> None:
    repo = make_repo(
        tmp_path,
        {
            "home.md": "#  Spaced   title  ##  \n",
            "a.md": "# C#\n",
            "b.md": "#nospace\n\n#\tTabbed\n",
            "c.md": "# \n\nplain\n",
            "d.md": "intro\n\n    # fake\n\n# Real\n",
            "e.md": "``` bad`info\n# Real title\n",
        },
    )
    sidebar = run_build(repo)["_Sidebar.md"]
    assert "- [Spaced title](Home)" in sidebar
    assert "- [C#](A)" in sidebar and "- [C\\#](A)" not in sidebar
    assert "- [Tabbed](B)" in sidebar and "- [C](C)" in sidebar
    assert "- [Real](D)" in sidebar and "- [Real title](E)" in sidebar


# ---------------------------------------------------------------------------
# Link rewriting, code preservation, and link validation
# ---------------------------------------------------------------------------


def test_links_are_rewritten_with_fragments_and_relative_normalization(tmp_path: Path) -> None:
    repo = make_repo(
        tmp_path,
        {
            "home.md": "# H\n[a](./alpha.md) [b](sub/../alpha.md#x) [z](zed.md#top)\n",
            "alpha.md": "# A\n",
            "zed.md": "# Z\n",
        },
    )
    text = run_build(repo)["Home.md"]
    assert "[a](Alpha)" in text and "[b](Alpha#x)" in text and "[z](Zed#top)" in text
    assert ".md)" not in text


def test_external_safe_and_anchor_links_are_untouched(tmp_path: Path) -> None:
    src = (
        "# H\n"
        "[w](https://example.com/x.md) [h](http://example.com/y.md) "
        "[m](mailto:a@example.com) [p](//cdn.example/y.md) [a](#here)\n"
    )
    repo = make_repo(tmp_path, {"home.md": src})
    assert src in run_build(repo)["Home.md"]


@pytest.mark.parametrize(
    "bad_url",
    [
        "javascript:alert(1)",
        "JAVASCRIPT:alert(1)",
        "vbscript:msgbox(1)",
        "data:text/html,<script>alert(1)</script>",
        "file:///etc/passwd",
        "/etc/passwd",
        "/README.md",
    ],
)
def test_disallowed_schemes_and_absolute_paths_are_refused(tmp_path: Path, bad_url: str) -> None:
    repo = home_with(tmp_path, f"[bad]({bad_url})")
    with pytest.raises(wb.WikiError):
        wb.generate(make_config(repo))
    assert not (repo / "wiki-out").exists()


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ('[t](alpha.md "the title")', '[t](Alpha "the title")'),
        ("[t](alpha.md 'single')", "[t](Alpha 'single')"),
        ("[t](alpha.md (paren))", "[t](Alpha (paren))"),
        ('[t](alpha.md#frag "ti")', '[t](Alpha#frag "ti")'),
        ("[x](<alpha.md>)", "[x](Alpha)"),
        ("[x](<alpha.md#f> 'T')", "[x](Alpha#f 'T')"),
        ("[`code`](alpha.md)", "[`code`](Alpha)"),
        ("[a](alpha.md) and [b](alpha.md)", "[a](Alpha) and [b](Alpha)"),
        ("[r]: alpha.md", "[r]: Alpha"),
        ('  [r2]: <alpha.md#z> "Title"', '  [r2]: Alpha#z "Title"'),
        ('<a href="alpha.md#x">t</a>', '<a href="Alpha#x">t</a>'),
        ("<a class='c' href='alpha.md'>t</a>", "<a class='c' href='Alpha'>t</a>"),
        ("[t][r]", "[t][r]"),
        ('[t](https://e.example/a.md "x")', '[t](https://e.example/a.md "x")'),
        ('<a href="https://e.example/a.md">t</a>', '<a href="https://e.example/a.md">t</a>'),
        ("[a]: https://e.example/a.md", "[a]: https://e.example/a.md"),
    ],
)
def test_link_forms_are_rewritten(tmp_path: Path, source: str, expected: str) -> None:
    text = run_build(home_with(tmp_path, source))["Home.md"]
    assert expected in text
    if "alpha" in source:
        assert "alpha.md" not in text


def test_images_and_repo_files_and_dirs_become_github_urls(tmp_path: Path) -> None:
    repo = home_with(
        tmp_path,
        '![shot](pic.png) ![ex](../examples/p.png "cap")\n\n'
        '<img src="pic.png" alt="x">\n\n'
        "[![badge](../examples/p.png)](alpha.md)\n\n"
        "[dir](../examples) [file](../examples/x.yaml)\n",
        {"docs/pic.png": b"x", "examples/p.png": b"y", "examples/x.yaml": b"a: 1\n"},
    )
    text = run_build(repo)["Home.md"]
    blob = f"{REPO_URL}/blob/{SHA}"
    assert f"![shot]({blob}/docs/pic.png?raw=true)" in text
    assert f'![ex]({blob}/examples/p.png?raw=true "cap")' in text
    assert f'<img src="{blob}/docs/pic.png?raw=true"' in text
    assert f"[![badge]({blob}/examples/p.png?raw=true)](Alpha)" in text
    assert f"[dir]({REPO_URL}/tree/{SHA}/examples)" in text
    assert f"[file]({blob}/examples/x.yaml)" in text


def test_links_leaving_docs_use_branch_when_commit_omitted_and_require_repo_and_ref(tmp_path: Path) -> None:
    repo = home_with(tmp_path, "[f](../examples/x.yaml)", {"examples/x.yaml": b"a: 1\n"})
    text = run_build(repo, commit=None, branch="release/1.0")["Home.md"]
    assert f"[f]({REPO_URL}/blob/release/1.0/examples/x.yaml)" in text
    assert text.startswith("> Generated from docs/home.md at an unknown commit.")

    with pytest.raises(wb.WikiError, match="--repo-url"):
        wb.render(make_config(repo, repo_url=None, commit=SHA))
    with pytest.raises(wb.WikiError, match="--commit or --branch"):
        wb.render(make_config(repo, repo_url=REPO_URL, commit=None, branch=None))


def test_image_pointing_at_page_or_directory_or_missing_fails(tmp_path: Path) -> None:
    for body in ("![x](nope.png)", "![x](alpha.md)", "![x](../examples)"):
        repo = home_with(tmp_path / str(abs(hash(body))), body, {"examples/x.yaml": b"a: 1\n"})
        with pytest.raises(wb.WikiError):
            wb.render(make_config(repo))


@pytest.mark.parametrize(
    "source",
    [
        "<a href=alpha.md>t</a>",
        "[t](alpha.md",
        "[t](alpha\\_x.md)",
        '[t](alpha.md "unclosed)',
        "[t](a&amp;b.md)",
        '<img srcset="alpha.md 2x">',
        "[t](",
        "[t](<alpha.md)",
        '[t](missing.md "title")',
        "[t]: missing.md",
        '<a href="missing.md">t</a>',
        '<a href="">t</a>',
        "[t]()",
        "[t](\nalpha.md)",
        "[t](alpha.md\x07)",
    ],
)
def test_unsupported_or_broken_forms_fail_loudly(tmp_path: Path, source: str) -> None:
    repo = home_with(tmp_path, source)
    with pytest.raises(wb.WikiError):
        wb.generate(make_config(repo))
    assert not (repo / "wiki-out").exists()


@pytest.mark.parametrize("target", ["missing.md", "superpowers/specs/plan.md", "notes.txt", "../../etc/passwd"])
def test_unmapped_links_fail_and_write_nothing(tmp_path: Path, target: str) -> None:
    repo = make_repo(tmp_path, {"home.md": f"# H\n[bad]({target})\n"})
    (repo / "docs" / "superpowers").mkdir()
    (repo / "docs" / "superpowers" / "x.md").write_text("x", encoding="utf-8")
    with pytest.raises(wb.WikiError):
        wb.generate(make_config(repo))
    assert not (repo / "wiki-out").exists()


@pytest.mark.parametrize(
    ("source", "expected"),
    [
        ("[a\\]](alpha.md)", "[a\\]](Alpha)"),
        ("[a\\[b](alpha.md)", "[a\\[b](Alpha)"),
        ("\\[not a link](alpha.md)", "\\[not a link](alpha.md)"),
        ("\\\\[x](alpha.md)", "\\\\[x](Alpha)"),
        ("x \\] y [z](alpha.md)", "x \\] y [z](Alpha)"),
        ("\\![img](alpha.md)", "\\![img](Alpha)"),
    ],
)
def test_backslash_escapes_in_brackets(tmp_path: Path, source: str, expected: str) -> None:
    assert expected in run_build(home_with(tmp_path, source))["Home.md"]


def test_code_spans_and_fences_preserve_links_across_forms(tmp_path: Path) -> None:
    body = (
        '`[a](nope.md)` and ``[b](nope.md)`` `<a href="nope.md">` `[r]: nope.md` then [ok](alpha.md)\n\n'
        '```html\n<a href="nope.md">x</a>\n[r]: nope.md\n![i](nope.png)\n```\n\n'
        "~~~\n[q](gone.md)\n~~~\n[after](alpha.md)\n"
    )
    text = run_build(home_with(tmp_path, body))["Home.md"]
    assert '`[a](nope.md)` and ``[b](nope.md)`` `<a href="nope.md">` `[r]: nope.md` then [ok](Alpha)' in text
    assert '<a href="nope.md">x</a>' in text and "[q](gone.md)" in text and "[after](Alpha)" in text


@pytest.mark.parametrize(
    ("body", "kept", "rewritten"),
    [
        ("``a`b[x](nope.md)`` [ok](alpha.md)", ["``a`b[x](nope.md)``"], ["[ok](Alpha)"]),
        ("`` [ok](alpha.md)", [], ["[ok](Alpha)"]),
        ("`a [ok](alpha.md)", [], ["[ok](Alpha)"]),
        ("```a`` [ok](alpha.md)", [], ["[ok](Alpha)"]),
        ("``a` [x](nope.md) `b`` [ok](alpha.md)", ["``a` [x](nope.md) `b``"], ["[ok](Alpha)"]),
        ("\\`[ok](alpha.md)`", [], ["[ok](Alpha)"]),
        ("``` bad`info\n[l](alpha.md)\n", [], ["[l](Alpha)"]),
        ("~~~ ok`info\n[l](nope.md)\n~~~\n[m](alpha.md)\n", ["[l](nope.md)"], ["[m](Alpha)"]),
        (
            "```\n[a](nope.md)\n``\n[b](nope.md)\n`````\n[c](alpha.md)\n",
            ["[a](nope.md)", "[b](nope.md)"],
            ["[c](Alpha)"],
        ),
        (
            "```\n~~~\n[a](nope.md)\n``` x\n[b](nope.md)\n```  \n[c](alpha.md)\n",
            ["[a](nope.md)"],
            ["[c](Alpha)"],
        ),
        (
            "    ```\n[a](alpha.md)\n   ```\n[b](nope.md)\n   ```\n[c](alpha.md)\n",
            ["[b](nope.md)"],
            ["[a](Alpha)", "[c](Alpha)"],
        ),
        ("> ```\n> [x](nope.md)\n> ```\n\n[ok](alpha.md)\n", ["[x](nope.md)"], ["[ok](Alpha)"]),
        ("- ```\n  [x](nope.md)\n  ```\n- [ok](alpha.md)\n", ["[x](nope.md)"], ["[ok](Alpha)"]),
        ("1. ```\n   [x](nope.md)\n   ```\n2. [ok](alpha.md)\n", ["[x](nope.md)"], ["[ok](Alpha)"]),
        ("para\n\n    [x](nope.md)\n\n[ok](alpha.md)\n", ["    [x](nope.md)"], ["[ok](Alpha)"]),
        ("para\n\n\t[x](nope.md)\n\n[ok](alpha.md)\n", ["\t[x](nope.md)"], ["[ok](Alpha)"]),
        ("para\n    [x](alpha.md)\n", [], ["    [x](Alpha)"]),
        ("> [r]: alpha.md\n", [], ["> [r]: Alpha"]),
    ],
)
def test_commonmark_code_spans_fences_and_containers(
    tmp_path: Path, body: str, kept: list[str], rewritten: list[str]
) -> None:
    text = render_home(tmp_path, body)
    for fragment in kept + rewritten:
        assert fragment in text, fragment


@pytest.mark.parametrize("body", ["- > ```\n  > [x](nope.md)\n  > ```\n", "1. > ~~~\n   > [x](nope.md)\n"])
def test_fence_inside_quote_inside_list_is_refused_with_location(tmp_path: Path, body: str) -> None:
    repo = make_repo(tmp_path, {"home.md": f"# H\n\n{body}", "alpha.md": "# A\n"})
    with pytest.raises(wb.WikiError, match=r"docs/home\.md: line 3"):
        wb.render(make_config(repo))


# ---------------------------------------------------------------------------
# --check drift mode (zero side effects)
# ---------------------------------------------------------------------------


def test_check_without_out_validates_with_zero_writes(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    before = sorted(p.relative_to(repo) for p in repo.rglob("*"))
    rc = wb.main(["--check", "--commit", SHA], root=repo, env={})
    assert rc == 0
    assert sorted(p.relative_to(repo) for p in repo.rglob("*")) == before


def test_check_with_out_passes_on_clean_tree_and_detects_all_drift_kinds(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    out = repo / "wiki-out"
    assert wb.main(["--out", str(out), "--commit", SHA], root=repo, env={}) == 0
    before = snapshot(out)

    # Exact match passes with zero side effects.
    assert wb.main(["--check", "--out", str(out), "--commit", SHA], root=repo, env={}) == 0
    assert snapshot(out) == before

    # Modified file fails.
    (out / "Home.md").write_text("hand edited\n", encoding="utf-8")
    with pytest.raises(wb.WikiError, match=r"out of date.*Home\.md"):
        wb.check(make_config(repo, out=out))

    # Restored, then missing file fails.
    (out / "Home.md").write_bytes(before["Home.md"])
    (out / "Zed.md").unlink()
    with pytest.raises(wb.WikiError, match=r"out of date.*Zed\.md"):
        wb.check(make_config(repo, out=out))

    # Restored, then stray file fails.
    (out / "Zed.md").write_bytes(before["Zed.md"])
    (out / "Extra.md").write_text("stray\n", encoding="utf-8")
    with pytest.raises(wb.WikiError, match=r"out of date.*Extra\.md"):
        wb.check(make_config(repo, out=out))
    (out / "Extra.md").unlink()

    # Missing, tampered, or symlinked ownership record fails check() closed (Daybreak W6).
    record = repo / ".wiki-out.wiki_build"
    saved_record = record.read_bytes()
    record.unlink()
    with pytest.raises(wb.WikiError, match="ownership record"):
        wb.check(make_config(repo, out=out))
    record.write_bytes(saved_record.replace(b"Zed.md ", b"Zed.md 0", 1))
    with pytest.raises(wb.WikiError, match="ownership record"):
        wb.check(make_config(repo, out=out))
    record.unlink()
    record.symlink_to(out / "Home.md")
    with pytest.raises(wb.WikiError, match="ownership record"):
        wb.check(make_config(repo, out=out))
    record.unlink()
    record.write_bytes(saved_record)
    assert wb.main(["--check", "--out", str(out), "--commit", SHA], root=repo, env={}) == 0


def test_check_refuses_missing_or_hostile_out_without_creating_anything(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    missing = repo / "never-created"
    with pytest.raises(wb.WikiError, match="does not exist"):
        wb.check(make_config(repo, out=missing))
    assert not missing.exists()

    # Hidden file, symlink, and FIFO inside --out are refused by --check.
    out = repo / "wiki-out"
    wb.generate(make_config(repo, out=out))
    (out / ".secret").write_text("x", encoding="utf-8")
    with pytest.raises(wb.WikiError, match="hidden entry"):
        wb.check(make_config(repo, out=out))
    (out / ".secret").unlink()

    (out / "Link.md").symlink_to("/etc/passwd")
    with pytest.raises(wb.WikiError, match="symbolic link"):
        wb.check(make_config(repo, out=out))
    (out / "Link.md").unlink()

    os.mkfifo(out / "Pipe.md")
    with pytest.raises(wb.WikiError, match="non-regular"):
        wb.check(make_config(repo, out=out))
    (out / "Pipe.md").unlink()


# ---------------------------------------------------------------------------
# Confinement, symlinks, FIFOs, TOCTOU swaps, ownership record, and limits
# ---------------------------------------------------------------------------


def test_out_path_confinement_refuses_escapes_and_source_overlap(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    for bad in (
        tmp_path / "elsewhere",
        repo,
        repo.parent,
        repo / ".." / "x",
        repo / "docs",
        repo / "docs" / "nested",
        repo / ".git",
        Path("../escape"),
        Path("-bad"),
    ):
        with pytest.raises(wb.WikiError):
            wb.generate(make_config(repo, out=bad))
    assert not (tmp_path / "elsewhere").exists() and not (tmp_path / "x").exists()


def test_out_symlink_and_non_directory_and_foreign_files_refused(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    outside = tmp_path / "outside"
    outside.mkdir()
    link = repo / "wiki-out"
    link.symlink_to(outside)
    with pytest.raises(wb.WikiError, match="symbolic link"):
        wb.generate(make_config(repo, out=link))
    assert list(outside.iterdir()) == []
    link.unlink()

    file_target = repo / "not-a-dir"
    file_target.write_text("file", encoding="utf-8")
    with pytest.raises(wb.WikiError, match="not a directory"):
        wb.generate(make_config(repo, out=file_target))

    mine = repo / "precious"
    mine.mkdir()
    (mine / "keep.txt").write_text("keep", encoding="utf-8")
    with pytest.raises(wb.WikiError, match="not written by wiki_build"):
        wb.generate(make_config(repo, out=mine))
    assert (mine / "keep.txt").read_text(encoding="utf-8") == "keep"


def test_ownership_record_protects_foreign_edited_tampered_and_symlinked_outputs(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    got = run_build(repo)
    assert [p.name for p in (repo / "wiki-out").iterdir() if p.name.startswith(".")] == []
    assert (repo / ".wiki-out.wiki_build").is_file()
    # Output directory, generated files, and ownership record use owner-only modes (CodeQL alert #136).
    assert (os.stat(repo / "wiki-out").st_mode & 0o077) == 0
    assert (os.stat(repo / "wiki-out" / "Home.md").st_mode & 0o077) == 0
    assert (os.stat(repo / ".wiki-out.wiki_build").st_mode & 0o077) == 0

    # Extra file stops regeneration.
    (repo / "wiki-out" / "Stale.md").write_text("hand", encoding="utf-8")
    with pytest.raises(wb.WikiError, match="not written by wiki_build"):
        wb.generate(make_config(repo))
    (repo / "wiki-out" / "Stale.md").unlink()

    # Hand-edited generated file stops regeneration.
    (repo / "wiki-out" / "Zed.md").write_text("edited", encoding="utf-8")
    with pytest.raises(wb.WikiError, match="changed since"):
        wb.generate(make_config(repo))

    # Deleted owned page while other pages remain also stops regeneration (Daybreak W2).
    (repo / "wiki-out" / "Zed.md").unlink()
    with pytest.raises(wb.WikiError, match=r"Zed\.md missing since"):
        wb.generate(make_config(repo))
    assert (repo / "wiki-out" / "Home.md").exists()

    # Deleting every generated page while leaving the ownership record also stops regeneration (Daybreak W2 R2).
    emptied_repo = make_repo(tmp_path / "emptied")
    run_build(emptied_repo)
    for page in (emptied_repo / "wiki-out").iterdir():
        page.unlink()
    assert (emptied_repo / ".wiki-out.wiki_build").is_file()
    with pytest.raises(wb.WikiError, match="ownership record already exists"):
        wb.generate(make_config(emptied_repo))
    assert list((emptied_repo / "wiki-out").iterdir()) == []

    # Restore exact content, then tamper with record.
    (repo / "wiki-out" / "Zed.md").write_text(got["Zed.md"], encoding="utf-8")
    record = repo / ".wiki-out.wiki_build"
    record.write_text(record.read_text(encoding="utf-8").replace("Zed.md ", "Zed.md 0", 1), encoding="utf-8")
    with pytest.raises(wb.WikiError, match="not written by wiki_build"):
        wb.generate(make_config(repo))

    # Symlinked output file cannot write through to victim.
    repo2 = make_repo(tmp_path / "r2")
    run_build(repo2)
    victim = tmp_path / "victim.txt"
    victim.write_text("untouched", encoding="utf-8")
    (repo2 / "wiki-out" / "Zed.md").unlink()
    (repo2 / "wiki-out" / "Zed.md").symlink_to(victim)
    with pytest.raises(wb.WikiError, match="not written by wiki_build"):
        wb.generate(make_config(repo2))
    assert victim.read_text(encoding="utf-8") == "untouched"

    # Symlinked or directory ownership record is refused.
    repo3 = make_repo(tmp_path / "r3")
    readme = repo3 / "README.md"
    readme.write_bytes(b"# precious\n")
    (repo3 / ".wiki-out.wiki_build").symlink_to(readme)
    with pytest.raises(wb.WikiError, match="ownership record"):
        wb.generate(make_config(repo3))
    assert readme.read_bytes() == b"# precious\n"

    repo4 = make_repo(tmp_path / "r4")
    (repo4 / ".wiki-out.wiki_build").mkdir()
    with pytest.raises(wb.WikiError, match="ownership record"):
        wb.generate(make_config(repo4))


def test_symlinks_and_non_regular_source_entries_are_refused(tmp_path: Path) -> None:
    secret = tmp_path / "secret.md"
    secret.write_text("# Secret\nTOP-SECRET\n", encoding="utf-8")

    # Symlinked page
    r1 = make_repo(tmp_path / "r1")
    (r1 / "docs" / "leak.md").symlink_to(secret)
    with pytest.raises(wb.WikiError, match="symbolic link"):
        wb.generate(make_config(r1))
    assert not (r1 / "wiki-out").exists()

    # Symlinked subdirectory in docs/
    r2 = make_repo(tmp_path / "r2")
    outside = tmp_path / "outside"
    outside.mkdir()
    (r2 / "docs" / "linked").symlink_to(outside, target_is_directory=True)
    with pytest.raises(wb.WikiError, match="symbolic link"):
        wb.generate(make_config(r2))

    # Symlinked unpublished file inside subdir
    r3 = make_repo(tmp_path / "r3")
    (r3 / "docs" / "sub").mkdir()
    (r3 / "docs" / "sub" / "l.md").symlink_to(secret)
    with pytest.raises(wb.WikiError, match="symbolic link"):
        wb.generate(make_config(r3))

    # Symlinked docs directory itself
    r4 = tmp_path / "r4"
    r4.mkdir()
    (r4 / "docs").symlink_to(r1 / "docs", target_is_directory=True)
    with pytest.raises(wb.WikiError, match="symbolic link"):
        wb.generate(make_config(r4))

    # Pre-existing FIFO named *.md does not hang and is refused
    r5 = make_repo(tmp_path / "r5")
    os.mkfifo(r5 / "docs" / "pipe.md")
    with pytest.raises(wb.WikiError, match="not a regular file"):
        wb.generate(make_config(r5))

    # Directory named *.md is refused
    r6 = make_repo(tmp_path / "r6")
    (r6 / "docs" / "folder.md").mkdir()
    with pytest.raises(wb.WikiError, match="not a regular file"):
        wb.generate(make_config(r6))

    # Link target outside docs/ that is a symlink or FIFO is refused
    r7 = home_with(tmp_path / "r7", "[link](../ext.txt)")
    (r7 / "ext.txt").symlink_to(secret)
    with pytest.raises(wb.WikiError, match="symbolic link"):
        wb.render(make_config(r7))

    r8 = home_with(tmp_path / "r8", "[pipe](../ext.fifo)")
    os.mkfifo(r8 / "ext.fifo")
    with pytest.raises(wb.WikiError, match="not a regular file"):
        wb.render(make_config(r8))


def test_toctou_swaps_on_output_and_source_cannot_redirect_or_leak(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # 1. Swap --out dir for symlink after checks
    r1 = make_repo(tmp_path / "r1")
    (r1 / "wiki-out").mkdir()
    ext1 = make_external(tmp_path / "e1", nested=False)
    before1 = snapshot(ext1)

    def swap_out() -> None:
        (r1 / "wiki-out").rename(r1 / "moved")
        (r1 / "wiki-out").symlink_to(ext1, target_is_directory=True)

    monkeypatch.setattr(wb, "_after_checks", swap_out)
    with pytest.raises(wb.WikiError, match="changed while"):
        wb.generate(make_config(r1))
    assert snapshot(ext1) == before1

    # 2. Swap parent dir of --out for symlink after checks
    r2 = make_repo(tmp_path / "r2")
    (r2 / "sub" / "wiki-out").mkdir(parents=True)
    ext2 = make_external(tmp_path / "e2", nested=True)
    before2 = snapshot(ext2)

    def swap_parent() -> None:
        (r2 / "sub").rename(r2 / "sub_moved")
        (r2 / "sub").symlink_to(ext2, target_is_directory=True)

    monkeypatch.setattr(wb, "_after_checks", swap_parent)
    with pytest.raises(wb.WikiError, match="changed while"):
        wb.generate(make_config(r2, out=r2 / "sub" / "wiki-out"))
    assert snapshot(ext2) == before2

    # 3. Swap ownership record for symlink after checks: atomic replace does not overwrite victim
    r3 = make_repo(tmp_path / "r3")
    readme = r3 / "README.md"
    readme.write_bytes(b"# readme\n")
    monkeypatch.setattr(wb, "_after_checks", lambda: (r3 / ".wiki-out.wiki_build").symlink_to(readme))
    wb.generate(make_config(r3))
    assert readme.read_bytes() == b"# readme\n"
    assert not (r3 / ".wiki-out.wiki_build").is_symlink()
    monkeypatch.setattr(wb, "_after_checks", lambda: None)

    # 4. Swap source file for symlink after listing
    r4 = make_repo(tmp_path / "r4")
    outside = tmp_path / "outside_src"
    outside.mkdir()
    (outside / "home.md").write_text("# H\nOUTSIDE-SECRET\n", encoding="utf-8")

    def swap_src_file() -> None:
        (r4 / "docs" / "home.md").unlink()
        (r4 / "docs" / "home.md").symlink_to(outside / "home.md")

    monkeypatch.setattr(wb, "_after_listing", swap_src_file)
    with pytest.raises(wb.WikiError, match=r"home\.md"):
        wb.generate(make_config(r4))
    assert not (r4 / "wiki-out").exists()

    # 5. Swap docs/ directory for symlink after listing
    r5 = make_repo(tmp_path / "r5")

    def swap_docs_dir() -> None:
        (r5 / "docs").rename(r5 / "docs_moved")
        (r5 / "docs").symlink_to(outside, target_is_directory=True)

    monkeypatch.setattr(wb, "_after_listing", swap_docs_dir)
    with pytest.raises(wb.WikiError, match="changed while"):
        wb.generate(make_config(r5))

    # 6. Swap source file for FIFO after listing (must not hang)
    r6 = make_repo(tmp_path / "r6")

    def swap_fifo() -> None:
        (r6 / "docs" / "alpha.md").unlink()
        os.mkfifo(r6 / "docs" / "alpha.md")

    monkeypatch.setattr(wb, "_after_listing", swap_fifo)
    with pytest.raises(wb.WikiError, match=r"alpha\.md"):
        wb.generate(make_config(r6))


def test_size_file_count_nul_utf8_and_filename_limits(tmp_path: Path) -> None:
    # Oversized single file
    r1 = make_repo(tmp_path / "size", {"home.md": "# H\n" + ("a" * 500)})
    with pytest.raises(wb.WikiError, match="file size limit"):
        wb.render(make_config(r1, max_file_bytes=200))

    # Oversized total tree
    r2 = make_repo(tmp_path / "total", {"home.md": "# H\n" + ("a" * 150), "alpha.md": "# A\n" + ("b" * 150)})
    with pytest.raises(wb.WikiError, match="total size limit"):
        wb.render(make_config(r2, max_file_bytes=200, max_total_bytes=250))

    # Too many files
    r3 = make_repo(tmp_path / "count", {"home.md": "# H\n", "a.md": "# A\n", "b.md": "# B\n"})
    with pytest.raises(wb.WikiError, match="maximum file count"):
        wb.render(make_config(r3, max_files=2))

    # NUL byte refused
    r4 = make_repo(tmp_path / "nul", {"home.md": "# H\n"})
    (r4 / "docs" / "home.md").write_bytes(b"# H\nhello\x00world\n")
    with pytest.raises(wb.WikiError, match="NUL byte"):
        wb.render(make_config(r4))

    # Non-UTF-8 bytes refused
    r5 = make_repo(tmp_path / "utf8", {"home.md": "# H\n"})
    (r5 / "docs" / "home.md").write_bytes(b"# H\n\xff\xfe\n")
    with pytest.raises(wb.WikiError, match="cannot read"):
        wb.render(make_config(r5))

    # Line over MAX_LINE refused both in and out of fences
    for idx, body in enumerate(("x" * 20_001, "```\n" + "x" * 20_001 + "\n```")):
        r6 = make_repo(tmp_path / f"line_{idx}", {"home.md": f"# H\n{body}\n"})
        with pytest.raises(wb.WikiError, match="longer than 20000"):
            wb.render(make_config(r6))


@pytest.mark.parametrize(
    "name",
    [
        "my page.md",
        "a#b.md",
        "a?b.md",
        "a%20b.md",
        "_side.md",
        "_Footer.md",
        ".hidden.md",
        "cafe\u00e9.md",
        ("a" * 198) + ".md",
    ],
)
def test_hostile_filenames_are_refused(tmp_path: Path, name: str) -> None:
    repo = make_repo(tmp_path)
    (repo / "docs" / name).write_text("# X\n", encoding="utf-8")
    with pytest.raises(wb.WikiError, match="file name"):
        wb.generate(make_config(repo))


def test_case_insensitive_filename_collisions_are_refused(tmp_path: Path) -> None:
    for pair in ({"home.md": "# H\n", "foo.md": "# a\n", "FOO.md": "# b\n"}, {"home.md": "# H\n", "Home.md": "# H2\n"}):
        repo = make_repo(tmp_path / str(abs(hash(tuple(sorted(pair))))), pair)
        with pytest.raises(wb.WikiError, match="ignoring case"):
            wb.generate(make_config(repo))
        assert not (repo / "wiki-out").exists()


# ---------------------------------------------------------------------------
# Config, environment, CLI exit codes, determinism, and linear-time bounds
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("bad_sha", ["abcd", "0123456", "a" * 39, "a" * 41, "", "g" * 40, "main; rm -rf /"])
def test_invalid_commit_refused(tmp_path: Path, bad_sha: str) -> None:
    repo = make_repo(tmp_path)
    with pytest.raises(wb.WikiError, match="40"):
        wb.render(make_config(repo, commit=bad_sha))


@pytest.mark.parametrize(
    "bad_url",
    [
        "",
        "http://github.com/org/repo",
        "https://user:pass@github.com/org/repo",
        "https://github.com/only-one",
        "https://github.com/org/repo/extra",
        "https://github.com/org/repo/a/b",
        "https://github.com/org/repo/extra/",
        f"https://{'a' * 500}.example.com/org/repo",
        "https://github.com/org/repo" + ("/" * 512),
        "https://github.com/org/repo?x=1",
        "https://github.com/org/repo#frag",
        "https://github.com/../repo",
        "https://github.com/org/repo\nX",
    ],
)
def test_invalid_repo_url_refused(tmp_path: Path, bad_url: str) -> None:
    repo = make_repo(tmp_path)
    with pytest.raises(wb.WikiError, match="--repo-url"):
        wb.render(make_config(repo, repo_url=bad_url))


def test_valid_two_segment_repo_url_normalized() -> None:
    assert wb.validate_repo_url("https://github.com/org/repo") == "https://github.com/org/repo"
    assert wb.validate_repo_url("https://github.com/org/repo/") == "https://github.com/org/repo"


@pytest.mark.parametrize(
    "bad_branch",
    ["", "-main", "/main", "main/", "main.lock", "a..b", "a//b", "a@{b}", "a b", "a\nb", "a/.b", "a."],
)
def test_invalid_branch_refused(tmp_path: Path, bad_branch: str) -> None:
    repo = make_repo(tmp_path)
    with pytest.raises(wb.WikiError, match="--branch"):
        wb.render(make_config(repo, branch=bad_branch))


def test_uppercase_commit_is_normalized_to_lowercase(tmp_path: Path) -> None:
    repo = home_with(tmp_path, "[e](../examples/x.yaml)", {"examples/x.yaml": b"a: 1\n"})
    upper = "ABCDEF0123456789ABCDEF0123456789ABCDEF01"
    text = run_build(repo, commit=upper)["Home.md"]
    assert f"/blob/{upper.lower()}/examples/x.yaml" in text
    assert upper not in text and "at abcdef0." in text


def test_cli_reads_github_env_and_sanitizes_errors_and_exit_codes(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = home_with(tmp_path, "[e](../examples/x.yaml)", {"examples/x.yaml": b"a: 1\n"})
    env = {
        "GITHUB_SERVER_URL": "https://github.com",
        "GITHUB_REPOSITORY": "acme/widgets",
        "GITHUB_SHA": SHA,
    }
    assert wb.main(["--output", "wiki-out"], root=repo, env=env) == 0
    home = (repo / "wiki-out" / "Home.md").read_text(encoding="utf-8")
    assert f"https://github.com/acme/widgets/blob/{SHA}/examples/x.yaml" in home

    # Hostile GITHUB_SERVER_URL fails closed.
    bad_env = {
        "GITHUB_SERVER_URL": "http://evil.invalid",
        "GITHUB_REPOSITORY": "acme/widgets",
    }
    assert wb.main(["--check"], root=repo, env=bad_env) == 1
    assert "GITHUB_SERVER_URL" in capsys.readouterr().err

    # Control chars in error messages are sanitized.
    assert wb.main(["--check", "--branch", "bad\n::error::inject"], root=repo, env={}) == 1
    err = capsys.readouterr().err
    assert "\n::error::" not in err

    # Usage error exits 2 when run as a script without --out or --check.
    proc = subprocess.run(
        [sys.executable, "-I", str(SCRIPT)],
        cwd=repo,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert proc.returncode == 2


def test_output_is_deterministic_and_regenerating_removes_stale_pages(tmp_path: Path) -> None:
    repo = make_repo(tmp_path)
    first = run_build(repo)
    assert run_build(repo) == first
    (repo / "docs" / "alpha.md").unlink()
    second = run_build(repo)
    assert "Alpha.md" not in second and second["Zed.md"] == first["Zed.md"]


def test_pathological_20k_lines_finish_in_linear_time(tmp_path: Path) -> None:
    payloads = [
        "- " * 9_000,
        "> " * 9_000,
        "1. " * 6_000 + "[",
        "](" * 10_000,
        "[" * 15_000 + "](x",
        "`" * 10_000 + "a" * 10_000,
        "`a" * 10_000,
        "".join("`" * (i % 7 + 1) + "ab" for i in range(4_000))[:20_000],
        "[" + "\\]" * 9_990 + "]: x.md",
        "<a " + 'href="x" ' * 2_000,
        "[a](" + "(" * 19_990,
        "# " + "a " * 9_990,
    ]
    for idx, payload in enumerate(payloads):
        assert len(payload) <= wb.MAX_LINE
        repo = make_repo(tmp_path / f"p_{idx}", {"home.md": f"# H\n{payload}\n"})
        started = time.monotonic()
        with contextlib.suppress(wb.WikiError):
            wb.render(make_config(repo))
        assert time.monotonic() - started < 1.5, (idx, payload[:16])

    valid_long = make_repo(
        tmp_path / "long",
        {"home.md": "# H\n" + "[a](alpha.md) " * 1400 + "\n", "alpha.md": "# A\n"},
    )
    started = time.monotonic()
    text = run_build(valid_long)["Home.md"]
    assert time.monotonic() - started < 1.5 and text.count("(Alpha)") == 1400

    # Daybreak W1: mixed hundreds of Markdown links + hundreds of href= attrs stay linear.
    mixed_line = "[a](alpha.md) " * 400 + '<a href="alpha.md">x</a> ' * 400
    assert len(mixed_line) <= wb.MAX_LINE
    mixed_repo = make_repo(tmp_path / "mixed", {"home.md": f"# H\n{mixed_line}\n", "alpha.md": "# A\n"})
    started = time.monotonic()
    mixed_out = run_build(mixed_repo)["Home.md"]
    assert time.monotonic() - started < 1.5
    assert mixed_out.count("(Alpha)") == 400 and mixed_out.count('href="Alpha"') == 400


def test_multiline_html_attribute_at_column_zero_is_checked_and_rewritten(tmp_path: Path) -> None:
    """Daybreak W3: href=/src= at column 0 or split across lines cannot bypass link checks."""
    evil = home_with(tmp_path / "evil", '<a\nhref="javascript:alert(1)">x</a>')
    with pytest.raises(wb.WikiError, match="disallowed URL scheme"):
        wb.render(make_config(evil))

    split_evil = home_with(tmp_path / "split", '<a\nhref\n="javascript:alert(1)">x</a>')
    with pytest.raises(wb.WikiError, match="multi-line HTML attribute"):
        wb.render(make_config(split_evil))

    split_blank = home_with(tmp_path / "split_blank", '<a\nhref\n\n  = "javascript:alert(1)">x</a>')
    with pytest.raises(wb.WikiError, match="multi-line HTML attribute"):
        wb.render(make_config(split_blank))

    split_lone_eq = home_with(tmp_path / "split_lone", '<a\nhref\n=\n"javascript:alert(1)">x</a>')
    with pytest.raises(wb.WikiError, match="multi-line HTML attribute"):
        wb.render(make_config(split_lone_eq))

    split_quote = home_with(tmp_path / "split_quote", '> <a\n> href\n> =\n> "javascript:alert(1)">x</a>')
    with pytest.raises(wb.WikiError, match="multi-line HTML attribute"):
        wb.render(make_config(split_quote))

    ok = home_with(tmp_path / "ok", '<a\nhref="alpha.md#sec">x</a>')
    out = run_build(ok)["Home.md"]
    assert '<a\nhref="Alpha#sec">x</a>' in out

    setext = home_with(tmp_path / "setext", "Take action\n===========\n\nBody.\n")
    assert "Take action\n===========" in run_build(setext)["Home.md"]


def test_symlink_walk_bounds_non_markdown_entries(tmp_path: Path) -> None:
    """Daybreak W4: recursive symlink check caps total entries visited across non-Markdown subtrees."""
    repo = make_repo(tmp_path, {"home.md": "# H\n"})
    sub = repo / "docs" / "assets"
    sub.mkdir()
    for i in range(15):
        (sub / f"file_{i}.txt").write_text("x", encoding="utf-8")
    with pytest.raises(wb.WikiError, match="maximum entry count"):
        wb.render(make_config(repo, max_walk_entries=10))


def test_validation_errors_never_echo_credentials_in_urls_or_env(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Daybreak W5: userinfo credentials in WIKI_REPO_URL / --repo-url / GITHUB_SERVER_URL are never echoed."""
    repo = make_repo(tmp_path)
    secret = "SUPER_SECRET_CREDENTIAL_98765"
    bad_url = f"https://user:{secret}@example.com/org/repo"

    assert wb.main(["--check"], root=repo, env={"WIKI_REPO_URL": bad_url}) == 1
    captured = capsys.readouterr()
    assert secret not in captured.err and secret not in captured.out

    assert wb.main(["--check", "--repo-url", bad_url], root=repo, env={}) == 1
    captured = capsys.readouterr()
    assert secret not in captured.err and secret not in captured.out

    bad_server_env = {
        "GITHUB_SERVER_URL": f"https://user:{secret}@example.com",
        "GITHUB_REPOSITORY": "org/repo",
    }
    assert wb.main(["--check"], root=repo, env=bad_server_env) == 1
    captured = capsys.readouterr()
    assert secret not in captured.err and secret not in captured.out


def test_nested_link_inside_html_href_does_not_overlap_or_corrupt(tmp_path: Path) -> None:
    repo = home_with(tmp_path, '<a href="https://example.com/[x](alpha.md)">t</a> [ok](alpha.md)')
    out = run_build(repo)["Home.md"]
    assert '<a href="https://example.com/[x](alpha.md)">t</a> [ok](Alpha)' in out


def test_ownership_record_size_limit_covers_max_files_and_fails_closed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """PR #625 thread 5105382264: MAX_RECORD_BYTES covers worst-case MAX_FILES + _Sidebar.md and fails before write."""
    worst_case = {f"{'a' * 196}{i:04d}.md": "0" * 64 for i in range(wb.MAX_FILES)}
    worst_case["_Sidebar.md"] = "0" * 64
    record_bytes = wb._record_body(worst_case).encode("utf-8")
    assert len(record_bytes) <= wb.MAX_RECORD_BYTES
    assert wb.MAX_RECORD_BYTES == wb._record_size_limit(wb.MAX_FILES)

    # Exact max_files pages + _Sidebar.md with max-length filenames build, check, and regenerate cleanly.
    long_a = ("a" * 197) + ".md"
    long_b = ("b" * 197) + ".md"
    repo = make_repo(tmp_path / "max_len", {"home.md": "# H\n", long_a: "# A\n", long_b: "# B\n"})
    cfg = make_config(repo, max_files=3)
    wb.generate(cfg)
    wb.check(cfg)
    wb.generate(cfg)

    # If the serialized record ever exceeds the limit, generate() refuses before creating --out.
    repo_fail = make_repo(tmp_path / "fail_limit")
    monkeypatch.setattr(wb, "_record_size_limit", lambda _n: 50)
    with pytest.raises(wb.WikiError, match="ownership record exceeds"):
        wb.generate(make_config(repo_fail))
    assert not (repo_fail / "wiki-out").exists()


def test_total_size_cap_accounts_for_all_regular_files_under_source(tmp_path: Path) -> None:
    """PR #625 thread 5105382310: max_total_bytes sums non-Markdown and nested regular files under source."""
    # Nested non-Markdown asset pushes tree over cap.
    r1 = make_repo(tmp_path / "nested_asset", {"home.md": "# H\n"})
    (r1 / "docs" / "assets").mkdir()
    (r1 / "docs" / "assets" / "big.bin").write_bytes(b"x" * 300)
    with pytest.raises(wb.WikiError, match="total size limit"):
        wb.render(make_config(r1, max_total_bytes=250))

    # Top-level non-Markdown asset + page combined push tree over cap.
    r2 = make_repo(tmp_path / "combined", {"home.md": "# H\n" + ("a" * 146)})
    (r2 / "docs" / "pic.png").write_bytes(b"x" * 150)
    with pytest.raises(wb.WikiError, match="total size limit"):
        wb.render(make_config(r2, max_total_bytes=250))

    # Within cap: no double-counting of top-level pages (150B page + 50B asset <= 250B; rendered <= 250B).
    r3 = make_repo(tmp_path / "within", {"home.md": "# H\n" + ("a" * 146)})
    (r3 / "docs" / "assets").mkdir()
    (r3 / "docs" / "assets" / "small.bin").write_bytes(b"x" * 50)
    assert "Home.md" in wb.render(make_config(r3, max_total_bytes=250, include_notice=False))


def test_rendered_output_expansion_is_bounded_by_file_and_total_caps(tmp_path: Path) -> None:
    """Daybreak W7: link URL expansion cannot blow past max_file_bytes or max_total_bytes."""
    repo = home_with(
        tmp_path,
        "\n".join("[x](../f)" for _ in range(10)),
        {"f": b"ok\n"},
    )
    # Input home.md is ~104 bytes, but expanded blob URLs are ~900+ bytes.
    with pytest.raises(wb.WikiError, match="rendered output exceeds"):
        wb.generate(make_config(repo, max_file_bytes=400, max_total_bytes=2000, include_notice=False))
    assert not (repo / "wiki-out").exists()

    with pytest.raises(wb.WikiError, match="rendered output exceeds"):
        wb.generate(make_config(repo, max_file_bytes=2000, max_total_bytes=500, include_notice=False))
    assert not (repo / "wiki-out").exists()


# ---------------------------------------------------------------------------
# Issue #168: strict wiki.toml config and page-name rules (as-is, capitalize, map)
# ---------------------------------------------------------------------------


def _make_tree(tmp_path: Path, files: dict[str, str | bytes]) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    for rel, content in files.items():
        path = repo / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        if isinstance(content, bytes):
            path.write_bytes(content)
        else:
            path.write_text(content, encoding="utf-8")
    return repo


def test_wiki_toml_loads_from_root_subdir_and_dot_github(tmp_path: Path) -> None:
    toml_text = (
        'sources = ["docs"]\n'
        "recursive = false\n"
        'exclude = ["docs/draft.md"]\n\n'
        "[pages]\n"
        'rule = "as-is"\n'
        "drop_h1 = true\n"
        "strip_frontmatter = false\n"
        "include_notice = false\n"
    )
    for rel_cfg in ("wiki.toml", "docs/wiki.toml", ".github/wiki.toml"):
        repo = _make_tree(
            tmp_path / rel_cfg.replace("/", "_").replace(".", "dot_"),
            {
                rel_cfg: toml_text,
                "docs/Home.md": "---\ntitle: T\n---\n\n# Home\n\nSee [Guide](my-guide.md).\n",
                "docs/my-guide.md": "# Guide\n\nBody.\n",
                "docs/draft.md": "# Draft\n",
            },
        )
        rc = wb.main(["--config", rel_cfg, "--out", "wiki-out"], root=repo, env={})
        assert rc == 0
        out = {p.name: p.read_text(encoding="utf-8") for p in (repo / "wiki-out").iterdir()}
        assert set(out) == {"Home.md", "my-guide.md", "_Sidebar.md"}
        assert "title: T" in out["Home.md"]
        assert "# Home" not in out["Home.md"]
        assert "See [Guide](my-guide)." in out["Home.md"]
        assert not out["my-guide.md"].startswith("> Generated from")
        assert wb.main(["--config", rel_cfg, "--check", "--out", "wiki-out"], root=repo, env={}) == 0


@pytest.mark.parametrize(
    ("bad_toml", "match"),
    [
        ("", "'sources' is required"),
        ("sources = []\n", "non-empty list"),
        ('sources = "docs"\n', "non-empty list"),
        ("sources = [123]\n", "non-empty string"),
        ('sources = [""]\n', "non-empty string"),
        ('sources = ["docs", "docs"]\n', "duplicate source"),
        ('sources = ["docs", "docs/sub"]\n', "overlapping source"),
        ('sources = ["docs/"]\n', "canonical relative"),
        ('sources = ["./docs"]\n', "canonical relative"),
        ('sources = ["docs//sub"]\n', "canonical relative"),
        ('sources = ["../outside"]\n', "disallowed path"),
        ('sources = ["/etc"]\n', "normalized relative"),
        ('sources = [".git"]\n', "disallowed path"),
        ('sources = ["docs"]\nunknown_top = true\n', "unknown top-level"),
        ('sources = ["docs"]\nrecursive = 1\n', "must be a boolean"),
        ('sources = ["docs"]\nrecursive = "true"\n', "must be a boolean"),
        ('sources = ["docs"]\nexclude = "docs/a.md"\n', "must be a list"),
        ('sources = ["docs"]\nexclude = [""]\n', "non-empty string"),
        ('sources = ["docs"]\nexclude = [42]\n', "non-empty string"),
        ('sources = ["docs"]\npages = "bad"\n', "TOML table"),
        ('sources = ["docs"]\n[pages]\nunknown_nested = 1\n', "unknown key"),
        ('sources = ["docs"]\n[pages]\nrule = ""\n', "pages.rule"),
        ('sources = ["docs"]\n[pages]\nrule = "bogus"\n', "pages.rule"),
        ('sources = ["docs"]\n[pages]\nrule = 1\n', "pages.rule"),
        ('sources = ["docs"]\n[pages]\ndrop_h1 = "yes"\n', "must be a boolean"),
        ('sources = ["docs"]\n[pages]\nstrip_frontmatter = 0\n', "must be a boolean"),
        ('sources = ["docs"]\n[pages]\ninclude_notice = 1\n', "must be a boolean"),
        ('sources = ["docs"]\n[pages]\nrule = "map"\n', r"\[pages\.map\] is required"),
        ('sources = ["docs"]\n[pages]\nrule = "map"\n[pages.map]\n', r"\[pages\.map\] is required"),
        (
            'sources = ["docs"]\n[pages]\nrule = "as-is"\n[pages.map]\n"docs/home.md" = "Home"\n',
            "only allowed when pages.rule is 'map'",
        ),
        (
            'sources = ["docs"]\n[pages]\nrule = "map"\n[pages.map]\n"docs/home.md" = 123\n',
            "must be strings",
        ),
        (
            'sources = ["docs"]\n[pages]\nrule = "map"\n[pages.map.nested]\na = "b"\n',
            "must be strings",
        ),
        ('sources = ["docs"]\nsources = ["docs"]\n', "invalid TOML"),
        ("sources = [\n", "invalid TOML"),
    ],
)
def test_wiki_toml_rejects_unknown_keys_bad_types_and_invalid_toml(tmp_path: Path, bad_toml: str, match: str) -> None:
    repo = _make_tree(tmp_path, {"wiki.toml": bad_toml, "docs/home.md": "# H\n"})
    with pytest.raises(wb.WikiError, match=match):
        wb.load_wiki_config(repo, Path("wiki.toml"))


def test_wiki_toml_rejects_deep_nesting_nul_non_utf8_bare_cr_oversize_symlink_fifo_and_escapes(
    tmp_path: Path,
) -> None:
    # Deep nesting -> RecursionError wrapped as WikiError
    deep = "a = " + ("[" * 2000) + ("]" * 2000) + "\n"
    r_deep = _make_tree(tmp_path / "deep", {"wiki.toml": deep})
    with pytest.raises(wb.WikiError, match="invalid TOML"):
        wb.load_wiki_config(r_deep, Path("wiki.toml"))

    # NUL byte, non-UTF-8, bare CR
    r_bin = _make_tree(tmp_path / "bin", {"nul.toml": b'sources = ["docs"]\x00\n', "bad.toml": b"\xff\xfe\n"})
    (r_bin / "cr.toml").write_bytes(b'sources = ["docs"]\r\nfoo = 1\r')
    with pytest.raises(wb.WikiError, match="NUL byte"):
        wb.load_wiki_config(r_bin, Path("nul.toml"))
    with pytest.raises(wb.WikiError, match="UTF-8"):
        wb.load_wiki_config(r_bin, Path("bad.toml"))
    with pytest.raises(wb.WikiError, match="carriage return"):
        wb.load_wiki_config(r_bin, Path("cr.toml"))

    # Oversized config file
    r_big = _make_tree(tmp_path / "big", {"wiki.toml": 'sources = ["docs"]\n# ' + ("x" * 500) + "\n"})
    with pytest.raises(wb.WikiError, match="file size limit"):
        wb.load_wiki_config(r_big, Path("wiki.toml"), max_bytes=200)

    # Symlinked config file
    outside = tmp_path / "outside.toml"
    outside.write_text('sources = ["docs"]\n', encoding="utf-8")
    r_sym = _make_tree(tmp_path / "sym", {"docs/home.md": "# H\n"})
    (r_sym / "wiki.toml").symlink_to(outside)
    with pytest.raises(wb.WikiError, match="symbolic link"):
        wb.load_wiki_config(r_sym, Path("wiki.toml"))

    # Symlinked parent directory (.github -> outside dir)
    out_dir = tmp_path / "out_dir"
    out_dir.mkdir()
    (out_dir / "wiki.toml").write_text('sources = ["docs"]\n', encoding="utf-8")
    r_psym = _make_tree(tmp_path / "psym", {"docs/home.md": "# H\n"})
    (r_psym / ".github").symlink_to(out_dir, target_is_directory=True)
    with pytest.raises(wb.WikiError, match="symbolic link"):
        wb.load_wiki_config(r_psym, Path(".github/wiki.toml"))

    # FIFO config file (must not hang)
    r_fifo = _make_tree(tmp_path / "fifo", {"docs/home.md": "# H\n"})
    os.mkfifo(r_fifo / "wiki.toml")
    with pytest.raises(wb.WikiError, match="not a regular file"):
        wb.load_wiki_config(r_fifo, Path("wiki.toml"))

    # Directory named wiki.toml
    r_dir = _make_tree(tmp_path / "dir", {"docs/home.md": "# H\n"})
    (r_dir / "wiki.toml").mkdir()
    with pytest.raises(wb.WikiError, match="not a regular file"):
        wb.load_wiki_config(r_dir, Path("wiki.toml"))

    # Path escapes and disallowed hidden locations
    r_esc = _make_tree(tmp_path / "esc", {"docs/home.md": "# H\n"})
    for bad_cfg in (
        Path("../outside.toml"),
        outside,
        Path(".git/config"),
        Path(".secret/wiki.toml"),
        Path(".wiki.toml"),
        Path("-wiki.toml"),
        r_esc,
    ):
        with pytest.raises(wb.WikiError):
            wb.load_wiki_config(r_esc, bad_cfg)

    # --out overlapping --config is refused
    r_ov = _make_tree(tmp_path / "ov", {"wiki-out/wiki.toml": 'sources = ["docs"]\n', "docs/home.md": "# H\n"})
    assert wb.main(["--config", "wiki-out/wiki.toml", "--out", "wiki-out"], root=r_ov, env={}) == 1


def test_page_name_rules_as_is_capitalize_and_map(tmp_path: Path) -> None:
    # as-is preserves exact stem casing; requires Home.md (home.md stays lowercase 'home')
    r_asis = _make_tree(
        tmp_path / "asis",
        {
            "docs/Home.md": "# Home\n[g](getting-started.md) [r](README.md)\n",
            "docs/getting-started.md": "# Getting Started\n",
            "docs/README.md": "# Readme\n",
        },
    )
    out = wb.render(wb.BuildConfig(root=r_asis, page_name_rule="as-is", commit=SHA))
    assert set(out) == {"Home.md", "getting-started.md", "README.md", "_Sidebar.md"}
    assert "[g](getting-started) [r](README)" in out["Home.md"]

    r_asis_no_home = _make_tree(tmp_path / "asis_no_home", {"docs/home.md": "# H\n"})
    with pytest.raises(wb.WikiError, match="Home page is missing"):
        wb.render(wb.BuildConfig(root=r_asis_no_home, page_name_rule="as-is", commit=SHA))

    # capitalize maps home.md -> Home and lower-case stems to capitalized stems
    r_cap = _make_tree(
        tmp_path / "cap",
        {"docs/home.md": "# Home\n[g](getting-started.md)\n", "docs/getting-started.md": "# G\n"},
    )
    out_cap = wb.render(wb.BuildConfig(root=r_cap, page_name_rule="capitalize", commit=SHA))
    assert set(out_cap) == {"Home.md", "Getting-started.md", "_Sidebar.md"}
    assert "[g](Getting-started)" in out_cap["Home.md"]

    # map maps explicit repo-relative source paths -> wiki page names across subfolders
    r_map = _make_tree(
        tmp_path / "map",
        {
            "wiki.toml": (
                'sources = ["docs"]\n'
                "recursive = true\n"
                'exclude = ["docs/drafts/**"]\n\n'
                "[pages]\n"
                'rule = "map"\n\n'
                "[pages.map]\n"
                '"docs/index.md" = "Home"\n'
                '"docs/guides/setup.md" = "Install-Guide"\n'
                '"docs/ref/api.md" = "Reference-API"\n'
            ),
            "docs/index.md": '# Index\nSee [Setup](guides/setup.md#step-1 "Step 1") and [API](ref/api.md).\n',
            "docs/guides/setup.md": "# Setup\nBack to [Home](../index.md) or [Draft](../drafts/wip.md).\n",
            "docs/ref/api.md": "# API\nSee [Setup](../guides/setup.md).\n",
            "docs/drafts/wip.md": "# WIP\n",
        },
    )
    env = {"GITHUB_SERVER_URL": "https://forge.example", "GITHUB_REPOSITORY": "acme/docs", "GITHUB_SHA": SHA}
    assert wb.main(["--config", "wiki.toml", "--out", "wiki-out"], root=r_map, env=env) == 0
    got = {p.name: p.read_text(encoding="utf-8") for p in (r_map / "wiki-out").iterdir()}
    assert set(got) == {"Home.md", "Install-Guide.md", "Reference-API.md", "_Sidebar.md"}
    assert '[Setup](Install-Guide#step-1 "Step 1")' in got["Home.md"]
    assert "[API](Reference-API)" in got["Home.md"]
    assert "[Home](Home)" in got["Install-Guide.md"]
    assert f"[Draft](https://forge.example/acme/docs/blob/{SHA}/docs/drafts/wip.md)" in got["Install-Guide.md"]
    assert "[Setup](Install-Guide)" in got["Reference-API.md"]


def test_map_rule_rejects_collisions_missing_sources_unmapped_files_and_bad_names(tmp_path: Path) -> None:
    # Case-insensitive collision in pages.map
    r_col = _make_tree(
        tmp_path / "col",
        {
            "wiki.toml": (
                'sources = ["docs"]\n[pages]\nrule = "map"\n[pages.map]\n"docs/a.md" = "Setup"\n"docs/b.md" = "setup"\n'
            ),
            "docs/a.md": "# A\n",
            "docs/b.md": "# B\n",
        },
    )
    with pytest.raises(wb.WikiError, match="ignoring case"):
        wb.load_wiki_config(r_col, Path("wiki.toml"))

    # Missing mapped source file
    r_miss = _make_tree(
        tmp_path / "miss",
        {
            "wiki.toml": (
                'sources = ["docs"]\n[pages]\nrule = "map"\n[pages.map]\n'
                '"docs/home.md" = "Home"\n"docs/gone.md" = "Gone"\n'
            ),
            "docs/home.md": "# H\n",
        },
    )
    assert wb.main(["--config", "wiki.toml", "--check"], root=r_miss, env={}) == 1
    cfg_miss = wb.load_wiki_config(r_miss, Path("wiki.toml"))
    with pytest.raises(wb.WikiError, match="missing source"):
        wb.render(
            wb.BuildConfig(
                root=r_miss,
                sources=cfg_miss.sources,
                page_name_rule="map",
                page_map=cfg_miss.page_map,
            )
        )

    # Unmapped discovered source file fails closed
    r_unmap = _make_tree(
        tmp_path / "unmap",
        {
            "docs/home.md": "# H\n",
            "docs/extra.md": "# Extra\n",
        },
    )
    with pytest.raises(wb.WikiError, match="not listed in pages.map"):
        wb.render(
            wb.BuildConfig(
                root=r_unmap,
                page_name_rule="map",
                page_map={"docs/home.md": "Home"},
            )
        )

    # Mapped source that is also excluded, outside sources, in subdir with recursive=False, or invalid page name
    bad_configs = [
        (
            'sources = ["docs"]\nexclude = ["docs/a.md"]\n[pages]\nrule = "map"\n[pages.map]\n"docs/a.md" = "Home"\n',
            "excluded",
        ),
        (
            'sources = ["docs"]\n[pages]\nrule = "map"\n[pages.map]\n"other/home.md" = "Home"\n',
            "outside configured sources",
        ),
        (
            'sources = ["docs"]\nrecursive = false\n[pages]\nrule = "map"\n[pages.map]\n"docs/sub/home.md" = "Home"\n',
            "subdirectory while recursive is false",
        ),
        (
            'sources = ["docs"]\n[pages]\nrule = "map"\n[pages.map]\n"docs/home.md" = "Home.md"\n',
            r"\.md extension",
        ),
        (
            'sources = ["docs"]\n[pages]\nrule = "map"\n[pages.map]\n"docs/home.md" = "_Sidebar"\n',
            "not a valid wiki page name",
        ),
        (
            'sources = ["docs"]\n[pages]\nrule = "map"\n[pages.map]\n"docs/home.md" = "Has Space"\n',
            "not a valid wiki page name",
        ),
    ]
    for idx, (toml_body, match) in enumerate(bad_configs):
        repo = _make_tree(tmp_path / f"bad_map_{idx}", {"wiki.toml": toml_body, "docs/home.md": "# H\n"})
        with pytest.raises(wb.WikiError, match=match):
            wb.load_wiki_config(repo, Path("wiki.toml"))


# ---------------------------------------------------------------------------
# Issue #169: recursive source folders, exclude list, cross-folder links, security
# ---------------------------------------------------------------------------


def test_recursive_sources_cross_folder_links_and_exclude_blob_rewrites(tmp_path: Path) -> None:
    repo = _make_tree(
        tmp_path,
        {
            "docs/home.md": (
                "# Home\n\n"
                "- [Install](guides/install.md#prereqs)\n"
                '- [Topic](../extra/topic.md "Cross Source")\n'
                "- [Draft](drafts/wip.md#todo)\n"
                "- [Sample](configs/app.yaml)\n"
                "- [Root README](../README.md)\n"
            ),
            "docs/guides/install.md": (
                "# Install\n\n"
                'See [Other](../other/file.md#section "The File") and [Home](../home.md).\n'
                "Also [SingleGlob](../notes/skip.md) and [NestedKeep](../notes/sub/keep.md).\n"
                "Also [Wip](../a/wip/secret.md) and [Tmp](../tmp1.md).\n"
            ),
            "docs/other/file.md": "# Other File\n\nBack to [Install](../guides/install.md).\n",
            "docs/notes/skip.md": "# Skip\n",
            "docs/notes/sub/keep.md": "# Keep\n",
            "docs/drafts/wip.md": "# Draft WIP\n",
            "docs/drafts/weird name.md": "# Should be ignored because excluded\n",
            "docs/a/wip/secret.md": "# Excluded via **/wip/**\n",
            "docs/tmp1.md": "# Excluded via ?\n",
            "docs/configs/app.yaml": "mode: safe\n",
            "extra/topic.md": "# Topic\n\nSee [Other](../docs/other/file.md).\n",
            "README.md": "# Repo Root\n",
            "docs/_sidebar.md": (
                "## Start\n- [Home](home.md)\n- [Install](guides/install.md)\n- [Cross](../extra/topic.md)\n"
            ),
        },
    )
    cfg = wb.BuildConfig(
        root=repo,
        sources=(Path("docs"), Path("extra")),
        recursive=True,
        exclude=("docs/drafts", "docs/notes/*.md", "**/wip/**", "docs/tmp?.md"),
        commit=SHA,
        repo_url=REPO_URL,
    )
    out = wb.render(cfg)
    assert set(out) == {"Home.md", "Install.md", "File.md", "Keep.md", "Topic.md", "_Sidebar.md"}

    blob = f"{REPO_URL}/blob/{SHA}"
    assert "[Install](Install#prereqs)" in out["Home.md"]
    assert '[Topic](Topic "Cross Source")' in out["Home.md"]
    assert f"[Draft]({blob}/docs/drafts/wip.md#todo)" in out["Home.md"]
    assert f"[Sample]({blob}/docs/configs/app.yaml)" in out["Home.md"]
    assert f"[Root README]({blob}/README.md)" in out["Home.md"]

    assert '[Other](File#section "The File")' in out["Install.md"]
    assert "[Home](Home)" in out["Install.md"]
    assert f"[SingleGlob]({blob}/docs/notes/skip.md)" in out["Install.md"]
    assert "[NestedKeep](Keep)" in out["Install.md"]
    assert f"[Wip]({blob}/docs/a/wip/secret.md)" in out["Install.md"]
    assert f"[Tmp]({blob}/docs/tmp1.md)" in out["Install.md"]

    assert "[Other](File)" in out["Topic.md"]
    assert "- [Install](Install)" in out["_Sidebar.md"]
    assert "- [Cross](Topic)" in out["_Sidebar.md"]


def test_recursive_cross_folder_case_insensitive_collision_and_multiple_sidebars_refused(tmp_path: Path) -> None:
    r_col = _make_tree(
        tmp_path / "col",
        {
            "docs/home.md": "# H\n",
            "docs/a/setup.md": "# A\n",
            "docs/b/Setup.md": "# B\n",
        },
    )
    with pytest.raises(wb.WikiError, match="ignoring case"):
        wb.render(wb.BuildConfig(root=r_col, recursive=True, commit=SHA))

    r_sb = _make_tree(
        tmp_path / "sb",
        {
            "docs/home.md": "# H\n",
            "docs/_sidebar.md": "## A\n- [H](home.md)\n",
            "extra/t.md": "# T\n",
            "extra/_sidebar.md": "## B\n- [T](t.md)\n",
        },
    )
    with pytest.raises(wb.WikiError, match=r"multiple _sidebar\.md"):
        wb.render(wb.BuildConfig(root=r_sb, sources=(Path("docs"), Path("extra")), recursive=True, commit=SHA))


def test_recursive_walk_refuses_nested_symlinks_fifos_hidden_git_toctou_and_bounds(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    secret = tmp_path / "secret.md"
    secret.write_text("# Secret\n", encoding="utf-8")
    out_dir = tmp_path / "outside_dir"
    out_dir.mkdir()

    # Symlinked dir inside nested subfolder (even when excluded)
    r1 = _make_tree(tmp_path / "r1", {"docs/home.md": "# H\n", "docs/drafts/a.md": "# A\n"})
    (r1 / "docs" / "drafts" / "linkdir").symlink_to(out_dir, target_is_directory=True)
    with pytest.raises(wb.WikiError, match="symbolic link"):
        wb.render(wb.BuildConfig(root=r1, recursive=True, exclude=("docs/drafts/**",)))

    # Symlinked file inside nested subfolder
    r2 = _make_tree(tmp_path / "r2", {"docs/home.md": "# H\n", "docs/sub/a.md": "# A\n"})
    (r2 / "docs" / "sub" / "leak.md").symlink_to(secret)
    with pytest.raises(wb.WikiError, match="symbolic link"):
        wb.render(wb.BuildConfig(root=r2, recursive=True))

    # Non-.md FIFO inside nested subfolder (must not hang)
    r3 = _make_tree(tmp_path / "r3", {"docs/home.md": "# H\n", "docs/sub/a.md": "# A\n"})
    os.mkfifo(r3 / "docs" / "sub" / "pipe.dat")
    with pytest.raises(wb.WikiError, match="not a regular file"):
        wb.render(wb.BuildConfig(root=r3, recursive=True))

    # Hidden .git directory and .git gitlink file inside source tree
    r4 = _make_tree(tmp_path / "r4", {"docs/home.md": "# H\n", "docs/sub/.git/HEAD": "ref: refs/heads/x\n"})
    with pytest.raises(wb.WikiError, match=r"\.git"):
        wb.render(wb.BuildConfig(root=r4, recursive=True))

    r5 = _make_tree(tmp_path / "r5", {"docs/home.md": "# H\n", "docs/sub/.git": "gitdir: ../x\n"})
    with pytest.raises(wb.WikiError, match=r"\.git"):
        wb.render(wb.BuildConfig(root=r5, recursive=True))

    # Hidden directory inside source tree
    r6 = _make_tree(tmp_path / "r6", {"docs/home.md": "# H\n", "docs/sub/.hidden/a.md": "# A\n"})
    with pytest.raises(wb.WikiError, match="hidden directory"):
        wb.render(wb.BuildConfig(root=r6, recursive=True))

    # Max depth enforced across recursive walk
    r7 = _make_tree(tmp_path / "r7", {"docs/home.md": "# H\n", "docs/a/b/c/deep.md": "# Deep\n"})
    with pytest.raises(wb.WikiError, match="maximum directory depth"):
        wb.render(wb.BuildConfig(root=r7, recursive=True, max_dir_depth=3))

    # Cumulative max_files across multiple recursive sources
    r8 = _make_tree(
        tmp_path / "r8",
        {"docs/home.md": "# H\n", "docs/sub/a.md": "# A\n", "extra/b.md": "# B\n"},
    )
    with pytest.raises(wb.WikiError, match="maximum file count"):
        wb.render(wb.BuildConfig(root=r8, sources=(Path("docs"), Path("extra")), recursive=True, max_files=2))

    # Cumulative max_total_bytes across multiple recursive sources
    r9 = _make_tree(
        tmp_path / "r9",
        {"docs/home.md": "# H\n" + ("a" * 120), "extra/sub/b.md": "# B\n" + ("b" * 120)},
    )
    with pytest.raises(wb.WikiError, match="total size limit"):
        wb.render(wb.BuildConfig(root=r9, sources=(Path("docs"), Path("extra")), recursive=True, max_total_bytes=200))

    # TOCTOU swap of nested directory between Phase 1 listing and Phase 2 read
    r10 = _make_tree(tmp_path / "r10", {"docs/home.md": "# H\n", "docs/sub/a.md": "# A\n"})

    def swap_nested() -> None:
        (r10 / "docs" / "sub").rename(r10 / "docs" / "sub_moved")
        (r10 / "docs" / "sub").symlink_to(out_dir, target_is_directory=True)

    monkeypatch.setattr(wb, "_after_listing", swap_nested)
    with pytest.raises(wb.WikiError, match="changed while"):
        wb.render(wb.BuildConfig(root=r10, recursive=True))


@pytest.mark.parametrize(
    "bad_pat",
    [
        "",
        "/docs/a.md",
        "-docs/a.md",
        "docs/a/",
        "docs//a.md",
        "docs/../a.md",
        "./docs/a.md",
        "docs\\a.md",
        "docs/a\nb.md",
        "docs/a**b.md",
        "docs/*/*/*/*/*/*/*/*/*",
        "a" * 257,
    ],
)
def test_invalid_exclude_patterns_fail_closed(bad_pat: str) -> None:
    with pytest.raises(wb.WikiError):
        wb.validate_exclude_pattern(bad_pat)


def test_exclude_matcher_is_linear_time_under_adversarial_wildcards() -> None:
    # Worst-case wildcard shapes must finish in milliseconds (no regex backtracking).
    started = time.monotonic()
    for _ in range(200):
        assert not wb._match_segment("a" * 200 + "b", "*a*a*a*a*a*a*a*c")
        assert not wb._match_segments(("a",) * 30 + ("b",), ("**", "a", "**", "a", "**", "c"))
    assert time.monotonic() - started < 1.0


# ---------------------------------------------------------------------------
# Issue #172: zero hard-coded repo slugs/branches and strict env validation
# ---------------------------------------------------------------------------


def test_wiki_build_has_zero_hardcoded_repo_slugs_or_branch_names() -> None:
    source = SCRIPT.read_text(encoding="utf-8")
    tree = ast.parse(source, filename=str(SCRIPT))
    forbidden_substrings = (
        "chiefgyk3d",
        "git-your-ship-together",
        "scrum-around-and-find-out",
        "github.com",
    )
    forbidden_exact = {"main", "master"}
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant) and isinstance(node.value, str):
            lowered = node.value.lower()
            for token in forbidden_substrings:
                assert token not in lowered, f"hard-coded slug/host {token!r} found in literal {node.value!r}"
            assert lowered.strip() not in forbidden_exact, f"hard-coded branch name {node.value!r} found in literal"


def test_env_driven_repo_ref_and_sha_validation_and_hostile_rejection(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    repo = home_with(tmp_path, "[f](../examples/x.yaml)", {"examples/x.yaml": b"a: 1\n"})

    # 1. Valid GITHUB_SERVER_URL + GITHUB_REPOSITORY + GITHUB_REF_NAME (no SHA)
    env_ref = {
        "GITHUB_SERVER_URL": "https://forge.example:8443/",
        "GITHUB_REPOSITORY": "acme/widgets",
        "GITHUB_REF_NAME": "release/2.0",
    }
    assert wb.main(["--out", "wiki-ref"], root=repo, env=env_ref) == 0
    text_ref = (repo / "wiki-ref" / "Home.md").read_text(encoding="utf-8")
    assert "https://forge.example:8443/acme/widgets/blob/release/2.0/examples/x.yaml" in text_ref
    assert text_ref.startswith("> Generated from docs/home.md at an unknown commit.")

    # 2. CLI --owner + --repo + --server-url + --ref
    assert (
        wb.main(
            [
                "--out",
                "wiki-cli",
                "--server-url",
                "https://code.example",
                "--owner",
                "team-one",
                "--repo",
                "project.x",
                "--ref",
                "v1.2.3",
            ],
            root=repo,
            env={},
        )
        == 0
    )
    text_cli = (repo / "wiki-cli" / "Home.md").read_text(encoding="utf-8")
    assert "https://code.example/team-one/project.x/blob/v1.2.3/examples/x.yaml" in text_cli

    # 3. Missing env fails closed when blob URLs are needed (never defaults to main or any repo)
    assert wb.main(["--check"], root=repo, env={}) == 1
    assert "--repo-url" in capsys.readouterr().err

    assert (
        wb.main(
            ["--check"],
            root=repo,
            env={"GITHUB_SERVER_URL": "https://forge.example", "GITHUB_REPOSITORY": "acme/widgets"},
        )
        == 1
    )
    assert "--commit or --branch" in capsys.readouterr().err

    # 4. Pure intra-wiki build succeeds with completely empty env
    intra = make_repo(tmp_path / "intra", {"home.md": "# H\n[a](alpha.md)\n", "alpha.md": "# A\n"})
    assert wb.main(["--out", "wiki-out"], root=intra, env={}) == 0
    intra_home = (intra / "wiki-out" / "Home.md").read_text(encoding="utf-8")
    assert "[a](Alpha)" in intra_home and "at an unknown commit." in intra_home

    # 5. Hostile env vars fail closed EVEN on intra-wiki build and EVEN when partner var is absent
    hostile_envs = [
        {"GITHUB_REPOSITORY": "only-one-segment"},
        {"GITHUB_REPOSITORY": "a/b/c"},
        {"GITHUB_REPOSITORY": "../repo"},
        {"GITHUB_REPOSITORY": "org/.."},
        {"GITHUB_REPOSITORY": "org/.hidden"},
        {"GITHUB_REPOSITORY": "-org/repo"},
        {"GITHUB_REPOSITORY": "org/repo."},
        {"GITHUB_REPOSITORY": "   "},
        {"GITHUB_SERVER_URL": "http://insecure.example"},
        {"GITHUB_SERVER_URL": "https://user:secret@forge.example"},
        {"GITHUB_SERVER_URL": "https://forge.example:0"},
        {"GITHUB_SERVER_URL": "https://forge.example:70000"},
        {"GITHUB_SERVER_URL": "https://forge.example/extra/path"},
        {"GITHUB_SERVER_URL": "   "},
        {"GITHUB_REF_NAME": "../evil"},
        {"GITHUB_REF_NAME": "   "},
        {"GITHUB_SHA": SHA, "GITHUB_REF_NAME": "bad..ref"},
        {"GITHUB_SHA": "not-a-sha"},
        {"GITHUB_SHA": "   "},
        {"WIKI_REPO_URL": "   "},
    ]
    for bad_env in hostile_envs:
        assert wb.main(["--check"], root=intra, env=bad_env) == 1, bad_env
        err = capsys.readouterr().err
        assert "secret" not in err

    # 6. Partial or conflicting CLI owner/repo flags fail closed
    assert wb.main(["--check", "--owner", "acme"], root=intra, env={}) == 1
    assert wb.main(["--check", "--owner", "acme", "--repo", "widgets"], root=intra, env={}) == 1
    assert (
        wb.main(
            ["--check", "--repo-url", REPO_URL, "--owner", "acme", "--repo", "widgets"],
            root=intra,
            env={},
        )
        == 1
    )


def test_daybreak_r1_unknown_toml_keys_partial_env_dir_names_and_cli_source_canonical(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression tests for Daybreak Round 1 findings R1-1 through R1-4."""
    # R1-1: Unknown top-level and [pages] keys never echo secret-shaped key names in errors.
    secret_val = "SECRET_TOKEN_VALUE_4242"
    r_k1 = _make_tree(
        tmp_path / "r1_1_top",
        {"wiki.toml": f'sources = ["docs"]\n"token={secret_val}" = 1\n', "docs/home.md": "# H\n"},
    )
    assert wb.main(["--config", "wiki.toml", "--check"], root=r_k1, env={}) == 1
    captured = capsys.readouterr()
    assert "unknown top-level key" in captured.err
    assert secret_val not in captured.err and secret_val not in captured.out

    r_k2 = _make_tree(
        tmp_path / "r1_1_pages",
        {"wiki.toml": f'sources = ["docs"]\n[pages]\n"api_key={secret_val}" = 1\n', "docs/home.md": "# H\n"},
    )
    assert wb.main(["--config", "wiki.toml", "--check"], root=r_k2, env={}) == 1
    captured = capsys.readouterr()
    assert "unknown key" in captured.err
    assert secret_val not in captured.err and secret_val not in captured.out

    # R1-2: Partial GitHub environment fails closed even on intra-wiki builds.
    intra = make_repo(tmp_path / "r1_2", {"home.md": "# H\n[a](alpha.md)\n", "alpha.md": "# A\n"})
    assert wb.main(["--check"], root=intra, env={"GITHUB_SERVER_URL": "https://forge.example"}) == 1
    assert "GITHUB_REPOSITORY" in capsys.readouterr().err
    assert wb.main(["--check"], root=intra, env={"GITHUB_REPOSITORY": "acme/widgets"}) == 1
    assert "GITHUB_SERVER_URL" in capsys.readouterr().err
    assert wb.main(["--check", "--server-url", "https://forge.example"], root=intra, env={}) == 1
    assert "GITHUB_REPOSITORY" in capsys.readouterr().err

    # R1-3: Directory names with control characters or unsafe Markdown syntax cannot forge notice headings.
    r_ctrl_dir = _make_tree(tmp_path / "r1_3_ctrl", {"docs/home.md": "# H\n"})
    (r_ctrl_dir / "docs" / "a\n# Forged").mkdir()
    (r_ctrl_dir / "docs" / "a\n# Forged" / "evil.md").write_text("# Evil\n", encoding="utf-8")
    with pytest.raises(wb.WikiError, match="control character"):
        wb.render(wb.BuildConfig(root=r_ctrl_dir, recursive=True))

    r_space_dir = _make_tree(tmp_path / "r1_3_space", {"docs/home.md": "# H\n"})
    (r_space_dir / "docs" / "a # Forged").mkdir()
    (r_space_dir / "docs" / "a # Forged" / "evil.md").write_text("# Evil\n", encoding="utf-8")
    with pytest.raises(wb.WikiError, match="disallowed directory name"):
        wb.render(wb.BuildConfig(root=r_space_dir, recursive=True))

    # R1-4: CLI --source enforces canonical relative paths matching wiki.toml.
    r_src = _make_tree(tmp_path / "r1_4", {"docs/sub/home.md": "# H\n"})
    for bad_src in ("docs//sub", "./docs/sub", "docs/sub/"):
        assert wb.main(["--check", "--source", bad_src], root=r_src, env={}) == 1
        assert "canonical relative" in capsys.readouterr().err
    assert wb.main(["--check", "--source", "docs/sub"], root=r_src, env={}) == 0


def test_non_recursive_allows_nested_non_markdown_links_as_repo_urls_while_refusing_nested_md(
    tmp_path: Path,
) -> None:
    """PR #632 thread 5105676835: non-recursive mode rewrites nested non-page files to repo URLs."""
    repo = _make_tree(
        tmp_path / "non_rec",
        {
            "docs/home.md": (
                "# Home\n\n"
                "- [Config](nested/config.yaml#top)\n"
                "- [Dir](nested)\n"
                "- [Excluded](nested/excluded.md)\n"
                "![Diagram](nested/diagram.png)\n"
            ),
            "docs/nested/config.yaml": "mode: safe\n",
            "docs/nested/excluded.md": "# Excluded\n",
            "docs/nested/diagram.png": b"png",
        },
    )
    out = wb.render(
        wb.BuildConfig(
            root=repo,
            recursive=False,
            exclude=("docs/nested/excluded.md",),
            commit=SHA,
            repo_url=REPO_URL,
        )
    )
    home = out["Home.md"]
    assert f"[Config]({REPO_URL}/blob/{SHA}/docs/nested/config.yaml#top)" in home
    assert f"[Dir]({REPO_URL}/tree/{SHA}/docs/nested)" in home
    assert f"[Excluded]({REPO_URL}/blob/{SHA}/docs/nested/excluded.md)" in home
    assert f"![Diagram]({REPO_URL}/blob/{SHA}/docs/nested/diagram.png?raw=true)" in home

    # Missing repo URL or ref still fails closed for nested non-Markdown files.
    with pytest.raises(wb.WikiError, match="--repo-url"):
        wb.render(wb.BuildConfig(root=repo, recursive=False, exclude=("docs/nested/excluded.md",), commit=SHA))
    with pytest.raises(wb.WikiError, match="--commit or --branch"):
        wb.render(wb.BuildConfig(root=repo, recursive=False, exclude=("docs/nested/excluded.md",), repo_url=REPO_URL))

    # Non-excluded nested .md files remain rejected when recursive=False.
    repo_md = _make_tree(
        tmp_path / "non_rec_md",
        {
            "docs/home.md": "# Home\n[Sub](nested/unpublished.md)\n",
            "docs/nested/unpublished.md": "# Unpublished\n",
        },
    )
    with pytest.raises(wb.WikiError, match="not a wiki page"):
        wb.render(wb.BuildConfig(root=repo_md, recursive=False, commit=SHA, repo_url=REPO_URL))


def test_daybreak_v2_exclude_redaction_internal_dot_source_and_max_files_with_sidebar(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    """Regression tests for Daybreak v2 findings R2-2, R2-3, and R2-4."""
    # R2-2: Invalid exclude patterns never echo credential-shaped strings in CLI/API errors.
    secret = "EXCLUDE_SECRET_CRED_9911"
    r_exc = _make_tree(
        tmp_path / "r2_2",
        {
            "wiki.toml": f'sources = ["docs"]\nexclude = ["https://user:{secret}@host/path"]\n',
            "docs/home.md": "# H\n",
        },
    )
    assert wb.main(["--config", "wiki.toml", "--check"], root=r_exc, env={}) == 1
    captured = capsys.readouterr()
    assert "exclude pattern" in captured.err
    assert secret not in captured.err and secret not in captured.out

    assert wb.main(["--check", "--exclude", f"https://user:{secret}@host/path"], root=r_exc, env={}) == 1
    captured = capsys.readouterr()
    assert secret not in captured.err and secret not in captured.out

    # R2-3: Exact max_files pages PLUS grouped _sidebar.md passes generate() and check() cleanly
    # (ownership record is kept beside --out in parent_fd, so --out contains max_files + 1 entries).
    r_cap = _make_tree(
        tmp_path / "r2_3",
        {
            "docs/home.md": "# Home\n",
            "docs/a.md": "# A\n",
            "docs/b.md": "# B\n",
            "docs/_sidebar.md": "## Group\n- [Home](home.md)\n- [A](a.md)\n- [B](b.md)\n",
        },
    )
    cfg_cap = wb.BuildConfig(root=r_cap, out=r_cap / "wiki-out", commit=SHA, max_files=3)
    wb.generate(cfg_cap)
    assert len(list((r_cap / "wiki-out").iterdir())) == 4
    assert (r_cap / ".wiki-out.wiki_build").is_file()
    wb.check(cfg_cap)

    # R2-4: Internal '.' segments in CLI --source or wiki.toml sources fail closed.
    r_dot = _make_tree(tmp_path / "r2_4", {"docs/sub/home.md": "# H\n"})
    for bad_src in ("docs/./sub", "docs/.", "docs/sub/.", "./docs/sub"):
        assert wb.main(["--check", "--source", bad_src], root=r_dot, env={}) == 1
        assert "canonical relative" in capsys.readouterr().err
    (r_dot / "wiki.toml").write_text('sources = ["docs/./sub"]\n', encoding="utf-8")
    with pytest.raises(wb.WikiError, match="canonical relative"):
        wb.load_wiki_config(r_dot, Path("wiki.toml"))


def test_copilot_635_deepest_pages_map_entry_and_walk_per_file_size_cap(tmp_path: Path) -> None:
    """PR #635 threads 5105781920 and 5105781963: directory-depth parity in pages.map and walk max_file_bytes."""
    # Thread 5105781920: 32-component directory chain (docs + 31 subdirs) + leaf home.md (33 total segments) is valid;
    # 33-component directory chain + leaf (34 total segments) is rejected.
    max_dir_chain = "/".join(["docs", *(f"d{i}" for i in range(wb.MAX_DIR_DEPTH - 1))])
    deepest_file = f"{max_dir_chain}/home.md"
    r_depth = _make_tree(
        tmp_path / "depth_ok",
        {
            "wiki.toml": (
                f'sources = ["docs"]\nrecursive = true\n[pages]\nrule = "map"\n[pages.map]\n"{deepest_file}" = "Home"\n'
            ),
            deepest_file: "# Deepest Home\n",
        },
    )
    cfg = wb.load_wiki_config(r_depth, Path("wiki.toml"))
    out = wb.render(
        wb.BuildConfig(
            root=r_depth,
            sources=cfg.sources,
            recursive=cfg.recursive,
            page_name_rule=cfg.page_name_rule,
            page_map=cfg.page_map,
            commit=SHA,
        )
    )
    assert "Home.md" in out and "# Deepest Home" in out["Home.md"]

    too_deep_file = f"{max_dir_chain}/extra/home.md"
    r_too_deep = _make_tree(
        tmp_path / "depth_bad",
        {
            "wiki.toml": (
                'sources = ["docs"]\nrecursive = true\n[pages]\nrule = "map"\n'
                f'[pages.map]\n"{too_deep_file}" = "Home"\n'
            ),
            too_deep_file: "# Too Deep\n",
        },
    )
    with pytest.raises(wb.WikiError, match="depth bounds"):
        wb.load_wiki_config(r_too_deep, Path("wiki.toml"))

    # Thread 5105781963: Non-Markdown regular file exceeding max_file_bytes is rejected during the walk
    # even when total bytes remain under max_total_bytes (both recursive=False and recursive=True).
    r_bin = _make_tree(
        tmp_path / "bin_cap",
        {
            "docs/home.md": "# H\n",
            "docs/assets/large.bin": b"x" * 300,
        },
    )
    for rec in (False, True):
        with pytest.raises(wb.WikiError, match="file size limit"):
            wb.render(wb.BuildConfig(root=r_bin, recursive=rec, max_file_bytes=200, max_total_bytes=2000))
