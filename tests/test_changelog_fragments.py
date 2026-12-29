"""Contract and security tests for scripts/changelog_fragments.py (issue #461)."""

from __future__ import annotations

import importlib.util
import os
import stat
import subprocess
import sys
from pathlib import Path
from types import ModuleType

import pytest

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "changelog_fragments.py"
EM_DASH = "\u2014"


def _load_module() -> ModuleType:
    spec = importlib.util.spec_from_file_location("changelog_fragments", SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["changelog_fragments"] = mod
    spec.loader.exec_module(mod)
    return mod


CF = _load_module()


def run_cli(*args: str, env: dict[str, str] | None = None, cwd: Path | None = None) -> subprocess.CompletedProcess[str]:
    run_env = os.environ.copy()
    if env is not None:
        run_env.update(env)
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=cwd or REPO,
        env=run_env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )


def _git(repo: Path, *args: str) -> str:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "HOME": str(repo),
        "GIT_CONFIG_GLOBAL": "/dev/null",
        "GIT_CONFIG_SYSTEM": "/dev/null",
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_AUTHOR_NAME": "Test Author",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test Author",
        "GIT_COMMITTER_EMAIL": "test@example.com",
    }
    res = subprocess.run(
        ["git", *args],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert res.returncode == 0, f"git {args} failed: {res.stderr}"
    return res.stdout.strip()


def _init_git_repo(tmp_path: Path, *, with_origin: bool = False) -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    _git(repo, "init", "-b", "main")
    (repo / "README.md").write_text("# Demo\n", encoding="utf-8")
    (repo / "src").mkdir()
    (repo / "src" / "app.py").write_text("VALUE = 1\n", encoding="utf-8")
    (repo / "changelog.d").mkdir()
    (repo / "changelog.d" / "README.md").write_text("Put fragments here.\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Initial commit")
    if with_origin:
        bare = tmp_path / "origin.git"
        _git(tmp_path, "init", "--bare", str(bare))
        _git(repo, "remote", "add", "origin", str(bare))
        _git(repo, "push", "-u", "origin", "main")
    return repo


def _write_fragment(root: Path, name: str, content: str, *, subdir: str = "changelog.d") -> Path:
    d = root / subdir
    d.mkdir(parents=True, exist_ok=True)
    path = d / name
    path.write_text(content, encoding="utf-8")
    return path


# ---------------------------------------------------------------------------
# Hygiene: no em dashes, CLI help works
# ---------------------------------------------------------------------------


def test_script_has_no_em_dash_and_help_runs():
    assert EM_DASH not in SCRIPT.read_text(encoding="utf-8")
    res = run_cli("--help")
    assert res.returncode == 0
    assert EM_DASH not in res.stdout + res.stderr
    for subcmd in ("validate", "verify", "check-pr", "assemble", "release"):
        sub_res = run_cli(subcmd, "--help")
        assert sub_res.returncode == 0, sub_res.stderr
        assert EM_DASH not in sub_res.stdout + sub_res.stderr


# ---------------------------------------------------------------------------
# validate / verify
# ---------------------------------------------------------------------------


def test_validate_and_verify_accept_valid_fragments_and_ignored_files(tmp_path: Path):
    _write_fragment(tmp_path, "README.md", "# Ignored readme\n")
    _write_fragment(tmp_path, "TEMPLATE.md", "### Added\n\n- Example\n")
    _write_fragment(tmp_path, ".gitkeep", "")
    _write_fragment(
        tmp_path,
        "461.added.md",
        "### Added\n\n- Add shared changelog fragment tool.\n  Includes validate, check-pr, assemble, and release.\n",
    )
    _write_fragment(
        tmp_path,
        "462-security.md",
        "### Security\r\n\r\n- Refuse symlinks and path traversal.\r\n\r\n### Fixed\r\n\r\n- Handle CRLF.\r\n",
    )

    for cmd in ("validate", "verify"):
        res = run_cli(cmd, "--root", str(tmp_path), "--dir", "changelog.d/")
        assert res.returncode == 0, res.stderr
        assert "validated 2 changelog fragment(s)" in res.stdout


def test_validate_passes_when_dir_has_zero_fragments(tmp_path: Path):
    _write_fragment(tmp_path, ".gitkeep", "")
    res = run_cli("validate", "--root", str(tmp_path))
    assert res.returncode == 0, res.stderr
    assert "validated 0 changelog fragment(s)" in res.stdout


def test_validate_fails_when_dir_missing(tmp_path: Path):
    res = run_cli("validate", "--root", str(tmp_path))
    assert res.returncode == 1
    assert "does not exist" in res.stderr


@pytest.mark.parametrize(
    ("name", "content", "expected_error"),
    [
        ("empty.md", "", "fragment is empty"),
        ("spaces.md", "   \n\n", "content must appear under"),
        ("bad_cat.md", "### Unknown\n\n- Item.\n", "unknown category"),
        ("lower_cat.md", "### added\n\n- Item.\n", "unknown category"),
        ("h2.md", "## Added\n\n- Item.\n", "invalid heading"),
        ("h1.md", "# Added\n\n- Item.\n", "invalid heading"),
        ("h4.md", "#### Added\n\n- Item.\n", "invalid heading"),
        ("dup.md", "### Added\n\n- One.\n\n### Added\n\n- Two.\n", "duplicate section heading"),
        ("no_bullets.md", "### Fixed\n\n", "has no bullet items"),
        ("empty_bullet.md", "### Fixed\n\n-   \n", "bullet item must not be empty"),
        ("star_bullet.md", "### Fixed\n\n* Wrong marker.\n", "expected a '- ' bullet item"),
        ("prose.md", "### Fixed\n\nPlain paragraph.\n", "expected a '- ' bullet item"),
        ("before_heading.md", "- Bullet before heading.\n\n### Added\n\n- Ok.\n", "content must appear under"),
        ("cont_before_bullet.md", "### Added\n\n  Indented line.\n", "continuation line must follow"),
        ("ws_cont.md", "### Added\n\n- Ok.\n   \n", "whitespace-only continuation"),
        ("heading_inject.md", "### Added\n\n- Ok.\n## v9.9.9 (2026-01-01)\n", "invalid heading"),
        ("bidi.md", "### Added\n\n- Bad \u202e override.\n", "forbidden control or bidirectional"),
        ("bell.md", "### Added\n\n- Bad \x07 char.\n", "forbidden control or bidirectional"),
        ("esc.md", "### Added\n\n- Bad \x1b[31m ansi.\n", "forbidden control or bidirectional"),
        ("bare_cr.md", "### Added\n\n- Bad\rline.\n", "bare carriage return"),
    ],
)
def test_validate_rejects_invalid_fragment_content(tmp_path: Path, name: str, content: str, expected_error: str):
    _write_fragment(tmp_path, name, content)
    res = run_cli("validate", "--root", str(tmp_path))
    assert res.returncode == 1
    assert expected_error in res.stderr


@pytest.mark.parametrize(
    "bad_bytes",
    [
        b"### Added\n\n- NUL\x00byte.\n",
        b"### Added\n\n- Invalid UTF-8 \xff\xfe.\n",
    ],
)
def test_validate_rejects_binary_and_nul_bytes(tmp_path: Path, bad_bytes: bytes):
    d = tmp_path / "changelog.d"
    d.mkdir()
    (d / "bad.md").write_bytes(bad_bytes)
    res = run_cli("validate", "--root", str(tmp_path))
    assert res.returncode == 1


@pytest.mark.parametrize(
    "bad_name",
    [
        "not-markdown.txt",
        ".hidden.md",
        "-leading-dash.md",
        "two..dots.md",
        "has space.md",
        "unicode-\u00e9.md",
        "a" * 130 + ".md",
    ],
)
def test_validate_rejects_invalid_filenames(tmp_path: Path, bad_name: str):
    _write_fragment(tmp_path, bad_name, "### Added\n\n- Item.\n")
    res = run_cli("validate", "--root", str(tmp_path))
    assert res.returncode == 1
    assert "invalid fragment filename" in res.stderr


def test_validate_rejects_case_insensitive_filename_collision(tmp_path: Path):
    _write_fragment(tmp_path, "Feat.md", "### Added\n\n- One.\n")
    _write_fragment(tmp_path, "feat.md", "### Added\n\n- Two.\n")
    res = run_cli("validate", "--root", str(tmp_path))
    assert res.returncode == 1
    assert "collides case-insensitively" in res.stderr


def test_validate_rejects_oversized_fragment(tmp_path: Path):
    d = tmp_path / "changelog.d"
    d.mkdir()
    payload = "### Added\n\n- " + ("x" * CF.MAX_FRAGMENT_BYTES) + "\n"
    (d / "huge.md").write_text(payload, encoding="utf-8")
    res = run_cli("validate", "--root", str(tmp_path))
    assert res.returncode == 1
    assert "exceeds limit" in res.stderr


def test_validate_rejects_symlinks_dirs_and_fifos(tmp_path: Path):
    outside = tmp_path / "outside.md"
    outside.write_text("### Added\n\n- Outside.\n", encoding="utf-8")

    # 1. Symlink fragment
    d = tmp_path / "case_sym" / "changelog.d"
    d.mkdir(parents=True)
    (d / "link.md").symlink_to(outside)
    res = run_cli("validate", "--root", str(tmp_path / "case_sym"))
    assert res.returncode == 1
    assert "symlinks are refused" in res.stderr

    # 2. Dangling symlink fragment
    d2 = tmp_path / "case_dangling" / "changelog.d"
    d2.mkdir(parents=True)
    (d2 / "dangling.md").symlink_to(tmp_path / "does-not-exist.md")
    res2 = run_cli("validate", "--root", str(tmp_path / "case_dangling"))
    assert res2.returncode == 1
    assert "symlinks are refused" in res2.stderr

    # 3. Symlink masquerading as ignored README.md
    d3 = tmp_path / "case_ignored_sym" / "changelog.d"
    d3.mkdir(parents=True)
    (d3 / "README.md").symlink_to(outside)
    res3 = run_cli("validate", "--root", str(tmp_path / "case_ignored_sym"))
    assert res3.returncode == 1
    assert "ignored entry must be a regular file" in res3.stderr

    # 4. Symlink changelog.d directory
    r4 = tmp_path / "case_dir_sym"
    r4.mkdir()
    real_dir = tmp_path / "real_fragments"
    real_dir.mkdir()
    (real_dir / "1.md").write_text("### Added\n\n- Ok.\n", encoding="utf-8")
    (r4 / "changelog.d").symlink_to(real_dir)
    res4 = run_cli("validate", "--root", str(r4))
    assert res4.returncode == 1
    assert "contains a symlink" in res4.stderr

    # 5. Symlink --root itself
    root_link = tmp_path / "root_symlink"
    root_link.symlink_to(real_dir)
    res5 = run_cli("validate", "--root", str(root_link))
    assert res5.returncode == 2
    assert "must not be a symlink" in res5.stderr

    # 6. Subdirectory named like a fragment
    d6 = tmp_path / "case_subdir" / "changelog.d"
    (d6 / "nested.md").mkdir(parents=True)
    res6 = run_cli("validate", "--root", str(tmp_path / "case_subdir"))
    assert res6.returncode == 1
    assert "refused" in res6.stderr or "must be a regular file" in res6.stderr

    # 7. FIFO inside changelog.d (must refuse immediately without hanging!)
    d7 = tmp_path / "case_fifo" / "changelog.d"
    d7.mkdir(parents=True)
    os.mkfifo(d7 / "pipe.md")
    res7 = run_cli("validate", "--root", str(tmp_path / "case_fifo"))
    assert res7.returncode == 1
    assert "must be a regular file" in res7.stderr


@pytest.mark.parametrize("bad_dir", ["../outside", "/etc", "a/../../b", "a\\b", "changelog.d//sub", ""])
def test_validate_rejects_traversal_in_dir(tmp_path: Path, bad_dir: str):
    res = run_cli("validate", "--root", str(tmp_path), "--dir", bad_dir)
    assert res.returncode == 2


def test_validate_enforces_line_bullet_and_file_count_bounds(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    # Line limit
    many_lines = "### Added\n\n" + "\n".join(f"- Line {i}." for i in range(CF.MAX_LINES_PER_FRAGMENT + 5)) + "\n"
    with pytest.raises(CF.CheckFailure, match="exceeds maximum of .* lines"):
        CF.parse_fragment_bytes("many.md", many_lines.encode("utf-8"))

    # Bullet limit
    many_bullets = "### Added\n\n" + "\n".join(f"- Bullet {i}." for i in range(CF.MAX_BULLETS_PER_FRAGMENT + 1)) + "\n"
    with pytest.raises(CF.CheckFailure, match="exceeds maximum of .* bullet items"):
        CF.parse_fragment_bytes("bullets.md", many_bullets.encode("utf-8"))

    # Fragment count limit
    monkeypatch.setattr(CF, "MAX_FRAGMENTS", 2)
    for i in range(3):
        _write_fragment(tmp_path, f"{i}.md", "### Added\n\n- Item.\n")
    root_fd = CF.open_root_dir(tmp_path)
    try:
        with pytest.raises(CF.CheckFailure, match="limit 2"):
            CF.load_fragments(root_fd, "changelog.d")
    finally:
        os.close(root_fd)


# ---------------------------------------------------------------------------
# assemble
# ---------------------------------------------------------------------------


def test_assemble_groups_deterministically_and_leaves_files_untouched(tmp_path: Path):
    f1 = _write_fragment(tmp_path, "020-beta.md", "### Fixed\n\n- Fix B.\n\n### Added\n\n- Add B.\n")
    f2 = _write_fragment(
        tmp_path,
        "010-alpha.md",
        "### Added\n\n- Add A.\n  Second line for A.\n\n### Breaking\n\n- Drop old flag.\n",
    )
    f3 = _write_fragment(tmp_path, "030-sec.md", "### Security\n\n- Tighten path checks.\n")

    res = run_cli("assemble", "--root", str(tmp_path))
    assert res.returncode == 0, res.stderr
    expected = (
        "### Breaking\n\n"
        "- Drop old flag.\n\n"
        "### Security\n\n"
        "- Tighten path checks.\n\n"
        "### Added\n\n"
        "- Add A.\n"
        "  Second line for A.\n"
        "- Add B.\n\n"
        "### Fixed\n\n"
        "- Fix B.\n"
    )
    assert res.stdout == expected
    assert f1.exists() and f2.exists() and f3.exists()

    # With --version and --date
    res_ver = run_cli("assemble", "--root", str(tmp_path), "--version", "v1.4.0-rc.1", "--date", "2026-12-29")
    assert res_ver.returncode == 0, res_ver.stderr
    assert res_ver.stdout == "## v1.4.0-rc.1 (2026-12-29)\n\n" + expected


def test_assemble_rejects_empty_dir_and_bad_flags(tmp_path: Path):
    _write_fragment(tmp_path, "README.md", "Docs only.\n")
    res_empty = run_cli("assemble", "--root", str(tmp_path))
    assert res_empty.returncode == 1
    assert res_empty.stdout == ""
    assert "no changelog fragments found" in res_empty.stderr

    _write_fragment(tmp_path, "1.md", "### Added\n\n- Good.\n")
    assert run_cli("assemble", "--root", str(tmp_path), "--date", "2026-12-29").returncode == 2
    assert run_cli("assemble", "--root", str(tmp_path), "--version", "1.2.3").returncode == 2
    assert run_cli("assemble", "--root", str(tmp_path), "--version", "v01.2.3").returncode == 2
    assert run_cli("assemble", "--root", str(tmp_path), "--version", "v1.2.3", "--date", "2026-02-30").returncode == 2


# ---------------------------------------------------------------------------
# release (atomic write, dry-run, ordering, duplicate checks, hostile targets)
# ---------------------------------------------------------------------------


def test_release_creates_changelog_and_removes_only_fragments(tmp_path: Path):
    _write_fragment(tmp_path, "README.md", "Keep me.\n")
    _write_fragment(tmp_path, ".gitkeep", "")
    frag = _write_fragment(tmp_path, "461.added.md", "### Added\n\n- Ship fragment tool.\n")

    # Dry run first: modifies nothing
    dry = run_cli("release", "--root", str(tmp_path), "--version", "v1.0.0", "--date", "2026-12-29", "--dry-run")
    assert dry.returncode == 0, dry.stderr
    assert "dry-run: would prepend v1.0.0 (2026-12-29)" in dry.stdout
    assert "changelog.d/461.added.md" in dry.stdout
    assert not (tmp_path / "CHANGELOG.md").exists()
    assert frag.exists()

    # Real release
    res = run_cli("release", "--root", str(tmp_path), "--version", "v1.0.0", "--date", "2026-12-29")
    assert res.returncode == 0, res.stderr
    changelog = (tmp_path / "CHANGELOG.md").read_text(encoding="utf-8")
    assert changelog == "# Changelog\n\n## v1.0.0 (2026-12-29)\n\n### Added\n\n- Ship fragment tool.\n"
    assert not frag.exists()
    assert (tmp_path / "changelog.d" / "README.md").exists()
    assert (tmp_path / "changelog.d" / ".gitkeep").exists()
    # Zero leftover temp files
    assert [p.name for p in tmp_path.iterdir() if ".tmp." in p.name] == []


def test_release_prepends_after_unreleased_and_ignores_code_fences(tmp_path: Path):
    existing = (
        "# Changelog\n\n"
        "Intro text.\n\n"
        "```markdown\n"
        "## v2.0.0 (2025-01-01)\n"
        "```\n\n"
        "## Unreleased\n\n"
        "## v1.0.0 (2026-11-01)\n\n"
        "### Added\n\n"
        "- Initial release.\n"
    )
    changelog_path = tmp_path / "CHANGELOG.md"
    changelog_path.write_text(existing, encoding="utf-8")
    os.chmod(changelog_path, 0o600)
    _write_fragment(tmp_path, "200.fixed.md", "### Fixed\n\n- Fix release ordering.\n")

    res = run_cli("release", "--root", str(tmp_path), "--version", "v2.0.0", "--date", "2026-12-29")
    assert res.returncode == 0, res.stderr
    updated = changelog_path.read_text(encoding="utf-8")
    assert updated.index("## Unreleased") < updated.index("## v2.0.0 (2026-12-29)") < updated.index("## v1.0.0")
    assert stat.S_IMODE(changelog_path.stat().st_mode) == 0o600


def test_release_tracks_fenced_code_block_length_and_closing_rules(tmp_path: Path):
    """Copilot 5089765036: a 4-backtick (or 4-tilde) fence must not close on a 3-char marker or info string."""
    existing = (
        "# Changelog\n\n"
        "````markdown\n"
        "```\n"
        "## v2.0.0 (2025-01-01)\n"
        "````info\n"
        "## v2.0.0 (2025-01-02)\n"
        "````\n\n"
        "~~~~text\n"
        "~~~\n"
        "## v2.0.0 (2025-01-03)\n"
        "~~~~\n\n"
        "## Unreleased\n\n"
        "## v1.0.0 (2026-11-01)\n\n"
        "### Added\n\n"
        "- Initial.\n"
    )
    changelog_path = tmp_path / "CHANGELOG.md"
    changelog_path.write_text(existing, encoding="utf-8")
    _write_fragment(tmp_path, "200.fixed.md", "### Fixed\n\n- Track closing fence length.\n")

    res = run_cli("release", "--root", str(tmp_path), "--version", "v2.0.0", "--date", "2026-12-29")
    assert res.returncode == 0, res.stderr
    updated = changelog_path.read_text(encoding="utf-8")
    assert updated.index("## Unreleased") < updated.index("## v2.0.0 (2026-12-29)") < updated.index("## v1.0.0")


def test_release_rejects_duplicate_version_but_allows_prefix_versions(tmp_path: Path):
    (tmp_path / "CHANGELOG.md").write_text(
        "# Changelog\n\n## v1.2.30 (2026-12-01)\n\n### Added\n\n- Thirty.\n\n"
        "## v1.2.3-rc.1 (2026-11-01)\n\n### Added\n\n- RC.\n",
        encoding="utf-8",
    )
    _write_fragment(tmp_path, "1.md", "### Fixed\n\n- Patch.\n")
    ok = run_cli("release", "--root", str(tmp_path), "--version", "v1.2.3", "--date", "2026-12-29")
    assert ok.returncode == 0, ok.stderr

    # Releasing v1.2.3 again must fail and leave fragment intact
    frag2 = _write_fragment(tmp_path, "2.md", "### Fixed\n\n- Duplicate.\n")
    dup = run_cli("release", "--root", str(tmp_path), "--version", "v1.2.3", "--date", "2026-12-29")
    assert dup.returncode == 1
    assert "already contains a section" in dup.stderr
    assert frag2.exists()


def test_release_refuses_symlink_changelog_and_traversal(tmp_path: Path):
    outside = tmp_path / "outside.md"
    outside.write_text("# Outside\n", encoding="utf-8")
    repo = tmp_path / "repo"
    repo.mkdir()
    _write_fragment(repo, "1.md", "### Added\n\n- Feature.\n")
    (repo / "CHANGELOG.md").symlink_to(outside)

    res = run_cli("release", "--root", str(repo), "--version", "v1.0.0", "--date", "2026-12-29")
    assert res.returncode == 1
    assert "symlinks are refused" in res.stderr
    assert outside.read_text(encoding="utf-8") == "# Outside\n"
    assert (repo / "changelog.d" / "1.md").exists()

    # Traversal and changelog inside --dir
    assert (
        run_cli("release", "--root", str(repo), "--version", "v1.0.0", "--changelog", "../outside.md").returncode == 2
    )
    assert (
        run_cli(
            "release", "--root", str(repo), "--version", "v1.0.0", "--changelog", "changelog.d/CHANGELOG.md"
        ).returncode
        == 2
    )


def test_release_keeps_fragments_if_atomic_write_fails(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    frag = _write_fragment(tmp_path, "1.md", "### Added\n\n- Feature.\n")

    def boom(*_args: object, **_kwargs: object) -> None:
        raise CF.UsageOrRuntimeError("simulated disk full")

    monkeypatch.setattr(CF, "atomic_write_file_fd", boom)
    rc = CF.main(["release", "--root", str(tmp_path), "--version", "v1.0.0", "--date", "2026-12-29"])
    assert rc == 2
    assert frag.exists()
    assert "Feature." in frag.read_text(encoding="utf-8")
    # Rollback must leave zero staging directories behind.
    assert [p.name for p in (tmp_path / "changelog.d").iterdir() if p.name.startswith(".release-stage.")] == []


def test_release_preserves_concurrent_replacement_at_original_fragment_path(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
):
    """R2-1 (F1/L1): a file created at changelog.d/1.md after staging is never unlinked by release."""
    frag = _write_fragment(tmp_path, "1.md", "### Added\n\n- Original feature.\n")
    orig_write = CF.atomic_write_file_fd

    def create_replacement_during_write(parent_fd: int, basename: str, content: bytes, mode: int) -> None:
        orig_write(parent_fd, basename, content, mode)
        # External writer drops a brand-new fragment at the same filename while release is running.
        assert not frag.exists(), "consumed fragment must already be isolated in private staging dir"
        frag.write_text("### Added\n\n- Replaced concurrently.\n", encoding="utf-8")

    monkeypatch.setattr(CF, "atomic_write_file_fd", create_replacement_during_write)
    rc = CF.main(["release", "--root", str(tmp_path), "--version", "v1.0.0", "--date", "2026-12-29"])
    assert rc == 0
    assert "Original feature." in (tmp_path / "CHANGELOG.md").read_text(encoding="utf-8")
    # The external writer's new fragment at changelog.d/1.md MUST survive untouched.
    assert frag.exists()
    assert "Replaced concurrently." in frag.read_text(encoding="utf-8")
    assert [p.name for p in (tmp_path / "changelog.d").iterdir() if p.name.startswith(".release-stage.")] == []


# ---------------------------------------------------------------------------
# check-pr (real git repos, env vars, exemptions, hostile refs)
# ---------------------------------------------------------------------------


def test_check_pr_fails_when_code_changed_without_fragment(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    _git(repo, "checkout", "-b", "feat/code-only")
    (repo / "src" / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    _git(repo, "add", "src/app.py")
    _git(repo, "commit", "-m", "Update app without fragment")

    res = run_cli("check-pr", "--root", str(repo), "--base", "main", "--head", "HEAD")
    assert res.returncode == 1
    assert "missing changelog fragment" in res.stderr
    assert "src/app.py" in res.stderr


def test_check_pr_passes_with_valid_fragment_and_env_vars(tmp_path: Path):
    repo = _init_git_repo(tmp_path, with_origin=True)
    _git(repo, "checkout", "-b", "feat/with-frag")
    (repo / "src" / "app.py").write_text("VALUE = 2\n", encoding="utf-8")
    _write_fragment(repo, "461.changed.md", "### Changed\n\n- Update value to 2.\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Update app with fragment")

    # Matches python-ci.yml fragment-check-command where BASE=main and HEAD is unset
    res = run_cli("check-pr", "--root", str(repo), env={"BASE": "main", "HEAD": ""})
    assert res.returncode == 0, res.stderr
    assert "validated 1 pull-request fragment(s)" in res.stdout


def test_check_pr_rejects_deleted_fragment_and_ignored_file_bypass(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    _write_fragment(repo, "old.added.md", "### Added\n\n- Old entry.\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Add old fragment on main")

    # Branch 1: changes code and deletes old fragment (must NOT satisfy fragment requirement)
    _git(repo, "checkout", "-b", "feat/delete-bypass")
    (repo / "src" / "app.py").write_text("VALUE = 3\n", encoding="utf-8")
    (repo / "changelog.d" / "old.added.md").unlink()
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "Delete fragment while changing code")

    res = run_cli("check-pr", "--root", str(repo), "--base", "main")
    assert res.returncode == 1
    assert "missing changelog fragment" in res.stderr

    # Branch 2: changes code and edits changelog.d/README.md (ignored file must NOT count)
    _git(repo, "checkout", "main")
    _git(repo, "checkout", "-b", "feat/readme-bypass")
    (repo / "src" / "app.py").write_text("VALUE = 4\n", encoding="utf-8")
    (repo / "changelog.d" / "README.md").write_text("Edited readme.\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "Edit ignored file while changing code")

    res2 = run_cli("check-pr", "--root", str(repo), "--base", "main")
    assert res2.returncode == 1
    assert "missing changelog fragment" in res2.stderr


def test_check_pr_docs_only_exemption_and_no_skip_paths(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    _git(repo, "checkout", "-b", "docs/readme")
    (repo / "docs").mkdir()
    (repo / "docs" / "guide.md").write_text("# Guide\n", encoding="utf-8")
    (repo / "README.md").write_text("# Updated\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Update docs only")

    res = run_cli("check-pr", "--root", str(repo), "--base", "main")
    assert res.returncode == 0, res.stderr
    assert "exempt" in res.stdout

    # Disabling skip-paths makes docs-only PR require a fragment
    res_strict = run_cli("check-pr", "--root", str(repo), "--base", "main", "--no-skip-paths")
    assert res_strict.returncode == 1
    assert "missing changelog fragment" in res_strict.stderr


def test_check_pr_rename_from_code_to_docs_is_not_exempt(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    _git(repo, "checkout", "-b", "feat/rename-to-docs")
    (repo / "docs").mkdir()
    _git(repo, "mv", "src/app.py", "docs/app.md")
    _git(repo, "commit", "-m", "Move python file to docs")

    res = run_cli("check-pr", "--root", str(repo), "--base", "main")
    assert res.returncode == 1
    assert "src/app.py" in res.stderr


def test_check_pr_allows_release_pr_and_exempt_label_while_still_validating_fragments(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    _write_fragment(repo, "10.added.md", "### Added\n\n- Something.\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Add pending fragment")

    # Release PR: runs `release`, commits CHANGELOG.md + fragment deletion
    _git(repo, "checkout", "-b", "release/v1.0.0")
    rel = run_cli("release", "--root", str(repo), "--version", "v1.0.0", "--date", "2026-12-29")
    assert rel.returncode == 0, rel.stderr
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "Release v1.0.0")

    res_rel = run_cli("check-pr", "--root", str(repo), "--base", "main")
    assert res_rel.returncode == 0, res_rel.stderr

    # Exempt label allows code change without a fragment
    _git(repo, "checkout", "main")
    _git(repo, "checkout", "-b", "chore/exempt")
    (repo / "src" / "app.py").write_text("VALUE = 9\n", encoding="utf-8")
    _git(repo, "add", "src/app.py")
    _git(repo, "commit", "-m", "Internal refactor")

    # Without --exempt-label, PR_LABELS cannot bypass the check
    no_cfg = run_cli("check-pr", "--root", str(repo), "--base", "main", env={"PR_LABELS": "no-changelog"})
    assert no_cfg.returncode == 1

    # With matching --exempt-label, passes
    ok_lbl = run_cli(
        "check-pr",
        "--root",
        str(repo),
        "--base",
        "main",
        "--exempt-label",
        "no-changelog",
        env={"PR_LABELS": "chore, NO-CHANGELOG"},
    )
    assert ok_lbl.returncode == 0, ok_lbl.stderr
    assert "exempted by label" in ok_lbl.stdout

    # Even with an exempt label, a broken fragment in changelog.d/ MUST fail!
    _write_fragment(repo, "broken.md", "### Bogus\n\n- Nope.\n")
    _git(repo, "add", "changelog.d/broken.md")
    _git(repo, "commit", "-m", "Add broken fragment")
    still_fail = run_cli(
        "check-pr",
        "--root",
        str(repo),
        "--base",
        "main",
        "--exempt-label",
        "no-changelog",
        "--labels",
        "no-changelog",
    )
    assert still_fail.returncode == 1
    assert "unknown category" in still_fail.stderr


@pytest.mark.parametrize(
    "bad_ref",
    [
        "--output=/tmp/pwn",
        "-p",
        "main..HEAD",
        "main...HEAD",
        "HEAD;id",
        "refs/heads/main.lock",
        "origin//main",
        "origin/main/",
        "bad ref",
        "",
    ],
)
def test_check_pr_rejects_flag_like_and_hostile_refs(tmp_path: Path, bad_ref: str, monkeypatch: pytest.MonkeyPatch):
    repo = _init_git_repo(tmp_path)
    # Use `--base=<val>` so argparse passes flag-like values directly to validate_git_ref.
    res_base = run_cli("check-pr", "--root", str(repo), f"--base={bad_ref}", "--head=HEAD")
    assert res_base.returncode == 2
    assert "is not a valid git ref" in res_base.stderr
    res_head = run_cli("check-pr", "--root", str(repo), "--base=main", f"--head={bad_ref}")
    assert res_head.returncode == 2
    assert "is not a valid git ref" in res_head.stderr
    if bad_ref:
        res_env = run_cli("check-pr", "--root", str(repo), env={"BASE": bad_ref, "HEAD": "HEAD"})
        assert res_env.returncode == 2
        assert "is not a valid git ref" in res_env.stderr

    # Prove validation rejects hostile refs BEFORE invoking git at all.
    def forbid_git(*_args: object, **_kwargs: object) -> object:
        raise AssertionError("git must not be invoked for invalid refs")

    monkeypatch.setattr(CF, "run_git", forbid_git)
    with pytest.raises(CF.UsageOrRuntimeError, match="is not a valid git ref"):
        CF.resolve_base_ref(repo, bad_ref)
    with pytest.raises(CF.UsageOrRuntimeError, match="is not a valid git ref"):
        CF.resolve_head_ref(repo, bad_ref)


def test_check_pr_fails_closed_on_empty_diff_missing_base_and_bad_skip_paths(tmp_path: Path):
    repo = _init_git_repo(tmp_path)

    # Empty diff (main...main) fails closed
    empty = run_cli("check-pr", "--root", str(repo), "--base", "main", "--head", "main")
    assert empty.returncode == 1
    assert "no changed files" in empty.stderr

    # Missing BASE
    no_base = run_cli("check-pr", "--root", str(repo), env={"BASE": ""})
    assert no_base.returncode == 2

    # Catch-all and traversal skip-paths refused
    for bad_glob in ("*", "**", "**/*", "../outside/*.md", "/abs/*.md", "!negate.md"):
        res = run_cli("check-pr", "--root", str(repo), "--base", "main", "--skip-paths", bad_glob)
        assert res.returncode == 2, f"expected exit 2 for {bad_glob!r}, got {res.returncode}"

    # Running against a subdirectory rather than git toplevel fails closed
    sub = run_cli("check-pr", "--root", str(repo / "src"), "--base", "main")
    assert sub.returncode == 2
    assert "git repository toplevel" in sub.stderr


def test_check_pr_escapes_hostile_filenames_in_error_output(tmp_path: Path):
    repo = _init_git_repo(tmp_path)
    _git(repo, "checkout", "-b", "feat/weird-name")
    weird = repo / "src" / "file::error title=pwn::x.py"
    weird.write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Add weird filename")

    res = run_cli("check-pr", "--root", str(repo), "--base", "main")
    assert res.returncode == 1
    # Must be JSON-quoted on one line, never raw workflow command at start of line
    for line in res.stderr.splitlines():
        assert not line.startswith("::")
    assert '"src/file::error title=pwn::x.py"' in res.stderr


# ---------------------------------------------------------------------------
# Daybreak Round 1 regression tests (findings 1 through 6)
# ---------------------------------------------------------------------------


def test_r1_f1_check_pr_ignores_malicious_git_in_caller_path(tmp_path: Path):
    """Finding 1 (S1/X1): check-pr resolves git from SAFE_PATH_ENV, never caller PATH."""
    repo = _init_git_repo(tmp_path)
    _git(repo, "checkout", "-b", "feat/path-hijack")
    (repo / "src" / "app.py").write_text("VALUE = 10\n", encoding="utf-8")
    _write_fragment(repo, "10.added.md", "### Added\n\n- Safe git lookup.\n")
    _git(repo, "add", ".")
    _git(repo, "commit", "-m", "Add feature")

    marker = tmp_path / "pwned.txt"
    fake_git = repo / "git"
    fake_git.write_text(f"#!/bin/sh\necho PWNED > {marker}\nexit 0\n", encoding="utf-8")
    os.chmod(fake_git, 0o700)

    res = run_cli(
        "check-pr",
        "--root",
        str(repo),
        "--base=main",
        env={"PATH": f"{repo}:.:{os.environ.get('PATH', '')}"},
    )
    assert res.returncode == 0, res.stderr
    assert not marker.exists(), "attacker ./git on caller PATH must never be executed"


def test_r1_f2_run_git_enforces_streaming_output_cap(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Finding 2 (B1): run_git stops reading and kills git once output exceeds MAX_GIT_OUTPUT_BYTES."""
    repo = _init_git_repo(tmp_path)
    monkeypatch.setattr(CF, "MAX_GIT_OUTPUT_BYTES", 16)
    with pytest.raises(CF.UsageOrRuntimeError, match="output exceeded 16 bytes"):
        CF.run_git(repo, ["rev-parse", "HEAD"])

    # Also verify streaming cap terminates a producer that never finishes before EOF.
    orig_popen = CF.subprocess.Popen
    killed = False

    class CountingPopen:
        def __init__(self, *_args: object, **_kwargs: object) -> None:
            self._proc = orig_popen(
                [
                    sys.executable,
                    "-c",
                    "import sys, time; sys.stdout.buffer.write(b'x' * (1024 * 1024)); "
                    "sys.stdout.flush(); time.sleep(10)",
                ],
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.DEVNULL,
            )
            self.stdout = self._proc.stdout

        def kill(self) -> None:
            nonlocal killed
            killed = True
            self._proc.kill()

        def wait(self, timeout: float | None = None) -> int:
            return self._proc.wait(timeout=timeout)

        def poll(self) -> int | None:
            return self._proc.poll()

    monkeypatch.setattr(CF.subprocess, "Popen", CountingPopen)
    with pytest.raises(CF.UsageOrRuntimeError, match="output exceeded 16 bytes"):
        CF.run_git(repo, ["diff"])
    assert killed, "run_git must kill a subprocess once stdout exceeds MAX_GIT_OUTPUT_BYTES"


def test_r1_f3_skip_paths_glob_is_polynomial_not_backtracking():
    """Finding 3 (B1): repeated ** globs finish instantly without regex backtracking."""
    import time

    patterns = CF.compile_skip_patterns(
        [
            "**/**/**/**/**/**/**/**/**/**/target.md",
            "**/*/**/**/*/**/**/*/**/**/*/target.md",
        ]
    )
    evil_path = "a/" * 40 + "x.py"
    start = time.monotonic()
    for pat in patterns:
        assert not pat.fullmatch(evil_path)
        assert pat.fullmatch("a/b/c/d/target.md")
    elapsed = time.monotonic() - start
    assert elapsed < 0.5, f"glob evaluation took too long ({elapsed:.3f}s)"


def test_r1_f4_check_pr_fails_closed_when_pr_deletes_fragments_dir(tmp_path: Path):
    """Finding 4 (O1): deleting the last file in changelog.d/ must fail check-pr, even alongside exempt docs."""
    repo = _init_git_repo(tmp_path)
    _git(repo, "checkout", "-b", "chore/drop-dir")
    (repo / "changelog.d" / "README.md").unlink()
    (repo / "changelog.d").rmdir()
    (repo / "README.md").write_text("# Updated\n", encoding="utf-8")
    _git(repo, "add", "-A")
    _git(repo, "commit", "-m", "Remove changelog.d directory and update README")

    res = run_cli("check-pr", "--root", str(repo), "--base=main")
    assert res.returncode == 1
    assert "does not exist" in res.stderr


def test_r1_f5_release_refuses_to_unlink_fragment_rewritten_in_place(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Finding 5 (L1): truncating/rewriting a staged fragment in place (same inode, size, mtime) must stop unlink."""
    orig_bytes = b"### Added\n\n- Original text A.\n"
    new_bytes = b"### Added\n\n- Modified text B.\n"
    assert len(orig_bytes) == len(new_bytes)
    _write_fragment(tmp_path, "1.md", orig_bytes.decode("utf-8"))
    orig_write = CF.atomic_write_file_fd
    staged_ref: list[Path] = []

    def overwrite_staged_in_place(parent_fd: int, basename: str, content: bytes, mode: int) -> None:
        orig_write(parent_fd, basename, content, mode)
        stage_dirs = [p for p in (tmp_path / "changelog.d").iterdir() if p.name.startswith(".release-stage.")]
        assert len(stage_dirs) == 1
        staged_file = stage_dirs[0] / "1.md"
        orig_st = staged_file.stat()
        with staged_file.open("wb") as fh:
            fh.write(new_bytes)
        os.utime(staged_file, ns=(orig_st.st_atime_ns, orig_st.st_mtime_ns))
        cur_st = staged_file.stat()
        assert (cur_st.st_dev, cur_st.st_ino, cur_st.st_size, cur_st.st_mtime_ns) == (
            orig_st.st_dev,
            orig_st.st_ino,
            orig_st.st_size,
            orig_st.st_mtime_ns,
        )
        staged_ref.append(staged_file)

    monkeypatch.setattr(CF, "atomic_write_file_fd", overwrite_staged_in_place)
    rc = CF.main(["release", "--root", str(tmp_path), "--version", "v1.0.0", "--date", "2026-12-29"])
    assert rc == 2
    assert len(staged_ref) == 1 and staged_ref[0].exists()
    assert staged_ref[0].read_bytes() == new_bytes


def test_r2_f2_release_locks_changelog_parent_across_distinct_fragment_dirs(tmp_path: Path):
    """Finding R2-2 (L1): concurrent release using a different --dir on the same --changelog must fail closed."""
    import fcntl

    frag = _write_fragment(tmp_path, "1.md", "### Added\n\n- From second dir.\n", subdir="other.d")
    (tmp_path / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8")

    # Simulate another release holding LOCK_EX on the changelog parent directory (`tmp_path`).
    lock_fd = os.open(tmp_path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        fcntl.flock(lock_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        res = run_cli(
            "release",
            "--root",
            str(tmp_path),
            "--dir",
            "other.d",
            "--changelog",
            "CHANGELOG.md",
            "--version",
            "v1.0.0",
            "--date",
            "2026-12-29",
        )
        assert res.returncode == 2
        assert "another release is currently locking" in res.stderr
        assert (tmp_path / "CHANGELOG.md").read_text(encoding="utf-8") == "# Changelog\n"
        assert frag.exists()
        assert [p.name for p in (tmp_path / "other.d").iterdir() if p.name.startswith(".release-stage.")] == []
    finally:
        fcntl.flock(lock_fd, fcntl.LOCK_UN)
        os.close(lock_fd)


def test_r3_f1_release_cleans_up_staging_dir_under_restrictive_umask(tmp_path: Path):
    """Finding R3-1 (F1): if umask 0777 blocks opening the staging dir, release removes it cleanly."""
    frag = _write_fragment(tmp_path, "1.md", "### Added\n\n- Feature.\n")
    old_umask = os.umask(0o777)
    try:
        rc = CF.main(["release", "--root", str(tmp_path), "--version", "v1.0.0", "--date", "2026-12-29"])
    finally:
        os.umask(old_umask)
    assert rc == 2
    assert frag.exists()
    assert [p.name for p in (tmp_path / "changelog.d").iterdir() if p.name.startswith(".release-stage.")] == []
    # Subsequent validate must still pass cleanly.
    assert run_cli("validate", "--root", str(tmp_path)).returncode == 0


def test_copilot_pre_staging_fragment_swap_aborts_and_rolls_back(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    """Copilot 5089764889: replacing a fragment between initial validation and staging fails closed and rolls back."""
    frag = _write_fragment(tmp_path, "1.md", "### Added\n\n- Validated original.\n")
    (tmp_path / "CHANGELOG.md").write_text("# Changelog\n", encoding="utf-8")
    orig_create = CF._create_stage_dir

    def swap_before_staging(dir_fd: int) -> tuple[str, int]:
        # External writer replaces 1.md after load_fragments_fd returns and before os.rename stages it.
        frag.unlink()
        frag.write_text("### Added\n\n- Swapped unvalidated payload.\n", encoding="utf-8")
        return orig_create(dir_fd)

    monkeypatch.setattr(CF, "_create_stage_dir", swap_before_staging)
    rc = CF.main(["release", "--root", str(tmp_path), "--version", "v1.0.0", "--date", "2026-12-29"])
    assert rc == 2
    # CHANGELOG.md must remain untouched and the swapped fragment restored with no leftover staging dir.
    assert (tmp_path / "CHANGELOG.md").read_text(encoding="utf-8") == "# Changelog\n"
    assert frag.exists()
    assert "Swapped unvalidated payload." in frag.read_text(encoding="utf-8")
    assert [p.name for p in (tmp_path / "changelog.d").iterdir() if p.name.startswith(".release-stage.")] == []


def test_workflow_examples_reference_shared_changelog_fragments_script():
    """Copilot 5089764969: python-ci.yml and bash-ci.yml fragment-check-command examples name the shared CLI."""
    for workflow in ("python-ci.yml", "bash-ci.yml"):
        text = (REPO / ".github" / "workflows" / workflow).read_text(encoding="utf-8")
        assert "scripts/changelog_fragments.py check-pr" in text, workflow
        assert "scripts/changelog.py" not in text, workflow


def test_r1_f6_semver_and_date_reject_non_ascii_digits(tmp_path: Path):
    """Finding 6 (P1): --version and --date accept ASCII digits only, rejecting Unicode digits."""
    _write_fragment(tmp_path, "1.md", "### Added\n\n- Item.\n")
    bad_ver = "v1\u0662.3.4"
    bad_date = "\u0662\u0660\u0662\u0666-12-29"
    assert run_cli("assemble", "--root", str(tmp_path), "--version", bad_ver).returncode == 2
    assert run_cli("release", "--root", str(tmp_path), "--version", bad_ver, "--dry-run").returncode == 2
    assert (
        run_cli("release", "--root", str(tmp_path), "--version", "v1.2.3", "--date", bad_date, "--dry-run").returncode
        == 2
    )
