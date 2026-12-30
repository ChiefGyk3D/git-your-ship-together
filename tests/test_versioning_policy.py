"""Contract tests for the caller versioning and deprecation policy (issue #316)."""

from __future__ import annotations

import importlib.util
import re
import sys
from pathlib import Path
from types import ModuleType

REPO = Path(__file__).resolve().parent.parent
WIKI_DIR = REPO / "docs" / "wiki"
POLICY_PAGE = WIKI_DIR / "Versioning-and-deprecation.md"
SIDEBAR = WIKI_DIR / "_Sidebar.md"
HOME = WIKI_DIR / "Home.md"
CONTRIBUTING = WIKI_DIR / "Contributing-and-developing.md"
README = REPO / "README.md"
CHANGELOG = REPO / "CHANGELOG.md"
FRAGMENTS_SCRIPT = REPO / "scripts" / "changelog_fragments.py"
EM_DASH = "\u2014"


def _load_changelog_fragments() -> ModuleType:
    spec = importlib.util.spec_from_file_location("changelog_fragments_policy_check", FRAGMENTS_SCRIPT)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules["changelog_fragments_policy_check"] = mod
    spec.loader.exec_module(mod)
    return mod


def _extract_unreleased_section(changelog_text: str) -> str:
    """Return the markdown body under `## Unreleased` up to the first versioned `## ` heading."""
    lines = changelog_text.splitlines()
    start_idx: int | None = None
    end_idx = len(lines)
    for idx, line in enumerate(lines):
        if start_idx is None:
            if re.fullmatch(r"##[ \t]+\[?Unreleased\]?[ \t]*", line, re.IGNORECASE):
                start_idx = idx + 1
        elif re.match(r"##[ \t]+", line):
            end_idx = idx
            break
    assert start_idx is not None, "CHANGELOG.md must contain a '## Unreleased' heading"
    return "\n".join(lines[start_idx:end_idx])


def _extract_h3_section(markdown: str, heading: str) -> str | None:
    """Return the markdown body under `### <heading>` up to the next `### ` or `## ` heading."""
    lines = markdown.splitlines()
    start_idx: int | None = None
    end_idx = len(lines)
    for idx, line in enumerate(lines):
        if start_idx is None:
            if line.strip() == f"### {heading}":
                start_idx = idx + 1
        elif re.match(r"#{2,3}[ \t]+", line):
            end_idx = idx
            break
    if start_idx is None:
        return None
    return "\n".join(lines[start_idx:end_idx])


def test_versioning_policy_page_exists_and_is_clean() -> None:
    assert POLICY_PAGE.is_file(), "docs/wiki/Versioning-and-deprecation.md must exist"
    text = POLICY_PAGE.read_text(encoding="utf-8")
    first_line = next(line for line in text.splitlines() if line.strip())
    assert first_line == "# Versioning and deprecation"
    assert EM_DASH not in text, "docs/wiki/Versioning-and-deprecation.md must not contain em dashes"


def test_versioning_policy_covers_semver_and_breaking_criteria() -> None:
    text = POLICY_PAGE.read_text(encoding="utf-8")
    lower = text.lower()
    for token in ("vX.Y.Z", "vX.Y.0", "vX.0.0"):
        assert token in text, f"policy must document {token} version bumps"
    for phrase in (
        "patch",
        "minor",
        "major",
        "removes or renames",
        "required input",
        "required permission",
        "flips a default",
        "opt-out",
        "cpython",
        "distro",
    ):
        assert phrase in lower, f"policy must document breaking criterion covering {phrase!r}"


def test_versioning_policy_covers_deprecation_window_and_removal_target() -> None:
    text = POLICY_PAGE.read_text(encoding="utf-8")
    normalized = " ".join(text.lower().split())
    assert "at least **2 minor releases** and at least **30 calendar days** (whichever is longer)" in normalized, (
        "policy must state the combined minimum deprecation window (at least 2 minor releases and 30 calendar days)"
    )
    assert "### Deprecated" in text, "policy must document the '### Deprecated' changelog heading"
    assert "CHANGELOG.md" in text, "policy must require recording deprecations in CHANGELOG.md"
    assert "description:" in text, "policy must require recording deprecation notice in workflow input descriptions"
    assert "removal version" in normalized or "removal target" in normalized
    assert "YYYY-MM-DD" in text, "policy must show the date format for removal targets"
    assert "migration path" in normalized, "policy must require a documented migration path"


def test_versioning_policy_covers_sha_pin_insulation_and_repin_guard() -> None:
    text = POLICY_PAGE.read_text(encoding="utf-8")
    normalized = " ".join(text.lower().split())
    assert "@<sha> # vX.Y.Z" in text, "policy must show the SHA-pinned caller format"
    assert "repin.yml" in text, "policy must explain how repin.yml handles breaking input changes"
    assert "scripts/repin.sh" in text, "policy must reference scripts/repin.sh"
    assert "--allow-input-changes" in text, "policy must note the CLI override on scripts/repin.sh"
    assert "refuses automatic re-pin" in normalized
    assert "drops" in normalized and "changes its type" in normalized and "adds a newly required input" in normalized
    assert "already `required: true`" in normalized, (
        "policy must accurately note how repin handles default removal on an already-required input"
    )


def test_versioning_policy_is_linked_from_sidebar_home_contributing_and_readme() -> None:
    assert "(Versioning-and-deprecation.md)" in SIDEBAR.read_text(encoding="utf-8")
    assert "(Versioning-and-deprecation.md)" in HOME.read_text(encoding="utf-8")
    assert "(Versioning-and-deprecation.md)" in CONTRIBUTING.read_text(encoding="utf-8")
    assert "docs/wiki/Versioning-and-deprecation.md" in README.read_text(encoding="utf-8")


def test_changelog_documents_deprecated_section_under_unreleased() -> None:
    changelog_text = CHANGELOG.read_text(encoding="utf-8")
    unreleased = _extract_unreleased_section(changelog_text)
    deprecated = _extract_h3_section(unreleased, "Deprecated")
    assert deprecated is not None, "CHANGELOG.md must define a '### Deprecated' section under '## Unreleased'"
    assert EM_DASH not in deprecated, "CHANGELOG.md '### Deprecated' section must not contain em dashes"
    assert "docs/wiki/Versioning-and-deprecation.md" in deprecated
    assert "YYYY-MM-DD" in deprecated, "CHANGELOG.md '### Deprecated' must document the removal date format"
    assert "remove in" in deprecated.lower(), "CHANGELOG.md '### Deprecated' must document the removal version format"


def test_changelog_is_compatible_with_changelog_fragments_script() -> None:
    cf = _load_changelog_fragments()
    assert "Deprecated" in cf.CATEGORIES

    sample = (
        "### Deprecated\n\n"
        "- `python-ci.yml` (`legacy-input`): deprecated in v1.46.0; remove in v2.0.0 "
        "(or after 2027-03-01). Use `new-input`.\n"
    )
    sections = cf.parse_fragment_bytes("changelog.d/316.deprecated.md", sample.encode("utf-8"))
    assert list(sections) == ["Deprecated"]

    frag = cf.Fragment(
        filename="316.deprecated.md",
        sections=sections,
        dev=0,
        ino=0,
        size=len(sample),
        mtime_ns=0,
        sha256="0" * 64,
    )
    rendered = cf.render_fragments([frag], version="v99.0.0", release_date="2027-01-15")
    assert "## v99.0.0 (2027-01-15)\n\n### Deprecated\n\n" in rendered

    existing = CHANGELOG.read_text(encoding="utf-8")
    updated = cf.insert_release_section(existing, "v99.0.0", rendered)
    unreleased_pos = updated.index("## Unreleased")
    deprecated_pos = updated.index("### Deprecated")
    inserted_pos = updated.index("## v99.0.0 (2027-01-15)")
    prior_release_pos = updated.index("## v1.36.0 (2026-11-14)")
    assert unreleased_pos < deprecated_pos < inserted_pos < prior_release_pos
