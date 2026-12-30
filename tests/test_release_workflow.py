"""Contract, security, and unit tests for `.github/workflows/release.yml` and `scripts/check_release_tag.py` (#317).

Held still here:
- `.github/workflows/release.yml` is a non-reusable, tag-triggered self-release workflow
  (`push: tags: ['v*.*.*']`) with top-level `permissions: {}`, separated `verify` (read-only) and
  `publish` (`contents: write`, no checkout) jobs, `harden-runner` in `block` mode with `disable-sudo: true` and
  sorted `host:port` allow-lists, SHA-pinned actions with `# vX.Y.Z` comments, zero `${{ }}` interpolation in `run:`,
  `shell: bash`, and clean `shellcheck -s bash`.
- `scripts/check_release_tag.py` fails closed on every precondition: malformed/prerelease tags, non-push events,
  lightweight/unsigned/unverified/mismatched tags, off-main/diverged commits, missing/red/in-progress/spoofed `CI green`
  check runs, already-existing releases, and missing/malformed/duplicate/empty/fenced/symlink/FIFO/oversized
  `CHANGELOG.md` sections, while enforcing HTTPS/loopback-only no-redirect API calls and atomic notes writes.
- The `publish` job's bash step (executed against a stub `gh`) re-verifies event, tag, SHA, notes SHA-256 digest, and
  published/draft release absence before calling `gh release create --verify-tag` (never `--latest=false` or
  `--clobber`).
- `README.md` contains zero stale literal `# v1.3.1` / `# v1.4.0` placeholder pin comments on GYST workflow examples.
"""

from __future__ import annotations

import fnmatch
import hashlib
import http.server
import importlib.util
import json
import os
import re
import shutil
import subprocess
import sys
import threading
from pathlib import Path
from typing import Any

import pytest
import yaml
from workflow_files import REPO, WORKFLOWS_DIR, collect_workflows

WORKFLOW = WORKFLOWS_DIR / "release.yml"
SCRIPT = REPO / "scripts" / "check_release_tag.py"
README = REPO / "README.md"
CHANGELOG = REPO / "CHANGELOG.md"

_spec = importlib.util.spec_from_file_location("check_release_tag", SCRIPT)
assert _spec is not None and _spec.loader is not None
mod = importlib.util.module_from_spec(_spec)
sys.modules["check_release_tag"] = mod
_spec.loader.exec_module(mod)

GOOD_TAG = "v1.46.0"
GOOD_TAG_SHA = "a" * 40
GOOD_COMMIT_SHA = "b" * 40
OTHER_SHA = "c" * 40
GOOD_REPO = "ChiefGyk3D/git-your-ship-together"

SAMPLE_CHANGELOG = """# Changelog

## Unreleased

### Added

- Something not yet released.

## v1.46.0 (2026-12-30)

### Added

- Tag-triggered self-release workflow (`release.yml`) with strict verification.

```markdown
## v9.9.9 (2026-01-01)

- Fenced heading inside a code block must be ignored.
```

### Fixed

- Updated stale README pin examples to `# vX.Y.Z`.

## v1.45.0 (2026-12-24)

- Previous release entry.
"""


class StubApi:
    """In-memory stub implementing `get` and `get_with_status` for unit tests."""

    def __init__(self, routes: dict[str, tuple[int, Any, dict[str, str]]]):
        self.routes = routes
        self.calls: list[str] = []

    def get_with_status(self, path_or_url: str) -> tuple[int, Any, dict[str, str]]:
        self.calls.append(path_or_url)
        if path_or_url not in self.routes:
            raise AssertionError(f"unexpected API request: {path_or_url}")
        return self.routes[path_or_url]

    def get(self, path: str) -> Any:
        status, payload, _ = self.get_with_status(path)
        if status != 200:
            raise mod.ApiError(f"GET {path} answered HTTP {status}", status)
        return payload


def _happy_routes(
    *,
    tag: str = GOOD_TAG,
    tag_sha: str = GOOD_TAG_SHA,
    commit_sha: str = GOOD_COMMIT_SHA,
    tag_ref_type: str = "tag",
    tag_target_type: str = "commit",
    tag_name_in_obj: str | None = None,
    verified: Any = True,
    reason: Any = "valid",
    signature: Any = "-----BEGIN SSH SIGNATURE-----\nabc\n-----END SSH SIGNATURE-----\n",
    default_branch: str = "main",
    compare_status: str = "identical",
    ahead_by: Any = 0,
    merge_base_sha: str | None = None,
    check_runs: list[dict[str, Any]] | None = None,
    check_total: int | None = None,
    release_status: int = 404,
) -> dict[str, tuple[int, Any, dict[str, str]]]:
    runs = (
        check_runs
        if check_runs is not None
        else [
            {
                "name": "CI green",
                "head_sha": commit_sha,
                "status": "completed",
                "conclusion": "success",
                "app": {"id": mod.ACTIONS_APP_ID},
            }
        ]
    )
    total = len(runs) if check_total is None else check_total
    return {
        f"/repos/{GOOD_REPO}/git/ref/tags/{tag}": (
            200,
            {"ref": f"refs/tags/{tag}", "object": {"sha": tag_sha, "type": tag_ref_type}},
            {},
        ),
        f"/repos/{GOOD_REPO}/git/tags/{tag_sha}": (
            200,
            {
                "sha": tag_sha,
                "tag": tag if tag_name_in_obj is None else tag_name_in_obj,
                "object": {"sha": commit_sha, "type": tag_target_type},
                "verification": {
                    "verified": verified,
                    "reason": reason,
                    "signature": signature,
                },
            },
            {},
        ),
        f"/repos/{GOOD_REPO}": (200, {"default_branch": default_branch}, {}),
        f"/repos/{GOOD_REPO}/compare/{default_branch}...{commit_sha}": (
            200,
            {
                "status": compare_status,
                "ahead_by": ahead_by,
                "behind_by": 0 if compare_status == "identical" else 3,
                "merge_base_commit": {"sha": commit_sha if merge_base_sha is None else merge_base_sha},
            },
            {},
        ),
        f"/repos/{GOOD_REPO}/commits/{commit_sha}/check-runs?check_name=CI+green&filter=latest&per_page=100": (
            200,
            {"total_count": total, "check_runs": runs},
            {},
        ),
        f"/repos/{GOOD_REPO}/releases/tags/{tag}": (
            release_status,
            {"id": 1, "tag_name": tag} if release_status == 200 else None,
            {},
        ),
    }


def _load_workflow() -> dict[str, Any]:
    return yaml.safe_load(WORKFLOW.read_text(encoding="utf-8"))


# ---------------------------------------------------------------------------
# Workflow structure and security contract
# ---------------------------------------------------------------------------


def test_release_workflow_is_collected_and_not_reusable():
    collected = collect_workflows(WORKFLOWS_DIR)
    assert WORKFLOW in collected
    doc = _load_workflow()
    triggers = doc.get("on") if "on" in doc else doc.get(True)
    assert isinstance(triggers, dict)
    assert "workflow_call" not in triggers
    assert set(triggers) == {"push"}
    assert triggers["push"] == {"tags": ["v*.*.*"]}

    # GitHub Actions tag filters are globs, never regexes: verify with fnmatch that real
    # SemVer tags match and literal '+' regex quantifiers cannot slip back in.
    patterns = triggers["push"]["tags"]
    assert all("+" not in p for p in patterns)
    for valid_tag in ("v0.1.0", "v1.2.3", "v1.46.0", "v10.20.30"):
        assert any(fnmatch.fnmatchcase(valid_tag, p) for p in patterns), valid_tag
    for non_matching in ("v1.2", "1.2.3", "release-1.0.0"):
        assert not any(fnmatch.fnmatchcase(non_matching, p) for p in patterns), non_matching
    # Negative proof: regex '+' quantifier fails under glob semantics.
    assert not fnmatch.fnmatchcase("v1.46.0", "v[0-9]+.[0-9]+.[0-9]+")


def test_release_workflow_security_properties():
    doc = _load_workflow()
    assert doc.get("permissions") == {}
    assert doc["concurrency"] == {
        "group": "release-${{ github.ref }}",
        "cancel-in-progress": False,
    }

    jobs = doc["jobs"]
    assert list(jobs) == ["verify", "publish"]

    verify = jobs["verify"]
    assert verify["permissions"] == {"contents": "read", "checks": "read"}
    assert isinstance(verify["timeout-minutes"], int) and 1 <= verify["timeout-minutes"] <= 15

    publish = jobs["publish"]
    assert publish["needs"] == ["verify"]
    assert publish["permissions"] == {"contents": "write"}
    assert isinstance(publish["timeout-minutes"], int) and 1 <= publish["timeout-minutes"] <= 15

    # Publish job must never check out repository code.
    assert not any(str(s.get("uses", "")).startswith("actions/checkout@") for s in publish["steps"])

    # Both jobs start with harden-runner in block mode, disable-sudo: true, disable-telemetry: true,
    # and sorted host:port endpoints.
    for job_name, job in jobs.items():
        first = job["steps"][0]
        assert str(first.get("uses", "")).startswith("step-security/harden-runner@"), job_name
        with_ = first["with"]
        assert with_["egress-policy"] == "block", job_name
        assert with_["disable-sudo"] is True, job_name
        assert with_["disable-telemetry"] is True, job_name
        endpoints = with_["allowed-endpoints"].split(" ")
        assert endpoints == sorted(endpoints), job_name
        assert all(re.fullmatch(r"[a-z0-9.-]+:\d+", e) for e in endpoints), job_name

    # Checkout in verify refuses credential persistence.
    checkouts = [s for s in verify["steps"] if str(s.get("uses", "")).startswith("actions/checkout@")]
    assert len(checkouts) == 1
    assert checkouts[0]["with"]["persist-credentials"] is False

    # Every run block uses bash, has zero ${{ }} interpolation, and never uses --latest=false or --clobber.
    for job_name, job in jobs.items():
        for step in job["steps"]:
            if "run" not in step:
                continue
            assert step.get("shell") == "bash", f"{job_name}:{step.get('name')}"
            assert "${{" not in step["run"], f"{job_name}:{step.get('name')} interpolates into run:"
            assert "--latest=false" not in step["run"]
            assert "--clobber" not in step["run"]

    # Verify step explicitly pins --branch main.
    verify_step = next(s for s in verify["steps"] if s.get("id") == "verify")
    assert "--branch main" in verify_step["run"]

    # Every uses: is pinned to a 40-hex SHA with a # vX.Y.Z comment.
    uses_re = re.compile(r"uses:\s*(?P<action>[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+)@(?P<ref>\S+)(?P<rest>.*)$")
    pinned_count = 0
    for line in WORKFLOW.read_text(encoding="utf-8").splitlines():
        if line.lstrip().startswith("#"):
            continue
        m = uses_re.search(line)
        if not m:
            continue
        pinned_count += 1
        assert re.fullmatch(r"[0-9a-f]{40}", m["ref"]), line
        assert re.fullmatch(r"\s*#\s*v\d+\.\d+\.\d+\s*", m["rest"]), line
    assert pinned_count == 5


def test_release_workflow_run_blocks_pass_bash_n_and_shellcheck():
    doc = _load_workflow()
    shellcheck_bin = shutil.which("shellcheck")
    checked = 0
    for job_name, job in doc["jobs"].items():
        for step in job["steps"]:
            body = step.get("run")
            if not isinstance(body, str):
                continue
            checked += 1
            syntax = subprocess.run(
                ["bash", "-n"],
                input=body,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            assert syntax.returncode == 0, f"{job_name}:{step.get('name')}: {syntax.stderr}"
            if shellcheck_bin:
                sc = subprocess.run(
                    [shellcheck_bin, "-s", "bash", "-"],
                    input=body,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                assert sc.returncode == 0, f"{job_name}:{step.get('name')}:\n{sc.stdout}\n{sc.stderr}"
    assert checked == 2


# ---------------------------------------------------------------------------
# Unit tests for scripts/check_release_tag.py
# ---------------------------------------------------------------------------


def test_happy_path_verifies_all_checks_writes_notes_and_outputs(tmp_path, monkeypatch):
    (tmp_path / "CHANGELOG.md").write_text(SAMPLE_CHANGELOG, encoding="utf-8")
    notes_out = tmp_path / "out" / "release-notes.md"
    notes_out.parent.mkdir()
    gh_out = tmp_path / "github_output"
    gh_out.write_text("", encoding="utf-8")
    monkeypatch.setenv("GITHUB_OUTPUT", str(gh_out))

    api = StubApi(_happy_routes())
    rc = mod.main(
        [
            "--repo",
            GOOD_REPO,
            "--event",
            "push",
            "--ref",
            f"refs/tags/{GOOD_TAG}",
            "--expected-sha",
            GOOD_COMMIT_SHA,
            "--root",
            str(tmp_path),
            "--changelog",
            "CHANGELOG.md",
            "--notes-out",
            str(notes_out),
        ],
        api=api,
    )
    assert rc == 0
    notes = notes_out.read_text(encoding="utf-8")
    assert "Tag-triggered self-release workflow" in notes
    assert "Updated stale README pin examples" in notes
    assert "Previous release entry." not in notes
    assert "Something not yet released." not in notes
    assert notes.endswith("\n")

    digest = hashlib.sha256(notes.encode("utf-8")).hexdigest()
    outputs = dict(line.split("=", 1) for line in gh_out.read_text(encoding="utf-8").splitlines())
    assert outputs == {
        "tag": GOOD_TAG,
        "sha": GOOD_COMMIT_SHA,
        "notes_sha256": digest,
    }


def test_happy_path_accepts_commit_behind_default_branch(tmp_path):
    (tmp_path / "CHANGELOG.md").write_text(SAMPLE_CHANGELOG, encoding="utf-8")
    api = StubApi(_happy_routes(compare_status="behind", ahead_by=0))
    outputs = mod.run_checks(
        api,
        repo=GOOD_REPO,
        event="push",
        ref=f"refs/tags/{GOOD_TAG}",
        expected_sha=GOOD_COMMIT_SHA,
        root=tmp_path,
        changelog_rel="CHANGELOG.md",
        required_check="CI green",
        notes_out=None,
        github_output=None,
    )
    assert outputs["tag"] == GOOD_TAG
    assert outputs["sha"] == GOOD_COMMIT_SHA


@pytest.mark.parametrize(
    "bad_ref",
    [
        "refs/heads/main",
        "refs/tags/1.2.3",
        "refs/tags/v1.2",
        "refs/tags/v1.2.3.4",
        "refs/tags/v01.2.3",
        "refs/tags/v1.02.3",
        "refs/tags/v1.2.03",
        "refs/tags/v1.2.3-rc.1",
        "refs/tags/v1.2.3+build.1",
        "refs/tags/v1.2.3/extra",
        "refs/tags/v1.2.3\n",
        "v1.2.3",
        "",
    ],
)
def test_malformed_and_prerelease_tag_refs_fail_closed(bad_ref):
    with pytest.raises(mod.CheckFailure):
        mod.validate_tag_ref(bad_ref)


@pytest.mark.parametrize("bad_event", ["pull_request", "workflow_dispatch", "release", "schedule", ""])
def test_non_push_events_fail_closed(bad_event):
    with pytest.raises(mod.CheckFailure, match="only accepts event 'push'"):
        mod.validate_event(bad_event)


@pytest.mark.parametrize(
    ("overrides", "expected_msg"),
    [
        ({"tag_ref_type": "commit"}, "not an annotated tag"),
        ({"tag_target_type": "tag"}, "must point directly to a commit"),
        ({"tag_name_in_obj": "v9.9.9"}, "does not match ref tag"),
        ({"verified": False, "reason": "unsigned"}, "signature is not verified"),
        ({"verified": "true", "reason": "valid"}, "signature is not verified"),
        ({"verified": True, "reason": "unknown_key"}, "signature is not verified"),
        ({"verified": True, "reason": "valid", "signature": ""}, "signature is not verified"),
        ({"verified": True, "reason": "valid", "signature": None}, "signature is not verified"),
    ],
)
def test_tag_and_signature_failures_fail_closed(tmp_path, overrides, expected_msg):
    (tmp_path / "CHANGELOG.md").write_text(SAMPLE_CHANGELOG, encoding="utf-8")
    api = StubApi(_happy_routes(**overrides))
    with pytest.raises(mod.CheckFailure, match=expected_msg):
        mod.verify_tag_and_signature(api, GOOD_REPO, GOOD_TAG, expected_sha=GOOD_COMMIT_SHA)


def test_tag_commit_sha_mismatch_fails_closed():
    api = StubApi(_happy_routes(commit_sha=OTHER_SHA))
    with pytest.raises(mod.CheckFailure, match="does not match expected SHA"):
        mod.verify_tag_and_signature(api, GOOD_REPO, GOOD_TAG, expected_sha=GOOD_COMMIT_SHA)


@pytest.mark.parametrize(
    ("compare_status", "ahead_by", "merge_base_sha"),
    [
        ("ahead", 1, OTHER_SHA),
        ("diverged", 2, OTHER_SHA),
        ("behind", 1, GOOD_COMMIT_SHA),
        ("behind", True, GOOD_COMMIT_SHA),
        ("behind", 0, OTHER_SHA),
        ("unknown", 0, GOOD_COMMIT_SHA),
    ],
)
def test_off_main_commits_fail_closed(compare_status, ahead_by, merge_base_sha):
    api = StubApi(_happy_routes(compare_status=compare_status, ahead_by=ahead_by, merge_base_sha=merge_base_sha))
    with pytest.raises(mod.CheckFailure, match="not reachable from branch"):
        mod.verify_commit_on_default_branch(api, GOOD_REPO, GOOD_COMMIT_SHA)


def test_required_branch_pins_main_even_if_default_branch_changes():
    # Daybreak R4-1 (Low/X1,D1): --branch main compares against main directly, ignoring default_branch metadata.
    routes = _happy_routes(default_branch="staging", compare_status="identical", ahead_by=0)
    routes[f"/repos/{GOOD_REPO}/compare/main...{GOOD_COMMIT_SHA}"] = (
        200,
        {"status": "diverged", "ahead_by": 1, "behind_by": 0, "merge_base_commit": {"sha": OTHER_SHA}},
        {},
    )
    api = StubApi(routes)
    with pytest.raises(mod.CheckFailure, match="not reachable from branch"):
        mod.verify_commit_on_default_branch(api, GOOD_REPO, GOOD_COMMIT_SHA, required_branch="main")


@pytest.mark.parametrize(
    ("check_runs", "check_total", "expected_msg"),
    [
        ([], 0, "has not reported"),
        (
            [
                {
                    "name": "CI green",
                    "head_sha": GOOD_COMMIT_SHA,
                    "status": "completed",
                    "conclusion": "success",
                    "app": {"id": 99999},
                }
            ],
            1,
            "has not reported",
        ),
        (
            [
                {
                    "name": "CI green",
                    "head_sha": OTHER_SHA,
                    "status": "completed",
                    "conclusion": "success",
                    "app": {"id": mod.ACTIONS_APP_ID},
                }
            ],
            1,
            "has not reported",
        ),
        (
            [
                {
                    "name": "CI green",
                    "head_sha": GOOD_COMMIT_SHA,
                    "status": "in_progress",
                    "conclusion": None,
                    "app": {"id": mod.ACTIONS_APP_ID},
                }
            ],
            1,
            "still in progress",
        ),
        (
            [
                {
                    "name": "CI green",
                    "head_sha": GOOD_COMMIT_SHA,
                    "status": "completed",
                    "conclusion": "failure",
                    "app": {"id": mod.ACTIONS_APP_ID},
                }
            ],
            1,
            "is not green",
        ),
        (
            [
                {
                    "name": "CI green",
                    "head_sha": GOOD_COMMIT_SHA,
                    "status": "completed",
                    "conclusion": "cancelled",
                    "app": {"id": mod.ACTIONS_APP_ID},
                }
            ],
            1,
            "is not green",
        ),
        (
            [
                {
                    "name": "CI green",
                    "head_sha": GOOD_COMMIT_SHA,
                    "status": "completed",
                    "conclusion": "success",
                    "app": {"id": mod.ACTIONS_APP_ID},
                }
            ],
            5,
            "truncated",
        ),
    ],
)
def test_ci_green_failures_fail_closed(check_runs, check_total, expected_msg):
    api = StubApi(_happy_routes(check_runs=check_runs, check_total=check_total))
    with pytest.raises(mod.CheckFailure, match=expected_msg):
        mod.verify_ci_green(api, GOOD_REPO, GOOD_COMMIT_SHA, "CI green")


def test_ci_green_follows_bounded_pagination_and_refuses_overflow():
    page1_url = (
        f"/repos/{GOOD_REPO}/commits/{GOOD_COMMIT_SHA}/check-runs?check_name=CI+green&filter=latest&per_page=100"
    )
    page2_url = f"https://api.github.com/repos/{GOOD_REPO}/commits/{GOOD_COMMIT_SHA}/check-runs?page=2"
    api = StubApi(
        {
            page1_url: (
                200,
                {"total_count": 2, "check_runs": [{"name": "Other", "head_sha": GOOD_COMMIT_SHA, "app": {"id": 1}}]},
                {"link": f'<{page2_url}>; rel="next"'},
            ),
            page2_url: (
                200,
                {
                    "total_count": 2,
                    "check_runs": [
                        {
                            "name": "CI green",
                            "head_sha": GOOD_COMMIT_SHA,
                            "status": "completed",
                            "conclusion": "success",
                            "app": {"id": mod.ACTIONS_APP_ID},
                        }
                    ],
                },
                {},
            ),
        }
    )
    assert mod.verify_ci_green(api, GOOD_REPO, GOOD_COMMIT_SHA, "CI green") == 1


def test_existing_release_fails_closed():
    api_exists = StubApi(_happy_routes(release_status=200))
    with pytest.raises(mod.CheckFailure, match="already exists"):
        mod.verify_release_absent(api_exists, GOOD_REPO, GOOD_TAG)

    api_err = StubApi(_happy_routes(release_status=500))
    with pytest.raises(mod.CheckFailure, match="HTTP 500"):
        mod.verify_release_absent(api_err, GOOD_REPO, GOOD_TAG)


def test_extract_changelog_section_real_repo_changelog():
    release_date, notes = mod.extract_changelog_section(CHANGELOG.read_text(encoding="utf-8"), "v1.36.0")
    assert release_date == "2026-11-14"
    assert "egress canary" in notes
    assert "## v1.35.0" not in notes


@pytest.mark.parametrize(
    ("changelog_text", "expected_msg"),
    [
        ("# Changelog\n\n## Unreleased\n\n- Stuff\n", "missing a '## v1.46.0"),
        ("# Changelog\n\n## [v1.46.0] - 2026-12-30\n\n- Wrong format\n", "must use the exact format"),
        ("# Changelog\n\n## v1.46.0\n\n- Missing date\n", "must use the exact format"),
        ("# Changelog\n\n## v1.46.0 (2026-02-30)\n\n- Bad date\n", "invalid calendar date"),
        ("# Changelog\n\n## v1.46.0 (2026-12-30)\n\n## v1.45.0 (2026-12-24)\n\n- Old\n", "section for .* is empty"),
        (
            "# Changelog\n\n## v1.46.0 (2026-12-30)\n\n### Added\n\n## v1.45.0 (2026-12-24)\n\n- Old\n",
            "no release-note",
        ),
        (
            "# Changelog\n\n## v1.46.0 (2026-12-30)\n\n- One\n\n## v1.46.0 (2026-12-30)\n\n- Two\n",
            "duplicate sections",
        ),
        (
            "# Changelog\n\n```markdown\n## v1.46.0 (2026-12-30)\n\n- Inside fence\n```\n",
            "missing a '## v1.46.0",
        ),
        ("# Changelog\n\n## v1.46.0 (2026-12-30)\n\n- Bad \u202e bidi\n", "forbidden control or bidirectional"),
        ("# Changelog\n\n## v1.46.0 (2026-12-30)\n\n- NUL \x00 byte\n", "NUL bytes"),
        ("# Changelog\n\n## v1.46.0 (2026-12-30)\n\n" + ("x" * (mod.MAX_RELEASE_NOTES_BYTES + 10)) + "\n", "exceeds"),
    ],
)
def test_extract_changelog_section_rejects_invalid_sections(changelog_text, expected_msg):
    with pytest.raises(mod.CheckFailure, match=expected_msg):
        mod.extract_changelog_section(changelog_text, GOOD_TAG)


def test_filesystem_confinement_rejects_symlinks_fifo_traversal_and_oversized(tmp_path):
    real = tmp_path / "real.md"
    real.write_text(SAMPLE_CHANGELOG, encoding="utf-8")

    # Symlink leaf refused.
    link = tmp_path / "CHANGELOG.md"
    link.symlink_to(real)
    with pytest.raises(mod.CheckFailure, match="must not be a symlink"):
        mod.read_confined_text(tmp_path, "CHANGELOG.md", mod.MAX_CHANGELOG_BYTES)

    # Symlink root refused.
    root_link = tmp_path / "root-link"
    root_link.symlink_to(tmp_path)
    with pytest.raises(mod.CheckFailure, match="must not be a symlink"):
        mod.read_confined_text(root_link, "real.md", mod.MAX_CHANGELOG_BYTES)

    # FIFO refused without blocking.
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "changelog.fifo"
        os.mkfifo(fifo)
        with pytest.raises(mod.CheckFailure, match="must be a regular file"):
            mod.read_confined_text(tmp_path, "changelog.fifo", mod.MAX_CHANGELOG_BYTES)

    # Oversized file refused.
    big = tmp_path / "big.md"
    big.write_bytes(b"a" * 2048)
    with pytest.raises(mod.CheckFailure, match="exceeds limit"):
        mod.read_confined_text(tmp_path, "big.md", 1024)

    # Traversal path refused.
    with pytest.raises(ValueError, match="segment"):
        mod.read_confined_text(tmp_path, "../CHANGELOG.md", mod.MAX_CHANGELOG_BYTES)

    # Symlink --notes-out refused.
    notes_link = tmp_path / "notes-link.md"
    notes_link.symlink_to(real)
    with pytest.raises(mod.CheckFailure, match="must not target a symlink"):
        mod.atomic_write_notes(notes_link, b"hello\n")

    # Symlink GITHUB_OUTPUT refused.
    out_link = tmp_path / "out-link"
    out_link.symlink_to(real)
    with pytest.raises(mod.CheckFailure, match="cannot open GITHUB_OUTPUT safely"):
        mod.write_github_output(str(out_link), {"tag": GOOD_TAG})


def test_real_api_client_refuses_redirects_cross_origin_and_leaking_token():
    secret = "example-bearer-token-never-print-me"
    seen_headers: list[dict[str, str]] = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, format: str, *args: object) -> None:
            return

        def do_GET(self) -> None:
            seen_headers.append({k.lower(): v for k, v in self.headers.items()})
            if self.path == "/redirect":
                self.send_response(302)
                self.send_header("Location", "https://evil.example/steal")
                self.end_headers()
            elif self.path == "/notfound":
                self.send_response(404)
                self.end_headers()
            elif self.path == "/huge":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b"[" + b"0," * 200 + b"0]")
            else:
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(b'{"ok":true}')

    server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        api = mod.Api(f"http://127.0.0.1:{port}", secret)
        assert api.get("/ok") == {"ok": True}
        assert seen_headers[-1]["authorization"] == f"Bearer {secret}"
        assert seen_headers[-1]["x-github-api-version"] == mod.API_VERSION

        status, payload, _ = api.get_with_status("/notfound")
        assert status == 404 and payload is None

        with pytest.raises(mod.ApiError) as exc_info:
            api.get("/redirect")
        assert "302" in str(exc_info.value)
        assert secret not in str(exc_info.value)

        with pytest.raises(mod.ApiError, match="cross-origin"):
            api.get_with_status("https://evil.example/next-page")

        with pytest.raises(ValueError, match="must be https"):
            mod.Api("http://api.github.com", secret)
    finally:
        server.shutdown()
        server.server_close()


# ---------------------------------------------------------------------------
# End-to-end bash execution of the publish job step against a stub `gh`
# ---------------------------------------------------------------------------


def _publish_step_run() -> str:
    doc = _load_workflow()
    step = next(s for s in doc["jobs"]["publish"]["steps"] if s.get("name") == "Create the GitHub release")
    return str(step["run"])


def _run_publish_step(
    tmp_path: Path,
    *,
    tag_lookup_status: str = "404",
    releases_by_page: dict[int, str] | None = None,
    releases_default_page: str = "[]",
    releases_exit: int = 0,
    live_ref_json: str | None = None,
    live_tag_json: str | None = None,
    create_exit: int = 0,
    env_overrides: dict[str, str] | None = None,
    notes_content: bytes | None = b"### Added\n\n- Verified release notes.\n",
    symlink_notes: bool = False,
) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
    work = tmp_path / "work"
    work.mkdir(exist_ok=True)
    notes_dir = work / "notes"
    notes_dir.mkdir(exist_ok=True)
    notes_file = notes_dir / "release-notes.md"

    digest = ""
    if symlink_notes:
        target = work / "real-notes.md"
        target.write_bytes(notes_content or b"x\n")
        notes_file.symlink_to(target)
        digest = hashlib.sha256(target.read_bytes()).hexdigest()
    elif notes_content is not None:
        notes_file.write_bytes(notes_content)
        digest = hashlib.sha256(notes_content).hexdigest()
    else:
        digest = "0" * 64

    default_ref_json = json.dumps(
        {
            "ref": f"refs/tags/{GOOD_TAG}",
            "object": {"sha": GOOD_TAG_SHA, "type": "tag"},
        }
    )
    default_tag_json = json.dumps(
        {
            "sha": GOOD_TAG_SHA,
            "tag": GOOD_TAG,
            "object": {"sha": GOOD_COMMIT_SHA, "type": "commit"},
            "verification": {
                "verified": True,
                "reason": "valid",
                "signature": "-----BEGIN SSH SIGNATURE-----\nabc\n-----END SSH SIGNATURE-----\n",
            },
        }
    )

    bin_dir = tmp_path / "bin"
    bin_dir.mkdir(exist_ok=True)
    log_file = tmp_path / "gh-calls.jsonl"
    pages_file = tmp_path / "stub-pages.json"
    pages_file.write_text(
        json.dumps(
            {
                "pages": {str(k): v for k, v in (releases_by_page or {}).items()},
                "default": releases_default_page,
                "live_ref": default_ref_json if live_ref_json is None else live_ref_json,
                "live_tag": default_tag_json if live_tag_json is None else live_tag_json,
            }
        ),
        encoding="utf-8",
    )
    stub_gh = bin_dir / "gh"
    stub_gh.write_text(
        f"""#!{sys.executable}
import json, os, sys, urllib.parse

argv = sys.argv[1:]
with open(os.environ["GH_LOG_FILE"], "a", encoding="utf-8") as fh:
    fh.write(json.dumps(argv) + "\\n")

with open(os.environ["STUB_CFG_FILE"], encoding="utf-8") as fh:
    cfg = json.load(fh)

if argv[:2] == ["api", "--include"]:
    status = os.environ["STUB_TAG_STATUS"]
    if status == "200":
        print("HTTP/2.0 200 OK\\r\\n\\r\\n{{\\"id\\": 1, \\"tag_name\\": \\"v1.46.0\\"}}")
        sys.exit(0)
    if status == "404":
        print("HTTP/2.0 404 Not Found\\r\\n\\r\\n{{\\"message\\": \\"Not Found\\"}}")
        sys.exit(1)
    if status == "500":
        print("HTTP/2.0 500 Internal Server Error\\r\\n\\r\\n{{}}")
        sys.exit(1)
    sys.exit(1)

if len(argv) == 2 and argv[0] == "api" and "/releases?" in argv[1]:
    query = urllib.parse.parse_qs(urllib.parse.urlsplit(argv[1]).query)
    page = query.get("page", ["1"])[0]
    print(cfg["pages"].get(page, cfg["default"]))
    sys.exit(int(os.environ["STUB_RELEASES_EXIT"]))

if len(argv) == 2 and argv[0] == "api" and "/git/ref/tags/" in argv[1]:
    print(cfg["live_ref"])
    sys.exit(0)

if len(argv) == 2 and argv[0] == "api" and "/git/tags/" in argv[1]:
    print(cfg["live_tag"])
    sys.exit(0)

if argv[:2] == ["release", "create"]:
    print("https://github.com/ChiefGyk3D/git-your-ship-together/releases/tag/" + argv[2])
    sys.exit(int(os.environ["STUB_CREATE_EXIT"]))

sys.stderr.write(f"unexpected gh invocation: {{argv!r}}\\n")
sys.exit(99)
""",
        encoding="utf-8",
    )
    stub_gh.chmod(0o700)

    env = {
        "PATH": f"{bin_dir}:/usr/local/bin:/usr/bin:/bin",
        "GH_LOG_FILE": str(log_file),
        "STUB_CFG_FILE": str(pages_file),
        "STUB_TAG_STATUS": tag_lookup_status,
        "STUB_RELEASES_EXIT": str(releases_exit),
        "STUB_CREATE_EXIT": str(create_exit),
        "GH_TOKEN": "example-gh-token",
        "GH_REPO": GOOD_REPO,
        "EVENT_NAME": "push",
        "REF": f"refs/tags/{GOOD_TAG}",
        "REF_NAME": GOOD_TAG,
        "EXPECTED_SHA": GOOD_COMMIT_SHA,
        "VERIFIED_TAG": GOOD_TAG,
        "VERIFIED_SHA": GOOD_COMMIT_SHA,
        "EXPECTED_NOTES_SHA256": digest,
        "NOTES_FILE": "notes/release-notes.md",
    }
    if env_overrides:
        env.update(env_overrides)

    proc = subprocess.run(
        ["bash", "-c", _publish_step_run()],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    calls = (
        [json.loads(line) for line in log_file.read_text(encoding="utf-8").splitlines()] if log_file.exists() else []
    )
    return proc, calls


def test_publish_step_creates_release_on_valid_inputs(tmp_path):
    proc, calls = _run_publish_step(tmp_path)
    assert proc.returncode == 0, proc.stdout + proc.stderr
    assert f"Created GitHub release {GOOD_TAG}" in proc.stdout
    create_calls = [c for c in calls if c[:2] == ["release", "create"]]
    assert create_calls == [
        [
            "release",
            "create",
            GOOD_TAG,
            "--title",
            GOOD_TAG,
            "--notes-file",
            "notes/release-notes.md",
            "--verify-tag",
        ]
    ]
    assert "--latest=false" not in create_calls[0]


@pytest.mark.parametrize(
    ("overrides", "expected_msg"),
    [
        ({"EVENT_NAME": "workflow_dispatch"}, "only push events"),
        ({"VERIFIED_TAG": "v1.46.0-rc.1", "REF": "refs/tags/v1.46.0-rc.1", "REF_NAME": "v1.46.0-rc.1"}, "strictly"),
        ({"REF": "refs/tags/v9.9.9"}, "ref does not match"),
        ({"EXPECTED_SHA": OTHER_SHA}, "commit SHA does not match"),
        ({"EXPECTED_NOTES_SHA256": "not-a-sha256"}, "invalid release notes SHA-256"),
        ({"EXPECTED_NOTES_SHA256": "f" * 64}, "digest mismatch"),
    ],
)
def test_publish_step_refuses_tampered_inputs_before_calling_gh(tmp_path, overrides, expected_msg):
    proc, calls = _run_publish_step(tmp_path, env_overrides=overrides)
    assert proc.returncode == 1
    assert expected_msg in proc.stdout
    assert calls == []


def test_publish_step_refuses_missing_empty_or_symlink_notes(tmp_path):
    for label, kwargs in [
        ("missing", {"notes_content": None}),
        ("empty", {"notes_content": b""}),
        ("symlink", {"symlink_notes": True}),
    ]:
        sub = tmp_path / label
        sub.mkdir()
        proc, calls = _run_publish_step(sub, **kwargs)
        assert proc.returncode == 1, label
        assert "missing, symlinked, or empty" in proc.stdout, label
        assert calls == [], label


def test_publish_step_refuses_existing_published_or_draft_release(tmp_path):
    # Published release exists (HTTP 200).
    p1 = tmp_path / "pub"
    p1.mkdir()
    proc1, calls1 = _run_publish_step(p1, tag_lookup_status="200")
    assert proc1.returncode == 1
    assert "already exists" in proc1.stdout
    assert not any(c[:2] == ["release", "create"] for c in calls1)

    # Draft release exists in /releases listing.
    p2 = tmp_path / "draft"
    p2.mkdir()
    draft_page = json.dumps([{"tag_name": GOOD_TAG, "draft": True}])
    proc2, calls2 = _run_publish_step(p2, tag_lookup_status="404", releases_by_page={1: draft_page})
    assert proc2.returncode == 1
    assert "draft or existing release" in proc2.stdout
    assert not any(c[:2] == ["release", "create"] for c in calls2)

    # HTTP 500 on lookup fails closed.
    p3 = tmp_path / "err500"
    p3.mkdir()
    proc3, calls3 = _run_publish_step(p3, tag_lookup_status="500")
    assert proc3.returncode == 1
    assert "HTTP status 500" in proc3.stdout
    assert not any(c[:2] == ["release", "create"] for c in calls3)

    # Malformed /releases payload fails closed.
    p4 = tmp_path / "malformed"
    p4.mkdir()
    proc4, calls4 = _run_publish_step(p4, tag_lookup_status="404", releases_by_page={1: '{"bad": true}'})
    assert proc4.returncode == 1
    assert "malformed" in proc4.stdout
    assert not any(c[:2] == ["release", "create"] for c in calls4)


def test_publish_step_daybreak_r1_refuses_moved_tag_two_doc_json_and_unbounded_pages(tmp_path):
    # Daybreak R1 #1 (Medium/X1): tag moved to a different commit SHA after verify.
    p_moved = tmp_path / "moved"
    p_moved.mkdir()
    moved_tag = json.dumps(
        {
            "sha": GOOD_TAG_SHA,
            "tag": GOOD_TAG,
            "object": {"sha": OTHER_SHA, "type": "commit"},
            "verification": {"verified": True, "reason": "valid", "signature": "sig"},
        }
    )
    proc_moved, calls_moved = _run_publish_step(p_moved, live_tag_json=moved_tag)
    assert proc_moved.returncode == 1
    assert "moved away from verified commit" in proc_moved.stdout
    assert not any(c[:2] == ["release", "create"] for c in calls_moved)

    # Daybreak R1 #1 (Medium/X1): live tag replaced with unsigned or lightweight tag.
    p_unsigned = tmp_path / "unsigned"
    p_unsigned.mkdir()
    unsigned_tag = json.dumps(
        {
            "sha": GOOD_TAG_SHA,
            "tag": GOOD_TAG,
            "object": {"sha": GOOD_COMMIT_SHA, "type": "commit"},
            "verification": {"verified": False, "reason": "unsigned", "signature": None},
        }
    )
    proc_unsigned, calls_unsigned = _run_publish_step(p_unsigned, live_tag_json=unsigned_tag)
    assert proc_unsigned.returncode == 1
    assert "failed signature or target verification" in proc_unsigned.stdout
    assert not any(c[:2] == ["release", "create"] for c in calls_unsigned)

    p_lightweight = tmp_path / "lightweight"
    p_lightweight.mkdir()
    lightweight_ref = json.dumps({"ref": f"refs/tags/{GOOD_TAG}", "object": {"sha": GOOD_COMMIT_SHA, "type": "commit"}})
    proc_lw, calls_lw = _run_publish_step(p_lightweight, live_ref_json=lightweight_ref)
    assert proc_lw.returncode == 1
    assert "not a valid annotated tag" in proc_lw.stdout
    assert not any(c[:2] == ["release", "create"] for c in calls_lw)

    # Oversized live ref response (> 1 MiB) fails closed.
    p_oversize = tmp_path / "oversize"
    p_oversize.mkdir()
    oversized_ref = json.dumps(
        {"ref": f"refs/tags/{GOOD_TAG}", "object": {"sha": GOOD_TAG_SHA, "type": "tag"}, "pad": "x" * 1_100_000}
    )
    proc_big, calls_big = _run_publish_step(p_oversize, live_ref_json=oversized_ref)
    assert proc_big.returncode == 1
    assert not any(c[:2] == ["release", "create"] for c in calls_big)

    # Daybreak R1 #2 (Medium/O1): two JSON documents (first holding a draft for this tag, second empty) fail closed.
    p_twodoc = tmp_path / "twodoc"
    p_twodoc.mkdir()
    two_docs = json.dumps([{"tag_name": GOOD_TAG, "draft": True}]) + "\n[]\n"
    proc_twodoc, calls_twodoc = _run_publish_step(p_twodoc, releases_by_page={1: two_docs})
    assert proc_twodoc.returncode == 1
    assert "malformed" in proc_twodoc.stdout
    assert not any(c[:2] == ["release", "create"] for c in calls_twodoc)

    # Daybreak R1 #3 (Low/B1): stops on page 2 when draft is found (does not fetch page 3) and caps at 20 full pages.
    full_other_page = json.dumps([{"tag_name": f"v0.0.{i}", "draft": False} for i in range(100)])
    p_stop = tmp_path / "stop-on-page2"
    p_stop.mkdir()
    proc_stop, calls_stop = _run_publish_step(
        p_stop,
        releases_by_page={1: full_other_page, 2: json.dumps([{"tag_name": GOOD_TAG, "draft": True}])},
    )
    assert proc_stop.returncode == 1
    assert "draft or existing release" in proc_stop.stdout
    page_calls = [c for c in calls_stop if len(c) == 2 and c[0] == "api" and "/releases?" in c[1]]
    assert len(page_calls) == 2

    p_cap = tmp_path / "page-cap"
    p_cap.mkdir()
    proc_cap, calls_cap = _run_publish_step(p_cap, releases_default_page=full_other_page)
    assert proc_cap.returncode == 1
    assert "exceeded 20 pages" in proc_cap.stdout
    cap_page_calls = [c for c in calls_cap if len(c) == 2 and c[0] == "api" and "/releases?" in c[1]]
    assert len(cap_page_calls) == 20
    assert not any(c[:2] == ["release", "create"] for c in calls_cap)


# ---------------------------------------------------------------------------
# README stale pin regression guard (#317)
# ---------------------------------------------------------------------------

STALE_GYST_PIN_RE = re.compile(
    r"ChiefGyk3D/git-your-ship-together/\.github/(?:workflows|actions)/[^\s@]+@<sha>\s*#\s*v\d+\.\d+\.\d+\b",
    re.IGNORECASE,
)


def test_readme_has_no_stale_literal_gyst_pin_examples():
    text = README.read_text(encoding="utf-8")
    hits = STALE_GYST_PIN_RE.findall(text)
    assert hits == [], f"README.md still has stale literal GYST pin examples: {hits}"
    assert "# v1.3.1" not in text
    assert "# v1.4.0" not in text

    # Negative check: confirm the regex bites if a stale pin returns.
    stale_sample = "uses: ChiefGyk3D/git-your-ship-together/.github/workflows/python-ci.yml@<sha> # v1.3.1"
    assert STALE_GYST_PIN_RE.findall(stale_sample) == [stale_sample.removeprefix("uses: ")]
