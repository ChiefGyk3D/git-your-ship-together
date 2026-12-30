"""Offline download skip behavior in CI vs local runs, and pytest -rs visibility (issue #304).

When CI is set (truthy/non-empty, matching tests/test_wait_ci.py), download or missing-tool
failures must fail the test rather than silently skipping so a green CI run never means
"not run". Local offline runs still skip cleanly with a clear reason, and `-rs` in both
pyproject.toml and .github/workflows/ci.yml keeps skip reasons visible in test logs.
"""

from __future__ import annotations

import re
import shlex
import shutil
import tomllib
from urllib.error import URLError

import pytest
import test_gitleaks_scope
import test_pre_commit_hook
import test_security_jobs
from test_workflows import REPO, WORKFLOWS, jobs, load, steps_of

CI_YML = WORKFLOWS / "ci.yml"
PYPROJECT = REPO / "pyproject.toml"


def _fail_urlopen(*_args, **_kwargs):
    raise URLError("simulated offline network error")


# --- tests/test_gitleaks_scope.py --------------------------------------------


@pytest.mark.parametrize("ci_value", ["true", "1"])
def test_gitleaks_scope_download_error_fails_in_ci(monkeypatch, ci_value):
    monkeypatch.setenv("CI", ci_value)
    monkeypatch.setattr(test_gitleaks_scope, "urlopen", _fail_urlopen)
    with pytest.raises(pytest.fail.Exception, match="cannot download pinned gitleaks"):
        test_gitleaks_scope._download_gitleaks("8.30.1", "0" * 64)


@pytest.mark.parametrize("ci_value", [None, ""])
def test_gitleaks_scope_download_error_skips_locally(monkeypatch, ci_value):
    if ci_value is None:
        monkeypatch.delenv("CI", raising=False)
    else:
        monkeypatch.setenv("CI", ci_value)
    monkeypatch.setattr(test_gitleaks_scope, "urlopen", _fail_urlopen)
    with pytest.raises(pytest.skip.Exception, match="no network:"):
        test_gitleaks_scope._download_gitleaks("8.30.1", "0" * 64)


# --- tests/test_security_jobs.py ---------------------------------------------


@pytest.mark.parametrize("ci_value", ["true", "1"])
def test_security_jobs_gitleaks_download_error_fails_in_ci(monkeypatch, tmp_path, ci_value):
    monkeypatch.setenv("CI", ci_value)
    monkeypatch.setattr(test_security_jobs, "urlopen", _fail_urlopen)
    with pytest.raises(pytest.fail.Exception, match="cannot download pinned gitleaks"):
        test_security_jobs.test_gitleaks_pinned_release_catches_a_planted_key(tmp_path)


@pytest.mark.parametrize("ci_value", [None, ""])
def test_security_jobs_gitleaks_download_error_skips_locally(monkeypatch, tmp_path, ci_value):
    if ci_value is None:
        monkeypatch.delenv("CI", raising=False)
    else:
        monkeypatch.setenv("CI", ci_value)
    monkeypatch.setattr(test_security_jobs, "urlopen", _fail_urlopen)
    with pytest.raises(pytest.skip.Exception, match="no network:"):
        test_security_jobs.test_gitleaks_pinned_release_catches_a_planted_key(tmp_path)


# --- tests/test_pre_commit_hook.py -------------------------------------------


@pytest.mark.parametrize("ci_value", ["true", "1"])
def test_pre_commit_warm_cache_download_error_fails_in_ci(monkeypatch, tmp_path, ci_value):
    monkeypatch.setenv("CI", ci_value)
    repo = tmp_path / "repo"
    repo.mkdir()
    test_pre_commit_hook.git(repo, "init", "-q")
    with pytest.raises(pytest.fail.Exception, match="cannot download the pinned gitleaks release"):
        test_pre_commit_hook._warm_gitleaks_cache(tmp_path / "cache", repo, GYST_GITLEAKS_URL="file:///nonexistent")


@pytest.mark.parametrize("ci_value", [None, ""])
def test_pre_commit_warm_cache_download_error_skips_locally(monkeypatch, tmp_path, ci_value):
    if ci_value is None:
        monkeypatch.delenv("CI", raising=False)
    else:
        monkeypatch.setenv("CI", ci_value)
    repo = tmp_path / "repo"
    repo.mkdir()
    test_pre_commit_hook.git(repo, "init", "-q")
    with pytest.raises(pytest.skip.Exception, match="cannot download the pinned gitleaks release"):
        test_pre_commit_hook._warm_gitleaks_cache(tmp_path / "cache", repo, GYST_GITLEAKS_URL="file:///nonexistent")


@pytest.mark.parametrize("ci_value", ["true", "1"])
def test_pre_commit_missing_jq_fails_in_ci(monkeypatch, tmp_path, ci_value):
    monkeypatch.setenv("CI", ci_value)
    real_which = shutil.which
    monkeypatch.setattr(
        test_pre_commit_hook.shutil,
        "which",
        lambda name, *a, **kw: None if name == "jq" else real_which(name, *a, **kw),
    )
    with pytest.raises(pytest.fail.Exception, match="jq is required"):
        test_pre_commit_hook.test_jq_fallback_blocks_newline_spoofing_without_python3(None, tmp_path)


@pytest.mark.parametrize("ci_value", [None, ""])
def test_pre_commit_missing_jq_skips_locally(monkeypatch, tmp_path, ci_value):
    if ci_value is None:
        monkeypatch.delenv("CI", raising=False)
    else:
        monkeypatch.setenv("CI", ci_value)
    real_which = shutil.which
    monkeypatch.setattr(
        test_pre_commit_hook.shutil,
        "which",
        lambda name, *a, **kw: None if name == "jq" else real_which(name, *a, **kw),
    )
    with pytest.raises(pytest.skip.Exception, match="jq is required"):
        test_pre_commit_hook.test_jq_fallback_blocks_newline_spoofing_without_python3(None, tmp_path)


# --- pytest -rs configuration in pyproject.toml and ci.yml -------------------


def _has_skip_summary_flag(tokens: list[str]) -> bool:
    for idx, tok in enumerate(tokens):
        if tok == "-r" and idx + 1 < len(tokens):
            chars = tokens[idx + 1]
        elif tok.startswith("-r") and len(tok) > 2:
            chars = tok[2:]
        else:
            continue
        if any(c in chars for c in ("s", "a", "A")):
            return True
    return False


def _pytest_lines_without_rs(run_block: str) -> list[str]:
    missing: list[str] = []
    for raw in run_block.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        if re.match(r"^pytest\b", line):
            tokens = shlex.split(line)
            if not _has_skip_summary_flag(tokens):
                missing.append(line)
    return missing


def test_pyproject_pytest_addopts_enables_skip_reasons():
    config = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    addopts = config["tool"]["pytest"]["ini_options"]["addopts"]
    assert _has_skip_summary_flag(shlex.split(addopts)), addopts


def test_ci_yml_pytest_invocations_pass_rs():
    doc = load(CI_YML)
    seen_jobs: set[str] = set()
    checked = 0
    for job_name, job in jobs(doc).items():
        for step in steps_of(job):
            run_block = str(step.get("run", ""))
            if re.search(r"^\s*pytest\b", run_block, re.M):
                seen_jobs.add(job_name)
                checked += 1
                missing = _pytest_lines_without_rs(run_block)
                assert missing == [], f"{job_name}: pytest invocation missing -rs: {missing}"
    assert {"test", "rescan-live", "dast-live", "fixture-sbom"} <= seen_jobs
    assert checked >= 4


def test_pytest_rs_guard_bites():
    assert _pytest_lines_without_rs("pytest -q -n auto") == ["pytest -q -n auto"]
    assert _pytest_lines_without_rs("pytest -rf tests/test_sbom.py") == ["pytest -rf tests/test_sbom.py"]
    assert _pytest_lines_without_rs("pytest -rN tests/test_sbom.py") == ["pytest -rN tests/test_sbom.py"]
    assert _pytest_lines_without_rs("pytest -q -rs -n auto") == []
    assert _pytest_lines_without_rs('pytest -vv -rs "${targets[@]}"') == []
    assert _pytest_lines_without_rs("pytest -ra tests/test_sbom.py") == []
    assert _pytest_lines_without_rs("pytest -r s tests/test_sbom.py") == []
