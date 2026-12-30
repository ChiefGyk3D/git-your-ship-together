"""Offline download skip behavior in CI vs local runs, and pytest -rs visibility (issue #304).

When CI is set (truthy/non-empty, matching tests/test_wait_ci.py), download or missing-tool
failures must fail the test rather than silently skipping so a green CI run never means
"not run". Local offline runs still skip cleanly with a clear reason, and `-rs` in both
pyproject.toml and .github/workflows/ci.yml keeps skip reasons visible in test logs.
"""

from __future__ import annotations

import hashlib
import re
import shlex
import shutil
import sys
import tomllib

import pytest
import test_gitleaks_scope
import test_pre_commit_hook
import test_security_jobs
from test_workflows import REPO, WORKFLOWS, jobs, load, steps_of

CI_YML = WORKFLOWS / "ci.yml"
PYPROJECT = REPO / "pyproject.toml"


def _fail_fetch(*_args, **_kwargs):
    raise OSError("simulated offline network error")


# --- tests/test_gitleaks_scope.py --------------------------------------------


@pytest.mark.parametrize("ci_value", ["true", "1"])
def test_gitleaks_scope_download_error_fails_in_ci(monkeypatch, ci_value):
    monkeypatch.setenv("CI", ci_value)
    monkeypatch.setattr(test_gitleaks_scope, "_run_bounded_fetch", _fail_fetch)
    with pytest.raises(pytest.fail.Exception, match="cannot download pinned gitleaks"):
        test_gitleaks_scope._download_gitleaks("8.30.1", "0" * 64)


@pytest.mark.parametrize("ci_value", [None, ""])
def test_gitleaks_scope_download_error_skips_locally(monkeypatch, ci_value):
    if ci_value is None:
        monkeypatch.delenv("CI", raising=False)
    else:
        monkeypatch.setenv("CI", ci_value)
    monkeypatch.setattr(test_gitleaks_scope, "_run_bounded_fetch", _fail_fetch)
    with pytest.raises(pytest.skip.Exception, match="no network:"):
        test_gitleaks_scope._download_gitleaks("8.30.1", "0" * 64)


# --- tests/test_security_jobs.py ---------------------------------------------


@pytest.mark.parametrize("ci_value", ["true", "1"])
def test_security_jobs_gitleaks_download_error_fails_in_ci(monkeypatch, tmp_path, ci_value):
    monkeypatch.setenv("CI", ci_value)
    monkeypatch.setattr(test_gitleaks_scope, "_run_bounded_fetch", _fail_fetch)
    with pytest.raises(pytest.fail.Exception, match="cannot download pinned gitleaks"):
        test_security_jobs.test_gitleaks_pinned_release_catches_a_planted_key(tmp_path)


@pytest.mark.parametrize("ci_value", [None, ""])
def test_security_jobs_gitleaks_download_error_skips_locally(monkeypatch, tmp_path, ci_value):
    if ci_value is None:
        monkeypatch.delenv("CI", raising=False)
    else:
        monkeypatch.setenv("CI", ci_value)
    monkeypatch.setattr(test_gitleaks_scope, "_run_bounded_fetch", _fail_fetch)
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


# --- bounded archive download helper (size cap, deadline, curl flags) --------


def test_bounded_fetch_returns_exact_bytes_when_within_limits():
    cmd = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'hello-gitleaks')"]
    data = test_gitleaks_scope._run_bounded_fetch(cmd, max_bytes=1024, deadline_seconds=10.0)
    assert data == b"hello-gitleaks"


def test_bounded_fetch_kills_oversized_stream_and_fails_closed_even_locally(monkeypatch):
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setattr(test_gitleaks_scope, "MAX_GITLEAKS_ARCHIVE_BYTES", 64)
    cmd = [sys.executable, "-c", "import sys; sys.stdout.buffer.write(b'a' * 100000)"]
    monkeypatch.setattr(test_gitleaks_scope, "_gitleaks_curl_cmd", lambda _url, _budget: cmd)
    with pytest.raises(ValueError, match="byte limit"):
        test_gitleaks_scope._download_gitleaks("8.30.1", "0" * 64)


def test_bounded_fetch_enforces_hard_deadline_on_stalled_or_trickling_process():
    # Trickles one byte every 0.05s indefinitely; must be killed at the 0.3s total deadline.
    trickle = (
        "import sys, time\n"
        "for _ in range(100):\n"
        "    sys.stdout.buffer.write(b'x')\n"
        "    sys.stdout.buffer.flush()\n"
        "    time.sleep(0.05)\n"
    )
    cmd = [sys.executable, "-c", trickle]
    with pytest.raises(TimeoutError, match="total deadline"):
        test_gitleaks_scope._run_bounded_fetch(cmd, max_bytes=65536, deadline_seconds=0.3)


def test_bounded_fetch_enforces_hard_deadline_on_silent_stall():
    cmd = [sys.executable, "-c", "import time; time.sleep(30)"]
    with pytest.raises(TimeoutError, match="total deadline"):
        test_gitleaks_scope._run_bounded_fetch(cmd, max_bytes=65536, deadline_seconds=0.2)


def test_bounded_fetch_non_zero_exit_raises_oserror_with_sanitized_stderr():
    cmd = [sys.executable, "-c", "import sys; sys.stderr.write('err\\x1b[31m\\nline2'); sys.exit(22)"]
    with pytest.raises(OSError, match="download exited 22:") as exc_info:
        test_gitleaks_scope._run_bounded_fetch(cmd, max_bytes=1024, deadline_seconds=10.0)
    assert "\x1b" not in str(exc_info.value)


def test_bounded_fetch_bounds_large_stderr_without_deadlock_or_disk_growth():
    script = "import sys\nsys.stderr.buffer.write(b'E' * 500000)\nsys.stderr.buffer.flush()\nsys.exit(7)\n"
    cmd = [sys.executable, "-c", script]
    with pytest.raises(OSError, match="download exited 7:") as exc_info:
        test_gitleaks_scope._run_bounded_fetch(cmd, max_bytes=1024, deadline_seconds=10.0)
    assert len(str(exc_info.value)) < 600


def test_download_gitleaks_verifies_sha256_and_passes_hardened_curl_flags(monkeypatch):
    payload = b"verified-archive-bytes"
    digest = hashlib.sha256(payload).hexdigest()
    cmd = [sys.executable, "-c", f"import sys; sys.stdout.buffer.write({payload!r})"]
    monkeypatch.setattr(test_gitleaks_scope, "_gitleaks_curl_cmd", lambda _url, _budget: cmd)
    assert test_gitleaks_scope._download_gitleaks("8.30.1", digest) == payload
    with pytest.raises(AssertionError, match="pinned sha256"):
        test_gitleaks_scope._download_gitleaks("8.30.1", "0" * 64)


def test_gitleaks_curl_cmd_enforces_https_tls_and_max_time(monkeypatch):
    monkeypatch.setattr(
        test_gitleaks_scope.shutil,
        "which",
        lambda name: "/usr/bin/curl" if name == "curl" else None,
    )
    cmd = test_gitleaks_scope._gitleaks_curl_cmd(
        "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/a.tar.gz", 120.0
    )
    assert cmd[0] == "/usr/bin/curl"
    assert cmd[1] == "-q"
    assert "--proto" in cmd and "=https" in cmd
    assert "--proto-redir" in cmd
    assert "--tlsv1.2" in cmd
    assert "--max-time" in cmd and "120" in cmd
    assert cmd[-2] == "--"


def test_gitleaks_curl_cmd_raises_oserror_when_curl_missing(monkeypatch):
    monkeypatch.setattr(test_gitleaks_scope.shutil, "which", lambda _name: None)
    with pytest.raises(OSError, match="curl is not installed"):
        test_gitleaks_scope._gitleaks_curl_cmd(
            "https://github.com/gitleaks/gitleaks/releases/download/v8.30.1/a.tar.gz", 120.0
        )
