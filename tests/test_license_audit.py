"""Whole-tree Python dependency license audit in security.yml (issue #119).

Pins both `scripts/check_licenses.py` and the `license-audit` job in
`.github/workflows/security.yml`:
- Allowed SPDX expressions, classifiers, and legacy headers pass cleanly.
- Denied copyleft/restricted licenses fail closed across PEP 639, legacy
  headers, Trove classifiers, `.egg-info`, and contradictory metadata.
- Compound expressions evaluate three-valued SPDX logic (`MIT OR Apache-2.0`,
  `MIT OR GPL-3.0-only`, `MIT AND GPL-3.0-only`, `GPL-3.0-only OR AGPL-3.0-only`,
  `WITH` exceptions, parentheses).
- Unknown, missing, malformed, and duplicate metadata fail closed by default
  (`license-audit-fail-on-unknown: true`).
- Package allowlisting supports plain names and `pkg:pypi/<name>` PURLs.
- Symlinks, FIFOs, oversized files, empty site-packages, and hostile config or
  workflow-command payloads fail closed safely.
- Inlined script in `security.yml` matches `scripts/check_licenses.py` byte for
  byte, bash steps pass `shellcheck -s bash`, and `security-gate` (`Security
  green`) enforces `license-audit` fail-closed semantics.
"""

from __future__ import annotations

import json
import os
import shutil
import stat
import subprocess
import sys
from pathlib import Path

import pytest
from test_workflows import README, REPO, WORKFLOWS, jobs, load, steps_of, triggers, without_runner_check
from workflow_files import collect_workflows

sys.path.insert(0, str(REPO / "scripts"))
import check_licenses  # noqa: E402

SCRIPT = REPO / "scripts" / "check_licenses.py"
SECURITY_PATH = next(p for p in collect_workflows(WORKFLOWS) if p.name == "security.yml")
DOC = load(SECURITY_PATH)
INPUTS = triggers(DOC)["workflow_call"]["inputs"]
JOBS = jobs(DOC)
LICENSE_JOB = JOBS["license-audit"]
INSTALL_STEP = next(
    s for s in steps_of(LICENSE_JOB) if s.get("name") == "Install pinned dependencies for license audit"
)
AUDIT_STEP = next(s for s in steps_of(LICENSE_JOB) if s.get("name") == "Audit dependency licenses")
GATE_STEP = next(s for s in steps_of(JOBS["security-gate"]) if s.get("name") == "Verify security gate")

HASHED_LOCK = "requests==2.32.5 \\\n    --hash=sha256:" + ("a" * 64) + "\n"
HASHED_LOCK_2 = "fido2==2.0.0 \\\n    --hash=sha256:" + ("b" * 64) + "\n"


def _write_dist_info(
    site: Path,
    name: str,
    version: str = "1.0.0",
    *,
    license_expression: str | list[str] | None = None,
    license_header: str | list[str] | None = None,
    classifiers: list[str] | None = None,
    extra_lines: list[str] | None = None,
) -> Path:
    dist_dir = site / f"{name.replace('-', '_')}-{version}.dist-info"
    dist_dir.mkdir(parents=True, exist_ok=True)
    lines = ["Metadata-Version: 2.4", f"Name: {name}", f"Version: {version}"]
    if isinstance(license_expression, list):
        lines.extend(f"License-Expression: {val}" for val in license_expression)
    elif license_expression is not None:
        lines.append(f"License-Expression: {license_expression}")
    if isinstance(license_header, list):
        lines.extend(f"License: {val}" for val in license_header)
    elif license_header is not None:
        lines.append(f"License: {license_header}")
    for clf in classifiers or []:
        lines.append(f"Classifier: {clf}")
    lines.extend(extra_lines or [])
    (dist_dir / "METADATA").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dist_dir


def _write_exe(path: Path, body: str) -> None:
    path.write_text(body, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)


def _run_cli(
    site: Path,
    *,
    deny: str = check_licenses.DEFAULT_DENY_LICENSES,
    allow: str = "",
    fail_on_unknown: str = "true",
    summary: Path | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "LICENSE_SITE_PACKAGES": str(site),
        "DENY_LICENSES": deny,
        "ALLOW_PACKAGES": allow,
        "FAIL_ON_UNKNOWN": fail_on_unknown,
    }
    if summary is not None:
        env["GITHUB_STEP_SUMMARY"] = str(summary)
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT)],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )


def _run_install_step(
    tmp_path: Path,
    requirements: str,
    *,
    runner_temp: Path | None = None,
) -> tuple[subprocess.CompletedProcess[str], list[list[str]]]:
    stubs = tmp_path / "stubs"
    stubs.mkdir(exist_ok=True)
    log = tmp_path / "pip-calls.jsonl"
    log.unlink(missing_ok=True)
    _write_exe(
        stubs / "python3",
        f"#!{sys.executable}\n"
        "import json, os, sys\n"
        "if len(sys.argv) >= 3 and sys.argv[1] == '-m' and sys.argv[2] == 'pip':\n"
        "    with open(os.environ['CALL_LOG'], 'a', encoding='utf-8') as fh:\n"
        "        fh.write(json.dumps(sys.argv[1:]) + '\\n')\n"
        "    raise SystemExit(0)\n"
        f"os.execv({sys.executable!r}, [{sys.executable!r}, *sys.argv[1:]])\n",
    )
    rtemp = runner_temp if runner_temp is not None else (tmp_path / "rtemp")
    rtemp.mkdir(exist_ok=True)
    env = {
        **os.environ,
        "PATH": f"{stubs}:{os.environ['PATH']}",
        "CALL_LOG": str(log),
        "REQUIREMENTS": requirements,
        "RUNNER_TEMP": str(rtemp),
    }
    done = subprocess.run(
        ["bash", "-c", INSTALL_STEP["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    calls = [json.loads(line) for line in log.read_text(encoding="utf-8").splitlines()] if log.exists() else []
    return done, calls


def _run_gate(
    needs: dict[str, dict[str, object]],
    *,
    tmp_path: Path,
    event: str = "pull_request",
    skip_docs_only: bool = False,
    license_audit: bool = True,
) -> tuple[subprocess.CompletedProcess[str], str]:
    summary = tmp_path / "gate-summary.md"
    summary.unlink(missing_ok=True)
    env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GITHUB_STEP_SUMMARY": str(summary),
        "RESULTS": json.dumps(needs),
        "EVENT_NAME": event,
        "REF": "refs/pull/119/merge",
        "DEFAULT_BRANCH": "main",
        "SKIP_DOCS_ONLY": str(skip_docs_only).lower(),
        "ADVANCED_SECURITY": "true",
        "CODEQL_ENABLED": "true",
        "GITLEAKS_ENABLED": "true",
        "DEPENDENCY_AUDIT_ENABLED": "true",
        "DEPENDENCY_REVIEW_ENABLED": "true",
        "LICENSE_AUDIT_ENABLED": str(license_audit).lower(),
        "SEMGREP_ENABLED": "true",
        "SNYK_ENABLED": "false",
        "SNYK_ON": "schedule",
        "SCORECARD_ENABLED": "false",
    }
    done = subprocess.run(
        ["bash", "-eo", "pipefail", "-c", GATE_STEP["run"]],
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    return done, summary.read_text(encoding="utf-8") if summary.exists() else ""


def _full_gate_needs(**overrides: str | tuple[str, dict[str, str]]) -> dict[str, dict[str, object]]:
    base: dict[str, dict[str, object]] = {
        "classify": {"result": "skipped", "outputs": {}},
        "advanced-security-check": {"result": "success", "outputs": {}},
        "codeql": {"result": "success", "outputs": {}},
        "gitleaks": {"result": "success", "outputs": {}},
        "dependency-audit": {"result": "success", "outputs": {}},
        "dependency-review": {"result": "success", "outputs": {}},
        "license-audit": {"result": "success", "outputs": {}},
        "semgrep": {"result": "success", "outputs": {}},
        "snyk": {"result": "skipped", "outputs": {}},
        "scorecard": {"result": "skipped", "outputs": {}},
    }
    for name, value in overrides.items():
        if isinstance(value, tuple):
            base[name] = {"result": value[0], "outputs": value[1]}
        else:
            base[name] = {"result": value, "outputs": {}}
    return base


# --- workflow contract & parity ------------------------------------------------


def test_license_audit_inputs_defaults_and_readme_docs():
    assert INPUTS["license-audit"]["type"] == "boolean"
    assert INPUTS["license-audit"]["default"] is True
    assert INPUTS["license-audit-deny-licenses"]["type"] == "string"
    assert INPUTS["license-audit-deny-licenses"]["default"] == INPUTS["dependency-review-deny-licenses"]["default"]
    assert INPUTS["license-audit-deny-licenses"]["default"] == check_licenses.DEFAULT_DENY_LICENSES
    assert INPUTS["license-audit-allow-packages"]["type"] == "string"
    assert INPUTS["license-audit-allow-packages"]["default"] == ""
    assert INPUTS["license-audit-fail-on-unknown"]["type"] == "boolean"
    assert INPUTS["license-audit-fail-on-unknown"]["default"] is True

    readme = README.read_text(encoding="utf-8")
    for name in (
        "license-audit",
        "license-audit-deny-licenses",
        "license-audit-allow-packages",
        "license-audit-fail-on-unknown",
    ):
        assert f"| `{name}` |" in readme, f"{name} missing from README.md"


def test_license_audit_job_permissions_egress_env_and_no_interpolation():
    assert LICENSE_JOB["name"] == "License audit"
    assert LICENSE_JOB["needs"] == "classify"
    assert LICENSE_JOB["permissions"] == {"contents": "read"}
    assert LICENSE_JOB["timeout-minutes"] == "${{ inputs.timeout-minutes }}"
    assert "doppler" not in str(LICENSE_JOB).lower()
    assert "secrets." not in str(LICENSE_JOB)
    assert "id-token" not in str(LICENSE_JOB)

    hr = steps_of(LICENSE_JOB)[0]
    assert hr["uses"].startswith("step-security/harden-runner@")
    assert hr["with"]["disable-sudo"] is True
    assert without_runner_check(hr["with"]["egress-policy"]) == (
        "${{ inputs.egress-policy-secretless == 'audit' && 'audit' || 'block' }}"
    )

    for step in (INSTALL_STEP, AUDIT_STEP):
        assert step.get("shell") == "bash"
        assert "${{" not in step["run"], f"{step['name']} must never interpolate expressions in run:"
    assert INSTALL_STEP["env"] == {"REQUIREMENTS": "${{ inputs.pip-audit-requirements }}"}
    assert "--require-hashes" in INSTALL_STEP["run"]
    assert "--only-binary=:all:" in INSTALL_STEP["run"]
    assert AUDIT_STEP["env"] == {
        "LICENSE_SITE_PACKAGES": "${{ runner.temp }}/license-audit-site",
        "DENY_LICENSES": "${{ inputs.license-audit-deny-licenses }}",
        "ALLOW_PACKAGES": "${{ inputs.license-audit-allow-packages }}",
        "FAIL_ON_UNKNOWN": "${{ inputs.license-audit-fail-on-unknown }}",
    }
    assert "python3 -I - <<'PY'" in AUDIT_STEP["run"]


def test_inlined_script_is_byte_for_byte_identical_to_check_licenses_py():
    marker = "python3 -I - <<'PY'\n"
    assert marker in AUDIT_STEP["run"]
    inlined = AUDIT_STEP["run"].split(marker, 1)[1].rsplit("\nPY", 1)[0] + "\n"
    disk = SCRIPT.read_text(encoding="utf-8")
    assert inlined == disk
    assert inlined + "# drift\n" != disk


def test_security_workflow_stays_within_audit_baseline_max_workflow_bytes():
    import audit_baseline

    raw = (WORKFLOWS / "security.yml").read_bytes()
    limit = audit_baseline.MAX_WORKFLOW_BYTES
    assert len(raw) <= limit, f"security.yml ({len(raw)} bytes) exceeds MAX_WORKFLOW_BYTES ({limit})"


def test_license_audit_bash_steps_pass_shellcheck():
    shellcheck = shutil.which("shellcheck")
    if shellcheck is None:
        if os.environ.get("CI"):
            pytest.fail("shellcheck is required in CI")
        pytest.skip("shellcheck not installed")
    for step in (INSTALL_STEP, AUDIT_STEP):
        done = subprocess.run(
            [shellcheck, "-s", "bash", "-"],
            input=step["run"],
            capture_output=True,
            text=True,
            timeout=20,
        )
        assert done.returncode == 0, f"{step['name']} failed shellcheck:\n{done.stdout}\n{done.stderr}"


# --- install step validation & multi-file handling ----------------------------


def test_install_step_supports_single_and_multi_file_hashed_locks(tmp_path):
    (tmp_path / "requirements.txt").write_text(HASHED_LOCK, encoding="utf-8")
    (tmp_path / "requirements-extra.txt").write_text(HASHED_LOCK_2, encoding="utf-8")

    done, calls = _run_install_step(tmp_path, "requirements.txt\nrequirements-extra.txt\n")
    assert done.returncode == 0, done.stdout + done.stderr
    assert len(calls) == 1
    cmd = calls[0]
    assert cmd[:7] == [
        "-m",
        "pip",
        "install",
        "--disable-pip-version-check",
        "--no-input",
        "--require-hashes",
        "--only-binary=:all:",
    ]
    assert "--no-compile" in cmd
    assert "--target" in cmd
    target_dir = Path(cmd[cmd.index("--target") + 1])
    assert target_dir.is_dir() and target_dir.name == "license-audit-site"
    assert cmd[-4:] == ["-r", "requirements.txt", "-r", "requirements-extra.txt"]


@pytest.mark.parametrize(
    "bad_input",
    [
        "",
        "   \t\r\n",
        "--foo",
        "-r",
        "../requirements.txt",
        "./requirements.txt",
        "/etc/passwd",
        "ops//requirements.txt",
        "missing.txt",
        "requirements.txt requirements.txt",
        "requirements.txt;id",
        "$(id)",
    ],
)
def test_install_step_rejects_malicious_or_missing_requirements_paths(tmp_path, bad_input):
    (tmp_path / "requirements.txt").write_text(HASHED_LOCK, encoding="utf-8")
    done, calls = _run_install_step(tmp_path, bad_input)
    assert done.returncode != 0
    assert calls == []


def test_install_step_rejects_unhashed_comment_spoofed_symlink_and_over_limit(tmp_path):
    (tmp_path / "unhashed.txt").write_text("requests==2.32.5\n", encoding="utf-8")
    done, calls = _run_install_step(tmp_path, "unhashed.txt")
    assert done.returncode != 0 and "has no hashes" in done.stdout and calls == []

    (tmp_path / "comment-hash.txt").write_text("# --hash=sha256:" + ("a" * 64) + "\nrequests==2.32.5\n")
    done_c, calls_c = _run_install_step(tmp_path, "comment-hash.txt")
    assert done_c.returncode != 0 and "has no hashes" in done_c.stdout and calls_c == []

    outside = tmp_path / "outside.txt"
    outside.write_text(HASHED_LOCK, encoding="utf-8")
    (tmp_path / "link.txt").symlink_to(outside)
    done_l, calls_l = _run_install_step(tmp_path, "link.txt")
    assert done_l.returncode != 0 and "symlink" in done_l.stdout and calls_l == []

    rtemp = tmp_path / "rtemp-sym"
    rtemp.mkdir()
    real_dir = tmp_path / "real-target"
    real_dir.mkdir()
    (rtemp / "license-audit-site").symlink_to(real_dir)
    (tmp_path / "requirements.txt").write_text(HASHED_LOCK, encoding="utf-8")
    done_t, calls_t = _run_install_step(tmp_path, "requirements.txt", runner_temp=rtemp)
    assert done_t.returncode != 0 and "symlinked target" in done_t.stdout and calls_t == []

    many = []
    for n in range(101):
        name = f"req-{n}.txt"
        (tmp_path / name).write_text(HASHED_LOCK, encoding="utf-8")
        many.append(name)
    done_m, calls_m = _run_install_step(tmp_path, "\n".join(many))
    assert done_m.returncode != 0 and "at most 100" in done_m.stdout and calls_m == []


@pytest.mark.parametrize(
    "bad_lock_body",
    [
        "--only-binary :none:\n" + HASHED_LOCK,
        "--no-binary :all:\n" + HASHED_LOCK,
        "'--only-binary' ':none:'\n" + HASHED_LOCK,
        "--no-\\\nbinary :all:\n" + HASHED_LOCK,
        "-r other.txt\n" + HASHED_LOCK,
        "-c constraints.txt\n" + HASHED_LOCK,
        "-e .\n" + HASHED_LOCK,
        "-f ./wheels\n" + HASHED_LOCK,
        f"demo==1.0.0 --hash=sha256:{'a' * 64} --only-binary=:none:\n",
        f'demo==1.0.0; python_version == "--hash=sha256:{"a" * 64}"\n',
        f"demo @ file:///tmp/evil.tar.gz --hash=sha256:{'a' * 64}\n",
        f"demo @ https://files.pythonhosted.org/packages/source/d/demo/demo-1.0.0.tar.gz --hash=sha256:{'a' * 64}\n",
        f"https://files.pythonhosted.org/packages/source/d/demo/demo-1.0.0.tar.gz --hash=sha256:{'a' * 64}\n",
        f"git+https://github.com/example/demo.git@deadbeef --hash=sha256:{'a' * 64}\n",
        f"./evil.tar.gz --hash=sha256:{'a' * 64}\n",
        f"evil-1.0.0.tar.gz --hash=sha256:{'a' * 64}\n",
        HASHED_LOCK + "unhashed-second==1.0.0\n",
    ],
)
def test_install_step_rejects_sdist_overrides_and_disallowed_pip_options_in_lock(tmp_path, bad_lock_body):
    """Regression for Daybreak #1: PR-controlled lockfiles cannot re-enable sdists or smuggle pip flags."""
    (tmp_path / "requirements.txt").write_text(bad_lock_body, encoding="utf-8")
    done, calls = _run_install_step(tmp_path, "requirements.txt")
    assert done.returncode != 0, f"expected rejection for:\n{bad_lock_body}"
    assert "::error title=license-audit::" in done.stdout
    assert calls == []


def test_install_step_accepts_repo_requirements_dev_lock(tmp_path):
    """Sanity check: the repository's own hashed requirements-dev.txt passes the lock validator."""
    dev_lock = (REPO / "requirements-dev.txt").read_text(encoding="utf-8")
    (tmp_path / "requirements-dev.txt").write_text(dev_lock, encoding="utf-8")
    done, calls = _run_install_step(tmp_path, "requirements-dev.txt")
    assert done.returncode == 0, done.stdout + done.stderr
    assert len(calls) == 1 and "--only-binary=:all:" in calls[0]


def test_install_step_accepts_large_hashed_lock_without_sigpipe(tmp_path):
    """Regression: large lockfiles (>128 KiB) must not fail under pipefail from grep -q closing a pipe early."""
    large_lock = "".join(f"pkg{i}==1.0.0 \\\n    --hash=sha256:{'a' * 64}\n" for i in range(2000))
    assert len(large_lock.encode("utf-8")) > 128 * 1024
    (tmp_path / "requirements-large.txt").write_text(large_lock, encoding="utf-8")
    done, calls = _run_install_step(tmp_path, "requirements-large.txt")
    assert done.returncode == 0, done.stdout + done.stderr
    assert len(calls) == 1 and "--only-binary=:all:" in calls[0]


# --- allowed, denied, compound, and unknown license evaluation ----------------


@pytest.mark.parametrize(
    "expr",
    [
        "MIT",
        "Apache-2.0",
        "BSD-2-Clause",
        "BSD-3-Clause",
        "ISC",
        "MPL-2.0",
        "PSF-2.0",
        "0BSD",
        "MIT OR Apache-2.0",
        "Apache-2.0 OR BSD-2-Clause",
        "MIT OR GPL-3.0-only",
        "(MIT AND BSD-3-Clause) OR AGPL-3.0-only",
        "Apache-2.0 WITH LLVM-exception",
        "MIT OR Custom-Commercial-1.0",
    ],
)
def test_allowed_spdx_expressions_pass(tmp_path, expr):
    site = tmp_path / "site"
    _write_dist_info(site, "good-pkg", "1.2.3", license_expression=expr)
    done = _run_cli(site)
    assert done.returncode == 0, done.stdout + done.stderr
    assert "ALLOWED" in done.stdout and "::notice title=license-audit::" in done.stdout


@pytest.mark.parametrize(
    "expr",
    [
        "GPL-3.0-only",
        "GPL-3.0-or-later",
        "GPL-3.0+",
        "GPL-3.0",
        "GPL-2.0-only",
        "GPL-2.0-or-later",
        "AGPL-3.0-only",
        "AGPL-3.0-or-later",
        "LGPL-3.0-only",
        "LGPL-3.0-or-later",
        "SSPL-1.0",
        "MIT AND GPL-3.0-only",
        "(MIT OR Apache-2.0) AND GPL-3.0-only",
        "GPL-3.0-only OR AGPL-3.0-only",
        "GPL-2.0-only WITH Classpath-exception-2.0",
    ],
)
def test_denied_spdx_expressions_fail_closed(tmp_path, expr):
    site = tmp_path / "site"
    _write_dist_info(site, "bad-pkg", "2.0.0", license_expression=expr)
    summary = tmp_path / "summary.md"
    done = _run_cli(site, summary=summary)
    assert done.returncode == 1
    assert "DENIED" in done.stdout and "::error title=license-audit::" in done.stdout
    assert "bad-pkg" in summary.read_text(encoding="utf-8")


def test_specific_deny_only_vs_or_later_and_unversioned_gpl():
    deny_only = check_licenses.parse_deny_licenses("GPL-3.0-only")
    assert check_licenses.is_denied_license("GPL-3.0-only", deny_only) is True
    assert check_licenses.is_denied_license("GPL-3.0", deny_only) is True
    assert check_licenses.is_denied_license("GPL-3.0-or-later", deny_only) is False

    default_deny = check_licenses.parse_deny_licenses(check_licenses.DEFAULT_DENY_LICENSES)
    assert check_licenses.is_denied_license("GPL", default_deny) is True
    assert check_licenses.is_denied_license("AGPL", default_deny) is True
    assert check_licenses.is_denied_license("LGPL", default_deny) is True


def test_legacy_classifiers_headers_dual_license_and_contradiction(tmp_path):
    site = tmp_path / "site"
    _write_dist_info(
        site,
        "dateutil-like",
        "2.9.0",
        license_header="Dual License",
        classifiers=[
            "License :: OSI Approved :: Apache Software License",
            "License :: OSI Approved :: BSD License",
        ],
    )
    _write_dist_info(
        site,
        "psf-pkg",
        "1.0.0",
        license_header="PSFL",
        classifiers=["License :: OSI Approved :: Python Software Foundation License"],
    )
    _write_dist_info(site, "hdr-only", "1.0.0", license_header="Apache 2.0")
    done = _run_cli(site)
    assert done.returncode == 0, done.stdout + done.stderr

    # Contradiction: permissive License header + copyleft Classifier must fail closed!
    bad_site = tmp_path / "bad-site"
    _write_dist_info(
        bad_site,
        "contradict",
        "1.0.0",
        license_header="MIT",
        classifiers=["License :: OSI Approved :: GNU General Public License v3 (GPLv3)"],
    )
    bad = _run_cli(bad_site)
    assert bad.returncode == 1 and "DENIED" in bad.stdout


@pytest.mark.parametrize(
    ("kwargs", "expected_detail"),
    [
        ({}, "no recognized license metadata"),
        ({"license_header": "UNKNOWN"}, "no recognized license metadata"),
        ({"license_header": "Custom-Proprietary-1.0"}, "unrecognized"),
        ({"license_expression": ""}, "empty License-Expression"),
        ({"license_expression": "(MIT OR"}, "unexpected end"),
        ({"license_expression": "MIT AND Custom-Unknown-1.0"}, "unrecognized"),
        ({"license_expression": "GPL-3.0-only OR Custom-Unknown-1.0"}, "unrecognized"),
        ({"license_expression": "MIT WITH Unknown-Exception"}, "unrecognized"),
        ({"license_expression": ["MIT", "Apache-2.0"]}, "duplicate License-Expression"),
        ({"license_header": ["MIT", "Apache-2.0"]}, "duplicate License"),
        ({"license_header": ["UNKNOWN", "MIT"]}, "duplicate License"),
        ({"classifiers": ["License :: Other/Proprietary License"]}, "unrecognized"),
        ({"classifiers": ["License :: Proprietary :: MIT License"]}, "unrecognized"),
        ({"classifiers": ["License :: OSI Approved :: Nested :: MIT License"]}, "unrecognized"),
        ({"classifiers": ["License :: OSI Approved"]}, "unrecognized"),
    ],
)
def test_unknown_missing_malformed_and_duplicate_metadata_fail_closed(tmp_path, kwargs, expected_detail):
    site = tmp_path / "site"
    _write_dist_info(site, "mystery-pkg", "0.1.0", **kwargs)
    done = _run_cli(site, fail_on_unknown="true")
    assert done.returncode == 1
    assert expected_detail in done.stdout or "UNKNOWN" in done.stdout

    # Opting out of fail-on-unknown downgrades UNKNOWN to warning and exits 0 (while DENIED still fails).
    relaxed = _run_cli(site, fail_on_unknown="false")
    assert relaxed.returncode == 0, relaxed.stdout + relaxed.stderr
    assert "::warning title=license-audit::" in relaxed.stdout

    _write_dist_info(site, "copyleft-pkg", "1.0.0", license_expression="AGPL-3.0-only")
    still_denied = _run_cli(site, fail_on_unknown="false")
    assert still_denied.returncode == 1 and "DENIED" in still_denied.stdout


def test_duplicate_header_smuggling_with_denied_license_reports_denied(tmp_path):
    site = tmp_path / "site"
    _write_dist_info(site, "smuggle", "1.0.0", license_expression=["MIT", "GPL-3.0-only"])
    done = _run_cli(site, fail_on_unknown="false")
    assert done.returncode == 1 and "DENIED" in done.stdout

    # Malformed License-Expression containing a denied ID must stay DENIED even when fail-on-unknown=false.
    site_mal = tmp_path / "site-mal-denied"
    _write_dist_info(site_mal, "mal-denied", "1.0.0", license_expression="GPL-3.0-only WITH")
    done_mal = _run_cli(site_mal, fail_on_unknown="false")
    assert done_mal.returncode == 1 and "DENIED" in done_mal.stdout

    site_dup_mal = tmp_path / "site-dup-mal-denied"
    _write_dist_info(site_dup_mal, "dup-mal-denied", "1.0.0", license_expression=["MIT", "GPL-3.0-only WITH"])
    done_dup_mal = _run_cli(site_dup_mal, fail_on_unknown="false")
    assert done_dup_mal.returncode == 1 and "DENIED" in done_dup_mal.stdout


def test_contradictory_legacy_license_or_classifier_with_license_expression_fails_closed(tmp_path):
    """Regression for Daybreak #2: permissive License-Expression cannot hide a denied License or Classifier."""
    site_hdr = tmp_path / "site-hdr"
    _write_dist_info(site_hdr, "sneaky-hdr", "1.0.0", license_expression="MIT", license_header="GPL-3.0-only")
    res_hdr = _run_cli(site_hdr, fail_on_unknown="false")
    assert res_hdr.returncode == 1 and "DENIED" in res_hdr.stdout

    site_cls = tmp_path / "site-cls"
    _write_dist_info(
        site_cls,
        "sneaky-cls",
        "1.0.0",
        license_expression="MIT",
        classifiers=["License :: OSI Approved :: GNU General Public License v3 (GPLv3)"],
    )
    res_cls = _run_cli(site_cls, fail_on_unknown="false")
    assert res_cls.returncode == 1 and "DENIED" in res_cls.stdout

    site_folded = tmp_path / "site-folded"
    _write_dist_info(
        site_folded,
        "sneaky-folded",
        "1.0.0",
        license_expression="MIT",
        license_header="MIT AND\n    GPL-3.0-only",
    )
    res_folded = _run_cli(site_folded, fail_on_unknown="false")
    assert res_folded.returncode == 1 and "DENIED" in res_folded.stdout

    site_malformed = tmp_path / "site-malformed"
    _write_dist_info(
        site_malformed,
        "sneaky-bad-expr",
        "1.0.0",
        license_expression="(MIT OR",
        license_header="GPL-3.0-only",
    )
    res_malformed = _run_cli(site_malformed, fail_on_unknown="false")
    assert res_malformed.returncode == 1 and "DENIED" in res_malformed.stdout

    # Regression for Daybreak R2-2: unparseable legacy License header alongside License-Expression
    # must never silently pass as ALLOWED; recognizable denied IDs return DENIED, others return UNKNOWN.
    site_unparseable_denied = tmp_path / "site-unparseable-denied"
    _write_dist_info(
        site_unparseable_denied,
        "sneaky-semi",
        "1.0.0",
        license_expression="MIT",
        license_header="GPL-3.0-only; see LICENSE",
    )
    res_ud = _run_cli(site_unparseable_denied, fail_on_unknown="false")
    assert res_ud.returncode == 1 and "DENIED" in res_ud.stdout

    site_unparseable_legacy_only = tmp_path / "site-unparseable-legacy"
    _write_dist_info(
        site_unparseable_legacy_only,
        "sneaky-legacy-semi",
        "1.0.0",
        license_header="GPL-3.0-only; see LICENSE",
        classifiers=["License :: OSI Approved :: MIT License"],
    )
    res_ulo = _run_cli(site_unparseable_legacy_only, fail_on_unknown="false")
    assert res_ulo.returncode == 1 and "DENIED" in res_ulo.stdout

    # Regression for Daybreak L1-1: spelled-out denied legacy License header with permissive classifier fails closed.
    for idx, spelled in enumerate(
        (
            "GNU Affero General Public License v3",
            "GNU General Public License, version 3",
            "Server Side Public License",
        )
    ):
        site_spelled = tmp_path / f"site-spelled-{idx}"
        _write_dist_info(
            site_spelled,
            f"spelled-{idx}",
            "1.0.0",
            license_header=spelled,
            classifiers=["License :: OSI Approved :: MIT License"],
        )
        res_sp = _run_cli(site_spelled, fail_on_unknown="false")
        assert res_sp.returncode == 1 and "DENIED" in res_sp.stdout, spelled

    site_unparseable_unknown = tmp_path / "site-unparseable-unknown"
    _write_dist_info(
        site_unparseable_unknown,
        "ambiguous-legacy",
        "1.0.0",
        license_expression="MIT",
        license_header="Custom terms; see LICENSE",
    )
    res_uu = _run_cli(site_unparseable_unknown, fail_on_unknown="true")
    assert res_uu.returncode == 1 and "UNKNOWN" in res_uu.stdout
    res_uu_optout = _run_cli(site_unparseable_unknown, fail_on_unknown="false")
    assert res_uu_optout.returncode == 0 and "::warning title=license-audit::" in res_uu_optout.stdout

    # Agreeing PEP 639 + legacy metadata (and placeholder License: UNKNOWN) still passes.
    site_ok = tmp_path / "site-ok"
    _write_dist_info(
        site_ok,
        "clean-pep639",
        "1.0.0",
        license_expression="MIT",
        license_header="MIT",
        classifiers=[
            "License :: OSI Approved",
            "License :: OSI Approved :: MIT License",
        ],
    )
    _write_dist_info(
        site_ok,
        "pep639-with-placeholder",
        "1.0.0",
        license_expression="Apache-2.0",
        license_header="UNKNOWN",
    )
    res_ok = _run_cli(site_ok)
    assert res_ok.returncode == 0, res_ok.stdout + res_ok.stderr


def test_classifier_count_and_length_limits_fail_closed_without_truncation(tmp_path):
    """Regression for Daybreak #3: >MAX_CLASSIFIERS never silently discards trailing denied classifiers."""
    site = tmp_path / "site-pad"
    padded_classifiers = [f"Topic :: Software Development :: Lib{i}" for i in range(check_licenses.MAX_CLASSIFIERS)]
    padded_classifiers.append("License :: OSI Approved :: GNU General Public License v3 (GPLv3)")
    _write_dist_info(site, "padded-pkg", "1.0.0", license_header="MIT", classifiers=padded_classifiers)

    # Must fail closed even when fail_on_unknown is false!
    res = _run_cli(site, fail_on_unknown="false")
    assert res.returncode == 1
    assert "classifiers; limit is" in res.stdout

    # Oversized License classifier also fails closed instead of silently returning None.
    site_long = tmp_path / "site-long"
    long_clf = "License :: OSI Approved :: " + ("A" * (check_licenses.MAX_CLASSIFIER_LEN + 10))
    _write_dist_info(site_long, "long-clf", "1.0.0", license_header="MIT", classifiers=[long_clf])
    res_long = _run_cli(site_long, fail_on_unknown="false")
    assert res_long.returncode == 1
    assert "exceeding" in res_long.stdout


def test_allow_packages_supports_plain_names_pep503_and_pypi_purls(tmp_path):
    site = tmp_path / "site"
    _write_dist_info(site, "My_Tool", "1.0.0", license_expression="LGPL-3.0-only")
    _write_dist_info(site, "Other.Pkg", "2.0.0", license_expression="GPL-3.0-only")

    denied = _run_cli(site)
    assert denied.returncode == 1

    allowed = _run_cli(site, allow="my-tool, pkg:pypi/other_pkg")
    assert allowed.returncode == 0, allowed.stdout + allowed.stderr
    assert "EXEMPT(DENIED)" in allowed.stdout


def test_egg_info_distributions_cannot_bypass_license_audit(tmp_path):
    site_dir = tmp_path / "egg-dir"
    egg = site_dir / "legacy_pkg-1.0.0.egg-info"
    egg.mkdir(parents=True)
    (egg / "PKG-INFO").write_text("Name: legacy-pkg\nVersion: 1.0.0\nLicense: GPL-3.0-only\n", encoding="utf-8")
    assert _run_cli(site_dir).returncode == 1

    site_file = tmp_path / "egg-file"
    site_file.mkdir()
    (site_file / "legacy_file-1.0.0.egg-info").write_text(
        "Name: legacy-file\nVersion: 1.0.0\nLicense: AGPL-3.0-only\n", encoding="utf-8"
    )
    assert _run_cli(site_file).returncode == 1


# --- security boundaries: filesystem, config, bounds, sanitization ------------


def test_empty_site_packages_and_filesystem_hazards_fail_closed(tmp_path):
    empty = tmp_path / "empty"
    empty.mkdir()
    res_empty = _run_cli(empty)
    assert res_empty.returncode == 1 and "no installed distributions" in res_empty.stdout

    # Symlinked site-packages
    sym_site = tmp_path / "sym-site"
    sym_site.symlink_to(empty)
    assert _run_cli(sym_site).returncode == 1

    # Symlinked METADATA
    site_sym = tmp_path / "site-sym"
    outside = tmp_path / "outside.txt"
    outside.write_text("Name: x\nVersion: 1.0\nLicense-Expression: MIT\n", encoding="utf-8")
    d = site_sym / "x-1.0.dist-info"
    d.mkdir(parents=True)
    (d / "METADATA").symlink_to(outside)
    assert _run_cli(site_sym).returncode == 1

    # Oversized METADATA (>1 MiB)
    site_big = tmp_path / "site-big"
    d_big = site_big / "big-1.0.dist-info"
    d_big.mkdir(parents=True)
    (d_big / "METADATA").write_bytes(
        b"Name: big\nVersion: 1.0\nLicense-Expression: MIT\n\n" + (b"x" * (check_licenses.MAX_METADATA_BYTES + 10))
    )
    assert _run_cli(site_big).returncode == 1

    # FIFO METADATA (must not hang!)
    if hasattr(os, "mkfifo"):
        site_fifo = tmp_path / "site-fifo"
        d_fifo = site_fifo / "fifo-1.0.dist-info"
        d_fifo.mkdir(parents=True)
        os.mkfifo(d_fifo / "METADATA")
        assert _run_cli(site_fifo).returncode == 1

    # Duplicate Name header (prevents allow-packages spoofing)
    site_dup = tmp_path / "site-dup"
    _write_dist_info(
        site_dup,
        "allowed-pkg",
        "1.0.0",
        license_expression="GPL-3.0-only",
        extra_lines=["Name: evil-pkg"],
    )
    assert _run_cli(site_dup, allow="allowed-pkg").returncode == 1

    # Symlinked GITHUB_STEP_SUMMARY fails closed
    site_ok = tmp_path / "site-ok"
    _write_dist_info(site_ok, "ok-pkg", "1.0.0", license_expression="MIT")
    real_sum = tmp_path / "real-sum.md"
    real_sum.write_text("", encoding="utf-8")
    sym_sum = tmp_path / "sym-sum.md"
    sym_sum.symlink_to(real_sum)
    assert _run_cli(site_ok, summary=sym_sum).returncode == 1


@pytest.mark.parametrize(
    ("deny", "allow", "fail_on_unknown"),
    [
        ("MIT;id", "", "true"),
        ("$(id)", "", "true"),
        ("GPL-3.0", "pkg:pypi/foo@1.0.0", "true"),
        ("GPL-3.0", "pkg:npm/foo", "true"),
        ("GPL-3.0", "../evil", "true"),
        ("GPL-3.0", "", "True"),
        ("GPL-3.0", "", "yes"),
        ("GPL-3.0", "", ""),
    ],
)
def test_malformed_config_inputs_fail_closed(tmp_path, deny, allow, fail_on_unknown):
    site = tmp_path / "site"
    _write_dist_info(site, "ok-pkg", "1.0.0", license_expression="MIT")
    done = _run_cli(site, deny=deny, allow=allow, fail_on_unknown=fail_on_unknown)
    assert done.returncode == 1 and "::error title=license-audit::" in done.stdout


def test_parser_depth_and_length_bounds_and_workflow_command_sanitization(tmp_path):
    deep = "(" * 40 + "MIT" + ")" * 40
    with pytest.raises(check_licenses.ParseError, match="nesting"):
        check_licenses.parse_spdx_expression(deep)

    too_long = " OR ".join(["MIT"] * 300)
    with pytest.raises(check_licenses.ParseError):
        check_licenses.parse_spdx_expression(too_long)

    site = tmp_path / "site"
    _write_dist_info(
        site,
        "bad::pkg",
        "1.0\x1b[31m",
        license_expression="GPL-3.0-only",
    )
    summary = tmp_path / "summary.md"
    done = _run_cli(site, summary=summary)
    assert done.returncode == 1
    assert "\x1b" not in done.stdout and "\x1b" not in summary.read_text(encoding="utf-8")
    assert "bad: :pkg" in done.stdout

    # Regression for Daybreak #4: pipes, backticks, and backslashes cannot split Markdown table columns.
    site_pipe = tmp_path / "site-pipe"
    _write_dist_info(
        site_pipe,
        "x|DENIED|`GPL`\\y",
        "1|2`3",
        license_expression="GPL-3.0-only",
    )
    pipe_summary = tmp_path / "pipe-summary.md"
    done_pipe = _run_cli(site_pipe, summary=pipe_summary)
    assert done_pipe.returncode == 1
    table_rows = [line for line in pipe_summary.read_text(encoding="utf-8").splitlines() if line.startswith("| `x/")]
    assert len(table_rows) == 1
    assert table_rows[0].count("|") == 6
    assert "`x/DENIED/'GPL'/y`" in table_rows[0]
    assert "`1/2'3`" in table_rows[0]


# --- security-gate (`Security green`) coverage --------------------------------


def test_security_gate_accounts_for_license_audit(tmp_path):
    # Passing run
    ok, _ = _run_gate(_full_gate_needs(), tmp_path=tmp_path)
    assert ok.returncode == 0, ok.stdout + ok.stderr

    # Failure or cancellation fails closed
    for bad_state in ("failure", "cancelled"):
        bad, _ = _run_gate(_full_gate_needs(**{"license-audit": bad_state}), tmp_path=tmp_path)
        assert bad.returncode == 1 and f"license-audit: {bad_state!r}" in bad.stdout

    # Unexpected skip when enabled fails closed
    unexp, _ = _run_gate(_full_gate_needs(**{"license-audit": "skipped"}), tmp_path=tmp_path, license_audit=True)
    assert unexp.returncode == 1 and "license-audit: skipped" in unexp.stdout

    # Deliberate skip when disabled (license-audit: false or empty pip-audit-requirements) passes
    dis, _ = _run_gate(_full_gate_needs(**{"license-audit": "skipped"}), tmp_path=tmp_path, license_audit=False)
    assert dis.returncode == 0, dis.stdout + dis.stderr

    # Deliberate skip on verified docs-only PR passes and records license-audit
    docs_needs = _full_gate_needs(
        classify=("success", {"docs-only": "true", "reason": "docs only"}),
        codeql="skipped",
        **{
            "dependency-audit": "skipped",
            "dependency-review": "skipped",
            "license-audit": "skipped",
            "semgrep": "skipped",
        },
    )
    docs_ok, docs_sum = _run_gate(docs_needs, tmp_path=tmp_path, skip_docs_only=True)
    assert docs_ok.returncode == 0, docs_ok.stdout + docs_ok.stderr
    assert "license-audit" in docs_ok.stdout and "license-audit" in docs_sum
