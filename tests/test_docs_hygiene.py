"""Docs hygiene contract tests (issue #124): SECURITY.md, badges, .lychee.toml, and link-check.yml."""

from __future__ import annotations

import hashlib
import io
import os
import re
import shutil
import subprocess
import tarfile
import tomllib
from pathlib import Path

import pytest
import yaml
from workflow_files import REPO, WORKFLOWS_DIR, collect_workflows

SECURITY_MD = REPO / "SECURITY.md"
README_MD = REPO / "README.md"
LYCHEE_TOML = REPO / ".lychee.toml"
LINK_CHECK_WORKFLOW = WORKFLOWS_DIR / "link-check.yml"
EM_DASH = "\u2014"
SHA_RE = re.compile(r"^[0-9a-f]{40}$")
SHA256_RE = re.compile(r"^[0-9a-f]{64}$")
VERSION_COMMENT_RE = re.compile(r"^\s*#\s*v\d+\.\d+(\.\d+)?\s*$")


def _load_workflow() -> dict:
    assert LINK_CHECK_WORKFLOW in collect_workflows(WORKFLOWS_DIR)
    return yaml.safe_load(LINK_CHECK_WORKFLOW.read_text(encoding="utf-8"))


def _triggers(doc: dict) -> dict:
    return doc.get("on") or doc.get(True) or {}


def _step_by_name(doc: dict, name: str) -> dict:
    steps = doc["jobs"]["link-check"]["steps"]
    return next(step for step in steps if step.get("name") == name)


# --- SECURITY.md --------------------------------------------------------------


def test_security_md_reflects_numbered_releases_and_sha_pinning() -> None:
    text = SECURITY_MD.read_text(encoding="utf-8")
    normalized = " ".join(text.lower().split())

    for heading in ("## Supported Versions", "## Reporting a Vulnerability", "## What to Expect", "## Scope"):
        assert heading in text, f"SECURITY.md is missing {heading}"
    assert EM_DASH not in text, "SECURITY.md must not contain em dashes"

    assert "no numbered releases" not in normalized
    assert "pin a tag or `main`" not in normalized
    assert "vmajor.minor.patch" in normalized
    assert "immutable `v*`" in normalized
    assert "https://github.com/ChiefGyk3D/git-your-ship-together/releases" in text
    assert "40-character commit sha" in normalized
    assert "# vX.Y.Z" in text
    assert "Latest `v1.x` release" in text
    assert "docs/wiki/Versioning-and-deprecation.md" in text
    assert (REPO / "docs" / "wiki" / "Versioning-and-deprecation.md").is_file()


# --- README.md badges ---------------------------------------------------------


def test_readme_has_live_ci_security_and_scorecard_badges_without_fake_best_practices() -> None:
    head = "\n".join(README_MD.read_text(encoding="utf-8").splitlines()[:25])

    assert (
        "[![CI](https://github.com/ChiefGyk3D/git-your-ship-together/actions/workflows/ci.yml/badge.svg?branch=main)]"
        "(https://github.com/ChiefGyk3D/git-your-ship-together/actions/workflows/ci.yml)"
    ) in head
    assert (
        "[![Security](https://github.com/ChiefGyk3D/git-your-ship-together/actions/workflows/security-self.yml/badge.svg?branch=main)]"
        "(https://github.com/ChiefGyk3D/git-your-ship-together/actions/workflows/security-self.yml)"
    ) in head
    assert (
        "[![OpenSSF Scorecard](https://api.scorecard.dev/projects/github.com/ChiefGyk3D/git-your-ship-together/badge)]"
        "(https://scorecard.dev/viewer/?uri=github.com/ChiefGyk3D/git-your-ship-together)"
    ) in head

    readme_full = README_MD.read_text(encoding="utf-8")
    assert "bestpractices.dev/projects/" not in readme_full
    assert "bestpractices.coreinfrastructure.org" not in readme_full


# --- .lychee.toml -------------------------------------------------------------


def test_lychee_config_is_valid_bounded_and_excludes_private_ips() -> None:
    raw = LYCHEE_TOML.read_text(encoding="utf-8")
    assert EM_DASH not in raw
    cfg = tomllib.loads(raw)

    assert cfg["scheme"] == ["https", "http"]
    assert cfg["exclude_all_private"] is True
    assert cfg["min_tls"] == "TLSv1_2"
    assert cfg["no_progress"] is True
    assert cfg["mode"] == "plain"
    assert 1 <= cfg["max_redirects"] <= 10
    assert 5 <= cfg["timeout"] <= 60
    assert 0 <= cfg["max_retries"] <= 5
    assert 1 <= cfg["retry_wait_time"] <= 10
    assert 1 <= cfg["max_concurrency"] <= 16
    assert 1 <= cfg["host_concurrency"] <= 4

    excludes = cfg["exclude"]
    assert isinstance(excludes, list) and len(excludes) >= 2
    compiled = []
    for pattern in excludes:
        assert isinstance(pattern, str) and pattern
        compiled.append(re.compile(pattern))

    # Every exclusion must match only its intended non-checkable targets, never real public docs URLs.
    allowed_doc_excludes = {
        "https://github.com/settings/apps/new",
        "https://github.com/ChiefGyk3D/git-your-ship-together/security/advisories/new",
    }
    doc_urls: set[str] = set()
    for doc_path in (README_MD, SECURITY_MD, *sorted((REPO / "docs" / "wiki").glob("*.md"))):
        body = re.sub(r"```.*?```", "", doc_path.read_text(encoding="utf-8"), flags=re.S)
        body = re.sub(r"`[^`\n]+`", "", body)
        for url in re.findall(r"https?://[^\s\)>\"`]+", body, flags=re.IGNORECASE):
            doc_urls.add(url.rstrip(".,;:"))
    assert len(doc_urls) >= 15
    excluded_doc_urls = {url for url in doc_urls if any(rx.search(url) for rx in compiled)}
    assert excluded_doc_urls == allowed_doc_excludes, (
        f".lychee.toml excluded unexpected live doc URLs: {sorted(excluded_doc_urls ^ allowed_doc_excludes)}"
    )

    must_exclude = (
        "http://127.0.0.1:8080/health",
        "https://example.invalid/doc",
        *sorted(allowed_doc_excludes),
    )
    for url in must_exclude:
        assert any(rx.search(url) for rx in compiled), f".lychee.toml exclude missed expected URL {url}"


# --- .github/workflows/link-check.yml structure & security --------------------


def test_link_check_workflow_triggers_permissions_pinning_and_bounds() -> None:
    doc = _load_workflow()
    trig = _triggers(doc)

    assert set(trig) == {"schedule", "workflow_dispatch"}
    assert len(trig["schedule"]) == 1
    assert len(trig["schedule"][0]["cron"].split()) == 5
    assert doc["permissions"] == {}
    assert doc["concurrency"] == {"group": "link-check", "cancel-in-progress": False}

    assert set(doc["jobs"]) == {"link-check"}
    job = doc["jobs"]["link-check"]
    assert job["runs-on"] == "ubuntu-24.04"
    assert isinstance(job["timeout-minutes"], int) and 1 <= job["timeout-minutes"] <= 15
    assert job["permissions"] == {"contents": "read"}

    steps = job["steps"]
    harden = steps[0]
    assert str(harden["uses"]).startswith("step-security/harden-runner@")
    assert harden["with"]["egress-policy"] == "audit"
    assert harden["with"]["disable-sudo"] is True

    checkout = steps[1]
    assert str(checkout["uses"]).startswith("actions/checkout@")
    assert checkout["with"]["persist-credentials"] is False

    cache = _step_by_name(doc, "Restore the cached lychee archive")
    install = _step_by_name(doc, "Install lychee at the pinned version")
    check = _step_by_name(doc, "Check external links in README.md, SECURITY.md, and docs/wiki")

    version = install["env"]["VERSION"]
    digest = install["env"]["SHA256"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", version)
    assert SHA256_RE.fullmatch(digest)
    assert "restore-keys" not in cache["with"]
    assert cache["with"]["path"] == install["env"]["CACHE_DIR"]
    assert f"tool-lychee-{version}-sha256-{digest}-" in cache["with"]["key"]
    assert "${{ runner.os }}" in cache["with"]["key"]
    assert "${{ runner.arch }}" in cache["with"]["key"]

    # Zero tokens or secrets anywhere in the workflow; zero ${{ }} in run scripts.
    raw = LINK_CHECK_WORKFLOW.read_text(encoding="utf-8")
    assert EM_DASH not in raw
    for forbidden in ("secrets.", "github.token", "GITHUB_TOKEN", "GH_TOKEN", "id-token", "doppler"):
        assert forbidden not in raw, f"link-check.yml must remain secretless (found {forbidden!r})"
    for step in steps:
        if "run" in step:
            assert "${{" not in step["run"], f"template interpolation in run: of {step.get('name')!r}"
            assert "sudo" not in step["run"]

    # Every step `uses:` value must be an owner/repo@<40-hex> SHA pin (rejecting docker://, local, or tag refs),
    # and every parsed `uses:` step must have a matching unquoted YAML `uses:` line with a `# vX.Y.Z` comment.
    uses_steps = [step["uses"] for step in steps if "uses" in step]
    assert len(uses_steps) == 3
    for uses_val in uses_steps:
        assert isinstance(uses_val, str)
        action_match = re.fullmatch(r"([A-Za-z0-9._-]+/[A-Za-z0-9._/-]+)@([0-9a-f]{40})", uses_val)
        assert action_match is not None, f"unpinned or non-SHA action reference: {uses_val!r}"
    commented_uses: list[str] = []
    for line in raw.splitlines():
        if line.lstrip().startswith("#"):
            continue
        if re.search(r"""(?:^|[\s-])["']?uses["']?\s*:""", line):
            m = re.search(r"uses:\s*([A-Za-z0-9._-]+/[A-Za-z0-9._/-]+)@(\S+)(.*)$", line)
            assert m is not None, f"unexpected uses: line shape: {line!r}"
            assert SHA_RE.fullmatch(m.group(2)), line
            assert VERSION_COMMENT_RE.fullmatch(m.group(3)), line
            commented_uses.append(f"{m.group(1)}@{m.group(2)}")
    assert commented_uses == uses_steps, "every parsed uses step must match an unquoted SHA-pinned line with # vX.Y.Z"

    assert "timeout -k 5 300" in check["run"]
    assert "--config .lychee.toml" in check["run"]
    assert "README.md SECURITY.md docs/wiki" in check["run"]


def test_link_check_run_steps_pass_shellcheck() -> None:
    shellcheck = shutil.which("shellcheck")
    if shellcheck is None:
        if os.environ.get("CI"):
            pytest.fail("shellcheck is required in CI")
        pytest.skip("shellcheck is not installed locally")

    doc = _load_workflow()
    for step in doc["jobs"]["link-check"]["steps"]:
        body = step.get("run")
        if not body:
            continue
        res = subprocess.run(
            [shellcheck, "-s", "bash", "-"],
            input=body,
            text=True,
            capture_output=True,
            timeout=30,
            check=False,
        )
        assert res.returncode == 0, f"shellcheck failed on {step.get('name')!r}:\n{res.stdout}{res.stderr}"


# --- Functional bash execution tests against stubs ----------------------------


def _make_lychee_tar_gz(member: str = "lychee-x86_64-unknown-linux-musl/lychee") -> bytes:
    buf = io.BytesIO()
    script = b"#!/bin/sh\necho 'lychee 0.24.2'\n"
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        info = tarfile.TarInfo(name=member)
        info.size = len(script)
        info.mode = 0o755
        tf.addfile(info, io.BytesIO(script))
    return buf.getvalue()


def test_link_check_install_step_verifies_cache_rejects_tampered_and_checks_member(tmp_path: Path) -> None:
    step = _step_by_name(_load_workflow(), "Install lychee at the pinned version")
    archive = _make_lychee_tar_gz()
    digest = hashlib.sha256(archive).hexdigest()

    def run_install(case_dir: Path, *, payload: bytes, cached: bytes | None, curl_ok: bool):
        runner_temp = case_dir / "runner-temp"
        cache_dir = runner_temp / "tool-cache" / "lychee"
        cache_dir.mkdir(parents=True)
        if cached is not None:
            (cache_dir / "lychee.tar.gz").write_bytes(cached)
        fake_bin = case_dir / "fake-bin"
        fake_bin.mkdir()
        calls_file = case_dir / "curl-calls"
        payload_file = case_dir / "payload.tar.gz"
        payload_file.write_bytes(payload)
        (fake_bin / "curl").write_text(
            "#!/usr/bin/env bash\n"
            'n=$(( $(cat "$CALLS_FILE" 2>/dev/null || echo 0) + 1 ))\n'
            'echo "$n" > "$CALLS_FILE"\n'
            'out=""\n'
            "while [ $# -gt 0 ]; do case $1 in -o) out=$2; shift ;; esac; shift; done\n"
            + ('cp "$PAYLOAD_FILE" "$out"; printf "200"; exit 0\n' if curl_ok else 'printf "504"; exit 22\n'),
            encoding="utf-8",
        )
        (fake_bin / "curl").chmod(0o755)
        (fake_bin / "sleep").write_text("#!/usr/bin/env bash\nexit 0\n", encoding="utf-8")
        (fake_bin / "sleep").chmod(0o755)
        env = {
            **os.environ,
            "PATH": f"{fake_bin}:{os.environ['PATH']}",
            "RUNNER_TEMP": str(runner_temp),
            "CACHE_DIR": str(cache_dir),
            "CALLS_FILE": str(calls_file),
            "PAYLOAD_FILE": str(payload_file),
            "VERSION": "0.24.2",
            "SHA256": hashlib.sha256(payload).hexdigest() if payload is not archive else digest,
        }
        res = subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, text=True, timeout=30)
        n_calls = int(calls_file.read_text()) if calls_file.exists() else 0
        return res, n_calls, runner_temp

    # Valid cache hit survives a 504 with zero downloads and installs binary.
    res, n_calls, rt = run_install(tmp_path / "hit", payload=archive, cached=archive, curl_ok=False)
    assert res.returncode == 0, res.stdout + res.stderr
    assert n_calls == 0
    assert "lychee 0.24.2" in res.stdout
    assert (rt / "lychee-install" / "lychee").is_file()

    # Tampered cache is discarded and re-downloaded.
    res, n_calls, _ = run_install(tmp_path / "tampered", payload=archive, cached=b"poison", curl_ok=True)
    assert res.returncode == 0, res.stdout + res.stderr
    assert n_calls == 1

    # Archive missing expected binary path fails closed with exit 2.
    wrong_archive = _make_lychee_tar_gz(member="other/lychee")
    res, _, _ = run_install(tmp_path / "wrong-member", payload=wrong_archive, cached=wrong_archive, curl_ok=False)
    assert res.returncode == 2
    assert "lychee binary not found" in res.stdout


def test_link_check_step_propagates_failures_sanitizes_summary_and_rejects_symlinks(tmp_path: Path) -> None:
    step = _step_by_name(_load_workflow(), "Check external links in README.md, SECURITY.md, and docs/wiki")

    def setup_workspace(case_dir: Path, *, stub_exit: int, report_body: str):
        ws = case_dir / "ws"
        (ws / "docs" / "wiki").mkdir(parents=True)
        (ws / ".lychee.toml").write_text('scheme = ["https"]\n', encoding="utf-8")
        (ws / "README.md").write_text("# Test\n", encoding="utf-8")
        (ws / "SECURITY.md").write_text("# Security\n", encoding="utf-8")
        (ws / "docs" / "wiki" / "Home.md").write_text("# Home\n", encoding="utf-8")

        stub = case_dir / "lychee"
        stub.write_text(
            "#!/usr/bin/env bash\n"
            'out=""\n'
            "while [ $# -gt 0 ]; do\n"
            '  if [ "$1" = "--output" ]; then out=$2; shift; fi\n'
            "  shift\n"
            "done\n"
            'printf "%s" "$STUB_REPORT" > "$out"\n'
            'exit "$STUB_EXIT"\n',
            encoding="utf-8",
        )
        stub.chmod(0o755)
        summary = case_dir / "summary.md"
        report = case_dir / "report.txt"
        env = {
            **os.environ,
            "LYCHEE_BIN": str(stub),
            "REPORT_FILE": str(report),
            "GITHUB_STEP_SUMMARY": str(summary),
            "STUB_EXIT": str(stub_exit),
            "STUB_REPORT": report_body,
        }
        return ws, env, summary

    # 1. Clean run exits 0 and writes fenced summary.
    ws, env, summary = setup_workspace(tmp_path / "pass", stub_exit=0, report_body="10 Total 0 Errors\n")
    res = subprocess.run(["bash", "-c", step["run"]], cwd=ws, env=env, capture_output=True, text=True, timeout=30)
    assert res.returncode == 0, res.stdout + res.stderr
    assert "### External link check (lychee)" in summary.read_text(encoding="utf-8")
    assert "10 Total 0 Errors" in summary.read_text(encoding="utf-8")

    # 2. Broken link (exit 2) propagates failure AND neutralizes workflow commands and fence breakouts.
    hostile = "Errors:\n::error::forged\n```injected\n\x07https://dead.example/404\n"
    ws, env, summary = setup_workspace(tmp_path / "fail", stub_exit=2, report_body=hostile)
    res = subprocess.run(["bash", "-c", step["run"]], cwd=ws, env=env, capture_output=True, text=True, timeout=30)
    assert res.returncode == 2
    assert "::error::forged" not in res.stdout
    assert "\x07" not in res.stdout
    sum_text = summary.read_text(encoding="utf-8")
    assert "```injected" not in sum_text
    assert "::error::forged" not in sum_text
    assert "dead.example/404" in sum_text

    # 3. Symlinked .lychee.toml fails closed before invoking lychee.
    ws, env, _ = setup_workspace(tmp_path / "sym", stub_exit=0, report_body="ok\n")
    outside = tmp_path / "outside.toml"
    outside.write_text("timeout = 1\n", encoding="utf-8")
    (ws / ".lychee.toml").unlink()
    (ws / ".lychee.toml").symlink_to(outside)
    res = subprocess.run(["bash", "-c", step["run"]], cwd=ws, env=env, capture_output=True, text=True, timeout=30)
    assert res.returncode == 2
    assert ".lychee.toml is missing or not a regular file" in res.stdout
