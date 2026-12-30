"""Markdown lint runner and reusable workflow contract (issue #394)."""

from __future__ import annotations

import hashlib
import importlib.util
import io
import json
import os
import re
import stat
import subprocess
import sys
import tarfile
import textwrap
import time
from pathlib import Path

import pytest
import yaml
from workflow_files import REPO, WORKFLOWS_DIR, collect_workflows

WORKFLOW = WORKFLOWS_DIR / "markdown-lint.yml"
SCRIPT = REPO / "scripts" / "run_markdown_lint.py"
FETCH_SCRIPT = REPO / "scripts" / "fetch-release.sh"
CI_WORKFLOW = WORKFLOWS_DIR / "ci.yml"

EXPECTED_RUMDL_VERSION = "0.4.3"
EXPECTED_RUMDL_SHA256 = "324f025216ca806d52e7e72cd82651f6794a4c083d1908cd93457f13fbb8e756"

spec = importlib.util.spec_from_file_location("run_markdown_lint", SCRIPT)
assert spec is not None and spec.loader is not None
runner_mod = importlib.util.module_from_spec(spec)
sys.modules["run_markdown_lint"] = runner_mod
spec.loader.exec_module(runner_mod)


def _load_workflow() -> dict:
    return yaml.safe_load(WORKFLOW.read_text())


def _workflow_inputs(doc: dict) -> dict:
    triggers = doc.get("on") or doc[True]
    return triggers["workflow_call"]["inputs"]


def _make_stub_rumdl(
    path: Path,
    *,
    exit_code: int = 0,
    stdout: str = "",
    stderr: str = "",
    record_file: Path | None = None,
    sleep_seconds: float = 0.0,
    extra_body: str = "",
) -> Path:
    """Write a real executable Python stub that records argv/env and mimics rumdl."""
    lines = [
        f"#!{sys.executable}",
        "import json, os, sys, time",
    ]
    if record_file is not None:
        lines.append(
            f"with open({str(record_file)!r}, 'a', encoding='utf-8') as fh:\n"
            "    fh.write(json.dumps({'argv': sys.argv[1:], 'env': dict(os.environ), 'cwd': os.getcwd()}) + '\\n')"
        )
    if sleep_seconds > 0:
        lines.append(f"time.sleep({sleep_seconds!r})")
    if extra_body:
        lines.append(extra_body)
    if stdout:
        lines.append(f"sys.stdout.write({stdout!r})")
        lines.append("sys.stdout.flush()")
    if stderr:
        lines.append(f"sys.stderr.write({stderr!r})")
        lines.append("sys.stderr.flush()")
    lines.append(f"sys.exit({exit_code})")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    path.chmod(0o755)
    return path


def _run_script(
    *,
    root: Path,
    rumdl_bin: Path | str,
    files: str = "**/*.md",
    config: str = "",
    fail_on_findings: str = "true",
    extra_env: dict[str, str] | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "MD_ROOT": str(root),
        "RUMDL_BIN": str(rumdl_bin),
        "MD_FILES": files,
        "MD_CONFIG": config,
        "MD_FAIL_ON_FINDINGS": fail_on_findings,
        **(extra_env or {}),
    }
    return subprocess.run(
        [sys.executable, "-I", str(SCRIPT)],
        cwd=REPO,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )


# --- workflow contract and supply chain -------------------------------------


def test_workflow_is_collected_and_has_expected_pins_and_permissions():
    assert WORKFLOW in collect_workflows(WORKFLOWS_DIR)
    doc = _load_workflow()
    inputs = _workflow_inputs(doc)
    assert inputs["rumdl-version"]["default"] == EXPECTED_RUMDL_VERSION
    assert inputs["rumdl-sha256"]["default"] == EXPECTED_RUMDL_SHA256
    assert inputs["files"]["default"] == "**/*.md"
    assert inputs["config"]["default"] == ""
    assert inputs["fail-on-findings"]["default"] is True
    assert inputs["egress-policy"]["default"] == "block"
    assert inputs["egress-policy-secretless"]["default"] == "block"
    assert inputs["timeout-minutes"]["default"] == 10

    assert doc["permissions"] == {}
    job = doc["jobs"]["lint"]
    assert job["permissions"] == {"contents": "read"}
    assert job["timeout-minutes"] == "${{ inputs.timeout-minutes }}"

    text = WORKFLOW.read_text()
    assert "\u2014" not in text, "em dashes are forbidden"
    assert "secrets." not in text
    assert "github.token" not in text
    assert "FETCH_RELEASE_TOKEN" not in (job.get("env") or {})
    assert all("FETCH_RELEASE_TOKEN" not in (s.get("env") or {}) for s in job["steps"])

    steps = job["steps"]
    harden = next(s for s in steps if str(s.get("uses", "")).startswith("step-security/harden-runner@"))
    assert harden["with"]["disable-sudo"] is True
    assert harden["with"]["allowed-endpoints"].split() == [
        "${{",
        "inputs.allowed-endpoints",
        "}}",
        "${{",
        "inputs.extra-allowed-endpoints",
        "}}",
        "results-receiver.actions.githubusercontent.com:443",
    ]
    endpoints = inputs["allowed-endpoints"]["default"].split(" ")
    assert endpoints == sorted(endpoints)
    assert endpoints == [
        "api.github.com:443",
        "github.com:443",
        "objects.githubusercontent.com:443",
        "release-assets.githubusercontent.com:443",
    ]

    checkout = next(s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@"))
    assert checkout["with"]["persist-credentials"] is False

    cache_step = next(s for s in steps if str(s.get("uses", "")).startswith("actions/cache@"))
    assert "restore-keys" not in cache_step["with"]
    assert cache_step["with"]["path"] == "${{ runner.temp }}/tool-cache/rumdl"
    assert cache_step["with"]["key"] == (
        "tool-rumdl-${{ inputs.rumdl-version }}-${{ inputs.rumdl-sha256 }}-${{ runner.os }}-${{ runner.arch }}"
    )

    for step in steps:
        assert "${{" not in str(step.get("run", "")), f"step {step.get('name')!r} interpolates into run:"


def test_workflow_inlines_fetch_release_and_runner_byte_for_byte():
    doc = _load_workflow()
    steps = doc["jobs"]["lint"]["steps"]

    install_step = next(s for s in steps if s.get("name") == "Install rumdl at the pinned version")
    src_lines = FETCH_SCRIPT.read_text().splitlines()
    b_src, e_src = src_lines.index("# BEGIN fetch_release"), src_lines.index("# END fetch_release") + 1
    want_fetch = "\n".join(src_lines[b_src:e_src])
    run_lines = textwrap.dedent(install_step["run"]).splitlines()
    b_run, e_run = run_lines.index("# BEGIN fetch_release"), run_lines.index("# END fetch_release") + 1
    got_fetch = "\n".join(run_lines[b_run:e_run])
    assert got_fetch == want_fetch

    workflow_text = WORKFLOW.read_text()
    match = re.search(r"          #!/usr/bin/env python3\n(?P<body>.*?)\n          PY\n", workflow_text, re.DOTALL)
    assert match, "markdown-lint.yml has no inlined run_markdown_lint.py"
    inlined = "\n".join(line.removeprefix("          ") for line in match.group("body").splitlines())
    assert "#!/usr/bin/env python3\n" + inlined + "\n" == SCRIPT.read_text()


def test_ci_dogfoods_markdown_lint_and_gates_on_it():
    doc = yaml.safe_load(CI_WORKFLOW.read_text())
    jobs = doc["jobs"]
    fixture = jobs["fixture-markdown-lint"]
    assert fixture["uses"] == "./.github/workflows/markdown-lint.yml"
    assert fixture["needs"] == "changes"
    assert fixture["if"] == "needs.changes.outputs.docs-only != 'true'"
    assert fixture["permissions"] == {"contents": "read"}
    assert fixture["with"]["files"] == "fixture/markdown/**/*.md"
    assert fixture["with"]["egress-policy"] == "block"
    assert fixture["with"]["egress-policy-secretless"] == "block"
    assert fixture["with"]["timeout-minutes"] == 5

    gate = jobs["ci-green"]
    assert "fixture-markdown-lint" in gate["needs"]
    gate_step = next(s for s in gate["steps"] if s.get("name") == "Every job passed")
    assert "fixture-markdown-lint" in gate_step["with"]["required-jobs"].split()
    assert "fixture-markdown-lint" in gate_step["with"]["skippable-jobs"].split()
    assert (REPO / "fixture" / "markdown" / "sample.md").is_file()


# --- install step execution (cached archive verification & extraction) --------


def _make_tar_gz(entries: list[tuple[str, bytes | str, int]]) -> bytes:
    """Create a .tar.gz with regular files (bytes) or symlinks (str target)."""
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tf:
        for name, payload, mode in entries:
            info = tarfile.TarInfo(name=name)
            info.mode = mode
            if isinstance(payload, str):
                info.type = tarfile.SYMTYPE
                info.linkname = payload
                tf.addfile(info)
            else:
                info.size = len(payload)
                tf.addfile(info, io.BytesIO(payload))
    return buf.getvalue()


def _exec_install_step(
    case_dir: Path,
    *,
    archive_bytes: bytes,
    version: str = "0.4.3",
    sha_override: str | None = None,
    cached_bytes: bytes | None = None,
    curl_succeeds: bool = True,
    precreate_install_symlink: bool = False,
) -> tuple[subprocess.CompletedProcess[str], int, Path]:
    doc = _load_workflow()
    step = next(s for s in doc["jobs"]["lint"]["steps"] if s.get("name") == "Install rumdl at the pinned version")
    digest = sha_override if sha_override is not None else hashlib.sha256(archive_bytes).hexdigest()

    runner_temp = case_dir / "runner-temp"
    cache_dir = runner_temp / "tool-cache" / "rumdl"
    cache_dir.mkdir(parents=True)
    if cached_bytes is not None:
        (cache_dir / "rumdl.tar.gz").write_bytes(cached_bytes)
    if precreate_install_symlink:
        outside = case_dir / "outside-install"
        outside.mkdir()
        (runner_temp / "rumdl-install").symlink_to(outside)

    fake_bin = case_dir / "fake-bin"
    fake_bin.mkdir()
    calls_file = case_dir / "curl-calls"
    payload_file = case_dir / "payload.tar.gz"
    payload_file.write_bytes(archive_bytes)
    (fake_bin / "curl").write_text(
        "#!/usr/bin/env bash\n"
        'n=$(( $(cat "$CALLS_FILE" 2>/dev/null || echo 0) + 1 ))\n'
        'echo "$n" > "$CALLS_FILE"\n'
        'out=""\n'
        "while [ $# -gt 0 ]; do case $1 in -o) out=$2; shift ;; esac; shift; done\n"
        + ('cp "$PAYLOAD_FILE" "$out"; printf "200"; exit 0\n' if curl_succeeds else 'printf "504"; exit 22\n')
    )
    (fake_bin / "curl").chmod(0o755)
    (fake_bin / "sleep").write_text("#!/usr/bin/env bash\nexit 0\n")
    (fake_bin / "sleep").chmod(0o755)

    env = {
        **os.environ,
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "RUNNER_TEMP": str(runner_temp),
        "CACHE_DIR": str(cache_dir),
        "CALLS_FILE": str(calls_file),
        "PAYLOAD_FILE": str(payload_file),
        "VERSION": version,
        "SHA256": digest,
    }
    res = subprocess.run(["bash", "-c", step["run"]], env=env, capture_output=True, text=True, timeout=30)
    curl_calls = int(calls_file.read_text()) if calls_file.exists() else 0
    return res, curl_calls, cache_dir / "rumdl.tar.gz"


@pytest.mark.parametrize("member_name", ["rumdl", "./rumdl"])
def test_install_step_reuses_verified_cache_and_extracts_binary(tmp_path, member_name):
    archive = _make_tar_gz([(member_name, b"#!/bin/sh\necho 'rumdl 0.4.3'\n", 0o755)])
    res, n_calls, _ = _exec_install_step(tmp_path, archive_bytes=archive, cached_bytes=archive, curl_succeeds=False)
    assert res.returncode == 0, res.stdout + res.stderr
    assert n_calls == 0
    assert "rumdl 0.4.3" in res.stdout


def test_install_step_discards_tampered_cache_and_fails_closed_on_504(tmp_path):
    archive = _make_tar_gz([("rumdl", b"#!/bin/sh\necho 'rumdl 0.4.3'\n", 0o755)])
    res_ok, n_ok, cached_ok = _exec_install_step(
        tmp_path / "recover", archive_bytes=archive, cached_bytes=b"poison", curl_succeeds=True
    )
    assert res_ok.returncode == 0, res_ok.stdout + res_ok.stderr
    assert n_ok == 1
    assert cached_ok.read_bytes() == archive

    res_fail, n_fail, cached_fail = _exec_install_step(
        tmp_path / "fail", archive_bytes=archive, cached_bytes=b"poison", curl_succeeds=False
    )
    assert res_fail.returncode != 0
    assert n_fail == 5
    assert not cached_fail.exists()


@pytest.mark.parametrize("bad_version", ["", "v0.4.3", "0.4.3/../evil", "0.4.3;id", "0.4"])
def test_install_step_rejects_malformed_version_before_network(tmp_path, bad_version):
    archive = _make_tar_gz([("rumdl", b"#!/bin/sh\necho ok\n", 0o755)])
    res, n_calls, _ = _exec_install_step(tmp_path, archive_bytes=archive, version=bad_version, curl_succeeds=True)
    assert res.returncode == 2
    assert n_calls == 0


def test_install_step_refuses_missing_member_symlink_member_and_symlink_install_dir(tmp_path):
    nested = _make_tar_gz([("sub/rumdl", b"#!/bin/sh\necho ok\n", 0o755)])
    res_nested, _, _ = _exec_install_step(tmp_path / "nested", archive_bytes=nested, cached_bytes=nested)
    assert res_nested.returncode == 2
    assert "not found at archive root" in res_nested.stdout

    sym = _make_tar_gz([("rumdl", "/bin/sh", 0o777)])
    res_sym, _, _ = _exec_install_step(tmp_path / "sym", archive_bytes=sym, cached_bytes=sym)
    assert res_sym.returncode == 2
    assert "not a regular file" in res_sym.stdout

    good = _make_tar_gz([("rumdl", b"#!/bin/sh\necho ok\n", 0o755)])
    res_dir, _, _ = _exec_install_step(
        tmp_path / "symdir", archive_bytes=good, cached_bytes=good, precreate_install_symlink=True
    )
    assert res_dir.returncode == 2
    assert "must not be a symlink" in res_dir.stdout


# --- runner behavior, annotations, confinement, and bounds ------------------


def test_runner_matches_default_globs_skips_git_and_scrubs_env(tmp_path):
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "ignored.md").write_text("# ignored\n")
    (repo / "README.md").write_text("# Root\n")
    (repo / "docs" / "nested").mkdir(parents=True)
    (repo / "docs" / "nested" / "guide.md").write_text("# Guide\n")
    (repo / "docs" / "notes.txt").write_text("plain text\n")

    record = tmp_path / "calls.jsonl"
    stub = _make_stub_rumdl(tmp_path / "rumdl", exit_code=0, record_file=record)
    res = _run_script(
        root=repo,
        rumdl_bin=stub,
        extra_env={"RUMDL_OUTPUT_FORMAT": "json", "SECRET_TOKEN": "top-secret"},
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert "::notice title=Markdown lint::Checked 2 Markdown file(s) with no findings." in res.stdout

    calls = [json.loads(line) for line in record.read_text().splitlines()]
    assert len(calls) == 1
    assert calls[0]["argv"] == [
        "check",
        "--output-format",
        "github",
        "--no-cache",
        "--no-config",
        "--",
        "./README.md",
        "./docs/nested/guide.md",
    ]
    assert Path(calls[0]["cwd"]) != repo
    child_env = calls[0]["env"]
    assert "RUMDL_OUTPUT_FORMAT" not in child_env
    assert "SECRET_TOKEN" not in child_env
    assert child_env["HOME"] == child_env["XDG_CONFIG_HOME"]
    assert child_env["HOME"] != os.environ.get("HOME")


def test_runner_handles_config_multiline_globs_and_hostile_filenames(tmp_path):
    repo = tmp_path / "repo"
    (repo / "docs").mkdir(parents=True)
    (repo / ".rumdl.toml").write_text("[global]\nline-length = 120\n")
    (repo / "-dash.md").write_text("# Dash\n")
    (repo / "docs" / "a $(id).md").write_text("# Space\n")
    (repo / "docs" / "skip.md").write_text("# Skip\n")

    record = tmp_path / "calls.jsonl"
    stub = _make_stub_rumdl(tmp_path / "rumdl", exit_code=0, record_file=record)
    res = _run_script(
        root=repo,
        rumdl_bin=stub,
        files="docs/a *.md\n?dash.md\n",
        config=".rumdl.toml",
    )
    assert res.returncode == 0, res.stdout + res.stderr
    calls = [json.loads(line) for line in record.read_text().splitlines()]
    assert calls[0]["argv"] == [
        "check",
        "--output-format",
        "github",
        "--no-cache",
        "--config",
        "./.rumdl.toml",
        "--",
        "./-dash.md",
        "./docs/a $(id).md",
    ]


def test_runner_fail_on_findings_vs_advisory_and_error_precedence(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.md").write_text("# A\n")

    finding_line = "::error file=a.md,line=1,col=1,title=MD041: first-line-heading::Missing h1\n"
    stub_findings = _make_stub_rumdl(tmp_path / "rumdl-find", exit_code=1, stdout=finding_line)

    res_fail = _run_script(root=repo, rumdl_bin=stub_findings, fail_on_findings="true")
    assert res_fail.returncode == 1
    assert finding_line.strip() in res_fail.stdout

    res_adv = _run_script(root=repo, rumdl_bin=stub_findings, fail_on_findings="false")
    assert res_adv.returncode == 0
    assert "::warning file=a.md,line=1,col=1,title=MD041: first-line-heading::Missing h1" in res_adv.stdout
    assert "::error file=a.md" not in res_adv.stdout
    assert "fail-on-findings is false" in res_adv.stdout

    stub_err = _make_stub_rumdl(tmp_path / "rumdl-err", exit_code=2, stderr="bad config\n")
    res_err = _run_script(root=repo, rumdl_bin=stub_err, fail_on_findings="false")
    assert res_err.returncode == 2
    assert "unexpected status 2" in res_err.stdout


def test_runner_batch_error_takes_precedence_over_earlier_findings(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.md").write_text("# A\n")
    (repo / "b.md").write_text("# B\n")

    stub = _make_stub_rumdl(
        tmp_path / "rumdl-mixed",
        extra_body="sys.exit(1 if any('a.md' in a for a in sys.argv) else 2)",
    )
    monkeypatch.setattr(runner_mod, "BATCH_SIZE", 1)
    with pytest.raises(runner_mod.LintError, match="unexpected status 2"):
        runner_mod.run_lint(
            root=repo,
            rumdl_bin=str(stub),
            files_raw="**/*.md",
            config_raw="",
            fail_on_findings=True,
        )


def test_runner_neutralizes_injected_workflow_commands_on_stdout_and_stderr(tmp_path):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "a.md").write_text("# A\n")

    hostile_stdout = (
        "::error file=a.md,line=2,col=1,title=MD001::ok\n"
        "::stop-commands::end-token\n"
        "  ::add-mask::secret\n"
        "::save-state name=x::y\n"
        "legit\r::add-mask::sneaky\n"
    )
    hostile_stderr = "::error title=forged::stderr-cmd\nplain stderr\n"
    stub = _make_stub_rumdl(tmp_path / "rumdl-inj", exit_code=1, stdout=hostile_stdout, stderr=hostile_stderr)

    res = _run_script(root=repo, rumdl_bin=stub, fail_on_findings="true")
    assert res.returncode == 1
    out_lines = res.stdout.splitlines()
    assert "::error file=a.md,line=2,col=1,title=MD001::ok" in out_lines
    assert "[rumdl] ::stop-commands::end-token" in out_lines
    assert "[rumdl] ::add-mask::secret" in out_lines
    assert "[rumdl] ::save-state name=x::y" in out_lines
    assert "[rumdl] ::add-mask::sneaky" in out_lines
    assert not any(line.startswith(("::stop-commands::", "::add-mask::", "::save-state")) for line in out_lines)

    err_lines = res.stderr.splitlines()
    assert "[rumdl] ::error title=forged::stderr-cmd" in err_lines
    assert "plain stderr" in err_lines
    assert not any(line.startswith("::") for line in err_lines)


@pytest.mark.parametrize(
    "bad_files",
    [
        "",
        "   \n\t\n",
        "/etc/passwd",
        "../secret.md",
        "docs/../README.md",
        "./README.md",
        "docs/",
        "docs//a.md",
        "--fix",
        "!README.md",
        r"docs\a.md",
        "docs/**.md",
        "a/**/**/**/**/**/b.md",
        ".git/HEAD",
        "a\x07b.md",
        "a" * 257,
        "\n".join(f"f{i}.md" for i in range(101)),
    ],
)
def test_runner_rejects_hostile_files_patterns(tmp_path, bad_files):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# Root\n")
    stub = _make_stub_rumdl(tmp_path / "rumdl", exit_code=0)
    res = _run_script(root=repo, rumdl_bin=stub, files=bad_files)
    assert res.returncode == 2
    assert "::error title=Markdown lint::" in res.stdout


@pytest.mark.parametrize(
    "bad_config",
    [
        "MD013.line-length=120",
        "/etc/passwd",
        "../outside.toml",
        "docs/../.rumdl.toml",
        "./.rumdl.toml",
        "--fix",
        r"docs\.rumdl.toml",
        ".git/config",
        "missing.toml",
        "dir_cfg",
        "a\x07b.toml",
    ],
)
def test_runner_rejects_hostile_config_paths(tmp_path, bad_config):
    repo = tmp_path / "repo"
    (repo / "dir_cfg").mkdir(parents=True)
    (repo / "README.md").write_text("# Root\n")
    stub = _make_stub_rumdl(tmp_path / "rumdl", exit_code=0)
    res = _run_script(root=repo, rumdl_bin=stub, config=bad_config)
    assert res.returncode == 2
    assert "::error title=Markdown lint::" in res.stdout


def test_runner_refuses_symlinks_fifos_missing_matches_and_oversize_files(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.md").write_text("# Secret\n")
    (outside / "cfg.toml").write_text("[global]\n")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# Root\n")
    stub = _make_stub_rumdl(tmp_path / "rumdl", exit_code=0)

    # Empty match fails closed
    res_empty = _run_script(root=repo, rumdl_bin=stub, files="nonexistent/**/*.md")
    assert res_empty.returncode == 2
    assert "pattern matched no regular files" in res_empty.stdout

    # Missing literal file fails closed even if another pattern matches
    res_lit = _run_script(root=repo, rumdl_bin=stub, files="README.md\nmissing.md")
    assert res_lit.returncode == 2
    assert "pattern matched no regular files" in res_lit.stdout

    # Unmatched wildcard fails closed even when another pattern matches (Daybreak 394-2)
    res_wild = _run_script(root=repo, rumdl_bin=stub, files="README.md\nsecurity/**/*.md")
    assert res_wild.returncode == 2
    assert "security/**/*.md" in res_wild.stdout

    # Symlink config refused
    (repo / "link.toml").symlink_to(outside / "cfg.toml")
    res_cfg_link = _run_script(root=repo, rumdl_bin=stub, config="link.toml")
    assert res_cfg_link.returncode == 2
    assert "symlink" in res_cfg_link.stdout

    # Symlinked Markdown file matched by glob refused
    (repo / "escape.md").symlink_to(outside / "secret.md")
    res_md_link = _run_script(root=repo, rumdl_bin=stub, files="**/*.md")
    assert res_md_link.returncode == 2
    assert "is a symlink" in res_md_link.stdout
    (repo / "escape.md").unlink()

    # Symlinked directory along glob prefix refused
    (repo / "docs").symlink_to(outside, target_is_directory=True)
    res_dir_link = _run_script(root=repo, rumdl_bin=stub, files="docs/**/*.md")
    assert res_dir_link.returncode == 2
    assert "traverses a symlink" in res_dir_link.stdout
    (repo / "docs").unlink()

    # FIFO matched by glob refused without blocking
    if hasattr(os, "mkfifo"):
        os.mkfifo(repo / "pipe.md")
        res_fifo = _run_script(root=repo, rumdl_bin=stub, files="pipe.md")
        assert res_fifo.returncode == 2
        assert "not a regular file" in res_fifo.stdout
        (repo / "pipe.md").unlink()

    # Non-executable or symlinked RUMDL_BIN refused
    noexec = tmp_path / "noexec"
    noexec.write_text("#!/bin/sh\n")
    noexec.chmod(stat.S_IRUSR)
    assert _run_script(root=repo, rumdl_bin=noexec).returncode == 2

    sym_bin = tmp_path / "sym-rumdl"
    sym_bin.symlink_to(stub)
    assert _run_script(root=repo, rumdl_bin=sym_bin).returncode == 2

    # Invalid fail-on-findings value refused
    assert _run_script(root=repo, rumdl_bin=stub, fail_on_findings="yes").returncode == 2


def test_runner_enforces_timeout_and_output_cap(tmp_path, monkeypatch):
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# Root\n")

    slow_stub = _make_stub_rumdl(tmp_path / "rumdl-slow", exit_code=0, sleep_seconds=5.0)
    started = time.monotonic()
    with pytest.raises(runner_mod.LintError, match="timed out"):
        runner_mod.run_lint(
            root=repo,
            rumdl_bin=str(slow_stub),
            files_raw="README.md",
            config_raw="",
            fail_on_findings=True,
            batch_timeout=0.3,
            total_timeout=1.0,
        )
    assert time.monotonic() - started < 3.0

    loud_stub = _make_stub_rumdl(tmp_path / "rumdl-loud", extra_body="sys.stdout.write('x' * 4096)")
    monkeypatch.setattr(runner_mod, "MAX_OUTPUT_BYTES", 1024)
    with pytest.raises(runner_mod.LintError, match="exceeded 1024 bytes"):
        runner_mod.run_lint(
            root=repo,
            rumdl_bin=str(loud_stub),
            files_raw="README.md",
            config_raw="",
            fail_on_findings=True,
        )


@pytest.mark.parametrize(
    "config_name",
    [
        ".rumdl.toml",
        "rumdl.toml",
        ".config/rumdl.toml",
        "pyproject.toml",
        ".markdownlint.json",
        ".markdownlint.jsonc",
        ".markdownlint.yaml",
        ".markdownlint.yml",
        "markdownlint.json",
        "markdownlint.jsonc",
        "markdownlint.yaml",
        "markdownlint.yml",
        ".markdownlint-cli2.jsonc",
        ".markdownlint-cli2.yaml",
        ".markdownlint-cli2.yml",
    ],
)
def test_runner_refuses_symlinked_auto_discovered_config_when_config_input_empty(tmp_path, config_name):
    """Daybreak 394-1: auto-discovered config symlinks fail closed even when config=''."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.toml").write_text("[global]\n")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# Root\n")
    link = repo / config_name
    link.parent.mkdir(parents=True, exist_ok=True)
    link.symlink_to(outside / "secret.toml")

    stub = _make_stub_rumdl(tmp_path / "rumdl", exit_code=0)
    res = _run_script(root=repo, rumdl_bin=stub, files="README.md", config="")
    assert res.returncode == 2
    assert "discovered config" in res.stdout


def test_runner_refuses_symlinked_dotconfig_dir_and_allows_regular_dotconfig_file(tmp_path):
    """Daybreak 394-1: symlinked .config dir fails closed; unrelated regular .config file is ignored."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "rumdl.toml").write_text("[global]\n")

    repo_bad = tmp_path / "repo-bad"
    repo_bad.mkdir()
    (repo_bad / "README.md").write_text("# Root\n")
    (repo_bad / ".config").symlink_to(outside, target_is_directory=True)
    stub = _make_stub_rumdl(tmp_path / "rumdl", exit_code=0)
    res_bad = _run_script(root=repo_bad, rumdl_bin=stub, files="README.md", config="")
    assert res_bad.returncode == 2
    assert "discovered config" in res_bad.stdout

    repo_ok = tmp_path / "repo-ok"
    repo_ok.mkdir()
    (repo_ok / "README.md").write_text("# Root\n")
    (repo_ok / ".config").write_text("CONFIG_FOO=y\n")
    record = tmp_path / "ok-calls.jsonl"
    stub_ok = _make_stub_rumdl(tmp_path / "rumdl-ok", exit_code=0, record_file=record)
    res_ok = _run_script(root=repo_ok, rumdl_bin=stub_ok, files="README.md", config="")
    assert res_ok.returncode == 0, res_ok.stdout + res_ok.stderr
    assert "--no-config" in json.loads(record.read_text().splitlines()[0])["argv"]


def test_runner_discovers_regular_root_config_and_stages_isolated_tree(tmp_path):
    """Daybreak 394-1 and 394-4: rumdl executes in a private 0700 staging mirror, never the checkout."""
    repo = tmp_path / "repo"
    (repo / ".git").mkdir(parents=True)
    (repo / ".git" / "config").write_text("[core]\n")
    (repo / "README.md").write_text("# Verified content\n")
    (repo / "secret.txt").write_text("do not stage\n")
    (repo / ".rumdl.toml").write_text("[global]\nline-length = 120\n")

    inspect_out = tmp_path / "staged-info.json"
    stub = _make_stub_rumdl(
        tmp_path / "rumdl-inspect",
        exit_code=0,
        extra_body=(
            "import pathlib, stat\n"
            "cwd = pathlib.Path.cwd()\n"
            "entries = sorted(p.relative_to(cwd).as_posix() for p in cwd.rglob('*'))\n"
            f"pathlib.Path({str(inspect_out)!r}).write_text(json.dumps({{"
            "'cwd': str(cwd), 'mode': stat.S_IMODE(cwd.stat().st_mode), "
            "'entries': entries, 'readme': (cwd / 'README.md').read_text(), "
            "'argv': sys.argv[1:]"
            "}))\n"
        ),
    )
    res = _run_script(root=repo, rumdl_bin=stub, files="README.md", config="")
    assert res.returncode == 0, res.stdout + res.stderr
    info = json.loads(inspect_out.read_text())
    assert Path(info["cwd"]) != repo
    assert info["mode"] == 0o700
    assert info["entries"] == [".git", ".rumdl.toml", "README.md"]
    assert info["readme"] == "# Verified content\n"
    assert "--config" not in info["argv"]
    assert "--no-config" not in info["argv"]


def test_runner_discovers_pyproject_only_when_tool_rumdl_section_exists(tmp_path):
    repo_plain = tmp_path / "plain"
    repo_plain.mkdir()
    (repo_plain / "README.md").write_text("# Root\n")
    (repo_plain / "pyproject.toml").write_text("[project]\nname = 'demo'\n")
    rec_plain = tmp_path / "plain.jsonl"
    stub_plain = _make_stub_rumdl(tmp_path / "rumdl-plain", exit_code=0, record_file=rec_plain)
    assert _run_script(root=repo_plain, rumdl_bin=stub_plain, files="README.md").returncode == 0
    assert "--no-config" in json.loads(rec_plain.read_text().splitlines()[0])["argv"]

    repo_rumdl = tmp_path / "with-rumdl"
    repo_rumdl.mkdir()
    (repo_rumdl / "README.md").write_text("# Root\n")
    (repo_rumdl / "pyproject.toml").write_text("[tool.rumdl]\nline-length = 120\n")
    rec_rumdl = tmp_path / "with-rumdl.jsonl"
    stub_rumdl = _make_stub_rumdl(tmp_path / "rumdl-py", exit_code=0, record_file=rec_rumdl)
    assert _run_script(root=repo_rumdl, rumdl_bin=stub_rumdl, files="README.md").returncode == 0
    argv = json.loads(rec_rumdl.read_text().splitlines()[0])["argv"]
    assert "--no-config" not in argv and "--config" not in argv


@pytest.mark.parametrize(
    "config_name",
    [
        "markdownlint.json",
        "markdownlint.jsonc",
        "markdownlint.yaml",
        "markdownlint.yml",
        ".markdownlint-cli2.jsonc",
        ".markdownlint-cli2.yaml",
        ".markdownlint-cli2.yml",
    ],
)
def test_runner_discovers_full_markdownlint_and_cli2_config_set(tmp_path, config_name):
    """Copilot #5094382019: recognize markdownlint.* and .markdownlint-cli2.* configs."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# Root\n")
    (repo / config_name).write_text("{}\n")

    inspect_out = tmp_path / "staged.json"
    stub = _make_stub_rumdl(
        tmp_path / "rumdl-cfg",
        exit_code=0,
        extra_body=(
            "import pathlib\n"
            "cwd = pathlib.Path.cwd()\n"
            f"pathlib.Path({str(inspect_out)!r}).write_text(json.dumps({{"
            "'entries': sorted(p.relative_to(cwd).as_posix() for p in cwd.rglob('*')), "
            "'argv': sys.argv[1:]"
            "}))\n"
        ),
    )
    res = _run_script(root=repo, rumdl_bin=stub, files="README.md", config="")
    assert res.returncode == 0, res.stdout + res.stderr
    info = json.loads(inspect_out.read_text())
    assert config_name in info["entries"]
    assert "--no-config" not in info["argv"]
    assert "--config" not in info["argv"]


def test_runner_preserves_per_directory_config_discovery_and_confines_nested_symlinks(tmp_path):
    """Copilot #5094382113: stage root + nested ancestor configs and extends targets; refuse symlinks/escapes."""
    repo = tmp_path / "repo"
    (repo / "docs" / "sub").mkdir(parents=True)
    (repo / "README.md").write_text("# Root\n")
    (repo / "docs" / "sub" / "guide.md").write_text("# Guide\n")
    (repo / "base.rumdl.toml").write_text("[global]\nline-length = 100\n")
    (repo / ".rumdl.toml").write_text('extends = "base.rumdl.toml"\n')
    (repo / "docs" / ".rumdl.toml").write_text("[global]\nline-length = 120\n")

    inspect_out = tmp_path / "nested-staged.json"
    stub = _make_stub_rumdl(
        tmp_path / "rumdl-nested",
        exit_code=0,
        extra_body=(
            "import pathlib\n"
            "cwd = pathlib.Path.cwd()\n"
            f"pathlib.Path({str(inspect_out)!r}).write_text(json.dumps({{"
            "'entries': sorted(p.relative_to(cwd).as_posix() for p in cwd.rglob('*')), "
            "'argv': sys.argv[1:]"
            "}))\n"
        ),
    )
    res = _run_script(root=repo, rumdl_bin=stub, files="**/*.md", config="")
    assert res.returncode == 0, res.stdout + res.stderr
    info = json.loads(inspect_out.read_text())
    assert ".git" in info["entries"]
    assert ".rumdl.toml" in info["entries"]
    assert "base.rumdl.toml" in info["entries"]
    assert "docs/.rumdl.toml" in info["entries"]
    assert "--no-config" not in info["argv"]
    assert "--config" not in info["argv"]

    # Escaping extends target fails closed
    (repo / "docs" / ".rumdl.toml").write_text('extends = "../../outside.toml"\n')
    res_esc = _run_script(root=repo, rumdl_bin=stub, files="**/*.md", config="")
    assert res_esc.returncode == 2
    assert "escapes the repository" in res_esc.stdout

    # Nested symlinked config fails closed
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "evil.toml").write_text("[global]\n")
    (repo / "docs" / ".rumdl.toml").unlink()
    (repo / "docs" / ".rumdl.toml").symlink_to(outside / "evil.toml")
    res_sym = _run_script(root=repo, rumdl_bin=stub, files="**/*.md", config="")
    assert res_sym.returncode == 2
    assert "discovered config" in res_sym.stdout


def test_runner_resolves_relative_rumdl_bin_before_changing_cwd(tmp_path):
    """Copilot #5094382067: a relative RUMDL_BIN path works when rumdl runs in stage_dir."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# Root\n")
    bin_dir = tmp_path / "tools"
    bin_dir.mkdir()
    record = tmp_path / "rel-calls.jsonl"
    _make_stub_rumdl(bin_dir / "rumdl", exit_code=0, record_file=record)

    env = {
        **os.environ,
        "MD_ROOT": str(repo),
        "RUMDL_BIN": "./tools/rumdl",
        "MD_FILES": "README.md",
        "MD_CONFIG": "",
        "MD_FAIL_ON_FINDINGS": "true",
    }
    res = subprocess.run(
        [sys.executable, "-I", str(SCRIPT)],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        check=False,
        timeout=15,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert len(record.read_text().splitlines()) == 1


@pytest.mark.parametrize(
    ("cfg_name", "cfg_body"),
    [
        (".markdownlint.jsonc", '{"extends":"../../outside.jsonc"}'),
        (".markdownlint.jsonc", '/* c */ {"extends": ["base.json", "../../outside.json"],}'),
        (".markdownlint.jsonc", '{"\\u0065xtends": "../../outside.json"}'),
        (".markdownlint-cli2.jsonc", '{"config": {"extends": "../../outside.json"}}'),
        (".markdownlint.yaml", '{extends: "../../outside.yaml"}'),
        (".markdownlint.yaml", '{"extends": "../../outside.yaml"}'),
        (".markdownlint.yaml", "extends:\n  - ../../outside.yaml\n"),
        (".markdownlint.yaml", "extends: [../../outside.yaml]\n"),
        (".markdownlint.yaml", "? extends\n: ../../outside.yaml\n"),
        (".markdownlint.yaml", '"\\u0065xtends": "../../outside.yaml"\n'),
        (".markdownlint.yaml", 'config: {extends: "../../outside.yaml"}\n'),
        (".markdownlint.yaml", "extends: |\n  ../../outside.yaml\n"),
        (".markdownlint.jsonc", "{ invalid jsonc"),
    ],
)
def test_runner_rejects_compact_jsonc_and_yaml_escaping_extends_before_rumdl(tmp_path, cfg_name, cfg_body):
    """Daybreak findings 1 & 394-R5-1: exotic YAML, compact JSONC, and nested extends fail closed."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# Root\n")
    (repo / cfg_name).write_text(cfg_body)

    record = tmp_path / "should-not-run.jsonl"
    stub = _make_stub_rumdl(tmp_path / "rumdl", exit_code=0, record_file=record)
    res = _run_script(root=repo, rumdl_bin=stub, files="README.md", config="")
    assert res.returncode == 2
    assert not record.exists(), "rumdl must never execute when config extends validation fails"


def test_runner_accepts_normal_block_yaml_config_and_stages_relative_extends(tmp_path):
    """Positive twin: normal block-style .markdownlint.yaml with relative extends stages cleanly."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# Root\n")
    (repo / "base.yaml").write_text("default: true\n")
    (repo / ".markdownlint.yaml").write_text(
        "# normal config\n"
        "default: true\n"
        "MD013:\n"
        "  line_length: 120\n"
        "MD033:\n"
        "  allowed_elements:\n"
        "    - br\n"
        "extends: ./base.yaml\n"
    )
    inspect_out = tmp_path / "yaml-ok.json"
    stub = _make_stub_rumdl(
        tmp_path / "rumdl",
        exit_code=0,
        extra_body=(
            "import pathlib\n"
            "cwd = pathlib.Path.cwd()\n"
            f"pathlib.Path({str(inspect_out)!r}).write_text(json.dumps("
            "sorted(p.relative_to(cwd).as_posix() for p in cwd.rglob('*'))))\n"
        ),
    )
    res = _run_script(root=repo, rumdl_bin=stub, files="README.md", config="")
    assert res.returncode == 0, res.stdout + res.stderr
    entries = json.loads(inspect_out.read_text())
    assert ".markdownlint.yaml" in entries and "base.yaml" in entries


def test_runner_validates_extends_even_when_broad_glob_stages_config_first(tmp_path):
    """Daybreak finding 2: broad MD_FILES matching .rumdl.toml must not bypass extends validation."""
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / "README.md").write_text("# Root\n")
    (repo / ".rumdl.toml").write_text('extends = "../../outside.toml"\n')

    record = tmp_path / "broad-should-not-run.jsonl"
    stub = _make_stub_rumdl(tmp_path / "rumdl", exit_code=0, record_file=record)
    res = _run_script(root=repo, rumdl_bin=stub, files="*", config="")
    assert res.returncode == 2
    assert "escapes the repository" in res.stdout
    assert not record.exists(), "rumdl must never execute when a broad glob matches an escaping config"


def test_fixture_markdown_and_workflow_are_never_skipped_as_docs_only():
    """Daybreak 394-3: fixture/markdown/sample.md is outside ci.yml docs-only-patterns."""
    cc_spec = importlib.util.spec_from_file_location("classify_changes", REPO / "scripts" / "classify_changes.py")
    assert cc_spec is not None and cc_spec.loader is not None
    cc = importlib.util.module_from_spec(cc_spec)
    cc_spec.loader.exec_module(cc)

    ci = yaml.safe_load(CI_WORKFLOW.read_text())
    classify_step = next(s for s in ci["jobs"]["changes"]["steps"] if s.get("id") == "c")
    patterns = cc.compile_patterns(classify_step["with"]["docs-only-patterns"], "docs-only-patterns", True)
    for path in (
        "fixture/markdown/sample.md",
        ".github/workflows/markdown-lint.yml",
        "scripts/run_markdown_lint.py",
    ):
        docs_only, _ = cc.classify([{"filename": path, "status": "modified"}], patterns, [])
        assert docs_only is False, f"{path} must never be classified as docs-only"
