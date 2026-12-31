"""Image hardening in container-release.yml: hadolint, non-root, runtime probes, reproducible build."""

from __future__ import annotations

import os
import re
import shutil
import stat
import subprocess
from pathlib import Path

import pytest
import yaml
from test_workflows import WORKFLOWS, jobs, load, steps_of, triggers

RELEASE = WORKFLOWS / "container-release.yml"
BASH = shutil.which("bash") or "/bin/bash"
DIGEST_1 = "sha256:" + "1" * 64
DIGEST_2 = "sha256:" + "2" * 64
TIMEOUT = 30

RO_STEP = "Probe with a read-only root filesystem"
CAP_DROP_STEP = "Probe with all capabilities dropped"
NNP_STEP = "Probe with no-new-privileges"
SDE_STEP = "Resolve SOURCE_DATE_EPOCH"
REPRO_STEP = "Probe reproducible build"
NEW_PROBE_STEPS = (RO_STEP, CAP_DROP_STEP, NNP_STEP, SDE_STEP, REPRO_STEP)


def build_steps(job_name: str = "build") -> dict:
    return {s.get("name"): s for s in steps_of(jobs(load(RELEASE))[job_name])}


def lint_job() -> dict:
    return jobs(load(RELEASE))["dockerfile-lint"]


def _write_exec(path: Path, content: str) -> Path:
    path.write_text(content, encoding="utf-8")
    path.chmod(path.stat().st_mode | stat.S_IEXEC)
    return path


def _make_git_repo(tmp_path: Path, commit_epoch: str = "1700000000") -> Path:
    repo = tmp_path / "repo"
    repo.mkdir()
    git_env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "Test",
        "GIT_AUTHOR_EMAIL": "test@example.com",
        "GIT_COMMITTER_NAME": "Test",
        "GIT_COMMITTER_EMAIL": "test@example.com",
        "GIT_AUTHOR_DATE": f"{commit_epoch} +0000",
        "GIT_COMMITTER_DATE": f"{commit_epoch} +0000",
    }
    subprocess.run(["git", "init", "-q"], cwd=repo, env=git_env, check=True, timeout=TIMEOUT)
    (repo / "Dockerfile").write_text("FROM scratch\n", encoding="utf-8")
    subprocess.run(["git", "add", "Dockerfile"], cwd=repo, env=git_env, check=True, timeout=TIMEOUT)
    subprocess.run(["git", "commit", "-q", "-m", "init"], cwd=repo, env=git_env, check=True, timeout=TIMEOUT)
    return repo


def _path_with_tools(bindir: Path, tools: tuple[str, ...]) -> str:
    """Create a minimal PATH containing bindir plus symlinks to selected real binaries."""
    shim = bindir.parent / "sysbin"
    shim.mkdir(exist_ok=True)
    for name in tools:
        resolved = shutil.which(name)
        assert resolved is not None, f"required test binary {name!r} not found on PATH"
        link = shim / name
        if not link.exists():
            link.symlink_to(resolved)
    return f"{bindir}:{shim}"


def test_hadolint_is_a_cached_download_checked_against_a_pinned_hash_on_disk():
    steps = list(steps_of(lint_job()))
    names = [s.get("name") for s in steps]
    cache = next(s for s in steps if s.get("name") == "Restore the cached hadolint binary")
    fetch = next(s for s in steps if s.get("name") == "Fetch hadolint at the pinned version")
    assert names.index(cache["name"]) < names.index(fetch["name"]) < names.index("Lint the Dockerfile (hadolint)")
    assert "restore-keys" not in cache["with"]
    key = cache["with"]["key"]
    for part in (
        "tool-hadolint",
        "inputs.hadolint-version",
        "inputs.hadolint-sha256-amd64",
        "inputs.hadolint-sha256-arm64",
        "runner.os",
        "runner.arch",
    ):
        assert part in key
    assert cache["with"]["path"] == fetch["env"]["CACHE_DIR"]
    assert str(cache["uses"]).startswith("actions/cache@")
    env = fetch["env"]
    assert env["VERSION"] == "${{ inputs.hadolint-version }}"
    assert env["AMD64_SHA256"] == "${{ inputs.hadolint-sha256-amd64 }}"
    assert env["ARM64_SHA256"] == "${{ inputs.hadolint-sha256-arm64 }}"
    body = fetch["run"]
    lines = body.splitlines()
    curl_line = next(line for line in lines if "curl" in line)
    check_lines = [line for line in lines if re.search(r"sha256sum -c -$", line)]
    last = check_lines[-1]
    assert lines.index(last) > lines.index(curl_line), "the last hash check must follow the download"
    assert "--status" not in last, "the final hash check is the one that fails the job"
    indent = lambda line: len(line) - len(line.lstrip())  # noqa: E731
    assert indent(last) < indent(curl_line), "the hash check must also run on a cached binary"
    assert "hadolint-linux-x86_64" in body and "hadolint-linux-arm64" in body


def test_the_hadolint_defaults_are_a_real_release_with_a_hash_per_architecture():
    inputs = triggers(load(RELEASE))["workflow_call"]["inputs"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", inputs["hadolint-version"]["default"])
    for arch in ("amd64", "arm64"):
        assert re.fullmatch(r"[0-9a-f]{64}", inputs[f"hadolint-sha256-{arch}"]["default"])
    assert inputs["hadolint"]["default"] is True
    assert inputs["hadolint-args"]["default"] == "--failure-threshold warning"
    assert inputs["hadolint-continue-on-error"]["default"] is False


def test_the_lint_job_is_gated_on_its_input_and_can_be_made_advisory():
    job = lint_job()
    assert job["if"] == "inputs.hadolint"
    assert job["permissions"] == {"contents": "read"}
    harden = steps_of(job)[0]
    assert harden["with"]["disable-sudo"] is True
    lint = next(s for s in steps_of(job) if s.get("name") == "Lint the Dockerfile (hadolint)")
    assert lint["continue-on-error"] == "${{ inputs.hadolint-continue-on-error }}"
    assert lint["env"]["DOCKERFILE"] == "${{ inputs.dockerfile }}"
    assert "inputs." not in lint["run"], "inputs reach the shell through env, never interpolated"


def test_the_non_root_check_follows_the_load_build_and_is_gated_on_its_input():
    step = build_steps()["Require a non-root user"]
    assert step["if"] == "inputs.require-non-root"
    # the checks follow the image under test in both jobs: the local build, or the pushed image pulled back by digest
    for job, first in (
        ("build-local", "Build for this platform and load it"),
        ("build", "Pull and verify the pushed image"),
    ):
        names = [s.get("name") for s in steps_of(jobs(load(RELEASE))[job])]
        assert names.index(first) < names.index("Require a non-root user"), job
    names = [s.get("name") for s in steps_of(jobs(load(RELEASE))["build"])]
    assert names.index("Require a non-root user") < names.index("Check the image")
    assert "--entrypoint id" in step["run"] and "-u" in step["run"] and "USER" in step["run"]
    assert triggers(load(RELEASE))["workflow_call"]["inputs"]["require-non-root"]["default"] is True


def test_the_read_only_probe_is_off_by_default_and_gated_on_its_input():
    inputs = triggers(load(RELEASE))["workflow_call"]["inputs"]
    assert inputs["probe-read-only"]["default"] is False
    assert inputs["probe-command"]["default"] == ""
    step = build_steps()["Probe with a read-only root filesystem"]
    assert step["if"] == "inputs.probe-read-only"
    assert step["env"]["PROBE_COMMAND"] == "${{ inputs.probe-command }}"
    assert "--read-only --tmpfs /tmp" in step["run"]
    assert "inputs." not in step["run"]


def test_the_fixture_exercises_the_hardening():
    with_ = jobs(load(WORKFLOWS / "ci.yml"))["fixture-release"]["with"]
    assert with_["docker-test-command"].strip() == 'docker run --rm "$IMAGE" --version'
    assert with_["probe-read-only"] is True
    assert with_["probe-cap-drop-all"] is True
    assert with_["probe-no-new-privileges"] is True
    assert with_["probe-reproducible-build"] is True
    assert with_["probe-command"] == "--version"
    assert "trivy-exit-code" not in with_, "the fixture runs under the default gate"
    assert "trivyignores" not in with_, "the fixture runs without a .trivyignore"
    dockerfile = (WORKFLOWS.parents[1] / "fixture" / "Dockerfile").read_text(encoding="utf-8")
    assert re.search(r"^ARG SOURCE_DATE_EPOCH\s*$", dockerfile, re.M), (
        "fixture/Dockerfile must declare SOURCE_DATE_EPOCH"
    )
    assert re.search(
        r"PIP_DISABLE_PIP_VERSION_CHECK=1\s+PIP_NO_CACHE_DIR=1\s+PYTHONDONTWRITEBYTECODE=1\s+\\\n\s*pip install\b",
        dockerfile,
    ), "fixture/Dockerfile must disable pip selfcheck/cache on pip install"
    assert re.search(
        r"PIP_DISABLE_PIP_VERSION_CHECK=1\s+PIP_NO_CACHE_DIR=1\s+PYTHONDONTWRITEBYTECODE=1\s+\\\n\s*pip uninstall\b",
        dockerfile,
    ), "fixture/Dockerfile must disable pip selfcheck/cache on pip uninstall"


def test_the_cache_is_restored_only_outside_the_job_that_pushes_the_image():
    doc = load(RELEASE)
    assert not [s for s in steps_of(jobs(doc)["build"]) if str(s.get("uses", "")).startswith("actions/cache@")]
    build = jobs(doc)["build"]
    assert "dockerfile-lint" in build["needs"]
    condition = build["if"]
    assert "needs.dockerfile-lint.result == 'skipped'" in condition, "hadolint: false must not skip the build"
    assert "needs.dockerfile-lint.result == 'success'" in condition and "!cancelled()" in condition


def test_the_trivy_gate_is_on_by_default():
    assert triggers(load(RELEASE))["workflow_call"]["inputs"]["trivy-exit-code"]["default"] == "1"


def test_trivy_ignore_unfixed_is_an_input_defaulting_on_and_passed_to_the_action():
    inputs = triggers(load(RELEASE))["workflow_call"]["inputs"]
    assert inputs["trivy-ignore-unfixed"]["type"] == "boolean" and inputs["trivy-ignore-unfixed"]["default"] is True
    step = next(s for s in steps_of(jobs(load(RELEASE))["build"]) if s.get("name") == "Scan the image with Trivy")
    assert step["with"]["ignore-unfixed"] == "${{ inputs.trivy-ignore-unfixed }}"


def test_trivyignores_is_an_input_defaulting_empty_and_passed_to_the_action():
    inputs = triggers(load(RELEASE))["workflow_call"]["inputs"]
    assert inputs["trivyignores"]["type"] == "string" and inputs["trivyignores"]["default"] == ""
    step = next(s for s in steps_of(jobs(load(RELEASE))["build"]) if s.get("name") == "Scan the image with Trivy")
    assert step["with"]["trivyignores"] == "${{ inputs.trivyignores }}"


def test_the_fixture_has_no_unregistered_trivyignore():
    root = WORKFLOWS.parents[1]
    ignore = root / "fixture" / ".trivyignore"
    entries = yaml.safe_load((root / "baseline" / "risk-register.yaml").read_text())["entries"] or []
    fixture_entries = [
        item for item in entries if "ChiefGyk3D/git-your-ship-together" in item["repos"] and "trivy" in item["where"]
    ]
    if not ignore.exists():
        assert not fixture_entries, "fixture/.trivyignore is absent while a Trivy register entry remains"
        return
    text = ignore.read_text()
    ids = [line.split("#", 1)[0].strip() for line in text.splitlines() if line.split("#", 1)[0].strip()]
    assert ids, "remove fixture/.trivyignore instead of keeping an empty ignore file"
    by_id = {item["id"]: item for item in fixture_entries}
    for advisory in ids:
        assert advisory in by_id, f"{advisory} in fixture/.trivyignore is not registered for this repo"
        entry = by_id[advisory]
        assert entry["package"] in text
        assert entry["review_by"].isoformat() in text


# --- #123: cap-drop ALL, no-new-privileges, reproducible build ----------------


@pytest.mark.parametrize(
    ("input_name", "step_name", "expected_build_env", "expected_local_env"),
    [
        (
            "probe-cap-drop-all",
            CAP_DROP_STEP,
            {"PROBE_COMMAND": "${{ inputs.probe-command }}"},
            {"PROBE_COMMAND": "${{ inputs.probe-command }}"},
        ),
        (
            "probe-no-new-privileges",
            NNP_STEP,
            {"PROBE_COMMAND": "${{ inputs.probe-command }}"},
            {"PROBE_COMMAND": "${{ inputs.probe-command }}"},
        ),
        (
            "probe-reproducible-build",
            REPRO_STEP,
            {
                "DOCKERFILE": "${{ inputs.dockerfile }}",
                "CONTEXT": "${{ inputs.context }}",
                "PLATFORM": "${{ matrix.platform }}",
                "LABELS": "${{ steps.meta.outputs.labels }}",
                "SOURCE_DATE_EPOCH": "${{ steps.source_date_epoch.outputs.epoch }}",
                "PUBLISH": "${{ needs.plan.outputs.publish }}",
                "CANDIDATE_DIGEST": "${{ steps.push.outputs.digest }}",
            },
            {
                "DOCKERFILE": "${{ inputs.dockerfile }}",
                "CONTEXT": "${{ inputs.context }}",
                "PLATFORM": "${{ matrix.platform }}",
                "LABELS": "${{ steps.meta.outputs.labels }}",
                "SOURCE_DATE_EPOCH": "${{ steps.source_date_epoch.outputs.epoch }}",
                "PUBLISH": "${{ needs.plan.outputs.publish }}",
                "CANDIDATE_DIGEST": "",
            },
        ),
    ],
)
def test_hardening_probe_inputs_and_step_contracts(input_name, step_name, expected_build_env, expected_local_env):
    inputs = triggers(load(RELEASE))["workflow_call"]["inputs"]
    spec = inputs[input_name]
    assert spec["type"] == "boolean" and spec["default"] is False
    assert spec.get("description", "").strip()

    build_step = build_steps("build")[step_name]
    local_step = build_steps("build-local")[step_name]
    assert build_step["run"] == local_step["run"], f"{step_name} run script drifted between build and build-local"
    assert build_step["if"] == local_step["if"] == f"inputs.{input_name}"
    assert build_step.get("shell") == local_step.get("shell") == "bash"
    assert not build_step.get("continue-on-error") and not local_step.get("continue-on-error")
    assert build_step["env"] == expected_build_env
    assert local_step["env"] == expected_local_env
    assert "${{" not in build_step["run"], "all inputs must pass via env:, never ${{ }} in run:"
    assert "set -euo pipefail" in build_step["run"]

    for job_name, first_step in (
        ("build-local", "Build for this platform and load it"),
        ("build", "Pull and verify the pushed image"),
    ):
        names = [s.get("name") for s in steps_of(jobs(load(RELEASE))[job_name])]
        assert names.index(first_step) < names.index(step_name) < names.index("Scan the image with Trivy"), (
            job_name,
            step_name,
        )
    build_names = [s.get("name") for s in steps_of(jobs(load(RELEASE))["build"])]
    assert build_names.index(step_name) < build_names.index("Record this platform's digest")


def test_source_date_epoch_is_resolved_before_and_wired_into_candidate_builds():
    build_sde = build_steps("build")[SDE_STEP]
    local_sde = build_steps("build-local")[SDE_STEP]
    assert build_sde == local_sde
    assert build_sde["id"] == "source_date_epoch"
    assert build_sde["if"] == "inputs.probe-reproducible-build"
    assert build_sde.get("shell") == "bash"
    assert "${{" not in build_sde["run"]

    expected_arg = (
        "${{ inputs.probe-reproducible-build && "
        "format('SOURCE_DATE_EPOCH={0}', steps.source_date_epoch.outputs.epoch) || '' }}"
    )
    expected_out = (
        "${{ inputs.probe-reproducible-build && 'type=registry,oci-mediatypes=true,rewrite-timestamp=true' || '' }}"
    )

    push_step = build_steps("build")["Build and push this platform's image"]
    assert push_step["with"]["push"] == "${{ !inputs.probe-reproducible-build }}", (
        "push must be false when explicit registry outputs is active so build-push-action emits only one exporter"
    )
    assert push_step["with"]["build-args"] == expected_arg
    assert push_step["with"]["outputs"] == expected_out
    build_names = [s.get("name") for s in steps_of(jobs(load(RELEASE))["build"])]
    assert build_names.index(SDE_STEP) < build_names.index("Build and push this platform's image")

    load_step = build_steps("build-local")["Build for this platform and load it"]
    assert load_step["with"]["build-args"] == expected_arg
    local_names = [s.get("name") for s in steps_of(jobs(load(RELEASE))["build-local"])]
    assert local_names.index(SDE_STEP) < local_names.index("Build for this platform and load it")


@pytest.mark.parametrize("step_name", NEW_PROBE_STEPS)
def test_hardening_probe_steps_pass_shellcheck(step_name, tmp_path):
    shellcheck = shutil.which("shellcheck")
    if shellcheck is None:
        if os.environ.get("CI"):
            pytest.fail("shellcheck not installed in CI")
        pytest.skip("shellcheck not installed locally")
    script = tmp_path / "probe.sh"
    script.write_text("#!/usr/bin/env bash\n" + build_steps()[step_name]["run"], encoding="utf-8")
    result = subprocess.run(
        [shellcheck, "-s", "bash", str(script)],
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    assert result.returncode == 0, f"shellcheck failed for {step_name}:\n{result.stdout}\n{result.stderr}"


RUNTIME_PROBES = [
    ("probe-read-only", RO_STEP, "--read-only --tmpfs /tmp"),
    ("probe-cap-drop-all", CAP_DROP_STEP, "--cap-drop ALL"),
    ("probe-no-new-privileges", NNP_STEP, "--security-opt no-new-privileges:true"),
]


def _make_runtime_docker_stub(tmp_path: Path, exit_code: int = 0, sleep_seconds: int = 0) -> tuple[Path, Path]:
    bindir = tmp_path / "bin"
    bindir.mkdir(exist_ok=True)
    calls_log = tmp_path / "docker.calls"
    stub_body = (
        "#!/usr/bin/env bash\n"
        'printf "%s\\n" "$*" >> "$STUB_LOG"\n'
        'if [ "$1" = "rm" ]; then exit 0; fi\n'
        f"if [ {sleep_seconds} -gt 0 ]; then sleep {sleep_seconds}; fi\n"
        f"exit {exit_code}\n"
    )
    _write_exec(bindir / "docker", stub_body)
    return bindir, calls_log


def _run_runtime_probe(
    step_name: str,
    bindir: Path,
    calls_log: Path,
    probe_command: str,
    extra_env: dict[str, str] | None = None,
    path_override: str | None = None,
) -> subprocess.CompletedProcess[str]:
    env = {
        "PATH": path_override if path_override is not None else f"{bindir}:{os.environ['PATH']}",
        "STUB_LOG": str(calls_log),
        "PROBE_COMMAND": probe_command,
    }
    if extra_env:
        env.update(extra_env)
    return subprocess.run(
        [BASH, "-c", build_steps()[step_name]["run"]],
        env=env,
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )


@pytest.mark.parametrize(("input_name", "step_name", "flag"), RUNTIME_PROBES)
def test_runtime_probe_passes_expected_docker_flags(tmp_path, input_name, step_name, flag):
    bindir, calls_log = _make_runtime_docker_stub(tmp_path, exit_code=0)
    result = _run_runtime_probe(step_name, bindir, calls_log, "--version --short")
    assert result.returncode == 0, result.stdout + result.stderr
    lines = calls_log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 1, lines
    assert lines[0].startswith("run --rm --name gyst-probe-")
    assert f" {flag} release-candidate:local --version --short" in lines[0]


@pytest.mark.parametrize(("input_name", "step_name", "flag"), RUNTIME_PROBES)
def test_runtime_probe_fails_closed_when_image_breaks(tmp_path, input_name, step_name, flag):
    bindir, calls_log = _make_runtime_docker_stub(tmp_path, exit_code=1)
    result = _run_runtime_probe(step_name, bindir, calls_log, "--version")
    assert result.returncode == 1
    assert f"::error title={input_name}::" in result.stdout
    assert flag in result.stdout
    lines = calls_log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2 and lines[1].startswith("rm -f gyst-probe-"), lines


@pytest.mark.parametrize(("input_name", "step_name", "flag"), RUNTIME_PROBES)
def test_runtime_probe_times_out_and_cleans_up_hanging_container(tmp_path, input_name, step_name, flag):
    bindir, calls_log = _make_runtime_docker_stub(tmp_path, exit_code=0, sleep_seconds=5)
    result = _run_runtime_probe(
        step_name,
        bindir,
        calls_log,
        "--version",
        extra_env={"PROBE_TIMEOUT_SECONDS": "1"},
    )
    assert result.returncode == 1
    assert f"::error title={input_name}::the probe timed out after 1s" in result.stdout
    lines = calls_log.read_text(encoding="utf-8").splitlines()
    assert len(lines) == 2 and lines[1].startswith("rm -f gyst-probe-"), lines


@pytest.mark.parametrize(("input_name", "step_name", "flag"), RUNTIME_PROBES)
@pytest.mark.parametrize("fast_exit", [124, 137])
def test_runtime_probe_does_not_mislabel_fast_124_or_137_as_timeout(tmp_path, input_name, step_name, flag, fast_exit):
    bindir, calls_log = _make_runtime_docker_stub(tmp_path, exit_code=fast_exit)
    result = _run_runtime_probe(
        step_name,
        bindir,
        calls_log,
        "--version",
        extra_env={"PROBE_TIMEOUT_SECONDS": "10"},
    )
    assert result.returncode == 1
    assert "timed out" not in result.stdout
    assert flag in result.stdout


@pytest.mark.parametrize(("input_name", "step_name", "flag"), RUNTIME_PROBES)
@pytest.mark.parametrize("bad_cmd", ["", "   \t  ", "--version\n--extra", "--version\r"])
def test_runtime_probe_rejects_empty_or_multiline_probe_command(tmp_path, input_name, step_name, flag, bad_cmd):
    bindir, calls_log = _make_runtime_docker_stub(tmp_path, exit_code=0)
    result = _run_runtime_probe(step_name, bindir, calls_log, bad_cmd)
    assert result.returncode == 1
    assert f"::error title={input_name}::" in result.stdout
    assert not calls_log.exists(), "docker must not be called for invalid probe-command"


@pytest.mark.parametrize(("input_name", "step_name", "flag"), RUNTIME_PROBES)
@pytest.mark.parametrize("bad_timeout", ["0", "-5", "abc", "601", "999999999999999999999"])
def test_runtime_probe_rejects_invalid_timeout(tmp_path, input_name, step_name, flag, bad_timeout):
    bindir, calls_log = _make_runtime_docker_stub(tmp_path, exit_code=0)
    result = _run_runtime_probe(
        step_name,
        bindir,
        calls_log,
        "--version",
        extra_env={"PROBE_TIMEOUT_SECONDS": bad_timeout},
    )
    assert result.returncode == 1
    assert f"::error title={input_name}::invalid PROBE_TIMEOUT_SECONDS" in result.stdout
    assert not calls_log.exists()


@pytest.mark.parametrize(("input_name", "step_name", "flag"), RUNTIME_PROBES)
def test_runtime_probe_fails_closed_without_timeout_binary(tmp_path, input_name, step_name, flag):
    bindir, calls_log = _make_runtime_docker_stub(tmp_path, exit_code=0)
    result = _run_runtime_probe(step_name, bindir, calls_log, "--version", path_override=str(bindir))
    assert result.returncode == 1
    assert f"::error title={input_name}::timeout command is required" in result.stdout
    assert not calls_log.exists()


# --- reproducible build probe -------------------------------------------------


REPRO_DOCKER_STUB = """#!/usr/bin/env bash
set -euo pipefail
count_file="$STUB_DIR/count"
n=0
if [ -f "$count_file" ]; then n="$(cat "$count_file")"; fi
n=$((n + 1))
printf '%s\\n' "$n" > "$count_file"
printf 'SDE=%s ARGS=%s\\n' "${SOURCE_DATE_EPOCH:-}" "$*" >> "$STUB_DIR/calls"

tar_dest=""
meta_file=""
prev=""
for a in "$@"; do
  if [ "$prev" = "--output" ]; then
    tar_dest="${a#*dest=}"
    tar_dest="${tar_dest%%,*}"
  elif [ "$prev" = "--metadata-file" ]; then
    meta_file="$a"
  fi
  prev="$a"
done

if [ -f "$STUB_DIR/rc.$n" ]; then
  rc="$(cat "$STUB_DIR/rc.$n")"
  if [ "$rc" -ne 0 ]; then
    exit "$rc"
  fi
fi

if [ -n "$tar_dest" ]; then
  printf 'oci-tar-%s\\n' "$n" > "$tar_dest"
fi

if [ -n "$meta_file" ]; then
  if [ -f "$STUB_DIR/symlink.$n" ]; then
    target="$STUB_DIR/real-meta-$n.json"
    printf '{"containerimage.digest":"%s"}\\n' "$DIGEST_PASS_1" > "$target"
    ln -s "$target" "$meta_file"
  elif [ -f "$STUB_DIR/raw-meta.$n" ]; then
    cp "$STUB_DIR/raw-meta.$n" "$meta_file"
  elif [ ! -f "$STUB_DIR/skip-meta.$n" ]; then
    if [ "$n" -eq 1 ]; then
      digest="$DIGEST_PASS_1"
    else
      digest="$DIGEST_PASS_2"
    fi
    printf '{"containerimage.digest":"%s"}\\n' "$digest" > "$meta_file"
  fi
fi
echo "stub build pass $n ok"
"""


def _setup_repro_env(
    tmp_path: Path,
    *,
    commit_epoch: str = "1700000000",
    digest1: str = DIGEST_1,
    digest2: str = DIGEST_1,
    publish: str = "false",
    candidate_digest: str = "",
) -> tuple[Path, Path, Path, dict[str, str]]:
    repo = _make_git_repo(tmp_path, commit_epoch=commit_epoch)
    bindir = tmp_path / "bin"
    bindir.mkdir()
    _write_exec(bindir / "docker", REPRO_DOCKER_STUB)
    stub_dir = tmp_path / "stub"
    stub_dir.mkdir()
    runner_temp = tmp_path / "runner_temp"
    runner_temp.mkdir()
    env = {
        "PATH": f"{bindir}:{os.environ['PATH']}",
        "STUB_DIR": str(stub_dir),
        "RUNNER_TEMP": str(runner_temp),
        "DOCKERFILE": "Dockerfile",
        "CONTEXT": ".",
        "PLATFORM": "linux/amd64",
        "LABELS": (
            "org.opencontainers.image.title=fixture\n"
            "org.opencontainers.image.created=2026-12-31T00:00:00.000Z\n"
            "org.opencontainers.image.source=https://github.com/ChiefGyk3D/git-your-ship-together\n"
        ),
        "SOURCE_DATE_EPOCH": commit_epoch,
        "PUBLISH": publish,
        "CANDIDATE_DIGEST": candidate_digest,
        "REPRO_DELAY_SECONDS": "0",
        "DIGEST_PASS_1": digest1,
        "DIGEST_PASS_2": digest2,
    }
    return repo, stub_dir, runner_temp, env


def _run_repro(repo: Path, env: dict[str, str]) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [BASH, "-c", build_steps()[REPRO_STEP]["run"]],
        cwd=repo,
        env=env,
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )


def test_resolve_source_date_epoch_reads_commit_timestamp_and_fails_outside_git(tmp_path):
    repo = _make_git_repo(tmp_path, commit_epoch="1700000000")
    out = tmp_path / "gh_out"
    out.write_text("", encoding="utf-8")
    res = subprocess.run(
        [BASH, "-c", build_steps()[SDE_STEP]["run"]],
        cwd=repo,
        env={**os.environ, "GITHUB_OUTPUT": str(out)},
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert out.read_text(encoding="utf-8").strip() == "epoch=1700000000"

    non_git = tmp_path / "non_git"
    non_git.mkdir()
    out_bad = tmp_path / "gh_out_bad"
    out_bad.write_text("", encoding="utf-8")
    res_bad = subprocess.run(
        [BASH, "-c", build_steps()[SDE_STEP]["run"]],
        cwd=non_git,
        env={**os.environ, "GITHUB_OUTPUT": str(out_bad)},
        capture_output=True,
        text=True,
        timeout=TIMEOUT,
    )
    assert res_bad.returncode == 1
    assert "SOURCE_DATE_EPOCH" in res_bad.stdout
    assert out_bad.read_text(encoding="utf-8") == ""


def test_reproducible_build_passes_on_matching_digests_and_cleans_up(tmp_path):
    repo, stub_dir, runner_temp, env = _setup_repro_env(tmp_path, digest1=DIGEST_1, digest2=DIGEST_1)
    result = _run_repro(repo, env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert f"reproducible build verified for linux/amd64 (SOURCE_DATE_EPOCH=1700000000): {DIGEST_1}" in result.stdout

    calls = (stub_dir / "calls").read_text(encoding="utf-8").splitlines()
    assert len(calls) == 2, calls
    for idx, line in enumerate(calls, start=1):
        assert line.startswith("SDE=1700000000 ARGS=buildx build ")
        assert "--no-cache" in line
        assert "--platform linux/amd64" in line
        assert "--file Dockerfile" in line
        assert "--build-arg SOURCE_DATE_EPOCH=1700000000" in line
        assert "--provenance=false" in line
        assert "--sbom=false" in line
        assert f"build{idx}.tar,oci-mediatypes=true,rewrite-timestamp=true" in line
        assert f"meta{idx}.json" in line
        assert "-- ." in line
        assert "--label org.opencontainers.image.title=fixture" in line
        assert "--label org.opencontainers.image.created=2026-12-31T00:00:00.000Z" in line
        assert "--label org.opencontainers.image.source=https://github.com/ChiefGyk3D/git-your-ship-together" in line

    assert list(runner_temp.iterdir()) == [], "temporary build directory must be cleaned up on exit"


def test_reproducible_build_publishing_mode_verifies_pushed_candidate_digest(tmp_path):
    repo, stub_dir, runner_temp, env = _setup_repro_env(
        tmp_path,
        digest1=DIGEST_1,
        publish="true",
        candidate_digest=DIGEST_1,
    )
    result = _run_repro(repo, env)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (
        f"reproducible build verified against pushed candidate for linux/amd64 "
        f"(SOURCE_DATE_EPOCH=1700000000): {DIGEST_1}"
    ) in result.stdout
    calls = (stub_dir / "calls").read_text(encoding="utf-8").splitlines()
    assert len(calls) == 1, calls
    assert list(runner_temp.iterdir()) == []


def test_reproducible_build_publishing_mode_fails_when_candidate_differs_from_rebuild(tmp_path):
    repo, _, runner_temp, env = _setup_repro_env(
        tmp_path,
        digest1=DIGEST_2,
        publish="true",
        candidate_digest=DIGEST_1,
    )
    result = _run_repro(repo, env)
    assert result.returncode == 1
    assert "::error title=probe-reproducible-build::non-reproducible build" in result.stdout
    assert f"candidate={DIGEST_1}, rebuild={DIGEST_2}" in result.stdout
    assert list(runner_temp.iterdir()) == []


@pytest.mark.parametrize("bad_candidate", ["", "sha256:short", "sha256:" + "A" * 64])
def test_reproducible_build_publishing_mode_fails_closed_on_missing_or_bad_candidate_digest(tmp_path, bad_candidate):
    repo, stub_dir, _, env = _setup_repro_env(tmp_path, publish="true", candidate_digest=bad_candidate)
    result = _run_repro(repo, env)
    assert result.returncode == 1
    assert "missing or malformed candidate digest" in result.stdout
    assert not (stub_dir / "calls").exists()


def test_reproducible_build_fails_when_digests_differ(tmp_path):
    repo, _, runner_temp, env = _setup_repro_env(tmp_path, digest1=DIGEST_1, digest2=DIGEST_2)
    result = _run_repro(repo, env)
    assert result.returncode == 1
    assert "::error title=probe-reproducible-build::non-reproducible build" in result.stdout
    assert DIGEST_1 in result.stdout and DIGEST_2 in result.stdout
    assert "SOURCE_DATE_EPOCH=1700000000" in result.stdout
    assert list(runner_temp.iterdir()) == []


@pytest.mark.parametrize("failing_pass", [1, 2])
def test_reproducible_build_fails_closed_when_build_pass_fails(tmp_path, failing_pass):
    repo, stub_dir, runner_temp, env = _setup_repro_env(tmp_path)
    (stub_dir / f"rc.{failing_pass}").write_text("1", encoding="utf-8")
    result = _run_repro(repo, env)
    assert result.returncode == 1
    assert f"::error title=probe-reproducible-build::reproducible build pass {failing_pass} failed" in result.stdout
    calls = (stub_dir / "calls").read_text(encoding="utf-8").splitlines()
    assert len(calls) == failing_pass
    assert list(runner_temp.iterdir()) == []


@pytest.mark.parametrize(
    ("mode", "payload"),
    [
        ("skip-meta", None),
        ("symlink", None),
        ("raw-meta", "not json"),
        ("raw-meta", "{}"),
        ("raw-meta", '{"containerimage.digest": "sha256:short"}'),
        ("raw-meta", '{"containerimage.digest": "sha256:' + "A" * 64 + '"}'),
        ("raw-meta", '{"containerimage.digest": null}'),
    ],
)
def test_reproducible_build_fails_closed_on_missing_symlink_or_malformed_metadata(tmp_path, mode, payload):
    repo, stub_dir, runner_temp, env = _setup_repro_env(tmp_path)
    if mode == "skip-meta":
        (stub_dir / "skip-meta.1").write_text("1", encoding="utf-8")
    elif mode == "symlink":
        (stub_dir / "symlink.1").write_text("1", encoding="utf-8")
    else:
        assert payload is not None
        (stub_dir / "raw-meta.1").write_text(payload, encoding="utf-8")
    result = _run_repro(repo, env)
    assert result.returncode == 1
    assert "::error title=probe-reproducible-build::" in result.stdout
    assert list(runner_temp.iterdir()) == []


@pytest.mark.parametrize(
    ("override_key", "override_val"),
    [
        ("DOCKERFILE", ""),
        ("DOCKERFILE", "-Dockerfile"),
        ("DOCKERFILE", "Dockerfile\nother"),
        ("CONTEXT", ""),
        ("CONTEXT", "--evil"),
        ("CONTEXT", ".\n.."),
        ("PLATFORM", ""),
        ("PLATFORM", "windows/amd64"),
        ("PLATFORM", "linux/amd64;id"),
        ("LABELS", "missing-equals"),
        ("LABELS", "-bad=1"),
        ("LABELS", "=empty-key"),
        ("LABELS", "k=v\r"),
        ("PUBLISH", ""),
        ("PUBLISH", "yes"),
        ("SOURCE_DATE_EPOCH", ""),
        ("SOURCE_DATE_EPOCH", "0123"),
        ("SOURCE_DATE_EPOCH", "not-a-number"),
        ("REPRO_BUILD_TIMEOUT_SECONDS", "0"),
        ("REPRO_BUILD_TIMEOUT_SECONDS", "3601"),
        ("REPRO_BUILD_TIMEOUT_SECONDS", "999999999999999999999"),
        ("REPRO_BUILD_TIMEOUT_SECONDS", "abc"),
        ("REPRO_DELAY_SECONDS", "-1"),
        ("REPRO_DELAY_SECONDS", "00"),
        ("REPRO_DELAY_SECONDS", "01"),
        ("REPRO_DELAY_SECONDS", "11"),
        ("REPRO_DELAY_SECONDS", "999999999999999999999"),
        ("REPRO_DELAY_SECONDS", "abc"),
    ],
)
def test_reproducible_build_rejects_hostile_inputs_before_calling_docker(tmp_path, override_key, override_val):
    repo, stub_dir, _, env = _setup_repro_env(tmp_path)
    env[override_key] = override_val
    result = _run_repro(repo, env)
    assert result.returncode == 1
    assert "::error title=probe-reproducible-build::" in result.stdout
    assert not (stub_dir / "calls").exists()


def test_reproducible_build_rejects_symlink_or_comma_runner_temp(tmp_path):
    repo, stub_dir, runner_temp, env = _setup_repro_env(tmp_path)

    # Symlinked RUNNER_TEMP refused.
    link_temp = tmp_path / "link_temp"
    link_temp.symlink_to(runner_temp)
    res_sym = _run_repro(repo, {**env, "RUNNER_TEMP": str(link_temp)})
    assert res_sym.returncode == 1
    assert "RUNNER_TEMP must be a non-symlink directory" in res_sym.stdout
    assert not (stub_dir / "calls").exists()

    # Comma in RUNNER_TEMP refused (CSV injection into --output).
    comma_temp = tmp_path / "temp,push=true"
    comma_temp.mkdir()
    res_comma = _run_repro(repo, {**env, "RUNNER_TEMP": str(comma_temp)})
    assert res_comma.returncode == 1
    assert "disallowed characters" in res_comma.stdout
    assert not (stub_dir / "calls").exists()


@pytest.mark.parametrize("present_tools", [("jq",), ("timeout",)])
def test_reproducible_build_fails_closed_when_timeout_or_jq_missing(tmp_path, present_tools):
    repo, stub_dir, _, env = _setup_repro_env(tmp_path)
    bindir = tmp_path / "bin"
    env["PATH"] = _path_with_tools(bindir, present_tools)
    result = _run_repro(repo, env)
    assert result.returncode == 1
    assert "::error title=probe-reproducible-build::" in result.stdout
    assert not (stub_dir / "calls").exists()
