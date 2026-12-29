"""Image hardening in container-release.yml: hadolint, the non-root check, the read-only probe."""

from __future__ import annotations

import re

import yaml
from test_workflows import WORKFLOWS, jobs, load, steps_of, triggers

RELEASE = WORKFLOWS / "container-release.yml"


def build_steps() -> dict:
    return {s.get("name"): s for s in steps_of(jobs(load(RELEASE))["build"])}


def lint_job() -> dict:
    return jobs(load(RELEASE))["dockerfile-lint"]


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
    assert with_["probe-read-only"] is True and with_["probe-command"] == "--version"
    assert "trivy-exit-code" not in with_, "the fixture runs under the default gate"
    assert "trivyignores" not in with_, "the fixture runs without a .trivyignore"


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
