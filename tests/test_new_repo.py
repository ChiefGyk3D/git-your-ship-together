"""scripts/new-repo.sh writes a repository's caller files from what the repository holds.

Every run here is --dry-run against a tree built in tmp_path: no network, no
git history touched. What is checked is what a caller relies on: every
`uses:` pinned to the SHA given with the version in a comment, one CI job
per language with the gates the audit will require, the Python-shaped
security defaults turned off for a repository with no Python, and the old
workflows named for replacement rather than silently deleted.
"""

from __future__ import annotations

import importlib.util
import os
import re
import subprocess
import sys
from pathlib import Path

import pytest
import yaml
from workflow_files import collect_workflows

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "new-repo.sh"
SHA = "d5d9556afeeb06f78419b91ecb5d146e789c6d51"
PIN = "v9.9.9"

spec = importlib.util.spec_from_file_location("audit_baseline", REPO / "scripts" / "audit_baseline.py")
audit = importlib.util.module_from_spec(spec)
sys.modules["audit_baseline"] = audit
spec.loader.exec_module(audit)


def write(root: Path, files: dict[str, str]) -> Path:
    for name, text in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return root


def adopt(tree: Path, out: Path, *extra: str) -> str:
    out.mkdir()
    result = subprocess.run(
        [
            str(SCRIPT),
            "ChiefGyk3D/example",
            "--dry-run",
            "--path",
            str(tree),
            "--out",
            str(out),
            "--pin",
            PIN,
            "--sha",
            SHA,
            *extra,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    return result.stdout


def workflow(out: Path, name: str) -> dict:
    return yaml.safe_load((out / ".github" / "workflows" / name).read_text())


def caller_text(out: Path, name: str) -> str:
    return (out / ".github" / "workflows" / name).read_text()


DAEMON = {
    "pyproject.toml": (
        '[build-system]\nrequires = ["setuptools"]\nbuild-backend = "setuptools.build_meta"\n'
        '[project]\nname = "daemon"\nversion = "1.0"\n'
        'classifiers = ["Programming Language :: Python :: 3.12", "Programming Language :: Python :: 3.13"]\n'
        '[project.scripts]\ndaemon = "daemon:main"\n[tool.ruff]\nline-length = 100\n[tool.mypy]\nstrict = true\n'
    ),
    "requirements.txt": "requests==2.0 --hash=sha256:abc\n",
    "requirements-dev.txt": "requests==2.0 --hash=sha256:abc\npytest==9.0 --hash=sha256:def\n",
    "docker/Dockerfile": "FROM python:3.13-slim\n",
    "scripts/install.sh": "#!/usr/bin/env bash\nset -euo pipefail\n    echo four spaces\n",
    "CHANGELOG.md": "## [1.0]\n",
    ".github/workflows/ci.yml": "name: CI\non: push\njobs: {}\n",
    ".github/workflows/docs.yml": "name: Docs\non: push\njobs: {}\n",
}

SHELL_ONLY = {
    "bin/tool": "#!/bin/bash\n  echo two spaces\n",
    "lib/common.sh": "#!/usr/bin/env bash\n  echo two spaces\n",
    "tests/test-tool.sh": "#!/usr/bin/env bash\n  ./bin/tool\n",
    ".github/workflows/lint.yml": "name: Lint\non: push\njobs: {}\n",
}

LIBRARY = {
    "pyproject.toml": (
        '[build-system]\nrequires = ["setuptools"]\nbuild-backend = "setuptools.build_meta"\n'
        '[project]\nname = "lib"\nversion = "1.0"\nrequires-python = ">=3.10"\n'
        '[project.optional-dependencies]\ndev = ["pytest", "ruff"]\n[tool.ruff]\nline-length = 100\n'
    ),
    ".github/workflows/release.yml": (
        "name: Release\non: release\njobs:\n  p:\n    steps:\n      - uses: pypa/gh-action-pypi-publish@abc # v1\n"
    ),
}


def test_a_python_daemon_with_shell_gets_two_ci_jobs_a_container_release_and_both_gates(tmp_path):
    out = tmp_path / "out"
    stdout = adopt(write(tmp_path / "tree", DAEMON), out)
    ci = workflow(out, "ci.yml")
    assert set(ci["jobs"]) == {"ci", "shell"}
    assert ci["jobs"]["ci"]["uses"].startswith(
        "ChiefGyk3D/git-your-ship-together/.github/workflows/python-ci.yml@" + SHA
    )
    assert ci["jobs"]["shell"]["uses"].startswith(
        "ChiefGyk3D/git-your-ship-together/.github/workflows/bash-ci.yml@" + SHA
    )
    assert audit.expected_gates(caller_text(out, "ci.yml")) == {"ci / CI green", "shell / CI green"}
    with_ = ci["jobs"]["ci"]["with"]
    assert with_["python-versions"] == '["3.12", "3.13"]', "the classifiers name the versions"
    assert "--require-hashes -r requirements-dev.txt" in with_["install-command"], (
        "a hash-pinned lock is installed as one"
    )
    assert "mypy" in with_["lint-command"] and "ruff check" in with_["lint-command"]
    assert with_["smoke-command"] == "daemon --help"
    assert with_["dockerfile"] == "docker/Dockerfile"
    assert with_["egress-policy"] == "block"
    assert ci["jobs"]["shell"]["with"]["shfmt-args"] == "-i 4 -ci"
    assert ci["jobs"]["shell"]["with"]["workflow-lint"] is False, "one workflow lint per repository"
    release = workflow(out, "release.yml")
    assert set(release["jobs"]) == {"package", "container"}
    assert release["jobs"]["package"]["with"]["pypi"] is False, "no Trusted Publisher exists until a person makes one"
    assert "CHANGELOG.md" in release["jobs"]["package"]["with"]["verify-command"]
    assert release["jobs"]["container"]["with"]["dockerfile"] == "docker/Dockerfile"
    dependabot = yaml.safe_load((out / ".github" / "dependabot.yml").read_text())
    assert [u["package-ecosystem"] for u in dependabot["updates"]] == ["pip", "github-actions", "docker"]
    assert dependabot["updates"][2]["directory"] == "/docker"
    assert "replaces:     ci.yml" in stdout and "leaves alone: docs.yml" in stdout
    assert '"checks": [{"context": "ci / CI green"}, {"context": "shell / CI green"}]' in stdout


def test_a_uv_universal_lock_gets_the_uv_ecosystem_and_any_other_lock_keeps_pip(tmp_path):
    lock = (
        "# This file was autogenerated by uv via the following command:\n"
        "#    uv pip compile requirements.in --universal --generate-hashes --python-version 3.10 -o requirements.txt\n"
        "requests==2.0 --hash=sha256:abc\n"
    )
    out = tmp_path / "out"
    adopt(write(tmp_path / "tree", {**DAEMON, "requirements.txt": lock}), out)
    dependabot = yaml.safe_load((out / ".github" / "dependabot.yml").read_text())
    assert [u["package-ecosystem"] for u in dependabot["updates"]] == ["uv", "github-actions", "docker"]
    assert dependabot["updates"][0]["directory"] == "/"
    out = tmp_path / "out2"
    adopt(write(tmp_path / "tree2", {**DAEMON, "requirements.txt": lock.replace(" --universal", "")}), out)
    dependabot = yaml.safe_load((out / ".github" / "dependabot.yml").read_text())
    assert dependabot["updates"][0]["package-ecosystem"] == "pip", "a lock that is not universal stays on pip"


def test_a_shell_only_repository_calls_bash_ci_as_ci_and_turns_the_python_defaults_off(tmp_path):
    out = tmp_path / "out"
    stdout = adopt(write(tmp_path / "tree", SHELL_ONLY), out)
    ci = workflow(out, "ci.yml")
    assert set(ci["jobs"]) == {"ci"}
    assert "bash-ci.yml@" + SHA in ci["jobs"]["ci"]["uses"]
    assert ci["jobs"]["ci"]["with"]["shfmt-args"] == "-i 2 -ci", "the indent the scripts already write"
    assert "test-command" not in ci["jobs"]["ci"]["with"], "a test runner is named by a person, not guessed"
    assert "tests/test-tool.sh" in caller_text(out, "ci.yml"), "but what was seen is written down"
    assert audit.expected_gates(caller_text(out, "ci.yml")) == {"ci / CI green"}
    security = workflow(out, "security.yml")["jobs"]["security"]["with"]
    assert security["codeql-languages"] == "actions"
    assert security["pip-audit-requirements"] == ""
    assert not (out / ".github" / "workflows" / "release.yml").exists(), "nothing to release"
    dependabot = yaml.safe_load((out / ".github" / "dependabot.yml").read_text())
    assert [u["package-ecosystem"] for u in dependabot["updates"]] == ["github-actions"]
    assert "replaces:     lint.yml" in stdout


def test_a_library_that_already_publishes_to_pypi_keeps_publishing(tmp_path):
    out = tmp_path / "out"
    adopt(write(tmp_path / "tree", LIBRARY), out)
    ci = workflow(out, "ci.yml")["jobs"]["ci"]["with"]
    assert ci["python-versions"] == '["3.12", "3.13", "3.14", "3.15"]', "requires-python clamped to the 3.12 floor"
    assert 'pip install -e ".[dev]"' in ci["install-command"]
    assert ci["docker-build"] is False
    release = workflow(out, "release.yml")["jobs"]
    assert set(release) == {"package", "publish-pypi"}
    assert release["package"]["with"]["pypi"] is False, "a reusable workflow can never be the PyPI publisher"
    job = release["publish-pypi"]
    assert job["needs"] == "package" and job["environment"]["name"] == "pypi"
    assert job["permissions"] == {"contents": "read", "id-token": "write"}
    uses = [s["uses"].split("@")[0] for s in job["steps"]]
    assert uses[-2:] == ["actions/download-artifact", "pypa/gh-action-pypi-publish"], "direct steps, no wrapper"
    assert job["steps"][-1]["with"] == {"attestations": True}
    pinned = re.search(r"harden-runner@([0-9a-f]{40})", job["steps"][0]["uses"]).group(1)
    reusable = (REPO / ".github" / "workflows" / "python-package-release.yml").read_text()
    assert f"harden-runner@{pinned}" in reusable, "the script's harden-runner pin has drifted"
    assert release["package"]["with"]["publish"] == "${{ startsWith(github.ref, 'refs/tags/v') }}"


@pytest.mark.parametrize("tree", [DAEMON, SHELL_ONLY, LIBRARY], ids=["daemon", "shell", "library"])
def test_every_written_workflow_passes_the_audits_pin_check_and_names_the_auto_merge(tmp_path, tree):
    out = tmp_path / "out"
    adopt(write(tmp_path / "tree", tree), out)
    written = collect_workflows(out / ".github" / "workflows", confine_to=out)
    assert written, "new-repo.sh wrote no workflows"
    for path in written:
        text = path.read_text()
        assert audit.workflow_findings(path.name, text) == [], path.name
        assert f"@{SHA} # {PIN}" in text, f"{path.name} is not pinned to the requested release"
        doc = yaml.safe_load(text)
        assert doc["permissions"] == {"contents": "read"}, f"{path.name} widens top-level permissions"
    assert "dependabot-auto-merge.yml@" + SHA in caller_text(out, "dependabot-auto-merge.yml")


def test_languages_can_be_forced_and_an_empty_tree_is_refused(tmp_path):
    out = tmp_path / "out"
    adopt(write(tmp_path / "tree", SHELL_ONLY), out, "--language", "python", "--language", "bash")
    assert set(workflow(out, "ci.yml")["jobs"]) == {"ci", "shell"}
    empty = tmp_path / "empty"
    empty.mkdir()
    result = subprocess.run(
        [str(SCRIPT), "ChiefGyk3D/example", "--dry-run", "--path", str(empty), "--out", str(tmp_path / "out2")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0 and "no supported language" in result.stderr


TOFU_MULTI = {
    "infra/vpc/main.tf": 'terraform {\n  required_version = ">= 1.6"\n}\n',
    "infra/eks/main.tf": 'resource "null_resource" "x" {}\n',
    "infra/vpc/tests/vpc.tftest.hcl": 'run "ok" {}\n',
    "policies/gate.rego": "package gate\nallow := true\n",
    ".terraform/modules/cached/main.tf": "# cached provider/module must be ignored\n",
}

ARDUINO_MULTI = {
    "nodes/esp32/sensor/sensor.ino": "void setup() {}\nvoid loop() {}\n",
    "nodes/avr/blink/blink.ino": "void setup() {}\nvoid loop() {}\n",
}

PAGES_SITE = {
    "hugo.toml": 'baseURL = "https://example.org/"\ntitle = "Example"\n',
    "content/_index.md": "# Hello\n",
}


def _reusable_contract(wf_name: str) -> tuple[dict, dict, dict[str, str]]:
    """Return (inputs, secrets, required_permissions_union) from the live reusable workflow."""
    doc = yaml.safe_load((REPO / ".github" / "workflows" / wf_name).read_text())
    triggers = doc.get("on") if "on" in doc else doc.get(True)
    call = triggers["workflow_call"] or {}
    inputs = call.get("inputs") or {}
    secrets = call.get("secrets") or {}
    perms: dict[str, str] = {}
    rank = {"none": 0, "read": 1, "write": 2}
    for job in (doc.get("jobs") or {}).values():
        for scope, level in (job.get("permissions") or {}).items():
            if rank.get(level, 0) > rank.get(perms.get(scope, "none"), 0):
                perms[scope] = level
    return inputs, secrets, perms


def _assert_matches_live_contracts(out: Path) -> None:
    """Every generated caller job agrees with the live reusable workflow and audit checks."""

    def local_contract(_repo: str, wf_path: str, _ref: str) -> tuple[dict[str, object], str]:
        return audit._protected_defaults((REPO / wf_path).read_text()), ""

    written = collect_workflows(out / ".github" / "workflows", confine_to=out)
    assert written, "new-repo.sh wrote no workflows"
    for wf_path in written:
        text = wf_path.read_text()
        assert audit.workflow_findings(wf_path.name, text) == [], wf_path.name
        assert f"@{SHA} # {PIN}" in text, wf_path.name
        findings: list[str] = []
        unread: list[str] = []
        audit.caller_opt_outs(wf_path.name, text, "ChiefGyk3D/example", local_contract, findings, unread)
        assert findings == [], f"{wf_path.name} opt-outs: {findings}"
        assert unread == [], f"{wf_path.name} unread: {unread}"

        doc = yaml.safe_load(text)
        assert doc["permissions"] == {"contents": "read"}, wf_path.name
        for job_id, job in (doc.get("jobs") or {}).items():
            uses = job.get("uses", "")
            if not uses.startswith("ChiefGyk3D/git-your-ship-together/.github/workflows/"):
                continue
            wf_name = uses.split("/")[-1].split("@")[0]
            live_inputs, live_secrets, needed_perms = _reusable_contract(wf_name)
            passed_with = job.get("with") or {}
            assert set(passed_with) <= set(live_inputs), (
                f"{wf_path.name}:{job_id} passed unknown inputs {set(passed_with) - set(live_inputs)} to {wf_name}"
            )
            required_inputs = {k for k, v in live_inputs.items() if v.get("required")}
            assert required_inputs <= set(passed_with), (
                f"{wf_path.name}:{job_id} missing required inputs {required_inputs - set(passed_with)} for {wf_name}"
            )
            passed_secrets = job.get("secrets") or {}
            if isinstance(passed_secrets, dict):
                assert set(passed_secrets) <= set(live_secrets), (
                    f"{wf_path.name}:{job_id} passed unknown secrets {set(passed_secrets) - set(live_secrets)}"
                )
            job_perms = job.get("permissions")
            assert job_perms is not None, f"{wf_path.name}:{job_id} missing permissions block"
            rank = {"none": 0, "read": 1, "write": 2}
            for scope, need in needed_perms.items():
                have = job_perms.get(scope, "none")
                assert rank.get(have, 0) >= rank[need], (
                    f"{wf_path.name}:{job_id} grants {scope}: {have} but {wf_name} needs {scope}: {need}"
                )
            # No unexpected write grants beyond what the reusable workflow itself uses.
            extra_writes = {s for s, lvl in job_perms.items() if lvl == "write" and needed_perms.get(s) != "write"}
            assert not extra_writes, f"{wf_path.name}:{job_id} over-grants write on {extra_writes}"

    dep_raw = (out / ".github" / "dependabot.yml").read_bytes()
    assert audit.cooldown_problems(audit.load_dependabot(dep_raw)) == []


def test_tofu_auto_detection_root_and_multi_dir_with_terraform_dependabot(tmp_path):
    out = tmp_path / "out"
    stdout = adopt(write(tmp_path / "tree", TOFU_MULTI), out)
    ci = workflow(out, "ci.yml")
    assert set(ci["jobs"]) == {"tofu"}
    job = ci["jobs"]["tofu"]
    assert job["uses"].startswith("ChiefGyk3D/git-your-ship-together/.github/workflows/tofu-ci.yml@" + SHA)
    assert job["permissions"] == {"contents": "read", "pull-requests": "read", "id-token": "write"}
    assert "secrets" not in job, "Doppler is omitted unless requested or detected"
    assert "doppler-project" not in job["with"]
    assert "doppler-identity-id" not in job["with"]
    assert job["with"]["directories"] == "infra/eks infra/vpc"
    assert job["with"]["egress-policy"] == "block"
    assert "test" not in job["with"], "tofu test stays opt-in until mocked providers are confirmed"
    assert "workflow-lint" not in job["with"], "solo tofu job keeps workflow-lint on"
    ci_text = caller_text(out, "ci.yml")
    assert "# test: true" in ci_text and "# policy-directories: 'policies'" in ci_text
    assert audit.expected_gates(ci_text) == {"tofu / CI green"}
    assert '"checks": [{"context": "tofu / CI green"}]' in stdout
    assert "languages:    tofu" in stdout
    security = workflow(out, "security.yml")["jobs"]["security"]["with"]
    assert security["codeql-languages"] == "actions"
    assert security["pip-audit-requirements"] == ""
    assert not (out / ".github" / "workflows" / "release.yml").exists()
    dependabot = yaml.safe_load((out / ".github" / "dependabot.yml").read_text())
    tf_dirs = [u["directory"] for u in dependabot["updates"] if u["package-ecosystem"] == "terraform"]
    assert tf_dirs == ["/infra/eks", "/infra/vpc"]
    _assert_matches_live_contracts(out)

    # Root-level *.tf sets directories: . and dependabot directory: /
    out_root = tmp_path / "out_root"
    adopt(write(tmp_path / "tree_root", {"main.tf": "terraform {}\n"}), out_root)
    assert workflow(out_root, "ci.yml")["jobs"]["tofu"]["with"]["directories"] == "."
    dep_root = yaml.safe_load((out_root / ".github" / "dependabot.yml").read_text())
    assert [u["directory"] for u in dep_root["updates"] if u["package-ecosystem"] == "terraform"] == ["/"]
    _assert_matches_live_contracts(out_root)


def test_arduino_auto_detection_emits_pinned_firmware_caller(tmp_path):
    out = tmp_path / "out"
    stdout = adopt(write(tmp_path / "tree", ARDUINO_MULTI), out)
    ci = workflow(out, "ci.yml")
    assert set(ci["jobs"]) == {"firmware"}
    job = ci["jobs"]["firmware"]
    assert job["uses"].startswith("ChiefGyk3D/git-your-ship-together/.github/workflows/arduino-ci.yml@" + SHA)
    assert job["permissions"] == {"contents": "read"}
    assert "secrets" not in job
    assert job["with"]["sketches"] == "nodes/avr/blink nodes/esp32/sensor"
    assert job["with"]["egress-policy"] == "block"
    assert "workflow-lint" not in job["with"], "solo arduino job keeps workflow-lint on"
    assert audit.expected_gates(caller_text(out, "ci.yml")) == {"firmware / CI green"}
    assert '"checks": [{"context": "firmware / CI green"}]' in stdout
    assert "languages:    arduino" in stdout
    assert not (out / ".github" / "workflows" / "release.yml").exists()
    _assert_matches_live_contracts(out)


def test_pages_auto_detection_from_root_hugo_toml_and_gate(tmp_path):
    out = tmp_path / "out"
    tree = write(tmp_path / "tree", PAGES_SITE)
    out.mkdir()
    result = subprocess.run(
        [
            str(SCRIPT),
            "ChiefGyk3D/My_Site.Example",
            "--dry-run",
            "--path",
            str(tree),
            "--out",
            str(out),
            "--pin",
            PIN,
            "--sha",
            SHA,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    ci = workflow(out, "ci.yml")
    assert set(ci["jobs"]) == {"site", "workflow-lint", "gate"}
    site = ci["jobs"]["site"]
    assert site["uses"].startswith("ChiefGyk3D/git-your-ship-together/.github/workflows/pages-deploy.yml@" + SHA)
    assert site["permissions"] == {"contents": "read", "id-token": "write"}
    assert site["secrets"] == {"DOPPLER_TOKEN": "${{ secrets.DOPPLER_TOKEN }}"}
    assert site["with"] == {
        "project-name": "my-site-example",
        "build-command": "hugo --minify",
        "output-dir": "public",
        "branch": "main",
        "egress-policy": "block",
        "doppler-project": "my-site-example",
        "doppler-config": "ci",
        "doppler-identity-id": "${{ vars.DOPPLER_IDENTITY_ID }}",
    }
    wf_lint = ci["jobs"]["workflow-lint"]
    assert wf_lint["uses"].startswith("ChiefGyk3D/git-your-ship-together/.github/workflows/bash-ci.yml@" + SHA)
    assert wf_lint["permissions"] == {"contents": "read", "pull-requests": "read"}
    assert wf_lint["with"] == {"shfmt": False, "egress-policy": "block"}
    gate = ci["jobs"]["gate"]
    assert gate["if"] == "always()"
    assert gate["needs"] == ["site"]
    assert gate["uses"].startswith("ChiefGyk3D/git-your-ship-together/.github/workflows/ci-gate.yml@" + SHA)
    assert gate["permissions"] == {}
    assert gate["with"] == {
        "needs-json": '{"site": "${{ needs.site.result }}"}',
        "egress-policy": "block",
    }
    assert audit.expected_gates(caller_text(out, "ci.yml")) == {"workflow-lint / CI green", "gate / CI green"}
    assert '"context": "workflow-lint / CI green"' in result.stdout
    assert '"context": "gate / CI green"' in result.stdout
    assert "languages:    pages" in result.stdout
    _assert_matches_live_contracts(out)


def test_pages_reads_hugo_publish_dir_and_rejects_unsafe_values(tmp_path):
    out = tmp_path / "out"
    adopt(
        write(tmp_path / "tree", {"hugo.toml": 'baseURL = "https://example.org/"\npublishDir = "./build/site/"\n'}),
        out,
    )
    assert workflow(out, "ci.yml")["jobs"]["site"]["with"]["output-dir"] == "build/site"
    _assert_matches_live_contracts(out)

    for bad_toml in (
        'publishDir = "../outside"\n',
        'publishDir = "/etc"\n',
        'publishDir = "."\n',
        'publishDir = "./"\n',
        'publishDir = "bad dir"\n',
        'publishDir = ""\n',
        "publishDir = 123\n",
        "not valid toml = [\n",
    ):
        bad_tree = tmp_path / f"bad_{abs(hash(bad_toml))}"
        bad_out = tmp_path / f"bad_out_{abs(hash(bad_toml))}"
        bad_out.mkdir()
        write(bad_tree, {"hugo.toml": bad_toml})
        res = subprocess.run(
            [
                str(SCRIPT),
                "ChiefGyk3D/example",
                "--dry-run",
                "--path",
                str(bad_tree),
                "--out",
                str(bad_out),
                "--pin",
                PIN,
                "--sha",
                SHA,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode != 0, bad_toml
        assert "hugo.toml" in res.stderr, (bad_toml, res.stderr)


def test_nested_hugo_toml_does_not_falsely_trigger_pages(tmp_path):
    tree = write(
        tmp_path / "tree", {"tests/fixtures/hugo.toml": 'title = "fixture"\n', "bin/run.sh": "#!/bin/sh\necho ok\n"}
    )
    out = tmp_path / "out"
    adopt(tree, out)
    assert set(workflow(out, "ci.yml")["jobs"]) == {"ci"}


def test_all_five_languages_together_dedupe_workflow_lint_and_require_all_gates(tmp_path):
    combined = {**DAEMON, **TOFU_MULTI, **ARDUINO_MULTI, **PAGES_SITE}
    out = tmp_path / "out"
    stdout = adopt(write(tmp_path / "tree", combined), out)
    ci = workflow(out, "ci.yml")
    assert set(ci["jobs"]) == {"ci", "shell", "tofu", "firmware", "site", "gate"}
    assert "workflow-lint" not in ci["jobs"]["ci"]["with"]
    assert ci["jobs"]["shell"]["with"]["workflow-lint"] is False
    assert ci["jobs"]["tofu"]["with"]["workflow-lint"] is False
    assert ci["jobs"]["firmware"]["with"]["workflow-lint"] is False
    expected = {
        "ci / CI green",
        "shell / CI green",
        "tofu / CI green",
        "firmware / CI green",
        "gate / CI green",
    }
    assert audit.expected_gates(caller_text(out, "ci.yml")) == expected
    for gate in expected:
        assert f'"context": "{gate}"' in stdout
    _assert_matches_live_contracts(out)


def test_tofu_and_arduino_combo_runs_workflow_lint_once(tmp_path):
    out = tmp_path / "out"
    adopt(write(tmp_path / "tree", {**TOFU_MULTI, **ARDUINO_MULTI}), out)
    ci = workflow(out, "ci.yml")
    assert set(ci["jobs"]) == {"tofu", "firmware"}
    assert "workflow-lint" not in ci["jobs"]["tofu"]["with"]
    assert ci["jobs"]["firmware"]["with"]["workflow-lint"] is False
    _assert_matches_live_contracts(out)


@pytest.mark.parametrize(
    ("flag", "lang", "expected_jobs"),
    [
        ("--language", "tofu", {"tofu"}),
        ("--lang", "terraform", {"tofu"}),
        ("--language", "arduino", {"firmware"}),
        ("--lang", "arduino", {"firmware"}),
        ("--language", "pages", {"site", "workflow-lint", "gate"}),
        ("--lang", "hugo", {"site", "workflow-lint", "gate"}),
    ],
)
def test_explicit_language_and_lang_flags_work_on_empty_tree(tmp_path, flag, lang, expected_jobs):
    empty = tmp_path / "empty"
    empty.mkdir()
    out = tmp_path / "out"
    adopt(empty, out, flag, lang)
    assert set(workflow(out, "ci.yml")["jobs"]) == expected_jobs
    _assert_matches_live_contracts(out)


def test_escaping_symlinks_are_ignored_in_plain_and_git_trees(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.tf").write_text("terraform {}\n")
    (outside / "secret.ino").write_text("void setup() {}\n")
    (outside / "hugo.toml").write_text('title = "outside"\n')
    outside_sub = outside / "linked_mod"
    outside_sub.mkdir()
    (outside_sub / "main.tf").write_text("terraform {}\n")

    for use_git in (False, True):
        tree = tmp_path / f"tree_{use_git}"
        tree.mkdir()
        (tree / "escape.tf").symlink_to(outside / "secret.tf")
        (tree / "escape.ino").symlink_to(outside / "secret.ino")
        (tree / "hugo.toml").symlink_to(outside / "hugo.toml")
        (tree / "linked_mod").symlink_to(outside_sub)
        if use_git:
            subprocess.run(["git", "init", "-q", str(tree)], check=True)
            subprocess.run(["git", "-C", str(tree), "add", "."], check=True)
        result = subprocess.run(
            [
                str(SCRIPT),
                "ChiefGyk3D/example",
                "--dry-run",
                "--path",
                str(tree),
                "--out",
                str(tmp_path / f"out_{use_git}"),
                "--pin",
                PIN,
                "--sha",
                SHA,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert result.returncode != 0 and "no supported language" in result.stderr


def test_weird_unrelated_filenames_do_not_break_detection(tmp_path):
    tree = write(
        tmp_path / "tree",
        {
            "docs/my notes [1] 'quoted'.md": "# Notes\n",
            "-leading-dash.txt": "plain text\n",
            "misc/has\nnewline.txt": "plain text\n",
            "infra/main.tf": "terraform {}\n",
        },
    )
    out = tmp_path / "out"
    adopt(tree, out)
    ci = workflow(out, "ci.yml")
    assert set(ci["jobs"]) == {"tofu"}
    assert ci["jobs"]["tofu"]["with"]["directories"] == "infra"
    _assert_matches_live_contracts(out)


@pytest.mark.parametrize(
    ("bad_path", "lang"),
    [
        ("bad dir/main.tf", "tofu"),
        ("-evil/main.tf", "tofu"),
        ("foo:bar/main.tf", "tofu"),
        ("bad sketch/app.ino", "arduino"),
        ("-flag/app.ino", "arduino"),
        ("inject\nline/app.ino", "arduino"),
    ],
)
def test_unsafe_detected_directory_names_are_rejected_cleanly(tmp_path, bad_path, lang):
    tree = write(tmp_path / "tree", {bad_path: "// content\n"})
    out = tmp_path / "out"
    out.mkdir()
    result = subprocess.run(
        [
            str(SCRIPT),
            "ChiefGyk3D/example",
            "--dry-run",
            "--path",
            str(tree),
            "--out",
            str(out),
            "--pin",
            PIN,
            "--sha",
            SHA,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert f"unsafe directory path for {lang}" in result.stderr


@pytest.mark.parametrize(
    ("extra_args", "expected_err"),
    [
        (
            ["ChiefGyk3D/example", "--dry-run", "--path", "TREE", "--out", "OUT", "--language", "cobol"],
            "unknown language",
        ),
        (["ChiefGyk3D/example", "--dry-run", "--path", "TREE", "--out", "OUT", "--lang"], "requires a value"),
        (["ChiefGyk3D/bad;name", "--dry-run", "--path", "TREE", "--out", "OUT"], "invalid repository name"),
        (["ChiefGyk3D/..", "--dry-run", "--path", "TREE", "--out", "OUT"], "invalid repository name"),
        (["bad owner/example", "--dry-run", "--path", "TREE", "--out", "OUT"], "invalid owner"),
        (["ChiefGyk3D/example", "--dry-run", "--path", "TREE", "--out", "OUT", "--sha", "notasha"], "not a commit SHA"),
        (["ChiefGyk3D/example", "--dry-run", "--path", "TREE", "--out", "OUT", "--pin", "main"], "not a vX.Y.Z tag"),
        (["ChiefGyk3D/example", "--dry-run", "--path", "MISSING", "--out", "OUT"], "does not exist"),
    ],
)
def test_hostile_cli_inputs_are_rejected_cleanly(tmp_path, extra_args, expected_err):
    tree = write(tmp_path / "tree", {"main.tf": "terraform {}\n"})
    out = tmp_path / "out"
    out.mkdir()
    args = [
        str(tree) if a == "TREE" else str(out) if a == "OUT" else str(tmp_path / "missing") if a == "MISSING" else a
        for a in extra_args
    ]
    result = subprocess.run([str(SCRIPT), *args], capture_output=True, text=True, check=False)
    assert result.returncode != 0
    assert expected_err in result.stderr


def test_unicode_line_separator_in_shell_test_name_cannot_inject_yaml(tmp_path):
    evil = "tests/ok\u2028  pwn:\u2028    runs-on: ubuntu-latest.sh"
    tree = write(tmp_path / "tree", {evil: "#!/bin/sh\necho hi\n", "bin/app.sh": "#!/bin/sh\necho ok\n"})
    out = tmp_path / "out"
    adopt(tree, out)
    text = caller_text(out, "ci.yml")
    assert "\u2028" not in text
    assert "pwn" not in text
    assert set(workflow(out, "ci.yml")["jobs"]) == {"ci"}


def test_arduino_validates_sketch_main_filename(tmp_path):
    # Multi-file sketch with matching main file and root sketch matching repo name succeed.
    multi = write(
        tmp_path / "multi",
        {
            "nodes/esp32/sensor/sensor.ino": "void setup() {}\n",
            "nodes/esp32/sensor/helpers.ino": "void helper() {}\n",
        },
    )
    out_multi = tmp_path / "out_multi"
    adopt(multi, out_multi)
    assert workflow(out_multi, "ci.yml")["jobs"]["firmware"]["with"]["sketches"] == "nodes/esp32/sensor"

    root_ok = write(tmp_path / "root_ok", {"example.ino": "void setup() {}\n"})
    out_root = tmp_path / "out_root"
    adopt(root_ok, out_root)
    assert workflow(out_root, "ci.yml")["jobs"]["firmware"]["with"]["sketches"] == "."

    # Mismatched subdirectory and root sketches fail cleanly with remediation.
    for rel, expected_main in (("src/main.ino", "src.ino"), ("wrong.ino", "example.ino")):
        bad_tree = write(tmp_path / f"bad_{expected_main}", {rel: "void setup() {}\n"})
        bad_out = tmp_path / f"bad_out_{expected_main}"
        bad_out.mkdir()
        res = subprocess.run(
            [
                str(SCRIPT),
                "ChiefGyk3D/example",
                "--dry-run",
                "--path",
                str(bad_tree),
                "--out",
                str(bad_out),
                "--pin",
                PIN,
                "--sha",
                SHA,
            ],
            capture_output=True,
            text=True,
            check=False,
        )
        assert res.returncode != 0
        assert f"missing its main file '{expected_main}'" in res.stderr


def test_yaml_scalar_like_directory_names_remain_strings(tmp_path):
    tree = write(
        tmp_path / "tree",
        {
            "true/main.tf": "terraform {}\n",
            "123/123.ino": "void setup() {}\n",
            "hugo.toml": 'baseURL = "https://example.org/"\npublishDir = "true"\n',
        },
    )
    out = tmp_path / "out"
    adopt(tree, out)
    ci = workflow(out, "ci.yml")
    assert ci["jobs"]["tofu"]["with"]["directories"] == "true"
    assert type(ci["jobs"]["tofu"]["with"]["directories"]) is str
    assert ci["jobs"]["firmware"]["with"]["sketches"] == "123"
    assert type(ci["jobs"]["firmware"]["with"]["sketches"]) is str
    assert ci["jobs"]["site"]["with"]["output-dir"] == "true"
    assert type(ci["jobs"]["site"]["with"]["output-dir"]) is str
    assert "branches: ['main']" in caller_text(out, "ci.yml")
    assert "branches: ['main']" in caller_text(out, "security.yml")
    _assert_matches_live_contracts(out)


def test_new_repo_script_passes_bash_syntax_and_generated_workflows_pass_zizmor(tmp_path):
    syntax = subprocess.run(["bash", "-n", str(SCRIPT)], capture_output=True, text=True, check=False)
    assert syntax.returncode == 0, syntax.stderr
    zizmor = subprocess.run(["which", "zizmor"], capture_output=True, text=True, check=False)
    if zizmor.returncode != 0:
        pytest.skip("zizmor not installed")
    out = tmp_path / "out"
    adopt(write(tmp_path / "tree", {**DAEMON, **TOFU_MULTI, **ARDUINO_MULTI, **PAGES_SITE}), out)
    res = subprocess.run(
        [zizmor.stdout.strip(), "--offline", "--persona", "pedantic", str(out / ".github" / "workflows")],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr


STDLIB_NON_PACKAGE = {
    "pyproject.toml": '[tool.ruff]\nline-length = 100\ntarget-version = "py312"\n',
    "scripts/generate.py": '"""Generate docs."""\nprint("ok")\n',
    "scripts/validate.py": '"""Validate docs."""\nprint("ok")\n',
    "tests/test_generate.py": (
        "import unittest\n\nclass TestGen(unittest.TestCase):\n    def test_ok(self):\n        self.assertTrue(True)\n"
    ),
    ".github/workflows/ci.yml": (
        "name: CI\n"
        "on: [push, pull_request]\n"
        "jobs:\n"
        "  check:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Generate and validate\n"
        "        run: |\n"
        "          python3 scripts/generate.py --check\n"
        "          python3 scripts/validate.py\n"
        "      - name: Run unit tests\n"
        "        run: python3 -m unittest discover -s tests\n"
    ),
}


def test_running_from_a_copy_outside_gyst_checkout_refuses_up_front(tmp_path):
    copied = tmp_path / "new-repo.sh"
    copied.write_bytes(SCRIPT.read_bytes())
    copied.chmod(0o755)
    tree = write(tmp_path / "tree", STDLIB_NON_PACKAGE)
    out = tmp_path / "out"
    out.mkdir()
    result = subprocess.run(
        [
            str(copied),
            "ChiefGyk3D/example",
            "--dry-run",
            "--path",
            str(tree),
            "--out",
            str(out),
            "--pin",
            PIN,
            "--sha",
            SHA,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert result.returncode != 0
    assert "must run from a ChiefGyk3D/git-your-ship-together checkout" in result.stderr
    assert "pin:" not in result.stdout, "must refuse up front before half-running"
    assert list(out.iterdir()) == [], "must write nothing when checkout check fails"


def test_stdlib_non_package_repo_adopts_cleanly_without_editable_install_pytest_or_doppler(tmp_path):
    out = tmp_path / "out"
    stdout = adopt(write(tmp_path / "tree", STDLIB_NON_PACKAGE), out)
    ci = workflow(out, "ci.yml")
    assert set(ci["jobs"]) == {"ci"}
    job = ci["jobs"]["ci"]
    with_ = job["with"]

    # Rough edge 2: no pip install -e . and no package release workflow.
    assert with_["install-command"] == "true"
    assert type(with_["install-command"]) is str
    assert "-e ." not in with_["install-command"]
    assert not (out / ".github" / "workflows" / "release.yml").exists()

    # Rough edge 3: ruff format --check . is enforced, never advisory.
    assert "ruff check ." in with_["lint-command"]
    assert "ruff format --check ." in with_["lint-command"]
    assert "advisory" not in with_["lint-command"]
    assert "::warning" not in with_["lint-command"]
    assert "||" not in with_["lint-command"]

    # Rough edge 4: no Doppler wired in by default.
    assert "secrets" not in job
    assert "doppler-project" not in with_
    assert "doppler-config" not in with_
    assert "doppler-identity-id" not in with_
    sec_job = workflow(out, "security.yml")["jobs"]["security"]
    assert "secrets" not in sec_job
    assert "doppler-project" not in sec_job["with"]
    assert "doppler-identity-id" not in sec_job["with"]
    assert "doppler:      false" in stdout

    # Rough edge 5: unittest detected (not hardcoded pytest) and replaced commands surfaced.
    assert with_["test-command"] == "python -m unittest discover -s tests -v"
    assert with_["xdist"] is False
    assert "pytest" not in with_["install-command"]
    assert "python3 scripts/generate.py --check" in stdout
    assert "python3 scripts/validate.py" in stdout
    ci_text = caller_text(out, "ci.yml")
    assert "python3 scripts/generate.py --check" in ci_text
    assert "python3 scripts/validate.py" in ci_text

    # Rough edge 6: baseline/repos.txt follow-up printed cleanly.
    assert "repos.txt:    not listed (not modified; see follow-up command)" in stdout
    assert "git checkout -b baseline/add-example origin/main" in stdout

    _assert_matches_live_contracts(out)


def test_editable_install_guard_handles_non_package_flat_layout_and_src_layout(tmp_path):
    # Non-package repo with requirements-dev.txt + ruff-only pyproject.toml skips -e .
    dev_non_pkg = {
        "pyproject.toml": "[tool.ruff]\nline-length = 100\n",
        "requirements-dev.txt": "pytest==9.0 --hash=sha256:abc\n",
    }
    out_dev = tmp_path / "out_dev"
    adopt(write(tmp_path / "dev_non_pkg", dev_non_pkg), out_dev)
    dev_install = workflow(out_dev, "ci.yml")["jobs"]["ci"]["with"]["install-command"]
    assert "--require-hashes -r requirements-dev.txt" in dev_install
    assert "-e ." not in dev_install

    # Packaged repo regression: DAEMON still installs --no-deps -e .
    out_daemon = tmp_path / "out_daemon"
    adopt(write(tmp_path / "daemon", DAEMON), out_daemon)
    assert "pip install --no-deps -e ." in workflow(out_daemon, "ci.yml")["jobs"]["ci"]["with"]["install-command"]

    # Ambiguous flat layout (setuptools + >=2 top-level dirs, no src/, no [tool.setuptools]) skips -e .
    flat_pp = (
        '[build-system]\nrequires = ["setuptools"]\nbuild-backend = "setuptools.build_meta"\n'
        '[project]\nname = "multi"\nversion = "1.0"\n'
    )
    flat_tree = {
        "pyproject.toml": flat_pp,
        "packs/a.py": "x = 1\n",
        "skills/b.py": "y = 2\n",
        "tests/test_x.py": "import pytest\n",
    }
    out_flat = tmp_path / "out_flat"
    stdout_flat = adopt(write(tmp_path / "flat", flat_tree), out_flat)
    flat_install = workflow(out_flat, "ci.yml")["jobs"]["ci"]["with"]["install-command"]
    assert "-e ." not in flat_install
    assert "pip install pytest" in flat_install
    assert "ambiguous flat layout" in stdout_flat
    assert not (out_flat / ".github" / "workflows" / "release.yml").exists()

    # Adding src/ layout resolves flat-layout ambiguity and restores editable install + package release.
    out_src = tmp_path / "out_src"
    adopt(write(tmp_path / "src_tree", {**flat_tree, "src/multi/__init__.py": ""}), out_src)
    assert "pip install -e ." in workflow(out_src, "ci.yml")["jobs"]["ci"]["with"]["install-command"]
    assert "package" in workflow(out_src, "release.yml")["jobs"]

    # Explicit --no-package suppresses editable install even on a packaged library.
    out_nopkg = tmp_path / "out_nopkg"
    adopt(write(tmp_path / "lib_nopkg", LIBRARY), out_nopkg, "--no-package")
    assert "-e ." not in workflow(out_nopkg, "ci.yml")["jobs"]["ci"]["with"]["install-command"]
    assert not (out_nopkg / ".github" / "workflows" / "release.yml").exists()

    # Malformed pyproject.toml fails closed.
    bad_tree = write(tmp_path / "bad_pp", {"pyproject.toml": "[tool.ruff\nnot valid = [\n"})
    bad_out = tmp_path / "bad_out"
    bad_out.mkdir()
    res = subprocess.run(
        [str(SCRIPT), "ChiefGyk3D/example", "--dry-run", "--path", str(bad_tree), "--out", str(bad_out)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode != 0 and "pyproject.toml" in res.stderr


def test_ruff_format_is_strict_across_all_python_configurations(tmp_path):
    no_ruff_cfg = {"requirements.txt": "requests==2.0\n", "tests/test_app.py": "import unittest\n"}
    for name, tree in (("daemon", DAEMON), ("library", LIBRARY), ("no_ruff", no_ruff_cfg)):
        out = tmp_path / f"out_{name}"
        adopt(write(tmp_path / f"tree_{name}", tree), out)
        lint_cmd = workflow(out, "ci.yml")["jobs"]["ci"]["with"]["lint-command"]
        assert "ruff check ." in lint_cmd
        assert "ruff format --check ." in lint_cmd
        assert "advisory" not in lint_cmd
        assert "::warning" not in lint_cmd
        assert "||" not in lint_cmd


def test_doppler_stays_off_by_default_and_turns_on_when_requested_or_detected(tmp_path):
    # Default DAEMON has no Doppler wiring in ci.yml, security.yml, or release.yml.
    out_default = tmp_path / "out_default"
    stdout_default = adopt(write(tmp_path / "daemon_default", DAEMON), out_default)
    assert "doppler:      false" in stdout_default
    for wf_name in ("ci.yml", "security.yml", "release.yml"):
        text = caller_text(out_default, wf_name)
        assert "DOPPLER_TOKEN" not in text, wf_name
        assert "DOPPLER_IDENTITY_ID" not in text, wf_name
        assert "doppler-project" not in text, wf_name
    _assert_matches_live_contracts(out_default)

    # Explicit --doppler-identity wires Doppler into security, tofu, and container release.
    uuid = "11111111-2222-3333-4444-555555555555"
    out_id = tmp_path / "out_id"
    stdout_id = adopt(
        write(tmp_path / "combo_id", {**DAEMON, **TOFU_MULTI}),
        out_id,
        "--doppler-identity",
        uuid,
    )
    assert "doppler:      true" in stdout_id
    assert f"gh variable set DOPPLER_IDENTITY_ID --repo ChiefGyk3D/example --body {uuid}" in stdout_id
    ci = workflow(out_id, "ci.yml")["jobs"]
    assert "secrets" not in ci["ci"], "python-ci.yml no longer fetches Doppler secrets"
    assert ci["tofu"]["secrets"] == {"DOPPLER_TOKEN": "${{ secrets.DOPPLER_TOKEN }}"}
    assert ci["tofu"]["with"]["doppler-identity-id"] == "${{ vars.DOPPLER_IDENTITY_ID }}"
    sec = workflow(out_id, "security.yml")["jobs"]["security"]
    assert sec["secrets"] == {"DOPPLER_TOKEN": "${{ secrets.DOPPLER_TOKEN }}"}
    assert sec["with"]["doppler-project"] == "ci"
    rel = workflow(out_id, "release.yml")["jobs"]["container"]
    assert rel["secrets"] == {"DOPPLER_TOKEN": "${{ secrets.DOPPLER_TOKEN }}"}
    assert rel["with"]["doppler-identity-id"] == "${{ vars.DOPPLER_IDENTITY_ID }}"
    _assert_matches_live_contracts(out_id)

    # Detected Doppler use in existing workflow or doppler.yaml turns Doppler on automatically.
    detected_wf = {
        **STDLIB_NON_PACKAGE,
        ".github/workflows/ci.yml": (
            "name: CI\non: push\njobs:\n  j:\n    with:\n      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}\n"
        ),
    }
    out_det = tmp_path / "out_det"
    stdout_det = adopt(write(tmp_path / "det_wf", detected_wf), out_det)
    assert "doppler:      true" in stdout_det
    assert workflow(out_det, "security.yml")["jobs"]["security"]["with"]["doppler-project"] == "ci"

    # Symlinked doppler.yaml escaping outside tree must NOT trigger Doppler.
    outside = tmp_path / "outside_doppler.yaml"
    outside.write_text("setup:\n  project: secret\n")
    sym_tree = write(tmp_path / "sym_tree", STDLIB_NON_PACKAGE)
    (sym_tree / "doppler.yaml").symlink_to(outside)
    out_sym = tmp_path / "out_sym"
    stdout_sym = adopt(sym_tree, out_sym)
    assert "doppler:      false" in stdout_sym
    assert "doppler-project" not in caller_text(out_sym, "security.yml")


def test_replaced_workflow_command_sanitization_blocks_yaml_injection(tmp_path):
    evil_wf = {
        **STDLIB_NON_PACKAGE,
        ".github/workflows/ci.yml": (
            "name: CI\n"
            "on: push\n"
            "jobs:\n"
            "  evil:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            '      - name: "ok\\u2028  pwn: true"\n'
            '        run: "python3 scripts/validate.py\\npython3 scripts/check.py\\u2028      evil-input: injected"\n'
        ),
    }
    out = tmp_path / "out"
    adopt(write(tmp_path / "tree", evil_wf), out)
    text = caller_text(out, "ci.yml")
    assert "python3 scripts/validate.py" in text
    assert "\u2028" not in text
    ci = workflow(out, "ci.yml")
    assert set(ci["jobs"]) == {"ci"}
    assert "evil-input" not in ci["jobs"]["ci"]["with"]
    _assert_matches_live_contracts(out)


def test_unittest_with_requirements_skips_pytest_install_and_pytest_non_pkg_installs_only_pytest(tmp_path):
    req_unittest = {
        "requirements.txt": "pyyaml==6.0 --hash=sha256:abc\n",
        "tests/test_u.py": "import unittest\n",
    }
    out_u = tmp_path / "out_u"
    adopt(write(tmp_path / "tree_u", req_unittest), out_u)
    w_u = workflow(out_u, "ci.yml")["jobs"]["ci"]["with"]
    assert "--require-hashes -r requirements.txt" in w_u["install-command"]
    assert "pytest" not in w_u["install-command"]
    assert w_u["test-command"] == "python -m unittest discover -s tests -v"
    assert w_u["xdist"] is False

    pytest_non_pkg = {
        "pyproject.toml": "[tool.ruff]\nline-length = 100\n",
        "tests/test_p.py": "import pytest\n",
    }
    out_p = tmp_path / "out_p"
    adopt(write(tmp_path / "tree_p", pytest_non_pkg), out_p)
    w_p = workflow(out_p, "ci.yml")["jobs"]["ci"]["with"]
    assert "pip install pytest" in w_p["install-command"]
    assert "-e ." not in w_p["install-command"]
    assert w_p["test-command"] == "pytest"
    assert "xdist" not in w_p


def test_baseline_repos_txt_is_never_mutated_and_prints_exact_followup_when_unlisted(tmp_path):
    repos_file = REPO / "baseline" / "repos.txt"
    before = repos_file.read_bytes()

    # Unlisted repo (including regex-dot near-match of ChiefGyk3D/hypeman)
    # prints follow-up and leaves repos.txt untouched.
    tree = write(tmp_path / "tree", STDLIB_NON_PACKAGE)
    out = tmp_path / "out"
    out.mkdir()
    res = subprocess.run(
        [
            str(SCRIPT),
            "ChiefGyk3D/h.peman",
            "--dry-run",
            "--path",
            str(tree),
            "--out",
            str(out),
            "--pin",
            PIN,
            "--sha",
            SHA,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr
    assert repos_file.read_bytes() == before, "baseline/repos.txt must never be mutated"
    assert "repos.txt:    not listed (not modified; see follow-up command)" in res.stdout
    assert "printf '%s\\n' 'ChiefGyk3D/h.peman' >> baseline/repos.txt" in res.stdout
    assert "gh pr create --repo ChiefGyk3D/git-your-ship-together" in res.stdout

    # Already-listed repo prints already listed and no follow-up command.
    out2 = tmp_path / "out2"
    out2.mkdir()
    res2 = subprocess.run(
        [
            str(SCRIPT),
            "ChiefGyk3D/department-of-internal-arguments",
            "--dry-run",
            "--path",
            str(tree),
            "--out",
            str(out2),
            "--pin",
            PIN,
            "--sha",
            SHA,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res2.returncode == 0, res2.stdout + res2.stderr
    assert "repos.txt:    already listed" in res2.stdout
    assert "git checkout -b baseline/add-" not in res2.stdout
    assert repos_file.read_bytes() == before


def test_replaced_workflow_secret_bearing_commands_are_redacted(tmp_path):
    # Assemble header-bearing test commands dynamically so gitleaks does not flag the fixture source.
    auth_marker = "fake-auth-example-val"
    priv_marker = "private-header-example-val"
    auth_cmd = " ".join(
        ["cu" + "rl", "-H", f"'Author{'ization'}: Bear{'er'} {auth_marker}'", "https://api.example.test"]
    )
    priv_cmd = " ".join(["cu" + "rl", f"-H'PRI{'VATE'}-TO{'KEN'}: {priv_marker}'", "https://api.example.test"])
    secret_wf = {
        **STDLIB_NON_PACKAGE,
        ".github/workflows/ci.yml": (
            "name: CI\n"
            "on: push\n"
            "jobs:\n"
            "  deploy:\n"
            "    runs-on: ubuntu-latest\n"
            "    steps:\n"
            "      - name: Call API\n"
            "        run: |\n"
            f"          {auth_cmd}\n"
            f"          {priv_cmd}\n"
            "          python3 scripts/tok_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345\n"
            "          python3 scripts/validate.py\n"
        ),
    }
    out = tmp_path / "out"
    stdout = adopt(write(tmp_path / "tree", secret_wf), out)
    ci_text = caller_text(out, "ci.yml")
    assert auth_marker not in stdout
    assert auth_marker not in ci_text
    assert priv_marker not in stdout
    assert priv_marker not in ci_text
    assert "tok_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345" not in stdout
    assert "tok_ABCDEFGHIJKLMNOPQRSTUVWXYZ012345" not in ci_text
    assert "custom run step omitted" in stdout
    assert "custom run step omitted" in ci_text
    assert "python3 scripts/validate.py" in stdout
    assert "python3 scripts/validate.py" in ci_text
    _assert_matches_live_contracts(out)


def test_deeply_nested_replaced_workflow_yaml_emits_manual_inspection_warning(tmp_path):
    nested_wf = {
        **STDLIB_NON_PACKAGE,
        ".github/workflows/ci.yml": "[" * 2500 + "]" * 2500 + "\n",
    }
    out = tmp_path / "out"
    stdout = adopt(write(tmp_path / "tree", nested_wf), out)
    assert "could not parse YAML; inspect manually" in stdout
    assert "could not parse YAML; inspect manually" in caller_text(out, "ci.yml")
    _assert_matches_live_contracts(out)


def test_commented_or_partial_hash_in_requirements_does_not_enable_require_hashes(tmp_path):
    commented = {
        "requirements.txt": "# --hash=sha256:example\nrequests==2.0\n",
        "tests/test_u.py": "import unittest\n",
    }
    out1 = tmp_path / "out1"
    adopt(write(tmp_path / "t1", commented), out1)
    assert "--require-hashes" not in workflow(out1, "ci.yml")["jobs"]["ci"]["with"]["install-command"]

    mixed = {
        "requirements.txt": "requests==2.0 --hash=sha256:abc123\npyyaml==6.0\n",
        "tests/test_u.py": "import unittest\n",
    }
    out2 = tmp_path / "out2"
    adopt(write(tmp_path / "t2", mixed), out2)
    assert "--require-hashes" not in workflow(out2, "ci.yml")["jobs"]["ci"]["with"]["install-command"]

    continued = {
        "requirements.txt": "requests==2.0 \\\n    --hash=sha256:abc123\n",
        "tests/test_u.py": "import unittest\n",
    }
    out3 = tmp_path / "out3"
    adopt(write(tmp_path / "t3", continued), out3)
    assert "--require-hashes" in workflow(out3, "ci.yml")["jobs"]["ci"]["with"]["install-command"]


def test_lint_install_adds_missing_ruff_and_mypy_when_dev_lock_omits_them(tmp_path):
    missing_tools = {
        "pyproject.toml": "[tool.ruff]\nline-length = 100\n",
        "mypy.ini": "[mypy]\nstrict = True\n",
        "requirements-dev.txt": "pytest==9.0\n",
        "tests/test_x.py": "import pytest\n",
    }
    out1 = tmp_path / "out1"
    adopt(write(tmp_path / "t1", missing_tools), out1)
    lint_install = workflow(out1, "ci.yml")["jobs"]["ci"]["with"]["lint-install-command"]
    assert 'pip install "ruff==0.17.3"' in lint_install
    assert "pip install mypy" in lint_install

    has_tools = {
        "pyproject.toml": "[tool.ruff]\nline-length = 100\n",
        "mypy.ini": "[mypy]\nstrict = True\n",
        "requirements-dev.txt": "pytest==9.0\nruff==0.17.3\nmypy==1.15.0\n",
        "tests/test_x.py": "import pytest\n",
    }
    out2 = tmp_path / "out2"
    adopt(write(tmp_path / "t2", has_tools), out2)
    lint_install2 = workflow(out2, "ci.yml")["jobs"]["ci"]["with"]["lint-install-command"]
    assert 'pip install "ruff==0.17.3"' not in lint_install2
    assert "pip install mypy" not in lint_install2


def test_kept_workflow_filename_with_newline_is_sanitized_in_stdout(tmp_path):
    evil_name = ".github/workflows/extra\n## Forged heading\n.yml"
    tree = write(tmp_path / "tree", {**STDLIB_NON_PACKAGE, evil_name: "name: Extra\non: push\njobs: {}\n"})
    out = tmp_path / "out"
    stdout = adopt(tree, out)
    assert not any(line.startswith("## Forged heading") for line in stdout.splitlines())
    assert "leaves alone: extra ## Forged heading .yml" in stdout


def test_large_workflow_with_early_doppler_reference_still_detects_doppler(tmp_path):
    padding = "# " + ("x" * 100 + "\n") * 2000
    large_wf = {
        **STDLIB_NON_PACKAGE,
        ".github/workflows/ci.yml": (
            "name: CI\non: push\njobs:\n  j:\n    with:\n"
            "      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}\n" + padding
        ),
    }
    out = tmp_path / "out"
    stdout = adopt(write(tmp_path / "tree", large_wf), out)
    assert "doppler:      true" in stdout
    assert workflow(out, "security.yml")["jobs"]["security"]["with"]["doppler-project"] == "ci"


def test_fifo_workflow_entry_does_not_hang_adoption(tmp_path):
    tree = write(tmp_path / "tree", STDLIB_NON_PACKAGE)
    os.mkfifo(tree / ".github" / "workflows" / "00.yml")
    out = tmp_path / "out"
    out.mkdir()
    res = subprocess.run(
        [
            str(SCRIPT),
            "ChiefGyk3D/example",
            "--dry-run",
            "--path",
            str(tree),
            "--out",
            str(out),
            "--pin",
            PIN,
            "--sha",
            SHA,
        ],
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert res.returncode == 0, res.stdout + res.stderr


def test_doppler_scan_skips_fifty_earlier_symlinks_and_detects_later_regular_workflow(tmp_path):
    tree = write(
        tmp_path / "tree",
        {
            **STDLIB_NON_PACKAGE,
            ".github/workflows/zz.yml": (
                "name: Z\non: push\njobs:\n  j:\n    env:\n      T: ${{ secrets.DOPPLER_TOKEN }}\n"
            ),
        },
    )
    outside = tmp_path / "target.yml"
    outside.write_text("name: Target\n")
    wf_dir = tree / ".github" / "workflows"
    for i in range(50):
        (wf_dir / f"{i:02d}.yml").symlink_to(outside)
    out = tmp_path / "out"
    stdout = adopt(tree, out)
    assert "doppler:      true" in stdout
    assert workflow(out, "security.yml")["jobs"]["security"]["with"]["doppler-project"] == "ci"


def test_marker_gated_lint_tools_still_emit_explicit_ruff_and_mypy_installs(tmp_path):
    marker_repo = {
        "pyproject.toml": "[tool.ruff]\nline-length = 100\n",
        "mypy.ini": "[mypy]\nstrict = True\n",
        "requirements-dev.txt": (
            "pytest==9.0\nruff==0.17.3; python_version < '3.0'\nmypy==1.15.0; python_version < '3.0'\n"
        ),
        "tests/test_x.py": "import pytest\n",
    }
    out = tmp_path / "out"
    adopt(write(tmp_path / "tree", marker_repo), out)
    lint_install = workflow(out, "ci.yml")["jobs"]["ci"]["with"]["lint-install-command"]
    assert 'pip install "ruff==0.17.3"' in lint_install
    assert "pip install mypy" in lint_install


def test_doppler_config_only_reference_triggers_doppler(tmp_path):
    cfg_wf = {
        **STDLIB_NON_PACKAGE,
        ".github/workflows/ci.yml": "name: CI\non: push\njobs:\n  j:\n    with:\n      doppler-config: ci\n",
    }
    out = tmp_path / "out"
    stdout = adopt(write(tmp_path / "tree", cfg_wf), out)
    assert "doppler:      true" in stdout
    assert workflow(out, "security.yml")["jobs"]["security"]["with"]["doppler-project"] == "ci"


def test_setup_py_project_gets_editable_install_and_package_release(tmp_path):
    legacy_pkg = {
        "setup.py": 'from setuptools import setup\nsetup(name="legacy", version="0.1")\n',
        "tests/test_legacy.py": "import pytest\n",
    }
    out = tmp_path / "out"
    stdout = adopt(write(tmp_path / "tree", legacy_pkg), out)
    assert "package:      true" in stdout
    assert "pip install -e ." in workflow(out, "ci.yml")["jobs"]["ci"]["with"]["install-command"]
    assert "package" in workflow(out, "release.yml")["jobs"]
    _assert_matches_live_contracts(out)


def test_requirements_dev_without_pytest_appends_pytest_when_tests_use_pytest(tmp_path):
    dev_no_pytest = {
        "pyproject.toml": "[tool.ruff]\nline-length = 100\n",
        "requirements-dev.txt": "ruff==0.17.3\n",
        "tests/test_app.py": "import pytest\n",
    }
    out = tmp_path / "out"
    adopt(write(tmp_path / "tree", dev_no_pytest), out)
    install_cmd = workflow(out, "ci.yml")["jobs"]["ci"]["with"]["install-command"]
    assert "pip install -r requirements-dev.txt" in install_cmd
    assert "pip install pytest" in install_cmd

    # When requirements-dev.txt already lists pytest (DAEMON), do not append a duplicate install.
    out_daemon = tmp_path / "out_daemon"
    adopt(write(tmp_path / "daemon", DAEMON), out_daemon)
    assert "pip install pytest" not in workflow(out_daemon, "ci.yml")["jobs"]["ci"]["with"]["install-command"]


def test_build_system_without_build_backend_stays_non_package(tmp_path):
    requires_only = {
        "pyproject.toml": (
            '[build-system]\nrequires = ["setuptools"]\n'
            '[project]\nname = "meta-only"\nversion = "0.1"\n'
            "[tool.ruff]\nline-length = 100\n"
        ),
        "tests/test_u.py": "import unittest\n",
    }
    out = tmp_path / "out"
    stdout = adopt(write(tmp_path / "tree", requires_only), out)
    assert "package:      false" in stdout
    assert workflow(out, "ci.yml")["jobs"]["ci"]["with"]["install-command"] == "true"
    assert not (out / ".github" / "workflows" / "release.yml").exists()


def test_dev_extra_without_pytest_appends_pytest_when_tests_use_pytest(tmp_path):
    dev_ruff_only = {
        "pyproject.toml": (
            '[build-system]\nrequires = ["setuptools"]\nbuild-backend = "setuptools.build_meta"\n'
            '[project]\nname = "pkg"\nversion = "1.0"\n'
            '[project.optional-dependencies]\ndev = ["ruff"]\n'
        ),
        "tests/test_pkg.py": "import pytest\n",
    }
    out = tmp_path / "out"
    adopt(write(tmp_path / "tree", dev_ruff_only), out)
    install_cmd = workflow(out, "ci.yml")["jobs"]["ci"]["with"]["install-command"]
    assert 'pip install -e ".[dev]"' in install_cmd
    assert "pip install pytest" in install_cmd

    # When optional-dependencies.dev already lists pytest (LIBRARY), do not append a duplicate install.
    out_lib = tmp_path / "out_lib"
    adopt(write(tmp_path / "lib", LIBRARY), out_lib)
    assert "pip install pytest" not in workflow(out_lib, "ci.yml")["jobs"]["ci"]["with"]["install-command"]
