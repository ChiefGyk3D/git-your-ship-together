"""The Semgrep job and the licence rule in security.yml.

The general invariants (harden-runner first, pinned actions, timeouts, no
`inputs.*` in run blocks, documented inputs) live in test_workflows.py and
already cover these jobs; this file pins what is specific to them.
"""

from __future__ import annotations

import io
import json
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from urllib.request import Request, urlopen

import pytest
import test_gitleaks_scope
import yaml
from test_workflows import README, REPO, WORKFLOWS, jobs, load, steps_of, triggers, without_runner_check

DOC = load(WORKFLOWS / "security.yml")
INPUTS = triggers(DOC)["workflow_call"]["inputs"]
SEMGREP = jobs(DOC)["semgrep"]
SCAN = next(s for s in steps_of(SEMGREP) if s.get("name") == "Scan (Semgrep)")
SEMGREP_SUMMARY = WORKFLOWS.parent.parent / "scripts" / "semgrep_findings.py"
DEFAULT_PACKS = sorted(set(re.findall(r"\bp/[\w-]+", SCAN["run"] + INPUTS["semgrep-config"]["default"])))


def test_semgrep_job_exists_and_is_named():
    assert SEMGREP["name"] == "Semgrep"
    assert SEMGREP["needs"] == "classify"
    assert SEMGREP["if"] == (
        "${{ !cancelled() && inputs.semgrep "
        "&& !(inputs.skip-docs-only && github.event_name == 'pull_request' "
        "&& needs.classify.result == 'success' && needs.classify.outputs.docs-only == 'true') }}"
    )


def test_semgrep_inputs_and_defaults():
    assert INPUTS["semgrep"]["type"] == "boolean" and INPUTS["semgrep"]["default"] is True
    assert INPUTS["semgrep-config"]["default"] == ""
    assert INPUTS["semgrep-continue-on-error"]["default"] is False
    assert INPUTS["semgrep-egress-policy"]["default"] == "block"
    assert INPUTS["semgrep-allowed-endpoints"]["default"].split(" ")[-1] == "semgrep.dev:443"
    assert INPUTS["semgrep-version"]["default"] == "", "deprecated: empty means the locked version"
    assert "eprecated" in INPUTS["semgrep-version"]["description"]


def test_semgrep_holds_no_id_token_and_no_doppler():
    assert SEMGREP["permissions"] == {"contents": "read", "security-events": "write"}
    text = str(SEMGREP)
    assert "doppler" not in text.lower() and "secrets." not in text


def test_semgrep_uses_its_own_egress_policy():
    first = steps_of(SEMGREP)[0]
    assert first["uses"].startswith("step-security/harden-runner@")
    assert without_runner_check(first["with"]["egress-policy"]) == (
        "${{ (inputs.egress-policy-secretless == 'audit' || inputs.semgrep-egress-policy == 'audit') "
        "&& 'audit' || 'block' }}"
    )
    assert "inputs.semgrep-allowed-endpoints" in first["with"]["allowed-endpoints"]
    assert "inputs.extra-allowed-endpoints" in first["with"]["allowed-endpoints"]
    others = [n for n, j in jobs(DOC).items() if n != "semgrep"]
    for name in others:
        policy = without_runner_check(steps_of(jobs(DOC)[name])[0]["with"]["egress-policy"])
        assert policy in (
            "${{ inputs.egress-policy == 'audit' && 'audit' || 'block' }}",
            "${{ inputs.egress-policy-secretless == 'audit' && 'audit' || 'block' }}",
        ), f"{name} must keep a shared egress input"


def test_semgrep_scan_command():
    scan = next(s for s in steps_of(SEMGREP) if s.get("name") == "Scan (Semgrep)")
    assert scan.get("shell") == "bash"
    run = scan["run"]
    assert "--metrics=off" in run and "--sarif --output semgrep.sarif" in run
    assert '--config "$config"' in run
    assert 'if [ "$CONTINUE" != "true" ]; then args+=(--error); fi' in run
    assert scan["env"]["CONFIGS"] == "${{ inputs.semgrep-config }}"
    assert DEFAULT_PACKS == [
        "p/dockerfile",
        "p/github-actions",
        "p/python",
        "p/secrets",
        "p/terraform",
    ]
    install = next(s for s in steps_of(SEMGREP) if s.get("name") == "Install Semgrep")
    assert "--require-hashes" in install["run"] and "inputs." not in install["run"]
    assert install["env"]["REQUESTED_VERSION"] == "${{ inputs.semgrep-version }}", (
        "the input is only compared with the lock"
    )


def _run_semgrep_scan_stub(
    cwd: Path,
    *,
    configs: str = "",
    continue_on_error: bool = False,
    capture: Path,
) -> subprocess.CompletedProcess[str]:
    scan = next(s for s in steps_of(SEMGREP) if s.get("name") == "Scan (Semgrep)")
    return subprocess.run(
        ["bash", "-c", 'semgrep() { printf "%s\\n" "$@" > "$SCAN_ARGS"; }\n' + scan["run"]],
        cwd=cwd,
        env={
            **os.environ,
            "CONFIGS": configs if configs != "" else INPUTS["semgrep-config"]["default"],
            "CONTINUE": str(continue_on_error).lower(),
            "SCAN_ARGS": str(capture),
        },
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _expected_semgrep_args(expected_configs: list[str], *, continue_on_error: bool) -> list[str]:
    return [
        "scan",
        "--metrics=off",
        "--sarif",
        "--output",
        "semgrep.sarif",
        *(arg for config in expected_configs for arg in ("--config", config)),
        *([] if continue_on_error else ["--error"]),
        ".",
    ]


@pytest.mark.parametrize("python_file", [None, "app.py", "src/app.py"])
@pytest.mark.parametrize("configs", ["", "p/secrets custom.yml"])
@pytest.mark.parametrize("continue_on_error", [False, True])
def test_semgrep_defaults_follow_repository_content(tmp_path, python_file, configs, continue_on_error):
    subprocess.run(["git", "init", "--quiet", str(tmp_path)], check=True)
    (tmp_path / "greet.sh").write_text("#!/bin/sh\nprintf 'hello\\n'\n")
    if python_file:
        path = tmp_path / python_file
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("print('hello')\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)
    # Untracked files must not change pack auto-selection.
    (tmp_path / "untracked.py").write_text("print('dependency')\n")
    (tmp_path / "Dockerfile").write_text("FROM scratch\n")
    (tmp_path / "untracked.tf").write_text('terraform { required_version = ">= 1.6" }\n')
    capture = tmp_path / "scan-args"
    done = _run_semgrep_scan_stub(tmp_path, configs=configs, continue_on_error=continue_on_error, capture=capture)
    assert done.returncode == 0, done.stdout + done.stderr
    expected_configs = (
        configs.split() if configs else ((["p/python"] if python_file else []) + ["p/github-actions", "p/secrets"])
    )
    assert capture.read_text().splitlines() == _expected_semgrep_args(
        expected_configs, continue_on_error=continue_on_error
    )


@pytest.mark.parametrize(
    ("tracked_files", "expected_packs"),
    [
        # Shell-only with lookalike names and directories named like targets must not trigger extra packs.
        (
            [
                "greet.sh",
                "sub/notDockerfile",
                "sub/MyDockerfile.txt",
                "docs-Dockerfile",
                "infra/main.tfvars",
                "Dockerfile/readme.txt",
                "sub/Dockerfile.d/readme.txt",
                "sub/foo.dockerfile/readme.txt",
                "sub/dir.tf/readme.txt",
            ],
            ["p/github-actions", "p/secrets"],
        ),
        (["app.py"], ["p/python", "p/github-actions", "p/secrets"]),
        (["Dockerfile"], ["p/dockerfile", "p/github-actions", "p/secrets"]),
        (["docker/Dockerfile"], ["p/dockerfile", "p/github-actions", "p/secrets"]),
        (["Dockerfile.prod"], ["p/dockerfile", "p/github-actions", "p/secrets"]),
        (["containers/Dockerfile.dev"], ["p/dockerfile", "p/github-actions", "p/secrets"]),
        (["app.dockerfile"], ["p/dockerfile", "p/github-actions", "p/secrets"]),
        (["sub/deep/svc.dockerfile"], ["p/dockerfile", "p/github-actions", "p/secrets"]),
        (["main.tf"], ["p/terraform", "p/github-actions", "p/secrets"]),
        (["infra/vpc.tf"], ["p/terraform", "p/github-actions", "p/secrets"]),
        (
            [
                "src/app.py",
                "scripts/tool.py",
                "Dockerfile",
                "Dockerfile.prod",
                "services/api.dockerfile",
                "main.tf",
                "infra/vpc.tf",
            ],
            ["p/python", "p/dockerfile", "p/terraform", "p/github-actions", "p/secrets"],
        ),
    ],
)
def test_semgrep_content_pack_selection_covers_dockerfile_terraform_and_combined(
    tmp_path, tracked_files, expected_packs
):
    subprocess.run(["git", "init", "--quiet", str(tmp_path)], check=True)
    for rel in tracked_files:
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("# fixture\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)
    # Untracked Dockerfile / Terraform / Python files must never affect selection.
    (tmp_path / "untracked.py").write_text("x = 1\n")
    (tmp_path / "untracked.dockerfile").write_text("FROM scratch\n")
    (tmp_path / "untracked.tf").write_text("locals {}\n")

    capture = tmp_path / "scan-args"
    done = _run_semgrep_scan_stub(tmp_path, capture=capture)
    assert done.returncode == 0, done.stdout + done.stderr
    args = capture.read_text().splitlines()
    assert args == _expected_semgrep_args(expected_packs, continue_on_error=False)
    selected = [args[i + 1] for i, token in enumerate(args) if token == "--config"]
    assert len(selected) == len(set(selected)), f"duplicate packs selected: {selected}"


def test_semgrep_content_selection_matches_this_repository_fixture(tmp_path):
    """GYST itself carries tracked Python, Dockerfiles (fixture/) and OpenTofu (fixture/tofu/)."""
    capture = tmp_path / "scan-args"
    done = _run_semgrep_scan_stub(REPO, capture=capture)
    assert done.returncode == 0, done.stdout + done.stderr
    assert capture.read_text().splitlines() == _expected_semgrep_args(
        ["p/python", "p/dockerfile", "p/terraform", "p/github-actions", "p/secrets"],
        continue_on_error=False,
    )


@pytest.mark.parametrize(
    ("configs", "expected"),
    [
        (
            "p/python p/owasp-top-ten p/github-actions p/secrets",
            ["p/python", "p/owasp-top-ten", "p/github-actions", "p/secrets"],
        ),
        (
            "p/python\np/owasp-top-ten\n\np/secrets\n",
            ["p/python", "p/owasp-top-ten", "p/secrets"],
        ),
        (
            "p/python\r\np/owasp-top-ten\r\n\r\np/secrets\r\n",
            ["p/python", "p/owasp-top-ten", "p/secrets"],
        ),
        (
            "p/secrets rules/*.yml",
            ["p/secrets", "rules/*.yml"],
        ),
    ],
)
def test_semgrep_explicit_config_override_supports_multiline_and_blocks_glob_expansion(tmp_path, configs, expected):
    subprocess.run(["git", "init", "--quiet", str(tmp_path)], check=True)
    for rel in ("app.py", "Dockerfile", "main.tf", "rules/a.yml", "rules/b.yml"):
        target = tmp_path / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text("# fixture\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)

    capture = tmp_path / "scan-args"
    done = _run_semgrep_scan_stub(tmp_path, configs=configs, capture=capture)
    assert done.returncode == 0, done.stdout + done.stderr
    assert capture.read_text().splitlines() == _expected_semgrep_args(expected, continue_on_error=False)


@pytest.mark.parametrize("configs", ["   \n\t  ", "\r", " \r\n\t "])
def test_semgrep_whitespace_only_config_falls_back_to_auto_detection(tmp_path, configs):
    subprocess.run(["git", "init", "--quiet", str(tmp_path)], check=True)
    (tmp_path / "Dockerfile").write_text("FROM scratch\n")
    subprocess.run(["git", "-C", str(tmp_path), "add", "."], check=True)

    capture = tmp_path / "scan-args"
    done = _run_semgrep_scan_stub(tmp_path, configs=configs, capture=capture)
    assert done.returncode == 0, done.stdout + done.stderr
    assert capture.read_text().splitlines() == _expected_semgrep_args(
        ["p/dockerfile", "p/github-actions", "p/secrets"],
        continue_on_error=False,
    )


def test_semgrep_auto_detection_fails_closed_outside_git_repository(tmp_path):
    (tmp_path / "Dockerfile").write_text("FROM scratch\n")
    capture = tmp_path / "scan-args"
    done = _run_semgrep_scan_stub(tmp_path, capture=capture)
    assert done.returncode != 0
    assert not capture.exists(), "semgrep must not run when git ls-files fails"


def test_semgrep_scan_step_passes_shellcheck():
    shellcheck = shutil.which("shellcheck")
    if shellcheck is None:
        if os.environ.get("CI"):
            pytest.fail("shellcheck is required in CI")
        pytest.skip("shellcheck not installed")
    done = subprocess.run(
        [shellcheck, "-s", "bash", "-"],
        input=SCAN["run"],
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert done.returncode == 0, done.stdout + done.stderr


def test_semgrep_content_packs_and_owasp_opt_in_are_documented():
    desc = INPUTS["semgrep-config"]["description"]
    readme_text = README.read_text()
    wiki_security = (REPO / "docs" / "wiki" / "Workflow-security.md").read_text()
    wiki_explained = (REPO / "docs" / "wiki" / "Security-scanning-explained.md").read_text()
    for pack in ("p/dockerfile", "p/terraform", "p/owasp-top-ten"):
        assert pack in desc, f"{pack} missing from security.yml semgrep-config description"
        assert pack in readme_text, f"{pack} missing from README.md"
        assert pack in wiki_security, f"{pack} missing from docs/wiki/Workflow-security.md"
        assert pack in wiki_explained, f"{pack} missing from docs/wiki/Security-scanning-explained.md"


@pytest.mark.parametrize("pack", DEFAULT_PACKS)
@pytest.mark.skipif(
    os.environ.get("GYST_TEST_SEMGREP_REGISTRY") != "1",
    reason="set GYST_TEST_SEMGREP_REGISTRY=1 to resolve default packs against the live registry",
)
def test_semgrep_default_pack_resolves_in_registry(pack):
    request = Request(f"https://semgrep.dev/c/{pack}", headers={"Accept": "application/json"})
    with urlopen(request, timeout=60) as response:
        config = yaml.safe_load(response.read())
    if "rule_config" in config:
        config = config["rule_config"]
        if isinstance(config, str):
            config = yaml.safe_load(config)
    assert config["rules"], f"{pack}: registry returned no rules"
    assert all({"id", "languages", "message", "severity"} <= rule.keys() for rule in config["rules"]), pack


@pytest.mark.parametrize("format_", ["yaml", "wrapped-yaml", "wrapped-object"])
def test_registry_contract_accepts_supported_response_formats(monkeypatch, format_):
    config = {"rules": [{"id": "example", "languages": ["python"], "message": "example", "severity": "WARNING"}]}
    if format_ == "wrapped-yaml":
        config = {"rule_config": yaml.safe_dump(config)}
    elif format_ == "wrapped-object":
        config = {"rule_config": config}
    body = yaml.safe_dump(config).encode()
    monkeypatch.setattr("test_security_jobs.urlopen", lambda request, timeout: io.BytesIO(body))
    test_semgrep_default_pack_resolves_in_registry("p/python")


def test_semgrep_uploads_sarif_with_its_category_even_after_a_finding():
    upload = next(
        s for s in steps_of(SEMGREP) if str(s.get("uses", "")).startswith("github/codeql-action/upload-sarif@")
    )
    assert upload["with"] == {"sarif_file": "semgrep.sarif", "category": "semgrep"}
    assert "always()" in upload["if"] and "hashFiles('semgrep.sarif')" in upload["if"]


def test_failed_semgrep_scans_are_reported_without_masking_the_scan_and_retained():
    steps = steps_of(SEMGREP)
    names = [step.get("name", "") for step in steps]
    scan = names.index("Scan (Semgrep)")
    report = names.index("Report Semgrep findings")
    artifact = names.index("Keep Semgrep findings")
    sarif = names.index("Upload Semgrep results")
    assert scan < report < artifact < sarif

    scan_step = steps[scan]
    assert "continue-on-error" not in scan_step
    assert "|| true" not in scan_step["run"]

    report_step = steps[report]
    assert report_step["if"] == "always()"
    assert "python3 -I" in report_step["run"]
    assert "GITHUB_STEP_SUMMARY" in report_step["run"]
    inline = report_step["run"].split("#!/usr/bin/env python3\n", 1)[1].split("\nPY\n", 1)[0]
    assert "#!/usr/bin/env python3\n" + inline + "\n" == SEMGREP_SUMMARY.read_text()

    artifact_step = steps[artifact]
    assert artifact_step["if"] == "always()"
    assert artifact_step["uses"] == "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
    assert artifact_step["with"] == {
        "name": "semgrep-findings",
        "path": "semgrep-findings.json",
        "if-no-files-found": "ignore",
        "retention-days": 5,
    }
    assert "semgrep.sarif" not in artifact_step["with"]["path"]

    source = SEMGREP_SUMMARY.read_text()
    assert all(field in source for field in ("ruleId", "uri", "startLine", "level"))
    assert 'get("message"' not in source and 'get("text"' not in source


def test_semgrep_findings_script_whitelists_sarif_fields_escapes_controls_and_caps_output(tmp_path):
    fake_secret = "sk" + "_test_" + ("x" * 24)
    results = []
    for number in range(105):
        results.append(
            {
                "ruleId": "python.lang.security\nforged heading" if number == 0 else "fixture.rule",
                "level": "error\tcritical" if number == 0 else "warning",
                "message": {"text": f"matched code: {fake_secret}"},
                "fingerprints": {"secret": fake_secret},
                "locations": [
                    {
                        "physicalLocation": {
                            "artifactLocation": {"uri": f"src/file-{number}.py"},
                            "region": {
                                "startLine": number + 1,
                                "snippet": {"text": fake_secret},
                                "contextRegion": {"snippet": {"text": fake_secret}},
                            },
                        }
                    }
                ],
                "codeFlows": [{"message": {"text": fake_secret}}],
            }
        )
    report = tmp_path / "semgrep.sarif"
    report.write_text(json.dumps({"version": "2.1.0", "runs": [{"results": results}]}))

    done = subprocess.run(
        [sys.executable, "-I", str(SEMGREP_SUMMARY), str(report)],
        check=True,
        capture_output=True,
        text=True,
        cwd=tmp_path,
    )
    lines = done.stdout.splitlines()
    assert lines[0] == (
        "RuleID=python.lang.security\\nforged heading File=src/file-0.py StartLine=1 Severity=error\\tcritical"
    )
    assert len(lines) == 100
    assert lines[-1] == "... 6 more findings not shown"
    assert fake_secret not in done.stdout
    assert "matched code" not in done.stdout and "message" not in done.stdout and "snippet" not in done.stdout
    outputs = [path for path in tmp_path.iterdir() if path != report]
    assert outputs == [tmp_path / "semgrep-findings.json"]
    assert all(fake_secret not in path.read_text() for path in outputs)
    redacted = json.loads(outputs[0].read_text())
    assert len(redacted) == 100
    assert redacted[0] == {
        "rule_id": "python.lang.security\nforged heading",
        "file": "src/file-0.py",
        "start_line": 1,
        "severity": "error\tcritical",
    }
    assert set().union(*(finding.keys() for finding in redacted)) == {
        "rule_id",
        "file",
        "start_line",
        "severity",
    }


def _drop_suppressed_step() -> dict:
    return next(s for s in steps_of(SEMGREP) if s.get("name") == "Drop suppressed Semgrep findings")


def _drop_suppressed_python() -> str:
    run = _drop_suppressed_step()["run"]
    marker = "python3 -I - semgrep.sarif <<'PY'\n"
    assert marker in run
    body = run.split(marker, 1)[1].split("\nPY", 1)[0]
    assert body.strip(), "extracted suppression filter script is empty"
    return body


def _run_drop_suppressed(sarif_path) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, "-I", "-", str(sarif_path)],
        input=_drop_suppressed_python(),
        capture_output=True,
        text=True,
        timeout=20,
    )


def test_drop_suppressed_semgrep_step_position_and_contract():
    steps = steps_of(SEMGREP)
    names = [step.get("name", "") for step in steps]
    scan = names.index("Scan (Semgrep)")
    drop = names.index("Drop suppressed Semgrep findings")
    report = names.index("Report Semgrep findings")
    upload = names.index("Upload Semgrep results")
    assert scan < drop < report < upload

    step = steps[drop]
    assert step["id"] == "filter-semgrep-sarif"
    assert step["if"] == "always() && hashFiles('semgrep.sarif') != ''"
    assert step["timeout-minutes"] == 2
    assert step["shell"] == "bash"
    assert "python3 -I" in step["run"]
    assert step["run"].rstrip().endswith('echo "filtered=true" >> "$GITHUB_OUTPUT"')
    assert step["run"].index("\nPY\n") < step["run"].index('echo "filtered=true" >> "$GITHUB_OUTPUT"')

    upload_step = steps[upload]
    assert "steps.filter-semgrep-sarif.outputs.filtered == 'true'" in upload_step["if"]


@pytest.mark.parametrize(
    ("result", "expected_dropped"),
    [
        ({"ruleId": "r1", "suppressions": [{"kind": "inSource"}]}, True),
        ({"ruleId": "r2", "suppressions": [{"kind": "inSource", "status": "accepted"}]}, True),
        ({"ruleId": "r2b", "suppressions": [{"kind": "inSource", "status": None}]}, False),
        ({"ruleId": "r3", "suppressions": [{"kind": "inSource", "status": "rejected"}]}, False),
        ({"ruleId": "r4", "suppressions": [{"kind": "inSource", "status": "underReview"}]}, False),
        ({"ruleId": "r5", "suppressions": [{"kind": "external", "status": "accepted"}]}, True),
        ({"ruleId": "r5b", "suppressions": [{"kind": "external", "status": None}]}, False),
        ({"ruleId": "r6", "suppressions": [{"kind": "external", "status": "rejected"}]}, False),
        ({"ruleId": "r7", "suppressions": [{"kind": "external", "status": "underReview"}]}, False),
        ({"ruleId": "r8", "suppressions": [{"kind": "external"}]}, False),
        ({"ruleId": "r9", "suppressions": []}, False),
        ({"ruleId": "r10"}, False),
        ({"ruleId": "r11", "suppressions": "yes"}, False),
        ({"ruleId": "r12", "suppressions": True}, False),
        ({"ruleId": "r13", "suppressions": {"kind": "inSource"}}, False),
        ({"ruleId": "r14", "suppressions": ["inSource"]}, False),
        ({"ruleId": "r15", "suppressions": [{"kind": "custom", "status": "accepted"}]}, False),
        ({"ruleId": "r16", "suppressions": [{"kind": "inSource", "status": ""}]}, False),
        (
            {
                "ruleId": "r17",
                "suppressions": [
                    {"kind": "inSource", "status": "rejected"},
                    {"kind": "external", "status": "accepted"},
                ],
            },
            True,
        ),
    ],
)
def test_drop_suppressed_semgrep_findings_validates_sarif_suppressions(tmp_path, result, expected_dropped):
    sarif = tmp_path / "semgrep.sarif"
    sarif.write_text(json.dumps({"version": "2.1.0", "runs": [{"results": [result]}]}), encoding="utf-8")

    done = _run_drop_suppressed(sarif)
    assert done.returncode == 0, done.stdout + done.stderr

    filtered = json.loads(sarif.read_text(encoding="utf-8"))
    remaining = filtered["runs"][0]["results"]
    if expected_dropped:
        assert remaining == []
    else:
        assert remaining == [result]


def test_drop_suppressed_semgrep_findings_preserves_unsuppressed_in_mixed_sarif(tmp_path):
    kept_plain = {"ruleId": "keep.plain"}
    kept_rejected = {"ruleId": "keep.rejected", "suppressions": [{"kind": "inSource", "status": "rejected"}]}
    kept_null = {"ruleId": "keep.null", "suppressions": [{"kind": "inSource", "status": None}]}
    kept_review = {"ruleId": "keep.review", "suppressions": [{"kind": "external", "status": "underReview"}]}
    kept_ext_no_status = {"ruleId": "keep.ext_no_status", "suppressions": [{"kind": "external"}]}
    kept_non_list = {"ruleId": "keep.non_list", "suppressions": "yes"}
    dropped_in_source = {"ruleId": "drop.in_source", "suppressions": [{"kind": "inSource"}]}
    dropped_ext = {"ruleId": "drop.external", "suppressions": [{"kind": "external", "status": "accepted"}]}

    payload = {
        "version": "2.1.0",
        "runs": [
            {
                "results": [
                    kept_plain,
                    dropped_in_source,
                    kept_rejected,
                    kept_null,
                    dropped_ext,
                    kept_review,
                    kept_ext_no_status,
                    kept_non_list,
                ]
            },
            {"results": [dropped_in_source]},
            {"tool": {"driver": {"name": "semgrep"}}},
        ],
    }
    sarif = tmp_path / "semgrep.sarif"
    sarif.write_text(json.dumps(payload), encoding="utf-8")

    done = _run_drop_suppressed(sarif)
    assert done.returncode == 0, done.stdout + done.stderr

    filtered = json.loads(sarif.read_text(encoding="utf-8"))
    assert filtered["runs"][0]["results"] == [
        kept_plain,
        kept_rejected,
        kept_null,
        kept_review,
        kept_ext_no_status,
        kept_non_list,
    ]
    assert filtered["runs"][1]["results"] == []
    assert filtered["runs"][2] == {"tool": {"driver": {"name": "semgrep"}}}


@pytest.mark.parametrize(
    "payload",
    [
        ["not-a-sarif-object"],
        {"version": "2.1.0"},
        {"version": "2.1.0", "runs": None},
        {"version": "2.1.0", "runs": "not-a-list"},
        {"version": "2.1.0", "runs": ["not-a-dict"]},
        {"version": "2.1.0", "runs": [{"results": None}]},
        {"version": "2.1.0", "runs": [{"results": "not-a-list"}]},
        {"version": "2.1.0", "runs": [{"results": ["not-a-dict"]}]},
    ],
)
def test_drop_suppressed_semgrep_findings_fails_closed_on_malformed_containers(tmp_path, payload):
    sarif = tmp_path / "semgrep.sarif"
    raw = json.dumps(payload, indent=2)
    sarif.write_text(raw, encoding="utf-8")

    done = _run_drop_suppressed(sarif)
    assert done.returncode != 0
    assert sarif.read_text(encoding="utf-8") == raw


def test_drop_suppressed_semgrep_findings_refuses_symlink(tmp_path):
    target = tmp_path / "outside.sarif"
    original = json.dumps(
        {"version": "2.1.0", "runs": [{"results": [{"ruleId": "r1", "suppressions": [{"kind": "inSource"}]}]}]}
    )
    target.write_text(original, encoding="utf-8")
    link = tmp_path / "semgrep.sarif"
    link.symlink_to(target)

    done = _run_drop_suppressed(link)
    assert done.returncode != 0
    assert "symlink" in (done.stdout + done.stderr).lower()
    assert target.read_text(encoding="utf-8") == original


def test_drop_suppressed_semgrep_step_shell_emits_filtered_output_only_on_success(tmp_path):
    gh_output = tmp_path / "github-output"
    gh_output.write_text("", encoding="utf-8")
    sarif = tmp_path / "semgrep.sarif"
    sarif.write_text(
        json.dumps(
            {
                "version": "2.1.0",
                "runs": [
                    {
                        "results": [
                            {"ruleId": "drop", "suppressions": [{"kind": "inSource"}]},
                            {"ruleId": "keep", "suppressions": [{"kind": "inSource", "status": "rejected"}]},
                        ]
                    }
                ],
            }
        ),
        encoding="utf-8",
    )
    env = {**os.environ, "GITHUB_OUTPUT": str(gh_output)}
    done = subprocess.run(
        ["bash", "-c", _drop_suppressed_step()["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert "filtered=true" in gh_output.read_text(encoding="utf-8").splitlines()
    filtered = json.loads(sarif.read_text(encoding="utf-8"))
    assert filtered["runs"][0]["results"] == [
        {"ruleId": "keep", "suppressions": [{"kind": "inSource", "status": "rejected"}]}
    ]

    # On failure (malformed SARIF), filtered=true must NOT be emitted and the file must stay untouched.
    gh_output.write_text("", encoding="utf-8")
    bad_raw = json.dumps({"version": "2.1.0", "runs": ["not-a-dict"]})
    sarif.write_text(bad_raw, encoding="utf-8")
    failed = subprocess.run(
        ["bash", "-c", _drop_suppressed_step()["run"]],
        cwd=tmp_path,
        env=env,
        capture_output=True,
        text=True,
        timeout=20,
    )
    assert failed.returncode != 0
    assert gh_output.read_text(encoding="utf-8") == ""
    assert sarif.read_text(encoding="utf-8") == bad_raw


def test_there_is_no_gate_job_for_semgrep_to_join():
    """security-gate (`Security green`) joins semgrep and every other job in security.yml (#462)."""
    all_jobs = jobs(DOC)
    gate = all_jobs["security-gate"]
    assert gate["name"] == "Security green"
    assert gate["if"] == "always()"
    assert gate["permissions"] == {}
    assert set(gate["needs"]) == set(all_jobs) - {"security-gate"}
    assert "semgrep" in gate["needs"]


def test_dependency_review_carries_the_licence_denylist():
    assert INPUTS["dependency-review-deny-licenses"]["type"] == "string"
    default = INPUTS["dependency-review-deny-licenses"]["default"]
    assert {"AGPL-3.0", "GPL-3.0", "SSPL-1.0"} <= {x.strip() for x in default.split(",")}
    step = next(s for s in steps_of(jobs(DOC)["dependency-review"]) if "dependency-review-action" in str(s.get("uses")))
    assert step["with"]["deny-licenses"] == "${{ inputs.dependency-review-deny-licenses }}"
    assert step["with"]["allow-ghsas"] == "${{ inputs.dependency-review-allow-ghsas }}"
    assert step["with"]["allow-dependencies-licenses"] == "${{ inputs.dependency-review-allow-dependencies-licenses }}"
    assert INPUTS["dependency-review-allow-dependencies-licenses"]["default"] == "", "exempt nothing by default"
    assert "allow-licenses" not in step["with"], "the action rejects allow-licenses beside deny-licenses"


def test_new_inputs_are_in_the_readme():
    text = README.read_text()
    for name in (
        "semgrep",
        "semgrep-config",
        "semgrep-version",
        "semgrep-continue-on-error",
        "semgrep-egress-policy",
        "dependency-review-deny-licenses",
        "dependency-review-allow-dependencies-licenses",
    ):
        assert f"| `{name}` |" in text, f"{name} is not documented in the README"


GITLEAKS = jobs(DOC)["gitleaks"]
GITLEAKS_SUMMARY = WORKFLOWS.parent.parent / "scripts" / "gitleaks_findings.py"


def test_selected_actions_limits_chiefgyk3d_to_the_two_shared_repositories():
    allowed = WORKFLOWS.parent.parent / "baseline" / "selected-actions.json"
    patterns = json.loads(allowed.read_text())["patterns_allowed"]
    assert {p for p in patterns if p.lower().startswith("chiefgyk3d/")} == {
        "ChiefGyk3D/git-your-ship-together/*",
        "ChiefGyk3D/scrum-around-and-find-out/*",
        "ChiefGyk3D/scrum-around-and-find-out@*",
    }


def test_gitleaks_is_a_pinned_binary_not_a_licensed_action():
    # #90: gitleaks-action demands a licence under an organisation.
    assert not any("gitleaks/gitleaks-action" in str(s.get("uses", "")) for s in steps_of(GITLEAKS))
    assert "GITLEAKS_LICENSE" not in (WORKFLOWS / "security.yml").read_text()
    assert "GITLEAKS_LICENSE" not in README.read_text()
    allowed = WORKFLOWS.parent.parent / "baseline" / "selected-actions.json"
    assert "gitleaks/gitleaks-action" not in allowed.read_text()
    # No credential: no OIDC token, no Doppler, no secrets in this job.
    assert GITLEAKS["permissions"] == {"contents": "read", "security-events": "write"}
    text = str(GITLEAKS)
    assert "doppler" not in text.lower() and "secrets." not in text and "id-token" not in text
    install = next(s for s in steps_of(GITLEAKS) if s.get("name", "").startswith("Install gitleaks"))
    cache = next(s for s in steps_of(GITLEAKS) if s.get("name") == "Restore the cached gitleaks archive")
    assert str(cache["uses"]).startswith("actions/cache@")
    assert "restore-keys" not in cache["with"]
    assert cache["with"]["path"] == "${{ runner.temp }}/tool-cache/gitleaks"
    for part in ("tool-gitleaks", "inputs.gitleaks-version", "inputs.gitleaks-sha256", "runner.os", "runner.arch"):
        assert part in cache["with"]["key"]
    assert install["env"] == {
        "GITLEAKS_VERSION": "${{ inputs.gitleaks-version }}",
        "GITLEAKS_SHA256": "${{ inputs.gitleaks-sha256 }}",
        "CACHE_DIR": "${{ runner.temp }}/tool-cache/gitleaks",
    }
    assert re.fullmatch(r"\d+\.\d+\.\d+", INPUTS["gitleaks-version"]["default"])
    assert re.fullmatch(r"[0-9a-f]{64}", INPUTS["gitleaks-sha256"]["default"])
    assert "sha256sum -c" in install["run"]
    assert install["run"].index("sha256sum -c") < install["run"].index("tar ")


def test_gitleaks_scans_the_pr_range_on_a_pull_request_by_default_and_uploads_sarif():
    checkout = next(s for s in steps_of(GITLEAKS) if str(s.get("uses", "")).startswith("actions/checkout@"))
    assert checkout["with"]["fetch-depth"] == 0
    scan = next(s for s in steps_of(GITLEAKS) if s.get("name", "").startswith("Scan the commits"))
    assert "$SCAN_ARGS" in scan["run"] and '--log-opts="$LOG_OPTS"' in scan["run"]
    # a pull request is narrowed to base..head by default; push and schedule stay --all (tests/test_gitleaks_scope.py)
    assert INPUTS["gitleaks-scope"]["default"] == "pr-commits"
    assert "--report-format json --report-path gitleaks-history.json" in scan["run"]
    upload = next(s for s in steps_of(GITLEAKS) if "upload-sarif" in str(s.get("uses", "")))
    assert upload["with"] == {"sarif_file": "gitleaks.sarif", "category": "gitleaks"}
    assert upload["if"].startswith("always()")


def test_gitleaks_upload_is_skippable_but_the_scan_is_not():
    # A private repository without Advanced Security cannot take the upload; the scan must still run and gate.
    spec = INPUTS["gitleaks-upload-sarif"]
    assert spec["type"] == "boolean" and spec["default"] is True
    upload = next(s for s in steps_of(GITLEAKS) if "upload-sarif" in str(s.get("uses", "")))
    assert "inputs.gitleaks-upload-sarif" in upload["if"]
    assert "hashFiles('gitleaks.sarif')" in upload["if"]
    scan = next(s for s in steps_of(GITLEAKS) if s.get("name", "").startswith("Scan the commits"))
    assert "if" not in scan and "$SCAN_ARGS" in scan["run"]


def test_failed_gitleaks_scans_are_reported_and_redacted_json_is_retained():
    steps = steps_of(GITLEAKS)
    names = [step.get("name", "") for step in steps]
    history = names.index("Scan the commits (gitleaks)")
    tree = names.index("Scan the working tree (gitleaks)")
    report = names.index("Report gitleaks findings")
    artifact = names.index("Keep gitleaks findings")
    sarif = names.index("Upload gitleaks results")
    assert history < tree < report < artifact < sarif

    history_step = steps[history]
    tree_step = steps[tree]
    for scan, path in ((history_step, "gitleaks-history.json"), (tree_step, "gitleaks-working-tree.json")):
        assert f"--report-format json --report-path {path}" in scan["run"]
        resolve = next(item for item in steps if item.get("name") == "Resolve the gitleaks scan scope")
        assert "--redact" in resolve["run"]
        assert "continue-on-error" not in scan
        assert "|| true" not in scan["run"]

    report_step = steps[report]
    assert report_step["if"] == "always()"
    assert "python3 -I" in report_step["run"]
    assert "GITHUB_STEP_SUMMARY" in report_step["run"]
    assert ".Match" not in report_step["run"] and ".Secret" not in report_step["run"]
    inline = report_step["run"].split("#!/usr/bin/env python3\n", 1)[1].split("\nPY\n", 1)[0]
    assert "#!/usr/bin/env python3\n" + inline + "\n" == GITLEAKS_SUMMARY.read_text()

    artifact_step = steps[artifact]
    assert artifact_step["if"] == "always()"
    assert artifact_step["uses"] == "actions/upload-artifact@cf430e030ddbb5b0abf93d22962f4752f3646cd9"
    assert artifact_step["with"] == {
        "name": "gitleaks-findings",
        "path": "gitleaks-history.json\ngitleaks-working-tree.json\n",
        "if-no-files-found": "ignore",
        "retention-days": 5,
    }
    assert ".sarif" not in artifact_step["with"]["path"]
    source = GITLEAKS_SUMMARY.read_text()
    assert all(
        f"finding.get('{field}'" in source or f'finding.get("{field}"' in source
        for field in ("RuleID", "File", "StartLine", "Entropy", "Commit")
    )
    assert all(
        f"finding.get('{field}'" not in source and f'finding.get("{field}"' not in source
        for field in ("Match", "Secret")
    )


def test_gitleaks_findings_script_whitelists_fields_and_escapes_controls(tmp_path):
    fake_secret = "sk" + "_test_" + ("x" * 24)
    report = tmp_path / "history.json"
    report.write_text(
        json.dumps(
            [
                {
                    "RuleID": "stripe-access-token\nforged heading",
                    "File": "fixtures/stripe\tshape.txt",
                    "StartLine": 17,
                    "Entropy": 4.321,
                    "Commit": "0123456789abcdef0123456789abcdef01234567",
                    "Match": f"token={fake_secret}",
                    "Secret": fake_secret,
                    "Description": f"found {fake_secret}",
                }
            ]
        )
    )
    done = subprocess.run(
        [sys.executable, "-I", str(GITLEAKS_SUMMARY), str(report)],
        check=True,
        capture_output=True,
        text=True,
    )
    assert done.stdout == (
        "RuleID=stripe-access-token\\nforged heading "
        "File=fixtures/stripe\\tshape.txt StartLine=17 Entropy=4.321 Commit=0123456\n"
    )
    assert fake_secret not in done.stdout
    assert "token=" not in done.stdout and "Description" not in done.stdout


def test_gitleaks_findings_script_caps_output_at_100_lines(tmp_path):
    report = tmp_path / "tree.json"
    report.write_text(
        json.dumps(
            [{"RuleID": "fixture", "File": f"fixture-{n}.txt", "StartLine": n, "Entropy": 1.0} for n in range(105)]
        )
    )
    done = subprocess.run(
        [sys.executable, "-I", str(GITLEAKS_SUMMARY), str(report)],
        check=True,
        capture_output=True,
        text=True,
    )
    lines = done.stdout.splitlines()
    assert len(lines) == 100
    assert lines[-1] == "... 6 more findings not shown"


def test_gitleaks_canary_is_wired_before_the_scan():
    names = [s.get("name", "") for s in steps_of(GITLEAKS)]
    canary = next(i for i, n in enumerate(names) if "planted key" in n)
    assert canary < next(i for i, n in enumerate(names) if n.startswith("Scan the commits"))
    run = steps_of(GITLEAKS)[canary]["run"]
    assert '"$status" -ne 1' in run


def test_gitleaks_pinned_release_catches_a_planted_key(tmp_path):
    """Falsifiability, run for real: the pinned archive is fetched, checked
    against the pinned hash, and the canary step's own script must exit 0 (it
    exits 1 when the planted key is NOT caught). Fails in CI if the download
    fails; skips locally when offline."""
    import tarfile

    version, sha = INPUTS["gitleaks-version"]["default"], INPUTS["gitleaks-sha256"]["default"]
    data = test_gitleaks_scope._download_gitleaks(version, sha)

    bindir = tmp_path / "bin"
    bindir.mkdir()
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        member = tar.getmember("gitleaks")
        (bindir / "gitleaks").write_bytes(tar.extractfile(member).read())  # type: ignore[union-attr]
    (bindir / "gitleaks").chmod(0o755)
    canary = next(s for s in steps_of(GITLEAKS) if "planted key" in s.get("name", ""))
    env = {**os.environ, "PATH": f"{bindir}:{os.environ['PATH']}", "SCAN_ARGS": "--redact --no-banner --exit-code 1"}
    done = subprocess.run(["bash", "-c", canary["run"]], env=env, capture_output=True, text=True)
    assert done.returncode == 0, done.stdout + done.stderr


# --- Snyk CLI pinned download (issue #508) ----------------------------------


def test_snyk_cli_is_pinned_hash_checked_and_uses_no_sudo():
    snyk = jobs(DOC)["snyk"]
    assert not any("snyk/actions/setup" in str(s.get("uses", "")) for s in steps_of(snyk))
    assert steps_of(snyk)[0]["with"].get("disable-sudo") is True
    assert re.fullmatch(r"\d+\.\d+\.\d+", INPUTS["snyk-version"]["default"])
    for key in ("snyk-sha256-amd64", "snyk-sha256-arm64"):
        assert re.fullmatch(r"[0-9a-f]{64}", INPUTS[key]["default"]), key
    install = next(s for s in steps_of(snyk) if s.get("name") == "Install Snyk CLI at the pinned version")
    cache = next(s for s in steps_of(snyk) if s.get("name") == "Restore the cached Snyk CLI binary")
    assert cache["if"] == "steps.token.outputs.present == 'true'"
    assert str(cache["uses"]).startswith("actions/cache@")
    assert "restore-keys" not in cache["with"]
    assert cache["with"]["path"] == install["env"]["CACHE_DIR"]
    for part in (
        "tool-snyk",
        "inputs.snyk-version",
        "inputs.snyk-sha256-amd64",
        "inputs.snyk-sha256-arm64",
        "runner.os",
        "runner.arch",
    ):
        assert part in cache["with"]["key"]
    assert install["if"] == "steps.token.outputs.present == 'true'"
    assert "sudo" not in install["run"]
    assert "fetch_release" in install["run"]
    assert install["env"]["SNYK_VERSION"] == "${{ inputs.snyk-version }}"
    assert install["env"]["AMD64_SHA256"] == "${{ inputs.snyk-sha256-amd64 }}"
    assert install["env"]["ARM64_SHA256"] == "${{ inputs.snyk-sha256-arm64 }}"


def _run_snyk_cli_install(tmp_path, *, version, arch, payload=b"#!/bin/sh\necho snyk\n", override_hash=None):
    import hashlib

    snyk = jobs(DOC)["snyk"]
    install = next(s for s in steps_of(snyk) if s.get("name") == "Install Snyk CLI at the pinned version")
    fake_bin = tmp_path / "fake-bin"
    fake_bin.mkdir()
    runner_temp = tmp_path / "runner-temp"
    runner_temp.mkdir(exist_ok=True)
    gh_path = tmp_path / "github-path"
    gh_path.write_text("")
    url_log = tmp_path / "url.log"
    payload_file = tmp_path / "payload"
    payload_file.write_bytes(payload)
    digest = override_hash if override_hash is not None else hashlib.sha256(payload).hexdigest()

    fake_uname = fake_bin / "uname"
    fake_uname.write_text(f"#!/usr/bin/env bash\necho {arch!r}\n")
    fake_uname.chmod(0o755)

    fake_curl = fake_bin / "curl"
    fake_curl.write_text(
        "#!/usr/bin/env bash\n"
        'out=""; url=""\n'
        "while [ $# -gt 0 ]; do\n"
        "  case $1 in -o) out=$2; shift ;; https://*) url=$1 ;; esac\n"
        "  shift\n"
        "done\n"
        'printf "%s\\n" "$url" >> "$URL_LOG"\n'
        'cp "$PAYLOAD_FILE" "$out"\n'
        "printf '200'\n"
    )
    fake_curl.chmod(0o755)

    env = {
        **os.environ,
        "PATH": f"{fake_bin}:{os.environ['PATH']}",
        "RUNNER_TEMP": str(runner_temp),
        "GITHUB_PATH": str(gh_path),
        "URL_LOG": str(url_log),
        "PAYLOAD_FILE": str(payload_file),
        "SNYK_VERSION": version,
        "AMD64_SHA256": digest if arch in ("x86_64", "amd64") else "0" * 64,
        "ARM64_SHA256": digest if arch in ("aarch64", "arm64") else "0" * 64,
    }
    res = subprocess.run(["bash", "-c", install["run"]], env=env, capture_output=True, text=True, timeout=30)
    return res, runner_temp, gh_path, url_log


@pytest.mark.parametrize(("arch", "asset"), [("x86_64", "snyk-linux"), ("aarch64", "snyk-linux-arm64")])
def test_snyk_cli_install_selects_arch_verifies_hash_and_updates_path(tmp_path, arch, asset):
    res, runner_temp, gh_path, url_log = _run_snyk_cli_install(tmp_path, version="1.1309.1", arch=arch)
    assert res.returncode == 0, res.stdout + res.stderr
    assert url_log.read_text().strip() == f"https://github.com/snyk/cli/releases/download/v1.1309.1/{asset}"
    installed = runner_temp / "snyk-bin" / "snyk"
    assert installed.is_file() and os.access(installed, os.X_OK)
    assert str(runner_temp / "snyk-bin") in gh_path.read_text().splitlines()


@pytest.mark.parametrize("bad_version", ["", "latest", "v1.1309.1", "1.2.3/../../evil", "1.2"])
def test_snyk_cli_install_rejects_bad_version(tmp_path, bad_version):
    res, _, _, url_log = _run_snyk_cli_install(tmp_path, version=bad_version, arch="x86_64")
    assert res.returncode != 0
    assert not url_log.exists(), "must fail before downloading"


def test_snyk_cli_install_rejects_unsupported_arch(tmp_path):
    res, _, _, url_log = _run_snyk_cli_install(tmp_path, version="1.1309.1", arch="s390x")
    assert res.returncode != 0
    assert not url_log.exists(), "must fail before downloading"


def test_snyk_cli_install_rejects_hash_mismatch(tmp_path):
    res, runner_temp, _, _ = _run_snyk_cli_install(tmp_path, version="1.1309.1", arch="x86_64", override_hash="f" * 64)
    assert res.returncode != 0
    assert not (runner_temp / "snyk-bin" / "snyk").exists()


def test_snyk_cli_install_reuses_verified_cache_and_rejects_tampered_cache(tmp_path):
    # Pre-seed a valid cached binary: zero network calls.
    hit_dir = tmp_path / "hit"
    hit_dir.mkdir()
    payload = b"#!/bin/sh\necho snyk\n"
    cached = hit_dir / "runner-temp" / "tool-cache" / "snyk" / "snyk-linux"
    cached.parent.mkdir(parents=True)
    cached.write_bytes(payload)
    res, runner_temp, _, url_log = _run_snyk_cli_install(hit_dir, version="1.1309.1", arch="x86_64", payload=payload)
    assert res.returncode == 0, res.stdout + res.stderr
    assert not url_log.exists(), "verified cached Snyk binary must not trigger curl"
    assert (runner_temp / "snyk-bin" / "snyk").read_bytes() == payload

    # Pre-seed a tampered cached binary: must discard and re-download.
    bad_dir = tmp_path / "bad"
    bad_dir.mkdir()
    cached_bad = bad_dir / "runner-temp" / "tool-cache" / "snyk" / "snyk-linux"
    cached_bad.parent.mkdir(parents=True)
    cached_bad.write_bytes(b"tampered")
    res, runner_temp, _, url_log = _run_snyk_cli_install(bad_dir, version="1.1309.1", arch="x86_64", payload=payload)
    assert res.returncode == 0, res.stdout + res.stderr
    assert url_log.read_text().strip() == "https://github.com/snyk/cli/releases/download/v1.1309.1/snyk-linux"
    assert (runner_temp / "snyk-bin" / "snyk").read_bytes() == payload
