"""node-typecheck.yml: the commands and the egress list are fixed, and the two free-text inputs are validated."""

import os
import subprocess
from pathlib import Path

import pytest
import yaml

PATH = Path(__file__).resolve().parent.parent / ".github" / "workflows" / "node-typecheck.yml"
WORKFLOW = yaml.safe_load(PATH.read_text())
JOB = WORKFLOW["jobs"]["typecheck"]
STEPS = JOB["steps"]
ON = WORKFLOW.get("on") or WORKFLOW[True]


def test_inputs_cannot_carry_a_command_or_widen_egress():
    names = set(ON["workflow_call"]["inputs"])
    assert names == {
        "working-directory",
        "node-version",
        "egress-policy",
        "egress-policy-secretless",
        "timeout-minutes",
    }
    assert not any("command" in n or "endpoint" in n or "extra" in n for n in names)


def test_the_commands_are_fixed_and_no_input_reaches_a_run_line():
    runs = [s["run"] for s in STEPS if "run" in s and s.get("name", "").startswith(("Install", "Type-check"))]
    assert runs == ["npm ci --ignore-scripts --no-audit --no-fund", "npx --no-install tsc -p ."]
    for step in STEPS:
        assert "inputs." not in step.get("run", ""), step.get("name")


def test_the_egress_list_is_fixed():
    harden = next(s for s in STEPS if str(s.get("uses", "")).startswith("step-security/harden-runner@"))
    assert sorted(harden["with"]["allowed-endpoints"].split()) == [
        "api.github.com:443",
        "github.com:443",
        "registry.npmjs.org:443",
        "results-receiver.actions.githubusercontent.com:443",
    ]
    assert "inputs." not in harden["with"]["allowed-endpoints"]


def test_least_privilege_and_no_secret():
    assert WORKFLOW["permissions"] == {"contents": "read"}
    assert JOB["permissions"] == {"contents": "read"}
    text = PATH.read_text()
    assert "secrets." not in text and "github.token" not in text
    checkout = next(s for s in STEPS if str(s.get("uses", "")).startswith("actions/checkout@"))
    assert checkout["with"]["persist-credentials"] is False


def _check(directory: str, node: str) -> int:
    step = next(s for s in STEPS if s.get("name") == "Validate the directory and Node version inputs")
    env = {**os.environ, "IN_DIR": directory, "IN_NODE": node}
    return subprocess.run(["bash", "-eo", "pipefail", "-c", step["run"]], env=env, capture_output=True).returncode


@pytest.mark.parametrize(
    ("directory", "node"),
    [(".", "22"), ("mods/claude-fafo", "22.23.5"), ("a_b-c.d/e", "20.1")],
)
def test_validation_accepts(directory, node):
    assert _check(directory, node) == 0


@pytest.mark.parametrize(
    ("directory", "node"),
    [
        ("/etc", "22"),
        ("../x", "22"),
        ("a/../b", "22"),
        ("a/..", "22"),
        ("-rf", "22"),
        ("a b", "22"),
        ("a;id", "22"),
        ("$(id)", "22"),
        ("", "22"),
        (".", "22; id"),
        (".", "lts/*"),
        (".", ""),
        (".", "22.1.2.3"),
    ],
)
def test_validation_rejects(directory, node):
    assert _check(directory, node) == 1
