"""Starter caller for config, notes, and dotfile repositories (issue #444).

Verifies that `examples/config-notes-dotfiles-caller.yml`:
- parses cleanly with duplicate keys rejected and follows GYST's voice/security conventions;
- covers both `main` and `master` default branches on `push`, plus `pull_request`, weekly `schedule`,
  and `workflow_dispatch`;
- pins every GYST workflow reference to the same 40-hex commit SHA with a `# vX.Y.Z` tag comment;
- declares top-level `permissions: {}` and grants the exact static permission union required by
  both the pinned commit's and live `.github/workflows/security.yml` on `security` and `{}` on `gate`;
- passes only declared inputs (with matching types) validated against BOTH the pinned commit's and
  live `security.yml` and `ci-gate.yml`, tailored for repositories with no language build
  (`codeql-languages: actions`, `pip-audit-requirements: ""`, `egress-policy: block`, explicit
  `timeout-minutes`);
- produces `gate / CI green` via `ci-gate.yml` with `if: always()`, failing closed on failed,
  cancelled, or skipped security runs;
- satisfies `scripts/audit_baseline.py`'s `uses-shared-workflows`, `workflows-pinned`,
  `caller-opt-outs`, and `expected_gates` checks against the pinned callee contracts; and
- is documented in `README.md` and the wiki pages.
"""

from __future__ import annotations

import base64
import json
import re
import subprocess
import sys
from pathlib import Path

import pytest
import test_job_timeouts
import test_workflows
from test_audit_baseline import audit
from workflow_files import REPO, WORKFLOWS_DIR

STARTER = REPO / "examples" / "config-notes-dotfiles-caller.yml"
SECURITY_WF = WORKFLOWS_DIR / "security.yml"
CI_GATE_WF = WORKFLOWS_DIR / "ci-gate.yml"
GATE_SCRIPT = REPO / "scripts" / "parallel_ci_gate.py"

EM_DASH = "\u2014"
RANK = {"none": 0, "read": 1, "write": 2}
SHA40_RE = re.compile(r"^[0-9a-f]{40}$")
SAFE_WORKFLOW_NAME_RE = re.compile(r"^[A-Za-z0-9_.-]+\.yml$")
GYST_CALL_RE = re.compile(
    r"^\s*uses:\s*ChiefGyk3D/git-your-ship-together/\.github/workflows/"
    r"(?P<workflow>[A-Za-z0-9_.-]+\.yml)@(?P<sha>[0-9a-f]{40})\s+#\s*(?P<tag>v\d+\.\d+\.\d+)\s*$"
)
CRON_FIVE_FIELDS = re.compile(r"^\S+\s+\S+\s+\S+\s+\S+\s+\S+$")
# Historical immutable release commit (v1.45.0) before `skip-docs-only` was added to security.yml.
V1_45_0_SHA = "9199d2f35321dafa6f0b38fd8698372892e2681f"


def load_strict_text(text: str) -> dict:
    return audit._workflow_yaml(text)


def load_strict(path: Path) -> dict:
    return load_strict_text(path.read_text(encoding="utf-8"))


def read_pinned_workflow(sha: str, workflow_name: str) -> str:
    """Read `.github/workflows/<workflow_name>` from git at the exact pinned commit SHA."""
    assert SHA40_RE.fullmatch(sha), f"invalid commit SHA: {sha!r}"
    assert SAFE_WORKFLOW_NAME_RE.fullmatch(workflow_name), f"invalid workflow name: {workflow_name!r}"
    done = subprocess.run(
        ["git", "show", f"{sha}:.github/workflows/{workflow_name}"],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=15,
        stdin=subprocess.DEVNULL,
    )
    assert done.returncode == 0, f"could not read {workflow_name} at {sha}: {done.stderr}"
    return done.stdout


def starter_pin_sha(text: str) -> str:
    pins = {m.group("sha") for line in text.splitlines() if (m := GYST_CALL_RE.match(line))}
    assert len(pins) == 1, f"expected exactly one pinned SHA, found: {pins}"
    return next(iter(pins))


def triggers_of(doc: dict) -> dict:
    on = doc.get("on") if "on" in doc else doc.get(True)
    assert isinstance(on, dict), "workflow `on:` must be a mapping"
    return on


def declared_inputs_from_text(text: str) -> dict[str, dict]:
    doc = load_strict_text(text)
    call = triggers_of(doc)["workflow_call"]
    return call.get("inputs") or {}


def declared_inputs(workflow_path: Path) -> dict[str, dict]:
    return declared_inputs_from_text(workflow_path.read_text(encoding="utf-8"))


def required_permissions_union_from_text(text: str) -> dict[str, str]:
    """Static union of permissions declared across every job in a reusable workflow."""
    doc = load_strict_text(text)
    required: dict[str, str] = {}
    for job in (doc.get("jobs") or {}).values():
        for scope, level in (job.get("permissions") or {}).items():
            if scope not in required or RANK[level] > RANK[required[scope]]:
                required[scope] = level
    return required


def required_permissions_union(workflow_path: Path) -> dict[str, str]:
    return required_permissions_union_from_text(workflow_path.read_text(encoding="utf-8"))


def check_caller_inputs(given: dict, callee_inputs: dict[str, dict], label: str) -> list[str]:
    """Validate that every caller `with:` key exists in the callee with a matching YAML type."""
    errors: list[str] = []
    for key, value in given.items():
        if key not in callee_inputs:
            errors.append(f"{label}: unknown input {key!r}")
            continue
        expected_type = callee_inputs[key].get("type", "string")
        if expected_type == "boolean":
            if not isinstance(value, bool):
                errors.append(f"{label}: input {key!r} expects boolean, got {type(value).__name__}")
        elif expected_type == "number":
            if not (isinstance(value, (int, float)) and not isinstance(value, bool)):
                errors.append(f"{label}: input {key!r} expects number, got {type(value).__name__}")
        elif expected_type == "string":
            if not isinstance(value, str):
                errors.append(f"{label}: input {key!r} expects string, got {type(value).__name__}")
    return errors


def check_permission_coverage(granted: dict[str, str], required: dict[str, str], label: str) -> list[str]:
    """Verify every permission statically required by the callee is granted at equal or higher rank."""
    errors: list[str] = []
    for scope, level in required.items():
        if RANK.get(granted.get(scope, "none"), -1) < RANK[level]:
            errors.append(f"{label}: missing required permission {scope}: {level}")
    return errors


def encode_contents(text: str, path: str) -> dict[str, object]:
    raw = text.encode("utf-8")
    return {
        "type": "file",
        "path": path,
        "size": len(raw),
        "encoding": "base64",
        "content": base64.b64encode(raw).decode("ascii"),
    }


def run_audit_on_caller(caller_text: str, repo: str = "ChiefGyk3D/dotfiles-example"):
    """Run `audit.check_workflows` against a synthetic repository serving callee workflows at the pinned SHA."""
    pin_matches = [m for line in caller_text.splitlines() if (m := GYST_CALL_RE.match(line))]
    pins = {m.group("sha") for m in pin_matches}
    ref = next(iter(pins), None)
    pinned_security = read_pinned_workflow(ref, "security.yml") if ref else None
    pinned_ci_gate = read_pinned_workflow(ref, "ci-gate.yml") if ref else None

    def fetch(path: str, payload: dict | None = None):
        if path == f"/repos/{repo}/contents/.github/workflows":
            return 200, [{"name": "ci.yml"}]
        if path == f"/repos/{repo}/contents/.github/workflows/ci.yml":
            return 200, encode_contents(caller_text, ".github/workflows/ci.yml")
        if (
            ref
            and pinned_security is not None
            and path == f"/repos/ChiefGyk3D/git-your-ship-together/contents/.github/workflows/security.yml?ref={ref}"
        ):
            return 200, encode_contents(pinned_security, ".github/workflows/security.yml")
        if (
            ref
            and pinned_ci_gate is not None
            and path == f"/repos/ChiefGyk3D/git-your-ship-together/contents/.github/workflows/ci-gate.yml?ref={ref}"
        ):
            return 200, encode_contents(pinned_ci_gate, ".github/workflows/ci-gate.yml")
        return 404, {"message": "Not Found"}

    return audit.check_workflows(repo, fetch)


def run_gate_script(needs: dict) -> int:
    done = subprocess.run(
        [sys.executable, "-I", str(GATE_SCRIPT)],
        env={"PATH": "/usr/bin:/bin", "NEEDS": json.dumps(needs)},
        capture_output=True,
        text=True,
        timeout=30,
        stdin=subprocess.DEVNULL,
    )
    return done.returncode


# --- structure, hygiene, and security invariants -------------------------------------------------


def test_starter_caller_exists_parses_strictly_and_has_no_em_dash():
    assert STARTER.is_file(), f"missing starter caller: {STARTER}"
    text = STARTER.read_text(encoding="utf-8")
    assert EM_DASH not in text, "starter caller must not contain em dashes"
    doc = load_strict_text(text)
    assert doc["name"] == "CI"
    assert set(doc["jobs"]) == {"security", "gate"}


def test_starter_caller_triggers_and_concurrency_follow_gyst_conventions():
    doc = load_strict(STARTER)
    on = triggers_of(doc)
    assert set(on) == {"push", "pull_request", "schedule", "workflow_dispatch"}
    assert "pull_request_target" not in on and "workflow_run" not in on
    assert on["push"] == {"branches": ["main", "master"]}
    schedule = on["schedule"]
    assert isinstance(schedule, list) and len(schedule) == 1
    assert CRON_FIVE_FIELDS.fullmatch(schedule[0]["cron"])

    concurrency = doc["concurrency"]
    assert concurrency["group"] == "${{ github.workflow }}-${{ github.ref }}"
    assert concurrency["cancel-in-progress"] == "${{ github.event_name == 'pull_request' }}"


def test_starter_caller_has_strict_least_privilege_and_no_inline_shell():
    doc = load_strict(STARTER)
    assert doc["permissions"] == {}, "top-level permissions must be empty `{}`"
    text = STARTER.read_text(encoding="utf-8")
    assert "secrets: inherit" not in text

    for job_id, job in doc["jobs"].items():
        assert "uses" in job, f"job {job_id!r} should call a reusable workflow, not run inline steps"
        assert "steps" not in job, f"job {job_id!r} must not declare inline steps"
        assert "secrets" not in job, f"job {job_id!r} should require no Doppler or repository secrets"


def test_starter_caller_pins_every_reference_to_one_verified_release_sha():
    assert test_workflows.pin_violations(STARTER) == []
    text = STARTER.read_text(encoding="utf-8")
    assert audit.workflow_findings(STARTER.name, text) == []

    matches = [m for line in text.splitlines() if (m := GYST_CALL_RE.match(line))]
    assert {m.group("workflow") for m in matches} == {"security.yml", "ci-gate.yml"}
    shas = {m.group("sha") for m in matches}
    tags = {m.group("tag") for m in matches}
    assert len(shas) == 1, f"all GYST calls in the starter caller must share one commit SHA: {shas}"
    assert len(tags) == 1, f"all GYST calls in the starter caller must share one version tag: {tags}"

    # Verify the pinned tag resolves to the pinned commit SHA when tags are available locally.
    tag = next(iter(tags))
    sha = next(iter(shas))
    peeled = subprocess.run(
        ["git", "rev-parse", "--verify", f"refs/tags/{tag}^{{commit}}"],
        cwd=REPO,
        capture_output=True,
        text=True,
        timeout=15,
        stdin=subprocess.DEVNULL,
    )
    assert peeled.returncode == 0, f"release tag {tag} not found locally: {peeled.stderr}"
    assert peeled.stdout.strip() == sha, f"tag {tag} peels to {peeled.stdout.strip()}, not {sha}"


def test_starter_caller_permissions_match_pinned_and_live_workflows():
    text = STARTER.read_text(encoding="utf-8")
    doc = load_strict_text(text)
    sha = starter_pin_sha(text)

    security_granted = doc["jobs"]["security"]["permissions"]
    pinned_sec_required = required_permissions_union_from_text(read_pinned_workflow(sha, "security.yml"))
    live_sec_required = required_permissions_union(SECURITY_WF)
    assert check_permission_coverage(security_granted, pinned_sec_required, "security@pinned") == []
    assert check_permission_coverage(security_granted, live_sec_required, "security@live") == []
    # Exact match: no unnecessary write permissions beyond what security.yml statically declares.
    assert security_granted == pinned_sec_required
    assert security_granted == live_sec_required

    gate_granted = doc["jobs"]["gate"]["permissions"]
    assert gate_granted == {}
    assert required_permissions_union_from_text(read_pinned_workflow(sha, "ci-gate.yml")) == {}
    assert required_permissions_union(CI_GATE_WF) == {}


def test_starter_caller_inputs_match_pinned_and_live_workflows_and_tailor_for_config_notes_dotfiles():
    text = STARTER.read_text(encoding="utf-8")
    doc = load_strict_text(text)
    sha = starter_pin_sha(text)
    sec_with = doc["jobs"]["security"]["with"]
    gate_with = doc["jobs"]["gate"]["with"]

    pinned_sec_inputs = declared_inputs_from_text(read_pinned_workflow(sha, "security.yml"))
    pinned_gate_inputs = declared_inputs_from_text(read_pinned_workflow(sha, "ci-gate.yml"))
    assert check_caller_inputs(sec_with, pinned_sec_inputs, "security@pinned") == []
    assert check_caller_inputs(gate_with, pinned_gate_inputs, "gate@pinned") == []
    assert check_caller_inputs(sec_with, declared_inputs(SECURITY_WF), "security@live") == []
    assert check_caller_inputs(gate_with, declared_inputs(CI_GATE_WF), "gate@live") == []

    # Config/notes/dotfile tailoring: Actions-only CodeQL, no requirements.txt, block mode, bounded timeout.
    assert sec_with["codeql-languages"] == "actions"
    assert sec_with["pip-audit-requirements"] == ""
    assert sec_with["egress-policy"] == "block"
    timeout = sec_with["timeout-minutes"]
    assert isinstance(timeout, int) and not isinstance(timeout, bool)
    assert 1 <= timeout <= test_job_timeouts.MAX_MINUTES

    assert gate_with["needs-json"] == "${{ toJSON(needs) }}"
    assert gate_with["egress-policy"] == "block"


def test_starter_caller_gate_runs_always_and_fails_closed():
    doc = load_strict(STARTER)
    gate = doc["jobs"]["gate"]
    assert gate["needs"] == ["security"]
    assert str(gate["if"]).replace(" ", "") == "always()"

    assert run_gate_script({"security": {"result": "success"}}) == 0
    for bad_result in ("failure", "cancelled", "skipped"):
        assert run_gate_script({"security": {"result": bad_result}}) != 0, bad_result


# --- audit_baseline.py integration (calls_gyst / uses-shared-workflows + expected_gates) ---------


def test_starter_caller_passes_audit_baseline_checks_end_to_end():
    text = STARTER.read_text(encoding="utf-8")
    results, reads_doppler, exceptions, gates = run_audit_on_caller(text)
    by_check = {r.check: r for r in results}

    assert by_check["uses-shared-workflows"].status == audit.PASS, by_check["uses-shared-workflows"]
    assert by_check["workflows-pinned"].status == audit.PASS, by_check["workflows-pinned"]
    assert by_check["caller-opt-outs"].status == audit.PASS, by_check["caller-opt-outs"]
    assert reads_doppler is False, "starter caller must not require Doppler"
    assert exceptions == set()
    assert gates == {"gate / CI green"}
    assert audit.required_checks_for("ChiefGyk3D/dotfiles-example", gates) == {"gate / CI green"}


# --- mutation tests (proving every invariant bites) ----------------------------------------------


def test_guards_bite_on_unpinned_ref_missing_tag_comment_and_unknown_input():
    text = STARTER.read_text(encoding="utf-8")

    unpinned = re.sub(r"@[0-9a-f]{40}\s+#\s*v\d+\.\d+\.\d+", "@main", text, count=1)
    assert audit.workflow_findings("ci.yml", unpinned), "unpinned @main must fail workflow_findings"

    no_comment = re.sub(r"(@[0-9a-f]{40})\s+#\s*v\d+\.\d+\.\d+", r"\1", text, count=1)
    assert audit.workflow_findings("ci.yml", no_comment), "missing # vX.Y.Z comment must fail workflow_findings"

    sec_inputs = declared_inputs(SECURITY_WF)
    bad_inputs = check_caller_inputs({"nonexistent-input": "x"}, sec_inputs, "security")
    assert bad_inputs and "unknown input" in bad_inputs[0]
    bad_type = check_caller_inputs({"timeout-minutes": "15"}, sec_inputs, "security")
    assert bad_type and "expects number" in bad_type[0]


def test_pinned_input_guard_rejects_unreleased_head_input_against_v1_45_0():
    """Regression proof: an input added after the pinned release fails against the pinned commit's YAML."""
    v145_inputs = declared_inputs_from_text(read_pinned_workflow(V1_45_0_SHA, "security.yml"))
    live_inputs = declared_inputs(SECURITY_WF)
    assert "skip-docs-only" in live_inputs
    assert "skip-docs-only" not in v145_inputs
    errors = check_caller_inputs({"skip-docs-only": True}, v145_inputs, "security@v1.45.0")
    assert errors == ["security@v1.45.0: unknown input 'skip-docs-only'"]


def test_guards_bite_on_missing_permission_audit_opt_out_missing_gate_and_non_gyst_caller():
    doc = load_strict(STARTER)
    required = required_permissions_union(SECURITY_WF)
    reduced = {k: v for k, v in doc["jobs"]["security"]["permissions"].items() if k != "id-token"}
    missing_perm = check_permission_coverage(reduced, required, "security")
    assert missing_perm and "id-token: write" in missing_perm[0]

    text = STARTER.read_text(encoding="utf-8")
    opt_out_text = text.replace("egress-policy: block", "egress-policy: audit", 1)
    opt_results, _, _, _ = run_audit_on_caller(opt_out_text)
    opt_by_check = {r.check: r for r in opt_results}
    assert opt_by_check["caller-opt-outs"].status == audit.FAIL

    without_gate = text.split("\n  gate:\n", 1)[0] + "\n"
    assert audit.expected_gates(without_gate) == set(), "dropping gate job must remove gate / CI green"

    non_gyst = (
        "name: CI\non: [push]\npermissions: {}\njobs:\n  lint:\n    runs-on: ubuntu-24.04\n"
        "    steps:\n      - run: echo ok\n"
    )
    non_gyst_results, _, _, non_gyst_gates = run_audit_on_caller(non_gyst)
    non_gyst_by_check = {r.check: r for r in non_gyst_results}
    assert non_gyst_by_check["uses-shared-workflows"].status == audit.FAIL
    assert non_gyst_gates == set()


# --- documentation coverage ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "doc_relpath",
    [
        "README.md",
        "docs/wiki/Which-workflow-do-I-need.md",
        "docs/wiki/Repository-map.md",
        "docs/wiki/Getting-started.md",
        "docs/wiki/Workflow-security.md",
        "docs/wiki/Workflow-ci-gate.md",
    ],
)
def test_starter_caller_is_documented_across_readme_and_wiki(doc_relpath):
    text = (REPO / doc_relpath).read_text(encoding="utf-8")
    assert "examples/config-notes-dotfiles-caller.yml" in text, f"{doc_relpath} must reference starter caller"
    assert EM_DASH not in text, f"{doc_relpath} must not contain em dashes"
