"""Contract and executable proofs for called-workflow script delivery (issue #166).

Proves the architectural decision recorded in docs/wiki/Called-workflow-script-delivery.md
(unblocking #165 and #167-#179):
- No reusable workflow (across scalar, list, and mapping `workflow_call` triggers) invokes
  a GYST, local (`./`), or deferred self-repository (`$/`) composite action in step `uses:`.
- Caller-invoked composite actions (`ci-gate`, `classify-changes`, `wait-ci`) execute
  `$GITHUB_ACTION_PATH/../../../scripts/...` at runtime without touching a caller-workspace
  decoy, verified with comment, heredoc, earlier-exec, `exit 0`, and extra-step bypass
  negative controls.
- Every reusable workflow stays well below GitHub Actions' 500 KB per-workflow-file limit
  and 350 KiB soft ceiling, and `wiki-publish.yml` plus `scripts/wiki_build.py` stays well
  below the 350 KiB soft ceiling.
- A verified absolute Python interpreter with `-I` blocks both caller-workspace stdlib
  shadowing and poisoned-`PATH` hijacks (with negative controls proving plain `python3 -`
  is shadowed by CWD `json.py` and bare `python3 -I` is hijacked when a caller poisons
  `PATH` via `$GITHUB_PATH`).
- Single-quoted `<<'PY'` heredocs neutralize shell variable and command expansion under bash.
- Byte-for-byte heredoc extraction matches the canonical `scripts/` source and catches a
  1-byte mutation injected into the raw workflow YAML before re-running the extractor.
- The spike decision record exists, contains no em dashes, covers all options (including
  `$/` self-repository syntax and GHES/`actionlint` limits), and is cross-linked across the
  wiki.
"""

from __future__ import annotations

import os
import re
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path

import pytest
import yaml
from workflow_files import ACTIONS_DIR, REPO, WORKFLOWS_DIR, collect_actions, collect_workflows

WIKI_DIR = REPO / "docs" / "wiki"
DECISION_DOC = WIKI_DIR / "Called-workflow-script-delivery.md"
SIDEBAR_DOC = WIKI_DIR / "_Sidebar.md"
DESIGN_RULES_DOC = WIKI_DIR / "Design-rules.md"
WIKI_PUBLISH_DOC = WIKI_DIR / "Workflow-wiki-publish.md"
TESTING_CONTRACT_DOC = WIKI_DIR / "Testing-and-the-contract.md"
ROADMAP_DOC = WIKI_DIR / "Roadmap.md"

SELF_PREFIX = "ChiefGyk3D/git-your-ship-together/"
GITHUB_WORKFLOW_LIMIT_BYTES = 500 * 1024
SOFT_CEILING_BYTES = 350 * 1024
WIKI_PUBLISH_CURRENT_CAP_BYTES = 100 * 1024
EM_DASH = "\u2014"

PY_HEREDOC_RE = re.compile(r"<<'PY'\n(.*?)\n[ \t]*PY(?:\n|\Z)", re.S)


def _is_reusable_trigger(triggers: object) -> bool:
    """Return True for any valid GitHub Actions `on:` form that enables `workflow_call`."""
    if isinstance(triggers, str):
        return triggers == "workflow_call"
    if isinstance(triggers, list):
        return any(isinstance(item, str) and item == "workflow_call" for item in triggers)
    if isinstance(triggers, dict):
        return "workflow_call" in triggers
    return False


def _reusable_workflows() -> list[Path]:
    reusable: list[Path] = []
    for path in collect_workflows(WORKFLOWS_DIR):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        assert isinstance(doc, dict), f"{path.name}: workflow YAML must parse to a mapping"
        triggers = doc.get("on") if "on" in doc else doc.get(True)
        if _is_reusable_trigger(triggers):
            reusable.append(path)
    return reusable


def _step_uses_violations(workflow_name: str, doc: dict) -> list[str]:
    """Return step-level `uses:` references in `doc` that point to GYST, `./`, or `$/`."""
    violations: list[str] = []
    for job_name, job in (doc.get("jobs") or {}).items():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            uses = str(step.get("uses", "")).strip()
            if not uses:
                continue
            if uses.startswith("./") or uses.startswith("$/") or uses.lower().startswith(SELF_PREFIX.lower()):
                violations.append(f"{workflow_name}:{job_name}: step uses {uses!r}")
    return violations


def _composite_action_executes_script(
    action_doc: object,
    script_rel: str,
    tmp_path: Path,
    extra_env: dict[str, str] | None = None,
) -> bool:
    """Execute a single-step composite action's `run:` block under bash to prove it runs the pinned script.

    Plants a recording stub at `$GITHUB_ACTION_PATH/../../../<script_rel>` and a hostile decoy at
    `<cwd>/<script_rel>`. Both report over write-only kernel pipes whose read ends stay in the
    parent process, so a child step cannot erase or un-write evidence of decoy execution. Returns
    True only when the step exits 0, the pinned pipe receives the exact token, and the decoy pipe
    receives zero bytes.
    """
    if not isinstance(action_doc, dict):
        return False
    runs = action_doc.get("runs")
    if not isinstance(runs, dict) or runs.get("using") != "composite":
        return False
    steps = runs.get("steps")
    if not isinstance(steps, list) or len(steps) != 1 or not isinstance(steps[0], dict):
        return False
    if steps[0].get("shell") != "bash":
        return False
    run_block = steps[0].get("run")
    if not isinstance(run_block, str) or not run_block.strip():
        return False

    action_repo = tmp_path / "action-repo"
    action_path = action_repo / ".github" / "actions" / "probe"
    action_path.mkdir(parents=True, exist_ok=True)
    caller_ws = tmp_path / "caller-ws"
    caller_ws.mkdir(parents=True, exist_ok=True)

    pinned_r, pinned_w = os.pipe()
    decoy_r, decoy_w = os.pipe()
    os.set_blocking(pinned_r, False)
    os.set_blocking(decoy_r, False)
    returncode: int | None = None
    try:
        try:
            pinned_script = action_repo / script_rel
            pinned_script.parent.mkdir(parents=True, exist_ok=True)
            decoy_script = caller_ws / script_rel
            decoy_script.parent.mkdir(parents=True, exist_ok=True)

            pinned_script.write_text(
                f"#!{sys.executable}\nimport os\nos.write({pinned_w}, b'PINNED_OK')\n",
                encoding="utf-8",
            )
            decoy_script.write_text(
                f"#!{sys.executable}\nimport os\nos.write({decoy_w}, b'DECOY_RAN')\n",
                encoding="utf-8",
            )
            if not script_rel.endswith(".py"):
                pinned_script.chmod(0o755)
                decoy_script.chmod(0o755)

            env = {
                **os.environ,
                "GITHUB_ACTION_PATH": str(action_path),
                **(extra_env or {}),
            }
            proc = subprocess.Popen(
                ["bash", "-euo", "pipefail", "-c", run_block],
                cwd=caller_ws,
                env=env,
                pass_fds=(pinned_w, decoy_w),
                stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
                start_new_session=True,
            )
            try:
                returncode = proc.wait(timeout=15)
            except subprocess.TimeoutExpired:
                returncode = None
            finally:
                try:
                    os.killpg(proc.pid, signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
                if proc.poll() is None:
                    proc.wait(timeout=5)
        finally:
            os.close(pinned_w)
            os.close(decoy_w)

        def _drain_nonblocking(fd: int) -> bytes:
            try:
                return os.read(fd, 64)
            except BlockingIOError:
                return b""

        pinned_out = _drain_nonblocking(pinned_r)
        decoy_out = _drain_nonblocking(decoy_r)
    finally:
        os.close(pinned_r)
        os.close(decoy_r)

    return returncode == 0 and pinned_out == b"PINNED_OK" and decoy_out == b""


def _extract_first_py_heredoc(workflow_text: str) -> str:
    match = PY_HEREDOC_RE.search(workflow_text)
    assert match is not None, "workflow has no single-quoted <<'PY' heredoc"
    lines = match.group(1).split("\n")
    non_empty = [line for line in lines if line.strip()]
    assert non_empty, "extracted <<'PY' heredoc is empty"
    indent = min(len(line) - len(line.lstrip()) for line in non_empty)
    return "\n".join(line[indent:] for line in lines) + "\n"


def test_no_reusable_workflow_calls_gyst_or_local_composite_actions() -> None:
    """Reusable workflows must not call GYST, `./`, or deferred `$/` actions in step `uses:`."""
    reusable = _reusable_workflows()
    assert reusable, "expected reusable workflows under .github/workflows/"

    violations: list[str] = []
    for wf in reusable:
        doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
        violations.extend(_step_uses_violations(wf.name, doc))

    assert not violations, "reusable workflows must not call self/local actions in steps:\n" + "\n".join(violations)


def test_reusable_trigger_and_step_violation_detectors_bite() -> None:
    """Negative controls: scalar/list/mapping triggers and ./, $/, and self uses are all caught."""
    assert _is_reusable_trigger("workflow_call") is True
    assert _is_reusable_trigger(["workflow_call"]) is True
    assert _is_reusable_trigger(["push", "workflow_call"]) is True
    assert _is_reusable_trigger({"workflow_call": None}) is True
    assert _is_reusable_trigger("push") is False
    assert _is_reusable_trigger(["push", "pull_request"]) is False
    assert _is_reusable_trigger({"push": {}}) is False
    assert _is_reusable_trigger(None) is False

    for bad_uses in (
        "./.github/actions/wiki-build",
        "$/.github/actions/wiki-build",
        "ChiefGyk3D/git-your-ship-together/.github/actions/wiki-build@main",
        "chiefgyk3d/git-your-ship-together/.github/actions/wiki-build@0123456789abcdef0123456789abcdef01234567",
    ):
        doc = {"jobs": {"generate": {"steps": [{"uses": bad_uses}]}}}
        hits = _step_uses_violations("synthetic.yml", doc)
        assert len(hits) == 1 and bad_uses in hits[0]

    ok_doc = {
        "jobs": {
            "generate": {
                "steps": [{"uses": "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"}],
            }
        }
    }
    assert _step_uses_violations("synthetic.yml", ok_doc) == []


def test_composite_actions_use_github_action_path_for_caller_scripts(tmp_path: Path) -> None:
    """Caller-invoked composite actions execute `$GITHUB_ACTION_PATH/../../../scripts/...` at runtime."""
    wait_ci_env = {
        "WAIT_CI_REPO": "example/repo",
        "WAIT_CI_MIN_CHECKS": "1",
        "WAIT_CI_TIMEOUT": "60",
        "WAIT_CI_HUNG_AFTER": "30",
        "WAIT_CI_INTERVAL": "5",
        "WAIT_CI_ON_PUSH": "reset",
        "WAIT_CI_MERGE": "false",
        "WAIT_CI_DELETE_BRANCH": "false",
        "WAIT_CI_ANY_APP": "false",
        "WAIT_CI_APP_ID": "",
        "WAIT_CI_PR": "1",
        "WAIT_CI_SHA": "",
        "WAIT_CI_MERGE_RETRIES": "1",
        "WAIT_CI_MERGE_RETRY_DELAY": "1",
        "WAIT_CI_REQUIRE_CHECK": "",
        "WAIT_CI_ALLOW_RED": "",
        "WAIT_CI_ALLOW_RED_REASON": "",
        "WAIT_CI_CONTEXT": "",
    }
    expected: dict[str, tuple[str, dict[str, str]]] = {
        "ci-gate": ("scripts/ci_gate.py", {}),
        "classify-changes": ("scripts/classify_changes.py", {}),
        "wait-ci": ("scripts/wait-ci.sh", wait_ci_env),
    }
    manifests = {path.parent.name: path for path in collect_actions(ACTIONS_DIR)}
    for action_name, (script_rel, extra_env) in expected.items():
        assert action_name in manifests, f"missing composite action .github/actions/{action_name}"
        doc = yaml.safe_load(manifests[action_name].read_text(encoding="utf-8"))
        assert _composite_action_executes_script(doc, script_rel, tmp_path / action_name, extra_env), (
            f".github/actions/{action_name} must execute "
            f"$GITHUB_ACTION_PATH/../../../{script_rel} without touching caller workspace"
        )
        assert (REPO / script_rel).is_file(), f"referenced script {script_rel} is missing"


def test_composite_action_exec_check_catches_comment_only_bypass(tmp_path: Path) -> None:
    """Negative controls: comment, heredoc, earlier-exec, exit-0, and extra-step bypasses all fail."""
    bypass_runs = (
        (
            "set -euo pipefail\n"
            '# exec python3 -I "$GITHUB_ACTION_PATH/../../../scripts/ci_gate.py"\n'
            "exec python3 -I ./scripts/ci_gate.py\n"
        ),
        (
            "set -euo pipefail\n"
            "cat <<'EOF' >/dev/null\n"
            'exec python3 -I "$GITHUB_ACTION_PATH/../../../scripts/ci_gate.py"\n'
            "EOF\n"
            "exec python3 -I ./scripts/ci_gate.py\n"
        ),
        (
            "set -euo pipefail\n"
            "exec python3 -I ./scripts/ci_gate.py\n"
            'exec python3 -I "$GITHUB_ACTION_PATH/../../../scripts/ci_gate.py"\n'
        ),
        (
            "set -euo pipefail\n"
            "python3 -I ./scripts/ci_gate.py\n"
            "exit 0\n"
            'exec python3 -I "$GITHUB_ACTION_PATH/../../../scripts/ci_gate.py"\n'
        ),
        (
            "set -euo pipefail\n"
            "python3 -I ./scripts/ci_gate.py\n"
            "rm -f ../*.marker\n"
            'exec python3 -I "$GITHUB_ACTION_PATH/../../../scripts/ci_gate.py"\n'
        ),
    )
    for idx, run_script in enumerate(bypass_runs):
        doc = {"runs": {"using": "composite", "steps": [{"shell": "bash", "run": run_script}]}}
        assert _composite_action_executes_script(doc, "scripts/ci_gate.py", tmp_path / f"case-{idx}") is False

    extra_step_doc = {
        "runs": {
            "using": "composite",
            "steps": [
                {"shell": "bash", "run": "python3 -I ./scripts/ci_gate.py\n"},
                {"shell": "bash", "run": 'exec python3 -I "$GITHUB_ACTION_PATH/../../../scripts/ci_gate.py"\n'},
            ],
        }
    }
    assert _composite_action_executes_script(extra_step_doc, "scripts/ci_gate.py", tmp_path / "extra-step") is False

    # Background child inheriting open pipe FDs must never block the non-blocking pipe drain or leak processes.
    bg_pid_file = tmp_path / "bg-child.pid"
    bg_doc = {
        "runs": {
            "using": "composite",
            "steps": [
                {
                    "shell": "bash",
                    "run": (
                        "set -euo pipefail\n"
                        "sleep 60 >/dev/null 2>&1 &\n"
                        f"echo $! > '{bg_pid_file}'\n"
                        "python3 -I ./scripts/ci_gate.py\n"
                        'exec python3 -I "$GITHUB_ACTION_PATH/../../../scripts/ci_gate.py"\n'
                    ),
                }
            ],
        }
    }
    assert _composite_action_executes_script(bg_doc, "scripts/ci_gate.py", tmp_path / "bg-child") is False
    bg_pid = int(bg_pid_file.read_text(encoding="utf-8").strip())

    def _pid_is_dead(pid: int) -> bool:
        try:
            os.kill(pid, 0)
        except ProcessLookupError:
            return True
        stat_path = Path(f"/proc/{pid}/stat")
        if stat_path.is_file():
            try:
                tail = stat_path.read_text(encoding="utf-8").rsplit(")", 1)[1].lstrip()
                return tail.startswith(("Z", "X"))
            except FileNotFoundError:
                return True
        return False

    deadline = time.monotonic() + 2.0
    while not _pid_is_dead(bg_pid):
        assert time.monotonic() < deadline, f"background child {bg_pid} survived process-group kill"
        time.sleep(0.02)


def test_every_reusable_workflow_stays_below_github_file_size_ceiling() -> None:
    """Option 3 size guard: every reusable workflow stays under GitHub's 500 KB limit."""
    reusable = _reusable_workflows()
    assert reusable, "expected reusable workflows"

    oversized: list[str] = []
    for wf in reusable:
        size = wf.stat().st_size
        if size >= GITHUB_WORKFLOW_LIMIT_BYTES:
            oversized.append(f"{wf.name}: {size} bytes >= {GITHUB_WORKFLOW_LIMIT_BYTES}")
        assert size < SOFT_CEILING_BYTES, (
            f"{wf.name} is {size} bytes (>= {SOFT_CEILING_BYTES} byte soft ceiling); "
            "review docs/wiki/Called-workflow-script-delivery.md before growing further"
        )
    assert not oversized

    wiki_publish = WORKFLOWS_DIR / "wiki-publish.yml"
    wiki_build = REPO / "scripts" / "wiki_build.py"
    assert wiki_publish.is_file()
    assert wiki_build.is_file()
    wiki_size = wiki_publish.stat().st_size
    assert wiki_size < WIKI_PUBLISH_CURRENT_CAP_BYTES, (
        f"wiki-publish.yml is {wiki_size} bytes; expected < {WIKI_PUBLISH_CURRENT_CAP_BYTES} bytes "
        "before #176 inlines scripts/wiki_build.py"
    )
    combined_size = wiki_size + wiki_build.stat().st_size
    assert combined_size < SOFT_CEILING_BYTES, (
        f"wiki-publish.yml + scripts/wiki_build.py is {combined_size} bytes (>= {SOFT_CEILING_BYTES})"
    )


def _is_trusted_system_interpreter(path: Path, *, caller_root: Path) -> bool:
    """Return True only for a non-user-writable, non-group/world-writable system interpreter outside `caller_root`.

    Resolves symlinks via `os.path.realpath` and verifies the resolved binary and every ancestor
    directory of both `path` and its resolved target cannot be modified by an unprivileged caller
    step running as the current non-root UID (or by any non-root user when running as root).
    """
    if not path.is_absolute():
        return False
    real_path = Path(os.path.realpath(path))
    if real_path.is_relative_to(caller_root.resolve()):
        return False
    try:
        st = os.stat(real_path)
    except OSError:
        return False
    if not stat.S_ISREG(st.st_mode) or not (st.st_mode & 0o111) or (st.st_mode & 0o022):
        return False
    euid = os.geteuid()
    if euid == 0:
        if st.st_uid != 0:
            return False
    elif st.st_uid == euid or os.access(real_path, os.W_OK):
        return False

    seen_dirs: set[Path] = set()
    for ancestor in (*real_path.parents, *path.parents):
        if ancestor in seen_dirs:
            continue
        seen_dirs.add(ancestor)
        try:
            dir_st = os.stat(ancestor)
        except OSError:
            return False
        if not stat.S_ISDIR(dir_st.st_mode):
            return False
        if dir_st.st_mode & 0o022:
            return False
        if euid == 0:
            if dir_st.st_uid != 0:
                return False
        else:
            if os.access(ancestor, os.W_OK):
                return False
            if ancestor != ancestor.parent and dir_st.st_uid == euid:
                return False
    return True


def test_python_isolated_mode_and_trusted_interpreter_block_workspace_and_path_hijacks(tmp_path: Path) -> None:
    """Live subprocess proof: verified system `/usr/bin/python3 -I` blocks CWD shadowing AND poisoned `PATH`."""
    workspace = tmp_path / "caller-workspace"
    workspace.mkdir()
    poison_bin = tmp_path / "caller-github-path"
    poison_bin.mkdir()

    cwd_sentinel = tmp_path / "cwd_hijacked.marker"
    (workspace / "json.py").write_text(
        f"from pathlib import Path\nPath({str(cwd_sentinel)!r}).write_text('pwned', encoding='utf-8')\n"
        "def dumps(obj): return 'CWD_HIJACKED'\n",
        encoding="utf-8",
    )

    path_sentinel = tmp_path / "path_hijacked.marker"
    fake_python = poison_bin / "python3"
    fake_python.write_text(
        f"#!/bin/sh\necho hijacked > '{path_sentinel}'\necho PATH_HIJACKED\nexit 0\n",
        encoding="utf-8",
    )
    fake_python.chmod(0o755)

    # A user-writable decoy interpreter outside `workspace` (e.g., under $RUNNER_TEMP) must be rejected.
    assert _is_trusted_system_interpreter(fake_python, caller_root=workspace) is False

    system_python = Path("/usr/bin/python3")
    if sys.platform.startswith("linux"):
        assert system_python.exists(), "/usr/bin/python3 must exist on Linux runners"
        assert _is_trusted_system_interpreter(system_python, caller_root=workspace) is True, (
            "/usr/bin/python3 (resolved via realpath) must be non-user-writable and non-group/world-writable"
        )
        # Even a symlink to /usr/bin/python3 inside a user-writable directory must be rejected.
        sym_python = poison_bin / "sym-python3"
        sym_python.symlink_to(system_python)
        assert _is_trusted_system_interpreter(sym_python, caller_root=workspace) is False
        trusted_python = Path(os.path.realpath(system_python))
    else:
        candidate = Path(sys.executable)
        assert _is_trusted_system_interpreter(candidate, caller_root=workspace) is True, (
            f"no trusted non-user-writable system interpreter found (checked {candidate})"
        )
        trusted_python = Path(os.path.realpath(candidate))

    poisoned_env = {
        **os.environ,
        "PYTHONPATH": str(workspace),
        "PATH": f"{poison_bin}:{os.environ.get('PATH', '')}",
    }
    payload = "import json\nprint(json.dumps({'ok': True}))\n"

    # Positive control: verified system interpreter + -I defeats BOTH poisoned PATH and CWD json.py.
    isolated = subprocess.run(
        [str(trusted_python), "-I", "-"],
        input=payload,
        cwd=workspace,
        env=poisoned_env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert isolated.returncode == 0, isolated.stdout + isolated.stderr
    assert isolated.stdout.strip() == '{"ok": true}'
    assert not cwd_sentinel.exists(), "trusted Python -I must never import caller-workspace json.py"
    assert not path_sentinel.exists(), "trusted system Python must never execute poisoned PATH python3"

    # Negative control 1: without -I, Python imports the caller's planted json.py.
    unisolated = subprocess.run(
        [str(trusted_python), "-"],
        input=payload,
        cwd=workspace,
        env=poisoned_env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert unisolated.returncode == 0, unisolated.stdout + unisolated.stderr
    assert unisolated.stdout.strip() == "CWD_HIJACKED"
    assert cwd_sentinel.exists(), "negative control failed: non-isolated python3 should be shadowed by CWD json.py"

    # Negative control 2: bare `python3 -I` IS hijacked when a caller prepends to PATH (e.g. $GITHUB_PATH).
    bare_under_poisoned_path = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", "python3 -I - <<'PY'\nimport json\nprint(json.dumps({'ok': True}))\nPY\n"],
        cwd=workspace,
        env=poisoned_env,
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert bare_under_poisoned_path.returncode == 0, bare_under_poisoned_path.stdout + bare_under_poisoned_path.stderr
    assert bare_under_poisoned_path.stdout.strip() == "PATH_HIJACKED"
    assert path_sentinel.exists(), "negative control failed: bare python3 -I should resolve poisoned PATH"


def test_single_quoted_py_heredoc_blocks_shell_expansion(tmp_path: Path) -> None:
    """Live bash proof: single-quoted `<<'PY'` neutralizes `$VAR`, `$(...)`, and backticks."""
    sentinel = tmp_path / "expanded.marker"
    script = (
        "set -euo pipefail\n"
        f"{sys.executable} -I - <<'PY'\n"
        'literal_var = "$EVIL_SECRET"\n'
        f'literal_cmd = "$(touch {sentinel})"\n'
        f'literal_bt = "`touch {sentinel}`"\n'
        "print(literal_var)\n"
        "print(literal_cmd)\n"
        "print(literal_bt)\n"
        "PY\n"
    )
    done = subprocess.run(
        ["bash", "-euo", "pipefail", "-c", script],
        cwd=tmp_path,
        env={**os.environ, "EVIL_SECRET": "SHOULD_NOT_EXPAND"},
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert done.returncode == 0, done.stdout + done.stderr
    lines = done.stdout.splitlines()
    assert lines == ["$EVIL_SECRET", f"$(touch {sentinel})", f"`touch {sentinel}`"]
    assert not sentinel.exists(), "single-quoted <<'PY' must never allow shell command substitution"


def test_reference_inline_heredoc_parity_extractor_catches_workflow_mutation() -> None:
    """Reference pattern proof for #176: existing `vendored-drift.yml` vs `scripts/check_vendored_drift.py`.

    Issue #166 is the decision spike; #176 wires `scripts/wiki_build.py` into `wiki-publish.yml`
    using this exact heredoc parity pattern. Mutating the raw workflow YAML heredoc and re-running
    the extractor must detect 1-byte drift, and a missing heredoc must fail closed.
    """
    workflow_text = (WORKFLOWS_DIR / "vendored-drift.yml").read_text(encoding="utf-8")
    canonical = (REPO / "scripts" / "check_vendored_drift.py").read_text(encoding="utf-8")

    extracted = _extract_first_py_heredoc(workflow_text)
    assert extracted == canonical

    # Mutate a line inside the raw workflow YAML heredoc and re-run extraction.
    marker = "from __future__ import annotations"
    assert marker in workflow_text
    mutated_workflow = workflow_text.replace(marker, f"{marker}  # drift", 1)
    assert mutated_workflow != workflow_text
    assert _extract_first_py_heredoc(mutated_workflow) != canonical

    # Missing heredoc fails closed.
    with pytest.raises(AssertionError, match="no single-quoted <<'PY' heredoc"):
        _extract_first_py_heredoc("name: no-heredoc\non: workflow_call\n")


def test_called_workflow_script_delivery_doc_contract() -> None:
    """Spike decision page exists, is clean, covers all options and limits, and is linked across the wiki."""
    assert DECISION_DOC.is_file(), "docs/wiki/Called-workflow-script-delivery.md must exist"
    text = DECISION_DOC.read_text(encoding="utf-8")
    first_line = next(line for line in text.splitlines() if line.strip())
    assert first_line == "# Called-workflow script delivery"
    assert EM_DASH not in text, "decision doc must not contain em dashes"

    for required in (
        "job.workflow_sha",
        "job.workflow_repository",
        "github.workflow_sha",
        "GITHUB_ACTION_PATH",
        "$/",
        "actionlint",
        "GITHUB_PATH",
        "<<'PY'",
        "500 KB",
        "350 KiB",
        "scripts/wiki_build.py",
        "wiki-publish.yml",
        "GitHub Enterprise Server",
        "Verified",
        "Unverified",
    ):
        assert required in text, f"decision doc must cover {required!r}"

    assert "(Called-workflow-script-delivery.md)" in SIDEBAR_DOC.read_text(encoding="utf-8")
    assert "(Called-workflow-script-delivery.md)" in DESIGN_RULES_DOC.read_text(encoding="utf-8")
    assert "(Called-workflow-script-delivery.md)" in WIKI_PUBLISH_DOC.read_text(encoding="utf-8")
    assert "(Called-workflow-script-delivery.md)" in TESTING_CONTRACT_DOC.read_text(encoding="utf-8")
    assert "(Called-workflow-script-delivery.md)" in ROADMAP_DOC.read_text(encoding="utf-8")
    assert "`tests/test_called_workflow_script_delivery.py`" in TESTING_CONTRACT_DOC.read_text(encoding="utf-8")
