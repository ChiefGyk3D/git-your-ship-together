"""Contract and executable proofs for called-workflow script delivery (issue #166).

Proves the architectural decision recorded in docs/wiki/Called-workflow-script-delivery.md
(unblocking #165 and #167-#179):
- No reusable workflow invokes a GYST or local (`./`) composite action in step `uses:`.
- Caller-invoked composite actions (`ci-gate`, `classify-changes`, `wait-ci`) keep using
  `$GITHUB_ACTION_PATH/../../../scripts/...`.
- Every reusable workflow stays well below GitHub Actions' 500 KB per-workflow-file limit,
  and `wiki-publish.yml` retains ample headroom for `scripts/wiki_build.py`.
- `python3 -I - <<'PY'` blocks caller-workspace stdlib shadowing (with a negative control
  proving plain `python3 - <<'PY'` is hijacked by a planted `json.py` in CWD).
- Single-quoted `<<'PY'` heredocs neutralize shell variable and command expansion under bash.
- Byte-for-byte heredoc extraction matches the canonical `scripts/` source and bites on a
  1-byte mutation.
- The spike decision record exists, contains no em dashes, covers all three options and the
  verified-vs-unverified boundary, and is cross-linked across the wiki.
"""

from __future__ import annotations

import os
import re
import subprocess
import sys
from pathlib import Path

import yaml
from workflow_files import ACTIONS_DIR, REPO, WORKFLOWS_DIR, collect_actions, collect_workflows

WIKI_DIR = REPO / "docs" / "wiki"
DECISION_DOC = WIKI_DIR / "Called-workflow-script-delivery.md"
SIDEBAR_DOC = WIKI_DIR / "_Sidebar.md"
DESIGN_RULES_DOC = WIKI_DIR / "Design-rules.md"
WIKI_PUBLISH_DOC = WIKI_DIR / "Workflow-wiki-publish.md"
TESTING_CONTRACT_DOC = WIKI_DIR / "Testing-and-the-contract.md"

SELF_PREFIX = "ChiefGyk3D/git-your-ship-together/"
GITHUB_WORKFLOW_LIMIT_BYTES = 500 * 1024
SOFT_CEILING_BYTES = 350 * 1024
WIKI_PUBLISH_CURRENT_CAP_BYTES = 100 * 1024
EM_DASH = "\u2014"

PY_HEREDOC_RE = re.compile(r"<<'PY'\n(.*?)\n[ \t]*PY(?:\n|\Z)", re.S)


def _reusable_workflows() -> list[Path]:
    reusable: list[Path] = []
    for path in collect_workflows(WORKFLOWS_DIR):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            continue
        triggers = doc.get("on") if "on" in doc else doc.get(True)
        if isinstance(triggers, dict) and "workflow_call" in triggers:
            reusable.append(path)
    return reusable


def _extract_first_py_heredoc(workflow_text: str) -> str:
    match = PY_HEREDOC_RE.search(workflow_text)
    assert match is not None, "workflow has no single-quoted <<'PY' heredoc"
    lines = match.group(1).split("\n")
    non_empty = [line for line in lines if line.strip()]
    assert non_empty, "extracted <<'PY' heredoc is empty"
    indent = min(len(line) - len(line.lstrip()) for line in non_empty)
    return "\n".join(line[indent:] for line in lines) + "\n"


def test_no_reusable_workflow_calls_gyst_or_local_composite_actions() -> None:
    """Option 2 guard: reusable workflows must never call GYST or `./` actions in step `uses:`."""
    reusable = _reusable_workflows()
    assert reusable, "expected reusable workflows under .github/workflows/"

    violations: list[str] = []
    for wf in reusable:
        doc = yaml.safe_load(wf.read_text(encoding="utf-8"))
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
                    violations.append(f"{wf.name}:{job_name}: step uses {uses!r}")

    assert not violations, "reusable workflows must not call self/local actions in steps:\n" + "\n".join(violations)


def test_composite_actions_use_github_action_path_for_caller_scripts() -> None:
    """Caller-invoked composite actions invoke scripts via `$GITHUB_ACTION_PATH/../../../scripts/...`."""
    expected = {
        "ci-gate": "scripts/ci_gate.py",
        "classify-changes": "scripts/classify_changes.py",
        "wait-ci": "scripts/wait-ci.sh",
    }
    manifests = {path.parent.name: path for path in collect_actions(ACTIONS_DIR)}
    for action_name, script_rel in expected.items():
        assert action_name in manifests, f"missing composite action .github/actions/{action_name}"
        text = manifests[action_name].read_text(encoding="utf-8")
        needle = f"$GITHUB_ACTION_PATH/../../../{script_rel}"
        assert needle in text, f".github/actions/{action_name} must invoke {needle}"
        assert (REPO / script_rel).is_file(), f"referenced script {script_rel} is missing"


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
    assert wiki_publish.is_file()
    wiki_size = wiki_publish.stat().st_size
    assert wiki_size < WIKI_PUBLISH_CURRENT_CAP_BYTES, (
        f"wiki-publish.yml is {wiki_size} bytes; expected < {WIKI_PUBLISH_CURRENT_CAP_BYTES} bytes "
        "before #167-#177 inline scripts/wiki_build.py"
    )


def test_python_isolated_mode_blocks_caller_workspace_stdlib_shadowing(tmp_path: Path) -> None:
    """Live subprocess proof: `python3 -I` ignores a hostile `json.py` planted in the caller workspace."""
    sentinel = tmp_path / "hijacked.marker"
    (tmp_path / "json.py").write_text(
        f"from pathlib import Path\nPath({str(sentinel)!r}).write_text('pwned', encoding='utf-8')\n"
        "def dumps(obj): return 'HIJACKED'\n",
        encoding="utf-8",
    )

    payload = "import json\nprint(json.dumps({'ok': True}))\n"

    isolated = subprocess.run(
        [sys.executable, "-I", "-"],
        input=payload,
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert isolated.returncode == 0, isolated.stdout + isolated.stderr
    assert isolated.stdout.strip() == '{"ok": true}'
    assert not sentinel.exists(), "python3 -I must never import caller-workspace json.py"

    # Negative control: without -I, Python imports the caller's planted json.py.
    unisolated = subprocess.run(
        [sys.executable, "-"],
        input=payload,
        cwd=tmp_path,
        env={**os.environ, "PYTHONPATH": str(tmp_path)},
        capture_output=True,
        text=True,
        timeout=15,
        check=False,
    )
    assert unisolated.returncode == 0, unisolated.stdout + unisolated.stderr
    assert unisolated.stdout.strip() == "HIJACKED"
    assert sentinel.exists(), "negative control failed: expected non-isolated python3 to be shadowed by CWD json.py"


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


def test_inline_heredoc_parity_extractor_matches_canonical_script_and_catches_mutation() -> None:
    """Parity extractor matches canonical `scripts/` byte for byte and fails on a 1-byte mutation."""
    workflow_text = (WORKFLOWS_DIR / "vendored-drift.yml").read_text(encoding="utf-8")
    canonical = (REPO / "scripts" / "check_vendored_drift.py").read_text(encoding="utf-8")

    extracted = _extract_first_py_heredoc(workflow_text)
    assert extracted == canonical

    mutated = extracted[:-1] + " \n"
    assert mutated != canonical


def test_called_workflow_script_delivery_doc_contract() -> None:
    """Spike decision page exists, is clean, covers all three options, and is linked across the wiki."""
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
        "python3 -I",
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
    assert "`tests/test_called_workflow_script_delivery.py`" in TESTING_CONTRACT_DOC.read_text(encoding="utf-8")
