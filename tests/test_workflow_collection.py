"""Shared workflow and composite-action collectors and mutation proofs (issue #414).

GitHub Actions executes both `.yml` and `.yaml` workflows under `.github/workflows/` and both
`action.yml` and `action.yaml` composite actions at any depth. Every test guard uses the shared
helpers in `tests/workflow_files.py`; the mutation tests below plant synthetic `.yaml` workflows
and `action.yaml` actions in `tmp_path` and verify each guard catches them.
"""

from __future__ import annotations

import ast
import os
import re

import pytest
import test_action_manifests
import test_egress_policy
import test_fetch_release
import test_new_repo
import test_project_sync_wrapper
import test_pypi_publish_direct
import test_sbom
import test_upstream_sync
import test_workflows
import yaml
from workflow_files import (
    ACTIONS_DIR,
    REPO,
    SKIP_DIRS,
    WORKFLOWS_DIR,
    collect_actions,
    collect_repo_workflows_and_actions,
    collect_workflows,
)

# --- shared collector unit tests -----------------------------------------------------------------


def test_collect_workflows_collects_both_extensions_and_ignores_non_regular_entries(tmp_path):
    outside = tmp_path / "outside"
    wf = tmp_path / "workflows"
    outside.mkdir()
    wf.mkdir()

    (outside / "escape.yaml").write_text("on: push\n")
    (wf / "b.yaml").write_text("on: push\n")
    (wf / "a.yml").write_text("on: push\n")
    (wf / "c.YAML").write_text("on: push\n")
    (wf / "d.YML").write_text("on: push\n")
    (wf / "README.md").write_text("not a workflow\n")
    (wf / "notes.yml.bak").write_text("not a workflow\n")
    (wf / "nested").mkdir()
    (wf / "nested" / "hidden.yaml").write_text("on: push\n")
    (wf / "dir.yaml").mkdir()
    (wf / "escape-link.yaml").symlink_to(outside / "escape.yaml")
    (wf / "internal-link.yaml").symlink_to(wf / "a.yml")
    (wf / "broken-link.yaml").symlink_to(wf / "missing.yaml")
    (wf / "loop.yaml").symlink_to(wf / "loop.yaml")
    if hasattr(os, "mkfifo"):
        os.mkfifo(wf / "pipe.yaml")

    got = collect_workflows(wf)
    assert got == [wf / "a.yml", wf / "b.yaml", wf / "c.YAML", wf / "d.YML"]


def test_collect_workflows_fails_closed_on_missing_nondir_or_symlinked_root(tmp_path):
    missing = tmp_path / "missing"
    with pytest.raises(FileNotFoundError):
        collect_workflows(missing)
    assert collect_workflows(missing, missing_ok=True) == []

    regular = tmp_path / "not-a-dir.yaml"
    regular.write_text("on: push\n")
    with pytest.raises(NotADirectoryError):
        collect_workflows(regular)

    real_dir = tmp_path / "real"
    real_dir.mkdir()
    (real_dir / "ok.yaml").write_text("on: push\n")
    link_dir = tmp_path / "link"
    link_dir.symlink_to(real_dir, target_is_directory=True)
    with pytest.raises(ValueError, match="symlinked directory"):
        collect_workflows(link_dir)

    broken_link = tmp_path / "broken-dir"
    broken_link.symlink_to(tmp_path / "does-not-exist", target_is_directory=True)
    with pytest.raises(ValueError, match="symlinked directory"):
        collect_workflows(broken_link, missing_ok=True)


def test_collect_actions_collects_both_spellings_at_any_depth_and_skips_unsafe_entries(tmp_path):
    outside = tmp_path / "outside"
    root = tmp_path / "actions"
    outside.mkdir()
    root.mkdir()
    (outside / "action.yaml").write_text("runs:\n  using: composite\n")

    (root / "action.yml").write_text("runs:\n  using: composite\n")
    (root / "one").mkdir()
    (root / "one" / "action.yaml").write_text("runs:\n  using: composite\n")
    (root / "deep" / "nested").mkdir(parents=True)
    (root / "deep" / "nested" / "action.yml").write_text("runs:\n  using: composite\n")
    (root / "upper").mkdir()
    (root / "upper" / "Action.YAML").write_text("runs:\n  using: composite\n")
    (root / "not-an-action").mkdir()
    (root / "not-an-action" / "other.yaml").write_text("runs:\n  using: composite\n")
    (root / "dir-named").mkdir()
    (root / "dir-named" / "action.yaml").mkdir()

    for skipped in (".git", "__pycache__", ".venv", "node_modules"):
        d = root / skipped / "x"
        d.mkdir(parents=True)
        (d / "action.yaml").write_text("runs:\n  using: composite\n")

    (root / "escape-dir").symlink_to(outside, target_is_directory=True)
    (root / "loop-dir").symlink_to(root, target_is_directory=True)
    (root / "escape-file").mkdir()
    (root / "escape-file" / "action.yaml").symlink_to(outside / "action.yaml")
    (root / "internal-link").mkdir()
    (root / "internal-link" / "action.yaml").symlink_to(root / "action.yml")
    (root / "broken-link").mkdir()
    (root / "broken-link" / "action.yaml").symlink_to(root / "does-not-exist")
    if hasattr(os, "mkfifo"):
        fifo_dir = root / "fifo-dir"
        fifo_dir.mkdir()
        os.mkfifo(fifo_dir / "action.yaml")

    # Default collect_actions does NOT prune directory names (e.g. node_modules under .github/actions/).
    got_all = collect_actions(root)
    assert [p.relative_to(root).as_posix() for p in got_all] == [
        ".git/x/action.yaml",
        ".venv/x/action.yaml",
        "__pycache__/x/action.yaml",
        "action.yml",
        "deep/nested/action.yml",
        "node_modules/x/action.yaml",
        "one/action.yaml",
        "upper/Action.YAML",
    ]
    # Repo-wide scans opt in to skip_dirs=SKIP_DIRS.
    got_filtered = collect_actions(root, skip_dirs=SKIP_DIRS)
    assert [p.relative_to(root).as_posix() for p in got_filtered] == [
        "action.yml",
        "deep/nested/action.yml",
        "one/action.yaml",
        "upper/Action.YAML",
    ]


def test_collect_actions_and_repo_collector_never_skip_node_modules_under_dotgithub_actions(tmp_path):
    """Daybreak R1 finding 1: a composite action under .github/actions/node_modules/... is still invocable."""
    repo = tmp_path / "repo"
    act = repo / ".github" / "actions" / "node_modules" / "publish"
    act.mkdir(parents=True)
    bad_action = act / "action.yaml"
    bad_action.write_text("runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n")
    # Repo-root node_modules is still skipped by repo-wide collection.
    repo_nm = repo / "node_modules" / "pkg"
    repo_nm.mkdir(parents=True)
    (repo_nm / "action.yaml").write_text("runs:\n  using: composite\n  steps:\n    - uses: actions/checkout@v4\n")

    seen_actions = collect_actions(repo / ".github" / "actions", confine_to=repo)
    assert seen_actions == [bad_action]
    assert any("not a commit SHA" in h for h in test_workflows.pin_violations(bad_action, root=repo))

    seen_repo = collect_repo_workflows_and_actions(repo)
    assert seen_repo == [bad_action]


def test_collectors_refuse_symlinked_dotgithub_or_intermediate_ancestors(tmp_path):
    """Daybreak R1 finding 2: a symlinked .github ancestor or confined intermediate directory fails closed."""
    outside = tmp_path / "outside"
    (outside / "workflows").mkdir(parents=True)
    (outside / "workflows" / "ci.yaml").write_text("on: push\n")
    (outside / "actions" / "x").mkdir(parents=True)
    (outside / "actions" / "x" / "action.yaml").write_text("runs:\n  using: composite\n")

    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".github").symlink_to(outside, target_is_directory=True)

    with pytest.raises(ValueError, match="symlinked directory"):
        collect_workflows(repo / ".github" / "workflows")
    with pytest.raises(ValueError, match="symlinked directory"):
        collect_workflows(repo / ".github" / "workflows", missing_ok=True)
    with pytest.raises(ValueError, match="symlinked directory"):
        collect_actions(repo / ".github" / "actions")
    with pytest.raises(ValueError, match="symlinked directory"):
        collect_actions(repo / ".github" / "actions", missing_ok=True)
    with pytest.raises(ValueError, match="symlinked directory"):
        collect_actions(repo / ".github" / "actions" / "x")

    # Symlinked ancestor ABOVE .github (Daybreak R2 finding R1-2b) fails closed even without confine_to.
    ext_repo = tmp_path / "ext_repo"
    (ext_repo / ".github" / "workflows").mkdir(parents=True)
    (ext_repo / ".github" / "workflows" / "ext.yaml").write_text("on: push\n")
    (ext_repo / ".github" / "actions" / "ext").mkdir(parents=True)
    (ext_repo / ".github" / "actions" / "ext" / "action.yaml").write_text("runs:\n  using: composite\n")
    repo_link = tmp_path / "repo_link"
    repo_link.symlink_to(ext_repo, target_is_directory=True)
    with pytest.raises(ValueError, match="symlinked directory"):
        collect_actions(repo_link / ".github" / "actions")
    with pytest.raises(ValueError, match="symlinked directory"):
        collect_workflows(repo_link / ".github" / "workflows")
    with pytest.raises(ValueError, match="symlinked directory"):
        collect_repo_workflows_and_actions(repo_link)

    # Arbitrary intermediate symlink with explicit confine_to fails closed too.
    repo2 = tmp_path / "repo2"
    repo2.mkdir()
    (repo2 / "sub").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="symlinked directory"):
        collect_workflows(repo2 / "sub" / "workflows", confine_to=repo2)
    with pytest.raises(ValueError, match="symlinked directory"):
        collect_actions(repo2 / "sub" / "actions", confine_to=repo2)
    with pytest.raises(ValueError, match="parent traversal"):
        collect_workflows(repo2 / "sub" / ".." / "outside" / "workflows", confine_to=repo2)


def test_collect_actions_fails_closed_on_missing_nondir_or_symlinked_root(tmp_path):
    missing = tmp_path / "missing"
    with pytest.raises(FileNotFoundError):
        collect_actions(missing)
    assert collect_actions(missing, missing_ok=True) == []

    regular = tmp_path / "file"
    regular.write_text("x\n")
    with pytest.raises(NotADirectoryError):
        collect_actions(regular)

    real_dir = tmp_path / "real"
    real_dir.mkdir()
    link = tmp_path / "link"
    link.symlink_to(real_dir, target_is_directory=True)
    with pytest.raises(ValueError, match="symlinked directory"):
        collect_actions(link)


def test_collect_repo_workflows_and_actions_combines_and_deduplicates(tmp_path):
    wf = tmp_path / ".github" / "workflows"
    act = tmp_path / ".github" / "actions" / "helper"
    ext = tmp_path / "tools" / "custom"
    for d in (wf, act, ext):
        d.mkdir(parents=True)
    (wf / "ci.yaml").write_text("on: push\n")
    (wf / "action.yaml").write_text("on: push\n")  # matches both; must appear once
    (act / "action.yaml").write_text("runs:\n  using: composite\n")
    (ext / "action.yml").write_text("runs:\n  using: composite\n")

    got = collect_repo_workflows_and_actions(tmp_path)
    assert [p.relative_to(tmp_path).as_posix() for p in got] == [
        ".github/actions/helper/action.yaml",
        ".github/workflows/action.yaml",
        ".github/workflows/ci.yaml",
        "tools/custom/action.yml",
    ]


def test_collect_repo_workflows_and_actions_refuses_symlinked_dotgithub_workflows_or_actions(tmp_path):
    """Daybreak R2 finding R1-2a: symlinked .github, .github/workflows, or .github/actions fails closed."""
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "evil.yaml").write_text("on: push\n")
    (outside / "action.yaml").write_text("runs:\n  using: composite\n")

    repo_a = tmp_path / "repo_a"
    repo_a.mkdir()
    (repo_a / ".github").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="symlinked directory"):
        collect_repo_workflows_and_actions(repo_a)

    repo_b = tmp_path / "repo_b"
    (repo_b / ".github").mkdir(parents=True)
    (repo_b / ".github" / "workflows").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="symlinked directory"):
        collect_repo_workflows_and_actions(repo_b)

    repo_c = tmp_path / "repo_c"
    (repo_c / ".github").mkdir(parents=True)
    (repo_c / ".github" / "actions").symlink_to(outside, target_is_directory=True)
    with pytest.raises(ValueError, match="symlinked directory"):
        collect_repo_workflows_and_actions(repo_c)


def test_real_repository_collectors_find_workflows_and_actions():
    workflows = collect_workflows(WORKFLOWS_DIR)
    actions = collect_actions(ACTIONS_DIR)
    assert len(workflows) >= 35
    assert len(actions) >= 5
    assert workflows == test_workflows.WORKFLOW_FILES
    assert actions == test_workflows.ACTION_FILES
    assert workflows == test_fetch_release.WORKFLOW_FILES
    assert actions == test_fetch_release.ACTION_FILES
    assert actions == test_action_manifests.MANIFESTS
    assert workflows == test_egress_policy.WORKFLOWS


# --- mutation tests: planted .yaml workflows and action.yaml manifests are caught ----------------


def test_mutation_pin_and_interpolation_guards_catch_yaml_workflow_and_action_yaml(tmp_path):
    wf_dir = tmp_path / ".github" / "workflows"
    act_dir = tmp_path / ".github" / "actions" / "nested" / "bad"
    wf_dir.mkdir(parents=True)
    act_dir.mkdir(parents=True)

    (wf_dir / "bypass.yaml").write_text(
        "on: push\n"
        "jobs:\n"
        "  j:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - uses: actions/checkout@v4\n"
        "      - run: echo ${{ github.event.pull_request.title }}\n"
    )
    (act_dir / "action.yaml").write_text(
        "runs:\n"
        "  using: composite\n"
        "  steps:\n"
        "    - uses: actions/checkout@" + "a" * 40 + "\n"
        "    - shell: bash\n"
        "      run: echo ${{ inputs.cmd }}\n"
    )

    files = [*collect_workflows(wf_dir), *collect_actions(tmp_path / ".github" / "actions")]
    assert [p.relative_to(tmp_path).as_posix() for p in files] == [
        ".github/workflows/bypass.yaml",
        ".github/actions/nested/bad/action.yaml",
    ]
    pin_hits = [hit for p in files for hit in test_workflows.pin_violations(p, root=tmp_path)]
    assert any("bypass.yaml" in h and "not a commit SHA" in h for h in pin_hits), pin_hits
    assert any("action.yaml" in h and "no `# vX.Y.Z` comment" in h for h in pin_hits), pin_hits

    interp_hits = [hit for p in files for hit in test_workflows.run_interpolation_violations(p, root=tmp_path)]
    assert any("bypass.yaml" in h for h in interp_hits), interp_hits
    assert any("action.yaml" in h for h in interp_hits), interp_hits


def test_mutation_fetch_release_guard_catches_yaml_workflow_and_action_yaml(tmp_path):
    wf_dir = tmp_path / ".github" / "workflows"
    act_dir = tmp_path / ".github" / "actions" / "dl"
    wf_dir.mkdir(parents=True)
    act_dir.mkdir(parents=True)

    (wf_dir / "bypass.yaml").write_text(
        "on: push\n"
        "jobs:\n"
        "  j:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - name: Direct download\n"
        "        run: curl -sSfL -o tool https://github.com/acme/tool/releases/download/v1.0.0/tool.tgz\n"
    )
    (act_dir / "action.yaml").write_text(
        "runs:\n"
        "  using: composite\n"
        "  steps:\n"
        "    - name: Action download\n"
        "      shell: bash\n"
        "      run: wget https://github.com/acme/tool/releases/download/v1.0.0/tool.tgz\n"
    )

    steps = test_fetch_release.release_steps(
        workflows=collect_workflows(wf_dir),
        actions=collect_actions(tmp_path / ".github" / "actions"),
    )
    bad = {(f, n): v for f, n, s, _ in steps if (v := test_fetch_release.violations(s["run"]))}
    assert ("bypass.yaml", "Direct download") in bad, bad
    assert ("action.yaml", "Action download") in bad, bad


def test_mutation_sbom_guard_catches_yaml_workflow_with_second_syft_pin(tmp_path):
    (tmp_path / "extra.yaml").write_text(
        "on: push\n"
        "jobs:\n"
        "  sbom:\n"
        "    steps:\n"
        "      - run: echo https://github.com/anchore/syft/releases/download/v1.0.0/syft.tgz\n"
        "      - env:\n"
        "          syft-version: 1.0.0\n"
    )
    problems = test_sbom.syft_pin_violations(tmp_path, allowed=tmp_path / "python-package-release.yml")
    assert any("extra.yaml" in p and "downloads syft" in p for p in problems), problems
    assert any("extra.yaml" in p and "sets a syft version" in p for p in problems), problems


def test_mutation_project_sync_guard_catches_yaml_workflow_without_checkout(tmp_path):
    (tmp_path / "sync.yaml").write_text(
        "on: push\n"
        "jobs:\n"
        "  sync:\n"
        "    steps:\n"
        f"      - uses: {test_project_sync_wrapper.SAFO_ACTION_PREFIX}{'0' * 40}\n"
        "        with:\n"
        "          mode: validate\n"
        "          board-file: board.yaml\n"
    )
    seen, bad = test_project_sync_wrapper.safo_checkout_violations(tmp_path)
    assert seen == 1
    assert bad == [("sync.yaml", ["sync"])]


def test_mutation_action_manifest_and_pypi_wrapper_guards_catch_action_yaml(tmp_path):
    actions = tmp_path / "actions"
    (actions / "bad-ctx").mkdir(parents=True)
    (actions / "bad-ctx" / "action.yaml").write_text(
        "name: Bad\ninputs:\n  x:\n    description: '${{ toJSON(needs) }}'\n"
    )
    (actions / "deep" / "wrap").mkdir(parents=True)
    (actions / "deep" / "wrap" / "action.yaml").write_text(
        f"runs:\n  using: composite\n  steps:\n    - uses: {test_pypi_publish_direct.PYPA} # v1.14.3\n"
    )

    manifests = collect_actions(actions)
    ctx_hits = {
        p.relative_to(actions).as_posix(): test_action_manifests.violations(yaml.safe_load(p.read_text()))
        for p in manifests
    }
    assert ctx_hits["bad-ctx/action.yaml"], ctx_hits
    assert test_pypi_publish_direct.wrappers_of_pypa(actions) == ["deep/wrap/action.yaml"]


def test_mutation_upstream_sync_and_egress_guards_catch_yaml_workflow_and_action_yaml(tmp_path):
    wf_dir = tmp_path / ".github" / "workflows"
    act_dir = tmp_path / ".github" / "actions" / "probe"
    wf_dir.mkdir(parents=True)
    act_dir.mkdir(parents=True)

    (wf_dir / "pr-sync.yaml").write_text(
        "on:\n"
        "  pull_request:\n"
        "  workflow_call:\n"
        "    inputs:\n"
        "      egress-policy:\n"
        "        type: string\n"
        "        default: audit\n"
        "jobs:\n"
        "  sync:\n"
        "    uses: ./.github/workflows/upstream-sync.yaml\n"
        "  probe:\n"
        "    runs-on: ubuntu-latest\n"
        "    steps:\n"
        "      - run: nc -z github.com 443\n"
    )
    (act_dir / "action.yaml").write_text(
        "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: dig github.com\n"
    )

    callers = test_upstream_sync.callers_of_upstream_sync(wf_dir)
    assert [p.name for p, _, _ in callers] == ["pr-sync.yaml"]
    assert not test_upstream_sync.only_reviewed_events(callers[0][2])

    workflows = collect_workflows(wf_dir)
    leftovers = test_egress_policy.canary_leftovers(workflows, tmp_path / ".github" / "actions")
    assert any("pr-sync.yaml" in item for item in leftovers), leftovers
    assert any("action.yaml" in item for item in leftovers), leftovers
    defaults = test_egress_policy.policy_defaults(workflows)
    assert any("pr-sync.yaml: no baseline" in p for p in test_egress_policy.policy_default_problems(defaults))


def test_mutation_new_repo_audit_check_sees_yaml_workflow(tmp_path):
    wf_dir = tmp_path / "out" / ".github" / "workflows"
    wf_dir.mkdir(parents=True)
    (wf_dir / "ci.yaml").write_text(
        "on: push\npermissions:\n  contents: read\njobs:\n  ci:\n    steps:\n      - uses: actions/checkout@v4\n"
    )
    collected = collect_workflows(wf_dir)
    assert [p.name for p in collected] == ["ci.yaml"]
    findings = test_new_repo.audit.workflow_findings(collected[0].name, collected[0].read_text())
    assert findings, "unpinned action in .yaml workflow must be flagged by audit.workflow_findings"


# --- suite-wide guard: no ad-hoc *.yml or action.yml globs in tests/ -----------------------------

AD_HOC_GLOB_PATTERN = re.compile(
    r"^(?:\*\*/)?(?:\*\.)?y\*?a?ml$|^(?:\*\*/|\*/)?action\.y\*?a?ml$",
    re.IGNORECASE,
)


def ad_hoc_glob_violations(source: str, label: str = "<input>") -> list[str]:
    """Return any call in `source` that globs workflow YAML or action manifests directly instead of `workflow_files`."""
    tree = ast.parse(source, filename=label)
    found: list[str] = []
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        is_glob = isinstance(func, ast.Attribute) and func.attr in {"glob", "rglob"}
        is_names = isinstance(func, ast.Name) and func.id == "names"
        if not (is_glob or is_names):
            continue
        pattern_arg = (
            node.args[0] if node.args else next((kw.value for kw in node.keywords if kw.arg == "pattern"), None)
        )
        if isinstance(pattern_arg, ast.Constant) and isinstance(pattern_arg.value, str):
            if AD_HOC_GLOB_PATTERN.match(pattern_arg.value):
                found.append(f"{label}:{node.lineno}: ad-hoc glob {pattern_arg.value!r}; use tests/workflow_files.py")
    return found


def test_no_test_file_uses_ad_hoc_workflow_or_action_globs():
    test_files = sorted((REPO / "tests").glob("test_*.py"))
    assert len(test_files) >= 40, "expected the full test suite"
    bad = [hit for path in test_files for hit in ad_hoc_glob_violations(path.read_text(), str(path.relative_to(REPO)))]
    assert bad == [], "\n".join(bad)


def test_the_ad_hoc_glob_guard_bites():
    assert ad_hoc_glob_violations('sorted(WORKFLOWS.glob("*.yml"))')
    assert ad_hoc_glob_violations('sorted(ACTIONS.glob("*/action.yml"))')
    assert ad_hoc_glob_violations('root.rglob("action.yaml")')
    assert ad_hoc_glob_violations('root.glob("*.y*ml")')
    assert ad_hoc_glob_violations('root.glob(pattern="*.yml")')
    assert ad_hoc_glob_violations('names("*.yml", WORKFLOWS)')
    assert ad_hoc_glob_violations('sorted(SOURCE.glob("*.md"))') == []
    assert ad_hoc_glob_violations('# root.glob("*.yml") in a comment') == []
