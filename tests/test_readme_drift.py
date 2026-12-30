"""README workflow/action table, count heading, and caller-example drift guard (issue #319).

Held still here:
- Every reusable workflow in `.github/workflows/` (`workflow_call`) and every composite action in
  `.github/actions/` collected via `tests/workflow_files.py` appears exactly once in `README.md`'s
  `## What is in the repository` workflows/actions table.
- Every non-reusable workflow in `.github/workflows/` appears exactly once in `README.md`'s
  own-pipeline table.
- The English count heading (`Thirty-two reusable workflows and five composite actions:`) matches
  the live dynamic counts so adding or removing a workflow or action fails with the exact expected
  heading.
- Every YAML caller example in `README.md` parses cleanly without duplicate keys and passes only
  valid inputs and secrets to live reusable workflows and composite actions.
- Mutation and fail-closed tests prove every guard bites on dropped rows, bogus rows, duplicate
  rows, stale count prose, unknown inputs/secrets, invalid YAML, `.yaml` / `action.yaml` additions,
  symlinks, FIFOs, and oversized files.
"""

from __future__ import annotations

import importlib.util
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest
from workflow_files import ACTIONS_DIR, REPO, WORKFLOWS_DIR, collect_actions, collect_workflows

SCRIPT = REPO / "scripts" / "gen_wiki.py"
README = REPO / "README.md"

_spec = importlib.util.spec_from_file_location("gen_wiki_readme_drift", SCRIPT)
assert _spec is not None and _spec.loader is not None
gen = importlib.util.module_from_spec(_spec)
sys.modules["gen_wiki_readme_drift"] = gen
_spec.loader.exec_module(gen)

from test_workflows import OWN, REUSABLE  # noqa: E402


def _run_gen_wiki(*args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [sys.executable, str(SCRIPT), *args],
        cwd=REPO,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )


def _copy_workflows_and_actions(tmp_path: Path) -> tuple[Path, Path]:
    wf_dir = tmp_path / "workflows"
    act_dir = tmp_path / "actions"
    wf_dir.mkdir()
    act_dir.mkdir()
    for wf in collect_workflows(WORKFLOWS_DIR):
        shutil.copy2(wf, wf_dir / wf.name)
    for act in collect_actions(ACTIONS_DIR):
        rel = act.relative_to(ACTIONS_DIR)
        dest = act_dir / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(act, dest)
    return wf_dir, act_dir


# --- live repository parity ---------------------------------------------------


def test_live_readme_has_zero_drift():
    errors = gen.readme_drift_errors()
    assert errors == [], "README drift detected:\n" + "\n".join(errors)
    gen.check_readme()


def test_gen_wiki_collectors_match_shared_workflow_files_and_contract():
    live_wf_names = {p.name for p in collect_workflows(WORKFLOWS_DIR)}
    reusable, own = gen.classify_workflows()
    assert set(reusable) | set(own) == live_wf_names
    assert set(reusable).isdisjoint(set(own))
    assert set(reusable) == {p.name for p in REUSABLE}
    assert set(own) == {p.name for p in OWN}

    live_action_dirs = {p.parent.relative_to(ACTIONS_DIR).as_posix() for p in collect_actions(ACTIONS_DIR)}
    assert set(gen.composite_actions()) == live_action_dirs


def test_gen_wiki_check_cli_exits_zero_on_live_repo():
    result = _run_gen_wiki("--check")
    assert result.returncode == 0, result.stdout + result.stderr
    assert "README" in result.stdout


# --- dynamic number words and count heading -----------------------------------


@pytest.mark.parametrize(
    ("value", "expected"),
    [
        (0, "zero"),
        (1, "one"),
        (5, "five"),
        (12, "twelve"),
        (19, "nineteen"),
        (20, "twenty"),
        (31, "thirty-one"),
        (32, "thirty-two"),
        (33, "thirty-three"),
        (40, "forty"),
        (99, "ninety-nine"),
        (100, "one hundred"),
        (105, "one hundred five"),
        (242, "two hundred forty-two"),
    ],
)
def test_number_to_words(value: int, expected: str):
    assert gen.number_to_words(value) == expected


@pytest.mark.parametrize("bad", [-1, 1000, True, False])
def test_number_to_words_rejects_invalid_values(bad: int):
    with pytest.raises(ValueError):
        gen.number_to_words(bad)


def test_expected_count_heading_handles_singular_and_plural():
    assert gen.expected_count_heading(1, 1) == "One reusable workflow and one composite action:"
    assert gen.expected_count_heading(32, 5) == "Thirty-two reusable workflows and five composite actions:"
    assert gen.expected_count_heading(33, 5) == "Thirty-three reusable workflows and five composite actions:"


# --- mutation tests: tables and count heading ---------------------------------


def test_dropping_a_reusable_workflow_row_fails():
    readme = README.read_text()
    mutated = "\n".join(
        line for line in readme.splitlines() if not line.startswith("| `.github/workflows/vendored-drift.yml` |")
    )
    assert mutated != readme
    errors = gen.readme_drift_errors(mutated)
    assert any("omits reusable workflows" in e and "vendored-drift.yml" in e for e in errors), errors


def test_adding_a_bogus_workflow_row_fails():
    readme = README.read_text()
    target = "| `.github/workflows/vendored-drift.yml` |"
    bogus = "| `.github/workflows/does-not-exist.yml` | Bogus row |\n"
    mutated = readme.replace(target, bogus + target, 1)
    assert mutated != readme
    errors = gen.readme_drift_errors(mutated)
    assert any("non-reusable or missing workflows" in e and "does-not-exist.yml" in e for e in errors), errors


def test_listing_own_workflow_in_reusable_table_fails():
    readme = README.read_text()
    target = "| `.github/workflows/vendored-drift.yml` |"
    wrong = "| `.github/workflows/ci.yml` | Not reusable |\n"
    mutated = readme.replace(target, wrong + target, 1)
    errors = gen.readme_drift_errors(mutated)
    assert any("non-reusable or missing workflows" in e and "ci.yml" in e for e in errors), errors


def test_duplicate_row_in_reusable_table_fails():
    readme = README.read_text()
    row = next(line for line in readme.splitlines() if line.startswith("| `.github/workflows/vendored-drift.yml` |"))
    mutated = readme.replace(row, row + "\n" + row, 1)
    errors = gen.readme_drift_errors(mutated)
    assert any("more than once" in e and "vendored-drift.yml" in e for e in errors), errors


def test_dropping_or_adding_a_composite_action_row_fails():
    readme = README.read_text()
    dropped = "\n".join(line for line in readme.splitlines() if not line.startswith("| `.github/actions/wait-ci` |"))
    drop_errors = gen.readme_drift_errors(dropped)
    assert any("omits composite actions" in e and "wait-ci" in e for e in drop_errors), drop_errors

    target = "| `.github/actions/wait-ci` |"
    added = readme.replace(target, "| `.github/actions/fake-action` | Fake |\n" + target, 1)
    add_errors = gen.readme_drift_errors(added)
    assert any("unknown composite actions" in e and "fake-action" in e for e in add_errors), add_errors


def test_dropping_or_adding_an_own_workflow_row_fails():
    readme = README.read_text()
    dropped = "\n".join(
        line for line in readme.splitlines() if not line.startswith("| `.github/workflows/fixture-upstream-sync.yml` |")
    )
    assert dropped != readme
    drop_errors = gen.readme_drift_errors(dropped)
    assert any("own-pipeline table omits workflows" in e and "fixture-upstream-sync.yml" in e for e in drop_errors), (
        drop_errors
    )

    target = "| `.github/workflows/ci.yml` |"
    added = readme.replace(target, "| `.github/workflows/not-real.yml` | Fake |\n" + target, 1)
    add_errors = gen.readme_drift_errors(added)
    assert any(
        "own-pipeline table lists unknown or reusable workflows" in e and "not-real.yml" in e for e in add_errors
    ), add_errors


def test_stale_count_heading_fails():
    readme = README.read_text()
    reusable, _ = gen.classify_workflows()
    actions = gen.composite_actions()
    live_heading = gen.expected_count_heading(len(reusable), len(actions))
    stale_wf_heading = gen.expected_count_heading(len(reusable) - 1, len(actions))
    stale_act_heading = gen.expected_count_heading(len(reusable), len(actions) - 1)
    assert live_heading in readme

    wf_errors = gen.readme_drift_errors(readme.replace(live_heading, stale_wf_heading, 1))
    assert any("count heading drift" in e and stale_wf_heading in e and live_heading in e for e in wf_errors), wf_errors

    act_errors = gen.readme_drift_errors(readme.replace(live_heading, stale_act_heading, 1))
    assert any("count heading drift" in e and stale_act_heading in e and live_heading in e for e in act_errors), (
        act_errors
    )

    missing_errors = gen.readme_drift_errors(readme.replace(live_heading, "", 1))
    assert any("missing the count heading" in e and live_heading in e for e in missing_errors), missing_errors


def test_new_reusable_yaml_workflow_and_action_yaml_are_caught_dynamically(tmp_path):
    """Adding a .yaml reusable workflow or action.yaml composite action updates the expected heading and table."""
    wf_dir, act_dir = _copy_workflows_and_actions(tmp_path)
    (wf_dir / "markdown-lint.yaml").write_text(
        "name: Markdown lint\non:\n  workflow_call:\n    inputs:\n      strict:\n        type: boolean\n"
    )
    new_act = act_dir / "new-helper"
    new_act.mkdir()
    (new_act / "action.yaml").write_text("name: New helper\nruns:\n  using: composite\n  steps: []\n")

    reusable_now, _ = gen.classify_workflows(wf_dir)
    actions_now = gen.composite_actions(act_dir)
    expected = gen.expected_count_heading(len(reusable_now), len(actions_now))

    errors = gen.readme_drift_errors(README.read_text(), workflows_dir=wf_dir, actions_dir=act_dir)
    assert any("markdown-lint.yaml" in e and "omits reusable workflows" in e for e in errors), errors
    assert any("new-helper" in e and "omits composite actions" in e for e in errors), errors
    assert any("count heading drift" in e and expected in e for e in errors), errors


def test_missing_what_is_in_the_repository_section_fails():
    readme = README.read_text().replace("## What is in the repository", "## Inventory", 1)
    errors = gen.readme_drift_errors(readme)
    assert any("missing a unique '## What is in the repository' section" in e for e in errors), errors


# --- mutation tests: caller examples -----------------------------------------


def test_unknown_input_in_caller_example_fails():
    readme = README.read_text()
    bad_snippet = (
        "\n```yaml\n"
        "jobs:\n"
        "  lint:\n"
        "    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/python-ci.yml@<sha> # v1.0.0\n"
        "    with:\n"
        "      not-a-real-input: true\n"
        "```\n"
    )
    errors = gen.readme_drift_errors(readme + bad_snippet)
    assert any("python-ci.yml" in e and "unknown input 'not-a-real-input'" in e for e in errors), errors


def test_unknown_secret_in_caller_example_fails():
    readme = README.read_text()
    bad_snippet = (
        "\n```yaml\n"
        "jobs:\n"
        "  sec:\n"
        "    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/security.yml@<sha> # v1.0.0\n"
        "    secrets:\n"
        "      NOT_A_REAL_SECRET: ${{ secrets.NOT_A_REAL_SECRET }}\n"
        "```\n"
    )
    errors = gen.readme_drift_errors(readme + bad_snippet)
    assert any("security.yml" in e and "unknown secret 'NOT_A_REAL_SECRET'" in e for e in errors), errors


def test_nonexistent_or_non_reusable_workflow_in_caller_example_fails():
    readme = README.read_text()
    bad_snippet = (
        "\n```yaml\n"
        "jobs:\n"
        "  missing:\n"
        "    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/ghost.yml@<sha> # v1.0.0\n"
        "  own:\n"
        "    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/ci.yml@<sha> # v1.0.0\n"
        "```\n"
    )
    errors = gen.readme_drift_errors(readme + bad_snippet)
    assert any("ghost.yml" in e and "non-reusable or unknown workflow" in e for e in errors), errors
    assert any("ci.yml" in e and "non-reusable or unknown workflow" in e for e in errors), errors


def test_unknown_action_or_action_input_in_caller_example_fails():
    readme = README.read_text()
    bad_snippet = (
        "\n```yaml\n"
        "steps:\n"
        "  - uses: ChiefGyk3D/git-your-ship-together/.github/actions/no-such-action@<sha> # v1.0.0\n"
        "  - uses: ChiefGyk3D/git-your-ship-together/.github/actions/ci-gate@<sha> # v1.0.0\n"
        "    with:\n"
        "      bogus-action-input: 1\n"
        "```\n"
    )
    errors = gen.readme_drift_errors(readme + bad_snippet)
    assert any("unknown composite action 'no-such-action'" in e for e in errors), errors
    assert any("action 'ci-gate'" in e and "unknown input 'bogus-action-input'" in e for e in errors), errors


def test_invalid_or_duplicate_key_yaml_and_unclosed_fence_fail():
    readme = README.read_text()
    unquoted = (
        "\n```yaml\n"
        "jobs:\n"
        "  artifacts:\n"
        "    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/artifact-release.yml@<sha> # vX.Y.Z\n"
        "    with:\n"
        '      verify-command: dpkg-deb --info dist/*.deb | grep -q "Version: $VERSION"\n'
        "```\n"
    )
    unquoted_errors = gen.readme_drift_errors(readme + unquoted)
    assert any("invalid YAML" in e for e in unquoted_errors), unquoted_errors

    dup = (
        "\n```yaml\n"
        "jobs:\n"
        "  ci:\n"
        "    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/python-ci.yml@<sha> # v1.0.0\n"
        "    with:\n"
        "      xdist: true\n"
        "      xdist: false\n"
        "```\n"
    )
    dup_errors = gen.readme_drift_errors(readme + dup)
    assert any("duplicate key" in e for e in dup_errors), dup_errors

    unclosed = "\n```yaml\njobs: {}\n"
    unclosed_errors = gen.readme_drift_errors(readme + unclosed)
    assert any("unclosed fenced code block" in e for e in unclosed_errors), unclosed_errors

    alias = "\n```yaml\na: &x\n  k: 1\nb: *x\n```\n"
    alias_errors = gen.readme_drift_errors(readme + alias)
    assert any("aliases and anchors" in e for e in alias_errors), alias_errors

    merge = "\n```yaml\na:\n  <<:\n    k: 1\n```\n"
    merge_errors = gen.readme_drift_errors(readme + merge)
    assert any("merge keys" in e for e in merge_errors), merge_errors


# --- fail-closed filesystem checks -------------------------------------------


def test_check_readme_fails_closed_on_symlinks_fifo_and_oversized_files(tmp_path):
    wf_dir, act_dir = _copy_workflows_and_actions(tmp_path)
    real_readme = tmp_path / "real-README.md"
    real_readme.write_text(README.read_text())

    # Baseline passes against temporary copies.
    gen.check_readme(real_readme, workflows_dir=wf_dir, actions_dir=act_dir)

    # Symlinked README fails closed.
    link_readme = tmp_path / "link-README.md"
    link_readme.symlink_to(real_readme)
    with pytest.raises(gen.WikiError, match="symlinked"):
        gen.check_readme(link_readme, workflows_dir=wf_dir, actions_dir=act_dir)

    # Symlinked workflows directory fails closed.
    link_wf = tmp_path / "link-workflows"
    link_wf.symlink_to(wf_dir, target_is_directory=True)
    with pytest.raises(gen.WikiError, match="symlinked"):
        gen.check_readme(real_readme, workflows_dir=link_wf, actions_dir=act_dir)

    # Symlinked workflow file inside workflows_dir fails closed.
    bad_wf_dir = tmp_path / "bad-wf"
    bad_wf_dir.mkdir()
    (bad_wf_dir / "linked.yml").symlink_to(wf_dir / "python-ci.yml")
    with pytest.raises(gen.WikiError, match="symlinked workflow file"):
        gen.check_readme(real_readme, workflows_dir=bad_wf_dir, actions_dir=act_dir)

    # FIFO fails closed without blocking.
    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "README.fifo"
        os.mkfifo(fifo)
        with pytest.raises(gen.WikiError, match="non-regular file"):
            gen.check_readme(fifo, workflows_dir=wf_dir, actions_dir=act_dir)

    # Oversized file fails closed.
    big = tmp_path / "big-README.md"
    big.write_bytes(b"a" * (gen.MAX_FILE_BYTES + 1))
    with pytest.raises(gen.WikiError, match="exceeds size limit"):
        gen.check_readme(big, workflows_dir=wf_dir, actions_dir=act_dir)


# --- Daybreak Round 1 regression tests ---------------------------------------


def test_render_refuses_symlinked_wiki_source_file(tmp_path, monkeypatch):
    """Daybreak R1 #1 (High/F1): docs/wiki/*.md symlink pointing outside the repo fails closed."""
    outside = tmp_path / "outside-secret.txt"
    outside.write_text("# Secret\nshould never be copied into wiki\n")
    wiki_src = tmp_path / "wiki-src"
    wiki_src.mkdir()
    for page in sorted((REPO / "docs" / "wiki").glob("*.md")):
        shutil.copy2(page, wiki_src / page.name)
    (wiki_src / "Home.md").unlink()
    (wiki_src / "Home.md").symlink_to(outside)

    monkeypatch.setattr(gen, "SOURCE", wiki_src)
    with pytest.raises(gen.WikiError, match="symlinked wiki source"):
        gen.render("0" * 40)


def test_fenced_tables_and_fenced_count_heading_are_ignored():
    """Daybreak R1 #2 (Medium/P1): tables or count headings inside fenced code blocks do not count."""
    readme = README.read_text()
    before, sep, rest = readme.partition("## What is in the repository\n")
    assert sep
    section, sep2, after = rest.partition("\n## Design rules\n")
    assert sep2
    fenced_readme = f"{before}{sep}\n```markdown\n{section}\n```\n{sep2}{after}"
    errors = gen.readme_drift_errors(fenced_readme)
    assert any("has no workflows/actions table" in e for e in errors), errors


def test_spaced_fence_info_string_and_mixed_case_repo_owner_are_checked():
    """Daybreak R1 #3 & #4 (Medium/P1, G1): '``` yaml' and case-insensitive owner/repo are validated."""
    readme = README.read_text()
    spaced_yaml = (
        "\n``` yaml\n"
        "jobs:\n"
        "  ci:\n"
        "    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/python-ci.yml@<sha> # v1.0.0\n"
        "    with:\n"
        "      spaced-fence-bogus: true\n"
        "```\n"
    )
    spaced_errors = gen.readme_drift_errors(readme + spaced_yaml)
    assert any("python-ci.yml" in e and "unknown input 'spaced-fence-bogus'" in e for e in spaced_errors), spaced_errors

    lowercase_owner = (
        "\n```yaml\n"
        "jobs:\n"
        "  ci:\n"
        "    uses: chiefgyk3d/git-your-ship-together/.github/workflows/python-ci.yml@<sha> # v1.0.0\n"
        "    with:\n"
        "      lowercase-owner-bogus: true\n"
        "```\n"
    )
    lower_errors = gen.readme_drift_errors(readme + lowercase_owner)
    assert any("python-ci.yml" in e and "unknown input 'lowercase-owner-bogus'" in e for e in lower_errors), (
        lower_errors
    )

    lowercase_action = (
        "\n```yaml\n"
        "steps:\n"
        "  - uses: CHIEFGYK3D/GIT-YOUR-SHIP-TOGETHER/.github/actions/ci-gate@<sha> # v1.0.0\n"
        "    with:\n"
        "      bad-act-input: true\n"
        "```\n"
    )
    act_errors = gen.readme_drift_errors(readme + lowercase_action)
    assert any("action 'ci-gate'" in e and "unknown input 'bad-act-input'" in e for e in act_errors), act_errors


def test_composite_actions_refuses_non_composite_action_manifest(tmp_path):
    """Daybreak R1 #5 (Medium/O1): an action.yml with runs.using != 'composite' fails closed."""
    wf_dir, act_dir = _copy_workflows_and_actions(tmp_path)
    node_act = act_dir / "node-helper"
    node_act.mkdir()
    (node_act / "action.yml").write_text("name: Node helper\nruns:\n  using: node20\n  main: index.js\n")
    with pytest.raises(gen.WikiError, match="not a composite action"):
        gen.composite_actions(act_dir)
    with pytest.raises(gen.WikiError, match="not a composite action"):
        gen.readme_drift_errors(README.read_text(), workflows_dir=wf_dir, actions_dir=act_dir)


def test_gen_wiki_check_out_refuses_dangling_symlink_symlink_dir_and_file(tmp_path):
    """Daybreak R2-1 (Medium/F1): --check --out fails closed on dangling symlink, symlink dir, or file."""
    dangling = tmp_path / "dangling-out"
    dangling.symlink_to(tmp_path / "does-not-exist")
    res_dangling = _run_gen_wiki("--check", "--out", str(dangling))
    assert res_dangling.returncode == 1, res_dangling.stdout + res_dangling.stderr
    assert "symlinked" in res_dangling.stderr

    real_dir = tmp_path / "real-out"
    real_dir.mkdir()
    link_dir = tmp_path / "link-out"
    link_dir.symlink_to(real_dir, target_is_directory=True)
    res_link_dir = _run_gen_wiki("--check", "--out", str(link_dir))
    assert res_link_dir.returncode == 1, res_link_dir.stdout + res_link_dir.stderr
    assert "symlinked" in res_link_dir.stderr

    reg_file = tmp_path / "not-a-dir"
    reg_file.write_text("plain file\n")
    res_file = _run_gen_wiki("--check", "--out", str(reg_file))
    assert res_file.returncode == 1, res_file.stdout + res_file.stderr
    assert "not a directory" in res_file.stderr

    # A nonexistent plain path (not a symlink) remains allowed for --check --out.
    res_missing = _run_gen_wiki("--check", "--out", str(tmp_path / "absent-out"))
    assert res_missing.returncode == 0, res_missing.stdout + res_missing.stderr


# --- Copilot review regression tests (#discussion_r5099610217) ---------------


@pytest.mark.parametrize("field", ["inputs", "secrets", "outputs"])
def test_non_mapping_workflow_call_sections_raise_wiki_error(tmp_path, field):
    """Malformed YAML-valid workflow_call inputs/secrets/outputs raise WikiError instead of AttributeError."""
    wf_dir, act_dir = _copy_workflows_and_actions(tmp_path)
    bad_wf = wf_dir / "python-ci.yml"
    bad_wf.write_text(f"name: Bad\non:\n  workflow_call:\n    {field}:\n      - not-a-mapping\n")

    with pytest.raises(gen.WikiError, match=f"'{field}' must be a mapping"):
        gen.workflow_call(bad_wf)
    with pytest.raises(gen.WikiError, match=f"'{field}' must be a mapping"):
        gen.classify_workflows(wf_dir)
    with pytest.raises(gen.WikiError, match=f"'{field}' must be a mapping"):
        gen.readme_drift_errors(README.read_text(), workflows_dir=wf_dir, actions_dir=act_dir)


def test_non_mapping_action_inputs_and_direct_walker_raise_wiki_error(tmp_path):
    """Malformed composite action inputs/outputs and direct _walk_caller_uses calls raise WikiError."""
    wf_dir, act_dir = _copy_workflows_and_actions(tmp_path)
    bad_act = act_dir / "ci-gate" / "action.yml"
    bad_act.write_text("name: Bad\ninputs:\n  - not-a-mapping\nruns:\n  using: composite\n  steps: []\n")

    with pytest.raises(gen.WikiError, match="'inputs' must be a mapping"):
        gen.composite_actions(act_dir)
    with pytest.raises(gen.WikiError, match="'inputs' must be a mapping"):
        gen.readme_drift_errors(README.read_text(), workflows_dir=wf_dir, actions_dir=act_dir)

    errors: list[str] = []
    with pytest.raises(gen.WikiError, match="'inputs' must be a mapping"):
        gen._walk_caller_uses(
            {"uses": "ChiefGyk3D/git-your-ship-together/.github/workflows/python-ci.yml@<sha>", "with": {"x": 1}},
            1,
            {"python-ci.yml": {"inputs": ["bad"]}},
            {},
            errors,
        )
    with pytest.raises(gen.WikiError, match="'inputs' must be a mapping"):
        gen._walk_caller_uses(
            {"uses": "ChiefGyk3D/git-your-ship-together/.github/actions/ci-gate@<sha>", "with": {"x": 1}},
            1,
            {},
            {"ci-gate": {"inputs": ["bad"]}},
            errors,
        )


@pytest.mark.parametrize("field", ["inputs", "secrets", "outputs"])
@pytest.mark.parametrize("bad_spec", [None, "scalar", ["list"]])
def test_null_or_non_mapping_workflow_call_entry_specs_raise_wiki_error(tmp_path, field, bad_spec):
    """Daybreak fix-induced finding: null or non-mapping input/secret/output entry specs fail closed."""
    wf_dir, _ = _copy_workflows_and_actions(tmp_path)
    bad_wf = wf_dir / "python-ci.yml"
    spec_yaml = "null" if bad_spec is None else ("scalar" if isinstance(bad_spec, str) else "[list]")
    bad_wf.write_text(f"name: Bad\non:\n  workflow_call:\n    {field}:\n      foo: {spec_yaml}\n")

    expected = f"{field[:-1]} 'foo' must be a mapping"
    with pytest.raises(gen.WikiError, match=expected):
        gen.workflow_call(bad_wf)
    with pytest.raises(gen.WikiError, match=expected):
        gen.classify_workflows(wf_dir)
    with pytest.raises(gen.WikiError, match=expected):
        gen._render_tables_from_call("python-ci", {field: {"foo": bad_spec}})
