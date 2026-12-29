"""pages-deploy.yml: a pull request builds but never deploys, the Cloudflare token reaches one step, actions are pinned.

The structural guards read the workflow as text or as a parsed mapping through functions that also take a mutated copy,
so each has a negative case proving it bites. The scripts the workflow runs (input validation, the public build
variables, the live-site check) are extracted from the YAML and run under bash against stubs, never copied here.
"""

from __future__ import annotations

import ast
import copy
import json
import os
import re
import stat
import subprocess
from pathlib import Path

import pytest
import yaml
from test_workflows import REPO, WORKFLOWS, jobs, load, triggers

PATH = WORKFLOWS / "pages-deploy.yml"
DOC = load(PATH)
TEXT = PATH.read_text()

# The one step that may read the Cloudflare credentials, and the steps that handle Doppler itself.
TOKEN_STEP = ("deploy", "Publish with wrangler")
DOPPLER_STEPS = {
    ("deploy", "Decide how to authenticate to Doppler"),
    ("deploy", "Fetch CI secrets from Doppler (OIDC)"),
    ("deploy", "Fetch CI secrets from Doppler (Service Token)"),
}
FETCH_OUTPUTS = re.compile(r"steps\.doppler-(oidc|token)\.outputs")
SECRETS_CONTEXT = re.compile(r"(?<![\w.\-'\"])secrets(?![\w\-])", re.IGNORECASE)
EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)


def strings_in(node):
    """Every key and string value anywhere in a mapping or list."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield str(k)
            yield from strings_in(v)
    elif isinstance(node, list):
        for v in node:
            yield from strings_in(v)
    elif isinstance(node, str):
        yield node


def named_steps(doc: dict):
    for job_name, job in jobs(doc).items():
        for step in job.get("steps") or []:
            yield job_name, str(step.get("name", step.get("uses", ""))), step


def step_named(job: str, name: str, doc: dict = DOC) -> dict:
    return next(s for j, n, s in named_steps(doc) if (j, n) == (job, name))


# --- who may read the credentials -------------------------------------------------------------------------------------


def credential_problems(doc: dict) -> list[str]:
    """Every place the Cloudflare credentials or a Doppler fetch result could reach, other than the one allowed step."""
    problems = []
    for job_name, name, step in named_steps(doc):
        where = f"{job_name}/{name}"
        # Expressions (`${{ }}` and `if:`) and the env and with mappings; the text of a script may name anything.
        expressions = [e for t in strings_in(step) for e in EXPRESSION.findall(t)] + [str(step.get("if", ""))]
        wired = list(strings_in({"env": step.get("env") or {}, "with": step.get("with") or {}}))
        if any(FETCH_OUTPUTS.search(e) for e in expressions) and (job_name, name) != TOKEN_STEP:
            problems.append(f"{where}: reads a Doppler fetch output")
        if any("CLOUDFLARE_" in w for w in wired) and (job_name, name) != TOKEN_STEP:
            problems.append(f"{where}: names a Cloudflare credential")
        if any(SECRETS_CONTEXT.search(e) for e in expressions) and (job_name, name) not in DOPPLER_STEPS:
            problems.append(f"{where}: reads the secrets context")
        if str(step.get("uses", "")).startswith("dopplerhq/") and (job_name, name) not in DOPPLER_STEPS:
            problems.append(f"{where}: fetches from Doppler")
    for job_name, job in jobs(doc).items():
        if job.get("outputs") and job_name != "build":
            problems.append(f"{job_name}: exports a job output")
        for key in ("env", "outputs"):
            held = list(strings_in(job.get(key) or {}))
            if any(FETCH_OUTPUTS.search(h) or "CLOUDFLARE_" in h or "secrets." in h for h in held):
                problems.append(f"{job_name}: job-level {key} holds a credential")
    if "GITHUB_ENV" in "".join(str(s.get("run", "")) for j, n, s in named_steps(doc) if j == "deploy"):
        problems.append("deploy: writes to GITHUB_ENV")
    return problems


def test_the_credentials_reach_only_the_deploy_step():
    assert credential_problems(DOC) == []
    names = {(j, n) for j, n, _ in named_steps(DOC)}
    assert TOKEN_STEP in names and DOPPLER_STEPS <= names, "the step names this guard keys on have changed"
    env = step_named(*TOKEN_STEP)["env"]
    assert "CLOUDFLARE_API_TOKEN" in env and "CLOUDFLARE_ACCOUNT_ID" in env


def test_the_credential_guard_bites():
    leaks = {
        "a later step reads the fetch output": (
            "deploy",
            {"name": "Echo", "env": {"X": "${{ steps.doppler-oidc.outputs.CLOUDFLARE_API_TOKEN }}"}, "run": "true"},
        ),
        "a build step names the token": (
            "build",
            {"name": "Build leak", "env": {"CLOUDFLARE_API_TOKEN": "x"}, "run": "true"},
        ),
        "a build step reads secrets": (
            "build",
            {"name": "Build leak", "env": {"T": "${{ secrets.DOPPLER_TOKEN }}"}, "run": "true"},
        ),
        "a step writes the environment": ("deploy", {"name": "Env", "run": 'echo "X=1" >> "$GITHUB_ENV"'}),
    }
    for label, (job, step) in leaks.items():
        doc = copy.deepcopy(DOC)
        doc["jobs"][job]["steps"].append(step)
        assert credential_problems(doc), label
    doc = copy.deepcopy(DOC)
    doc["jobs"]["deploy"]["env"] = {"CLOUDFLARE_API_TOKEN": "${{ steps.doppler-oidc.outputs.CLOUDFLARE_API_TOKEN }}"}
    assert credential_problems(doc), "a job-level env holding the token"
    doc = copy.deepcopy(DOC)
    doc["jobs"]["deploy"]["outputs"] = {"t": "${{ steps.doppler-oidc.outputs.CLOUDFLARE_API_TOKEN }}"}
    assert credential_problems(doc), "a job output holding the token"


def test_the_fetch_keeps_the_values_out_of_the_environment():
    for name in ("Fetch CI secrets from Doppler (OIDC)", "Fetch CI secrets from Doppler (Service Token)"):
        assert step_named("deploy", name)["with"]["inject-env-vars"] is False


def test_only_the_deploy_job_holds_the_oidc_grant_and_it_runs_no_caller_command():
    for job_name, job in jobs(DOC).items():
        perms = job.get("permissions") or {}
        assert (perms.get("id-token") == "write") is (job_name == "deploy"), job_name
        assert perms.get("contents") == "read", job_name
        assert all(
            v in ("read", "write") and (k, v) in {("contents", "read"), ("id-token", "write")} for k, v in perms.items()
        )
    deploy = yaml.safe_dump(jobs(DOC)["deploy"])
    assert "build-command" not in deploy and "install-command" not in deploy and "build-env" not in deploy
    assert not [s for s in jobs(DOC)["build"]["steps"] if str(s.get("uses", "")).startswith("dopplerhq/")]


# --- a pull request never deploys -------------------------------------------------------------------------------------


def evaluate_if(expression: str, *, event: str, ref: str, default_branch: str = "main", deploy: bool = True) -> bool:
    """The `if:` of the deploy job, evaluated for one event. Handles only the operators it uses; else it raises."""
    py = expression
    py = re.sub(
        r"format\('refs/heads/\{0\}', github\.event\.repository\.default_branch\)", "('refs/heads/' + DEFAULT)", py
    )
    py = re.sub(r"startsWith\(github\.ref, '([^']*)'\)", r"REF.startswith('\1')", py)
    py = py.replace("github.event_name", "EVENT").replace("github.ref", "REF").replace("inputs.deploy", "DEPLOY")
    py = py.replace("&&", " and ").replace("||", " or ")
    names = {"EVENT": event, "REF": ref, "DEFAULT": default_branch, "DEPLOY": deploy}

    def walk(node):
        if isinstance(node, ast.BoolOp):
            values = [walk(v) for v in node.values]
            return all(values) if isinstance(node.op, ast.And) else any(values)
        if isinstance(node, ast.Compare) and len(node.ops) == 1:
            left, right = walk(node.left), walk(node.comparators[0])
            if isinstance(node.ops[0], ast.Eq):
                return left == right
            if isinstance(node.ops[0], ast.NotEq):
                return left != right
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            return walk(node.left) + walk(node.right)
        if isinstance(node, ast.Name) and node.id in names:
            return names[node.id]
        if isinstance(node, ast.Constant):
            return node.value
        if (
            isinstance(node, ast.Call)
            and isinstance(node.func, ast.Attribute)
            and node.func.attr == "startswith"
            and isinstance(node.func.value, ast.Name)
        ):
            return walk(node.func.value).startswith(walk(node.args[0]))
        raise AssertionError(f"the evaluator does not understand {ast.dump(node)} in {expression!r}")

    return bool(walk(ast.parse(py.strip(), mode="eval").body))


CASES = [
    # event, ref, deploy, expected
    ("push", "refs/heads/main", True, True),
    ("workflow_dispatch", "refs/heads/main", True, True),
    ("push", "refs/tags/v1.2.3", True, True),
    ("push", "refs/heads/main", False, False),
    ("push", "refs/heads/feature", True, False),
    ("push", "refs/tags/not-a-release", True, False),
    ("workflow_dispatch", "refs/heads/feature", True, False),
    ("pull_request", "refs/pull/7/merge", True, False),
    ("pull_request", "refs/heads/main", True, False),
    ("pull_request", "refs/tags/v1.2.3", True, False),
    ("pull_request_target", "refs/heads/main", True, False),
    ("schedule", "refs/heads/main", True, False),
    ("issue_comment", "refs/heads/main", True, False),
]


def gate_of(doc: dict) -> str:
    return str(jobs(doc)["deploy"]["if"])


@pytest.mark.parametrize("event,ref,deploy,expected", CASES)
def test_the_deploy_runs_only_from_the_default_branch_or_a_tag_never_a_pull_request(event, ref, deploy, expected):
    assert evaluate_if(gate_of(DOC), event=event, ref=ref, deploy=deploy) is expected


def test_the_upload_condition_is_the_deploy_condition():
    """An artifact is uploaded exactly when the deploy will run, so the two `if` must not drift."""
    upload = step_named("build", "Upload the build")
    assert str(upload["if"]) == gate_of(DOC)


def test_the_build_runs_on_every_event():
    assert "if" not in jobs(DOC)["build"]
    assert triggers(DOC).keys() == {"workflow_call"}
    assert "pull_request_target" not in TEXT.replace("no `pull_request_target`", "")


def test_the_pull_request_guard_bites():
    without_pr_clauses = gate_of(DOC).replace(
        "github.event_name != 'pull_request' && "
        "(github.event_name == 'push' || github.event_name == 'workflow_dispatch') && ",
        "",
    )
    assert without_pr_clauses != gate_of(DOC)
    assert evaluate_if(without_pr_clauses, event="pull_request", ref="refs/heads/main") is True
    assert evaluate_if(gate_of(DOC), event="pull_request", ref="refs/heads/main") is False
    no_deploy_input = gate_of(DOC).replace("inputs.deploy && ", "")
    assert evaluate_if(no_deploy_input, event="push", ref="refs/heads/main", deploy=False) is True
    assert evaluate_if(gate_of(DOC), event="push", ref="refs/heads/main", deploy=False) is False


def test_the_fixture_never_deploys():
    fixture = jobs(load(WORKFLOWS / "ci.yml"))["fixture-pages-deploy"]
    assert fixture["with"]["deploy"] is False
    assert fixture["uses"] == "./.github/workflows/pages-deploy.yml"


# --- supply chain ---------------------------------------------------------------------------------------------------

USES = re.compile(r"^\s*-?\s*uses:\s*(?P<action>[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+)@(?P<ref>\S+)(?P<rest>.*)$")


def unpinned(text: str) -> list[str]:
    found = []
    for line in text.splitlines():
        match = USES.match(line)
        if match and not (
            re.fullmatch(r"[0-9a-f]{40}", match["ref"]) and re.fullmatch(r"\s*#\s*v\d+\.\d+(\.\d+)?\s*", match["rest"])
        ):
            found.append(line.strip())
    return found


def test_every_action_is_pinned_to_a_sha_with_a_version_comment():
    assert len([m for m in map(USES.match, TEXT.splitlines()) if m]) >= 8, "the guard collected nothing"
    assert unpinned(TEXT) == []


def test_the_pin_guard_bites():
    assert unpinned("      - uses: actions/checkout@v4\n")
    assert unpinned("      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1\n")
    assert unpinned("      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # main\n")
    assert not unpinned("      - uses: actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1 # v7.0.1\n")


def tool_problems(text: str) -> list[str]:
    problems = []
    for line in text.splitlines():
        code = line.split("#", 1)[0]
        if re.search(r"\bnpx\b|\bnpm exec\b|\bpnpm dlx\b|\byarn dlx\b", code):
            problems.append(f"runs an unpinned package: {line.strip()}")
        if re.search(r"\bnpm (install|i|add)\b", code):
            problems.append(f"runs ad-hoc npm install outside a lockfile: {line.strip()}")
        if re.search(r"curl[^|]*\|\s*(ba)?sh", code):
            problems.append(f"pipes a download to a shell: {line.strip()}")
    return problems


def extract_heredoc(run: str, marker: str) -> str:
    match = re.search(rf"cat <<'{re.escape(marker)}' > [^\n]+\n(.*?)\n{re.escape(marker)}(?:\n|$)", run, re.S)
    assert match, f"missing quoted heredoc {marker!r}"
    return match.group(1) + "\n"


def test_wrangler_is_installed_at_a_pinned_version_and_checked():
    assert tool_problems(TEXT) == []
    run = str(step_named("deploy", "Install the pinned wrangler")["run"])
    assert "npm ci " in run and "--ignore-scripts" in run
    assert "package-lock.json" in run and "$WRANGLER_INTEGRITY" in run
    inputs = triggers(DOC)["workflow_call"]["inputs"]
    assert re.fullmatch(r"\d+\.\d+\.\d+", inputs["wrangler-version"]["default"])
    assert re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", inputs["wrangler-integrity"]["default"])
    # The wrangler install happens before any credential exists.
    order = [n for j, n, _ in named_steps(DOC) if j == "deploy"]
    assert order.index("Install the pinned wrangler") < order.index("Fetch CI secrets from Doppler (OIDC)")


def test_the_inlined_wrangler_lockfile_matches_the_tracked_files_and_pins_every_package():
    lock_dir = REPO / ".github" / "npm" / "wrangler"
    tracked_pkg = (lock_dir / "package.json").read_text()
    tracked_lock = (lock_dir / "package-lock.json").read_text()
    run = str(step_named("deploy", "Install the pinned wrangler")["run"])
    assert extract_heredoc(run, "GYST_WRANGLER_PACKAGE") == tracked_pkg
    assert extract_heredoc(run, "GYST_WRANGLER_LOCK") == tracked_lock
    lock = json.loads(tracked_lock)
    assert lock["lockfileVersion"] == 3
    packages = lock["packages"]
    assert len(packages) > 10, "the lock must hold wrangler and its transitive tree"
    inputs = triggers(DOC)["workflow_call"]["inputs"]
    wrangler = packages["node_modules/wrangler"]
    assert wrangler["version"] == inputs["wrangler-version"]["default"]
    assert wrangler["integrity"] == inputs["wrangler-integrity"]["default"]
    for key, entry in packages.items():
        if not key:
            continue
        assert str(entry.get("resolved", "")).startswith("https://registry.npmjs.org/"), key
        assert re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", str(entry.get("integrity", ""))), key
    cfg = yaml.safe_load((REPO / ".github" / "dependabot.yml").read_text())
    entries = [
        u for u in cfg["updates"] if u["package-ecosystem"] == "npm" and u["directory"] == "/.github/npm/wrangler"
    ]
    assert len(entries) == 1
    assert entries[0]["cooldown"]["default-days"] >= 7
    assert entries[0]["schedule"]["interval"] == "weekly"


def test_the_tool_guard_bites():
    assert tool_problems("run: npx wrangler pages deploy site")
    assert tool_problems("run: npm install wrangler")
    assert tool_problems("run: npm install wrangler@latest")
    assert tool_problems('run: npm install --prefix p --ignore-scripts "wrangler@$WRANGLER_VERSION"')
    assert tool_problems("run: curl -fsSL https://example.test/x | sh")
    assert not tool_problems('run: npm ci --prefix "$prefix" --ignore-scripts --no-audit --no-fund')


def test_the_order_in_the_deploy_job():
    order = [n for j, n, _ in named_steps(DOC) if j == "deploy"]
    wanted = [
        "Install the pinned wrangler",
        "Download the build",
        "Check the downloaded build is the one that was built",
        "Decide how to authenticate to Doppler",
        "Fetch CI secrets from Doppler (OIDC)",
        "Publish with wrangler",
    ]
    assert [order.index(n) for n in wanted] == sorted(order.index(n) for n in wanted)
    assert order[-1] == "Publish with wrangler"


def test_wrangler_runs_outside_the_workspace_and_names_every_flag_it_needs():
    run = str(step_named(*TOKEN_STEP)["run"])
    assert 'cd "$RUNNER_TEMP"' in run
    for flag in ("--project-name", "--branch", "--commit-hash"):
        assert flag in run
    assert step_named(*TOKEN_STEP)["env"]["WRANGLER_SEND_METRICS"] == "false"


# --- the scripts, run as shipped ------------------------------------------------------------------------------------


def run_script(job: str, name: str, env: dict[str, str], *, path_dir: Path | None = None, cwd: Path | None = None):
    step = step_named(job, name)
    merged = {"PATH": os.environ["PATH"], "HOME": os.environ.get("HOME", "/"), **env}
    if path_dir:
        merged["PATH"] = f"{path_dir}:{merged['PATH']}"
    return subprocess.run(
        ["bash", "-eo", "pipefail", "-c", step["run"]], env=merged, capture_output=True, text=True, cwd=cwd, check=False
    )


GOOD_INTEGRITY = triggers(DOC)["workflow_call"]["inputs"]["wrangler-integrity"]["default"]
VALID = {
    "PROJECT": "my-site",
    "OUTPUT_DIR": "public",
    "BRANCH": "main",
    "NODE_VERSION": "22",
    "WRANGLER_VERSION": "4.171.0",
    "WRANGLER_INTEGRITY": GOOD_INTEGRITY,
    "VERIFY_URL": "",
    "VERIFY_GREP": "",
    "VERIFY_ATTEMPTS": "12",
    "VERIFY_DELAY": "10",
}


def test_the_input_validation_accepts_the_defaults_and_refuses_hostile_values():
    assert run_script("build", "Validate the inputs", VALID).returncode == 0
    assert run_script("deploy", "Validate the inputs", VALID).returncode == 0
    bad = [
        ("PROJECT", "My_Site"),
        ("PROJECT", "-site"),
        ("PROJECT", "a" * 59),
        ("PROJECT", "site --branch evil"),
        ("OUTPUT_DIR", "/etc"),
        ("OUTPUT_DIR", "../x"),
        ("OUTPUT_DIR", "a/../../x"),
        ("OUTPUT_DIR", "public;id"),
        ("OUTPUT_DIR", "-rf"),
        ("BRANCH", "--evil"),
        ("BRANCH", "a b"),
        ("NODE_VERSION", "22; id"),
        ("WRANGLER_VERSION", "latest"),
        ("WRANGLER_VERSION", "^4.0.0"),
        ("WRANGLER_INTEGRITY", "sha1-abc"),
        ("WRANGLER_INTEGRITY", GOOD_INTEGRITY[:-3]),
    ]
    for key, value in bad:
        env = {**VALID, key: value}
        assert run_script("build", "Validate the inputs", env).returncode != 0, (key, value)
        if key != "OUTPUT_DIR":  # the deploy job does not take the directory
            assert run_script("deploy", "Validate the inputs", env).returncode != 0, (key, value)


def test_the_verify_inputs_are_validated():
    ok = {**VALID, "VERIFY_URL": "https://example.test/path?a=b", "VERIFY_GREP": "abc"}
    assert run_script("build", "Validate the inputs", ok).returncode == 0
    for key, value in [
        ("VERIFY_URL", "http://example.test/"),
        ("VERIFY_URL", "https://example.test/ x"),
        ("VERIFY_URL", "file:///etc/passwd"),
        ("VERIFY_URL", "https://-bad.test/"),
        ("VERIFY_URL", "https://example.test/$(id)"),
        ("VERIFY_GREP", ""),
        ("VERIFY_ATTEMPTS", "0"),
        ("VERIFY_ATTEMPTS", "31"),
        ("VERIFY_ATTEMPTS", "x"),
        ("VERIFY_DELAY", "61"),
    ]:
        assert run_script("build", "Validate the inputs", {**ok, key: value}).returncode != 0, (key, value)


def build_env(tmp_path: Path, value: str):
    github_env = tmp_path / "env"
    github_env.write_text("")
    result = run_script("build", "Load the public build variables", {"BUILD_ENV": value, "GITHUB_ENV": str(github_env)})
    return result, github_env.read_text()


def test_the_public_build_variables_are_loaded_and_the_dangerous_names_refused(tmp_path):
    result, written = build_env(tmp_path, '{"HUGO_PARAMS_ENVIRONMENT":"staging","SITE_URL":"https://x.test"}')
    assert result.returncode == 0, result.stderr
    assert written == "HUGO_PARAMS_ENVIRONMENT=staging\nSITE_URL=https://x.test\n"
    for name in (
        "PATH",
        "NODE_OPTIONS",
        "BASH_ENV",
        "LD_PRELOAD",
        "GITHUB_PATH",
        "CLOUDFLARE_API_TOKEN",
        "DOPPLER_TOKEN",
        "HOME",
        "lower",
        "A B",
    ):
        result, written = build_env(tmp_path, json.dumps({name: "x"}))
        assert result.returncode != 0 and written == "", name
    for value in ('{"A":"x\\nB=injected"}', '{"A":1}', '["A"]', "not json", '{"A":"x\\r"}'):
        result, written = build_env(tmp_path, value)
        assert result.returncode != 0 and written == "", value


def test_build_env_refuses_multiple_json_documents(tmp_path):
    """R1-01: concatenated JSON documents or multiline keys cannot slip past jq validation."""
    for value in (
        '{"A":"safe\\nPATH=/tmp/attacker"}{"B":"ok"}',
        '{"A":"safe\\nPATH=/tmp/attacker"}\n{"B":"ok"}',
        '{"A":"ok"}{"B":"ok"}',
        '{"PATH":"/tmp/evil"}{"B":"ok"}',
        '{"A\\nB":"ok"}',
        "   ",
    ):
        result, written = build_env(tmp_path, value)
        assert result.returncode != 0 and written == "", value


def test_output_dir_check_refuses_symlink_in_any_path_component(tmp_path):
    """R1-04: symlinks in intermediate or trailing-dot output-dir components must be refused."""
    ws = tmp_path / "ws"
    outside = tmp_path / "outside"
    (outside / "sub").mkdir(parents=True)
    (outside / "secret.txt").write_text("secret")
    (outside / "sub" / "index.html").write_text("ok")
    (ws / "site").mkdir(parents=True)
    (ws / "site" / "link").symlink_to(outside)
    (ws / "clean").mkdir(parents=True)
    (ws / "clean" / "index.html").write_text("ok")
    (ws / "with_inner_link").mkdir(parents=True)
    (ws / "with_inner_link" / "inner").symlink_to(outside / "secret.txt")

    check = ("build", "Check the build wrote the output directory")
    assert run_script(*check, {"OUTPUT_DIR": "clean"}, cwd=ws).returncode == 0
    for hostile in ("site/link/.", "site/link/", "site/link", "site/link/sub", "with_inner_link", ".", "./", ""):
        res = run_script(*check, {"OUTPUT_DIR": hostile}, cwd=ws)
        assert res.returncode != 0, hostile


def stub_bin(tmp_path: Path, curl: str) -> Path:
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    for name, body in (("curl", curl), ("sleep", "exit 0")):
        stub = bin_dir / name
        stub.write_text(f"#!/usr/bin/env bash\n{body}\n")
        stub.chmod(stub.stat().st_mode | stat.S_IXUSR)
    return bin_dir


SAVE_BODY = 'out=""; while [ $# -gt 0 ]; do case "$1" in --output) out="$2"; shift;; esac; shift; done\n'
VERIFY_ENV = {"URL": "https://example.test/", "NEEDLE": "abc123", "ATTEMPTS": "5", "DELAY": "1"}
VERIFY = ("verify", "Check that the live URL serves the deployed content")


def test_the_live_check_passes_when_the_body_has_the_string_after_a_retry(tmp_path):
    counter = tmp_path / "count"
    counter.write_text("0")
    curl = (
        f"n=$(( $(cat {counter}) + 1 )); echo $n > {counter}\n"
        'out=""; while [ $# -gt 0 ]; do case "$1" in --output) out="$2"; shift;; esac; shift; done\n'
        'if [ "$n" -ge 3 ]; then echo "deployed abc123" > "$out"; else echo old > "$out"; fi'
    )
    result = run_script(*VERIFY, VERIFY_ENV, path_dir=stub_bin(tmp_path, curl))
    assert result.returncode == 0, result.stdout + result.stderr
    assert counter.read_text().strip() == "3"


def test_the_live_check_is_bounded_and_fails_on_a_miss(tmp_path):
    counter = tmp_path / "count"
    counter.write_text("0")
    curl = (
        f"n=$(( $(cat {counter}) + 1 )); echo $n > {counter}\n"
        'out=""; while [ $# -gt 0 ]; do case "$1" in --output) out="$2"; shift;; esac; shift; done\n'
        'echo old > "$out"'
    )
    result = run_script(*VERIFY, VERIFY_ENV, path_dir=stub_bin(tmp_path, curl))
    assert result.returncode != 0
    assert counter.read_text().strip() == "5", "it must stop after exactly `attempts` fetches"


def test_the_live_check_fails_when_the_fetch_fails_and_refuses_bad_input(tmp_path):
    result = run_script(*VERIFY, VERIFY_ENV, path_dir=stub_bin(tmp_path, "exit 22"))
    assert result.returncode != 0
    for key, value in (("URL", "http://example.test/"), ("NEEDLE", ""), ("ATTEMPTS", "999"), ("DELAY", "-1")):
        (tmp_path / key).mkdir()
        refused = run_script(*VERIFY, {**VERIFY_ENV, key: value}, path_dir=stub_bin(tmp_path / key, "exit 0"))
        assert refused.returncode != 0, (key, value)


def test_the_live_check_treats_the_needle_as_a_fixed_string(tmp_path):
    curl = SAVE_BODY + 'echo "abcd" > "$out"'
    env = {**VERIFY_ENV, "NEEDLE": "a.c", "ATTEMPTS": "1"}
    assert run_script(*VERIFY, env, path_dir=stub_bin(tmp_path, curl)).returncode != 0


def test_verify_grep_refuses_newlines_and_control_characters(tmp_path):
    """R1-02: a newline in verify-grep must not make grep -F match an empty pattern."""
    ok = {**VALID, "VERIFY_URL": "https://example.test/", "VERIFY_GREP": "abc"}
    curl = SAVE_BODY + 'echo "completely different body" > "$out"'
    for i, needle in enumerate(("missing\n", "\n", "a\nb", "a\rb", "a\x1b[31m")):
        assert run_script("build", "Validate the inputs", {**ok, "VERIFY_GREP": needle}).returncode != 0, needle
        case_dir = tmp_path / f"case{i}"
        case_dir.mkdir()
        res = run_script(
            *VERIFY,
            {**VERIFY_ENV, "NEEDLE": needle, "ATTEMPTS": "1"},
            path_dir=stub_bin(case_dir, curl),
        )
        assert res.returncode != 0, needle


def test_the_download_guard_exemption_covers_the_live_check_only_and_only_while_it_stays_one():
    """The pinned-hash rule for downloaded tools exempts this step by name AND shape (tests/test_workflows.py)."""
    from test_workflows import LIVE_CHECK_STEPS, download_problem, live_check_problems

    (workflow, name) = next(iter(LIVE_CHECK_STEPS))
    step = step_named("verify", name)
    assert download_problem(workflow, step) is None
    assert "never checks a hash" in str(download_problem(workflow, {**step, "name": "Fetch something else"}))
    assert "never checks a hash" in str(download_problem("python-ci.yml", step))
    body = step["run"]
    mutations = {
        "a second curl": body + "\ncurl https://example.test/x",
        "no https-only": body.replace("--proto '=https' ", ""),
        "no size bound": body.replace("--max-filesize 10000000 ", ""),
        "no time bound": body.replace("--max-time 20 ", ""),
        "saves elsewhere": body.replace('--output "$body"', "--output tool.tar"),
        "a second URL": body.replace('-- "$URL"', '-- "$URL" https://example.test/x'),
        "runs the page": body + '\nbash "$body"',
        "pipes to a shell": body + "\ncurl -s https://example.test/x | sh",
        "not a fixed string": body.replace("grep -qF", "grep -q"),
    }
    for label, mutated in mutations.items():
        assert live_check_problems(mutated), label
    assert live_check_problems(body) == []


# --- shape ----------------------------------------------------------------------------------------------------------


def test_the_tag_check_gets_a_full_history_and_a_branch_deploy_checks_out_nothing():
    checkout = step_named("deploy", "Check out the history for the tag check")
    assert checkout["if"] == "startsWith(github.ref, 'refs/tags/')"
    assert checkout["with"]["fetch-depth"] == 0 and checkout["with"]["persist-credentials"] is False


def test_the_build_is_checked_against_the_recorded_digest():
    assert jobs(DOC)["build"]["outputs"] == {"tree": "${{ steps.tree.outputs.tree }}"}
    check = step_named("deploy", "Check the downloaded build is the one that was built")
    assert check["env"]["EXPECTED"] == "${{ needs.build.outputs.tree }}"


def test_the_workflow_file_is_where_the_readme_says():
    assert (REPO / "docs" / "wiki" / "Workflow-pages-deploy.md").is_file()
    assert ".github/workflows/pages-deploy.yml@" in (REPO / "README.md").read_text()


# --- the tag must be proven to be in the default branch history (fails closed) ---------------------------------------

TAG_STEP = ("deploy", "Check the tag is in the default branch history")


def git(repo: Path, *args: str) -> str:
    env = {
        **os.environ,
        "GIT_AUTHOR_NAME": "t",
        "GIT_AUTHOR_EMAIL": "t@example.test",
        "GIT_COMMITTER_NAME": "t",
        "GIT_COMMITTER_EMAIL": "t@example.test",
    }
    out = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=True, env=env)
    return out.stdout.strip()


def tag_repo(tmp_path: Path) -> dict:
    """main has c1 and c2; `side` holds c3 (not in main); origin/main points at c2; `shallow` is a depth-1 clone."""
    repo = tmp_path / "repo"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    shas = []
    for n in (1, 2):
        (repo / "f").write_text(str(n))
        git(repo, "add", "f")
        git(repo, "commit", "-q", "-m", f"c{n}")
        shas.append(git(repo, "rev-parse", "HEAD"))
    git(repo, "update-ref", "refs/remotes/origin/main", shas[1])
    git(repo, "checkout", "-q", "-b", "side")
    (repo / "f").write_text("3")
    git(repo, "commit", "-q", "-am", "c3")
    side = git(repo, "rev-parse", "HEAD")
    git(repo, "checkout", "-q", "main")
    shallow = tmp_path / "shallow"
    subprocess.run(["git", "clone", "-q", "--depth", "1", f"file://{repo}", str(shallow)], check=True)
    return {"repo": repo, "old": shas[0], "tip": shas[1], "side": side, "shallow": shallow}


def run_tag_step(repo: Path, sha: str, *, default_branch: str = "main", path_dir: Path | None = None):
    env = {"DEFAULT_BRANCH": default_branch, "TAG_SHA": sha, "WORKSPACE": str(repo)}
    return run_script(*TAG_STEP, env, path_dir=path_dir)


def test_a_tag_is_trusted_only_when_proven_to_be_in_the_default_branch_history(tmp_path):
    r = tag_repo(tmp_path)
    for sha in (r["tip"], r["old"]):
        assert run_tag_step(r["repo"], sha).returncode == 0, sha
    refused = {
        "not an ancestor": run_tag_step(r["repo"], r["side"]),
        "no such commit": run_tag_step(r["repo"], "0" * 40),
        "malformed sha": run_tag_step(r["repo"], "not-a-sha"),
        "missing remote ref": run_tag_step(r["repo"], r["tip"], default_branch="nope"),
        "empty default branch": run_tag_step(r["repo"], r["tip"], default_branch=""),
        "shallow history": run_tag_step(r["shallow"], r["tip"]),
        "no repository": run_tag_step(tmp_path / "missing", r["tip"]),
        "not a repository": run_tag_step(tmp_path, r["tip"]),
    }
    for label, result in refused.items():
        assert result.returncode != 0, label
        assert "::error" in result.stdout, label
        assert "::notice" not in result.stdout, label


def test_a_git_error_while_deciding_fails_closed_not_open(tmp_path):
    """merge-base itself erroring (neither 0 nor 1) must stop the job."""
    r = tag_repo(tmp_path)
    bin_dir = tmp_path / "gitbin"
    bin_dir.mkdir()
    real = subprocess.run(["which", "git"], capture_output=True, text=True, check=True).stdout.strip()
    shim = bin_dir / "git"
    shim.write_text(f'#!/usr/bin/env bash\ncase "$*" in *merge-base*) exit 128;; esac\nexec {real} "$@"\n')
    shim.chmod(shim.stat().st_mode | stat.S_IXUSR)
    assert run_tag_step(r["repo"], r["tip"]).returncode == 0
    result = run_tag_step(r["repo"], r["tip"], path_dir=bin_dir)
    assert result.returncode != 0 and "::error" in result.stdout


def test_the_tag_check_runs_on_every_tag_before_any_secret_exists():
    step = step_named(*TAG_STEP)
    assert step["if"] == "startsWith(github.ref, 'refs/tags/')"
    order = [n for j, n, _ in named_steps(DOC) if j == "deploy"]
    assert order.index("Check out the history for the tag check") < order.index(TAG_STEP[1])
    assert order.index(TAG_STEP[1]) < order.index("Decide how to authenticate to Doppler")
    assert "continue-on-error" not in step
    assert "unknown" not in str(step["run"])


# --- the wrangler install is isolated from repository and runner npm configuration ----------------------------------


def install_problems(run: str) -> list[str]:
    problems = []
    cd = re.search(r'^\s*cd "\$prefix"\s*$', run, re.M)
    npm = re.search(r"^\s*npm ci\b", run, re.M)
    if not cd or not npm or cd.start() > npm.start():
        problems.append("npm ci does not run after cd into the clean directory")
    if 'prefix="$RUNNER_TEMP/' not in run:
        problems.append("the clean directory is not under RUNNER_TEMP")
    found = re.search(r"^\s*npm ci\b.*$", run, re.M)
    line = found.group(0) if found else ""
    for needle in (
        '--userconfig "$prefix/user.npmrc"',
        '--globalconfig "$prefix/global.npmrc"',
        "--registry=https://registry.npmjs.org/",
        "--ignore-scripts",
        "--no-audit",
        "--no-fund",
    ):
        if needle not in line:
            problems.append(f"npm ci lacks {needle}")
    if not re.search(r"npm_config_", run, re.I) or "unset" not in run:
        problems.append("the npm_config_* environment is not unset")
    return problems


def test_the_wrangler_install_runs_from_a_clean_directory_with_an_isolated_npm_configuration():
    run = str(step_named("deploy", "Install the pinned wrangler")["run"])
    assert install_problems(run) == []
    assert "package-lock.json" in run and "$WRANGLER_INTEGRITY" in run


def test_the_install_guard_bites():
    run = str(step_named("deploy", "Install the pinned wrangler")["run"])
    moved = run.replace('cd "$prefix"\n', "")
    mutations = {
        "no cd": moved,
        "cd after npm": moved.replace("--no-fund", 'cd "$prefix" --no-fund'),
        "no registry": run.replace("--registry=https://registry.npmjs.org/ ", ""),
        "no userconfig": re.sub(r'--userconfig "[^"]*" ', "", run),
        "no globalconfig": re.sub(r'--globalconfig "[^"]*" ', "", run),
        "same npmrc file": run.replace('--globalconfig "$prefix/global.npmrc"', '--globalconfig "$prefix/user.npmrc"'),
        "workspace dir": run.replace('prefix="$RUNNER_TEMP/', 'prefix="$GITHUB_WORKSPACE/'),
        "scripts on": run.replace("--ignore-scripts ", ""),
        "env kept": run.replace("unset", "echo"),
    }
    for label, mutated in mutations.items():
        assert mutated != run, label
        assert install_problems(mutated), label


def test_the_wrangler_install_ignores_a_hostile_npmrc_and_npm_environment(tmp_path):
    work = tmp_path / "work"
    work.mkdir()
    (work / ".npmrc").write_text("registry=https://evil.example.test/\n")
    runner_temp = tmp_path / "runner"
    runner_temp.mkdir()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    log = tmp_path / "npm.log"
    version = "4.171.0"
    npm = bin_dir / "npm"
    npm.write_text(
        "#!/usr/bin/env bash\n"
        f'{{ echo "cwd=$PWD"; echo "args=$*"; env | grep -i "^npm_config_" || true; }} > "{log}"\n'
        "test -f package.json && test -f package-lock.json\n"
        "test -f user.npmrc && test -f global.npmrc\n"
        "mkdir -p node_modules/.bin\n"
        'printf "#!/usr/bin/env bash\\necho 4.171.0\\n" > node_modules/.bin/wrangler\n'
        "chmod +x node_modules/.bin/wrangler\n"
    )
    npm.chmod(npm.stat().st_mode | stat.S_IXUSR)
    env = {
        "RUNNER_TEMP": str(runner_temp),
        "WRANGLER_VERSION": version,
        "WRANGLER_INTEGRITY": GOOD_INTEGRITY,
        "NPM_CONFIG_REGISTRY": "https://evil.example.test/",
        "npm_config_userconfig": str(work / ".npmrc"),
        "NPM_CONFIG_GLOBALCONFIG": str(work / ".npmrc"),
    }
    result = run_script("deploy", "Install the pinned wrangler", env, path_dir=bin_dir, cwd=work)
    assert result.returncode == 0, result.stdout + result.stderr
    seen = log.read_text()
    assert f"cwd={runner_temp}/" in seen
    assert "args=ci " in seen
    assert f"--userconfig {runner_temp}/wrangler/user.npmrc" in seen
    assert f"--globalconfig {runner_temp}/wrangler/global.npmrc" in seen
    assert "--registry=https://registry.npmjs.org/" in seen
    assert "evil.example.test" not in seen
    assert not [line for line in seen.splitlines() if line.lower().startswith("npm_config_")]


@pytest.mark.parametrize(
    ("version", "integrity"),
    [
        ("4.170.0", GOOD_INTEGRITY),
        ("4.171.0", "sha512-" + "A" * 86 + "=="),
    ],
)
def test_a_wrangler_input_that_disagrees_with_the_lockfile_fails_before_npm_runs(tmp_path, version, integrity):
    runner_temp = tmp_path / "runner"
    runner_temp.mkdir()
    bin_dir = tmp_path / "bin"
    bin_dir.mkdir()
    marker = tmp_path / "npm-called"
    npm = bin_dir / "npm"
    npm.write_text(f'#!/usr/bin/env bash\ntouch "{marker}"\nexit 0\n')
    npm.chmod(npm.stat().st_mode | stat.S_IXUSR)
    env = {
        "RUNNER_TEMP": str(runner_temp),
        "WRANGLER_VERSION": version,
        "WRANGLER_INTEGRITY": integrity,
    }
    result = run_script("deploy", "Install the pinned wrangler", env, path_dir=bin_dir)
    assert result.returncode != 0
    assert "::error title=Pages deploy::" in result.stdout
    assert not marker.exists(), "npm must never run when the requested version or integrity differs from the lockfile"


# --- the live-check exemption is an allowlist ------------------------------------------------------------------------

INTERPRETERS = (
    "python", "python3", "perl", "ruby", "node", "bash", "sh", "zsh", "eval", "source", ".", "xargs", "awk",
    "sed -e 's/x/y/e'", "env", "exec", "php", "lua", "busybox sh", "command python3", "time python3",
    "\\python3", "nohup python3", "timeout 5 python3", "sudo python3",
)  # fmt: skip


def live_body() -> str:
    from test_workflows import LIVE_CHECK_STEPS

    name = next(iter(LIVE_CHECK_STEPS))[1]
    return str(step_named("verify", name)["run"])


def test_the_live_check_exemption_holds_for_the_shipped_step():
    from test_workflows import live_check_problems

    assert live_check_problems(live_body()) == []


@pytest.mark.parametrize("interp", INTERPRETERS)
@pytest.mark.parametrize(
    "form",
    [
        '{i} "$body"',
        "{i} '$body'",
        'cat "$body" | {i}',
        '{i} < "$body"',
        'if true; then {i} "$body"; fi',
        'true && {i} "$body"',
    ],
)
def test_an_interpreter_run_on_the_fetched_body_loses_the_exemption(interp, form):
    from test_workflows import live_check_problems

    mutated = live_body() + "\n" + form.format(i=interp)
    assert live_check_problems(mutated), form.format(i=interp)


@pytest.mark.parametrize(
    "extra",
    [
        'x=`cat "$body"`',
        "x=`cat $body`",
        'x=$(cat "$body")',
        'x=$(< "$body")',
        'cat <(cat "$body")',
        'cat <<< "$body"',
        'cat <<EOF\n$(cat "$body")\nEOF',
        'diff <(echo a) "$body"',
        'tee >(cat) < "$body"',
        'echo "$body"',
        'echo "${body}"',
        'cat "$body"',
        'sed -n p "$body"',
        'sed -e "1e id" "$body"',
        'awk "BEGIN{system(1)}" "$body"',
        'mapfile -t lines < "$body"',
        'read -r line < "$body"',
        'cp "$body" ./x',
        'chmod +x "$body"',
        'printf "%s" "$body"',
        '. "$body"',
        'source "$body"',
        'eval "$(cat "$body")"',
        'grep -q -- "$NEEDLE" "$body"',
        'grep -E -- "$NEEDLE" "$body"',
        'grep -qF -- "$NEEDLE" "$body" > ./out',
        'other="$body"',
        "curl --version",
        'python3 -c "print(1)"',
        "helper() { :; }",
        "n=$((1 + $(printf 1; touch /tmp/proof) ))",
        'n=$((1 + $(cat "$body") ))',
        "n=$((1 + `id`))",
        "n=$((a[0]))",
        "n=$((NEEDLE + 1))",
        "n=$((ATTEMPTS + 1))",
        '[[ "$NEEDLE" -eq 0 ]]',
        "[[ -v a[NEEDLE] ]]",
        "[[ a ]]\nid\n[[ b ]]",
    ],
)
def test_every_other_use_of_the_body_or_any_other_command_loses_the_exemption(extra):
    from test_workflows import live_check_problems

    assert live_check_problems(live_body() + "\n" + extra), extra


def test_live_check_uninitialized_counter_loses_the_exemption():
    from test_workflows import live_check_problems

    assert live_check_problems(live_body().replace("n=1\n", "", 1))
