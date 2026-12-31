"""The egress policy: the exact-string input check, the policy expressions, the defaults, and no canary.

The egress canary (a step that probed GitHub from the runner after harden-runner) was removed on 2026-11-14
(#412): EX-0001 closed on 2026-11-02 and the step outlived it. `test_no_egress_canary_is_left` keeps it out.

`egress-policy-check` is a composite action whose `run:` script is inlined, byte for byte, as the first step of
every job that has a policy input (a reusable workflow cannot name the commit it runs from, so it cannot call the
action by path; see docs/wiki/Design-rules.md). Its copies are held identical here.
"""

import copy
import functools
import itertools
import json
import os
import re
import shlex
import shutil
import stat
import subprocess
import time
from pathlib import Path

import pytest
import yaml
from workflow_files import collect_actions, collect_workflows

REPO = Path(__file__).resolve().parent.parent
YAML_LOADER = getattr(yaml, "CSafeLoader", yaml.SafeLoader)


def _load_yaml(text: str):
    return yaml.load(text, Loader=YAML_LOADER)


SCRIPT_SUFFIXES = (".sh", ".bash", ".py", ".ps1", ".js", ".mjs", ".rb", ".yaml", ".yml")
SKIP_WALK_DIRS = frozenset({".git", ".venv", ".pytest_cache", ".ruff_cache", "__pycache__"})
REPO_EXCLUDE_DIRS = frozenset({REPO / "tests", REPO / "docs"})


def _is_executable_script(path: Path, st: os.stat_result) -> bool:
    """True when a regular file is executable (mode bit or `#!` shebang), regardless of suffix."""
    if st.st_mode & 0o111:
        return True
    try:
        with path.open("rb") as fh:
            return fh.read(2) == b"#!"
    except OSError:
        return False


def collect_scripts(roots: list[Path], *, exclude_dirs: set[Path] | frozenset[Path] | None = None) -> list[Path]:
    """Every script or YAML file (`.sh`, `.bash`, `.py`, `.ps1`, `.js`, `.mjs`, `.rb`, `.yaml`, `.yml`) and every
    executable or shebang-bearing script (with or without a suffix) under the given roots: a workflow can invoke any
    of them by path, so a probe there is as much a canary as one inlined in a `run:` block."""
    excluded = {d.resolve() for d in (exclude_dirs or ())}
    found: set[Path] = set()
    for root in roots:
        if not root.exists():
            continue
        for dirpath, dirnames, filenames in os.walk(root):
            current = Path(dirpath)
            dirnames[:] = [d for d in dirnames if d not in SKIP_WALK_DIRS and (current / d).resolve() not in excluded]
            for name in filenames:
                p = current / name
                try:
                    st = p.stat()
                except OSError:
                    continue
                if not stat.S_ISREG(st.st_mode):
                    continue
                if p.suffix.lower() in SCRIPT_SUFFIXES or _is_executable_script(p, st):
                    found.add(p)
    return sorted(found)


WORKFLOWS = collect_workflows(REPO / ".github" / "workflows")


CHECK = REPO / ".github" / "actions" / "egress-policy-check" / "action.yml"


def check_script() -> str:
    return yaml.safe_load(CHECK.read_text())["runs"]["steps"][0]["run"]


def run_check(env: dict[str, str]):
    clean = {k: v for k, v in os.environ.items() if not k.startswith("POLICY_")}
    return subprocess.run(
        ["bash", "-eo", "pipefail", "-c", check_script()],
        capture_output=True,
        text=True,
        timeout=20,
        env={**clean, **env},
    )


@pytest.mark.parametrize(
    "env",
    [
        {"POLICY_EGRESS_POLICY": "audit"},
        {"POLICY_EGRESS_POLICY": "block"},
        {"POLICY_EGRESS_POLICY": "audit", "POLICY_EGRESS_POLICY_SECRETLESS": "block"},
        {
            "POLICY_EGRESS_POLICY": "block",
            "POLICY_EGRESS_POLICY_SECRETLESS": "audit",
            "POLICY_DISTRO_EGRESS_POLICY": "block",
            "POLICY_SEMGREP_EGRESS_POLICY": "audit",
        },
        {},  # a workflow that declares none of them
    ],
)
def test_the_policy_check_accepts_exact_audit_and_block(env):
    done = run_check(env)
    assert done.returncode == 0, done.stdout + done.stderr
    assert done.stdout == ""


HOSTILE = [
    "typo",
    "",
    "Block",
    "AUDIT",
    "audit ",
    " block",
    "audit|audit",
    "audit|block",
    "audit,block",
    "audit\nblock",
    "audit\n",
    "block\n::warning::injected",
    "::error::injected",
    "::set-output name=x::y",
    "'; echo pwned #",
    '"; echo pwned #',
    "$(echo pwned)",
    "`echo pwned`",
    "caf\u00e9 \u202e audit",
    "a" * 2000,
]


@pytest.mark.parametrize("value", HOSTILE, ids=lambda v: repr(v)[:30])
@pytest.mark.parametrize(
    "var,name",
    [
        ("POLICY_EGRESS_POLICY", "egress-policy"),
        ("POLICY_EGRESS_POLICY_SECRETLESS", "egress-policy-secretless"),
        ("POLICY_DISTRO_EGRESS_POLICY", "distro-egress-policy"),
        ("POLICY_SEMGREP_EGRESS_POLICY", "semgrep-egress-policy"),
    ],
)
def test_the_policy_check_rejects_anything_else_and_never_echoes_it(var, name, value):
    done = run_check({var: value})
    out = done.stdout + done.stderr
    assert done.returncode == 1, out
    assert out == (
        f"::error title=egress policy::the {name} input must be exactly 'audit' or 'block' "
        f"(its value is {len(value)} characters long)\n"
    ), "the message is fixed text, the input name and a length; nothing a caller passes appears in it"
    assert "::warning::" not in out and "injected" not in out and "pwned" not in out


def test_the_policy_check_reports_every_bad_input_by_name():
    done = run_check({"POLICY_EGRESS_POLICY": "typo", "POLICY_EGRESS_POLICY_SECRETLESS": "audit|audit"})
    assert done.returncode == 1
    assert "the egress-policy input" in done.stdout and "the egress-policy-secretless input" in done.stdout
    assert done.stdout.count("::error") == 2


CHECK_NAME = "Validate the egress policy inputs"


def workflow_jobs():
    """Every job that has a harden-runner step, with its steps after the leading policy check (if it has one)."""
    for path in WORKFLOWS:
        doc = yaml.safe_load(path.read_text())
        for name, job in doc["jobs"].items():
            raw = job.get("steps") or []
            steps = raw[1:] if raw and raw[0].get("name") == CHECK_NAME else raw
            if steps and str(steps[0].get("uses", "")).startswith("step-security/harden-runner@"):
                yield path, name, job, steps


def test_the_policy_check_is_the_first_step_of_every_job_that_has_it():
    """It runs before anything consumes a policy, harden-runner included. No step may precede it."""
    seen = 0
    for path in WORKFLOWS:
        for name, job in yaml.safe_load(path.read_text())["jobs"].items():
            names = [s.get("name") for s in job.get("steps") or []]
            if CHECK_NAME in names:
                seen += 1
                assert names.index(CHECK_NAME) == 0, f"{path.name}:{name}: a step runs before the policy check"
                assert names.count(CHECK_NAME) == 1
    assert seen > 60


def test_every_job_that_can_block_has_the_policy_check_except_the_hardcoded_audit_workflow():
    for path, name, job, _steps in workflow_jobs():
        if path.name in ("ci.yml", "audit.yml", "main-verify.yml", "fleet-status.yml", "release.yml", "link-check.yml"):
            continue
        assert job["steps"][0].get("name") == CHECK_NAME, f"{path.name}:{name}"


def test_something_was_collected():
    assert len(list(workflow_jobs())) > 60


def effective_allow_list(path: Path, expression: str) -> str:
    """The step's allowed-endpoints with each `${{ inputs.X }}` replaced by X's default (a caller's override aside)."""
    doc = yaml.safe_load(path.read_text())
    inputs = ((doc.get(True) or doc.get("on")).get("workflow_call") or {}).get("inputs", {})
    return re.sub(r"\$\{\{ inputs\.([\w-]+) \}\}", lambda m: str(inputs[m.group(1)].get("default", "")), expression)


RUNNER_CASES = [
    "ubuntu-latest",
    "ubuntu-24.04-arm",
    "Ubuntu-Latest",
    "windows-latest",
    "macos-26",
    "self-hosted",
    "",
    "linux",
    "ubuntu-latest,self-hosted",
    '["ubuntu-latest"]',
    '["self-hosted","linux"]',
    ["self-hosted", "linux"],
    ["ubuntu-latest"],
    "ubuntu-latest-4-cores",
    "ubuntu-24.04-16core",
    "my-org-large-runner",
    None,
]


def runner_is_hosted(label) -> bool:
    """The oracle for the label check. `contains(fromJSON(list), label)` compares strings case-insensitively, so
    this lowercases both sides on purpose; a non-string (a list or object) never matches."""
    return isinstance(label, str) and label.lower() in {x.lower() for x in hosted_labels()}


POLICY_INPUTS = ("egress-policy", "egress-policy-secretless", "distro-egress-policy", "semgrep-egress-policy")
VALUES = ["audit", "block", "typo", "", "Block", "AUDIT"]
# `runner.environment` is `github-hosted` or `self-hosted` (GitHub Docs, contexts, runner context). Anything else
# must never give audit. GitHub's string comparison is case-insensitive, so the capitalizations below are equal.
ENVIRONMENTS = ["github-hosted", "self-hosted", "", None, "GitHub-Hosted", "GITHUB-HOSTED", "github-hosted ", "hosted"]


def declared_policy_inputs(path: Path) -> list[str]:
    doc = yaml.safe_load(path.read_text())
    inputs = ((doc.get(True) or doc.get("on")).get("workflow_call") or {}).get("inputs", {})
    return sorted(n for n in inputs if n in POLICY_INPUTS)


RECORD = REPO / "docs" / "security" / "exceptions" / "EX-0001-harden-runner-block-westus2.md"


def hosted_labels() -> list[str]:
    """The ONE list of GitHub-hosted runner labels: the exception record (it cites the GitHub docs page)."""
    text = RECORD.read_text()
    block = text.split("<!-- hosted-runner-labels:begin -->")[1].split("<!-- hosted-runner-labels:end -->")[0]
    labels = [line.strip() for line in block.splitlines() if line.strip() and not line.startswith("```")]
    assert len(labels) >= 15 and len(labels) == len(set(labels))
    return labels


def eq(left, right: str) -> bool:
    """GitHub's `==` on strings is case-insensitive; null (an undefined context value) equals no string."""
    return isinstance(left, str) and left.lower() == right.lower()


def evaluate(expression: str, values: dict[str, str], runner=None, environment="github-hosted", runner_os="Linux"):
    """The expression forms used for a policy: inputs.X, runner.environment, == 'lit' (case-insensitive like
    GitHub's), &&, ||, parentheses, and contains(fromJSON('[...]'), <runner>) against the hosted-label list."""
    body = re.fullmatch(r"\$\{\{ (.*) \}\}", expression).group(1)

    def hosted(m):
        assert json.loads(m.group(1)) == hosted_labels(), (
            "a workflow embeds a hosted-label list that differs from EX-0001"
        )
        return "H(R)"

    body = re.sub(
        r"contains\(fromJSON\('(\[[^']*\])'\), (?:matrix\.runner|inputs\.runner|fromJSON\(inputs\.runs-on\))\)",
        hosted,
        body,
    )
    body = re.sub(r"hashFiles\([^)]*\) != ''", "T", body)  # a manifest exists: the cache is wanted
    # parallel-ci.yml: a pin file was named (a needs output is not empty) and the matrix leg asks for the cache
    body = re.sub(r"needs\.[\w.-]+ != ''", "T", body)
    body = re.sub(r"matrix\.(?:pip-cache|tools)", "T", body)
    body = body.replace("runner.environment", "N")
    body = re.sub(r"runner\.os == ('[\w-]*')", r"Q(O, \1)", body)
    body = re.sub(r"inputs\.([\w-]+)", lambda m: f"V[{m.group(1)!r}]", body)
    body = re.sub(r"(V\['[\w-]+'\]|N) == ('[\w-]*')", r"Q(\1, \2)", body)
    py = body.replace("&&", " and ").replace("||", " or ")
    assert re.fullmatch(r"[\sVHRNOQT\[\]'a-zA-Z\-=(),]*", py), f"unexpected syntax in a policy expression: {py}"

    def is_hosted(label):  # a list or other type never matches a label
        return isinstance(label, str) and label.lower() in {x.lower() for x in hosted_labels()}

    env = {"V": values, "H": is_hosted, "R": runner, "N": environment, "O": runner_os, "Q": eq, "T": True}
    return eval(py, {"__builtins__": {}}, env)  # noqa: S307 - our own fixed expression


def test_the_runner_check_follows_the_hosted_list():
    lst = json.dumps(hosted_labels(), separators=(",", ":"))
    expr = (
        "${{ (inputs.a == 'audit' && runner.environment == 'github-hosted' && contains(fromJSON('"
        + lst
        + "'), matrix.runner)) && 'audit' || 'block' }}"
    )
    assert evaluate(expr, {"a": "audit"}, "ubuntu-24.04") == "audit"
    assert evaluate(expr, {"a": "audit"}, "self-hosted") == "block"
    assert evaluate(expr, {"a": "audit"}, ["ubuntu-24.04"]) == "block"
    assert evaluate(expr, {"a": "block"}, "ubuntu-24.04") == "block"
    # A self-hosted runner can carry a hosted label; the runtime context is what stops it.
    assert evaluate(expr, {"a": "audit"}, "ubuntu-24.04", environment="self-hosted") == "block"
    assert evaluate(expr, {"a": "audit"}, "ubuntu-24.04", environment=None) == "block"
    assert evaluate(expr, {"a": "audit"}, "ubuntu-24.04", environment="") == "block"
    assert evaluate(expr, {"a": "audit"}, "ubuntu-24.04", environment="GitHub-Hosted") == "audit"  # case-insensitive


def test_the_evaluator_follows_github_semantics():
    audit_or_block = "${{ inputs.a == 'audit' && 'audit' || 'block' }}"
    assert evaluate(audit_or_block, {"a": "audit"}) == "audit"
    assert evaluate(audit_or_block, {"a": "typo"}) == "block"
    either = "${{ (inputs.a == 'audit' || inputs.b == 'audit') && 'audit' || 'block' }}"
    assert evaluate(either, {"a": "x", "b": "audit"}) == "audit"


@pytest.mark.parametrize("path,name,job,steps", list(workflow_jobs()), ids=lambda v: v if isinstance(v, str) else "")
def test_every_job_gets_the_policy_check_before_harden_runner(path, name, job, steps):
    policy = steps[0]["with"]["egress-policy"]
    if path.name in ("main-verify.yml", "link-check.yml"):
        pytest.skip(f"{path.name} is audit by construction, there is nothing to guard")
    hardcoded = policy == "block"  # audit.yml, ci.yml, fleet-status.yml
    declared = declared_policy_inputs(path)
    if not hardcoded:
        check = job["steps"][0]
        assert check.get("name") == CHECK_NAME, f"{path.name}:{name}: the policy check must be the first step"
        assert check["run"] == check_script(), f"{path.name}:{name} policy check differs from the composite action"
        assert "if" not in check, "the check must run whatever the policy is"
        assert check["env"] == {"POLICY_" + n.upper().replace("-", "_"): f"${{{{ inputs.{n} }}}}" for n in declared}, (
            f"{path.name}:{name}: one environment variable per policy input, never a joined string"
        )
        assert check["working-directory"] == "${{ github.workspace }}" and check["shell"] == "bash"
    if hardcoded:
        return
    # One effective policy, written twice: harden-runner and its telemetry switch.
    inner = policy[len("${{ ") : -len(" }}")]
    assert steps[0]["with"]["disable-telemetry"] == "${{ (" + inner + ") == 'block' }}"
    dynamic = str(job.get("runs-on")) in (
        "${{ matrix.runner }}",
        "${{ inputs.runner }}",
        "${{ fromJSON(inputs.runs-on) }}",
    )
    secretless = (path.name, name) not in KEPT_BLOCK
    if secretless and not dynamic:
        assert job["runs-on"].lower() in {x.lower() for x in hosted_labels()}, f"{path.name}:{name}: not a hosted label"
    assert ("contains(fromJSON(" in policy) is (secretless and dynamic), f"{path.name}:{name}: runner check misplaced"
    runners = RUNNER_CASES if dynamic else [None]
    used = sorted(set(re.findall(r"inputs\.([\w-]+)", policy)) - {"runner", "runs-on"})
    assert ("runner.environment == 'github-hosted'" in policy) is secretless, (
        f"{path.name}:{name}: runtime check misplaced"
    )
    for runner in runners:
        for environment in ENVIRONMENTS:
            for combo in itertools.product(VALUES, repeat=len(used)):
                values = dict(zip(used, combo, strict=True))
                result = evaluate(policy, values, runner, environment)
                assert result in ("audit", "block")
                assert evaluate(steps[0]["with"]["disable-telemetry"], values, runner, environment) is (
                    result == "block"
                )
                wants_audit = any(v.lower() == "audit" for v in values.values())  # GitHub compares case-insensitively
                runtime_hosted = (not secretless) or (environment or "").lower() == "github-hosted"
                label_hosted = (not secretless) or (not dynamic) or runner_is_hosted(runner)
                expected = "audit" if wants_audit and runtime_hosted and label_hosted else "block"
                assert result == expected, (
                    f"{path.name}:{name}: audit needs the input, runner.environment and the label to agree"
                )


# Jobs that hold a token and take no egress input at all: a literal `block` and a literal allow-list, so no caller can
# widen where the token may go (tests/test_upstream_sync.py pins the list). Every one is also in KEPT_BLOCK.
FIXED_BLOCK = {("upstream-sync.yml", "plan"), ("upstream-sync.yml", "publish")}


def test_the_effective_policy_follows_the_right_inputs():
    """audit only when the input the job answers to equals `audit` (GitHub's `==` ignores case); distro and
    semgrep need either to say so. The exact-string control is the policy check, see the test that pins it."""
    seen = 0
    for path, name, _job, steps in workflow_jobs():
        if path.name in ("ci.yml", "audit.yml", "main-verify.yml", "fleet-status.yml", "release.yml", "link-check.yml"):
            continue
        seen += 1
        used = set(re.findall(r"inputs\.([\w-]+)", steps[0]["with"]["egress-policy"])) - {"runner", "runs-on"}
        if (path.name, name) in FIXED_BLOCK:
            assert steps[0]["with"]["egress-policy"] == "block" and used == set(), f"{path.name}:{name}"
        elif (path.name, name) in KEPT_BLOCK:
            assert used == {"egress-policy"}, f"{path.name}:{name}"
        elif (path.name, name) in {("python-ci.yml", "distro"), ("bash-ci.yml", "distro")}:
            assert used == {"egress-policy-secretless", "distro-egress-policy"}
        elif (path.name, name) == ("security.yml", "semgrep"):
            assert used == {"egress-policy-secretless", "semgrep-egress-policy"}
        else:
            assert used == {"egress-policy-secretless"}, f"{path.name}:{name}"
    assert seen > 60


# --- which jobs may follow the secretless input -----------------------------------------------------

# Kept in block on purpose (docs/security/exceptions/EX-0001-harden-runner-block-westus2.md, "Scope").
KEPT_BLOCK = {
    (
        "agent-scan.yml",
        "skill-scan",
    ),  # its SARIF artifact is uploaded verbatim by the job that holds security-events: write
    ("agent-scan.yml", "mcp-scan"),  # likewise
    ("artifact-release.yml", "build"),  # builds the file that is signed and published
    ("artifact-release.yml", "publish"),  # contents: write, id-token, attestations
    ("container-release.yml", "plan"),  # its outputs choose the runners and the image name of the privileged build
    ("container-release.yml", "build"),  # packages: write
    (
        "container-release.yml",
        "build-local",
    ),  # runs the caller's Dockerfile and test command; keeps the operator's egress policy as `build` does
    ("container-release.yml", "merge"),  # packages: write, id-token, Doppler
    ("dast.yml", "scan"),  # its SARIF artifact is uploaded verbatim by the job that holds security-events: write
    ("dependabot-auto-merge.yml", "auto-merge"),  # contents and pull-requests: write
    ("docs-pages.yml", "build"),  # runs caller code; its artifact is deployed verbatim by `deploy`
    ("docs-pages.yml", "deploy"),  # pages: write, id-token
    ("lory-audit.yml", "audit"),  # LORY_PIPELINE_TOKEN, a third-party bearer token
    ("pin-comments.yml", "pin-comments"),  # the job token goes to the GitHub API lookups
    ("stale-actions.yml", "stale-actions"),  # the job token goes to api.github.com for release lookups
    ("project-sync.yml", "sync"),  # id-token, Doppler, a GitHub App token
    ("repin.yml", "repin"),  # a GitHub App token that can push workflow files and open pull requests
    ("pages-deploy.yml", "build"),  # runs caller code; its artifact is deployed by `deploy`
    ("pages-deploy.yml", "deploy"),  # id-token, Doppler, the Cloudflare token
    ("python-ci.yml", "coverage"),  # id-token, Doppler, the Codecov upload
    ("python-ci.yml", "classify"),  # job token reaches api.github.com to list the PR's files; read-only (#460)
    ("python-fuzz.yml", "fuzz"),  # job token reads the corpus release and stages an artifact for persist-corpus (#120)
    ("python-fuzz.yml", "persist-corpus"),  # contents: write for the dedicated non-SemVer corpus prerelease (#120)
    ("tofu-ci.yml", "classify"),  # job token reaches api.github.com to list the PR's files; read-only (#460)
    ("bash-ci.yml", "classify"),  # likewise
    ("security.yml", "classify"),  # job token reaches api.github.com to list the PR's files; read-only (#462)
    ("python-package-release.yml", "build"),  # builds the distribution that is published
    ("python-package-release.yml", "github-release"),  # contents: write, id-token, attestations
    ("security.yml", "snyk"),  # id-token, Doppler, SNYK_TOKEN
    ("security.yml", "scorecard"),  # id-token
    ("tofu-ci.yml", "plan"),  # id-token, Doppler
    ("upstream-sync.yml", "plan"),  # the job token reads the API; its outputs choose what the later jobs do
    ("upstream-sync.yml", "build"),  # runs the caller's commands; its artifact is applied by the privileged `publish`
    ("upstream-sync.yml", "publish"),  # contents and pull-requests: write
    ("token-drift.yml", "drift"),  # the job token goes to api.github.com for the live check; read-only, no secret
    ("verify-published.yml", "verify"),  # packages: read; gh attestation verify with the job token
    ("verify-published.yml", "verify-release"),  # gh release download and attestation verify with the job token
    ("wiki-publish.yml", "generate"),  # runs caller code; its artifact is pushed verbatim by `publish`
    ("wiki-publish.yml", "publish"),  # contents: write
}
# Documented extensions to "secretless" (EX-0001, "Widening of 2026-10-26", issue #225). Each is pinned exactly:
# the job may hold that and nothing else, so a new grant or secret on it still fails the guard.
ALLOWED_HOLDINGS = {
    # the comment-scoped job token for the PR summary comment; no stored secret, no OIDC, no publish scope
    ("security.yml", "dependency-review"): ["pull-requests: write"],
}
# A job whose artifact is a data report a kept-block job uploads to a third party, never code that is published.
ARTIFACT_TO_PRIVILEGED_OK = {("python-ci.yml", "test")}  # the coverage report that `coverage` sends to Codecov
# Jobs that hold a stored secret, an OIDC token or a publish-capable token: they must stay in block (issue #225).
MUST_STAY_BLOCK = {
    ("python-ci.yml", "coverage"),  # id-token, Doppler, Codecov
    ("security.yml", "snyk"),  # Doppler, SNYK_TOKEN
    ("security.yml", "scorecard"),  # id-token, publishes results
    ("tofu-ci.yml", "plan"),  # id-token, Doppler
    ("container-release.yml", "build"),  # packages: write, id-token, Doppler
    ("container-release.yml", "merge"),  # packages: write, id-token, Doppler
    ("artifact-release.yml", "publish"),  # contents: write, id-token, attestations
    ("python-fuzz.yml", "persist-corpus"),  # contents: write for the dedicated corpus prerelease (#120)
    ("python-package-release.yml", "github-release"),  # contents: write, id-token, attestations
    ("docs-pages.yml", "deploy"),  # pages: write, id-token
    ("wiki-publish.yml", "publish"),  # contents: write
    ("project-sync.yml", "sync"),  # GitHub App token, Doppler
    ("repin.yml", "repin"),  # GitHub App token with contents, pull-requests and workflows write
    ("pages-deploy.yml", "deploy"),  # id-token, Doppler, the Cloudflare token
    ("upstream-sync.yml", "plan"),  # the job token reads the API
    ("upstream-sync.yml", "publish"),  # contents and pull-requests: write
    ("verify-published.yml", "verify"),  # the job token goes to gh attestation verify
    ("verify-published.yml", "verify-release"),  # the job token goes to gh release download
}
# The widening of 2026-10-26: these follow the secretless input although they were in block before.
WIDENED = {("security.yml", "dependency-review"), ("python-ci.yml", "test")}
SECRET_MARKERS = (
    "${{ secrets.",
    "doppler",
    "id-token",
    "DOPPLER",
    "attestations",
    "github.token",
    "GITHUB_TOKEN",
    "GH_TOKEN",
)
TOKEN_KEYS = ("token", "github-token", "password", "registry-password")


def test_the_classification_table_names_real_jobs():
    real = {(path.name, name) for path, name, _, _ in workflow_jobs()}
    assert KEPT_BLOCK <= real, sorted(KEPT_BLOCK - real)


EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.DOTALL)
# The `secrets` context in every spelling: secrets.X, secrets['X'], secrets["X"], secrets[expr], toJSON(secrets),
# any whitespace or case; a name that merely contains the word (secretless, my-secrets) does not count.
SECRETS_CONTEXT = re.compile(r"(?<![\w.\-'\"])secrets(?![\w\-])", re.IGNORECASE)
GITHUB_TOKEN_CONTEXT = re.compile(r"github\s*(\.\s*token\b|\[\s*['\"]token['\"]\s*\])", re.IGNORECASE)
# An upstream output that carries a credential (a plain data output, such as a file name, is not one).
NEEDS_OUTPUT = re.compile(
    r"(?<![\w.\-])needs\b[^}]*?(token|secret|password|passwd|credential|apikey|api-key|api_key)", re.IGNORECASE
)
JOB_LEVEL_SECRET_KEYS = ("secrets", "container", "services")


def strings_in(node):
    """Every key and every string value anywhere in a mapping, so no placement is skipped."""
    if isinstance(node, dict):
        for k, v in node.items():
            yield str(k)
            yield from strings_in(v)
    elif isinstance(node, list):
        for v in node:
            yield from strings_in(v)
    elif isinstance(node, str):
        yield node


def what_a_job_holds(job: dict) -> list[str]:
    """Everything that disqualifies a job from the secretless input (EX-0001, "Scope"). Scans the whole job
    mapping (job-level env, with, secrets, container, services, every step), not only the steps."""
    found = []
    grants = dict(job.get("permissions") or {})
    if grants.pop("contents", "read") != "read":
        found.append("contents write")
    if grants.pop("security-events", "write") != "write":
        found.append("security-events")
    found += [f"{scope}: {level}" for scope, level in grants.items()]
    steps = list(job.get("steps") or [])
    scanned = {k: v for k, v in job.items() if k != "steps"}
    scanned["steps"] = steps
    texts = list(strings_in(scanned))
    # `if:` conditions are expressions without the ${{ }} wrapper
    expressions = [e for t in texts for e in EXPRESSION.findall(t)]
    expressions += [str(v) for node in [job, *steps] for v in [node.get("if")] if v is not None]
    if any(SECRETS_CONTEXT.search(e) for e in expressions) or any(k in job for k in JOB_LEVEL_SECRET_KEYS):
        found.append("secrets context")
    if any(GITHUB_TOKEN_CONTEXT.search(e) for e in expressions):
        found.append("github.token")
    if any(NEEDS_OUTPUT.search(e) for e in expressions):
        found.append("needs output")
    dumped = [yaml.safe_dump(scanned)]
    found += [m for m in SECRET_MARKERS if m not in ("${{ secrets.", "github.token") and any(m in t for t in dumped)]
    if "github.token" in dumped[0] and "github.token" not in found:
        found.append("github.token")
    # A token handed to an action beyond the default (checkout and harden-runner use the job token themselves).
    found += [f"with.{k}" for s in steps for k in (s.get("with") or {}) if k in TOKEN_KEYS]
    found += [f"with.{k}" for k in (job.get("with") or {}) if k in TOKEN_KEYS]
    return found


def artifact_feeds_a_privileged_job(path: Path, name: str, kept=None) -> bool:
    """True when a job kept in block needs `name` and downloads an artifact or reads its outputs."""
    kept = KEPT_BLOCK if kept is None else kept
    doc = yaml.safe_load(path.read_text())
    for other, job in doc["jobs"].items():
        needs = job.get("needs") or []
        needs = [needs] if isinstance(needs, str) else needs
        if name not in needs or (path.name, other) not in kept:
            continue
        text = yaml.safe_dump(job)
        if "download-artifact" in text or f"needs.{name}.outputs" in text:
            return True
    return False


@pytest.mark.parametrize("path,name,job,steps", list(workflow_jobs()), ids=lambda v: v if isinstance(v, str) else "")
def test_a_job_follows_the_secretless_input_only_if_it_holds_nothing(path, name, job, steps):
    policy = steps[0]["with"]["egress-policy"]
    if path.name in ("ci.yml", "audit.yml", "main-verify.yml", "fleet-status.yml", "release.yml", "link-check.yml"):
        pytest.skip("hardcoded policies")
    follows_secretless = "egress-policy-secretless" in policy
    assert follows_secretless == ((path.name, name) not in KEPT_BLOCK), f"{path.name}:{name} is classified differently"
    if follows_secretless:
        key = (path.name, name)
        assert what_a_job_holds(job) == ALLOWED_HOLDINGS.get(key, []), (
            f"{path.name}:{name} holds something and must follow egress-policy"
        )
        assert key in ARTIFACT_TO_PRIVILEGED_OK or not artifact_feeds_a_privileged_job(path, name), (
            f"{path.name}:{name} feeds a privileged job"
        )


def test_the_widening_of_2026_10_26_is_pinned_both_ways():
    """Issue #225: the two widened jobs follow the secretless input; every job that holds a secret, OIDC or a
    publish-capable token stays in block, and no widened job is also on the must-stay list."""
    policies = {(p.name, n): s[0]["with"]["egress-policy"] for p, n, _j, s in workflow_jobs()}
    for key in sorted(WIDENED):
        assert "egress-policy-secretless" in policies[key], f"{key} must follow egress-policy-secretless"
        assert key not in KEPT_BLOCK
    for key in sorted(MUST_STAY_BLOCK):
        assert key in policies, f"{key} is not a real job"
        assert key in KEPT_BLOCK, f"{key} holds a secret, OIDC or a publish token and must stay in KEPT_BLOCK"
        assert "egress-policy-secretless" not in policies[key], f"{key} must stay in block"
        assert "runner.environment" not in policies[key]
    assert not WIDENED & MUST_STAY_BLOCK


def test_the_widened_jobs_hold_exactly_what_the_record_says():
    by_key = {(p.name, n): j for p, n, j, _s in workflow_jobs()}
    assert what_a_job_holds(by_key[("security.yml", "dependency-review")]) == ["pull-requests: write"]
    assert what_a_job_holds(by_key[("python-ci.yml", "test")]) == []
    # the comment token is the only write scope; nothing else is handed to the review action
    review = yaml.safe_dump(by_key[("security.yml", "dependency-review")])
    for marker in ("secrets.", "id-token", "doppler", "DOPPLER", "repo-token"):
        assert marker not in review


def test_the_extension_tables_do_not_hide_a_new_grant():
    """Negative case: the extension allows exactly one holding on one job and nothing for any other."""
    assert ALLOWED_HOLDINGS == {("security.yml", "dependency-review"): ["pull-requests: write"]}
    widened_job = {"permissions": {"contents": "read", "pull-requests": "write", "id-token": "write"}}
    assert what_a_job_holds(widened_job) != ALLOWED_HOLDINGS[("security.yml", "dependency-review")]
    with_secret = {"permissions": {"contents": "read", "pull-requests": "write"}, "steps": [{"run": "doppler x"}]}
    assert what_a_job_holds(with_secret) != ALLOWED_HOLDINGS[("security.yml", "dependency-review")]
    assert ARTIFACT_TO_PRIVILEGED_OK == {("python-ci.yml", "test")}


def test_the_record_lists_the_widened_jobs_and_the_order():
    text = RECORD.read_text()
    assert "Widening of 2026-10-26" in text and "#225" in text
    relaxed = text.split("Relaxed (policy follows", 1)[1].split("**Kept in `block`**", 1)[0]
    rows = {line.split("|")[1].strip(): line for line in relaxed.splitlines() if line.startswith("| `")}
    assert "`dependency-review`" in rows["`security.yml`"]
    assert "`test`" in rows["`python-ci.yml`"]
    kept = text.split("**Kept in `block`**", 1)[1].split("Ambiguous means", 1)[0]
    assert "`dependency-review`" not in kept
    assert "| `python-ci.yml` | `test` |" not in kept
    assert "| Expires | was 2026-11-07" in text  # the original expiry stays in the history


@pytest.mark.parametrize(
    "job,expected",
    [
        ({"permissions": {"contents": "write"}}, "contents write"),
        ({"permissions": {"contents": "read", "id-token": "write"}}, "id-token: write"),
        ({"permissions": {"contents": "read", "packages": "read"}}, "packages: read"),
        ({"permissions": {"contents": "read"}, "steps": [{"env": {"T": "${{ secrets.X }}"}}]}, "secrets context"),
        ({"permissions": {"contents": "read"}, "steps": [{"run": "doppler run -- true"}]}, "doppler"),
        ({"permissions": {"contents": "read"}, "steps": [{"env": {"T": "${{ github.token }}"}}]}, "github.token"),
        ({"permissions": {"contents": "read"}, "steps": [{"env": {"GH_TOKEN": "x"}, "run": "gh x"}]}, "GH_TOKEN"),
        ({"permissions": {"contents": "read"}, "steps": [{"uses": "a/b@1", "with": {"token": "x"}}]}, "with.token"),
    ],
)
def test_the_guard_bites_a_job_that_holds_something(job, expected):
    assert expected in what_a_job_holds(job)


def test_the_artifact_guard_bites(tmp_path):
    wf = tmp_path / "w.yml"
    wf.write_text(
        "jobs:\n  a:\n    steps: []\n  b:\n    needs: a\n    steps:\n      - uses: actions/download-artifact@1\n"
    )
    assert artifact_feeds_a_privileged_job(wf, "a", kept={("w.yml", "b")})
    assert not artifact_feeds_a_privileged_job(wf, "a", kept=set())
    assert not artifact_feeds_a_privileged_job(wf, "b", kept={("w.yml", "b")})


def test_the_guard_accepts_a_sarif_upload_and_a_read_only_job():
    assert what_a_job_holds({"permissions": {"contents": "read", "security-events": "write"}}) == []
    assert what_a_job_holds({"permissions": {"contents": "read"}, "steps": [{"run": "true"}]}) == []


# --- caches: an audit-mode job neither restores nor saves one --------------------------------------
#
# Code that runs in an audit job can write a poisoned cache that a later block-mode job (possibly one holding
# an OIDC token) restores, in the same run or a later one. setup-python's pip cache key is OS, architecture,
# Python version and a hash of the manifests, with no suffix or namespace option (read at the pinned SHA), so
# the only way to keep audit and block apart is to turn the cache off in a job whose effective policy is audit.
# Tool-download caches (key `tool-*`) stay: every restore is followed by `sha256sum -c`, so a poisoned entry
# cannot pass (tests/test_hygiene.py holds that).


def _step_verifies_cache_dir(step: dict, cache_path: str) -> bool:
    """True when `step` binds `CACHE_DIR` to `cache_path` and runs a fatal `sha256sum -c -` on a file inside it."""
    env = step.get("env") or {}
    if not cache_path or env.get("CACHE_DIR") != cache_path:
        return False
    run = str(step.get("run", ""))
    # Strip any inlined fetch_release helper block so we inspect only the step's own commands.
    run = re.sub(r"(?ms)^[ \t]*# BEGIN fetch_release$.*?^[ \t]*# END fetch_release$", "", run)
    cache_vars = set(re.findall(r'(?m)^\s*([A-Za-z_]\w*)="?\$\{?CACHE_DIR\}?/', run))
    for line in run.splitlines():
        if re.search(r"sha256sum\s+-c\s+-$", line) and "--status" not in line:
            if "$CACHE_DIR/" in line or "${CACHE_DIR}/" in line:
                return True
            if any(f"${v}" in line or f"${{{v}}}" in line for v in cache_vars):
                return True
    return False


def cache_sites(job: dict):
    """(step name, kind, expression) for every cache a job can restore or save."""
    steps = job.get("steps") or []
    for index, step in enumerate(steps):
        uses = str(step.get("uses", ""))
        with_ = step.get("with") or {}
        label = step.get("name") or uses
        if uses.startswith("actions/cache"):
            key = str(with_.get("key", ""))
            cache_path = str(with_.get("path", ""))
            next_step = steps[index + 1] if index + 1 < len(steps) else None
            if (
                key.startswith("tool-")
                and "restore-keys" not in with_
                and "sha256" in key.lower()
                and next_step is not None
                and (next_step.get("if") is None or step.get("if") == next_step.get("if"))
                and _step_verifies_cache_dir(next_step, cache_path)
            ):
                yield label, "hash-verified tool cache", None
            else:
                yield label, "actions/cache", step.get("if")
        for key in ("cache", "cache-from", "cache-to"):
            if with_.get(key) not in (None, ""):
                yield label, key, str(with_[key])


def gated_on_block(job: dict, policy: str, expression) -> bool:
    inner = policy[len("${{ ") : -len(" }}")]
    return expression is not None and f"({inner}) == 'block'" in str(expression)


def uncached_problems(path_name: str, job: dict, policy: str) -> list[str]:
    return [
        f"{path_name}: {label} ({kind}) is not off in audit"
        for label, kind, expr in cache_sites(job)
        if kind != "hash-verified tool cache" and not gated_on_block(job, policy, expr)
    ]


@pytest.mark.parametrize("path,name,job,steps", list(workflow_jobs()), ids=lambda v: v if isinstance(v, str) else "")
def test_no_cache_is_used_when_the_job_is_audit(path, name, job, steps):
    policy = steps[0]["with"]["egress-policy"]
    if path.name in ("ci.yml", "audit.yml", "main-verify.yml", "fleet-status.yml", "release.yml", "link-check.yml"):
        pytest.skip("hardcoded policy")
    assert uncached_problems(f"{path.name}:{name}", job, policy) == []
    used = sorted(set(re.findall(r"inputs\.([\w-]+)", policy)) - {"runner", "runs-on"})
    dynamic = str(job.get("runs-on")) in (
        "${{ matrix.runner }}",
        "${{ inputs.runner }}",
        "${{ fromJSON(inputs.runs-on) }}",
    )
    for label, kind, expr in cache_sites(job):
        if kind == "hash-verified tool cache":
            continue
        for runner in RUNNER_CASES if dynamic else [None]:
            for environment in ENVIRONMENTS:
                for combo in itertools.product(VALUES, repeat=len(used)):
                    values = dict(zip(used, combo, strict=True))
                    effective = evaluate(policy, values, runner, environment)
                    if kind == "actions/cache":
                        on = evaluate(expr, values, runner, environment)
                        assert on is (effective == "block"), f"{path.name}:{name}: {label}"
                    elif kind == "cache":
                        got = evaluate(expr, values, runner, environment)
                        assert got == ("pip" if effective == "block" else ""), f"{path.name}:{name}: {label}"
                    else:  # a buildx cache spec: empty unless block
                        assert gated_on_block(job, policy, expr), f"{path.name}:{name}: {label}"


def test_the_cache_guard_bites():
    tool_path = "${{ runner.temp }}/tool-cache/x"
    job = {
        "steps": [
            {"name": "py", "uses": "actions/setup-python@x", "with": {"cache": "pip"}},
            {"name": "buildx", "uses": "docker/build-push-action@x", "with": {"cache-to": "type=gha"}},
            {"name": "dl", "uses": "actions/cache@x", "with": {"key": "arduino-packages-1"}},
            {"name": "tool-no-sha", "uses": "actions/cache@x", "with": {"key": "tool-x-1", "path": tool_path}},
            {
                "name": "tool-fallback",
                "uses": "actions/cache@x",
                "with": {"key": "tool-x-1-sha256", "path": tool_path, "restore-keys": "tool-x-"},
            },
            # Unrelated sha256sum later in the job must NOT exempt a tool cache with no paired verify step.
            {"name": "tool-unpaired", "uses": "actions/cache@x", "with": {"key": "tool-x-1-sha256", "path": tool_path}},
            {"name": "unrelated", "run": "echo ok"},
            # Next step binds the wrong CACHE_DIR -> must NOT qualify.
            {
                "name": "tool-wrong-path",
                "uses": "actions/cache@x",
                "with": {"key": "tool-x-1-sha256", "path": tool_path},
            },
            {
                "name": "verify-wrong-path",
                "env": {"CACHE_DIR": "${{ runner.temp }}/tool-cache/other"},
                "run": 'echo "$SHA  $CACHE_DIR/x" | sha256sum -c -',
            },
            # Next step hashes an unrelated file (not under $CACHE_DIR) -> must NOT qualify.
            {
                "name": "tool-unrelated-hash",
                "uses": "actions/cache@x",
                "with": {"key": "tool-x-1-sha256", "path": tool_path},
            },
            {
                "name": "verify-unrelated-file",
                "env": {"CACHE_DIR": tool_path},
                "run": 'echo "$SHA  /tmp/other" | sha256sum -c -',
            },
            # Unconditional cache whose paired verify step is conditional (`if:`) -> must NOT qualify.
            {
                "name": "tool-cond-mismatch",
                "uses": "actions/cache@x",
                "with": {"key": "tool-x-1-sha256", "path": tool_path},
            },
            {
                "name": "verify-conditional",
                "if": "inputs.binary == 'tofu'",
                "env": {"CACHE_DIR": tool_path},
                "run": 'echo "$SHA  $CACHE_DIR/x" | sha256sum -c -',
            },
            # Properly paired cache + immediately following step verifying $CACHE_DIR/x -> exempt.
            {"name": "tool", "uses": "actions/cache@x", "with": {"key": "tool-x-1-sha256", "path": tool_path}},
            {
                "name": "verify",
                "env": {"CACHE_DIR": tool_path},
                "run": 'echo "$SHA  $CACHE_DIR/x" | sha256sum -c -',
            },
        ]
    }
    policy = "${{ inputs.a == 'audit' && 'audit' || 'block' }}"
    assert len(uncached_problems("w.yml", job, policy)) == 9
    job["steps"][0]["with"]["cache"] = "${{ (inputs.a == 'audit' && 'audit' || 'block') == 'block' && 'pip' || '' }}"
    assert len(uncached_problems("w.yml", job, policy)) == 8


def test_every_cache_site_in_the_workflows_was_seen():
    kinds = {}
    for path, name, job, _steps in workflow_jobs():
        for _label, kind, _expr in cache_sites(job):
            kinds.setdefault(kind, []).append(f"{path.name}:{name}")
    assert len(kinds.get("cache", [])) >= 5 and kinds.get("actions/cache") and kinds.get("cache-from")
    assert kinds.get("hash-verified tool cache"), "the tool caches are the hash-verified exception"


# Reviewed per-job allow-list for every direct (non-`uses:`) job in `.github/workflows/ci.yml` (issue #280).
# Measured from green main/PR audit logs and pinned action manifests; any new direct job or new egress host
# requires an intentional, reviewed update here alongside the workflow diff.
CI_DIRECT_ALLOWED_ENDPOINTS: dict[str, tuple[str, ...]] = {
    "changes": (
        "api.github.com:443",
        "github.com:443",
        "results-receiver.actions.githubusercontent.com:443",
    ),
    "actionlint": (
        "api.github.com:443",
        "files.pythonhosted.org:443",
        "github.com:443",
        "pypi.org:443",
        "raw.githubusercontent.com:443",
        "registry.npmjs.org:443",
        "release-assets.githubusercontent.com:443",
        "results-receiver.actions.githubusercontent.com:443",
    ),
    "zizmor": (
        "api.github.com:443",
        "files.pythonhosted.org:443",
        "github.com:443",
        "pypi.org:443",
        "results-receiver.actions.githubusercontent.com:443",
    ),
    "test": (
        "files.pythonhosted.org:443",
        "github.com:443",
        "pypi.org:443",
        "release-assets.githubusercontent.com:443",
        "results-receiver.actions.githubusercontent.com:443",
    ),
    "coverage": (
        "files.pythonhosted.org:443",
        "github.com:443",
        "pypi.org:443",
        "results-receiver.actions.githubusercontent.com:443",
    ),
    "fixture-pin": (
        "github.com:443",
        "results-receiver.actions.githubusercontent.com:443",
    ),
    "token-drift-control": ("results-receiver.actions.githubusercontent.com:443",),
    "rescan-live": (
        "files.pythonhosted.org:443",
        "ghcr.io:443",
        "github.com:443",
        "mirror.gcr.io:443",
        "pkg-containers.githubusercontent.com:443",
        "pypi.org:443",
        "release-assets.githubusercontent.com:443",
        "results-receiver.actions.githubusercontent.com:443",
    ),
    "dast-live": (
        "files.pythonhosted.org:443",
        "ghcr.io:443",
        "github.com:443",
        "pkg-containers.githubusercontent.com:443",
        "pypi.org:443",
        "results-receiver.actions.githubusercontent.com:443",
    ),
    "fixture-sbom": (
        "files.pythonhosted.org:443",
        "github.com:443",
        "pypi.org:443",
        "results-receiver.actions.githubusercontent.com:443",
    ),
    "agent-scan-control": ("results-receiver.actions.githubusercontent.com:443",),
    "fixture-ci-gate-action": (
        "github.com:443",
        "results-receiver.actions.githubusercontent.com:443",
    ),
    "fixture-classify-action": (
        "api.github.com:443",
        "github.com:443",
        "results-receiver.actions.githubusercontent.com:443",
    ),
    "ci-green": (
        "github.com:443",
        "results-receiver.actions.githubusercontent.com:443",
    ),
}


def ci_direct_harden_runner_problems(doc: dict) -> list[str]:
    """Every direct (non-`uses:`) job in ci.yml must start unconditionally with harden-runner in literal block mode
    with its reviewed, sorted allow-list and telemetry disabled, and every setup-python step must restore the pip
    cache keyed on requirements-dev.txt."""
    problems: list[str] = []
    seen_direct: set[str] = set()
    setup_python_seen = 0
    jobs_map = doc.get("jobs")
    if not isinstance(jobs_map, dict) or not jobs_map:
        return ["ci.yml: jobs mapping is missing or empty"]
    for name, job in jobs_map.items():
        if not isinstance(job, dict):
            problems.append(f"{name}: job definition must be a mapping")
            continue
        uses = job.get("uses")
        if isinstance(uses, str) and uses.strip() and "steps" not in job:
            continue
        if "uses" in job:
            problems.append(f"{name}: malformed job mixes or leaves blank uses ({uses!r})")
            continue
        seen_direct.add(name)
        steps = job.get("steps")
        if not isinstance(steps, list) or not steps or not isinstance(steps[0], dict):
            problems.append(f"{name}: direct job must start with a step-security/harden-runner step")
            continue
        first = steps[0]
        if not str(first.get("uses", "")).startswith("step-security/harden-runner@"):
            problems.append(f"{name}: first step must be step-security/harden-runner@, got {first.get('uses')!r}")
            continue
        if "if" in first:
            problems.append(f"{name}: harden-runner step must be unconditional (found if: {first.get('if')!r})")
        if "continue-on-error" in first:
            problems.append(
                f"{name}: harden-runner step must not set continue-on-error (found {first.get('continue-on-error')!r})"
            )
        with_ = first.get("with") if isinstance(first.get("with"), dict) else {}
        if with_.get("egress-policy") != "block":
            problems.append(f"{name}: egress-policy must be literal 'block', got {with_.get('egress-policy')!r}")
        if with_.get("disable-telemetry") is not True:
            problems.append(f"{name}: disable-telemetry must be true in block mode")
        allowed = with_.get("allowed-endpoints")
        if not isinstance(allowed, str) or not allowed.strip():
            problems.append(f"{name}: allowed-endpoints must be a non-empty literal string")
        else:
            if "\n" in allowed or "${{" in allowed or "*" in allowed:
                problems.append(f"{name}: allowed-endpoints must be a single line with no expressions or wildcards")
            entries = allowed.split(" ")
            if entries != sorted(entries) or len(entries) != len(set(entries)):
                problems.append(f"{name}: allowed-endpoints must be sorted and duplicate-free")
            for entry in entries:
                if not re.fullmatch(r"[a-z0-9.-]+:\d+", entry):
                    problems.append(f"{name}: invalid endpoint entry {entry!r}")
                if "amazonaws" in entry:
                    problems.append(f"{name}: shared S3/amazonaws host not allowed ({entry})")
                if entry.startswith(("check.trivy.dev:", "get.trivy.dev:")):
                    problems.append(f"{name}: Trivy telemetry/version-check host not allowed ({entry})")
            if "results-receiver.actions.githubusercontent.com:443" not in entries:
                problems.append(f"{name}: missing results-receiver.actions.githubusercontent.com:443")
            if any(
                isinstance(s, dict) and str(s.get("uses", "")).startswith("raven-actions/actionlint@") for s in steps
            ):
                for host in ("pypi.org:443", "files.pythonhosted.org:443"):
                    if host not in entries:
                        problems.append(f"{name}: actionlint job missing {host} for pipx pyflakes")
            expected = CI_DIRECT_ALLOWED_ENDPOINTS.get(name)
            if expected is None:
                problems.append(
                    f"{name}: unreviewed direct job; add its measured allow-list to CI_DIRECT_ALLOWED_ENDPOINTS"
                )
            elif tuple(entries) != expected:
                extra = sorted(set(entries) - set(expected))
                missing = sorted(set(expected) - set(entries))
                problems.append(
                    f"{name}: allowed-endpoints differs from reviewed baseline (extra={extra}, missing={missing})"
                )
        for step in steps:
            if isinstance(step, dict) and str(step.get("uses", "")).startswith("actions/setup-python@"):
                setup_python_seen += 1
                py_with = step.get("with") if isinstance(step.get("with"), dict) else {}
                if py_with.get("cache") != "pip":
                    problems.append(f"{name}: setup-python must enable cache: pip now that the job runs in block mode")
                if py_with.get("cache-dependency-path") != "requirements-dev.txt":
                    problems.append(
                        f"{name}: setup-python must set cache-dependency-path: requirements-dev.txt, "
                        f"got {py_with.get('cache-dependency-path')!r}"
                    )
    missing_jobs = sorted(set(CI_DIRECT_ALLOWED_ENDPOINTS) - seen_direct)
    if missing_jobs:
        problems.append(f"ci.yml: expected direct job(s) missing: {missing_jobs}")
    if setup_python_seen < 5:
        problems.append(f"expected at least 5 setup-python steps in ci.yml, found {setup_python_seen}")
    return problems


def test_ci_yml_direct_harden_runner_jobs_enforce_block_mode_and_restore_pip_cache():
    """Issue #280: every direct harden-runner job in ci.yml runs in block mode with an explicit allow-list."""
    doc = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text())
    assert ci_direct_harden_runner_problems(doc) == []


def test_the_ci_yml_block_mode_guard_bites():
    """Negative control: audit regression, conditional/bypassed harden-runner, unreviewed endpoints, or missing
    pip cache all fail the guard."""
    base = yaml.safe_load((REPO / ".github" / "workflows" / "ci.yml").read_text())
    assert ci_direct_harden_runner_problems(base) == []

    reverted_audit = copy.deepcopy(base)
    reverted_audit["jobs"]["actionlint"]["steps"][0]["with"]["egress-policy"] = "audit"
    assert any("actionlint: egress-policy" in p for p in ci_direct_harden_runner_problems(reverted_audit))

    conditional_hr = copy.deepcopy(base)
    conditional_hr["jobs"]["changes"]["steps"][0]["if"] = "${{ false }}"
    assert any("must be unconditional" in p for p in ci_direct_harden_runner_problems(conditional_hr))

    continue_on_error_hr = copy.deepcopy(base)
    continue_on_error_hr["jobs"]["changes"]["steps"][0]["continue-on-error"] = True
    assert any("continue-on-error" in p for p in ci_direct_harden_runner_problems(continue_on_error_hr))

    step_before_hr = copy.deepcopy(base)
    step_before_hr["jobs"]["changes"]["steps"].insert(0, {"name": "Sneaky step", "run": "true"})
    assert any(
        "first step must be step-security/harden-runner@" in p for p in ci_direct_harden_runner_problems(step_before_hr)
    )

    unreviewed_host = copy.deepcopy(base)
    unreviewed_host["jobs"]["changes"]["steps"][0]["with"]["allowed-endpoints"] = (
        "api.github.com:443 attacker.example:443 github.com:443 results-receiver.actions.githubusercontent.com:443"
    )
    assert any(
        "differs from reviewed baseline" in p and "attacker.example:443" in p
        for p in ci_direct_harden_runner_problems(unreviewed_host)
    )

    unreviewed_job = copy.deepcopy(base)
    unreviewed_job["jobs"]["new-direct"] = {
        "runs-on": "ubuntu-latest",
        "steps": [
            {
                "uses": "step-security/harden-runner@2729a7c62761011636927c1fdd6ae297c79cf96c",
                "with": {
                    "egress-policy": "block",
                    "allowed-endpoints": "results-receiver.actions.githubusercontent.com:443",
                    "disable-telemetry": True,
                },
            }
        ],
    }
    assert any("unreviewed direct job" in p for p in ci_direct_harden_runner_problems(unreviewed_job))

    wildcard = copy.deepcopy(base)
    wildcard["jobs"]["zizmor"]["steps"][0]["with"]["allowed-endpoints"] = "*.github.com:443"
    assert any("wildcards" in p for p in ci_direct_harden_runner_problems(wildcard))

    unsorted = copy.deepcopy(base)
    unsorted["jobs"]["changes"]["steps"][0]["with"]["allowed-endpoints"] = (
        "github.com:443 api.github.com:443 results-receiver.actions.githubusercontent.com:443"
    )
    assert any("sorted" in p for p in ci_direct_harden_runner_problems(unsorted))

    missing_cache = copy.deepcopy(base)
    py_step = next(
        s for s in missing_cache["jobs"]["test"]["steps"] if str(s.get("uses", "")).startswith("actions/setup-python@")
    )
    del py_step["with"]["cache"]
    assert any("cache: pip" in p for p in ci_direct_harden_runner_problems(missing_cache))

    no_telemetry_disable = copy.deepcopy(base)
    del no_telemetry_disable["jobs"]["ci-green"]["steps"][0]["with"]["disable-telemetry"]
    assert any("disable-telemetry" in p for p in ci_direct_harden_runner_problems(no_telemetry_disable))


def test_main_verify_audit_jobs_use_no_non_hash_verified_cache():
    """main-verify.yml still runs audit by construction and must never restore or save an unverified cache."""
    doc = yaml.safe_load((REPO / ".github" / "workflows" / "main-verify.yml").read_text())
    seen = 0
    for name, job in doc["jobs"].items():
        steps = job.get("steps") or []
        if steps and str(steps[0].get("uses", "")).startswith("step-security/harden-runner@"):
            assert steps[0]["with"]["egress-policy"] == "audit"
            seen += 1
            assert [label for label, kind, _ in cache_sites(job) if kind != "hash-verified tool cache"] == [], name
    assert seen >= 3


def test_link_check_audit_job_uses_no_non_hash_verified_cache():
    """link-check.yml runs audit by construction (external doc hosts) and allows only hash-verified tool caches."""
    doc = yaml.safe_load((REPO / ".github" / "workflows" / "link-check.yml").read_text())
    seen = 0
    for name, job in doc["jobs"].items():
        steps = job.get("steps") or []
        if steps and str(steps[0].get("uses", "")).startswith("step-security/harden-runner@"):
            assert steps[0]["with"]["egress-policy"] == "audit"
            seen += 1
            assert [label for label, kind, _ in cache_sites(job) if kind != "hash-verified tool cache"] == [], name
    assert seen == 1


def test_the_expressions_depend_on_the_policy_check_for_exactness():
    """GitHub's `==` and `contains()` compare strings case-insensitively, so an effective-policy expression reads
    `AUDIT` as `audit` and `Block` as `block`. The expressions are therefore NOT the exact-string control. The
    control is the policy check: step 0 of every job that has such an expression, running before anything
    consumes the value, and failing on every value that is not exactly `audit` or `block`.
    """
    jobs_with_expressions = 0
    for path in WORKFLOWS:
        if path.name in ("ci.yml", "audit.yml", "main-verify.yml", "fleet-status.yml", "release.yml", "link-check.yml"):
            continue  # hardcoded policies: no input reaches an expression
        for name, job in yaml.safe_load(path.read_text())["jobs"].items():
            steps = job.get("steps") or []
            harden = next((s for s in steps if str(s.get("uses", "")).startswith("step-security/harden-runner@")), None)
            if harden is None or "inputs." not in str(harden["with"]["egress-policy"]):
                continue
            jobs_with_expressions += 1
            assert steps[0].get("name") == CHECK_NAME, f"{path.name}:{name}: an expression without the exact check"
            assert steps.index(harden) > 0
    assert jobs_with_expressions > 60
    # The expression alone is case-insensitive (the reason the check exists); the check is exact.
    expression = "${{ inputs.a == 'audit' && 'audit' || 'block' }}"
    assert evaluate(expression, {"a": "AUDIT"}) == "audit"
    assert run_check({"POLICY_EGRESS_POLICY": "AUDIT"}).returncode == 1


SECRET_SPELLINGS = [
    "${{ secrets.NEW_SECRET }}",
    "${{ secrets['NEW_SECRET'] }}",
    '${{ secrets["NEW_SECRET"] }}',
    "${{ secrets[format('{0}', 'NEW_SECRET')] }}",
    "${{ secrets[inputs.name] }}",
    "${{ toJSON(secrets) }}",
    "${{ toJson( secrets ) }}",
    "${{SECRETS.NEW_SECRET}}",
    "${{   Secrets  [ 'NEW_SECRET' ]   }}",
    "${{ secrets.GITHUB_TOKEN }}",
    "${{ github.token }}",
    "${{ github['token'] }}",
    "${{ GitHub . Token }}",
]


@functools.cache
def _jobs_by_key():
    return {(p.name, n): j for p, n, j, _s in workflow_jobs()}


def widened_job(key):
    return copy.deepcopy(_jobs_by_key()[key])


def place(job, where, value):
    """Add `value` to a job in one placement; the placements are every place a secret can be handed in."""
    last = job["steps"][-1]
    if where == "job-env":
        job.setdefault("env", {})["T"] = value
    elif where == "step-env":
        last.setdefault("env", {})["T"] = value
    elif where == "step-with":
        last.setdefault("with", {})["x"] = value
    elif where == "step-run":
        last["run"] = f"echo {value}"
    elif where == "step-if":
        last["if"] = value
    elif where == "job-if":
        job["if"] = value
    elif where == "job-with":
        job.setdefault("with", {})["x"] = value
    elif where == "job-secrets":
        job["secrets"] = {"T": value}
    elif where == "container":
        job["container"] = {"image": "x", "credentials": {"username": "u", "password": value}}
    elif where == "services":
        job["services"] = {"db": {"image": "x", "credentials": {"username": "u", "password": value}}}
    elif where == "other-key":
        job["outputs"] = {"o": value}
    else:
        raise AssertionError(where)


PLACEMENTS = [
    "job-env", "step-env", "step-with", "step-run", "step-if", "job-if", "job-with", "job-secrets", "container",
    "services", "other-key",
]  # fmt: skip


@pytest.mark.parametrize("key", sorted(WIDENED), ids=lambda k: k[1])
@pytest.mark.parametrize("where", PLACEMENTS)
@pytest.mark.parametrize("spelling", SECRET_SPELLINGS)
def test_a_secret_added_to_a_widened_job_fails_the_guard(key, where, spelling):
    job = widened_job(key)
    baseline = what_a_job_holds(job)
    value = spelling[3:-2].strip() if where in ("step-if", "job-if") else spelling
    place(job, where, value)
    assert what_a_job_holds(job) != baseline, f"{where} {spelling!r} on {key} went unnoticed"


@pytest.mark.parametrize("where", ["job-env", "step-env", "step-run", "step-if"])
def test_a_needs_output_added_to_a_widened_job_fails_the_guard(where):
    job = widened_job(("python-ci.yml", "test"))
    value = "needs.setup.outputs.token" if where == "step-if" else "${{ needs.setup.outputs.token }}"
    place(job, where, value)
    assert "needs output" in what_a_job_holds(job)


def test_the_secrets_guard_does_not_cry_wolf_on_look_alikes():
    job = {"permissions": {"contents": "read"}, "env": {"A": "${{ inputs.egress-policy-secretless }}"}}
    job["steps"] = [{"name": "my-secrets notes", "run": "echo secrets-are-not-here ${{ vars.secretsish }}"}]
    assert what_a_job_holds(job) == []


# --- EX-0001 is closed: the secretless jobs block by default again -----------------------------------


def secretless_defaults() -> dict[str, object]:
    found = {}
    for path in WORKFLOWS:
        triggers = yaml.safe_load(path.read_text()).get(True)  # PyYAML reads the key `on` as True
        call = triggers.get("workflow_call") if isinstance(triggers, dict) else None
        inputs = (call or {}).get("inputs") or {}
        if "egress-policy-secretless" in inputs:
            found[path.name] = inputs["egress-policy-secretless"].get("default")
    return found


def defaults_that_are_not_block(defaults: dict[str, object]) -> list[str]:
    return sorted(name for name, value in defaults.items() if value != "block")


def test_every_secretless_input_defaults_to_block_since_ex_0001_closed():
    defaults = secretless_defaults()
    assert len(defaults) >= 13, f"expected every reusable workflow with the input to be collected: {sorted(defaults)}"
    assert defaults_that_are_not_block(defaults) == []


def test_the_secretless_default_guard_bites():
    assert defaults_that_are_not_block({"a.yml": "block", "b.yml": "audit"}) == ["b.yml"]
    assert defaults_that_are_not_block({"a.yml": None}) == ["a.yml"]
    assert defaults_that_are_not_block({"a.yml": "Block"}) == ["a.yml"]


def test_the_per_job_follow_inputs_still_default_to_block():
    for name, key in (
        ("python-ci.yml", "distro-egress-policy"),
        ("bash-ci.yml", "distro-egress-policy"),
        ("security.yml", "semgrep-egress-policy"),
    ):
        doc = yaml.safe_load((REPO / ".github" / "workflows" / name).read_text())
        assert doc[True]["workflow_call"]["inputs"][key]["default"] == "block", f"{name}:{key}"


def test_the_record_and_the_docs_say_ex_0001_is_closed():
    text = RECORD.read_text()
    assert "| Status | **closed** |" in text and "| Closed | 2026-11-02" in text
    assert "\n## Closure\n" in text
    closure = text.split("\n## Closure\n", 1)[1].split("\n## Why\n", 1)[0]
    for needle in (
        "41490712453",
        "41493344115",
        "41496006377",
        "15 of 15",
        "135 of 135",
        "13 of 13",
        "root cause",
        "egress-policy-secretless: audit",
    ):
        assert needle in closure, needle
    assert "\n## Why\n" in text and "## Exact scope" in text, "the history stays"
    index = (REPO / "docs" / "security" / "exceptions" / "README.md").read_text()
    row = next(line for line in index.splitlines() if line.startswith("| [EX-0001]"))
    assert "closed" in row and "2026-11-02" in row and "active" not in row
    readme = (REPO / "README.md").read_text()
    assert "**Status: closed on 2026-11-02.**" in readme
    wiki = (REPO / "docs" / "wiki" / "Egress-control.md").read_text()
    assert "Closed on 2026-11-02" in wiki and "egress-policy-secretless: audit" in wiki


# --- the egress canary is gone (#412) ---------------------------------------------------------------

ACTIONS = REPO / ".github" / "actions"


# The canary's mechanism, whatever its steps, functions or files are called: a fail-fast probe of whether a host
# answers. Matched on the raw text of every workflow and action manifest (so every `run:` block) and of every
# .sh/.bash/.py/.ps1/.js/.mjs/.rb/.yaml/.yml file and executable/shebang script across the repository outside tests/
# and docs/ (backslash continuations joined before matching). Every pattern was run against that whole tree when
# this guard was written; none matches a canary-like line there.
# What it deliberately does NOT flag:
#   - curl or wget that downloads to a real output file (`curl -o "$tmp"`, `wget --timeout=3 -O release.tgz`, or
#     `2>/dev/null` stderr-only redirection): the release and tool downloads (fetch-release.sh, the pinned-hash steps,
#     pre-commit) use `--connect-timeout` / `--max-time` / `--timeout` only as retry bounds and never discard stdout
#     or ask for headers/spider only;
#   - `gh api` / `git ls-remote` that use their stdout (`2>/dev/null` stderr redirection is fine; `safe_git ls-remote`
#     in upstream-sync.yml checks remote branch existence on origin); discarding stdout to `/dev/null` or `NUL` is
#     flagged;
#   - Python `socket.socket()` with `bind` (dast.yml picks a free local port; it never connects out);
#   - Python `urlopen(...)` is flagged in EVERY form (bare, assigned, under `with`, multiline, positional timeout)
#     EXCEPT two exact, single-occurrence, file-scoped lines:
#       1. `LOOPBACK_READINESS` in `.github/workflows/dast.yml`, job `scan`, step `Start the service and wait for it`;
#       2. `TOOL_LOCKS_PYPI_URLOPEN` in top-level `scripts/tool_locks.py` (PyPI metadata lookup).
#   - `dig`, `nc`, `host`, `ping` and `openssl` as part of a longer word or path, or `host` anywhere but at the start
#     of a command (a word boundary and command position are required).
# A legitimate future use is scoped here on purpose, not waved through.
NC_CMD_RE = re.compile(r"\b(?:nc|ncat|netcat)\b")
FLAG_Z_RE = re.compile(r"(?<!\S)-\w*z\w*(?=\s|$)")
NC_HOST_PORT_PATTERN = (
    r"\b(?:nc|ncat|netcat)[ \t]+(?:-(?!\w*z)\w+[ \t]+(?:\d+[ \t]+)?)*[\w.$\"{}][\w.$\"{}-]*[ \t]+\d+\b"
)
NC_HOST_PORT_RE = re.compile(NC_HOST_PORT_PATTERN)

CMD_SEP_RE = re.compile(r"[;|&]+")
VCS_SEP_RE = re.compile(r"&&|[;|]+")
SSH_CMD_RE = re.compile(r"\bssh\b")
FLAG_T_RE = re.compile(r"(?<!\S)-\w*T\w*(?=\s|$)")
IWR_CMD_RE = re.compile(r"\b(?:Invoke-WebRequest|iwr)\b", re.IGNORECASE)
METHOD_HEAD_RE = re.compile(r"-Method(?:[ \t]+|:)['\"]?Head['\"]?(?=\s|$)", re.IGNORECASE)
WGET_CMD_RE = re.compile(r"\bwget\b")
WGET_SPIDER_RE = re.compile(r"(?<!\S)--spider\b")
WGET_TIMEOUT_RE = re.compile(r"(?<!\S)(?:-\w*T(?:\d+(?:\.\d+)?|[ \t]+\S)|--timeout(?:=|[ \t]+)\S)")
NODE_CMD_RE = re.compile(r"\bnode\b")
GIT_CMD_RE = re.compile(r"(?<![\w-])git(?=[ \t])")
LS_REMOTE_RE = re.compile(r"\bls-remote\b")
GH_API_RE = re.compile(r"\bgh[ \t]+api\b")
STDOUT_NULL_RE = re.compile(r"(?<![0-9])(?:1|&)?>[ \t]*['\"]?(?:/dev/null|(?i:nul))['\"]?(?=\s|[;|&)]|$)")

CANARY_MECHANISMS = (
    re.compile(r"/dev/tcp/"),  # bash TCP probe
    re.compile(r"\bgetent[ \t]+a?hosts\w*"),  # resolver probe (hosts, ahosts, ahostsv4, ahostsv6)
    NC_HOST_PORT_RE,  # nc [-w 3] host port (never shadows nc -z)
    re.compile(r"(?:^|[;&|({`]|\$\()[ \t]*host[ \t]+[\w.$\"'{}-]+", re.MULTILINE),  # `host name` at command start
    re.compile(r"\bdig[ \t]|\bnslookup[ \t]"),  # DNS probes
    re.compile(r"\bping[ \t]+(?:-\w+[ \t]+)*-\w*c"),  # ping -c N
    re.compile(r"(?:^|[;&|(])[ \t]*telnet[ \t]+\S", re.MULTILINE),  # telnet host port
    re.compile(r"\btelnet://", re.IGNORECASE),  # curl telnet://host:port (or any telnet URL probe)
    re.compile(r"\bTest-NetConnection\b", re.IGNORECASE),  # PowerShell TCP probe
    re.compile(r"\bResolve-DnsName\b", re.IGNORECASE),  # PowerShell DNS probe
    re.compile(r"\bsocat[ \t]"),  # socat TCP/TLS probe
    re.compile(r"\bnmap[ \t]"),  # nmap port/host probe
    re.compile(r"\btraceroute[ \t]"),  # traceroute network probe
    re.compile(r"\bopenssl[ \t]+s_client\b"),  # TLS handshake probe
    re.compile(r"\bcreate_connection\b|\.connect(?:_ex)?\("),  # Python socket connect (a bind is not a probe)
    re.compile(r"\bopen_connection\s*\("),  # Python asyncio.open_connection
    re.compile(r"\bHTTPS?Connection\s*\("),  # Python http.client
    re.compile(r"\burlopen\s*\("),  # Python urllib.request.urlopen (all forms: bare, assigned, with, multiline, pos)
    re.compile(r"\brequests\.head\s*\("),  # Python requests.head
    re.compile(r"\bfetch\s*\([ \t]*['\"`]https?://"),  # JS fetch("https://...") e.g. in a heredoc
)
CURL_BODY_DISCARDED = re.compile(
    r"(?<!\S)(?:-o[ \t]*|--output(?:=|[ \t]+))['\"]?(?:/dev/null|(?i:nul))['\"]?(?=\s|[;|&)]|$)"
    r"|(?<![0-9])(?:1|&)?>[ \t]*['\"]?(?:/dev/null|(?i:nul))['\"]?(?=\s|[;|&)]|$)"
)
CURL_TIMEOUT_BOUND = re.compile(
    r"(?<!\S)(?:--connect-timeout|--max-time)(?:=|[ \t]+)|(?<!\S)-\w*m(?:\d+(?:\.\d+)?|[ \t]+\S)"
)
TIMEOUT_CMD_RE = re.compile(r"(?<![\w-])timeout[ \t]+")
CURL_AFTER_DURATION_RE = re.compile(r"(?<!\S)\d+(?:\.\d+)?[smhd]?[ \t]+curl\b")
CURL_HEADERS_ONLY = re.compile(
    r"(?<!\S)-\w*I\w*(?=\s|$)|(?<!\S)--head\b|(?<!\S)(?:-X[ \t]*|--request(?:=|[ \t]+))['\"]?(?i:HEAD)['\"]?(?=\s|$)"
)
JS_FETCH = re.compile(r"\bfetch\s*\(")
NODE_SHEBANG = re.compile(r"^#![^\n]*\bnode\b")


def match_nc_z(segment: str) -> str | None:
    """Linear-time `nc ... -z` match on one command segment (no quadratic scan on repeated `nc ` tokens)."""
    cmd = NC_CMD_RE.search(segment)
    if cmd is None:
        return None
    flag = FLAG_Z_RE.search(segment, cmd.end())
    if flag is None:
        return None
    return segment[cmd.start() : flag.end()]


def _strip_shell_comment(segment: str) -> str | None:
    """Return `segment` up to an unquoted POSIX `#` comment (start of word), or `None` on unbalanced quotes."""
    in_single = False
    in_double = False
    escaped = False
    for idx, ch in enumerate(segment):
        if escaped:
            escaped = False
            continue
        if ch == "\\" and not in_single:
            escaped = True
            continue
        if ch == "'" and not in_double:
            in_single = not in_single
        elif ch == '"' and not in_single:
            in_double = not in_double
        elif ch == "#" and not in_single and not in_double and (idx == 0 or segment[idx - 1].isspace()):
            return segment[:idx]
    if in_single or in_double:
        return None
    return segment


def _wget_writes_to_file(segment: str) -> bool:
    """True when shell-parsed `wget` options (before `#` comments and `--`) set `-O` / `--output-document` to a real
    file (not empty, `-`, `/dev/null`, or `NUL`). Unbalanced quotes or parse errors fail closed (`False`)."""
    code = _strip_shell_comment(segment)
    if code is None:
        return False
    try:
        tokens = shlex.split(code, comments=False, posix=True)
    except ValueError:
        return False
    try:
        idx = tokens.index("wget")
    except ValueError:
        return False
    target: str | None = None
    i = idx + 1
    while i < len(tokens):
        tok = tokens[i]
        if tok == "--":
            break
        if tok == "--output-document":
            target = tokens[i + 1] if i + 1 < len(tokens) else ""
            i += 2
            continue
        if tok.startswith("--output-document="):
            target = tok.split("=", 1)[1]
            i += 1
            continue
        if tok.startswith("-") and not tok.startswith("--") and "O" in tok[1:]:
            pos = tok.index("O", 1)
            if tok[1:pos].isalpha() or pos == 1:
                if pos == len(tok) - 1:
                    target = tokens[i + 1] if i + 1 < len(tokens) else ""
                    i += 2
                    continue
                target = tok[pos + 1 :]
        i += 1
    return target is not None and target.strip().lower() not in ("", "-", "/dev/null", "nul")


# Exact whole stripped lines allowed in their one reviewed file/step (never by substring, never elsewhere).
# .github/workflows/dast.yml, job `scan`, step `Start the service and wait for it`
LOOPBACK_READINESS = (
    "if python3 -c 'import ssl, sys, urllib.request; c = ssl.create_default_context(); "
    "c.check_hostname = False; c.verify_mode = ssl.CERT_NONE; "
    'urllib.request.urlopen(sys.argv[1], timeout=3, context=c)\' "$url" 2> /dev/null; then'
)
# scripts/tool_locks.py, PyPI metadata lookup
TOOL_LOCKS_PYPI_URLOPEN = (
    'with urllib.request.urlopen(f"https://pypi.org/pypi/{name}/{version}/json", timeout=60) as response:'
)


def _join_continuations(text: str) -> str:
    """Join shell backslash-newline continuations into single logical lines."""
    return re.sub(r"[ \t]*\\\r?\n[ \t]*", " ", text)


def _dast_loopback_exemption_valid(doc: object) -> bool:
    """True only when `LOOPBACK_READINESS` appears as an exact stripped logical line once in `dast.yml`,
    specifically inside `jobs.scan.steps["Start the service and wait for it"].run` and in no other step."""
    if not isinstance(doc, dict):
        return False
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        return False
    target_hits = 0
    other_hits = 0
    for job_name, job in jobs.items():
        if not isinstance(job, dict):
            continue
        for step in job.get("steps") or []:
            if not isinstance(step, dict):
                continue
            run = step.get("run")
            if not isinstance(run, str):
                continue
            hits = sum(1 for line in _join_continuations(run).splitlines() if line.strip() == LOOPBACK_READINESS)
            if job_name == "scan" and step.get("name") == "Start the service and wait for it":
                target_hits += hits
            else:
                other_hits += hits
    return target_hits == 1 and other_hits == 0


def _strip_exempt_lines(joined: str, exempt_lines: dict[str, int] | None) -> str:
    """Replace at most `count` exact whole stripped lines with blank lines (preserving line boundaries)."""
    if not exempt_lines:
        return joined
    remaining = dict(exempt_lines)
    kept = []
    for line in joined.splitlines():
        stripped = line.strip()
        if remaining.get(stripped, 0) > 0:
            remaining[stripped] -= 1
            kept.append("")
        else:
            kept.append(line)
    return "\n".join(kept)


def probe_matches(text: str, *, exempt_lines: dict[str, int] | None = None, is_js: bool = False) -> list[str]:
    """Every probe shape in `text`: the mechanisms above; a curl whose body is thrown away under a time bound
    (`curl --connect-timeout 3 -o /dev/null host`, `-m3`, `-o NUL`), run as `timeout N curl`, or asking for headers
    only (`-I`, `--head`, `-fsSI`, `-X HEAD`); `urlopen(...)` in any form; and `fetch(...)` in JS/Node scripts."""
    joined = _join_continuations(text)
    scannable = _strip_exempt_lines(joined, exempt_lines)
    mechanism_hits = [m for pattern in CANARY_MECHANISMS for m in pattern.finditer(scannable)]
    found = [m.group(0).strip() for m in mechanism_hits]
    if is_js:
        covered_starts = {m.start() for m in mechanism_hits}
        found += [m.group(0).strip() for m in JS_FETCH.finditer(scannable) if m.start() not in covered_starts]
    for line in scannable.splitlines():
        for seg in CMD_SEP_RE.split(line):
            nc_hit = match_nc_z(seg)
            if nc_hit is not None:
                found.append(nc_hit)
            if "ssh" in seg:
                cmd = SSH_CMD_RE.search(seg)
                if cmd is not None and FLAG_T_RE.search(seg, cmd.end()) is not None:
                    found.append("ssh probe: " + seg.strip()[:60])
            if "wget" in seg:
                cmd = WGET_CMD_RE.search(seg)
                if cmd is not None:
                    spider = WGET_SPIDER_RE.search(seg, cmd.end())
                    if spider is not None:
                        found.append(seg[cmd.start() : spider.end()])
                    elif WGET_TIMEOUT_RE.search(seg, cmd.end()) is not None and not _wget_writes_to_file(seg):
                        found.append("wget probe: " + seg.strip()[:60])
            if "node" in seg:
                cmd = NODE_CMD_RE.search(seg)
                if cmd is not None and JS_FETCH.search(seg, cmd.end()) is not None:
                    found.append("node fetch probe: " + seg.strip()[:60])
            low_seg = seg.lower()
            if "invoke-webrequest" in low_seg or "iwr" in low_seg:
                cmd = IWR_CMD_RE.search(seg)
                if cmd is not None and METHOD_HEAD_RE.search(seg, cmd.end()) is not None:
                    found.append("powershell head probe: " + seg.strip()[:60])
            if "curl" in seg and "timeout" in seg:
                t_cmd = TIMEOUT_CMD_RE.search(seg)
                if t_cmd is not None and CURL_AFTER_DURATION_RE.search(seg, t_cmd.end()) is not None:
                    found.append("curl probe: " + seg.strip()[:60])
        for seg in VCS_SEP_RE.split(line):
            if "ls-remote" in seg:
                g_cmd = GIT_CMD_RE.search(seg)
                if g_cmd is not None:
                    sub = LS_REMOTE_RE.search(seg, g_cmd.end())
                    if sub is not None and STDOUT_NULL_RE.search(seg, sub.end()) is not None:
                        found.append("vcs probe: " + seg.strip()[:60])
            if "gh" in seg:
                gh_cmd = GH_API_RE.search(seg)
                if gh_cmd is not None and STDOUT_NULL_RE.search(seg, gh_cmd.end()) is not None:
                    found.append("vcs probe: " + seg.strip()[:60])
        if (
            "curl" in line
            and re.search(r"\bcurl\b", line)
            and (
                CURL_HEADERS_ONLY.search(line) or (CURL_BODY_DISCARDED.search(line) and CURL_TIMEOUT_BOUND.search(line))
            )
        ):
            found.append("curl probe: " + line.strip()[:60])
    return found


def canary_leftovers(
    workflows: list[Path],
    actions: Path,
    script_roots: list[Path] | None = None,
    *,
    exclude_dirs: set[Path] | frozenset[Path] | None = None,
) -> list[str]:
    """Every place under `.github`, `scripts`, `.githooks`, `examples`, `fixture`, or any other non-test/doc
    directory that still carries an `Egress canary` step, the `canary_probe` function, the canary's mechanism under
    any name (`probe_matches`), or an action directory of that name. Loose collection; strict assertion."""
    found = []
    workflow_set = {p.resolve() for p in workflows}
    manifests = [*workflows, *collect_actions(actions, missing_ok=True)]
    seen_manifests = {p.resolve() for p in manifests}
    for path in sorted(manifests):
        text = path.read_text(encoding="utf-8", errors="replace")
        doc = _load_yaml(text)
        exempt: dict[str, int] | None = None
        if path.resolve() in workflow_set and path.name == "dast.yml" and _dast_loopback_exemption_valid(doc):
            exempt = {LOOPBACK_READINESS: 1}
        if "canary_probe" in text:
            found.append(f"{path.name}: canary_probe")
        found += [f"{path.name}: network probe {m!r}" for m in probe_matches(text, exempt_lines=exempt)]
        if isinstance(doc, dict):
            jobs = (doc.get("jobs") or {}).values() if "jobs" in doc else [doc.get("runs") or {}]
            for job in jobs:
                if not isinstance(job, dict):
                    continue
                for step in job.get("steps") or []:
                    if isinstance(step, dict) and str(step.get("name", "")).lower().startswith("egress canary"):
                        found.append(f"{path.name}: step {step['name']!r}")
    effective_excludes = REPO_EXCLUDE_DIRS if exclude_dirs is None else exclude_dirs
    resolved_actions = actions.resolve()
    repo_root = (
        resolved_actions.parent.parent
        if resolved_actions.name == "actions" and resolved_actions.parent.name == ".github"
        else None
    )
    allowed_tool_locks = (repo_root / "scripts" / "tool_locks.py").resolve() if repo_root is not None else None
    for path in collect_scripts(script_roots or [], exclude_dirs=effective_excludes):
        if path.resolve() in seen_manifests:
            continue
        text = path.read_text(encoding="utf-8", errors="replace")
        exempt = {TOOL_LOCKS_PYPI_URLOPEN: 1} if allowed_tool_locks and path.resolve() == allowed_tool_locks else None
        is_js = path.suffix.lower() in (".js", ".mjs") or bool(NODE_SHEBANG.match(text))
        if "canary_probe" in text:
            found.append(f"{path.name}: canary_probe")
        found += [f"{path.name}: network probe {m!r}" for m in probe_matches(text, exempt_lines=exempt, is_js=is_js)]
    found += [f"{d.name}: action directory" for d in actions.rglob("*canary*")]
    return found


SCRIPT_ROOTS = [REPO]


def test_no_egress_canary_is_left():
    assert len(WORKFLOWS) > 20 and len(collect_actions(ACTIONS)) >= 4, "the guard collected nothing"
    scripts = collect_scripts(SCRIPT_ROOTS, exclude_dirs=REPO_EXCLUDE_DIRS)
    assert len(scripts) >= 30, "the guard collected too few scripts"
    assert REPO / ".githooks" / "pre-commit" in scripts, "extensionless executable outside .github/scripts was missed"
    assert canary_leftovers(WORKFLOWS, ACTIONS, SCRIPT_ROOTS) == []


def test_the_canary_guard_bites(tmp_path):
    wf = tmp_path / "w.yml"
    wf.write_text("jobs:\n  a:\n    steps:\n      - name: Egress canary\n        run: canary_probe() { true; }\n")
    assert canary_leftovers([wf], tmp_path) == ["w.yml: canary_probe", "w.yml: step 'Egress canary'"]
    (tmp_path / "egress-canary").mkdir()
    assert "egress-canary: action directory" in canary_leftovers([], tmp_path)
    (tmp_path / "egress-canary").rmdir()
    ok = tmp_path / "ok.yml"
    ok.write_text("jobs:\n  a:\n    steps:\n      - name: Build\n        run: true\n")
    assert canary_leftovers([ok], tmp_path / "none") == []


def policy_defaults(workflows: list[Path] | None = None) -> dict[tuple[str, str], object]:
    found = {}
    for path in WORKFLOWS if workflows is None else workflows:
        triggers = yaml.safe_load(path.read_text()).get(True)  # PyYAML reads the key `on` as True
        call = triggers.get("workflow_call") if isinstance(triggers, dict) else None
        for key, spec in ((call or {}).get("inputs") or {}).items():
            if key in ("egress-policy", "egress-policy-secretless"):
                found[(path.name, key)] = spec.get("default")
    return found


# The reviewed `egress-policy` default of every reusable workflow that has the input, read from origin/main on
# 2026-11-14. A default is a security decision (a token-bearing job that defaults to audit runs unrestricted), so a
# change is made here, in the same diff, and a reviewer sees it.
EGRESS_POLICY_BASELINE = {
    "agent-scan.yml": "block",
    "arduino-ci.yml": "audit",
    "artifact-release.yml": "audit",
    "base-image-digest.yml": "block",
    "bash-ci.yml": "audit",
    "ci-gate.yml": "block",
    "container-release.yml": "block",
    "dast.yml": "audit",
    "dependabot-auto-merge.yml": "audit",
    "docs-pages.yml": "audit",
    "lory-audit.yml": "block",
    "markdown-lint.yml": "block",
    "parallel-ci.yml": "block",
    "pin-comments.yml": "block",
    "node-ci.yml": "block",
    "node-typecheck.yml": "block",
    "pages-deploy.yml": "audit",
    "pr-title-lint.yml": "block",
    "project-sync.yml": "block",
    "python-ci.yml": "audit",
    "python-docker-release.yml": "audit",
    "python-fuzz.yml": "block",
    "python-package-release.yml": "block",
    "repin.yml": "block",
    "require-linked-issue.yml": "block",
    "security.yml": "block",
    "stale-actions.yml": "block",
    "threat-model.yml": "audit",
    "tofu-ci.yml": "audit",
    "token-drift.yml": "block",
    "upstream-sync.yml": "block",
    "vendored-drift.yml": "block",
    "verify-published.yml": "block",
    "wiki-publish.yml": "audit",
}


# The workflows that declare `egress-policy-secretless`, read from origin/main on 2026-11-14; every default is block.
# Callers pass the input, so dropping a declaration fails their validation, and a new one needs a reviewed decision.
SECRETLESS_BASELINE = {
    "agent-scan.yml", "arduino-ci.yml", "base-image-digest.yml", "bash-ci.yml", "ci-gate.yml",
    "container-release.yml", "dast.yml", "markdown-lint.yml", "node-ci.yml", "node-typecheck.yml", "pages-deploy.yml",
    "parallel-ci.yml", "pin-comments.yml", "pr-title-lint.yml",
    "python-ci.yml", "python-docker-release.yml", "python-fuzz.yml", "python-package-release.yml",
    "require-linked-issue.yml",
    "security.yml", "stale-actions.yml", "threat-model.yml", "tofu-ci.yml", "token-drift.yml", "vendored-drift.yml",
    "verify-published.yml",
}  # fmt: skip


def policy_default_problems(defaults: dict[tuple[str, str], object]) -> list[str]:
    problems = []
    plain = {n: v for (n, k), v in defaults.items() if k == "egress-policy"}
    for name, value in sorted(plain.items()):
        if name not in EGRESS_POLICY_BASELINE:
            problems.append(f"{name}: no baseline for its egress-policy default {value!r}; add one deliberately")
        elif value != EGRESS_POLICY_BASELINE[name]:
            want = EGRESS_POLICY_BASELINE[name]
            problems.append(f"{name}: egress-policy defaults to {value!r}, the reviewed baseline is {want!r}")
    problems += [
        f"{n}: in the baseline but has no egress-policy input" for n in sorted(set(EGRESS_POLICY_BASELINE) - set(plain))
    ]
    declared = {n for (n, k) in defaults if k == "egress-policy-secretless"}
    problems += [
        f"{n}: egress-policy-secretless is declared but has no baseline; add one deliberately"
        for n in sorted(declared - SECRETLESS_BASELINE)
    ]
    problems += [
        f"{n}: egress-policy-secretless was dropped (callers pass it)" for n in sorted(SECRETLESS_BASELINE - declared)
    ]
    problems += [
        f"{n}: egress-policy-secretless defaults to {v!r}, it must be 'block' (EX-0001 closed)"
        for (n, k), v in sorted(defaults.items())
        if k == "egress-policy-secretless" and v != "block"
    ]
    return problems


def test_security_self_explicitly_blocks_egress_on_the_local_security_workflow():
    caller = yaml.safe_load((REPO / ".github/workflows/security-self.yml").read_text())
    job = caller["jobs"]["security"]
    assert job["uses"] == "./.github/workflows/security.yml"
    assert job["with"]["egress-policy"] == "block"


def test_every_egress_policy_default_equals_its_reviewed_baseline():
    defaults = policy_defaults()
    assert len({n for (n, k) in defaults if k == "egress-policy"}) >= 13, "the guard collected too few workflows"
    assert len({n for (n, k) in defaults if k == "egress-policy-secretless"}) >= 13
    assert policy_default_problems(defaults) == []


def test_the_policy_default_guard_bites_on_the_real_workflows(tmp_path):
    """Copy the real workflow text, flip one default from block to audit (and one secretless), run the real checker."""
    for path in WORKFLOWS:
        (tmp_path / path.name).write_text(path.read_text())
    assert policy_default_problems(policy_defaults(collect_workflows(tmp_path))) == []
    pin = tmp_path / "pin-comments.yml"
    text = pin.read_text()
    flipped = re.sub(r"(      egress-policy:\n(?:        .*\n)*?        default: )block", r"\1audit", text, count=1)
    assert flipped != text
    pin.write_text(flipped)
    assert policy_default_problems(policy_defaults(collect_workflows(tmp_path))) == [
        "pin-comments.yml: egress-policy defaults to 'audit', the reviewed baseline is 'block'"
    ]
    (tmp_path / "brand-new.yml").write_text(
        "on:\n  workflow_call:\n    inputs:\n      egress-policy:\n        type: string\n        default: audit\n"
    )
    assert any("no baseline" in p for p in policy_default_problems(policy_defaults(collect_workflows(tmp_path))))
    sec = tmp_path / "security.yml"
    sec.write_text(
        re.sub(
            r"(      egress-policy-secretless:\n(?:        .*\n)*?        default: )block",
            r"\1audit",
            sec.read_text(),
            count=1,
        )
    )
    assert any("secretless" in p for p in policy_default_problems(policy_defaults(collect_workflows(tmp_path))))


def test_every_harden_runner_step_blocks_unless_the_policy_says_exactly_audit():
    """The effective policy of every harden-runner step is `block`, or an expression whose fallback is `block`."""
    seen = 0
    for path, name, _job, steps in workflow_jobs():
        if path.name in ("main-verify.yml", "link-check.yml"):
            continue  # audit by construction (verify-main / external link checking)
        seen += 1
        policy = steps[0]["with"]["egress-policy"]
        assert policy == "block" or policy.endswith("'audit' || 'block' }}"), f"{path.name}:{name}: {policy}"
    assert seen > 60


# --- review round 2: every spelling, every mechanism, the secretless inventory ----------------------------

MECHANISMS = {
    "nc": "nc -z -w 3 github.com 443",
    "nc-z-no-port": "nc -z github.com",
    "nc-z-flag-no-port": "nc -z -w 3 github.com",
    "curl-connect-timeout": "curl -sS --connect-timeout 3 -o /dev/null https://github.com",
    "curl-attached-m": "curl -sS -m3 -o /dev/null https://github.com",
    "curl-o-nul": "curl -sS -m3 -o NUL https://github.com",
    "curl-x-head": "curl -sS -X HEAD https://github.com",
    "curl-telnet": "curl telnet://github.com:443",
    "curl-under-timeout": "timeout 3 curl -sS https://github.com || exit 1",
    "python-socket": "python3 -c 'import socket; socket.create_connection((\"github.com\", 443), 3)'",
    "dig": "dig +short github.com",
    "openssl": "openssl s_client -connect github.com:443 </dev/null",
    "getent": "getent ahostsv4 github.com",
    "getent-hosts": "getent hosts github.com",
    "dev-tcp": 'timeout 3 bash -c "exec 3<>/dev/tcp/github.com/443"',
    "nc-zv": "nc -zv github.com 443",
    "nc-host-port": "nc -w 3 github.com 443",
    "curl-head": "curl -fsSI --max-time 3 https://github.com",
    "wget-spider": "wget --spider --timeout=3 https://github.com",
    "wget-timeout": "wget -T 3 -qO- https://github.com",
    "ssh-t": "ssh -o BatchMode=yes -T git@github.com",
    "socat": "socat - TCP:github.com:443,connect-timeout=3",
    "nmap": "nmap -p 443 github.com",
    "traceroute": "traceroute -m 5 github.com",
    "git-ls-remote-devnull": "git ls-remote https://github.com/ChiefGyk3D/git-your-ship-together > /dev/null",
    "gh-api-devnull": "gh api /zen > /dev/null",
    "host": "host github.com",
    "ping": "ping -c1 github.com",
    "telnet": "telnet github.com 443",
    "python-urlopen": "python3 -c 'import urllib.request; urllib.request.urlopen(\"https://github.com\", timeout=3)'",
    "python-urlopen-assigned": (
        "python3 -c 'import urllib.request; r = urllib.request.urlopen(\"https://github.com\", timeout=3)'"
    ),
    "python-urlopen-with": (
        "python3 -c 'import urllib.request\\nwith urllib.request.urlopen(\"https://github.com\", timeout=3) as r: pass'"
    ),
    "python-urlopen-positional": (
        "python3 -c 'import urllib.request; urllib.request.urlopen(\"https://github.com\", None, 3)'"
    ),
    "python-httpsconnection": "python3 -c 'import http.client; http.client.HTTPSConnection(\"github.com\", timeout=3)'",
    "python-requests-head": "python3 -c 'import requests; requests.head(\"https://github.com\", timeout=3)'",
    "python-asyncio-open-connection": (
        "python3 -c 'import asyncio; asyncio.run(asyncio.open_connection(\"github.com\", 443))'"
    ),
    "node-fetch": "node -e 'fetch(\"https://github.com\")'",
    "test-netconnection": "Test-NetConnection github.com -Port 443",
    "resolve-dnsname": "Resolve-DnsName github.com",
    "invoke-webrequest-head": "Invoke-WebRequest -Method Head https://github.com",
}


def copy_real_workflows(dest: Path) -> list[Path]:
    for path in WORKFLOWS:
        (dest / path.name).write_text(path.read_text())
    return collect_workflows(dest)


class Tree:
    """A copy of the real `.github/`, `scripts/` and `.githooks/` in a temp dir, and the real guard pointed at it."""

    def __init__(self, root: Path):
        self.root = root
        shutil.copytree(REPO / ".github", root / ".github", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(REPO / "scripts", root / "scripts", ignore=shutil.ignore_patterns("__pycache__"))
        shutil.copytree(REPO / ".githooks", root / ".githooks", ignore=shutil.ignore_patterns("__pycache__"))
        self.workflows = root / ".github" / "workflows"
        self.actions = root / ".github" / "actions"

    def leftovers(self) -> list[str]:
        return canary_leftovers(collect_workflows(self.workflows), self.actions, [self.root])


@pytest.mark.parametrize("mechanism", sorted(MECHANISMS))
def test_the_canary_guard_catches_every_mechanism_under_an_innocent_name(tmp_path, mechanism):
    tree = Tree(tmp_path)
    assert tree.leftovers() == []
    target = tree.workflows / "pin-comments.yml"
    text = target.read_text()
    marker = "      - uses: actions/checkout"
    step = (
        "      - name: Runner network health\n        run: |\n          probe_endpoint() {\n            "
        + MECHANISMS[mechanism]
        + "\n          }\n"
    )
    assert marker in text
    target.write_text(text.replace(marker, step + marker, 1))
    found = tree.leftovers()
    assert found and all(f.startswith("pin-comments.yml: network probe") for f in found), found


def test_a_nested_action_with_a_probe_called_from_a_workflow_fails_the_guard(tmp_path):
    tree = Tree(tmp_path)
    nested = tree.actions / "network" / "probe"
    nested.mkdir(parents=True)
    (nested / "action.yml").write_text(
        "name: Probe\nruns:\n  using: composite\n  steps:\n    - shell: bash\n      run: wget --spider --timeout=3 https://github.com\n"
    )
    target = tree.workflows / "pin-comments.yml"
    text = target.read_text()
    marker = "      - uses: actions/checkout"
    target.write_text(text.replace(marker, "      - uses: ./.github/actions/network/probe\n" + marker, 1))
    assert tree.leftovers() == ["action.yml: network probe 'wget --spider'"], tree.leftovers()


def test_a_script_with_a_probe_called_from_a_workflow_fails_the_guard(tmp_path):
    tree = Tree(tmp_path)
    (tree.root / "scripts" / "egress-check.sh").write_text("#!/usr/bin/env bash\nnc -zv github.com 443\n")
    target = tree.workflows / "pin-comments.yml"
    text = target.read_text()
    marker = "      - uses: actions/checkout"
    step = "      - name: Runner network health\n        run: bash scripts/egress-check.sh\n"
    target.write_text(text.replace(marker, step + marker, 1))
    assert tree.leftovers() == ["egress-check.sh: network probe 'nc -zv'"], tree.leftovers()


@pytest.mark.parametrize(
    "relpath,content",
    [
        (".github/egress-check.py", "nc -zv github.com 443\n"),
        (".github/probe.bash", "nc -zv github.com 443\n"),
        (".github/probe.ps1", "Resolve-DnsName github.com\n"),
        (".github/probe.yaml", "run: nc -zv github.com 443\n"),
        ("scripts/probe.js", "await fetch(targetUrl)\n"),
        ("scripts/probe.mjs", "fetch(endpoint)\n"),
        ("scripts/probe.rb", "system('nc -z github.com')\n"),
        ("tools/probe.sh", "ssh -T git@github.com\n"),
        ("node_modules/probe.js", 'fetch("https://github.com")\n'),
    ],
)
def test_every_script_suffix_and_directory_is_scanned(tmp_path, relpath, content):
    tree = Tree(tmp_path)
    target = tree.root / relpath
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)
    assert [f for f in tree.leftovers() if f.startswith(target.name)], tree.leftovers()


def test_extensionless_executable_scripts_are_scanned(tmp_path):
    tree = Tree(tmp_path)
    # 1. Executable mode bit with no extension
    exe = tree.root / "scripts" / "probe-bin"
    exe.write_text("nc -z github.com\n")
    exe.chmod(0o755)
    assert [f for f in tree.leftovers() if f.startswith("probe-bin:")], tree.leftovers()
    exe.unlink()
    # 2. Shebang with no extension (even without +x)
    shebang = tree.root / ".github" / "probe-shebang"
    shebang.write_text("#!/usr/bin/env bash\ngetent hosts github.com\n")
    shebang.chmod(0o644)
    assert [f for f in tree.leftovers() if f.startswith("probe-shebang:")], tree.leftovers()
    shebang.unlink()
    # 3. Node shebang with no extension using bare fetch(url)
    node_exe = tree.root / "tools" / "probe-node"
    node_exe.parent.mkdir(parents=True, exist_ok=True)
    node_exe.write_text("#!/usr/bin/env node\nawait fetch(url)\n")
    node_exe.chmod(0o755)
    assert [f for f in tree.leftovers() if f.startswith("probe-node:")], tree.leftovers()
    node_exe.unlink()
    # 4. Executable or shebang script with a non-script suffix (.txt)
    txt_exe = tree.root / "tools" / "probe.txt"
    txt_exe.write_text("#!/usr/bin/env bash\nnc -z github.com\n")
    txt_exe.chmod(0o755)
    assert [f for f in tree.leftovers() if f.startswith("probe.txt:")], tree.leftovers()


def test_the_urlopen_rule_flags_every_form_including_assigned_with_multiline_and_positional():
    assert probe_matches('urllib.request.urlopen("https://github.com", timeout=3)') != []
    assert probe_matches('with urllib.request.urlopen("https://github.com", timeout=3) as r:') != []
    assert probe_matches("r = urllib.request.urlopen(req, timeout=30)") != []
    assert probe_matches('urllib.request.urlopen(\n    "https://github.com",\n    timeout=3,\n)') != []
    assert probe_matches('urllib.request.urlopen("https://github.com", None, 3)') != []
    assert probe_matches('urlopen("https://github.com")') != []


def test_loopback_readiness_exemption_is_scoped_to_dast_exact_line(tmp_path):
    # Raw probe_matches without the dast.yml exemption rejects LOOPBACK_READINESS and any augmented line.
    assert probe_matches(LOOPBACK_READINESS) != []
    assert probe_matches(f"{LOOPBACK_READINESS} # trailing comment", exempt_lines={LOOPBACK_READINESS: 1}) != []
    assert probe_matches(f"x; {LOOPBACK_READINESS}", exempt_lines={LOOPBACK_READINESS: 1}) != []
    assert probe_matches(f"{LOOPBACK_READINESS}; echo ok", exempt_lines={LOOPBACK_READINESS: 1}) != []
    assert probe_matches(f"{LOOPBACK_READINESS}\n{LOOPBACK_READINESS}", exempt_lines={LOOPBACK_READINESS: 1}) != []

    # 1. Trailing comment in dast.yml is rejected.
    tree = Tree(tmp_path / "comment")
    dast = tree.workflows / "dast.yml"
    orig = dast.read_text()
    assert LOOPBACK_READINESS in orig
    dast.write_text(orig.replace(LOOPBACK_READINESS, f"{LOOPBACK_READINESS} # ok", 1))
    assert any(f.startswith("dast.yml: network probe") for f in tree.leftovers()), tree.leftovers()

    # 2. Second statement on the line in dast.yml is rejected.
    tree = Tree(tmp_path / "second-stmt")
    dast = tree.workflows / "dast.yml"
    dast.write_text(orig.replace(LOOPBACK_READINESS, f"true; {LOOPBACK_READINESS}", 1))
    assert any(f.startswith("dast.yml: network probe") for f in tree.leftovers()), tree.leftovers()

    # 3. Copy of LOOPBACK_READINESS in another workflow is rejected.
    tree = Tree(tmp_path / "other-wf")
    other = tree.workflows / "pin-comments.yml"
    marker = "      - uses: actions/checkout"
    step = f"      - name: Wait\n        run: |\n          {LOOPBACK_READINESS}\n            true\n          fi\n"
    other.write_text(other.read_text().replace(marker, step + marker, 1))
    assert any(f.startswith("pin-comments.yml: network probe") for f in tree.leftovers()), tree.leftovers()

    # 4. Second copy of LOOPBACK_READINESS in another step of dast.yml is rejected.
    tree = Tree(tmp_path / "other-step")
    dast = tree.workflows / "dast.yml"
    dast.write_text(orig.replace(marker, step + marker, 1))
    assert any(f.startswith("dast.yml: network probe") for f in tree.leftovers()), tree.leftovers()

    # 5. Moving LOOPBACK_READINESS out of its approved step inside dast.yml is rejected.
    tree = Tree(tmp_path / "wrong-step")
    dast = tree.workflows / "dast.yml"
    moved = orig.replace("      - name: Start the service and wait for it\n", "      - name: Other step\n", 1)
    assert moved != orig
    dast.write_text(moved)
    assert any(f.startswith("dast.yml: network probe") for f in tree.leftovers()), tree.leftovers()

    # 5b. Wrapping the exact approved line across shell continuation lines in dast.yml stays exempted,
    # while continuing another statement onto the approved line is still rejected.
    tree = Tree(tmp_path / "continuation-ok")
    dast = tree.workflows / "dast.yml"
    wrapped = LOOPBACK_READINESS.replace('\' "$url"', '\' \\\n              "$url"', 1)
    assert wrapped != LOOPBACK_READINESS
    dast.write_text(orig.replace(LOOPBACK_READINESS, wrapped, 1))
    assert tree.leftovers() == [], tree.leftovers()

    tree = Tree(tmp_path / "continuation-smuggle")
    dast = tree.workflows / "dast.yml"
    dast.write_text(orig.replace(LOOPBACK_READINESS, f"{LOOPBACK_READINESS} \\\n              && true", 1))
    assert any(f.startswith("dast.yml: network probe") for f in tree.leftovers()), tree.leftovers()

    # 6. Copy of TOOL_LOCKS_PYPI_URLOPEN in another script or nested scripts/tool_locks.py is rejected.
    tree = Tree(tmp_path / "tool-locks-copy")
    (tree.root / "scripts" / "other.py").write_text(f"{TOOL_LOCKS_PYPI_URLOPEN}\n    pass\n")
    assert any(f.startswith("other.py: network probe") for f in tree.leftovers()), tree.leftovers()

    tree = Tree(tmp_path / "tool-locks-nested")
    nested_tl = tree.root / ".github" / "scripts" / "tool_locks.py"
    nested_tl.parent.mkdir(parents=True, exist_ok=True)
    nested_tl.write_text(f"{TOOL_LOCKS_PYPI_URLOPEN}\n    pass\n")
    assert any(f.startswith("tool_locks.py: network probe") for f in tree.leftovers()), tree.leftovers()
    # Even when script_roots is narrowed to `.github`, `.github/scripts/tool_locks.py` is never exempted.
    narrowed = canary_leftovers([], tree.actions, [tree.root / ".github"])
    assert any(f.startswith("tool_locks.py: network probe") for f in narrowed), narrowed


def test_curl_wget_and_vcs_probe_variants():
    for cmd in (
        "curl -sS -m3 -o /dev/null https://github.com",
        "curl -sSm3 -o/dev/null https://github.com",
        "curl -m3 -o NUL https://github.com",
        "curl --max-time 3 -o nul https://github.com",
        "curl -X HEAD https://github.com",
        "curl -XHEAD https://github.com",
        "curl --request HEAD https://github.com",
        "curl telnet://github.com:443",
        "timeout 3 curl -sS https://github.com",
        "timeout -k 5 3s curl -sS https://github.com",
        "wget -T 3 -qO- https://github.com",
        "wget -T 3 -O /dev/null https://github.com",
        "wget -T 3 -O NUL https://github.com",
        "wget -T3 https://github.com",
        "wget --timeout=3 https://github.com",
        "wget --timeout=3 -O release.tgz -O /dev/null https://github.com",
        "wget -T3 --tries=1 -O /dev/null https://github.com # -O release.tgz",
        "wget -T3 https://github.com # -O release.tgz",
        'wget -T3 --header="X: -O release.tgz" https://github.com',
        "wget -T3 -- -O release.tgz https://github.com",
        'wget -T3 -O /dev/null "unterminated # -O release.tgz',
        "git -C repo ls-remote https://github.com/org/repo >/dev/null",
        "gh api /zen &>/dev/null",
    ):
        assert probe_matches(cmd) != [], cmd


def test_nc_z_with_no_port_is_caught_independently_of_nc_host_port():
    # nc -z with no port must match match_nc_z and must NOT be shadowed by NC_HOST_PORT_RE.
    for cmd in ("nc -z github.com", "nc -z -w 3 github.com", "nc -z -w 3 github.com 443", "nc -zv github.com 443"):
        assert match_nc_z(cmd) is not None, cmd
        assert NC_HOST_PORT_RE.search(cmd) is None, f"NC_HOST_PORT_RE shadowed match_nc_z on {cmd!r}"
        assert probe_matches(cmd) != [], cmd
    # Plain nc host port (without -z) still matches NC_HOST_PORT_RE and not match_nc_z.
    for cmd in ("nc github.com 443", "nc -w 3 github.com 443"):
        assert match_nc_z(cmd) is None, cmd
        assert NC_HOST_PORT_RE.search(cmd) is not None, cmd
        assert probe_matches(cmd) != [], cmd


def test_probe_matches_is_linear_on_long_non_matching_lines():
    # Regression guard for quadratic/exponential regex scanning on long repeated-token lines:
    # linear O(N) finishes in milliseconds; restoring nested-quantifier or quadratic matchers exceeds 1.0s.
    cases = [
        *(token * 10000 for token in ("nc ", "ssh ", "wget ", "node ", "gh api ", "iwr ")),
        "git " + "-!\t" * 5000,
        "timeout " + "\t-!" * 5000,
    ]
    for line in cases:
        start = time.perf_counter()
        assert probe_matches(line) == []
        elapsed = time.perf_counter() - start
        assert elapsed < 1.0, f"probe_matches took {elapsed:.2f}s on {line[:30]!r}... (expected linear < 1.0s)"


def test_the_canary_guard_does_not_flag_a_download_or_a_port_bind():
    download = 'curl -q -sSfL --connect-timeout 10 --max-time "$cap" -K - -w "%{http_code}" -o "$tmp" "$url"'
    assert probe_matches(download) == []
    assert probe_matches("wget --timeout=3 -O release.tgz https://example.com/release.tgz") == []
    assert probe_matches("wget --timeout=3 --output-document=release.tgz https://example.com/release.tgz") == []
    assert probe_matches("wget --timeout=3 'https://example.com/a # b' -O release.tgz") == []
    assert probe_matches("wget --timeout=3 https://example.com/file#anchor -O release.tgz") == []
    assert probe_matches('curl -sSfL --max-time 120 -o "$part" "$url" 2>/dev/null') == []
    assert probe_matches('gh api "repos/$repo" --jq .id 2>/dev/null') == []
    assert probe_matches('safe_git ls-remote --exit-code --heads origin "refs/heads/$BRANCH" > /dev/null') == []
    assert probe_matches("def fetch(zap, common, as_user):\n    return fetch(zap, common, True)") == []
    assert probe_matches("probe = socket.socket()\nprobe.bind(('0.0.0.0', port))") == []
    assert probe_matches("curl \\\n  --connect-timeout 10 \\\n  -o out.tgz https://example.invalid/x") == []


def test_a_yaml_spelling_is_collected_and_guarded(tmp_path):
    """A `.yaml` reusable workflow with an audit default and a probe is seen by the real collectors and guards."""
    copies = copy_real_workflows(tmp_path)
    (tmp_path / "bypass.yaml").write_text(
        "on:\n  workflow_call:\n    inputs:\n      egress-policy:\n        type: string\n        default: audit\n"
        "jobs:\n  j:\n    runs-on: ubuntu-latest\n    steps:\n      - name: Runner network health\n"
        "        run: nc -z github.com 443\n"
    )
    seen = collect_workflows(tmp_path)
    assert tmp_path / "bypass.yaml" in seen and len(seen) == len(copies) + 1
    assert canary_leftovers(seen, ACTIONS) == ["bypass.yaml: network probe 'nc -z'"]
    assert any("bypass.yaml: no baseline" in p for p in policy_default_problems(policy_defaults(seen)))
    actions = tmp_path / "actions"
    (actions / "probe").mkdir(parents=True)
    (actions / "probe" / "action.yaml").write_text(
        "runs:\n  using: composite\n  steps:\n    - shell: bash\n      run: dig github.com\n"
    )
    assert collect_actions(actions) == [actions / "probe" / "action.yaml"]
    assert any("action.yaml" in f for f in canary_leftovers([], actions))


def test_the_secretless_inventory_is_pinned_both_ways(tmp_path):
    copies = copy_real_workflows(tmp_path)
    assert policy_default_problems(policy_defaults(copies)) == []
    pin = tmp_path / "pin-comments.yml"
    dropped = re.sub(r"      egress-policy-secretless:\n(?:        .*\n)+", "", pin.read_text(), count=1)
    assert dropped != pin.read_text()
    pin.write_text(dropped)
    problems = policy_default_problems(policy_defaults(collect_workflows(tmp_path)))
    assert problems == ["pin-comments.yml: egress-policy-secretless was dropped (callers pass it)"], problems
    # a workflow outside the baseline gains the input
    repin = tmp_path / "repin.yml"
    text = repin.read_text()
    assert ("repin.yml", "egress-policy-secretless") not in policy_defaults(collect_workflows(tmp_path))
    added = re.sub(
        r"(      egress-policy:\n(?:        .*\n)+)",
        r"\1      egress-policy-secretless:\n        type: string\n        default: block\n",
        text,
        count=1,
    )
    assert added != text
    repin.write_text(added)
    problems = policy_default_problems(policy_defaults(collect_workflows(tmp_path)))
    assert any(p.startswith("repin.yml: egress-policy-secretless is declared but has no baseline") for p in problems)


def test_the_fixed_block_jobs_are_literal_block_with_a_literal_allow_list_and_are_kept_in_block():
    assert FIXED_BLOCK <= KEPT_BLOCK
    found = {(p.name, n): s[0]["with"] for p, n, _j, s in workflow_jobs() if (p.name, n) in FIXED_BLOCK}
    assert set(found) == FIXED_BLOCK
    for key, with_ in found.items():
        assert with_["egress-policy"] == "block", key
        assert "${{" not in with_["allowed-endpoints"] and "inputs." not in str(with_), key
