"""The workflows are the product here, and nothing else checks them.

Every repository that calls these workflows inherits whatever they do, with a
token in the environment. The failure modes are quiet ones: an action pinned
to a moving tag changes what runs without a commit; a permission granted too
widely is a gift to anyone who lands code in a dependency; a job that needs a
secret and does not fetch it fails only on the release that needed it.

Every assertion is offline and reads only files in this repository. Each one
was broken on purpose once to confirm it goes red with a message naming the
fix - a check that cannot fail is decoration.
"""

from __future__ import annotations

import json
import re
import subprocess
import sys
import textwrap
from pathlib import Path
from tempfile import TemporaryDirectory

import pytest
import yaml
from workflow_files import (
    collect_actions,
    collect_repo_workflows_and_actions,
    collect_workflows,
)

REPO = Path(__file__).resolve().parent.parent
WORKFLOWS = REPO / ".github" / "workflows"
ACTIONS = REPO / ".github" / "actions"
README = REPO / "README.md"


def workflow_files(directory: Path = WORKFLOWS) -> list[Path]:
    return collect_workflows(directory)


WORKFLOW_FILES = workflow_files()
ACTION_FILES = collect_actions(ACTIONS)
# Every workflow a caller may `uses:`. Most rules below apply to all of them.
REUSABLE = [
    p
    for p in WORKFLOW_FILES
    if p.name
    in (
        "python-ci.yml",
        "python-fuzz.yml",
        "bash-ci.yml",
        "tofu-ci.yml",
        "arduino-ci.yml",
        "container-release.yml",
        "python-docker-release.yml",
        "python-package-release.yml",
        "artifact-release.yml",
        "security.yml",
        "dependabot-auto-merge.yml",
        "verify-published.yml",
        "docs-pages.yml",
        "wiki-publish.yml",
        "project-sync.yml",
        "dast.yml",
        "threat-model.yml",
        "lory-audit.yml",
        "agent-scan.yml",
        "vendored-drift.yml",
        "pin-comments.yml",
        "stale-actions.yml",
        "pr-title-lint.yml",
        "require-linked-issue.yml",
        "markdown-lint.yml",
        "token-drift.yml",
        "base-image-digest.yml",
        "parallel-ci.yml",
        "ci-gate.yml",
        "repin.yml",
        "node-ci.yml",
        "node-typecheck.yml",
        "upstream-sync.yml",
        "pages-deploy.yml",
    )
]
# The subset that fetches CI secrets. The Doppler rules are about those steps,
# so a callable workflow that needs no secret is not held to them; it is held
# to everything else, and it must not grow a fetch without joining this list.
# python-docker-release.yml forwards to container-release.yml and fetches nothing itself.
# python-ci.yml uploads coverage to Codecov over OIDC and fetches nothing from Doppler.
DOPPLER = [
    p
    for p in REUSABLE
    if p.name
    not in (
        "python-ci.yml",
        "dependabot-auto-merge.yml",
        "bash-ci.yml",
        "arduino-ci.yml",
        "python-package-release.yml",
        "artifact-release.yml",
        "python-docker-release.yml",
        "python-fuzz.yml",
        "verify-published.yml",
        "docs-pages.yml",
        "wiki-publish.yml",
        "dast.yml",
        "threat-model.yml",
        "lory-audit.yml",
        "agent-scan.yml",
        "vendored-drift.yml",
        "pin-comments.yml",
        "stale-actions.yml",
        "pr-title-lint.yml",
        "require-linked-issue.yml",
        "markdown-lint.yml",
        "token-drift.yml",
        "base-image-digest.yml",
        "parallel-ci.yml",
        "ci-gate.yml",
        "node-ci.yml",
        "node-typecheck.yml",
        "upstream-sync.yml",
    )
]
# The language CI workflows: each ends in the `CI green` gate branch protection requires.
LANGUAGE_CI = [p for p in REUSABLE if p.name.endswith("-ci.yml")]
OWN = [p for p in WORKFLOW_FILES if p not in REUSABLE]

SELF = "ChiefGyk3D/git-your-ship-together/"
HARDEN_RUNNER = "step-security/harden-runner@"


def without_runner_check(expression: str) -> str:
    """The effective-policy expression with the hosted-runner clause of EX-0001 removed.

    A job whose runner label a caller chooses also requires `contains(fromJSON([hosted labels]), <runner>)` for
    audit; tests/test_egress_policy.py pins that clause and its list, this reduces the rest to the plain form.
    """
    plain = re.sub(
        r" && contains\(fromJSON\('[^']*'\), (?:matrix\.runner|inputs\.runner|fromJSON\(inputs\.runs-on\))\)",
        "",
        expression,
    )
    plain = plain.replace(" && runner.environment == 'github-hosted'", "")
    plain = plain.replace("((", "(").replace("))", ")")
    return re.sub(r"\((inputs\.[\w-]+ == 'audit')\)", r"\1", plain)


def load(path: Path) -> dict:
    """`on:` parses as the boolean True under YAML 1.1; use triggers()."""
    return yaml.safe_load(path.read_text())


def triggers(doc: dict) -> dict:
    return doc.get("on") or doc.get(True) or {}


def jobs(doc: dict) -> dict:
    return doc.get("jobs") or {}


def steps_of(job: dict) -> list[dict]:
    """A job's steps. The leading egress policy check runs before harden-runner and touches no network;
    the guard tests that say "harden-runner is first" look through it. tests/test_egress_policy.py pins that it is
    the first step, and that it is the only one that precedes harden-runner."""
    steps = [s for s in (job.get("steps") or []) if isinstance(s, dict)]
    if steps and steps[0].get("name") == "Validate the egress policy inputs":
        return steps[1:]
    return steps


def all_steps(path: Path):
    doc = load(path)
    if "runs" in doc:  # composite action
        for step in doc["runs"].get("steps") or []:
            yield "(composite)", step
        return
    for name, job in jobs(doc).items():
        for step in steps_of(job):
            yield name, step


def test_there_is_something_to_check():
    assert len(REUSABLE) == 34, "expected the thirty-four callable workflows"
    assert len(DOPPLER) == 6, "expected six of them to fetch CI secrets"
    assert [p.name for p in LANGUAGE_CI] == [
        "arduino-ci.yml",
        "bash-ci.yml",
        "node-ci.yml",
        "parallel-ci.yml",
        "python-ci.yml",
        "tofu-ci.yml",
    ]
    assert ACTION_FILES, "no composite actions found"


def test_only_the_doppler_workflows_fetch_secrets():
    """The split above is a claim about the files; this is the claim checked."""
    for path in REUSABLE:
        fetches = "dopplerhq/secrets-fetch-action@" in path.read_text()
        assert fetches == (path in DOPPLER), (
            f"{path.name} fetches from Doppler: {fetches}, but DOPPLER says {path in DOPPLER}. "
            "A callable workflow that fetches CI secrets belongs in DOPPLER."
        )


# --- supply chain -----------------------------------------------------------

USES = re.compile(r"uses:\s*(?P<action>[A-Za-z0-9._-]+/[A-Za-z0-9._/-]+)@(?P<ref>\S+)(?P<rest>.*)$")
SHA = re.compile(r"^[0-9a-f]{40}$")
VERSION_COMMENT = re.compile(r"^\s*#\s*v\d+\.\d+(\.\d+)?\s*$")


def pin_violations(path: Path, root: Path = REPO) -> list[str]:
    problems: list[str] = []
    for number, line in enumerate(path.read_text().splitlines(), start=1):
        if line.lstrip().startswith("#"):
            continue  # the usage example in the header shows `@<sha>`
        match = USES.search(line)
        if not match:
            continue
        where = f"{path.relative_to(root)}:{number}"
        action, ref = match["action"], match["ref"]
        if not SHA.match(ref):
            problems.append(f"{where}: {action} is pinned to {ref!r}, not a commit SHA")
        elif not VERSION_COMMENT.match(match["rest"]):
            problems.append(f"{where}: {action} has no `# vX.Y.Z` comment after the SHA")
    return problems


@pytest.mark.parametrize("path", WORKFLOW_FILES + ACTION_FILES, ids=lambda p: str(p.relative_to(REPO)))
def test_every_action_is_pinned_to_a_sha_with_a_version_comment(path):
    """A tag re-resolves on every run; a 40-hex SHA cannot.

    That includes references to this repository's own files. A reusable
    workflow cannot name the commit it is running from, so a `@main`
    self-reference would make a caller's pin only as strong as this repo's
    default branch. The Doppler steps are inlined instead (see below).
    """
    problems = pin_violations(path)
    assert not problems, "\n".join(problems)


@pytest.mark.parametrize("path", REUSABLE, ids=lambda p: p.name)
def test_reusable_workflows_never_reference_this_repository_by_branch(path):
    for _, step in all_steps(path):
        uses = str(step.get("uses", ""))
        assert not uses.startswith(SELF), f"{path.name} references {uses}; inline the steps so the caller's pin holds"


DISALLOWED_TRIGGERS = frozenset({"pull_request_target", "workflow_run"})


def disallowed_triggers(doc: dict) -> set[str]:
    trig = triggers(doc)
    if isinstance(trig, dict):
        names = set(trig)
    elif isinstance(trig, list):
        names = set(trig)
    elif isinstance(trig, str):
        names = {trig}
    else:
        names = set()
    return names & DISALLOWED_TRIGGERS


@pytest.mark.parametrize("path", WORKFLOW_FILES, ids=lambda p: p.name)
def test_no_workflow_uses_pull_request_target(path):
    found = sorted(disallowed_triggers(load(path)))
    assert not found, f"{path.name} uses disallowed trigger(s): {', '.join(found)}"


def test_disallowed_triggers_rejects_workflow_run_and_pull_request_target():
    assert disallowed_triggers(yaml.safe_load("on: workflow_run\n")) == {"workflow_run"}
    assert disallowed_triggers(yaml.safe_load("on: [push, workflow_run]\n")) == {"workflow_run"}
    assert disallowed_triggers(yaml.safe_load("on:\n  workflow_run:\n    workflows: [CI]\n")) == {"workflow_run"}
    assert disallowed_triggers(yaml.safe_load("on: pull_request_target\n")) == {"pull_request_target"}
    assert disallowed_triggers(yaml.safe_load("on: [pull_request, push]\n")) == set()


def test_workflow_files_collects_yaml_workflows_and_rejects_disallowed_triggers(tmp_path):
    (tmp_path / "example.yaml").write_text("on: workflow_run\n")
    (tmp_path / "pr-target.yaml").write_text("on:\n  pull_request_target:\n")
    (tmp_path / "upper.YAML").write_text("on: [push, workflow_run]\n")
    (tmp_path / "ok.yml").write_text("on: push\n")
    (tmp_path / "README.md").write_text("not a workflow\n")
    (tmp_path / "ignored.yaml").mkdir()

    collected = workflow_files(tmp_path)
    assert [p.name for p in collected] == ["example.yaml", "ok.yml", "pr-target.yaml", "upper.YAML"]

    rejected = {p.name: disallowed_triggers(load(p)) for p in collected if disallowed_triggers(load(p))}
    assert rejected == {
        "example.yaml": {"workflow_run"},
        "pr-target.yaml": {"pull_request_target"},
        "upper.YAML": {"workflow_run"},
    }


# --- permissions ------------------------------------------------------------


@pytest.mark.parametrize("path", WORKFLOW_FILES, ids=lambda p: p.name)
def test_every_workflow_declares_read_only_top_level_permissions(path):
    doc = load(path)
    perms = doc.get("permissions")
    assert perms is not None, f"{path.name} has no top-level permissions block"
    assert perms in ({}, {"contents": "read"}), (
        f"{path.name}: top-level permissions must be contents: read; widen per job"
    )


# Every write any job here may hold, with the reason. A new write is a review
# decision, not a side effect of adding a step.
ALLOWED_WRITES = {
    # Codecov (python-ci's coverage job, never the job that runs the caller's
    # tests) verifies the job's OIDC token directly; Docker Hub credentials
    # (release) and Snyk (security) come from Doppler
    # over OIDC; Scorecard publishes its result with the same OIDC identity.
    ("python-ci.yml", "coverage", "id-token"),
    ("tofu-ci.yml", "plan", "id-token"),  # the plan's credentials come from Doppler, off pull requests only
    ("container-release.yml", "merge", "id-token"),
    ("python-docker-release.yml", "release", "id-token"),  # forwarded to container-release.yml
    ("security.yml", "snyk", "id-token"),
    ("security.yml", "scorecard", "id-token"),
    ("project-sync.yml", "sync", "id-token"),  # the project token comes from Doppler over OIDC
    ("repin.yml", "repin", "id-token"),  # the re-pin App key comes from Doppler over OIDC
    # The Cloudflare Pages deploy: the deploy job alone holds the grant (the Cloudflare credentials come from Doppler
    # over OIDC); it runs no caller command and never on a pull request, and the build job holds contents: read only.
    ("pages-deploy.yml", "deploy", "id-token"),
    # Publishing the image, its signature, SBOM attestation and provenance.
    ("container-release.yml", "build", "packages"),  # the per-platform temporary tag
    ("container-release.yml", "merge", "packages"),
    ("container-release.yml", "merge", "attestations"),
    ("python-docker-release.yml", "release", "packages"),  # forwarded
    ("python-docker-release.yml", "release", "attestations"),  # forwarded
    # SARIF uploads to the Security tab.
    ("container-release.yml", "build", "security-events"),
    (
        "container-release.yml",
        "build-local",
        "security-events",
    ),  # the same SARIF upload, on a run that does not publish
    ("python-docker-release.yml", "release", "security-events"),  # forwarded
    # The package release: the GitHub release is created and its assets
    # uploaded with the job's own token, with provenance recorded for every
    # file. The job checks nothing out and is skipped unless publish is true
    # off a pull request. PyPI is published from the caller's own job.
    ("python-package-release.yml", "github-release", "contents"),
    ("python-package-release.yml", "github-release", "id-token"),
    ("python-package-release.yml", "github-release", "attestations"),
    # The artifact release: the same three writes, for files rather than a
    # wheel, in a job that checks nothing out and is skipped unless publish
    # is true off a pull request.
    ("artifact-release.yml", "publish", "contents"),
    ("artifact-release.yml", "publish", "id-token"),
    ("artifact-release.yml", "publish", "attestations"),
    # dast.yml's SARIF upload, from a job that checks nothing out and runs none of the
    # caller's code; the service under test runs in the scan job, which holds only contents: read.
    ("dast.yml", "upload", "security-events"),
    ("security.yml", "codeql", "security-events"),
    ("security.yml", "gitleaks", "security-events"),
    ("security.yml", "semgrep", "security-events"),
    ("security.yml", "snyk", "security-events"),
    ("security.yml", "scorecard", "security-events"),
    # agent-scan.yml's SARIF uploads, from jobs that check nothing out and run none of the repository's content;
    # the scan jobs, which read it, hold contents: read only.
    ("agent-scan.yml", "skill-upload", "security-events"),
    ("agent-scan.yml", "mcp-upload", "security-events"),
    # dependency-review's summary comment on the pull request.
    ("security.yml", "dependency-review", "pull-requests"),
    # Auto-merge: enabling it on a Dependabot pull request is a write to the
    # pull request and to the branch it will merge. The job checks nothing
    # out, so none of the proposed code runs beside the grant.
    ("dependabot-auto-merge.yml", "auto-merge", "contents"),
    ("dependabot-auto-merge.yml", "auto-merge", "pull-requests"),
    ("dependabot-auto-merge-self.yml", "auto-merge", "contents"),
    ("dependabot-auto-merge-self.yml", "auto-merge", "pull-requests"),
    # The weekly audit (audit.yml, not a reusable workflow): the Doppler
    # fetch of the audit token over OIDC, and one issue per expiring
    # risk-register entry in this repository, from a job with no token else.
    ("audit.yml", "audit", "id-token"),
    ("audit.yml", "register-issues", "issues"),
    # This repository dogfoods security.yml on itself.
    ("security-self.yml", "security", "security-events"),
    ("security-self.yml", "security", "pull-requests"),
    ("security-self.yml", "security", "id-token"),
    # And python-ci.yml and python-docker-release.yml on the fixture project:
    # the grants a caller gives, so the called jobs' own permissions blocks
    # are satisfied; the release job never pushes here (push: false).
    ("ci.yml", "fixture-ci", "id-token"),
    ("ci.yml", "fixture-tofu", "id-token"),
    ("ci.yml", "fixture-release", "id-token"),
    ("ci.yml", "fixture-release", "packages"),
    ("ci.yml", "fixture-release", "attestations"),
    ("ci.yml", "fixture-release", "security-events"),
    # The one image this repository publishes, for its own fixture jobs: the caller of container-release.yml, on a
    # manual run or a push to main only (tests/test_fixture_image.py), granting what the called jobs declare.
    ("fixture-image.yml", "publish", "packages"),
    ("fixture-image.yml", "publish", "id-token"),
    ("fixture-image.yml", "publish", "attestations"),
    ("fixture-image.yml", "publish", "security-events"),
    # python-fuzz.yml: `persist-corpus` alone holds `contents: write` (strictly
    # on trusted default-branch push/schedule/workflow_dispatch runs, never on
    # pull requests, with no checkout and no caller code) to update the
    # dedicated non-SemVer rolling corpus prerelease (#120). `fuzz` runs caller
    # code under `contents: read` only. `ci.yml:fixture-fuzz` grants it
    # statically for the reusable workflow call and skips on forks.
    ("python-fuzz.yml", "persist-corpus", "contents"),
    ("ci.yml", "fixture-fuzz", "contents"),
    # And python-package-release.yml on the fixture: the grants its two
    # publishing jobs declare, which publish: false skips.
    ("ci.yml", "fixture-package", "contents"),
    ("ci.yml", "fixture-package", "id-token"),
    ("ci.yml", "fixture-package", "attestations"),
    # And artifact-release.yml on a tarball of the fixture's scripts, likewise.
    ("ci.yml", "fixture-artifact", "contents"),
    ("ci.yml", "fixture-artifact", "id-token"),
    ("ci.yml", "fixture-artifact", "attestations"),
    # The Pages deployment: the deploy job alone holds the two writes, runs no
    # caller code, and only on the default branch; the build job that does run
    # the caller's command is read-only.
    ("docs-pages.yml", "deploy", "pages"),
    ("docs-pages.yml", "deploy", "id-token"),
    # The wiki is a git repository of this one: the publish job alone holds
    # the write, runs no caller code and checks nothing out.
    ("wiki-publish.yml", "publish", "contents"),
    # This repository's own wiki: the caller of the above, granting what the called
    # job declares. The generate job it runs holds contents: read.
    ("wiki.yml", "wiki", "contents"),
    # Verify main: the dispatch job alone holds the write, `actions: write` for one workflow_dispatch of the CI workflow
    # on the default branch (the one event the job token may start); the jobs that read the checks hold read only.
    ("main-verify.yml", "dispatch", "actions"),
    # Tag-triggered self-release (release.yml, not a reusable workflow): the checkout-free `publish` job alone holds
    # `contents: write` to create the GitHub Release after `verify` (read-only) validates the signed annotated tag,
    # `main` reachability (--branch main), green CI check run, and CHANGELOG.md notes (issue #317).
    ("release.yml", "publish", "contents"),
    # And both on the fixture, whose callers pass deploy/publish: false.
    ("ci.yml", "fixture-dast", "security-events"),  # dast.yml's SARIF upload, which does run on the fixture
    # agent-scan.yml's upload jobs, which upload-sarif: false skips on the fixture; a caller still grants the scope
    ("ci.yml", "fixture-agent-scan", "security-events"),
    ("ci.yml", "fixture-agent-scan-planted", "security-events"),
    ("ci.yml", "fixture-pages", "pages"),
    ("ci.yml", "fixture-pages", "id-token"),
    ("ci.yml", "fixture-project-sync", "id-token"),
    ("ci.yml", "fixture-repin", "id-token"),  # what a caller grants for the Doppler fetch
    ("ci.yml", "fixture-pages-deploy", "id-token"),  # likewise; deploy: false skips the job that uses it
    ("ci.yml", "fixture-wiki", "contents"),
    # upstream-sync.yml: the `publish` job alone holds the two writes (the `upstream-seen` record and the pull
    # request branch, then the pull request) and runs none of the caller's commands; those run in `build`, which
    # holds contents: read and no token. The fixture call below is a dry run and writes nothing, but must grant
    # what the called job declares.
    ("upstream-sync.yml", "publish", "contents"),
    ("upstream-sync.yml", "publish", "pull-requests"),
    ("fixture-upstream-sync.yml", "fixture-upstream-sync", "contents"),
    ("fixture-upstream-sync.yml", "fixture-upstream-sync", "pull-requests"),
}


@pytest.mark.parametrize("path", WORKFLOW_FILES, ids=lambda p: p.name)
def test_no_job_grants_a_write_that_is_not_on_the_list(path):
    for job_name, job in jobs(load(path)).items():
        perms = job.get("permissions")
        if not isinstance(perms, dict):
            continue
        for scope, level in perms.items():
            if level in ("read", "none"):
                continue
            assert (path.name, job_name, scope) in ALLOWED_WRITES, (
                f"{path.name}: job {job_name!r} grants {scope}: {level}. "
                "If intended, add it to ALLOWED_WRITES with a reason."
            )


@pytest.mark.parametrize("path", REUSABLE, ids=lambda p: p.name)
def test_every_reusable_job_declares_its_own_permissions(path):
    """A reusable workflow's job runs with the caller's grant unless it narrows it. Narrow it."""
    for job_name, job in jobs(load(path)).items():
        assert isinstance(job.get("permissions"), dict), f"{path.name}: job {job_name!r} has no permissions block"


# The one checkout that keeps its credentials: the wiki's, whose stored token is
# what lets the push happen without a credential in a shell variable.
KEEPS_CREDENTIALS = {("wiki-publish.yml", "publish", "wiki")}
WIKI_REPOSITORY_EXPR = "${{ github.repository }}.wiki"


def checkout_credential_problems(name: str, doc: dict) -> tuple[list[str], set[tuple[str, str, str | None]], int]:
    """Check every actions/checkout step in one workflow for persist-credentials hygiene."""
    problems: list[str] = []
    matched_exceptions: set[tuple[str, str, str | None]] = set()
    checkouts = 0
    for job_name, job in jobs(doc).items():
        for step in steps_of(job):
            if not str(step.get("uses", "")).startswith("actions/checkout@"):
                continue
            checkouts += 1
            key = (name, job_name, step.get("id"))
            with_ = step.get("with") or {}
            if key in KEEPS_CREDENTIALS:
                if key in matched_exceptions:
                    problems.append(f"{name}: duplicate credential-persisting checkout for {key!r}")
                    continue
                matched_exceptions.add(key)
                if with_.get("persist-credentials") is not True:
                    problems.append(f"{name}: excepted checkout {key!r} must explicitly set persist-credentials: true")
                if str(with_.get("repository", "")).strip() != WIKI_REPOSITORY_EXPR:
                    problems.append(
                        f"{name}: only the repository's own {WIKI_REPOSITORY_EXPR!r} checkout "
                        f"may keep credentials ({key!r})"
                    )
                continue
            if with_.get("persist-credentials") is not False:
                problems.append(f"{name}: checkout in job {job_name!r} does not set persist-credentials: false")
    return problems, matched_exceptions, checkouts


@pytest.mark.parametrize("path", WORKFLOW_FILES, ids=lambda p: p.name)
def test_every_checkout_refuses_to_persist_credentials(path):
    problems, _, _ = checkout_credential_problems(path.name, load(path))
    assert problems == [], "\n".join(problems)


def test_credential_persistence_exception_is_exact_and_guard_bites():
    """KEEPS_CREDENTIALS matches exactly the one documented wiki checkout, and hostile shapes fail."""
    matched: set[tuple[str, str, str | None]] = set()
    total_checkouts = 0
    for path in WORKFLOW_FILES:
        problems, found, count = checkout_credential_problems(path.name, load(path))
        assert problems == [], "\n".join(problems)
        matched |= found
        total_checkouts += count
    assert total_checkouts >= 20, f"expected >= 20 checkout steps across workflows, found {total_checkouts}"
    assert matched == KEEPS_CREDENTIALS, f"KEEPS_CREDENTIALS mismatch: matched={matched!r}"

    # Negative / bite cases: omitted persist-credentials, unauthorized true, wrong/foreign .wiki repo, duplicate id.
    pin = "actions/checkout@3d3c42e5aac5ba805825da76410c181273ba90b1"
    omitted, _, _ = checkout_credential_problems("x.yml", {"jobs": {"j": {"steps": [{"uses": pin}]}}})
    assert omitted and "persist-credentials: false" in omitted[0]

    unlisted_true, _, _ = checkout_credential_problems(
        "x.yml", {"jobs": {"j": {"steps": [{"uses": pin, "with": {"persist-credentials": True}}]}}}
    )
    assert unlisted_true and "persist-credentials: false" in unlisted_true[0]

    for bad_repo in ("${{ github.repository }}", "other/repo.wiki"):
        bad, _, _ = checkout_credential_problems(
            "wiki-publish.yml",
            {
                "jobs": {
                    "publish": {
                        "steps": [
                            {
                                "id": "wiki",
                                "uses": pin,
                                "with": {"repository": bad_repo, "persist-credentials": True},
                            }
                        ]
                    }
                }
            },
        )
        assert bad and WIKI_REPOSITORY_EXPR in bad[0], bad_repo

    duplicate, _, _ = checkout_credential_problems(
        "wiki-publish.yml",
        {
            "jobs": {
                "publish": {
                    "steps": [
                        {
                            "id": "wiki",
                            "uses": pin,
                            "with": {"repository": WIKI_REPOSITORY_EXPR, "persist-credentials": True},
                        },
                        {
                            "id": "wiki",
                            "uses": pin,
                            "with": {"repository": WIKI_REPOSITORY_EXPR, "persist-credentials": True},
                        },
                    ]
                }
            }
        },
    )
    assert duplicate and "duplicate" in duplicate[0]


# Jobs of a reusable workflow that hold a token and take no egress input (tests/test_egress_policy.py FIXED_BLOCK).
FIXED_BLOCK_JOBS = {("upstream-sync.yml", "plan"), ("upstream-sync.yml", "publish")}


@pytest.mark.parametrize("path", REUSABLE, ids=lambda p: p.name)
def test_every_reusable_job_starts_with_harden_runner(path):
    """The egress policy is only a policy if it is in place before anything else runs."""
    for job_name, job in jobs(load(path)).items():
        steps = steps_of(job)
        if not steps:
            continue  # a gate job with no steps that reach the network
        first = str(steps[0].get("uses", ""))
        assert first.startswith(HARDEN_RUNNER), f"{path.name}: job {job_name!r} does not start with harden-runner"
        with_ = steps[0].get("with") or {}
        # The distro and semgrep jobs have their own policy input: their hosts are not measured yet.
        own = {"distro": "distro-egress-policy", "semgrep": "semgrep-egress-policy"}.get(job_name)
        # Fail closed: a job is audit only when the input it answers to says exactly `audit`, otherwise block
        # (EX-0001). A job with no secret answers to egress-policy-secretless, one that holds one to egress-policy;
        # tests/test_egress_policy.py pins which is which. distro and semgrep keep their own input as well:
        # audit when either says audit.
        allowed = {
            "${{ inputs.egress-policy == 'audit' && 'audit' || 'block' }}",
            "${{ inputs.egress-policy-secretless == 'audit' && 'audit' || 'block' }}",
        }
        if own:
            allowed = {
                "${{ (inputs.egress-policy-secretless == 'audit' || inputs."
                + own
                + " == 'audit') && 'audit' || 'block' }}"
            }
        if (path.name, job_name) in FIXED_BLOCK_JOBS:
            # a job that holds a token: literal block and a literal allow-list, no input in either
            assert with_.get("egress-policy") == "block", f"{path.name}: job {job_name!r} must be a literal block"
            assert "${{" not in with_.get("allowed-endpoints", ""), f"{path.name}: job {job_name!r} allow-list"
            continue
        assert without_runner_check(with_.get("egress-policy")) in allowed, (
            f"{path.name}: job {job_name!r} harden-runner ignores the {own or 'egress-policy'} input"
        )


@pytest.mark.parametrize(
    "path", [p for p in LANGUAGE_CI if p.name in ("arduino-ci.yml", "tofu-ci.yml")], ids=lambda p: p.name
)
def test_workflow_lint_default_allows_its_download_hosts(path):
    doc = load(path)
    lint = jobs(doc)["workflow-lint"]
    assert any("raven-actions/actionlint@" in s.get("uses", "") for s in steps_of(lint))
    assert any("zizmorcore/zizmor-action@" in s.get("uses", "") for s in steps_of(lint))
    endpoints = triggers(doc)["workflow_call"]["inputs"]["allowed-endpoints"]["default"].split()
    assert {
        "ghcr.io:443",
        "pkg-containers.githubusercontent.com:443",
        "raw.githubusercontent.com:443",
        "registry.npmjs.org:443",
    } <= set(endpoints), f"{path.name}: workflow lint cannot download its tools under block"


# raven-actions/actionlint runs `pipx install pyflakes` when pyflakes is absent (issue #282): the secretless
# workflow-lint job needs exactly these two PyPI hosts, with no wildcard.
PYPI_HOSTS = {"pypi.org:443", "files.pythonhosted.org:443"}
ACTIONLINT_CALLERS = [
    p
    for p in REUSABLE
    if any("raven-actions/actionlint@" in s.get("uses", "") for j in jobs(load(p)).values() for s in steps_of(j))
]


def test_the_actionlint_callers_are_found():
    assert {p.name for p in ACTIONLINT_CALLERS} >= {"arduino-ci.yml", "bash-ci.yml", "python-ci.yml", "tofu-ci.yml"}


@pytest.mark.parametrize("path", ACTIONLINT_CALLERS, ids=lambda p: p.name)
def test_every_actionlint_job_allows_the_pypi_hosts_its_pipx_install_needs(path):
    doc = load(path)
    endpoints = triggers(doc)["workflow_call"]["inputs"]["allowed-endpoints"]["default"].split()
    assert PYPI_HOSTS <= set(endpoints), f"{path.name}: `pipx install pyflakes` is blocked under block"
    assert not any("*" in e for e in endpoints), f"{path.name}: allow-list has a wildcard"
    for name, job in jobs(doc).items():
        if any("raven-actions/actionlint@" in s.get("uses", "") for s in steps_of(job)):
            hr = next(s for s in steps_of(job) if s.get("uses", "").startswith(HARDEN_RUNNER))
            assert "inputs.allowed-endpoints" in hr["with"]["allowed-endpoints"], (
                f"{path.name}: job {name!r} does not use the allowed-endpoints input"
            )


# --- script injection -------------------------------------------------------

ANY_EXPRESSION = re.compile(r"\$\{\{")


def run_interpolation_violations(path: Path, root: Path = REPO) -> list[str]:
    problems: list[str] = []
    for job_name, step in all_steps(path):
        body = step.get("run")
        if not isinstance(body, str):
            continue
        found = ANY_EXPRESSION.search(body)
        if found:
            problems.append(f"{path.relative_to(root)}: job {job_name!r} interpolates {found.group(0)!r} into run:")
    return problems


@pytest.mark.parametrize("path", WORKFLOW_FILES + ACTION_FILES, ids=lambda p: str(p.relative_to(REPO)))
def test_no_run_block_interpolates_untrusted_context(path):
    """No template expression belongs in a `run:` script.

    Values, including every caller-supplied command, context field and output,
    go through env: and are read by the shell as data. `bash -c "$COMMAND"` is
    the one sanctioned way to run a caller's command string.
    """
    problems = run_interpolation_violations(path)
    assert not problems, "\n".join(problems)


# --- the Doppler steps are one thing, written in several places ------------


def doppler_script(path: Path) -> list[str]:
    """The `run:` bodies of every step named 'Decide how to authenticate...' in a file."""
    return [
        step["run"] for _, step in all_steps(path) if str(step.get("name", "")).startswith("Decide how to authenticate")
    ]


# `container-release.yml`'s `merge` job stays checkout-free (#458): `plan` runs the git ancestry check
# with `fetch-depth: 0` and hands `TAG_ANCESTRY_VERDICT` to `merge`. This narrow exception covers ONLY
# that single verdict-source block; every other line of `container-release.yml`'s decide script, and
# every other workflow's decide script in full, must match `.github/actions/doppler-secrets/action.yml`
# byte-for-byte.
DOPPLER_GIT_VERDICT_BLOCK = (
    "        verdict=unknown\n"
    '        if [ -n "$DEFAULT_BRANCH" ] && [ -n "${GITHUB_WORKSPACE:-}" ] && [ -n "${GITHUB_SHA:-}" ] \\\n'
    '          && git -C "$GITHUB_WORKSPACE" rev-parse --verify --quiet'
    ' "refs/remotes/origin/$DEFAULT_BRANCH^{commit}" >/dev/null 2>&1 \\\n'
    '          && git -C "$GITHUB_WORKSPACE" rev-parse --verify --quiet "$GITHUB_SHA^{commit}" >/dev/null 2>&1 \\\n'
    '          && [ "$(git -C "$GITHUB_WORKSPACE" rev-parse --is-shallow-repository 2>/dev/null)" = "false" ]; then\n'
    "          rc=0\n"
    '          git -C "$GITHUB_WORKSPACE" merge-base --is-ancestor "$GITHUB_SHA"'
    ' "refs/remotes/origin/$DEFAULT_BRANCH" >/dev/null 2>&1 || rc=$?\n'
    '          case "$rc" in\n'
    "            0) verdict=in ;;\n"
    "            1) verdict=out ;;\n"
    "          esac\n"
    "        fi"
)

CONTAINER_RELEASE_VERDICT_BLOCK = """\
        verdict=unknown
        case "${TAG_ANCESTRY_VERDICT:-}" in
          in) verdict=in ;;
          out) verdict=out ;;
        esac"""


def expected_doppler_script(workflow_name: str, composite_script: str) -> str:
    if workflow_name == "container-release.yml":
        assert composite_script.count(DOPPLER_GIT_VERDICT_BLOCK) == 1, (
            "DOPPLER_GIT_VERDICT_BLOCK no longer matches .github/actions/doppler-secrets/action.yml"
        )
        return composite_script.replace(DOPPLER_GIT_VERDICT_BLOCK, CONTAINER_RELEASE_VERDICT_BLOCK, 1)
    return composite_script


def test_the_inlined_doppler_script_matches_the_composite_action():
    """Every body, one source: the composite action, and a copy that drifts from it is a bug."""
    composite = doppler_script(ACTIONS / "doppler-secrets" / "action.yml")
    assert len(composite) == 1
    # Discover every inlined copy rather than trusting a list, so a new or forgotten one cannot drift.
    copies = {p.name: doppler_script(p) for p in WORKFLOW_FILES if doppler_script(p)}
    assert set(copies) >= {
        "audit.yml",
        "tofu-ci.yml",
        "container-release.yml",
        "security.yml",
        "project-sync.yml",
        "repin.yml",
        "pages-deploy.yml",
    }, "an inlined Doppler script was not found; the copy check must not shrink"
    expected = {name: [expected_doppler_script(name, composite[0])] for name in copies}
    assert copies == expected, "an inlined Doppler script differs from .github/actions/doppler-secrets/action.yml"
    # `container-release.yml`'s `plan` job computes the git verdict with the exact same block.
    plan_steps = steps_of(jobs(load(WORKFLOWS / "container-release.yml"))["plan"])
    verdict_steps = [s for s in plan_steps if s.get("id") == "tag-ancestry"]
    assert len(verdict_steps) == 1
    assert textwrap.dedent(DOPPLER_GIT_VERDICT_BLOCK) in verdict_steps[0]["run"], (
        "container-release.yml plan tag-ancestry check drifted from .github/actions/doppler-secrets/action.yml"
    )


def test_the_container_release_doppler_copy_guard_catches_drift():
    """Negative control: any drift outside the single verdict-source block fails the comparison."""
    composite = doppler_script(ACTIONS / "doppler-secrets" / "action.yml")[0]
    expected = expected_doppler_script("container-release.yml", composite)
    assert expected != composite
    assert expected + "\n# drift" != expected
    assert expected_doppler_script("security.yml", composite) == composite


# Jobs where the caller's own command reads arbitrary credentials from Doppler through the job environment.
# Every other Doppler fetch keeps `inject-env-vars: false` and passes only the named step output where needed.
ALLOWED_DOPPLER_INJECT_ENV = {("tofu-ci.yml", "plan")}


def doppler_inject_env_violations(path: Path, doc: dict) -> list[str]:
    found = []
    for job_name, job in jobs(doc).items():
        for step in steps_of(job):
            if not str(step.get("uses", "")).startswith("dopplerhq/secrets-fetch-action@"):
                continue
            with_ = step.get("with") or {}
            injects = with_.get("inject-env-vars", True)
            if (path.name, job_name) in ALLOWED_DOPPLER_INJECT_ENV:
                if injects is not True:
                    found.append(
                        f"{path.name}: job {job_name!r} is exempt from inject-env-vars: false but does not inject"
                    )
            else:
                if injects is not False:
                    found.append(
                        f"{path.name}: job {job_name!r} fetches Doppler secrets into GITHUB_ENV; "
                        "set `inject-env-vars: false` and pass only the needed step output"
                    )
    return found


@pytest.mark.parametrize("path", WORKFLOW_FILES, ids=lambda p: p.name)
def test_doppler_fetches_do_not_inject_env_vars_into_subsequent_steps(path):
    """A job-wide Doppler fetch leaks every secret in the config to every step that follows it."""
    assert doppler_inject_env_violations(path, load(path)) == []


def test_the_doppler_inject_env_guard_bites():
    step_default = {"uses": "dopplerhq/secrets-fetch-action@" + "0" * 40, "with": {"doppler-project": "ci"}}
    step_true = {"uses": "dopplerhq/secrets-fetch-action@" + "0" * 40, "with": {"inject-env-vars": True}}
    step_false = {"uses": "dopplerhq/secrets-fetch-action@" + "0" * 40, "with": {"inject-env-vars": False}}
    assert doppler_inject_env_violations(WORKFLOWS / "security.yml", {"jobs": {"snyk": {"steps": [step_default]}}})
    assert doppler_inject_env_violations(WORKFLOWS / "security.yml", {"jobs": {"snyk": {"steps": [step_true]}}})
    assert doppler_inject_env_violations(WORKFLOWS / "security.yml", {"jobs": {"snyk": {"steps": [step_false]}}}) == []
    assert doppler_inject_env_violations(WORKFLOWS / "tofu-ci.yml", {"jobs": {"plan": {"steps": [step_true]}}}) == []
    assert doppler_inject_env_violations(WORKFLOWS / "tofu-ci.yml", {"jobs": {"plan": {"steps": [step_false]}}})


@pytest.mark.parametrize("path", DOPPLER, ids=lambda p: p.name)
def test_doppler_fetch_steps_are_gated_on_the_decision(path):
    """Both fetch steps key off the decide step; an ungated fetch would run with an empty token."""
    doc = load(path)
    secrets = triggers(doc)["workflow_call"].get("secrets") or {}
    assert "DOPPLER_TOKEN" in secrets, f"{path.name} does not declare the DOPPLER_TOKEN fallback secret"
    fetches = [s for _, s in all_steps(path) if str(s.get("uses", "")).startswith("dopplerhq/secrets-fetch-action@")]
    assert fetches, f"{path.name} never fetches from Doppler"
    for step in fetches:
        cond = step.get("if", "")
        assert cond in ("steps.doppler.outputs.mode == 'oidc'", "steps.doppler.outputs.mode == 'token'"), (
            f"{path.name}: fetch step {step.get('name')!r} is gated on {cond!r}"
        )
        with_ = step.get("with") or {}
        for key in ("doppler-project", "doppler-config"):
            assert with_.get(key) == "${{ inputs." + key + " }}", f"{path.name}: fetch step does not pass {key}"
        if cond.endswith("'token'"):
            assert with_.get("doppler-token") == "${{ secrets.DOPPLER_TOKEN }}"
        else:
            assert with_.get("doppler-identity-id") == "${{ inputs.doppler-identity-id }}"


GATE_ENV = {
    "TRUSTED_ONLY": "${{ inputs.doppler-trusted-refs-only }}",
    "EVENT": "${{ github.event_name }}",
    "REF": "${{ github.ref }}",
    "DEFAULT_BRANCH": "${{ github.event.repository.default_branch }}",
}


@pytest.mark.parametrize("path", DOPPLER, ids=lambda p: p.name)
def test_every_decide_step_feeds_the_ref_gate(path):
    """The script refuses untrusted refs only if it is told what the ref is."""
    decides = [s for _, s in all_steps(path) if str(s.get("name", "")).startswith("Decide how to authenticate")]
    assert decides, f"{path.name} has no Doppler decide step"
    for step in decides:
        env = step.get("env") or {}
        for key, value in GATE_ENV.items():
            assert env.get(key) == value, f"{path.name}: decide step env {key} is {env.get(key)!r}, expected {value!r}"


@pytest.mark.parametrize("path", DOPPLER, ids=lambda p: p.name)
def test_trusted_refs_only_defaults_on(path):
    inputs = triggers(load(path))["workflow_call"]["inputs"]
    spec = inputs.get("doppler-trusted-refs-only")
    assert spec and spec.get("type") == "boolean" and spec.get("default") is True, (
        f"{path.name}: doppler-trusted-refs-only must be a boolean defaulting to true"
    )


# A job that holds id-token: write can mint a JWT for this repository; on a
# pull request that job runs the pull request's code. Every such job is either
# kept off pull requests by its `if`, or listed here with why it is acceptable.
PR_ID_TOKEN_EXCEPTIONS = {
    # Joins, signs and attests the image; runs only when `push` is true, which
    # a pull request's caller sets false. It builds nothing and runs no caller
    # command, and the Doppler step refuses pull requests.
    ("container-release.yml", "merge"),
    ("python-docker-release.yml", "release"),  # the thin caller of the above
    # Called from `pull_request_target`, which runs the caller's base-branch
    # workflow, so a fork's pull request reaches the board. Nothing from the
    # pull request is checked out or executed: the one step runs safo
    # (ChiefGyk3D/scrum-around-and-find-out) over the event payload, read as data
    # (tests/test_project_sync_wrapper.py pins the call).
    ("project-sync.yml", "sync"),
    # Runs only from a schedule or a manual run on the default branch (its decide step opens nothing from any
    # other event), and the Doppler step refuses a pull request; the id-token is for the Doppler fetch of the App key.
    ("repin.yml", "repin"),
}


@pytest.mark.parametrize("path", REUSABLE, ids=lambda p: p.name)
def test_no_job_that_can_run_on_a_pull_request_holds_an_oidc_token(path):
    for job_name, job in jobs(load(path)).items():
        perms = job.get("permissions") or {}
        if perms.get("id-token") != "write":
            continue
        cond = str(job.get("if", ""))
        if "github.event_name != 'pull_request'" in cond:
            continue
        assert (path.name, job_name) in PR_ID_TOKEN_EXCEPTIONS, (
            f"{path.name}: job {job_name!r} holds id-token: write and may run on a pull request. "
            "Gate it with github.event_name != 'pull_request' or add it to PR_ID_TOKEN_EXCEPTIONS with a reason."
        )


def test_the_job_running_the_callers_tests_holds_no_oidc_token():
    """`test-command` is the caller's code, and a dependency of it; it must not run beside a token."""
    doc = load(WORKFLOWS / "python-ci.yml")
    coverage = jobs(doc)["coverage"]
    assert coverage["needs"] == "test" or coverage["needs"] == ["test"]
    assert "github.event_name != 'pull_request'" in coverage["if"]


# --- shape ------------------------------------------------------------------


@pytest.mark.parametrize("path", WORKFLOW_FILES, ids=lambda p: p.name)
def test_every_job_has_a_timeout(path):
    for job_name, job in jobs(load(path)).items():
        if "uses" in job:
            continue  # a caller of a reusable workflow; the timeout lives inside
        assert job.get("timeout-minutes"), f"{path.name}: job {job_name!r} has no timeout-minutes"


@pytest.mark.parametrize("path", REUSABLE, ids=lambda p: p.name)
def test_reusable_workflows_are_only_callable(path):
    assert list(triggers(load(path)).keys()) == ["workflow_call"], f"{path.name} must trigger on workflow_call only"


@pytest.mark.parametrize("path", REUSABLE, ids=lambda p: p.name)
def test_every_input_has_a_description_and_a_default(path):
    """Callers read the description; the default is what makes `with:` optional.

    A required input has no default by design: actionlint rejects a default
    that can never be used.
    """
    inputs = triggers(load(path))["workflow_call"].get("inputs") or {}
    for name, spec in inputs.items():
        assert spec.get("description"), f"{path.name}: input {name!r} has no description"
        if spec.get("required") is True:
            assert "default" not in spec, f"{path.name}: input {name!r} is required, so a default is never used"
        else:
            assert "default" in spec, f"{path.name}: input {name!r} has no default"


@pytest.mark.parametrize("path", REUSABLE, ids=lambda p: p.name)
def test_every_declared_input_is_used(path):
    text = path.read_text()
    inputs = triggers(load(path))["workflow_call"].get("inputs") or {}
    for name in inputs:
        assert re.search(rf"inputs\.{re.escape(name)}\b", text), f"{path.name}: input {name!r} is declared, never read"


@pytest.mark.parametrize("path", REUSABLE, ids=lambda p: p.name)
def test_every_input_used_is_declared(path):
    text = path.read_text()
    inputs = triggers(load(path))["workflow_call"].get("inputs") or {}
    used = set(re.findall(r"inputs\.([A-Za-z0-9_-]+)", text))
    assert used <= set(inputs), f"{path.name} reads undeclared inputs: {sorted(used - set(inputs))}"


@pytest.mark.parametrize("path", LANGUAGE_CI, ids=lambda p: p.name)
def test_ci_green_gate_needs_every_other_job(path):
    """Branch protection watches one job; a job left out of its needs merges red.

    The same gate in every language's workflow is what lets BASELINE.md name
    one check shape, `<job> / CI green`, whatever the repository is written in.
    """
    doc = load(path)
    gate = jobs(doc)["ci-green"]
    assert gate["name"] == "CI green"
    assert gate.get("if") == "always()"
    assert set(gate["needs"]) == set(jobs(doc)) - {"ci-green"}
    assert gate["permissions"] == {}


@pytest.mark.parametrize("path", LANGUAGE_CI, ids=lambda p: p.name)
def test_the_job_running_the_callers_tests_holds_no_oidc_token_in_any_language(path):
    doc = load(path)
    if "test" not in jobs(doc):
        pytest.skip(f"{path.name} has no test job")
    assert "id-token" not in (jobs(doc)["test"].get("permissions") or {})


@pytest.mark.parametrize("name", ["python-ci.yml", "bash-ci.yml"])
def test_the_distro_job_is_gated_and_has_its_own_egress_policy(name):
    """`distro` blocks on its own input and its own measured list; the gate must still wait for it."""
    doc = load(WORKFLOWS / name)
    assert "distro" in doc_gate_needs(doc), f"{name}: ci-green does not need the distro job"
    steps = steps_of(jobs(doc)["distro"])
    assert str(steps[0]["uses"]).startswith(HARDEN_RUNNER)
    with_ = steps[0]["with"]
    assert without_runner_check(with_["egress-policy"]) == (
        "${{ (inputs.egress-policy-secretless == 'audit' || inputs.distro-egress-policy == 'audit') "
        "&& 'audit' || 'block' }}"
    )
    assert "inputs.distro-egress-policy" in with_["disable-telemetry"]
    assert "inputs.egress-policy-secretless" in with_["disable-telemetry"]
    assert with_["allowed-endpoints"] == (
        "${{ inputs.distro-allowed-endpoints }} ${{ inputs.extra-allowed-endpoints }}"
        # the Actions hosts, kept in every allow-list when the egress canary was removed (#412)
        " results-receiver.actions.githubusercontent.com:443 github.com:443 api.github.com:443"
    )
    spec = triggers(doc)["workflow_call"]["inputs"]["distro-egress-policy"]
    assert spec["default"] == "block"
    assert "inputs.distros != '[]'" in jobs(doc)["distro"]["if"]
    assert "id-token" not in (jobs(doc)["distro"].get("permissions") or {})


def doc_gate_needs(doc: dict) -> list[str]:
    return jobs(doc)["ci-green"]["needs"]


def test_tofu_plans_only_off_pull_requests_and_validates_without_a_backend():
    """A plan needs a credential and the gate is where one may exist; validate never does, and never applies."""
    doc = load(WORKFLOWS / "tofu-ci.yml")
    plan = jobs(doc)["plan"]
    assert "github.event_name != 'pull_request'" in str(plan["if"]) and "inputs.plan-command" in str(plan["if"])
    validate = [s for s in steps_of(jobs(doc)["validate"]) if str(s.get("name", "")).startswith("init")][0]
    assert "-backend=false" in validate["run"]
    text = (WORKFLOWS / "tofu-ci.yml").read_text()
    assert " apply" not in text.replace("Nothing applies", "").replace("nothing applies", ""), "nothing applies from CI"
    for job_name, job in jobs(doc).items():
        if job_name != "plan":
            assert "id-token" not in (job.get("permissions") or {}), f"{job_name} holds a token it does not need"


def test_tofu_test_and_policy_legs_are_opt_in_and_read_only():
    """`tofu test` and `opa test` read only the checkout and run on pull requests, so neither may hold a token.

    `test` is off by default: a caller's test file that reaches a real provider
    needs a credential, and switching it on is the caller saying its tests are mocked.
    """
    doc = load(WORKFLOWS / "tofu-ci.yml")
    inputs = triggers(doc)["workflow_call"]["inputs"]
    assert inputs["test"]["default"] is False, "tests may reach a real provider; running them is the caller's choice"
    assert inputs["policy-directories"]["default"] == "", "no policy job unless the caller names its policies"
    test, policy = jobs(doc)["test"], jobs(doc)["policy"]
    assert test["if"] == (
        "${{ !cancelled() && needs.classify.outputs.docs-only != 'true' && needs.test-dirs.result == 'success' "
        "&& inputs.test }}"
    ), "the test job is opt-in and skips only on a docs-only verdict"
    assert "inputs.policy-directories != ''" in policy["if"]
    for job_name, job in (("test", test), ("policy", policy)):
        assert job["permissions"] == {"contents": "read"}, f"tofu-ci.yml job {job_name!r} holds more than it reads"
    run = [s for s in steps_of(test) if str(s.get("name", "")).startswith("init")][0]["run"]
    assert "-backend=false" in run and '"$BINARY" test' in run, "the test job must init without a backend, then test"
    opa = [s for s in steps_of(policy) if str(s.get("name", "")).startswith("opa ")][0]["run"]
    for command in ("opa fmt --list --fail", "opa check --strict", "opa test"):
        assert command in opa, f"the policy job no longer runs {command!r}"


# The one named exception to "a lint holds no token": bash-ci's classify job reads the pull request's changed-file list
# through the API (the docs-only skip, issue #460), so it holds pull-requests: read as well. The grant is read-only,
# carries no secret, and is exactly this pair; any other job, another job name, or a wider scope is refused.
FETCHES_PR_LIST = {("bash-ci.yml", "classify"): {"contents": "read", "pull-requests": "read"}}


def grant_violations(name: str, doc: dict) -> list[str]:
    """Each job of a lint-only workflow that holds more than its rule allows, and each exemption that names no job."""
    present = set(jobs(doc))
    found = [
        f"{name} exempts {job!r}, which is not a job"
        for (wf, job) in FETCHES_PR_LIST
        if wf == name and job not in present
    ]
    for job_name, job in jobs(doc).items():
        exempt = FETCHES_PR_LIST.get((name, job_name))
        perms = job.get("permissions")
        ok = perms == exempt if exempt is not None else perms in ({}, {"contents": "read"})
        if not ok:
            found.append(f"{name} job {job_name!r} widens its permissions to {perms!r}")
    return found


@pytest.mark.parametrize("name", ["bash-ci.yml", "arduino-ci.yml", "node-ci.yml"])
def test_a_workflow_that_fetches_nothing_holds_no_token_at_all(name):
    """A lint or a compile needs nothing; a job that fetches nothing has nothing to leak."""
    doc = load(WORKFLOWS / name)
    assert grant_violations(name, doc) == []
    assert "secrets" not in triggers(doc)["workflow_call"]


def test_the_fetches_nothing_exemption_refuses_a_wider_or_misplaced_grant():
    """Negative control: the named exemption admits exactly classify's read pair and nowhere else."""

    def doc_with(job_name: str, perms: dict) -> dict:
        return {"jobs": {job_name: {"permissions": perms}}, "on": {"workflow_call": {}}}

    read_pair = {"contents": "read", "pull-requests": "read"}
    assert grant_violations("bash-ci.yml", doc_with("classify", read_pair)) == []
    assert grant_violations("bash-ci.yml", doc_with("classify", {"contents": "read", "pull-requests": "write"}))
    assert grant_violations("bash-ci.yml", doc_with("classify", {**read_pair, "issues": "read"}))
    assert grant_violations("bash-ci.yml", doc_with("classify", {"contents": "read"}))
    assert grant_violations("bash-ci.yml", doc_with("shellcheck", read_pair))
    assert grant_violations("arduino-ci.yml", doc_with("classify", read_pair))
    assert grant_violations("bash-ci.yml", {"jobs": {"lint": {"permissions": {"contents": "read"}}}})
    assert FETCHES_PR_LIST and grant_violations("bash-ci.yml", {"jobs": {}})


DOWNLOAD = re.compile(r"\bcurl\b")
# The one curl that calls an API instead of downloading a tool. The exemption is a name AND a shape: the step must
# still look like a bounded API call, and a step of that name that stops looking like one loses it.
API_CALL_STEPS = {("lory-audit.yml", "Call the Lory pipeline scan API")}
# The one curl that reads a live web page to look for a string in it. Its output is a temporary file that grep reads and
# nothing runs; the exemption is a name AND a shape (live_check_problems), and a step of that name that stops looking
# like one loses it.
LIVE_CHECK_STEPS = {("pages-deploy.yml", "Check that the live URL serves the deployed content")}
EXECUTES = re.compile(
    r"\b(?:bash|sh|zsh|dash)\b\s+\S|\beval\b|\bsource\b|\bchmod\b|\btar\b|\bunzip\b|\binstall\b|\bxargs\b|\bexec\b"
)
# Only inside the curl command itself: `set -o pipefail` has a lone -o too.
CURL_SAVES = re.compile(
    r"--remote-name\b|--output-dir\b|(?:^|\s)-[oO](?:\s|$)|--output\s+(?!-(?:\s|$))|--create-dirs\b|--remote-header-name\b"
)
CURL_COMMAND = re.compile(r"\bcurl\b(?:[^\n]*\\\n)*[^\n]*")


def code_lines(body: str) -> str:
    """The script without its comment lines."""
    return "\n".join(line for line in body.splitlines() if not line.lstrip().startswith("#"))


def curl_invocations(body: str) -> tuple[int, str]:
    """How many times the code uses the word curl (not counting the `(curl exit N)` of an error message), and the
    command line of the first use with its backslash continuations."""
    text = code_lines(body).replace("(curl exit", "(CURL-EXIT")
    first = CURL_COMMAND.search(text)
    return len(re.findall(r"\bcurl\b", text)), first.group(0) if first else ""


def api_call_problems(body: str) -> list[str]:
    """What an exempt API-call step must still be: ONE curl, with one fixed URL, its header on stdin, no user
    curl config, an exact 200 check, nothing run or fetched."""
    problems = []
    count, call = curl_invocations(body)
    if count != 1:
        problems.append(f"exactly one curl invocation is allowed, found {count}")
    else:
        if not re.search(r"\bcurl --disable\b", call):
            problems.append("curl does not start with --disable")
        if "--header @-" not in call:
            problems.append("the token header must come from stdin (--header @-)")
        if call.count('"$LORY_API_URL"') != 1 or re.search(r"https?://", call):
            problems.append('the only URL must be "$LORY_API_URL"')
    if re.search(r"https?://", code_lines(body)):
        problems.append("no URL literal belongs in the script; the fixed URL is in the step env")
    if not re.search(r'"\$\w+" !?= 200 \]', body):
        problems.append("no exact HTTP 200 check")
    if EXECUTES.search(body) or any(CURL_SAVES.search(c.group(0)) for c in CURL_COMMAND.finditer(body)):
        problems.append("the step executes or saves what it fetches")
    return problems


def live_check_problems(body: str) -> list[str]:
    """What an exempt live-page check must still be: ONE curl, https only, bounded in time and size, the URL taken from
    the environment and checked first, its output a temporary file that only grep reads, nothing run or sourced."""
    problems = []
    count, call = curl_invocations(body)
    if count != 1:
        problems.append(f"exactly one curl invocation is allowed, found {count}")
    else:
        for needle in (
            "--fail",
            "--proto '=https'",
            "--proto-redir '=https'",
            "--max-time",
            "--max-filesize",
            '--output "$body"',
        ):
            if needle not in call:
                problems.append(f"the curl call does not carry {needle}")
        if '-- "$URL"' not in call or call.count("$URL") != 1:
            problems.append('the only URL must be "$URL", once, after --')
    if "mktemp" not in body or 'grep -qF -- "$NEEDLE" "$body"' not in body:
        problems.append("the body must be a mktemp file that grep -qF reads")
    if [line for line in code_lines(body).splitlines() if re.search(r"https?://", line) and "=~" not in line]:
        problems.append("no URL literal belongs in the script outside its validation pattern")
    if EXECUTES.search(code_lines(body)):
        problems.append("the step executes or sources something")
    if re.search(r"\|\s*(?:ba|z|da)?sh\b", code_lines(body)):
        problems.append("the step pipes into a shell")
    problems.extend(live_check_allowlist_problems(body))
    return problems


# The only command words the live-check step may use, and the only places the fetched file may be named. Everything
# else (an interpreter, a helper, a redirection that starts a command, any substitution) is outside the pinned shape.
LIVE_ALLOWED_WORDS = {"curl", "grep", "echo", "exit", "sleep", "[", "TEST", "true", "false", ":", "set", "trap"}
LIVE_KEYWORDS = {"if", "then", "else", "elif", "fi", "while", "do", "done", "!"}
LIVE_BODY_USES = ('--output "$body"', 'grep -qF -- "$NEEDLE" "$body"', 'rm -f -- "$body"')
LIVE_QUOTED = re.compile(r"'[^']*'|\"(?:[^\"\\]|\\.)*\"")


def live_check_allowlist_problems(body: str) -> list[str]:
    """The live-check step as an allowlist: a mktemp file, curl and `grep -qF` on it, plain control flow, and the
    echo/exit/sleep/test builtins. Any other command word, any substitution or here-document, and any use of the
    fetched file outside `--output`, `grep -qF` and the cleanup trap is a problem."""
    problems = []
    code = re.sub(r"\\\n\s*", " ", code_lines(body))
    stripped = code
    for use in LIVE_BODY_USES:
        stripped = stripped.replace(use, "")
    if re.search(r"\$\{?body\b|\$\{!?body", stripped):
        problems.append("the fetched file is used outside --output, grep -qF and the cleanup trap")
    code = re.sub(r"(?m)^(\s*)body=\$\(mktemp\)\s*$", r"\1body=MKTEMP", code)
    init_m = re.search(r"(?m)^n=[0-9]+\s*$", code)
    inc_m = re.search(r"(?m)^\s*n=\$\(\(n \+ 1\)\)\s*$", code)
    if inc_m and (not init_m or init_m.start() > inc_m.start()):
        problems.append("loop counter n must be initialized to a literal integer before incrementing")
    code = re.sub(r"(?m)^(\s*)n=\$\(\(n \+ 1\)\)\s*$", r"\1n=0", code)
    if re.search(r"`|\$\(|<\(|>\(|<<", code):
        problems.append("a command substitution, process substitution or here-document is not part of the pinned shape")
    for match in re.finditer(r"\[\[\s([^\n]*?)\s\]\]", code):
        if not re.fullmatch(r'(?:!\s+)?"\$[A-Z_]+" (?:=~|==) \S+', match.group(1)):
            problems.append("[[ ... ]] is only for single-variable =~ or == checks")
    code = re.sub(r"\[\[\s[^\n]*?\s\]\]", " TEST ", code)
    trap = re.search(r"^\s*trap\s+('rm -f -- \"\$body\"')\s+EXIT\s*$", code, re.M)
    if not trap or len(re.findall(r"\btrap\b", code)) != 1:
        problems.append("the cleanup is not exactly: trap 'rm -f -- \"$body\"' EXIT")
    masked = LIVE_QUOTED.sub("Q", code)
    for segment in re.split(r"&&|\|\||[;|&\n(){}]", masked):
        words = segment.split()
        while words and words[0] in LIVE_KEYWORDS:
            words.pop(0)
        if not words:
            continue
        first = words[0]
        if re.fullmatch(r"(?:body=MKTEMP|n=[0-9]+)", first):
            continue
        if first not in LIVE_ALLOWED_WORDS:
            problems.append(f"command word {first!r} is not allowed in the live check")
        elif first == "set" and not re.fullmatch(r"set -[euo]+(?: pipefail)?", " ".join(words)):
            problems.append("set is only for -e/-u/-o pipefail")
        elif first == "grep" and " ".join(words) != "grep -qF -- Q Q":
            problems.append("grep is only for the pinned grep -qF")
    return problems


def download_problem(workflow: str, step: dict) -> str | None:
    """Why this curl step breaks the pinned-hash rule, or None when it is allowed."""
    body = step.get("run")
    if not isinstance(body, str) or not DOWNLOAD.search(body):
        return None
    if (workflow, step.get("name")) in API_CALL_STEPS:
        problems = api_call_problems(body)
        return "; ".join(problems) if problems else None
    if (workflow, step.get("name")) in LIVE_CHECK_STEPS:
        problems = live_check_problems(body)
        return "; ".join(problems) if problems else None
    if "sha256sum -c" not in body:
        return "downloads with curl and never checks a hash"
    env = step.get("env") or {}
    if not any(v.startswith("${{ inputs.") and k.endswith("SHA256") for k, v in env.items()):
        return "checks a hash that is not a workflow input"
    return None


@pytest.mark.parametrize("path", REUSABLE, ids=lambda p: p.name)
def test_every_downloaded_tool_is_checked_against_a_pinned_hash(path):
    """A tool fetched by URL is only as fixed as the URL. A pinned SHA-256 is what makes it a pin."""
    for job_name, step in all_steps(path):
        problem = download_problem(path.name, step)
        assert problem is None, f"{path.name}: job {job_name!r}: {problem}"


def test_the_api_call_exemption_applies_to_that_step_only_and_only_while_it_stays_an_api_call():
    name = next(iter(API_CALL_STEPS))
    step = next(st for _, st in all_steps(WORKFLOWS / name[0]) if st.get("name") == name[1])
    assert download_problem(name[0], step) is None
    # Another step name with the very same script gets no exemption.
    other = {**step, "name": "Fetch something else"}
    assert "never checks a hash" in str(download_problem(name[0], other))
    # The same name in another workflow gets none either.
    assert "never checks a hash" in str(download_problem("python-ci.yml", step))
    # The named step loses it when it stops being a bounded API call.
    body = step["run"]
    for mutation, needle in (
        (body.replace("curl --disable", "curl"), "--disable"),
        (body + "\ncurl --silent https://example.invalid/x", "exactly one curl"),
        (body + '\ncurl --disable --header @- "$LORY_API_URL"', "exactly one curl"),
        (body + '\nprintf "%s" "$token" | curl --header @- https://example.invalid/x', "exactly one curl"),
        (
            body + '\ncurl --header "Authorization: Bearer $LORY_PIPELINE_TOKEN" https://example.invalid',
            "exactly one curl",
        ),
        (body + '\necho "$(curl https://example.invalid)"', "exactly one curl"),
        (body.replace("--header @-", "--header 'X: y'"), "stdin"),
        (body.replace('"$LORY_API_URL"', '"$LORY_API_URL" https://example.invalid/second'), "only URL"),
        (body.replace('"$LORY_API_URL"', "https://example.invalid/x"), "only URL"),
        (re.sub(r'"\$status" !?= 200', '"$status" = 2', body), "200"),
        (body + "\nbash ./downloaded.sh", "executes or saves"),
        (body.replace("--output -", "--output tool.tar"), "executes or saves"),
        (body + "\ncurl -o /tmp/x https://example.invalid/x", "executes or saves"),
        (body + "\nchmod +x tool", "executes or saves"),
    ):
        assert mutation != body, needle
        assert needle in str(download_problem(name[0], {**step, "run": mutation})), needle


def test_security_defaults_are_neutral_where_they_can_be():
    """One job is Python-shaped by default and only by default; the rest read any repository."""
    doc = load(WORKFLOWS / "security.yml")
    inputs = triggers(doc)["workflow_call"]["inputs"]
    assert "actions" in inputs["codeql-languages"]["default"].split(","), (
        "CodeQL should read the workflow files everywhere"
    )
    assert inputs["pip-audit-requirements"]["default"] == "requirements.txt", "the nine callers rely on this default"
    assert inputs["audit-command"]["default"] == ""
    audit = jobs(doc)["dependency-audit"]
    assert "inputs.audit-command != ''" in audit["if"] and "inputs.pip-audit-requirements != ''" in audit["if"]
    assert audit["permissions"] == {"contents": "read"}, "the audit runs a caller's command; it holds nothing"
    names = [s.get("name") for s in steps_of(audit)]
    assert names.index("Audit pinned dependencies (pip-audit)") < names.index("Audit dependencies (audit-command)")


def test_security_self_scans_python_and_actions():
    inputs = jobs(load(WORKFLOWS / "security-self.yml"))["security"]["with"]
    assert set(inputs["codeql-languages"].split(",")) == {"python", "actions"}


def test_security_self_keeps_the_dev_dependency_audit():
    inputs = jobs(load(WORKFLOWS / "security-self.yml"))["security"]["with"]
    assert inputs["pip-audit-requirements"] == "requirements-dev.txt"
    assert "pip-audit-continue-on-error" not in inputs
    assert "audit-continue-on-error" not in inputs


def _security_self_locks():
    return [
        "fixture/requirements.txt",
        *sorted(str(p.relative_to(REPO)) for p in REPO.glob(".github/requirements/*.txt")),
    ]


def run_lock_audit(command, fail_pin=""):
    with TemporaryDirectory() as directory:
        stub = Path(directory) / "pip-audit"
        stub.write_text(
            """#!/usr/bin/env python3
import json, os, sys
from pathlib import Path

path = Path(sys.argv[2])
pins = path.read_text().splitlines()
print(json.dumps([sys.argv[1:], path.stat().st_mode & 0o777, pins]))
sys.exit(os.environ["FAIL_PIN"] in pins)
"""
        )
        stub.chmod(0o700)
        result = subprocess.run(
            command,
            cwd=REPO,
            env={
                "PATH": f"{directory}:{Path(sys.executable).parent}",
                "FAIL_PIN": fail_pin,
                "PYTHONDONTWRITEBYTECODE": "1",
            },
            capture_output=True,
            text=True,
            timeout=10,
        )
        calls = {}
        for line in result.stdout.splitlines():
            if line.startswith("Auditing "):
                lock = line.removeprefix("Auditing ")
                calls[lock] = []
            else:
                args, mode, pins = json.loads(line)
                assert args == ["--requirement", args[1], "--strict", "--no-deps", "--disable-pip"]
                assert mode == 0o600
                assert not Path(args[1]).parent.exists(), "temporary audit directory leaked"
                assert pins
                names = [re.sub(r"[-_.]+", "-", pin.split("==")[0].lower()) for pin in pins]
                assert len(names) == len(set(names))
                calls[lock].append(pins)
        return result, calls


@pytest.mark.parametrize("fail_pin", ["", "numpy==2.5.5"])
def test_security_self_audits_fixture_and_every_tool_lock(fail_pin):
    command = jobs(load(WORKFLOWS / "security-self.yml"))["security"]["with"]["audit-command"]
    result, calls = run_lock_audit(["/bin/bash", "-eo", "pipefail", "-c", command], fail_pin)
    assert result.returncode == int(bool(fail_pin)), result.stderr
    assert list(calls) == _security_self_locks()
    for lock, batches in calls.items():
        # Read the generated pins independently, including every Python and platform branch.
        expected = re.findall(r"^([\w.-]+)(?:\[[^\]]+\])?==([^\s;]+)", (REPO / lock).read_text(), re.M)
        assert sorted(pin for batch in batches for pin in batch) == sorted(f"{n}=={v}" for n, v in expected), lock


def test_security_audit_command_runs_through_environment():
    audit = jobs(load(WORKFLOWS / "security.yml"))["dependency-audit"]
    step = next(s for s in steps_of(audit) if s.get("name") == "Audit dependencies (audit-command)")
    assert step["env"]["COMMAND"] == "${{ inputs.audit-command }}"
    assert step["run"] == 'bash -eo pipefail -c "$COMMAND"'


def test_snyk_open_source_scans_a_freeze_of_the_installed_environment():
    """Snyk's pip resolver refuses a universal lock (markers for other Pythons leave
    uninstalled lines; exit 2, "Missing required packages"). The step scans what the
    lock installed instead, written over the lock so the SARIF names a real file."""
    doc = load(WORKFLOWS / "security.yml")
    snyk = jobs(doc)["snyk"]
    assert triggers(doc)["workflow_call"]["inputs"]["snyk-on"]["default"] == "schedule", "Snyk's free plan meters tests"
    gate = "inputs.snyk-on == 'push' || github.event_name == 'schedule' || github.event_name == 'workflow_dispatch'"
    assert gate in snyk["if"]
    assert "github.event_name != 'pull_request'" in snyk["if"]
    freeze = next(s for s in steps_of(snyk) if s.get("name") == "Prepare dependency freeze for Snyk Open Source")
    assert freeze["env"]["REQUIREMENTS"] == "${{ inputs.pip-audit-requirements }}"
    assert freeze["env"]["INSTALL"] == "${{ inputs.snyk-install-command }}"
    assert "SNYK_TOKEN" not in freeze["env"], "pip freeze must never run with SNYK_TOKEN in its environment"
    assert 'pip freeze --exclude-editable > "$target"' in freeze["run"]
    assert "target=pyproject.toml" in freeze["run"], "a lock-less project is scanned through the file that declares it"
    step = next(s for s in steps_of(snyk) if s.get("name") == "Snyk Open Source (SCA)")
    assert step["env"]["REQUIREMENTS"] == "${{ inputs.pip-audit-requirements }}"
    assert step["env"]["INSTALL"] == "${{ inputs.snyk-install-command }}"
    body = step["run"]
    assert "pip " not in body, "Snyk Open Source (SCA) must not invoke pip while SNYK_TOKEN is set"
    assert '--file="$target" --package-manager=pip' in body
    assert "target=pyproject.toml" in body, "a lock-less project is scanned through the file that declares it"
    assert "--all-projects --skip-unresolved=true" in body, "a repository without a lock is still discovered"
    assert "--severity-threshold=high --sarif-file-output=snyk-opensource.sarif" in body
    for name in ("Snyk Code (SAST)", "Snyk Open Source (SCA)"):
        run = next(s for s in steps_of(snyk) if s.get("name") == name)["run"]
        assert "0|1) ;;" in run and '3) echo "::warning' in run and '*) echo "::error' in run, (
            f"{name}: findings pass, nothing-to-scan warns, anything else fails"
        )
    install = next(s for s in steps_of(snyk) if s.get("name") == "Install dependencies for Snyk Open Source")
    assert install["env"]["REQUIREMENTS"] == step["env"]["REQUIREMENTS"], "the freeze must come from the same file"
    assert install["env"]["INSTALL"] == step["env"]["INSTALL"]
    assert 'eval "$INSTALL"' in install["run"]


def test_the_package_release_publishes_only_when_told_and_never_beside_the_tree():
    """Every caller command runs in the read-only build job; the write runs only pinned actions and gh."""
    doc = load(WORKFLOWS / "python-package-release.yml")
    build = jobs(doc)["build"]
    assert build["permissions"] == {"contents": "read"}
    for job_name in ("github-release",):
        job = jobs(doc)[job_name]
        cond = str(job["if"])
        assert "inputs.publish" in cond and "github.event_name != 'pull_request'" in cond, f"{job_name} is not gated"
        assert not any(str(s.get("uses", "")).startswith("actions/checkout@") for s in steps_of(job)), (
            f"{job_name} checks the tree out beside a write"
        )
    assert triggers(doc)["workflow_call"]["inputs"]["publish"]["default"] is False
    assert "secrets" not in triggers(doc)["workflow_call"], "nothing here needs a secret"


def test_the_artifact_release_publishes_only_when_told_and_never_beside_the_tree():
    """Same rule as the package release: caller commands in the read-only build job, the write beside no checkout."""
    doc = load(WORKFLOWS / "artifact-release.yml")
    assert jobs(doc)["build"]["permissions"] == {"contents": "read"}
    publish = jobs(doc)["publish"]
    cond = str(publish["if"])
    assert "inputs.publish" in cond and "github.event_name != 'pull_request'" in cond
    assert not any(str(s.get("uses", "")).startswith("actions/checkout@") for s in steps_of(publish))
    names = [s.get("name") for s in steps_of(publish)]
    order = [
        "Checksums",
        "Record build provenance",
        "Sign every file (keyless)",
        "Create the release, or upload to the one that exists",
    ]
    assert [n for n in names if n in order] == order, "sums, then provenance, then signatures, then the upload"
    assert triggers(doc)["workflow_call"]["inputs"]["publish"]["default"] is False
    assert "secrets" not in triggers(doc)["workflow_call"], "nothing here needs a secret"


def test_the_fixture_artifact_never_publishes():
    doc = load(WORKFLOWS / "ci.yml")
    assert jobs(doc)["fixture-artifact"]["with"]["publish"] is False


def test_the_fixture_package_never_publishes():
    doc = load(WORKFLOWS / "ci.yml")
    assert jobs(doc)["fixture-package"]["with"]["publish"] is False


# The plan job decides once (push input, allowed event, v* tag ref); pushing and signing follow that decision.
PUBLISH_GATE = "needs.plan.outputs.publish == 'true'"


def release_steps(job_name: str) -> dict:
    doc = load(WORKFLOWS / "container-release.yml")
    return {s.get("name"): s for s in steps_of(jobs(doc)[job_name])}


def test_release_signs_attests_and_records_provenance_only_after_a_push():
    steps = release_steps("merge")
    gated = (
        "Sign the image (keyless)",
        "Generate the SBOM with syft",
        "Attach the SBOM as a cosign attestation",
        "Record build provenance",
    )
    for name in gated:
        assert name in steps, f"merge step {name!r} is missing"
        assert str(steps[name].get("if", "")).startswith(PUBLISH_GATE), (
            f"{name!r} must be gated on the plan's publish decision"
        )
    push = release_steps("build")["Build and push this platform's image"]
    assert push["with"]["provenance"] is False and push["with"]["sbom"] is False, (
        "BuildKit attestations would duplicate the explicit cosign/syft artefacts"
    )
    assert push["if"] == PUBLISH_GATE
    assert not set(gated) & set(release_steps("build")), "the build job must not sign or attest"


def test_a_publishing_build_never_reads_the_actions_cache():
    """The cache is writable from any pull request; a poisoned layer in a signed release is unrecoverable."""
    push = release_steps("build")["Build and push this platform's image"]["with"]
    assert "cache-from" not in push and "cache-to" not in push
    local = release_steps("build-local")["Build for this platform and load it"]["with"]
    assert "!inputs.push" in local["cache-from"], "the local build may use the cache only when not publishing"
    assert "!inputs.push" in local["cache-to"]
    assert all("cache" not in key for step in release_steps("merge").values() for key in step.get("with", {}))


def test_the_release_builds_each_platform_natively_and_merges_only_when_publishing():
    doc = load(WORKFLOWS / "container-release.yml")
    build, merge = jobs(doc)["build"], jobs(doc)["merge"]
    assert build["runs-on"] == "${{ matrix.runner }}"
    assert build["strategy"]["matrix"]["include"] == "${{ fromJSON(needs.plan.outputs.matrix) }}"
    qemu = [s for s in steps_of(build) if str(s.get("uses", "")).startswith("docker/setup-qemu-action@")]
    assert len(qemu) == 1, "QEMU belongs in the build job, once"
    assert qemu[0]["if"] == "matrix.platform != 'linux/amd64' && matrix.platform != 'linux/arm64'"
    assert not [s for s in steps_of(merge) if str(s.get("uses", "")).startswith("docker/setup-qemu-action@")]
    plan = "\n".join(s.get("run", "") for s in steps_of(jobs(doc)["plan"]))
    assert "linux/arm64) runner=ubuntu-24.04-arm" in plan
    needs = merge["needs"] if isinstance(merge["needs"], list) else [merge["needs"]]
    assert "build" in needs
    assert merge["if"] == f"{PUBLISH_GATE} && github.event_name != 'pull_request'", (
        "merge publishes only when told and never on a pull request"
    )
    load_step = release_steps("build-local")["Build for this platform and load it"]["with"]
    assert load_step["platforms"] == "${{ matrix.platform }}" and load_step["load"] is True
    assert triggers(doc)["workflow_call"]["outputs"]["digest"]["value"] == "${{ jobs.merge.outputs.digest }}"


# --- documentation ----------------------------------------------------------


@pytest.mark.parametrize("path", REUSABLE, ids=lambda p: p.name)
def test_readme_documents_every_input(path):
    """The README is the interface; an input it does not mention does not exist to a caller."""
    text = README.read_text()
    inputs = triggers(load(path))["workflow_call"].get("inputs") or {}
    for name in inputs:
        assert f"`{name}`" in text, f"README.md does not document input `{name}` of {path.name}"


def test_readme_names_every_workflow_and_the_composite():
    text = README.read_text()
    for path in REUSABLE:
        assert f".github/workflows/{path.name}@" in text, f"README.md does not show how to call {path.name}"
    assert ".github/actions/doppler-secrets" in text


def test_readme_explains_caller_permission_startup_failures():
    text = README.read_text()
    assert "### Startup failure, no checks" in text
    assert "> `is requesting id-token: write, but is only allowed id-token: none`" in text
    assert "`startup_failure`, not a failed check" in text
    assert "even when `codecov: false`" in text
    assert "static, so disabling that job cannot remove its grant." in text


@pytest.mark.parametrize(
    "workflow_name",
    ("python-ci.yml", "python-fuzz.yml", "tofu-ci.yml", "container-release.yml", "bash-ci.yml", "node-ci.yml"),
)
def test_readme_caller_grants_every_permission_used_by_workflow_jobs(workflow_name):
    text = README.read_text()
    examples = []
    for match in re.finditer(r"```yaml\s*\n(.*?)```", text, re.DOTALL):
        if f".github/workflows/{workflow_name}@" not in match.group(1):
            continue
        example = yaml.safe_load(match.group(1))
        if any(job.get("uses", "").endswith(f"/{workflow_name}@<sha>") for job in jobs(example).values()):
            examples.append(example)
    assert len(examples) == 1, f"README.md must have one YAML caller example for {workflow_name}"

    callers = [job for job in jobs(examples[0]).values() if job.get("uses", "").endswith(f"/{workflow_name}@<sha>")]
    assert len(callers) == 1, f"README.md caller example for {workflow_name} is missing or ambiguous"
    granted = callers[0].get("permissions") or {}

    rank = {"none": 0, "read": 1, "write": 2}
    required = {}
    for job in jobs(load(WORKFLOWS / workflow_name)).values():
        for scope, level in (job.get("permissions") or {}).items():
            if scope not in required or rank[level] > rank[required[scope]]:
                required[scope] = level

    for scope, level in required.items():
        assert rank.get(granted.get(scope, "none"), -1) >= rank[level], (
            f"README.md caller for {workflow_name} does not grant {scope}: {level}"
        )


# A job that holds a vendor token must not let a caller widen where it can connect, so these workflows have no
# allowed-endpoints input and a literal list on harden-runner instead.
LITERAL_ALLOW_LIST = {
    "lory-audit.yml": "holds a third-party bearer token; the caller cannot add hosts",
    "node-typecheck.yml": "runs the caller's npm packages, so the list is fixed: no input can add a host",
}


def host_port_entries(text: str, where: str) -> list[str]:
    assert "\n" not in text, f"{where}: contains a newline"
    entries = text.split(" ")
    assert entries == sorted(entries), f"{where}: not sorted"
    for entry in entries:
        assert re.fullmatch(r"[a-z0-9.-]+:\d+", entry), f"{where}: {entry!r} is not host:port"
    return entries


@pytest.mark.parametrize("path", REUSABLE, ids=lambda p: p.name)
def test_the_default_allow_list_is_one_line_of_sorted_host_ports(path):
    """harden-runner reads allowed-endpoints as space-separated host:port entries.

    A newline in the default would make the agent match nothing; a wildcard
    invalidates the list. Sorted so a diff shows one added host, not a reorder.
    """
    inputs = triggers(load(path))["workflow_call"]["inputs"]
    if path.name in LITERAL_ALLOW_LIST:
        assert not [n for n in inputs if "endpoint" in n], f"{path.name}: a caller input can add endpoints"
        for job_name, job in jobs(load(path)).items():
            harden = steps_of(job)[0]["with"]["allowed-endpoints"]
            assert "${{" not in harden, f"{path.name}:{job_name}: the allow-list must be a literal"
            host_port_entries(harden, f"{path.name}:{job_name}")
        return
    lists = [name for name in inputs if name.endswith("allowed-endpoints") and name != "extra-allowed-endpoints"]
    assert "allowed-endpoints" in lists
    for name in lists:
        host_port_entries(inputs[name]["default"], f"{path.name}: {name} default")
    assert inputs["extra-allowed-endpoints"]["default"] == ""


def test_the_literal_allow_list_exemption_is_narrow():
    names = {p.name for p in REUSABLE}
    assert set(LITERAL_ALLOW_LIST) <= names
    for name in LITERAL_ALLOW_LIST:
        inputs = triggers(load(WORKFLOWS / name))["workflow_call"]["inputs"]
        assert not [n for n in inputs if "endpoint" in n]
    # Every other workflow still declares both inputs: the exemption is by name, not by absence.
    for path in REUSABLE:
        if path.name not in LITERAL_ALLOW_LIST:
            inputs = triggers(load(path))["workflow_call"]["inputs"]
            assert "allowed-endpoints" in inputs and "extra-allowed-endpoints" in inputs, path.name


# --- dogfooding ------------------------------------------------------------


def local_uses(job: dict) -> str | None:
    uses = str(job.get("uses", ""))
    return uses.removeprefix("./.github/workflows/").split(" ")[0] if uses.startswith("./.github/workflows/") else None


def dogfood_callers():
    """(own workflow, job, reusable workflow it calls at this ref).

    A reusable workflow that itself forwards to another through a `./`
    reference (python-docker-release.yml to container-release.yml) exercises
    that one too, at the same commit, so it is listed with the same caller.
    """
    found = []
    for path in OWN:
        for job_name, job in jobs(load(path)).items():
            target = local_uses(job)
            if not target:
                continue
            found.append((path.name, job_name, target))
            for nested in jobs(load(WORKFLOWS / target)).values():
                if local_uses(nested):
                    found.append((path.name, job_name, local_uses(nested)))
    return found


def test_the_old_release_name_forwards_everything_to_container_release():
    """The legacy wrapper keeps its audit default and forwards every input unchanged."""
    thin = triggers(load(WORKFLOWS / "python-docker-release.yml"))["workflow_call"]
    real = triggers(load(WORKFLOWS / "container-release.yml"))["workflow_call"]
    policy = real["inputs"]["egress-policy"]
    assert policy["default"] == "block"
    assert thin["inputs"] == {**real["inputs"], "egress-policy": {**policy, "default": "audit"}}
    assert thin["secrets"] == real["secrets"]
    assert set(thin["outputs"]) == set(real["outputs"])
    job = jobs(load(WORKFLOWS / "python-docker-release.yml"))["release"]
    assert local_uses(job) == "container-release.yml"
    assert set(job["with"]) == set(real["inputs"]), "every input is forwarded"
    for name, value in job["with"].items():
        assert value == f"${{{{ inputs.{name} }}}}", f"{name} is not forwarded as-is"
    assert job["secrets"] == {"DOPPLER_TOKEN": "${{ secrets.DOPPLER_TOKEN }}"}
    # The caller's grant must cover every job the called workflow runs: the union of theirs.
    granted: dict[str, str] = {}
    for called in jobs(load(WORKFLOWS / "container-release.yml")).values():
        for scope, level in (called.get("permissions") or {}).items():
            if level == "write" or scope not in granted:
                granted[scope] = level
    assert job["permissions"] == granted


# Workflows that cannot run against this repository's own pull requests, each with the reason. The reason must be
# true of the workflow (see may_skip_dogfooding), and a test keeps this mapping in step with the workflow list.
NOT_DOGFOODED = {
    "lory-audit.yml": "needs a required vendor secret this repository does not hold and calls a third-party service; "
    "tests/test_lory_audit.py runs its scripts as shipped against stub responses",
}


def may_skip_dogfooding(path: Path) -> bool:
    """Only a workflow with a required caller secret can be exempt: nothing else is excused by 'needs a secret'."""
    secrets = (triggers(load(path))["workflow_call"].get("secrets") or {}).values()
    return any(spec.get("required") is True for spec in secrets)


def test_every_reusable_workflow_is_run_from_this_repository_at_the_pull_requests_ref():
    """A workflow tested only structurally ships to nine repositories before anything runs it."""
    called = {reusable for _, _, reusable in dogfood_callers()}
    expected = {p.name for p in REUSABLE} - set(NOT_DOGFOODED)
    assert called == expected, f"not dogfooded: {sorted(expected - called)}"
    assert not called & set(NOT_DOGFOODED), "a workflow in NOT_DOGFOODED is now dogfooded; take it off the list"


def test_the_not_dogfooded_mapping_is_in_step_with_the_workflow_list():
    names = {p.name for p in REUSABLE}
    assert set(NOT_DOGFOODED) <= names, (
        f"NOT_DOGFOODED names workflows that are not reusable: {sorted(set(NOT_DOGFOODED) - names)}"
    )
    for name, reason in NOT_DOGFOODED.items():
        assert len(reason) > 40, f"{name}: say why it cannot be dogfooded"
        assert may_skip_dogfooding(WORKFLOWS / name), f"{name}: no required secret, so it has no excuse to skip ci.yml"


def test_the_dogfood_exemption_does_not_apply_to_a_workflow_without_a_required_secret():
    assert not may_skip_dogfooding(WORKFLOWS / "threat-model.yml")
    assert not may_skip_dogfooding(WORKFLOWS / "python-ci.yml")  # its DOPPLER_TOKEN is optional
    assert may_skip_dogfooding(WORKFLOWS / "lory-audit.yml")


def test_the_fixture_release_never_publishes():
    doc = load(WORKFLOWS / "ci.yml")
    job = jobs(doc)["fixture-release"]
    assert job["with"]["push"] is False


def test_the_fixture_ci_installs_under_require_hashes():
    doc = load(WORKFLOWS / "ci.yml")
    install = jobs(doc)["fixture-ci"]["with"]["install-command"]
    assert "pip install --require-hashes -r fixture/requirements.txt" in install


def test_this_repositorys_gate_needs_every_other_job():
    doc = load(WORKFLOWS / "ci.yml")
    others = sorted(name for name in jobs(doc) if name != "ci-green")
    assert sorted(jobs(doc)["ci-green"]["needs"]) == others


def test_python_ci_installs_a_pinned_ruff_by_default():
    """ruff 0.17.0 (2026-10-09) changed its default target version and turned every caller's lint
    red at once because the default was an unpinned `pip install ruff`."""
    wf = yaml.safe_load((WORKFLOWS / "python-ci.yml").read_text())
    default = wf[True]["workflow_call"]["inputs"]["lint-install-command"]["default"]
    assert re.search(r"ruff==\d+\.\d+\.\d+", default), default


# `distro` pulls Docker Hub images through `mirror.gcr.io` first, with Docker Hub registry/auth/CDN as fallback
# for un-mirrored non-official images (#428, #474). The shared S3 virtual host
# (`docker-images-prod.s3.dualstack.us-east-1.amazonaws.com`) is intentionally excluded because a virtual-hosted
# S3 endpoint allows any bucket to be addressed via the HTTP `Host` header.
DOCKER_PULL_HOSTS = {
    "mirror.gcr.io:443",
    "auth.docker.io:443",
    "registry-1.docker.io:443",
    "production.cloudfront.docker.com:443",
}


@pytest.mark.parametrize("name", ["python-ci.yml", "bash-ci.yml"])
def test_the_distro_default_allows_every_host_a_docker_pull_reaches(name):
    endpoints = triggers(load(WORKFLOWS / name))["workflow_call"]["inputs"]["distro-allowed-endpoints"][
        "default"
    ].split()
    assert DOCKER_PULL_HOSTS <= set(endpoints), f"{name}: the distro image pull is blocked under block"
    assert "docker-images-prod.s3.dualstack.us-east-1.amazonaws.com:443" not in set(endpoints), (
        f"{name}: shared S3 virtual host must not be in default distro-allowed-endpoints"
    )
    assert not any("*" in e for e in endpoints), f"{name}: allow-list has a wildcard"


# The suite is the longest serial job (issue #306): ci.yml runs it with pytest-xdist, which the lock must carry.
def _suite_command(doc: dict) -> str:
    steps = steps_of(jobs(doc)["test"])
    return next(s["run"] for s in steps if s.get("name") == "Run the tests")


def _lock_names(text: str) -> set[str]:
    return {m.group(1).lower() for m in re.finditer(r"^([A-Za-z0-9_.-]+)(?:\[[^\]]*\])?==", text, re.M)}


def test_ci_runs_the_suite_in_parallel_with_a_locked_xdist():
    assert re.search(r"\bpytest\b.* -n auto\b", _suite_command(load(WORKFLOWS / "ci.yml")))
    assert "pytest-xdist" in _lock_names((REPO / "requirements-dev.txt").read_text())
    assert "pytest-xdist" in _lock_names((REPO / "requirements-dev.in").read_text())


def test_the_parallel_suite_guard_bites():
    assert not re.search(r"\bpytest\b.* -n auto\b", "pytest -q")
    assert "pytest-xdist" not in _lock_names("pytest==9.1.1 \\\n    --hash=sha256:aa\n")


# Issue 472: setup-buildx pulled moby/buildkit from Docker Hub, which sometimes redirects the blob to the shared S3 host
# docker-images-prod.s3.dualstack.us-east-1.amazonaws.com, not in the block allow-list (Reach-Around Release run
# 46277068843). A virtual-hosted S3 host is not safe to allow (the HTTP Host header picks the bucket, so it is an
# exfiltration path), so the image comes from mirror.gcr.io (allowed) by digest instead.
BUILDKIT_DIGEST = "sha256:baf6138eb8c37644800c7c913fba051e840ebb9ba13eaf92d92ef9a1712d0b4c"
# The ONE approved reference; every setup-buildx step must carry exactly this. Dependabot moves the digest in
# .github/buildkit/Dockerfile (same digest on Docker Hub); a person then edits this constant and the workflows.
BUILDKIT_IMAGE = f"image=mirror.gcr.io/moby/buildkit@{BUILDKIT_DIGEST}"


def _is_setup_buildx_uses(uses: str) -> bool:
    lower = uses.lower()
    return lower == "docker/setup-buildx-action" or lower.startswith(
        ("docker/setup-buildx-action@", "docker/setup-buildx-action/")
    )


def _buildx_steps(root=REPO):
    """Every docker/setup-buildx-action step in .github/workflows (.yml and .yaml) and in composite actions."""
    root_path = Path(root)
    files = collect_repo_workflows_and_actions(root_path)

    found: dict[str, list[dict]] = {}
    for path in files:
        doc = load(path)
        if not isinstance(doc, dict):
            continue
        jobs_map = doc.get("jobs")
        blocks = list(jobs_map.values()) if isinstance(jobs_map, dict) else []
        runs = doc.get("runs")
        if isinstance(runs, dict):
            blocks.append(runs)
        for block in blocks:
            if not isinstance(block, dict):
                continue
            steps = block.get("steps")
            if not isinstance(steps, list):
                continue
            for step in steps:
                if not isinstance(step, dict):
                    continue
                if _is_setup_buildx_uses(str(step.get("uses", "")).strip()):
                    found.setdefault(path.relative_to(root_path).as_posix(), []).append(step)
    return found


def _buildx_problems(found):
    problems = []
    for name, steps in found.items():
        for step in steps:
            uses = str(step.get("uses", "")).strip()
            _, _, ref = uses.partition("@")
            with_map = step.get("with") if isinstance(step.get("with"), dict) else {}
            driver_opts = with_map.get("driver-opts")
            if not SHA.fullmatch(ref) or not isinstance(driver_opts, str) or driver_opts.strip() != BUILDKIT_IMAGE:
                problems.append(f"{name}: uses={uses!r}, driver-opts={driver_opts!r}")
    return problems


# Issue 482: the fixture images' base pulls hit the same Docker Hub to S3 redirect as issue 472 (main run 46549238135,
# python:3.14-slim). Every FROM in the two fixture Dockerfiles must name mirror.gcr.io and a digest.
FIXTURE_DOCKERFILES = ("fixture/Dockerfile", "fixture/gyst-fixture/Dockerfile")
MIRRORED_FROM = re.compile(r"mirror\.gcr\.io/library/[a-z0-9._-]+:[A-Za-z0-9._-]+@sha256:[0-9a-f]{64}")


def _from_images(text):
    """(stripped line, image) for each FROM in a Dockerfile: case-insensitive, indented, flags and `AS name` allowed.

    `FROM scratch` and a FROM naming an earlier stage are not pulls, so they are skipped."""
    found, stages = [], set()
    for raw in text.splitlines():
        words = raw.split()
        if not words or words[0].upper() != "FROM":
            continue
        args = [w for w in words[1:] if not w.startswith("--")]
        if not args:
            continue
        image = args[0]
        if len(args) >= 3 and args[1].upper() == "AS":
            stages.add(args[2].lower())
        if image.lower() != "scratch" and image.lower() not in stages - {args[2].lower() if len(args) >= 3 else ""}:
            found.append((raw.strip(), image))
    return found


def _unmirrored_froms(texts):
    """(name, FROM line) for every FROM in texts (name -> Dockerfile text) not on mirror.gcr.io by digest."""
    return [
        (name, line)
        for name, text in texts.items()
        for line, image in _from_images(text)
        if not MIRRORED_FROM.fullmatch(image)
    ]


def test_fixture_base_images_come_from_the_mirror_by_digest():
    texts = {name: (REPO / name).read_text() for name in FIXTURE_DOCKERFILES}
    assert all(_from_images(t) for t in texts.values()), "no FROM collected"
    assert _unmirrored_froms(texts) == []


def test_the_fixture_mirror_guard_bites_on_an_unmirrored_docker_hub_reference():
    digest = "sha256:" + "a" * 64
    assert _unmirrored_froms({"x": f"FROM python:3.14-slim@{digest}\n"}) == [("x", f"FROM python:3.14-slim@{digest}")]
    assert _unmirrored_froms({"x": f"FROM mirror.gcr.io/library/python:3.14-slim@{digest}\n"}) == []
    assert _unmirrored_froms({"x": "FROM mirror.gcr.io/library/python:3.14-slim\n"}) != []


@pytest.mark.parametrize(
    "line",
    [
        "from python:3.14-slim@{d}",
        "  FROM python:3.14-slim@{d}",
        "\tFrom python:3.14-slim@{d} AS build",
        "FROM --platform=linux/amd64 python:3.14-slim@{d}",
        "from --platform=$BUILDPLATFORM python:3.14-slim@{d} as build",
    ],
)
def test_the_fixture_mirror_guard_sees_lowercase_indented_and_flagged_from_lines(line):
    d = "sha256:" + "a" * 64
    unmirrored = line.format(d=d)
    assert _unmirrored_froms({"x": unmirrored + "\n"}) == [("x", unmirrored.strip())]
    mirrored = unmirrored.replace("python:", "mirror.gcr.io/library/python:")
    assert _unmirrored_froms({"x": mirrored + "\n"}) == []


def test_the_fixture_mirror_guard_skips_scratch_and_earlier_stage_references():
    d = "sha256:" + "a" * 64
    text = f"FROM mirror.gcr.io/library/python:3.14-slim@{d} AS build\nfrom scratch\nFROM build AS final\n"
    assert _unmirrored_froms({"x": text}) == []
    assert len(_from_images(text)) == 1
    # a later stage name does not hide a Docker Hub pull of the same name before it is defined
    assert _unmirrored_froms({"x": f"FROM build\nFROM python:3@{d} AS build\n"}) != []


def test_the_workflows_that_use_setup_buildx_are_the_expected_set():
    assert sorted(_buildx_steps()) == [
        ".github/workflows/container-release.yml",
        ".github/workflows/python-ci.yml",
    ]


def test_every_setup_buildx_step_carries_the_one_approved_buildkit_image():
    found = _buildx_steps()
    assert found, "no setup-buildx step collected"
    assert _buildx_problems(found) == []
    workflow_names = [name for name in found if name.startswith(".github/workflows/")]
    assert workflow_names, "no setup-buildx workflow collected"
    for name in workflow_names:
        wf = name.removeprefix(".github/workflows/")
        allowed = triggers(load(WORKFLOWS / wf))["workflow_call"]["inputs"]["allowed-endpoints"]["default"].split()
        assert any(e == "mirror.gcr.io:443" for e in allowed), f"{wf}: mirror.gcr.io is not in the default allow-list"


def test_a_different_digest_in_one_step_is_rejected():
    found = _buildx_steps()
    first = next(iter(found.values()))[0]
    original = first["with"]["driver-opts"]
    try:
        first["with"]["driver-opts"] = "image=mirror.gcr.io/moby/buildkit@sha256:" + "b" * 64
        assert len(_buildx_problems(found)) == 1
        first["with"]["driver-opts"] = "image=mirror.gcr.io/moby/buildkit:buildx-stable-1"
        assert len(_buildx_problems(found)) == 1
    finally:
        first["with"]["driver-opts"] = original
    assert _buildx_problems(found) == []


def test_the_collector_sees_a_yaml_workflow_and_a_composite_action(tmp_path):
    wf = tmp_path / ".github" / "workflows"
    act = tmp_path / ".github" / "actions" / "x"
    wf.mkdir(parents=True)
    act.mkdir(parents=True)
    (wf / "new.yaml").write_text(
        "on: push\njobs:\n  b:\n    runs-on: x\n    steps:\n      - uses: docker/setup-buildx-action@" + "a" * 40 + "\n"
    )
    (act / "action.yaml").write_text(
        "runs:\n  using: composite\n  steps:\n    - uses: docker/setup-buildx-action@" + "a" * 40 + "\n"
    )
    found = _buildx_steps(tmp_path)
    assert sorted(found) == [".github/actions/x/action.yaml", ".github/workflows/new.yaml"]
    assert len(_buildx_problems(found)) == 2


def test_the_collector_catches_composite_actions_outside_dotgithub(tmp_path):
    sha = "a" * 40
    missing_opt = tmp_path / "ci" / "buildx"
    wrong_opt = tmp_path / "tools" / "nested"
    tag_ref = tmp_path / "scripts" / "tag-ref"
    for d in (missing_opt, wrong_opt, tag_ref):
        d.mkdir(parents=True)
    (missing_opt / "action.yml").write_text(
        f"runs:\n  using: composite\n  steps:\n    - uses: docker/setup-buildx-action@{sha}\n"
    )
    (wrong_opt / "action.yaml").write_text(
        f"runs:\n  using: composite\n  steps:\n    - uses: docker/setup-buildx-action@{sha}\n"
        "      with:\n        driver-opts: image=mirror.gcr.io/moby/buildkit:buildx-stable-1\n"
    )
    (tag_ref / "action.yml").write_text(
        "runs:\n  using: composite\n  steps:\n    - uses: docker/setup-buildx-action@v3\n"
        f"      with:\n        driver-opts: {BUILDKIT_IMAGE}\n"
    )
    found = _buildx_steps(tmp_path)
    assert sorted(found) == [
        "ci/buildx/action.yml",
        "scripts/tag-ref/action.yml",
        "tools/nested/action.yaml",
    ]
    assert len(_buildx_problems(found)) == 3


def test_a_valid_pinned_composite_action_outside_dotgithub_passes(tmp_path):
    sha = "a" * 40
    act = tmp_path / "ci" / "buildx"
    act.mkdir(parents=True)
    valid_body = (
        f"runs:\n  using: composite\n  steps:\n    - uses: docker/setup-buildx-action@{sha}\n"
        f"      with:\n        driver-opts: {BUILDKIT_IMAGE}\n"
    )
    (act / "action.yml").write_text(valid_body)
    (tmp_path / "action.yaml").write_text(valid_body)
    found = _buildx_steps(tmp_path)
    assert sorted(found) == ["action.yaml", "ci/buildx/action.yml"]
    assert _buildx_problems(found) == []


def test_the_collector_skips_ignored_dirs_and_symlink_escapes_or_loops(tmp_path):
    sha = "a" * 40
    bad_body = f"runs:\n  using: composite\n  steps:\n    - uses: docker/setup-buildx-action@{sha}\n"
    repo = tmp_path / "repo"
    outside = tmp_path / "outside"
    repo.mkdir()
    outside.mkdir()
    (outside / "action.yml").write_text(bad_body)

    for skipped in (".git/hooks", "__pycache__", ".venv/pkg", "node_modules/pkg"):
        d = repo / skipped
        d.mkdir(parents=True)
        (d / "action.yml").write_text(bad_body)

    ci = repo / "ci"
    ci.mkdir()
    (ci / "escape_dir").symlink_to(outside, target_is_directory=True)
    escape_file_dir = ci / "escape_file"
    escape_file_dir.mkdir()
    (escape_file_dir / "action.yml").symlink_to(outside / "action.yml")
    (ci / "dir_loop").symlink_to(repo, target_is_directory=True)
    file_loop_dir = ci / "file_loop"
    file_loop_dir.mkdir()
    (file_loop_dir / "action.yml").symlink_to(file_loop_dir / "action.yml")
    broken_dir = ci / "broken"
    broken_dir.mkdir()
    (broken_dir / "action.yml").symlink_to(ci / "does-not-exist" / "action.yml")

    real_dir = ci / "real"
    real_dir.mkdir()
    (real_dir / "action.yml").write_text(bad_body)

    found = _buildx_steps(repo)
    assert sorted(found) == ["ci/real/action.yml"]
    assert len(_buildx_problems(found)) == 1


def test_the_dependabot_pin_file_carries_the_approved_digest():
    """Dependabot cannot edit driver-opts, so it moves the same digest in a Dockerfile it understands."""
    text = (REPO / ".github" / "buildkit" / "Dockerfile").read_text()
    assert re.search(rf"^FROM moby/buildkit:buildx-stable-1@{BUILDKIT_DIGEST}$", text, re.M), text
    assert re.search(r"^USER (?!root\b|0\b)\S+$", text, re.M), "Trivy DS-0002 needs a non-root USER"
    cfg = yaml.safe_load((REPO / ".github" / "dependabot.yml").read_text())
    entry = [u for u in cfg["updates"] if u["package-ecosystem"] == "docker" and u["directory"] == "/.github/buildkit"]
    assert len(entry) == 1
    assert entry[0]["cooldown"]["default-days"] >= 7
    assert entry[0]["schedule"]["interval"] == "weekly"


# All shared S3 virtual-host entries were removed (#474) once Docker Hub pulls routed through mirror.gcr.io (#428).
# No default allow-list in any workflow may carry an amazonaws virtual host.
AWS_EXCEPTIONS: set[tuple[str, str]] = set()


def test_no_other_default_allow_list_names_an_amazonaws_host():
    seen, with_aws = 0, set()
    for path in WORKFLOW_FILES:
        trig = triggers(load(path))
        call = trig.get("workflow_call") if isinstance(trig, dict) else None
        inputs = (call or {}).get("inputs") or {}
        for key, spec in inputs.items():
            if "endpoints" in key and isinstance(spec, dict) and isinstance(spec.get("default"), str):
                seen += 1
                if "amazonaws" in spec["default"]:
                    with_aws.add((path.name, key))
    assert seen, "no endpoint default collected"
    assert with_aws == AWS_EXCEPTIONS, f"unexpected amazonaws entries: {with_aws ^ AWS_EXCEPTIONS}"
