#!/usr/bin/env python3
"""Check every repository of the configured owners against BASELINE.md.

By default, with no explicit repository arguments, the script enumerates every
non-fork, non-archived, non-empty repository across the configured owners at
run time (users and organizations) and prints the diff against
`baseline/repos.txt`. Use `--static-list` to audit only the static file.

Each check is a question with a yes/no answer read from GitHub's API. A
question the token could not ask - a 403 from a proxy, a 404 on an endpoint
this account does not have - is reported as UNKNOWN, never as a pass: "we
could not check" and "it is fine" are different answers, and the exit code
tells them apart.

    python scripts/audit_baseline.py                 # live-enumerate owners from baseline/repos.txt
    python scripts/audit_baseline.py --owner ChiefGyk3D --owner Renegade-Penguin
    python scripts/audit_baseline.py --static-list   # audit only baseline/repos.txt (no live enumeration)
    python scripts/audit_baseline.py owner/repo ...  # just these
    python scripts/audit_baseline.py --allow-unknown # exit 0 on unknowns
    python scripts/audit_baseline.py --expiring 14   # register entries due within 14 days; no token needed
    python scripts/audit_baseline.py --owner-token ChiefGyk3D=TOKEN_A --owner-token Org=TOKEN_B

With `--owner-token OWNER=ENVVAR`, each owner's enumeration and repositories
are read with the token held in ENVVAR for that owner (the weekly audit mints
one GitHub App installation token per owner); an owner with no token, or an
empty one, is UNKNOWN, never read with somebody else's. Without it, one token
is used for every owner. When an owner is an organization, the organization
itself is audited once as well (`org-*` checks, see BASELINE.md
"Organizations").

Exit 0: every check passed. Exit 1: at least one FAIL. Exit 2: no FAIL but at
least one UNKNOWN (unless --allow-unknown). The token comes from GITHUB_TOKEN
or GH_TOKEN, else `gh auth token`; it needs admin read on each repository to
see settings, which the owner's own token has.
"""

from __future__ import annotations

import argparse
import base64
import binascii
import contextlib
import datetime as dt
import email.utils
import http.client
import io
import json
import math
import os
import re
import signal
import stat
import subprocess
import sys
import time
import tomllib
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from functools import cache
from pathlib import Path
from typing import Any, Protocol

API = "https://api.github.com"
GATE = "CI green"  # the last job of every shared `*-ci.yml`; a caller's job `ci:` reports it as `ci / CI green`
REQUIRED_CHECK = f"ci / {GATE}"  # what a caller with no derivable gate is held to
SHARED_REPO = "ChiefGyk3D/git-your-ship-together"
SHARED_REPO_CHECK = GATE  # this repository runs the gate directly, so the check has no `ci /` prefix
REUSABLE_PREFIX = "ChiefGyk3D/git-your-ship-together/"
SAFO_ACTION_REPO = "chiefgyk3d/scrum-around-and-find-out"
CHECKOUT_ACTION_REPO = "actions/checkout"
MAX_CALLEE_DEPTH = 4
MAX_CALLEE_VISITS = 64
# Steps allowed before the SAFO Action in a caller job: only SHA-pinned runner egress hardening.
SAFO_PREAMBLE_ALLOWLIST = frozenset({"step-security/harden-runner"})
# A caller job that uses one of the shared CI workflows, or the gate on its own
# (`ci-gate.yml`, which is how a security-only caller gets a `CI green`). The
# release and security workflows have no gate, so a job calling them is not a check.
SHARED_CI_CALL = re.compile(
    r"^\s+uses:\s*" + re.escape(REUSABLE_PREFIX) + r"\.github/workflows/(?:[A-Za-z0-9_-]+-ci|ci-gate)\.ya?ml@"
)
JOB_KEY = re.compile(r"^  ([A-Za-z0-9_-]+):\s*$")
SHA = re.compile(r"^[0-9a-f]{40}$")
USES = re.compile(r"^\s*(?:-\s*)?uses:\s*(?P<action>[^@\s]+)@(?P<ref>[^\s,}\]]+)(?P<rest>.*)$")
VERSION_COMMENT = re.compile(r"^\s*#\s*v\d+\.\d+(\.\d+)?\s*$")
FLOW_VERSION_COMMENT = re.compile(r"^(?:[\s}\],]*\s)#\s*v\d+\.\d+(\.\d+)?\s*$")
IGNORE_VULN = re.compile(r"--ignore-vuln[\s=]+([A-Za-z0-9-]+)")
# Same-line whitespace only: `\s*` would cross the newline of a bare input
# declaration and capture the `type:` line beneath it.
ALLOW_GHSAS = re.compile(r"^[ \t]*dependency-review-allow-ghsas:[ \t]*(\S.*?)[ \t]*$", re.M)
# verify-published.yml's rescan: the same shape, read by the same rule.
RESCAN_IGNORE = re.compile(r"^[ \t]*rescan-ignore-advisories:[ \t]*(\S.*?)[ \t]*$", re.M)
REPO_ROOT = Path(__file__).resolve().parent.parent
REGISTER = REPO_ROOT / "baseline" / "risk-register.yaml"
SEVERITY_POLICY = REPO_ROOT / "baseline" / "severity-policy.yaml"
PRE_COMMIT_HOOK = REPO_ROOT / ".githooks" / "pre-commit"
SHARED_PROJECT_SYNC = REPO_ROOT / ".github" / "workflows" / "project-sync.yml"

PASS, FAIL, UNKNOWN = "PASS", "FAIL", "UNKNOWN"


class Fetcher(Protocol):
    """Read an API path, optionally sending a GraphQL query as JSON."""

    def __call__(self, path: str, payload: dict | None = None) -> tuple[int, dict | list]: ...


@dataclass(frozen=True)
class Result:
    repo: str
    check: str
    status: str
    detail: str


class _NoRedirects(urllib.request.HTTPRedirectHandler):
    """Refuse every redirect: the request carries the token, and no API answer here needs one followed."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


_OPENER = urllib.request.build_opener(_NoRedirects)


FETCH_ATTEMPTS = 3
RETRY_WAITS = (1.0, 2.0)  # between attempts; a Retry-After header may lengthen one, never past the cap
RETRY_AFTER_CAP = 10.0
RETRYABLE_STATUS = {429, 500, 502, 503, 504}
_sleep = time.sleep


_now = lambda: dt.datetime.now(dt.UTC)  # noqa: E731 - replaced by tests
MAX_ERROR_BODY = 64 * 1024
MALFORMED_ERROR = "malformed HTTP error"
MAX_BODY = 4 * 1024 * 1024


class _BodyTooLarge(ValueError):
    pass


# Wall-clock limits. The socket timeout bounds one wait, not the request: a peer that sends a byte every
# 29 seconds would otherwise hold the whole sequential audit open. All three are checked against `_clock`.
REQUEST_DEADLINE = 60.0  # one request, body read included
REPO_DEADLINE = 180.0  # every check of one repository, retries and their waits included
AUDIT_DEADLINE = 45 * 60.0  # the whole run; later repositories report UNKNOWN
_clock = time.monotonic
_limits: dict[str, float | None] = {"repo": None, "audit": None}  # absolute `_clock` times


class _DeadlineExceeded(TimeoutError):
    pass


def _alarm_unavailable() -> bool:
    """True when SIGALRM exists but this is not the main thread: a signal timer cannot be used here."""
    import threading

    return hasattr(signal, "setitimer") and threading.current_thread() is not threading.main_thread()


@contextlib.contextmanager
def _alarm(seconds: float):
    """Interrupt whatever is running in this block after `seconds` of real time, as `_DeadlineExceeded`.

    The socket timeout bounds one wait and the chunk check bounds one chunk; neither stops a read that keeps
    receiving a byte now and then, or a slow DNS lookup or connect. A POSIX interval timer does, the same way
    scripts/check_pr_title.py stops a catastrophic regular expression.

    It borrows a process-wide timer, so it is a good neighbor: the previous handler and the previous timer (its
    remaining time less what this block used, and its interval) are put back on exit, and while an earlier
    deadline is still ahead of this one it is the one that fires (through its own handler if it had one), so a
    nested block or a host's own SIGALRM deadline is never lost. Without SIGALRM the block runs under the chunk
    checks alone. Off the main thread it raises RuntimeError: `github_fetcher` checks `_alarm_unavailable` first
    and answers UNKNOWN, so no request runs there unbounded.
    """
    if not hasattr(signal, "setitimer"):
        yield
        return
    if _alarm_unavailable():
        raise RuntimeError("request deadline unavailable off the main thread")
    started = time.monotonic()
    mine = started + max(0.001, seconds)
    holder: dict[str, Any] = {}

    def expired(signum: int, frame: object) -> None:
        previous = holder["handler"]
        if time.monotonic() < mine - 0.001 and callable(previous):
            previous(signum, frame)  # the earlier deadline's own handler; then our own timer carries on
            signal.setitimer(signal.ITIMER_REAL, max(0.001, mine - time.monotonic()))
            return
        raise _DeadlineExceeded

    blocked = {signal.SIGALRM}
    old_mask = signal.pthread_sigmask(signal.SIG_BLOCK, blocked)
    try:
        holder["handler"] = signal.signal(signal.SIGALRM, expired)
        before, interval = signal.getitimer(signal.ITIMER_REAL)
        signal.setitimer(signal.ITIMER_REAL, min(max(0.001, seconds), before) if before > 0 else max(0.001, seconds))
    finally:
        signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
    try:
        yield
    finally:
        signal.pthread_sigmask(signal.SIG_BLOCK, blocked)
        try:
            signal.setitimer(signal.ITIMER_REAL, 0)
            signal.signal(signal.SIGALRM, lambda *_: None)  # a signal that arrived while masked lands here, not there
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, old_mask)
        signal.getsignal(signal.SIGALRM)  # a call boundary: the pending handler runs now
        signal.signal(signal.SIGALRM, holder["handler"])
        if before > 0:
            left = before - (time.monotonic() - started)
            signal.setitimer(signal.ITIMER_REAL, max(0.001, left), interval)


def _limit(request_seconds: float | None = None) -> float:
    """The earliest of the request, repository and audit deadlines, as an absolute `_clock` time."""
    seconds = REQUEST_DEADLINE if request_seconds is None else request_seconds
    return min([_clock() + seconds, *(v for v in _limits.values() if v is not None)])


def _read_capped(stream: Any, cap: int, limit: float | None = None) -> bytes:
    """At most `cap` bytes of a response body, read in chunks against a wall-clock limit.

    One byte more than the cap is an error, not a truncation, and so is a body that is still arriving at the limit.
    """
    chunks: list[bytes] = []
    total = 0
    while True:
        if limit is not None and _clock() > limit:
            raise _DeadlineExceeded
        chunk = stream.read(min(8192, cap + 1 - total))
        if not chunk:
            return b"".join(chunks)
        chunks.append(chunk)
        total += len(chunk)
        if total > cap:
            raise _BodyTooLarge


def _error_body(err: urllib.error.HTTPError, token: str, limit: float | None = None) -> dict | list:
    """An HTTP error's body, or a fixed message naming only the class of whatever went wrong reading it."""
    try:
        raw = _read_capped(err, MAX_ERROR_BODY, limit)
        try:
            body = json.loads(raw) if raw else {}
        except json.JSONDecodeError:
            body = {"message": raw.decode("utf-8")[:200]}
    except (OSError, http.client.HTTPException, UnicodeError, ValueError) as bad:
        return {"message": f"HTTP error body unreadable: {type(bad).__name__}"}
    if isinstance(body, dict) and "message" in body:
        if type(body["message"]) is not str:
            body["message"] = MALFORMED_ERROR
        elif token:
            body["message"] = body["message"].replace(token, "***")  # a server that echoes the token
    return body


def _retry_after(value: object) -> float | None:
    """Seconds a Retry-After header asks for: ASCII delta-seconds or an HTTP date; None when it is neither."""
    if not isinstance(value, str):
        return None
    value = value.strip()
    if re.fullmatch(r"[0-9]{1,6}", value):
        return float(int(value))
    try:
        when = email.utils.parsedate_to_datetime(value)
        if when.tzinfo is None:
            when = when.replace(tzinfo=dt.UTC)
        return max(0.0, (when - _now()).total_seconds())
    except Exception:  # any malformed date: the normal backoff applies
        return None


def _retry_wait(attempt: int, headers: Any) -> float:
    wait = RETRY_WAITS[min(attempt, len(RETRY_WAITS) - 1)]
    try:
        asked = _retry_after(headers.get("Retry-After")) if headers is not None else None
    except Exception:
        asked = None
    if asked is not None:
        wait = max(wait, asked)
    return min(wait, RETRY_AFTER_CAP)


def _wait(seconds: float) -> bool:
    """Sleep before a retry, unless that would run past the repository or audit deadline (then False)."""
    ends = [v for v in _limits.values() if v is not None]
    if ends and _clock() + seconds >= min(ends):
        return False
    _sleep(seconds)
    return True


def _is_timeout(err: BaseException) -> bool:
    return isinstance(err, TimeoutError) or (
        isinstance(err, urllib.error.URLError) and isinstance(err.reason, TimeoutError)
    )


class _GitHubFetcher:
    """Callable Fetcher that also exposes response headers for cursor pagination."""

    def __init__(self, call_with_headers: Callable[[str, dict | None], tuple[int, dict | list, dict[str, str]]]):
        self.with_headers = call_with_headers

    def __call__(self, path: str, payload: dict | None = None) -> tuple[int, dict | list]:
        code, body, _ = self.with_headers(path, payload)
        return code, body


def github_fetcher(token: str) -> Fetcher:
    def once(path: str, limit: float, payload: dict | None) -> tuple[int, dict | list, object]:
        req = urllib.request.Request(
            API + path,
            data=json.dumps(payload).encode() if payload is not None else None,
            headers={
                "Authorization": f"Bearer {token}",
                "Accept": "application/vnd.github+json",
                "X-GitHub-Api-Version": "2022-11-28",
            },
        )
        if payload is not None:
            req.add_header("Content-Type", "application/json")
        with _alarm(limit - _clock()):
            with _OPENER.open(req, timeout=max(1.0, min(30.0, limit - _clock()))) as resp:
                raw = _read_capped(resp, MAX_BODY, limit)
                return resp.status, (json.loads(raw) if raw else {}), resp.headers

    def fetch_with_headers(path: str, payload: dict | None = None) -> tuple[int, dict | list, dict[str, str]]:
        for attempt in range(FETCH_ATTEMPTS):
            last = attempt == FETCH_ATTEMPTS - 1
            if _alarm_unavailable():
                return 599, {"message": "request deadline unavailable off the main thread"}, {}
            limit = _limit()
            if _clock() >= min(v for v in (_limits["repo"], _limits["audit"], limit) if v is not None):
                return 599, {"message": "transport error: deadline exceeded"}, {}
            try:
                code, body, raw_headers = once(path, limit, payload)
                headers = (
                    {str(k).lower(): str(v) for k, v in raw_headers.items()} if hasattr(raw_headers, "items") else {}
                )
                return code, body, headers
            except urllib.error.HTTPError as err:
                if 300 <= err.code < 400:  # a refused redirect: say so, never echo what the other side sent
                    return err.code, {"message": "redirect refused"}, {}
                if err.code in RETRYABLE_STATUS and not last:
                    if not _wait(_retry_wait(attempt, err.headers)):
                        return 599, {"message": "transport error: deadline exceeded"}, {}
                    continue
                with _alarm(limit - _clock()):
                    return err.code, _error_body(err, token, limit), {}
            except (OSError, http.client.HTTPException, ValueError) as err:
                # DNS, TLS, reset, timeout, or a 200 that is not JSON. The exception text can hold the
                # request, so only its class is reported, as a status no real answer uses.
                if _is_timeout(err) and not last:
                    if not _wait(_retry_wait(attempt, None)):
                        return 599, {"message": "transport error: deadline exceeded"}, {}
                    continue
                return 599, {"message": f"transport error: {type(err).__name__}"}, {}
        return 599, {"message": "transport error"}, {}  # unreachable; keeps the type checker honest

    return _GitHubFetcher(fetch_with_headers)


def find_token() -> str:
    for name in ("GITHUB_TOKEN", "GH_TOKEN"):
        if os.environ.get(name):
            return os.environ[name]
    try:
        out = subprocess.run(["gh", "auth", "token"], capture_output=True, text=True, check=True)
        return out.stdout.strip()
    except (OSError, subprocess.CalledProcessError):
        sys.exit("no token: set GITHUB_TOKEN or GH_TOKEN, or log in with `gh auth login`")


def unreadable(code: int, body: dict | list) -> str:
    message = body.get("message", "") if isinstance(body, dict) else ""
    if type(message) is not str:
        message = MALFORMED_ERROR
    return f"HTTP {code}{': ' + message if message else ''}"


# --- the checks -------------------------------------------------------------


def needs(code: int, body: dict | list, permission: str) -> str:
    """An unreadable answer's reason, with the permission that would have made it readable."""
    return f"{unreadable(code, body)}; needs {permission}"


def org_owners(org: str, fetch: Fetcher, cache: dict) -> tuple[list[str] | None, str]:
    """The logins of an organization's owners, read once per run into `cache`, or None and why not."""
    if "owners" not in cache:
        code, body = fetch(f"/orgs/{org}/members?role=admin&per_page=100")
        if code == 200 and isinstance(body, list):
            cache["owners"] = (sorted(m["login"] for m in body if m.get("login")), "")
        else:
            cache["owners"] = (None, needs(code, body, "Organization Members: read"))
    return cache["owners"]


def check_collaborators(repo: str, fetch: Fetcher, owner: str, org: bool = False, cache: dict | None = None) -> Result:
    """Nobody but the owner can push.

    Under a user account the owner is the account, and every affiliation is
    read. Under an organization the repository's owner login is the
    organization, which is not a person: the owners are the organization's
    `role=admin` members, who reach the repository through membership and so
    never appear as direct collaborators, and the people to look for are the
    direct and outside collaborators who are not one of them.
    """
    if not org:
        code, body = fetch(f"/repos/{repo}/collaborators?affiliation=all&per_page=100")
        if code != 200 or not isinstance(body, list):
            return Result(repo, "collaborators", UNKNOWN, unreadable(code, body))
        writers = sorted(
            c["login"] for c in body if c.get("login") != owner and (c.get("permissions") or {}).get("push")
        )
        if writers:
            return Result(repo, "collaborators", FAIL, f"others with write access: {', '.join(writers)}")
        return Result(repo, "collaborators", PASS, f"only {owner} can push")
    owners, why = org_owners(owner, fetch, cache if cache is not None else {})
    if owners is None:
        return Result(repo, "collaborators", UNKNOWN, f"cannot tell who the organization's owners are: {why}")
    people: dict[str, dict] = {}
    for affiliation in ("direct", "outside"):
        code, body = fetch(f"/repos/{repo}/collaborators?affiliation={affiliation}&per_page=100")
        if code != 200 or not isinstance(body, list):
            return Result(repo, "collaborators", UNKNOWN, f"affiliation={affiliation}: {unreadable(code, body)}")
        for c in body:
            people[c.get("login")] = c
    writers = sorted(
        login for login, c in people.items() if login not in owners and (c.get("permissions") or {}).get("push")
    )
    if writers:
        return Result(repo, "collaborators", FAIL, f"others with write access: {', '.join(writers)}")
    return Result(repo, "collaborators", PASS, f"only {owner}'s owners ({', '.join(owners)}) can push")


def expected_gates(text: str) -> set[str]:
    """The `<job> / CI green` checks a caller workflow produces.

    One per job whose `uses:` names a shared `*-ci.yml`: a repository with
    Python and shell calls two workflows from two jobs and must require both
    gates, or the second language merges unchecked. Read by line, the way the
    pin check reads the file, so the script stays free of a YAML dependency.
    """
    gates: set[str] = set()
    job = None
    in_jobs = False
    for line in text.splitlines():
        if line.lstrip().startswith("#"):
            continue
        if re.match(r"^jobs:\s*$", line):
            in_jobs = True
            continue
        if not in_jobs:
            continue
        if re.match(r"^\S", line):  # another top-level key ends the jobs block
            in_jobs = False
            continue
        key = JOB_KEY.match(line)
        if key:
            job = key.group(1)
        elif job and SHARED_CI_CALL.match(line):
            gates.add(f"{job} / {GATE}")
    return gates


def required_checks_for(repo: str, gates: set[str]) -> set[str]:
    if repo.lower() == SHARED_REPO.lower():
        return {SHARED_REPO_CHECK}
    return gates or {REQUIRED_CHECK}


def check_branch_protection(repo: str, fetch: Fetcher, default_branch: str, required: set[str]) -> list[Result]:
    code, body = fetch(f"/repos/{repo}/branches/{default_branch}/protection")
    if code == 404:
        return [Result(repo, "branch-protection", FAIL, f"{default_branch} is not protected")]
    if code != 200 or not isinstance(body, dict):
        return [Result(repo, "branch-protection", UNKNOWN, unreadable(code, body))]
    results = []
    checks = body.get("required_status_checks") or {}
    names = [c.get("context") for c in checks.get("checks") or []] or list(checks.get("contexts") or [])
    missing = sorted(required - set(names))
    if not missing:
        extra = sorted(n for n in names if n not in required)
        results.append(
            Result(repo, "required-check", PASS, f"requires {sorted(required)}" + (f"; also {extra}" if extra else ""))
        )
    else:
        results.append(Result(repo, "required-check", FAIL, f"required checks are {names}; missing {missing}"))
    reviews = body.get("required_pull_request_reviews")
    if not reviews:
        results.append(Result(repo, "pull-request-required", FAIL, "direct pushes to the default branch are allowed"))
    elif not reviews.get("dismiss_stale_reviews"):
        results.append(
            Result(
                repo, "pull-request-required", FAIL, "stale approvals survive new pushes (dismiss_stale_reviews off)"
            )
        )
    else:
        results.append(Result(repo, "pull-request-required", PASS, "pull request required, stale approvals dismissed"))
    force = (body.get("allow_force_pushes") or {}).get("enabled")
    delete = (body.get("allow_deletions") or {}).get("enabled")
    if force or delete:
        results.append(
            Result(
                repo,
                "history-protected",
                FAIL,
                f"force pushes {'allowed' if force else 'blocked'}, deletions {'allowed' if delete else 'blocked'}",
            )
        )
    else:
        results.append(Result(repo, "history-protected", PASS, "no force pushes, no deletion"))
    return results


BRANCH_RULES = """
query($owner: String!, $name: String!, $after: String) {
  repository(owner: $owner, name: $name) {
    branchProtectionRules(first: 100, after: $after) {
      nodes {
        pattern
        allowsForcePushes
        bypassForcePushAllowances(first: 100) { totalCount }
      }
      pageInfo { hasNextPage endCursor }
    }
  }
}
"""


def check_force_push_bypasses(repo: str, fetch: Fetcher) -> Result:
    """Read all rule pages. Each allowance total covers the entire connection."""
    check = "force-push-bypasses"
    unknown = Result(repo, check, UNKNOWN, "incomplete GraphQL branch protection rules")
    owner, name = repo.split("/", 1)
    after = None
    seen: set[str] = set()
    for _ in range(100):  # at most 10,000 rules, then report incomplete coverage
        variables = {"owner": owner, "name": name, "after": after}
        code, body = fetch("/graphql", {"query": BRANCH_RULES, "variables": variables})
        if code != 200:
            return Result(repo, check, UNKNOWN, f"GraphQL HTTP {code}, needs Administration read")
        if not isinstance(body, dict) or body.get("errors", []) != []:
            return unknown
        try:
            rules = body["data"]["repository"]["branchProtectionRules"]
            nodes, page = rules["nodes"], rules["pageInfo"]
            if not isinstance(nodes, list) or not isinstance(page, dict):
                return unknown
            for node in nodes:
                pattern, allows = node["pattern"], node["allowsForcePushes"]
                count = node["bypassForcePushAllowances"]["totalCount"]
                if type(pattern) is not str or not pattern or type(allows) is not bool:
                    return unknown
                if type(count) is not int or count < 0:
                    return unknown
                if allows or count:
                    detail = f"{shown(pattern)} allows force pushes: {allows}, bypass allowances: {count}"
                    return Result(repo, check, FAIL, detail)
        except (KeyError, TypeError):
            return unknown
        if page.get("hasNextPage") is False:
            return Result(repo, check, PASS, "no branch rule allows force pushes or bypasses")
        after = page.get("endCursor")
        if page.get("hasNextPage") is not True or type(after) is not str or not after or after in seen:
            return unknown
        seen.add(after)
    return unknown


def check_repository_secrets(repo: str, fetch: Fetcher) -> Result:
    code, body = fetch(f"/repos/{repo}/actions/secrets")
    if code != 200:
        return Result(repo, "repository-secrets", UNKNOWN, f"HTTP {code}, needs Secrets read")
    count = body.get("total_count") if isinstance(body, dict) else None
    if type(count) is not int or count < 0:
        return Result(repo, "repository-secrets", UNKNOWN, "invalid repository Actions secret count")
    if count:
        return Result(repo, "repository-secrets", FAIL, f"{count} repository Actions secrets, move them to Doppler")
    return Result(repo, "repository-secrets", PASS, "no repository Actions secrets")


def check_security_features(repo: str, repo_body: dict) -> list[Result]:
    features = repo_body.get("security_and_analysis")
    wanted = {
        "secret-scanning": "secret_scanning",
        "push-protection": "secret_scanning_push_protection",
        "dependabot-security-updates": "dependabot_security_updates",
    }
    if not isinstance(features, dict):
        return [Result(repo, name, UNKNOWN, "token cannot read security_and_analysis") for name in wanted]
    results = []
    for name, key in wanted.items():
        status = (features.get(key) or {}).get("status")
        results.append(Result(repo, name, PASS if status == "enabled" else FAIL, f"{key}: {status}"))
    return results


def check_private_vulnerability_reporting(repo: str, fetch: Fetcher) -> Result:
    code, body = fetch(f"/repos/{repo}/private-vulnerability-reporting")
    if code != 200 or not isinstance(body, dict):
        return Result(repo, "private-vulnerability-reporting", UNKNOWN, unreadable(code, body))
    on = body.get("enabled") is True
    return Result(repo, "private-vulnerability-reporting", PASS if on else FAIL, "enabled" if on else "disabled")


def check_workflow_token(repo: str, fetch: Fetcher) -> Result:
    code, body = fetch(f"/repos/{repo}/actions/permissions/workflow")
    if code != 200 or not isinstance(body, dict):
        return Result(repo, "workflow-token-read-only", UNKNOWN, unreadable(code, body))
    perms = body.get("default_workflow_permissions")
    approve = body.get("can_approve_pull_request_reviews")
    if perms == "read" and approve is False:
        return Result(
            repo, "workflow-token-read-only", PASS, "GITHUB_TOKEN defaults to read; cannot approve pull requests"
        )
    return Result(
        repo,
        "workflow-token-read-only",
        FAIL,
        f"default_workflow_permissions={perms}, can_approve_pull_request_reviews={approve}",
    )


def check_fork_pr_approval(repo: str, fetch: Fetcher) -> Result:
    code, body = fetch(f"/repos/{repo}/actions/permissions/fork-pr-contributor-approval")
    if code != 200 or not isinstance(body, dict):
        return Result(repo, "fork-pr-approval", UNKNOWN, unreadable(code, body))
    policy = body.get("approval_policy")
    if policy == "all_external_contributors":
        return Result(repo, "fork-pr-approval", PASS, "every outside contributor's workflow run needs approval")
    return Result(repo, "fork-pr-approval", FAIL, f"approval_policy is {policy!r}, want 'all_external_contributors'")


def check_actions_allowlist(repo: str, fetch: Fetcher) -> Result:
    """Only GitHub-owned actions and a named list of third-party ones may run.

    A pull request that adds an action outside the list fails at workflow
    start, whatever its pin says. Marketplace "verified creator" is not a
    list, so it stays off.
    """
    code, body = fetch(f"/repos/{repo}/actions/permissions")
    if code != 200 or not isinstance(body, dict):
        return Result(repo, "actions-allowlist", UNKNOWN, unreadable(code, body))
    allowed = body.get("allowed_actions")
    if allowed != "selected":
        return Result(repo, "actions-allowlist", FAIL, f"allowed_actions is {allowed!r}, want 'selected'")
    code, body = fetch(f"/repos/{repo}/actions/permissions/selected-actions")
    if code != 200 or not isinstance(body, dict):
        return Result(repo, "actions-allowlist", UNKNOWN, unreadable(code, body))
    patterns = body.get("patterns_allowed") or []
    problems = []
    if body.get("github_owned_allowed") is not True:
        problems.append("GitHub-owned actions are not allowed")
    if body.get("verified_allowed") is not False:
        problems.append("Marketplace verified creators are allowed wholesale")
    if not patterns:
        problems.append("no third-party pattern is listed")
    if problems:
        return Result(repo, "actions-allowlist", FAIL, "; ".join(problems))
    return Result(repo, "actions-allowlist", PASS, f"GitHub-owned plus {len(patterns)} named third-party pattern(s)")


def _action_name(uses: str) -> str:
    """Normalized action path before `@ref` (stripped, lowercased, trailing slashes removed)."""
    return uses.strip().partition("@")[0].rstrip("/").lower()


def _is_repo_action(uses: str, repo: str) -> bool:
    """True when `uses` targets `repo` directly or a subpath inside `repo`."""
    action = _action_name(uses)
    return action == repo or action.startswith(repo + "/")


def _is_unpinned_uses(uses: str) -> bool:
    """True when a non-local `uses` value lacks a 40-hex commit SHA pin."""
    cleaned = uses.strip()
    if cleaned.startswith(("./", "$/")):
        return False
    action, sep, ref = cleaned.partition("@")
    return not action or not sep or not SHA.match(ref)


def _workflow_uses_spans(text: str) -> dict[tuple[str, int | None], tuple[int, int]]:
    """Map `(job_id, step_index_or_None)` to `(line_no, end_col)` for single-line `uses` value nodes."""
    import yaml

    root = yaml.compose(text, Loader=_safe_loader())  # noqa: S506 - a SafeLoader subclass
    if not isinstance(root, yaml.MappingNode):
        return {}
    jobs_node = next(
        (v for k, v in root.value if isinstance(k, yaml.ScalarNode) and k.value == "jobs"),
        None,
    )
    if not isinstance(jobs_node, yaml.MappingNode):
        return {}
    out: dict[tuple[str, int | None], tuple[int, int]] = {}
    for job_key, job_val in jobs_node.value:
        if not isinstance(job_key, yaml.ScalarNode) or not isinstance(job_val, yaml.MappingNode):
            continue
        job_id = job_key.value
        for jk, jv in job_val.value:
            if not isinstance(jk, yaml.ScalarNode):
                continue
            if jk.value == "uses" and isinstance(jv, yaml.ScalarNode):
                if jv.start_mark.line == jv.end_mark.line:
                    out[(job_id, None)] = (jv.end_mark.line, jv.end_mark.column)
            elif jk.value == "steps" and isinstance(jv, yaml.SequenceNode):
                for idx, step_node in enumerate(jv.value):
                    if not isinstance(step_node, yaml.MappingNode):
                        continue
                    for sk, sv in step_node.value:
                        if (
                            isinstance(sk, yaml.ScalarNode)
                            and sk.value == "uses"
                            and isinstance(sv, yaml.ScalarNode)
                            and sv.start_mark.line == sv.end_mark.line
                        ):
                            out[(job_id, idx)] = (sv.end_mark.line, sv.end_mark.column)
    return out


def _line_has_version_comment(lines: list[str], span: tuple[int, int] | None) -> bool:
    """True when the parsed `uses` node's own line ends with a `# vX.Y.Z` tag comment."""
    if span is None:
        return False
    line_no, end_col = span
    if not 0 <= line_no < len(lines):
        return False
    return bool(FLOW_VERSION_COMMENT.match(lines[line_no][end_col:]))


def _is_allowed_safo_preamble(step: object) -> bool:
    """True only for explicitly allowlisted steps appearing before a SAFO Action step."""
    if not isinstance(step, dict) or "run" in step:
        return False
    uses = step.get("uses")
    if type(uses) is not str or not uses.strip():
        return False
    if _is_repo_action(uses, SAFO_ACTION_REPO):
        return True
    action_ref, sep, ref = uses.strip().partition("@")
    if not sep or not SHA.match(ref):
        return False
    return action_ref.rstrip("/").lower() in SAFO_PREAMBLE_ALLOWLIST


def _strict_equal(left: object, right: object) -> bool:
    """Recursive equality requiring identical Python types (so bool False != int 0)."""
    if type(left) is not type(right):
        return False
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(_strict_equal(a, b) for a, b in zip(left, right, strict=True))
    if isinstance(left, dict) and isinstance(right, dict):
        if len(left) != len(right):
            return False
        for key, value in left.items():
            matches = [rv for rk, rv in right.items() if type(rk) is type(key) and rk == key]
            if len(matches) != 1 or not _strict_equal(value, matches[0]):
                return False
        return True
    return bool(left == right)


def _shared_project_sync_preamble() -> list[dict[Any, Any]] | None:
    """Exact preamble step sequence before SAFO in this repository's checked-in project-sync.yml.

    Read safely through `_read_file_bytes_capped` (no symlinks, FIFOs, traversal, or oversize files).
    Returns None on any error so the caller fails closed to the strict `SAFO_PREAMBLE_ALLOWLIST`.
    """
    try:
        raw = _read_file_bytes_capped(
            SHARED_PROJECT_SYNC, MAX_WORKFLOW_BYTES, REPO_ROOT, UnsafeYaml, "shared project-sync"
        )
        doc = _workflow_yaml(raw.decode("utf-8"))
    except Exception:
        return None
    jobs = doc.get("jobs")
    sync = jobs.get("sync") if isinstance(jobs, dict) else None
    steps = sync.get("steps") if isinstance(sync, dict) else None
    if not isinstance(steps, list):
        return None
    last_safo = -1
    for idx, step in enumerate(steps):
        if isinstance(step, dict) and type(step.get("uses")) is str and _is_repo_action(step["uses"], SAFO_ACTION_REPO):
            last_safo = idx
    if last_safo <= 0 or not all(isinstance(step, dict) for step in steps[:last_safo]):
        return None
    return list(steps[:last_safo])


def _step_label(step: object) -> str:
    """Short sanitized description of a workflow step for caller-lint findings."""
    if not isinstance(step, dict):
        return "malformed step"
    if "run" in step:
        step_name = step.get("name")
        return f"run: {shown(step_name)}" if type(step_name) is str and step_name.strip() else "run"
    uses = step.get("uses")
    if type(uses) is str and uses.strip():
        return f"uses: {shown(uses)}"
    return "unrecognized step"


def _extract_event_names(value: object, name: str, unread: list[str]) -> set[str]:
    events: set[str] = set()
    if type(value) is str:
        if value.strip():
            events.add(value.strip().lower())
        else:
            unread.append(f"{shown(name)}: empty workflow trigger")
    elif isinstance(value, list):
        if not value:
            unread.append(f"{shown(name)}: empty workflow triggers list")
        for item in value:
            if type(item) is str and item.strip():
                events.add(item.strip().lower())
            else:
                unread.append(f"{shown(name)}: invalid workflow trigger entry")
    elif isinstance(value, dict):
        if not value:
            unread.append(f"{shown(name)}: empty workflow triggers mapping")
        for key in value:
            if type(key) is str and key.strip():
                events.add(key.strip().lower())
            else:
                unread.append(f"{shown(name)}: invalid workflow trigger key")
    else:
        unread.append(f"{shown(name)}: invalid workflow triggers")
    return events


def _workflow_events(workflow: dict[Any, Any], name: str, unread: list[str]) -> set[str]:
    """Normalized top-level trigger event names, handling PyYAML's bare `on` -> `True` key."""
    trigger_values = [v for k, v in workflow.items() if (type(k) is str and k == "on") or k is True]
    if not trigger_values:
        unread.append(f"{shown(name)}: missing workflow triggers")
        return set()
    if len(trigger_values) > 1:
        unread.append(f"{shown(name)}: ambiguous workflow triggers")
    events: set[str] = set()
    for value in trigger_values:
        events |= _extract_event_names(value, name, unread)
    return events


def _caller_lint(
    name: str,
    text: str,
    *,
    allow_shared_project_sync: bool = False,
    repo: str | None = None,
    callee_checkout: Callable[[str, str, str], tuple[bool, str]] | None = None,
) -> tuple[list[str], list[str]]:
    """Fail-closed structural checks for caller workflows.

    Flags any step before a SAFO Action (`ChiefGyk3D/scrum-around-and-find-out`) outside the
    explicit safe preamble allowlist, and any `actions/checkout` step in a workflow whose
    triggers include `pull_request_target`.
    """
    findings: list[str] = []
    unread: list[str] = []
    try:
        workflow = _workflow_yaml(text)
    except Exception as err:  # Keep parser messages and raw YAML out of reports.
        unread.append(f"{shown(name)}: could not parse workflow YAML ({type(err).__name__})")
        return findings, unread

    events = _workflow_events(workflow, name, unread)
    has_prt = "pull_request_target" in events
    shared_wrapper = allow_shared_project_sync and events == {"workflow_call"}
    lines = text.splitlines()
    try:
        uses_spans = _workflow_uses_spans(text)
    except Exception:
        uses_spans = {}
    reusable_prefix_lower = REUSABLE_PREFIX.lower()

    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        unread.append(f"{shown(name)}: invalid or missing jobs mapping")
        return findings, unread

    def check_parsed_uses(location: str, raw_uses: str, job_key: object, step_idx: int | None) -> None:
        cleaned = raw_uses.strip()
        if _is_unpinned_uses(cleaned):
            findings.append(f"{location} uses {shown(cleaned)}, not a commit SHA")
            return
        if cleaned.startswith(("./", "$/")):
            return
        action, _, _ = cleaned.partition("@")
        if action.lower().startswith(reusable_prefix_lower):
            span = uses_spans.get((job_key, step_idx)) if type(job_key) is str else None
            if not _line_has_version_comment(lines, span):
                findings.append(f"{location}: {shown(action)} has no `# vX.Y.Z` comment naming its tag")

    for job_id, job in jobs.items():
        where = f"{shown(name)}: jobs.{shown(job_id)}"
        if not isinstance(job, dict):
            unread.append(f"{where}: invalid job")
            continue
        if "secrets" in job:
            job_secrets = job.get("secrets")
            if type(job_secrets) is str and job_secrets.strip().lower() == "inherit":
                findings.append(f"{where}: secrets: inherit")
            elif job_secrets is not None and not isinstance(job_secrets, dict):
                unread.append(f"{where}: invalid secrets")
        if "uses" in job:
            job_uses = job.get("uses")
            if type(job_uses) is not str or not job_uses.strip():
                unread.append(f"{where}: invalid uses")
            else:
                check_parsed_uses(where, job_uses, job_id, None)
                if has_prt and callee_checkout is not None and repo is not None:
                    try:
                        target = _callee(job_uses.strip(), repo)
                    except UnsafeYaml:
                        unread.append(f"{where}: invalid callee path or ref under pull_request_target")
                    else:
                        if target is None:
                            unread.append(f"{where}: unsupported remote reusable workflow under pull_request_target")
                        else:
                            found_co, reason = callee_checkout(*target)
                            if found_co:
                                findings.append(
                                    f"{where}: pairs pull_request_target with actions/checkout via {shown(job_uses)}"
                                )
                            elif reason:
                                unread.append(
                                    f"{where}: could not verify pull_request_target callee {shown(job_uses)} ({reason})"
                                )
        if "steps" not in job:
            continue
        steps = job["steps"]
        if not isinstance(steps, list):
            unread.append(f"{where}: invalid steps list")
            continue

        last_safo_index = -1
        last_safo_uses = ""
        for idx, step in enumerate(steps):
            if not isinstance(step, dict):
                unread.append(f"{where}: step #{idx + 1}: invalid step")
                continue
            if "uses" in step and "run" in step:
                unread.append(f"{where}: step #{idx + 1}: step defines both uses and run")
            uses = step.get("uses")
            if "uses" in step and (type(uses) is not str or not uses.strip()):
                unread.append(f"{where}: step #{idx + 1}: invalid uses")
                continue
            if type(uses) is str and uses.strip():
                check_parsed_uses(f"{where}: step #{idx + 1}", uses, job_id, idx)
                if _is_repo_action(uses, SAFO_ACTION_REPO):
                    last_safo_index = idx
                    last_safo_uses = uses
                if has_prt and _is_repo_action(uses, CHECKOUT_ACTION_REPO):
                    findings.append(
                        f"{where}: step #{idx + 1} pairs pull_request_target with actions/checkout ({shown(uses)})"
                    )

        if last_safo_index > 0:
            shared_preamble = _shared_project_sync_preamble() if shared_wrapper and job_id == "sync" else None
            if shared_preamble is not None and _strict_equal(steps[:last_safo_index], shared_preamble):
                continue
            for idx in range(last_safo_index):
                step = steps[idx]
                if not _is_allowed_safo_preamble(step):
                    findings.append(
                        f"{where}: step #{idx + 1} ({_step_label(step)}) runs before SAFO Action "
                        f"({shown(last_safo_uses)})"
                    )

    return findings, unread


def _workflow_line_findings(name: str, text: str) -> list[str]:
    """Line-level checks: no `secrets: inherit`, commit-SHA pins, and version comments on GYST calls."""
    findings = []
    for number, line in enumerate(text.splitlines(), start=1):
        stripped = line.strip()
        if stripped.startswith("#"):
            continue
        if re.match(r"^secrets:\s*inherit\s*$", stripped):
            findings.append(f"{shown(name)}:{number}: secrets: inherit")
        match = USES.match(line)
        if not match:
            continue
        action, ref, rest = match["action"], match["ref"], match["rest"]
        if action.startswith("./") or action.startswith("$/"):
            continue  # a local action or workflow has no ref
        if not SHA.match(ref):
            findings.append(f"{shown(name)}:{number}: {shown(action)} pinned to {shown(ref)!r}, not a commit SHA")
        elif action.startswith(REUSABLE_PREFIX) and not (
            VERSION_COMMENT.match(rest) or FLOW_VERSION_COMMENT.match(rest)
        ):
            findings.append(f"{shown(name)}:{number}: {shown(action)} has no `# vX.Y.Z` comment naming its tag")
    return findings


def workflow_findings(name: str, text: str) -> list[str]:
    """What BASELINE.md forbids in a caller's workflow file."""
    findings = _workflow_line_findings(name, text)
    lint_findings, _ = _caller_lint(name, text)
    findings.extend(lint_findings)
    return findings


def check_auto_merge(repo: str, repo_body: dict) -> Result:
    """Auto-merge has to be allowed by the repository before a workflow can queue one.

    Without it `gh pr merge --auto` fails, and the Dependabot bumps that the
    cooldown and the gate have already cleared sit waiting for a click.
    """
    if "allow_auto_merge" not in repo_body:
        return Result(repo, "auto-merge-enabled", UNKNOWN, "token cannot read allow_auto_merge")
    on = bool(repo_body.get("allow_auto_merge"))
    return Result(repo, "auto-merge-enabled", PASS if on else FAIL, "enabled" if on else "disabled")


# Deleting or moving a v* tag is the one way a caller's pin and its version
# comment can come to disagree without a commit anywhere.
TAG_RULES = {"deletion", "non_fast_forward", "update"}


def check_tag_ruleset(repo: str, fetch: Fetcher) -> Result:
    code, body = fetch(f"/repos/{repo}/rulesets")
    if code != 200 or not isinstance(body, list):
        return Result(repo, "tag-ruleset", UNKNOWN, unreadable(code, body))
    for summary in body:
        if summary.get("target") != "tag" or summary.get("enforcement") != "active":
            continue
        code, full = fetch(f"/repos/{repo}/rulesets/{summary.get('id')}")
        if code != 200 or not isinstance(full, dict):
            return Result(repo, "tag-ruleset", UNKNOWN, unreadable(code, full))
        include = ((full.get("conditions") or {}).get("ref_name") or {}).get("include") or []
        if "refs/tags/v*" not in include:
            continue
        have = {rule.get("type") for rule in full.get("rules") or []}
        missing = TAG_RULES - have
        if missing:
            return Result(repo, "tag-ruleset", FAIL, f"refs/tags/v* ruleset is missing: {', '.join(sorted(missing))}")
        return Result(repo, "tag-ruleset", PASS, "v* tags cannot be deleted, moved or force-pushed")
    return Result(repo, "tag-ruleset", FAIL, "no active ruleset protects refs/tags/v*")


MAX_WORKFLOW_BYTES = 256 * 1024
OPT_OUT_VALUES = {
    "egress-policy": "audit",
    "egress-policy-secretless": "audit",
    "continue-on-error": "true",
    "require-non-root": "false",
    "trivy-exit-code": "0",
    "allow-unsigned-publish": "true",
    "doppler-trusted-refs-only": "false",
    "skip-secret-scan-in-site-packages": "true",
}


EGRESS_KEYS = ("egress-policy", "egress-policy-secretless")
Contract = tuple[dict[str, object], str]


def _workflow_yaml(text: str) -> dict:
    import yaml

    if len(text.encode()) > MAX_WORKFLOW_BYTES:
        raise UnsafeYaml("too large")
    workflow = yaml.load(text, Loader=_safe_loader())  # noqa: S506 - a SafeLoader subclass
    if not isinstance(workflow, dict):
        raise UnsafeYaml("workflow")
    return workflow


def _protected_forbidden(field: str) -> str | None:
    """Forbidden value for a monitored workflow_call input, or None when unmonitored."""
    if field.endswith("-continue-on-error"):
        return "true"
    return OPT_OUT_VALUES.get(field)


def _classify_protected_value(field: str, value: object) -> str | None:
    """Classify a monitored input literal as PASS, FAIL, or UNKNOWN (None if unmonitored)."""
    forbidden = _protected_forbidden(field)
    if forbidden is None:
        return None
    if field in EGRESS_KEYS:
        if type(value) is str:
            if value.strip().lower() == "audit":
                return FAIL
            if value == "block":
                return PASS
        return UNKNOWN
    if field == "trivy-exit-code":
        if type(value) is int:
            return FAIL if value == 0 else PASS if value == 1 else UNKNOWN
        if type(value) is str:
            if re.fullmatch(r"[+-]?0+", value.strip()):
                return FAIL
            if value == "1":
                return PASS
        return UNKNOWN
    # Boolean security controls: forbidden is "true" or "false".
    forbidden_bool = forbidden == "true"
    safe_str = "false" if forbidden_bool else "true"
    if type(value) is bool:
        return FAIL if value is forbidden_bool else PASS
    if type(value) is str:
        if value.strip().lower() == forbidden:
            return FAIL
        if value == safe_str:
            return PASS
    return UNKNOWN


def _protected_defaults(text: str) -> dict[str, object]:
    workflow = _workflow_yaml(text)
    # PyYAML treats unquoted on as the boolean True.
    if "on" in workflow and True in workflow:
        raise UnsafeYaml("ambiguous on")
    events = workflow.get("on", workflow.get(True))
    if events == "workflow_call" or (isinstance(events, list) and "workflow_call" in events):
        return {}
    if not isinstance(events, dict) or "workflow_call" not in events:
        raise UnsafeYaml("workflow_call")
    call = events["workflow_call"]
    if call is None:
        return {}
    if not isinstance(call, dict) or not isinstance(inputs := call.get("inputs", {}), dict):
        raise UnsafeYaml("workflow_call inputs")
    seen: set[str] = set()
    defaults: dict[str, object] = {}
    for key, spec in inputs.items():
        if not isinstance(key, str) or not isinstance(spec, dict):
            raise UnsafeYaml("input declaration")
        field = key.lower()
        if field in seen:
            raise UnsafeYaml("input declaration")
        seen.add(field)
        if _protected_forbidden(field) is None:
            continue
        input_type = spec.get("type", "string")
        has_default = "default" in spec
        default = spec.get("default")
        if field in EGRESS_KEYS:
            if input_type != "string" or (has_default and not isinstance(default, str)):
                raise UnsafeYaml("egress input declaration")
        elif field == "trivy-exit-code":
            if input_type == "string":
                if has_default and not isinstance(default, str):
                    raise UnsafeYaml("trivy-exit-code input declaration")
            elif input_type == "number":
                if has_default and type(default) is not int:
                    raise UnsafeYaml("trivy-exit-code input declaration")
            else:
                raise UnsafeYaml("trivy-exit-code input declaration")
        else:
            if input_type != "boolean" or (has_default and not isinstance(default, bool)):
                raise UnsafeYaml("boolean input declaration")
        defaults[field] = default
    return defaults


def _callee(uses: object, repo: str) -> tuple[str, str, str] | None:
    """Only resolve local calls and GYST calls. Never use a caller-supplied remote repository."""
    if not isinstance(uses, str):
        raise UnsafeYaml("uses")
    if uses.startswith("./"):
        path, ref = uses[2:], ""
    elif uses.lower().startswith(REUSABLE_PREFIX.lower()):
        repo = SHARED_REPO
        path, _, ref = uses[len(REUSABLE_PREFIX) :].partition("@")
        if not ref:
            raise UnsafeYaml("missing ref")
    else:
        return None
    if not re.fullmatch(r"\.github/workflows/[^/\\@]+\.ya?ml", path):
        raise UnsafeYaml("callee path")
    return repo, path, ref


def caller_opt_outs(
    name: str,
    text: str,
    repo: str,
    contract: Callable[[str, str, str], Contract],
    findings: list[str],
    unread: list[str],
) -> None:
    """Inspect only reusable workflow calls, excluding action steps and input declarations."""
    workflow = _workflow_yaml(text)
    if not isinstance(workflow.get("jobs"), dict):
        raise UnsafeYaml("jobs")
    for job_id, job in workflow["jobs"].items():
        where = f"{shown(name)}: jobs.{shown(job_id)}"
        if not isinstance(job, dict):
            unread.append(f"{where}: invalid job")
            continue
        if "uses" not in job:
            continue
        inputs = job.get("with", {})
        if not isinstance(inputs, dict):
            unread.append(f"{where}: invalid inputs")
            continue
        supplied = set()
        for key, value in inputs.items():
            if not isinstance(key, str) or isinstance(value, (dict, list)):
                unread.append(f"{where}: invalid input")
                continue
            field = key.lower()
            supplied.add(field)
            verdict = _classify_protected_value(field, value)
            if verdict == FAIL:
                findings.append(f"{where}.with.{shown(key)}")
            elif verdict == UNKNOWN:
                unread.append(f"{where}.with.{shown(key)}: non-literal or unexpected value")
        try:
            target = _callee(job["uses"], repo)
        except UnsafeYaml:
            unread.append(f"{where}: invalid callee path or ref")
            continue
        if target is None:
            unread.append(f"{where}: unsupported remote reusable workflow")
            continue
        defaults, reason = contract(*target)
        if reason:
            unread.append(f"{where}: could not establish callee workflow_call contract ({reason})")
        for key, default in defaults.items():
            if key in supplied:
                continue
            verdict = _classify_protected_value(key, default)
            if verdict == FAIL:
                findings.append(f"{where}.with.{shown(key)} (defaults to {_protected_forbidden(key)})")
            elif verdict != PASS:
                unread.append(f"{where}.with.{shown(key)}: unknown callee default")


def _calls_shared_workflow(text: str) -> bool:
    """True when a parsed job-level `uses` invokes a shared workflow in this repository."""
    try:
        workflow = _workflow_yaml(text)
    except Exception:
        return False
    jobs = workflow.get("jobs")
    if not isinstance(jobs, dict):
        return False
    prefix = REUSABLE_PREFIX.lower()
    for job in jobs.values():
        if not isinstance(job, dict):
            continue
        uses = job.get("uses")
        if type(uses) is str and uses.strip().lower().startswith(prefix):
            try:
                if _callee(uses.strip(), SHARED_REPO) is not None:
                    return True
            except UnsafeYaml:
                continue
    return False


def check_workflows(repo: str, fetch: Fetcher) -> tuple[list[Result], bool, set[tuple[str, str]], set[str]]:
    """The workflow checks, whether any workflow reads DOPPLER_IDENTITY_ID, the advisories ignored, and the gates.

    The second value decides whether the identity variable is required: a
    repository whose workflows never pass `doppler-identity-id` (this shared
    repository, or a caller that fetches nothing) has nothing to set.
    """
    try:
        code, listing = fetch(f"/repos/{repo}/contents/.github/workflows")
    except Exception:
        detail = "Contents request failed"
        results = [
            Result(repo, "workflows-pinned", UNKNOWN, detail),
            Result(repo, "caller-opt-outs", UNKNOWN, detail),
        ]
        return results, False, set(), set()
    if code != 200 or not isinstance(listing, list):
        detail = "no .github/workflows directory" if code == 404 else unreadable(code, listing)
        results = [
            Result(repo, "workflows-pinned", FAIL if code == 404 else UNKNOWN, detail),
            Result(repo, "caller-opt-outs", UNKNOWN, detail),
        ]
        return results, False, set(), set()

    def read_workflow(owner_repo: str, path: str, ref: str) -> tuple[str | None, str]:
        url = f"/repos/{owner_repo}/contents/{urllib.parse.quote(path)}"
        if ref:
            url += "?ref=" + urllib.parse.quote(ref, safe="")
        try:
            code, file = fetch(url)
        except Exception:  # Cache transport failures too, without exposing request details.
            return None, "Contents request failed"
        if code != 200:
            return None, f"HTTP {code}"
        text = contents_text(file, path)
        return text, "" if text is not None else "the contents answer is not a plain base64 UTF-8 file"

    # Share reads between listing entries and local calls in either order. For remote
    # calls retain only the contract, scoped to this audit and its owner's token.
    @cache
    def local_workflow(path: str) -> tuple[str | None, str]:
        return read_workflow(repo, path, "")

    @cache
    def contract(owner_repo: str, path: str, ref: str) -> Contract:
        text, reason = read_workflow(owner_repo, path, ref) if ref else local_workflow(path)
        if text is None:
            return {}, reason
        try:
            return _protected_defaults(text), ""
        except Exception as err:  # Never echo YAML snippets or parser messages.
            return {}, f"invalid workflow or inputs, {type(err).__name__}"

    callee_memo: dict[tuple[str, str, str], tuple[bool, str]] = {}

    def _callee_has_checkout(
        owner_repo: str,
        path: str,
        ref: str,
        seen: frozenset[tuple[str, str, str]],
        visits: list[int],
    ) -> tuple[bool, str]:
        if ref and not SHA.match(ref):
            return False, "mutable callee ref"
        target = (owner_repo.lower(), path, ref)
        if target in seen:
            return False, "cyclic reusable workflow call"
        if target in callee_memo:
            return callee_memo[target]
        if len(seen) >= MAX_CALLEE_DEPTH:
            return False, "reusable workflow call depth exceeded"
        visits[0] += 1
        if visits[0] > MAX_CALLEE_VISITS:
            return False, "reusable workflow inspection budget exceeded"
        text, reason = read_workflow(owner_repo, path, ref) if ref else local_workflow(path)
        if text is None:
            return False, reason
        try:
            doc = _workflow_yaml(text)
        except Exception as err:
            return False, f"invalid callee YAML ({type(err).__name__})"
        jobs = doc.get("jobs")
        if not isinstance(jobs, dict):
            return False, "invalid callee jobs mapping"
        next_seen = seen | {target}
        unread_reason = ""
        for job in jobs.values():
            if not isinstance(job, dict):
                unread_reason = unread_reason or "invalid callee job"
                continue
            if "uses" in job:
                nested_uses = job.get("uses")
                if type(nested_uses) is not str or not nested_uses.strip():
                    unread_reason = unread_reason or "invalid nested callee uses"
                else:
                    try:
                        nested_target = _callee(nested_uses.strip(), owner_repo)
                    except UnsafeYaml:
                        unread_reason = unread_reason or "invalid nested callee path or ref"
                        continue
                    if nested_target is None:
                        unread_reason = unread_reason or "unsupported remote nested reusable workflow"
                        continue
                    nested_repo, nested_path, nested_ref = nested_target
                    if nested_ref and not SHA.match(nested_ref):
                        unread_reason = unread_reason or "mutable nested callee ref"
                        continue
                    if not nested_ref and ref:
                        nested_ref = ref
                    found, nested_reason = _callee_has_checkout(nested_repo, nested_path, nested_ref, next_seen, visits)
                    if found:
                        callee_memo[target] = (True, "")
                        return True, ""
                    if nested_reason:
                        unread_reason = unread_reason or nested_reason
            if "steps" not in job:
                continue
            steps = job["steps"]
            if not isinstance(steps, list):
                unread_reason = unread_reason or "invalid callee steps list"
                continue
            for step in steps:
                if not isinstance(step, dict):
                    unread_reason = unread_reason or "invalid callee step"
                    continue
                uses = step.get("uses")
                if "uses" in step and (type(uses) is not str or not uses.strip()):
                    unread_reason = unread_reason or "invalid callee step uses"
                    continue
                if type(uses) is str and uses.strip() and _is_repo_action(uses, CHECKOUT_ACTION_REPO):
                    callee_memo[target] = (True, "")
                    return True, ""
        if not unread_reason:
            callee_memo[target] = (False, "")
        return False, unread_reason

    @cache
    def callee_checkout(owner_repo: str, path: str, ref: str) -> tuple[bool, str]:
        return _callee_has_checkout(owner_repo, path, ref, frozenset(), [0])

    missing: list[str] = []
    findings: list[str] = []
    workflow_unread: list[str] = []
    opt_outs: list[str] = []
    unread: list[str] = []
    callers = 0
    malformed_listing = False
    reads_doppler = False
    exceptions: set[tuple[str, str]] = set()
    gates: set[str] = set()
    for entry in listing:
        if not isinstance(entry, dict) or type(entry.get("name")) is not str:
            malformed_listing = True
            continue
        name = entry["name"]
        if not name.endswith((".yml", ".yaml")):
            continue
        text, detail = local_workflow(f".github/workflows/{name}")
        if text is None:
            missing.append(f"{shown(name)}: {detail}")
            continue
        if _calls_shared_workflow(text):
            callers += 1
        gates |= expected_gates(text)
        # The shared variable, as a whole word: audit.yml reads its own
        # AUDIT_DOPPLER_IDENTITY_ID, which must not count.
        if re.search(r"(?<![A-Z_])DOPPLER_IDENTITY_ID", text):
            reads_doppler = True
        exceptions |= exceptions_by_tool(text)
        findings.extend(_workflow_line_findings(name, text))
        allow_shared_project_sync = repo.lower() == SHARED_REPO.lower() and name == "project-sync.yml"
        lint_findings, lint_unread = _caller_lint(
            name,
            text,
            allow_shared_project_sync=allow_shared_project_sync,
            repo=repo,
            callee_checkout=callee_checkout,
        )
        findings.extend(lint_findings)
        workflow_unread.extend(lint_unread)
        try:
            caller_opt_outs(name, text, repo, contract, opt_outs, unread)
        except Exception as err:  # Keep parser messages and workflow contents out of the report.
            unread.append(f"{shown(name)}: could not read caller inputs ({type(err).__name__})")
    if malformed_listing:
        workflow_unread.append("workflow listing had malformed entries")
    results = []
    unread.extend(missing)
    status = FAIL if opt_outs else UNKNOWN if unread else PASS
    results.append(Result(repo, "caller-opt-outs", status, "; ".join(opt_outs + unread) or "no caller opt-outs"))
    if findings:
        results.append(Result(repo, "workflows-pinned", FAIL, "; ".join(findings + workflow_unread + missing)))
    elif workflow_unread or missing:
        results.append(Result(repo, "workflows-pinned", UNKNOWN, "; ".join(workflow_unread + missing)))
    else:
        results.append(
            Result(
                repo,
                "workflows-pinned",
                PASS,
                "every action SHA-pinned, no secrets: inherit, caller lint clean",
            )
        )
    if callers:
        results.append(
            Result(repo, "uses-shared-workflows", PASS, f"{callers} workflow(s) call git-your-ship-together")
        )
    elif missing:
        results.append(Result(repo, "uses-shared-workflows", UNKNOWN, "; ".join(missing)))
    elif repo.lower() == SHARED_REPO.lower():
        results.append(Result(repo, "uses-shared-workflows", PASS, "this is the shared repository"))
    else:
        results.append(Result(repo, "uses-shared-workflows", FAIL, "no workflow calls git-your-ship-together"))
    return results, reads_doppler, exceptions, gates


def exceptions_by_tool(text: str) -> set[tuple[str, str]]:
    """Every (tool, advisory ID) pair a workflow tells a scanner to ignore.

    Three shapes: `--ignore-vuln ID` inside pip-audit-extra-args (`pip-audit`),
    and the comma-separated `dependency-review-allow-ghsas:` (`dependency-review`)
    and `rescan-ignore-advisories:` (`trivy`) inputs. Comment lines are skipped
    so that a reason written beside the line is not read as a second exception,
    and so are `description:` lines: the shared workflow documents those inputs
    with example IDs, which are prose, not exceptions.
    """
    live = "\n".join(
        line
        for line in text.splitlines()
        if not line.lstrip().startswith("#") and not line.lstrip().startswith("description:")
    )
    found: set[tuple[str, str]] = {("pip-audit", advisory) for advisory in IGNORE_VULN.findall(live)}
    for tool, pattern in (("dependency-review", ALLOW_GHSAS), ("trivy", RESCAN_IGNORE)):
        for match in pattern.finditer(live):
            value = match.group(1).strip().strip("'\"")
            found |= {(tool, part.strip()) for part in value.split(",") if part.strip()}
    return found


def exceptions_in(text: str) -> set[str]:
    """Every advisory ID a workflow tells a scanner to ignore."""
    return {advisory for _, advisory in exceptions_by_tool(text)}


def load_register(path: Path = REGISTER) -> list[dict]:
    """The risk register's entries. PyYAML is a dev dependency; say so if it is missing."""
    try:
        import yaml
    except ImportError:
        sys.exit("reading the risk register needs PyYAML: pip install -r requirements-dev.txt")
    data = yaml.safe_load(path.read_text()) or {}
    return list(data.get("entries") or [])


def check_risk_exceptions(
    repo: str,
    exceptions: set[str] | set[tuple[str, str]],
    register: list[dict],
    today: dt.date | None = None,
) -> Result:
    """Every advisory a repository ignores is in the register, for that repo and tool, and not expired."""
    today = today or dt.date.today()
    if not exceptions:
        return Result(repo, "risk-exceptions", PASS, "no advisory is ignored")
    items = sorted(
        (item if isinstance(item, tuple) else (None, item) for item in exceptions),
        key=lambda pair: (pair[1], pair[0] or ""),
    )
    problems = []
    for tool, advisory in items:
        entries = [e for e in register if advisory in {e.get("id"), *(e.get("aliases") or [])}]
        if not entries:
            problems.append(f"{shown(advisory)} is ignored but not in baseline/risk-register.yaml")
            continue
        repo_entries = [e for e in entries if repo.lower() in [str(r).lower() for r in (e.get("repos") or [])]]
        if not repo_entries:
            problems.append(f"{shown(advisory)} is registered, but not for {repo}")
            continue
        if tool is not None:
            tool_entries = [e for e in repo_entries if _list_of_str(e.get("where")) and tool in e["where"]]
            if not tool_entries:
                problems.append(f"{shown(advisory)} is registered, but not for {shown(tool)}")
                continue
        else:
            tool_entries = repo_entries
        if any(type(e.get("review_by")) is dt.date and e["review_by"] >= today for e in tool_entries):
            continue
        review_by = tool_entries[0].get("review_by")
        if type(review_by) is not dt.date:
            problems.append(f"{shown(advisory)}: review_by is not a date")
        elif review_by < today:
            problems.append(f"{shown(advisory)}: review_by {review_by} has passed; renew or remove the exception")
    if problems:
        return Result(repo, "risk-exceptions", FAIL, "; ".join(problems))
    return Result(repo, "risk-exceptions", PASS, f"{len(items)} registered exception(s), none expired")


def check_trivyignore(
    repo: str,
    fetch: Fetcher,
    branch: str,
    register: list[dict],
    *,
    tree_response: tuple[int, dict | list] | None = None,
) -> Result:
    """Check root and nested .trivyignore files against Trivy-specific register entries."""
    code, body = (
        tree_response
        if tree_response is not None
        else fetch(f"/repos/{repo}/git/trees/{urllib.parse.quote(branch, safe='')}?recursive=1")
    )
    paths = set()
    root_directory = False
    unread = []
    if code != 200 or not isinstance(body, dict) or not isinstance(body.get("tree"), list):
        unread.append(f"could not read repository tree (HTTP {code})")
    else:
        if body.get("truncated") is not False:
            unread.append("repository tree may be incomplete")
        for item in body["tree"]:
            path = item.get("path") if isinstance(item, dict) else None
            if not isinstance(path, str) or any(part in {"", ".", ".."} for part in path.split("/")):
                unread.append("invalid repository tree entry")
                continue
            if item.get("type") == "tree":
                root_directory |= path == ".trivyignore"
            elif path.rsplit("/", 1)[-1] == ".trivyignore":
                paths.add(path)
    problems = []
    for path in sorted(paths if root_directory else paths | {".trivyignore"}):
        code, file = fetch(f"/repos/{repo}/contents/{urllib.parse.quote(path)}")
        if code == 404 and path not in paths:
            continue
        text = contents_text(file, path) if code == 200 else None
        if text is None:
            unread.append(f"{shown(path)}: could not read file (HTTP {code})")
            continue
        # The first field is the ID. A line may also include an expiry or a comment.
        ids = {line.split()[0] for line in text.splitlines() if line.strip() and not line.lstrip().startswith("#")}
        if not ids:
            problems.append(f"{shown(path)}: no registered advisory")
            continue
        result = check_risk_exceptions(repo, {("trivy", advisory) for advisory in ids}, register)
        if result.status == FAIL:
            problems.append(f"{shown(path)}: {result.detail}")
    status = FAIL if problems else UNKNOWN if unread else PASS
    return Result(repo, "trivyignore", status, "; ".join(problems + unread) or "no unregistered Trivy exceptions")


def expiring_entries(register: list[dict], days: int, today: dt.date) -> list[dict]:
    """Register entries whose `review_by` is `days` or fewer days away, or already past.

    `today` is a parameter, never read from the clock here, so the answer is
    the same in a test as in a run. An entry with no usable date is returned
    too, as already due: a register nobody can read the expiry of is expired.
    """
    due = []
    for entry in register:
        review_by = entry.get("review_by")
        if not isinstance(review_by, dt.date):
            due.append({**entry, "days_left": None})
            continue
        left = (review_by - today).days
        if left <= days:
            due.append({**entry, "days_left": left})
    return sorted(due, key=lambda e: (e["days_left"] is None, e["days_left"] or 0, str(e.get("id"))))


def format_expiring(entries: list[dict]) -> list[str]:
    """One tab-separated line per entry: EXPIRING, id, review_by, days left, repos (comma-joined).

    The workflow that opens the issues reads these with `read`, so no field
    may hold a tab or a newline.
    """
    lines = []
    for e in entries:
        fields = [
            "EXPIRING",
            str(e.get("id", "?")),
            str(e.get("review_by", "unknown")),
            "unknown" if e["days_left"] is None else str(e["days_left"]),
            ",".join(str(r) for r in (e.get("repos") or [])),
        ]
        lines.append("\t".join(" ".join(f.split()) for f in fields))
    return lines


# The owner rule: a new release is held at least this many days before it is proposed.
MIN_COOLDOWN_DAYS = 7
# GitHub's list of ecosystems grows, so a name is checked for shape, not against a copy of that list.
ECOSYSTEM_NAME = re.compile(r"[a-z][a-z0-9-]{0,39}")
# The ecosystems Dependabot documents, for a note only: a name outside this set is reported beside a PASS and
# never fails, so a stale copy cannot fail a good repository. Add a name here when GitHub adds one.
KNOWN_ECOSYSTEMS = frozenset(
    "bazel bun bundler cargo composer conda devcontainers docker docker-compose dotnet-sdk elm github-actions "
    "gitsubmodule gomod gradle helm julia maven mix npm nuget opentofu pip pub rust-toolchain swift terraform uv "
    "vcpkg deno nix pre-commit sbt".split()
)
COOLDOWN_KEYS = ("default-days", "semver-major-days", "semver-minor-days", "semver-patch-days")


# Largest dependabot.yml read, and the deepest nesting accepted. The file comes from another repository, so it
# is semi-trusted input: bounded before and during the parse, and never echoed raw into the report.
MAX_DEPENDABOT_BYTES = 64 * 1024
MAX_YAML_DEPTH = 20
MAX_FIELD_CHARS = 100
COMPLEX = "<complex>"


class UnsafeYaml(Exception):
    """A YAML document that is refused rather than parsed: an alias, anchor, duplicate key, merge key or depth."""


def _safe_loader():
    import yaml

    class Loader(yaml.SafeLoader):
        depth = 0

        def compose_node(self, parent, index):
            if self.check_event(yaml.AliasEvent):
                raise UnsafeYaml("alias")
            if self.peek_event().anchor is not None:
                raise UnsafeYaml("anchor")
            self.depth += 1
            try:
                if self.depth > MAX_YAML_DEPTH:
                    raise UnsafeYaml("nesting")
                return super().compose_node(parent, index)
            finally:
                self.depth -= 1

        def construct_mapping(self, node, deep=False):
            seen = set()
            for key_node, _ in node.value:
                if key_node.tag == "tag:yaml.org,2002:merge":
                    raise UnsafeYaml("merge key")
                key = self.construct_object(key_node, deep=True)
                try:
                    duplicate = key in seen
                    seen.add(key)
                except TypeError:
                    raise UnsafeYaml("unhashable key") from None
                if duplicate:
                    raise UnsafeYaml("duplicate key")
            return super().construct_mapping(node, deep=deep)

    return Loader


def load_dependabot(raw: bytes) -> object:
    """Parse a fetched dependabot.yml; raise UnsafeYaml (or a parser error) for anything not plainly benign."""
    import yaml

    if len(raw) > MAX_DEPENDABOT_BYTES:
        raise UnsafeYaml("too large")
    return yaml.load(raw.decode(), Loader=_safe_loader())  # noqa: S506 - a SafeLoader subclass


def shown(value: object) -> str:
    """A value taken from a fetched file, made safe to print: str only, one line, no controls, no `::`."""
    if type(value) is not str:
        return COMPLEX
    text = "".join(ch if ch.isprintable() else " " for ch in value)
    text = " ".join(text.split()).replace("::", ": :")
    return text if len(text) <= MAX_FIELD_CHARS else COMPLEX


def one_line(text: str, limit: int = 1000) -> str:
    """Report text with no newline, control character or workflow command in it."""
    text = " ".join("".join(ch if ch.isprintable() else " " for ch in str(text)).split()).replace("::", ": :")
    return text if len(text) <= limit else text[: limit - 3] + "..."


def cooldown_problems(config: object) -> list[str]:
    """What is wrong with the cooldown of each update entry in a parsed dependabot.yml.

    An entry needs `default-days` of at least MIN_COOLDOWN_DAYS, and a
    `semver-*-days` override may not undercut it either: an override replaces
    the default for that kind of bump, so a short one is a short cooldown.
    """
    if not isinstance(config, dict):
        return ["dependabot.yml has no update entries"]
    updates = config.get("updates")
    if not isinstance(updates, list) or not updates:
        return ["dependabot.yml has no update entries"]
    problems = []
    seen: set[tuple[str, str]] = set()
    version = config.get("version")
    if type(version) is not int or version != 2:
        problems.append("dependabot.yml does not say `version: 2`")
    for index, entry in enumerate(updates):
        if not isinstance(entry, dict):
            problems.append(f"update entry #{index + 1} is not a mapping")
            continue
        ecosystem = entry.get("package-ecosystem")
        if type(ecosystem) is not str or not ECOSYSTEM_NAME.fullmatch(ecosystem):
            problems.append(f"update entry #{index + 1} has no valid package-ecosystem")
            continue
        where = entry.get("directory") if "directory" in entry else entry.get("directories", "/")
        label = f"{ecosystem} in {shown(where)}"
        cooldown = entry.get("cooldown")
        if not isinstance(cooldown, dict):
            problems.append(f"{label} has no cooldown")
            continue
        for key in COOLDOWN_KEYS:
            if key not in cooldown:
                continue
            value = cooldown[key]
            if isinstance(value, bool) or not isinstance(value, int):
                problems.append(f"{label}: cooldown {key} is not a whole number of days")
            elif value < MIN_COOLDOWN_DAYS:
                problems.append(f"{label}: cooldown {key} is {value}, under {MIN_COOLDOWN_DAYS}")
        if "default-days" not in cooldown:
            problems.append(f"{label}: cooldown has no default-days")
        if "exclude" in cooldown:
            exclude = cooldown["exclude"]
            if not _list_of_str(exclude):
                problems.append(f"{label}: cooldown exclude is not a list of names")
            elif exclude:
                problems.append(f"{label}: cooldown exclude exempts dependencies from the cooldown")
        if "include" in cooldown:
            include = cooldown["include"]
            if not _list_of_str(include):
                problems.append(f"{label}: cooldown include is not a list of names")
            elif include != ["*"]:
                problems.append(
                    f'{label}: cooldown include limits the cooldown to some dependencies; use ["*"] or omit it'
                )
        targets = _locations(entry)
        if targets is None:
            problems.append(f"{label}: needs exactly one of directory (a path) or directories (a list of paths)")
            targets = []
        for target in targets:
            if (ecosystem, target) in seen:
                problems.append(f"{ecosystem} in {shown(target)} is configured twice; GitHub rejects that")
            seen.add((ecosystem, target))
    return problems


def _locations(entry: dict) -> list[str] | None:
    """The paths one update entry covers, or None unless it has exactly one valid directory or directories."""
    if ("directory" in entry) == ("directories" in entry):
        return None
    if "directory" in entry:
        path = entry["directory"]
        return [path] if type(path) is str and path.strip() else None
    paths = entry["directories"]
    if not _list_of_str(paths) or not paths or any(not p.strip() for p in paths) or len(set(paths)) != len(paths):
        return None
    return list(paths)


def _list_of_str(value: object) -> bool:
    return type(value) is list and all(type(item) is str for item in value)


def unlisted_ecosystems(config: object) -> list[str]:
    """Ecosystem names that are well-formed but not in KNOWN_ECOSYSTEMS: a note, never a failure."""
    updates = config.get("updates") if isinstance(config, dict) else None
    names = {
        entry["package-ecosystem"]
        for entry in updates or []
        if isinstance(entry, dict)
        and type(entry.get("package-ecosystem")) is str
        and ECOSYSTEM_NAME.fullmatch(entry["package-ecosystem"])
    }
    return sorted(names - KNOWN_ECOSYSTEMS)


def plain_file_bytes(file: object, path: str) -> bytes | None:
    """The bytes of a Contents API answer that is the regular file asked for, whole; None for anything else.

    Not a symlink, submodule or directory; strict base64 (no ignored characters); and the decoded length
    equals the `size` the API reported, so a truncated read is refused. The caller parses these same bytes.
    """
    if not isinstance(file, dict):
        return None
    if file.get("type") != "file" or file.get("encoding") != "base64" or file.get("path") != path:
        return None
    content, size = file.get("content"), file.get("size")
    if type(content) is not str or type(size) is not int:
        return None
    try:
        raw = base64.b64decode(content.replace("\n", ""), validate=True)
    except ValueError:
        return None
    return raw if len(raw) == size else None


def contents_text(file: object, path: str) -> str | None:
    """The UTF-8 text of a Contents API answer that is the regular file `path`, whole; None for anything else.

    Every file the audit reads goes through this: a hostile or broken answer is "could not read", never an exception.
    """
    try:
        raw = plain_file_bytes(file, path)
        return None if raw is None else raw.decode("utf-8")
    except (ValueError, TypeError, UnicodeError, binascii.Error):
        return None


def check_dependabot(repo: str, fetch: Fetcher) -> Result:
    code, file = fetch(f"/repos/{repo}/contents/.github/dependabot.yml")
    if code == 404:
        return Result(repo, "dependabot-config", FAIL, "no .github/dependabot.yml")
    if code != 200:
        return Result(repo, "dependabot-config", UNKNOWN, unreadable(code, file))
    raw = plain_file_bytes(file, ".github/dependabot.yml")
    if raw is None:
        return Result(repo, "dependabot-config", UNKNOWN, "the contents answer is not a plain base64 file")
    try:
        import yaml  # noqa: F401
    except ImportError:
        sys.exit("reading dependabot.yml needs PyYAML: pip install -r requirements-dev.txt")
    try:
        config = load_dependabot(raw)
        problems = cooldown_problems(config)
    except Exception as err:  # a hostile or broken file is "could not tell", never a pass and never a crash
        return Result(repo, "dependabot-config", UNKNOWN, f"dependabot.yml was not read: {type(err).__name__}")
    if problems:
        return Result(
            repo,
            "dependabot-config",
            FAIL,
            "; ".join(problems) + f"; every ecosystem needs cooldown default-days of {MIN_COOLDOWN_DAYS} or more "
            "(examples/dependabot-template.yml)",
        )
    detail = f"every ecosystem holds a release at least {MIN_COOLDOWN_DAYS} days"
    if unlisted := unlisted_ecosystems(config):
        detail += f"; note: {', '.join(unlisted)} not in the known ecosystem list (KNOWN_ECOSYSTEMS)"
    return Result(repo, "dependabot-config", PASS, detail)


def check_pre_commit_hook(repo: str, fetch: Fetcher) -> Result:
    code, file = fetch(f"/repos/{repo}/contents/.githooks/pre-commit")
    if code == 404:
        return Result(repo, "pre-commit-hook", FAIL, "no .githooks/pre-commit")
    if code != 200:
        return Result(repo, "pre-commit-hook", UNKNOWN, unreadable(code, file))
    content = plain_file_bytes(file, ".githooks/pre-commit")
    if content is None:
        return Result(repo, "pre-commit-hook", UNKNOWN, "the contents answer is not a plain base64 file")
    if content != PRE_COMMIT_HOOK.read_bytes():
        return Result(repo, "pre-commit-hook", FAIL, ".githooks/pre-commit does not match the shared hook")
    return Result(repo, "pre-commit-hook", PASS, "present and byte-identical to the shared hook")


def universal_uv_lock(text: str) -> bool:
    """Whether a requirements file's header says `uv pip compile --universal` wrote it."""
    header = []
    for line in text.splitlines():
        if not line.startswith("#"):
            break
        header.append(line)
    head = "\n".join(header)
    return "autogenerated by uv" in head and "--universal" in head


def pip_updated_roots(config: object) -> bool:
    """Whether a parsed dependabot.yml has a `pip` update entry covering the repository root.

    Both `directory` and `directories` are read from the structure, so a flow list, a multiline list or a flow
    mapping cannot hide the root. An entry naming neither covers `/`, as Dependabot treats it.
    """
    updates = config.get("updates") if isinstance(config, dict) else None
    for entry in updates if isinstance(updates, list) else []:
        if not isinstance(entry, dict) or entry.get("package-ecosystem") != "pip":
            continue
        if "directories" in entry:
            places = entry["directories"] if isinstance(entry["directories"], list) else []
        else:
            places = [entry.get("directory", "/")]
        if any(place == "/" for place in places if type(place) is str):
            return True
    return False


def check_dependabot_ecosystem(repo: str, fetch: Fetcher) -> Result:
    """A lock compiled with `uv pip compile --universal` needs Dependabot's `uv` ecosystem."""
    name = "dependabot-ecosystem"
    locks = []
    for lock in ("requirements.txt", "requirements-dev.txt"):
        code, file = fetch(f"/repos/{repo}/contents/{lock}")
        if code == 404:
            continue
        if code != 200:
            return Result(repo, name, UNKNOWN, f"{lock}: {unreadable(code, file)}")
        text = contents_text(file, lock)
        if text is None:
            return Result(repo, name, UNKNOWN, f"{lock}: the contents answer is not a plain base64 UTF-8 file")
        if universal_uv_lock(text):
            locks.append(lock)
    if not locks:
        return Result(repo, name, PASS, "no uv --universal lock; nothing to match")
    code, file = fetch(f"/repos/{repo}/contents/.github/dependabot.yml")
    if code == 404:
        return Result(
            repo, name, FAIL, f"{locks[0]} is a uv --universal lock and there is no dependabot.yml to update it"
        )
    if code != 200:
        return Result(repo, name, UNKNOWN, unreadable(code, file))
    text = contents_text(file, ".github/dependabot.yml")
    if text is None:
        return Result(
            repo, name, UNKNOWN, ".github/dependabot.yml: the contents answer is not a plain base64 UTF-8 file"
        )
    try:
        updated = pip_updated_roots(load_dependabot(text.encode()))
    except Exception as err:  # an unreadable file is "could not tell", never a pass
        return Result(repo, name, UNKNOWN, f".github/dependabot.yml was not read: {type(err).__name__}")
    if updated:
        return Result(
            repo,
            name,
            FAIL,
            f"{locks[0]} is a uv --universal lock but dependabot.yml updates / with the pip ecosystem; "
            "the uv ecosystem is required, because pip re-resolves it for one interpreter and drops marker-gated lines",
        )
    return Result(repo, name, PASS, "the uv --universal lock is not updated by the pip ecosystem")


def check_doppler_variable(repo: str, fetch: Fetcher, reads_doppler: bool) -> Result:
    if not reads_doppler:
        return Result(repo, "doppler-identity", PASS, "no workflow reads DOPPLER_IDENTITY_ID; nothing to set")
    code, body = fetch(f"/repos/{repo}/actions/variables/DOPPLER_IDENTITY_ID")
    if code == 404:
        return Result(repo, "doppler-identity", FAIL, "repository variable DOPPLER_IDENTITY_ID is not set")
    if code != 200 or not isinstance(body, dict):
        return Result(repo, "doppler-identity", UNKNOWN, unreadable(code, body))
    value = str(body.get("value", ""))
    if re.fullmatch(r"[0-9a-fA-F-]{36}", value):
        return Result(repo, "doppler-identity", PASS, "DOPPLER_IDENTITY_ID is set")
    return Result(repo, "doppler-identity", FAIL, "DOPPLER_IDENTITY_ID is set but is not a UUID")


# --- open alerts age policy --------------------------------------------------

MAX_POLICY_BYTES = 16 * 1024
MAX_POLICY_DAYS = 3650
ALERT_SEVERITIES = ("critical", "high", "medium", "low")
FAIL_ALERT_SEVERITIES = ("critical", "high")
ALERT_PAGE_SIZE = 100
MAX_ALERT_PAGES = 10
MAX_LINK_HEADER_CHARS = 8192
MAX_CURSOR_CHARS = 512
REPO_SEGMENT = re.compile(r"^[A-Za-z0-9._-]{1,100}$")
ISO_TIMESTAMP = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|[+-]\d{2}:\d{2})$")
LINK_ENTRY = re.compile(r"<([^<>]+)>\s*;\s*([^,]*)")
NEXT_REL_HINT = re.compile(r'\brel\s*=\s*"?next"?\b', re.IGNORECASE)
CODE_SCANNING_RULE_SEVERITY = {
    "error": "high",
    "warning": "medium",
    "note": "low",
    "none": "low",
}
CLOSED_ALERT_STATES = frozenset({"dismissed", "fixed", "auto_dismissed"})


class SeverityPolicyError(ValueError):
    """baseline/severity-policy.yaml is missing, unreadable or violates its schema."""


@dataclass(frozen=True)
class SeverityPolicy:
    version: int
    critical: int
    high: int
    medium: int | None
    low: int | None

    @property
    def bounds_days(self) -> dict[str, int | None]:
        return {
            "critical": self.critical,
            "high": self.high,
            "medium": self.medium,
            "low": self.low,
        }


def _read_file_bytes_capped(
    path: Path,
    max_bytes: int,
    root: Path | None,
    error_cls: type[Exception],
    label: str,
) -> bytes:
    """Read a regular local file without following symlinks or blocking on FIFOs."""
    if not isinstance(path, Path) or "\x00" in os.fspath(path):
        raise error_cls(f"invalid {label} path")
    if ".." in path.parts:
        raise error_cls(f"{label} path may not contain parent traversal")

    dir_flags = os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0)
    file_flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    dir_fd: int | None = None
    leaf_fd: int | None = None
    try:
        if root is not None:
            if not isinstance(root, Path) or "\x00" in os.fspath(root) or ".." in root.parts:
                raise error_cls(f"invalid {label} root")
            if path.is_absolute():
                if path.parts[: len(root.parts)] != root.parts:
                    raise error_cls(f"{label} path escapes expected root")
                rel_parts = path.parts[len(root.parts) :]
            else:
                rel_parts = path.parts
            if not rel_parts or any(p in {"", ".", ".."} or "/" in p or "\\" in p for p in rel_parts):
                raise error_cls(f"invalid relative {label} path")
            dir_fd = os.open(os.fspath(root), dir_flags)
            for part in rel_parts[:-1]:
                next_fd = os.open(part, dir_flags, dir_fd=dir_fd)
                os.close(dir_fd)
                dir_fd = next_fd
            leaf_fd = os.open(rel_parts[-1], file_flags, dir_fd=dir_fd)
        else:
            abs_path = path if path.is_absolute() else Path.cwd() / path
            if any(part.is_symlink() for part in (*reversed(abs_path.parents), abs_path)):
                raise error_cls(f"{label} path contains a symlink")
            if not abs_path.name or abs_path.name in {".", ".."}:
                raise error_cls(f"invalid {label} file name")
            dir_fd = os.open(os.fspath(abs_path.parent), dir_flags)
            leaf_fd = os.open(abs_path.name, file_flags, dir_fd=dir_fd)

        st = os.fstat(leaf_fd)
        if not stat.S_ISREG(st.st_mode):
            raise error_cls(f"{label} path is not a regular file")
        if st.st_size > max_bytes:
            raise error_cls(f"{label} file too large")
        fd_to_wrap = leaf_fd
        leaf_fd = None
        with os.fdopen(fd_to_wrap, "rb") as handle:
            raw = handle.read(max_bytes + 1)
        if len(raw) > max_bytes:
            raise error_cls(f"{label} file too large")
        return raw
    except error_cls:
        raise
    except OSError:
        raise error_cls(f"cannot read {label} file") from None
    finally:
        if leaf_fd is not None:
            os.close(leaf_fd)
        if dir_fd is not None:
            os.close(dir_fd)


def _read_regular_file_capped(path: Path, max_bytes: int, root: Path | None = None) -> bytes:
    """Read a regular local policy file without following symlinks or blocking on FIFOs."""
    return _read_file_bytes_capped(path, max_bytes, root, SeverityPolicyError, "policy")


def _require_positive_bound(severity: str, value: object) -> int:
    if type(value) is not int or not 1 <= value <= MAX_POLICY_DAYS:
        raise SeverityPolicyError(f"{severity} bound must be an integer from 1 to {MAX_POLICY_DAYS}")
    return value


def _optional_positive_bound(severity: str, value: object) -> int | None:
    if value is None:
        return None
    if type(value) is not int or not 1 <= value <= MAX_POLICY_DAYS:
        raise SeverityPolicyError(f"{severity} bound must be null or an integer from 1 to {MAX_POLICY_DAYS}")
    return value


def load_severity_policy(path: Path | None = None, *, root: Path | None = None) -> SeverityPolicy:
    """Load and strictly validate baseline/severity-policy.yaml."""
    try:
        import yaml
    except ImportError:
        sys.exit("reading the severity policy needs PyYAML: pip install -r requirements-dev.txt")
    if path is None:
        path = SEVERITY_POLICY
        if root is None and path == REPO_ROOT / "baseline" / "severity-policy.yaml":
            root = REPO_ROOT
    raw = _read_regular_file_capped(path, MAX_POLICY_BYTES, root=root)
    if b"\x00" in raw:
        raise SeverityPolicyError("policy file contains NUL bytes")
    try:
        text = raw.decode("utf-8")
        if any(isinstance(t, (yaml.AliasToken, yaml.AnchorToken, yaml.TagToken)) for t in yaml.scan(text)):
            raise UnsafeYaml("disallowed YAML token")
        data = yaml.load(text, Loader=_safe_loader())  # noqa: S506 - a SafeLoader subclass
    except (UnicodeError, yaml.YAMLError, UnsafeYaml, RecursionError, OverflowError, ValueError, TypeError):
        raise SeverityPolicyError("invalid severity policy YAML") from None

    if not isinstance(data, dict) or not all(type(k) is str for k in data) or set(data) != {"version", "bounds_days"}:
        raise SeverityPolicyError("policy must define exactly version and bounds_days")
    version = data["version"]
    if type(version) is not int or version != 1:
        raise SeverityPolicyError("policy version must be 1")
    bounds = data["bounds_days"]
    if not isinstance(bounds, dict) or not all(type(k) is str for k in bounds) or set(bounds) != set(ALERT_SEVERITIES):
        raise SeverityPolicyError("bounds_days must define critical, high, medium and low")

    return SeverityPolicy(
        version=version,
        critical=_require_positive_bound("critical", bounds["critical"]),
        high=_require_positive_bound("high", bounds["high"]),
        medium=_optional_positive_bound("medium", bounds["medium"]),
        low=_optional_positive_bound("low", bounds["low"]),
    )


def _parse_alert_timestamp(value: object) -> dt.datetime | None:
    if type(value) is not str or not ISO_TIMESTAMP.fullmatch(value):
        return None
    try:
        parsed = dt.datetime.fromisoformat(value)
    except ValueError:
        return None
    if parsed.tzinfo is None:
        return None
    return parsed.astimezone(dt.UTC)


def _normalize_alert_severity(value: object) -> str | None:
    if type(value) is not str:
        return None
    sev = value.strip().lower()
    if sev == "moderate":
        return "medium"
    return sev if sev in ALERT_SEVERITIES else None


def _parse_alert_item(
    source: str,
    item: object,
    current: dt.datetime,
) -> tuple[bool, tuple[str, dt.datetime] | None]:
    """Parse one alert item into (ok, (severity, created_utc) or None when skipped)."""
    if not isinstance(item, dict):
        return False, None
    if "state" in item:
        state = item["state"]
        if type(state) is not str:
            return False, None
        state_norm = state.strip().lower()
        if state_norm in CLOSED_ALERT_STATES:
            return True, None
        if state_norm != "open":
            return False, None
    created = _parse_alert_timestamp(item.get("created_at"))
    if created is None or created > current + dt.timedelta(days=1):
        return False, None

    if source == "dependabot":
        advisory = item.get("security_advisory")
        if advisory is not None:
            if not isinstance(advisory, dict):
                return False, None
            raw_sev = advisory.get("severity")
            if raw_sev is not None:
                severity = _normalize_alert_severity(raw_sev)
                return (True, (severity, created)) if severity is not None else (False, None)
        vuln = item.get("security_vulnerability")
        if not isinstance(vuln, dict):
            return False, None
        severity = _normalize_alert_severity(vuln.get("severity"))
        return (True, (severity, created)) if severity is not None else (False, None)

    rule = item.get("rule")
    if not isinstance(rule, dict):
        return False, None
    sec_level = rule.get("security_severity_level")
    if sec_level is not None:
        severity = _normalize_alert_severity(sec_level)
        return (True, (severity, created)) if severity is not None else (False, None)
    rule_sev = rule.get("severity")
    if type(rule_sev) is str:
        mapped = CODE_SCANNING_RULE_SEVERITY.get(rule_sev.strip().lower())
        if mapped is not None:
            return True, (mapped, created)
    return False, None


def _next_alert_page(
    link: object,
    base_path: str,
    allow_page: bool,
    seen_cursors: set[str],
    seen_pages: set[int],
    current_page: int,
) -> tuple[str | None, str]:
    """Extract and validate a same-origin, same-path rel='next' alert page path from a Link header."""
    if not link:
        return None, ""
    if type(link) is not str or len(link) > MAX_LINK_HEADER_CHARS:
        return None, "invalid Link header"

    next_urls: list[str] = []
    for match in LINK_ENTRY.finditer(link):
        url, params = match.group(1).strip(), match.group(2)
        for param in params.split(";"):
            key, sep, raw_val = param.strip().partition("=")
            if sep and key.strip().lower() == "rel":
                rels = raw_val.strip().strip('"').lower().split()
                if "next" in rels:
                    next_urls.append(url)
                    break

    if len(next_urls) > 1:
        return None, "invalid Link header"
    if not next_urls:
        return (None, "invalid Link header") if NEXT_REL_HINT.search(link) else (None, "")

    parsed = urllib.parse.urlsplit(next_urls[0])
    api = urllib.parse.urlsplit(API)
    if (
        parsed.scheme != api.scheme
        or parsed.netloc.lower() != api.netloc.lower()
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment != ""
        or parsed.path.lower() != base_path.lower()
    ):
        return None, "invalid Link header"

    try:
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
    except ValueError:
        return None, "invalid Link header"
    if qs.get("state") != ["open"]:
        return None, "invalid Link header"

    if "after" in qs:
        if len(qs["after"]) != 1:
            return None, "invalid Link header"
        cursor = qs["after"][0]
        if not (1 <= len(cursor) <= MAX_CURSOR_CHARS) or not all(33 <= ord(ch) <= 126 for ch in cursor):
            return None, "invalid Link header"
        if cursor in seen_cursors:
            return None, "repeated pagination cursor"
        seen_cursors.add(cursor)
        return f"{base_path}?state=open&per_page={ALERT_PAGE_SIZE}&after={urllib.parse.quote(cursor, safe='')}", ""

    if allow_page and "page" in qs:
        if len(qs["page"]) != 1 or not re.fullmatch(r"[1-9][0-9]{0,5}", qs["page"][0]):
            return None, "invalid Link header"
        next_page = int(qs["page"][0])
        if next_page <= current_page or next_page in seen_pages:
            return None, "non-advancing pagination"
        seen_pages.add(next_page)
        return f"{base_path}?state=open&per_page={ALERT_PAGE_SIZE}&page={next_page}", ""

    return None, "invalid Link header"


def _fetch_with_optional_headers(fetch: Fetcher, path: str) -> tuple[int, dict | list, dict[str, str] | None]:
    with_headers = getattr(fetch, "with_headers", None)
    if callable(with_headers):
        code, body, headers = with_headers(path)
        norm = {str(k).lower(): str(v) for k, v in headers.items()} if isinstance(headers, dict) else {}
        return code, body, norm
    code, body = fetch(path)
    return code, body, None


def _read_alert_source(
    source: str,
    base_path: str,
    permission: str,
    allow_page: bool,
    fetch: Fetcher,
    current: dt.datetime,
) -> tuple[list[tuple[str, dt.datetime]], list[str]]:
    """Read bounded open alert pages for one source, returning parsed (severity, created_utc) pairs and unread notes."""
    items: list[tuple[str, dt.datetime]] = []
    unread: list[str] = []
    malformed = False
    seen_cursors: set[str] = set()
    seen_pages: set[int] = {1}
    path = f"{base_path}?state=open&per_page={ALERT_PAGE_SIZE}"

    for page_num in range(1, MAX_ALERT_PAGES + 1):
        code, body, headers = _fetch_with_optional_headers(fetch, path)
        if code != 200 or not isinstance(body, list):
            unread.append(f"{source}: HTTP {code}; needs {permission}")
            break
        if len(body) > ALERT_PAGE_SIZE:
            unread.append(f"{source}: unexpected page size")
            break
        for raw_item in body:
            ok, parsed = _parse_alert_item(source, raw_item, current)
            if not ok:
                malformed = True
            elif parsed is not None:
                items.append(parsed)

        next_path: str | None = None
        if headers is not None:
            next_path, link_err = _next_alert_page(
                headers.get("link", ""),
                base_path,
                allow_page,
                seen_cursors,
                seen_pages,
                page_num,
            )
            if link_err:
                unread.append(f"{source}: {link_err}")
                break

        if next_path is not None:
            if page_num == MAX_ALERT_PAGES:
                unread.append(f"{source}: alert list truncated after {MAX_ALERT_PAGES} pages")
                break
            path = next_path
        elif len(body) < ALERT_PAGE_SIZE:
            break
        elif allow_page and not seen_cursors and page_num < MAX_ALERT_PAGES:
            next_page = page_num + 1
            if next_page in seen_pages:
                unread.append(f"{source}: non-advancing pagination")
                break
            seen_pages.add(next_page)
            path = f"{base_path}?state=open&per_page={ALERT_PAGE_SIZE}&page={next_page}"
        else:
            unread.append(f"{source}: alert list truncated")
            break

    if malformed:
        unread.append(f"{source}: malformed alert payload")
    return items, unread


def check_open_alerts(
    repo: str,
    fetch: Fetcher,
    policy: SeverityPolicy | None = None,
    now: dt.datetime | None = None,
) -> Result:
    """Check open Dependabot and code-scanning alert ages against baseline/severity-policy.yaml (counts only)."""
    if policy is None:
        try:
            policy = load_severity_policy()
        except SeverityPolicyError as err:
            return Result(repo, "open-alerts", UNKNOWN, f"severity policy invalid: {err}")
    elif not isinstance(policy, SeverityPolicy):
        return Result(repo, "open-alerts", UNKNOWN, "severity policy invalid")

    current = _now() if now is None else now
    if not isinstance(current, dt.datetime) or current.tzinfo is None:
        return Result(repo, "open-alerts", UNKNOWN, "invalid audit timestamp")
    current = current.astimezone(dt.UTC)

    owner, sep, name = repo.partition("/")
    if (
        sep != "/"
        or "/" in name
        or not REPO_SEGMENT.fullmatch(owner)
        or not REPO_SEGMENT.fullmatch(name)
        or owner in {".", ".."}
        or name in {".", ".."}
    ):
        return Result(repo, "open-alerts", UNKNOWN, "invalid repository name")

    encoded_repo = f"{urllib.parse.quote(owner, safe='')}/{urllib.parse.quote(name, safe='')}"
    sources = (
        ("dependabot", f"/repos/{encoded_repo}/dependabot/alerts", "Dependabot alerts: read", False),
        ("code-scanning", f"/repos/{encoded_repo}/code-scanning/alerts", "Code scanning alerts: read", True),
    )

    all_items: list[tuple[str, dt.datetime]] = []
    unread: list[str] = []
    for source, base_path, permission, allow_page in sources:
        src_items, src_unread = _read_alert_source(source, base_path, permission, allow_page, fetch, current)
        all_items.extend(src_items)
        unread.extend(src_unread)

    open_counts = dict.fromkeys(ALERT_SEVERITIES, 0)
    overdue_counts = dict.fromkeys(ALERT_SEVERITIES, 0)
    bounds = policy.bounds_days
    for severity, created in all_items:
        open_counts[severity] += 1
        bound = bounds[severity]
        if bound is not None and (current - created) > dt.timedelta(days=bound):
            overdue_counts[severity] += 1

    fail_overdue = [
        f"{sev}={overdue_counts[sev]} (>{bounds[sev]}d)" for sev in FAIL_ALERT_SEVERITIES if overdue_counts[sev] > 0
    ]
    counts_summary = ", ".join(f"{sev}={open_counts[sev]}" for sev in ALERT_SEVERITIES)
    if unread:
        return Result(repo, "open-alerts", UNKNOWN, "; ".join(unread))
    if fail_overdue:
        detail = f"overdue open alerts: {', '.join(fail_overdue)}; open: {counts_summary}"
        return Result(repo, "open-alerts", FAIL, detail)

    bounds_desc = f"critical<={policy.critical}d, high<={policy.high}d"
    if sum(open_counts.values()) == 0:
        return Result(repo, "open-alerts", PASS, f"0 open alerts (bounds: {bounds_desc})")
    non_blocking_overdue = [
        f"{sev}={overdue_counts[sev]} (>{bounds[sev]}d)"
        for sev in ("medium", "low")
        if overdue_counts[sev] > 0 and bounds[sev] is not None
    ]
    note = f"; overdue non-blocking: {', '.join(non_blocking_overdue)}" if non_blocking_overdue else ""
    return Result(
        repo,
        "open-alerts",
        PASS,
        f"no overdue critical/high alerts (open: {counts_summary}{note}; bounds: {bounds_desc})",
    )


# --- dependency manifest pinning check --------------------------------------

MAX_MANIFEST_BYTES = 512 * 1024
MAX_LOCKFILE_BYTES = 2 * 1024 * 1024
MAX_MANIFEST_FILES = 100
MAX_PIN_PROBLEMS = 20
MAX_JSON_DEPTH = 32

REQUIREMENTS_FILE_RE = re.compile(r"requirements[^/]*\.txt")
PYTHON_LOCKFILE_NAMES = frozenset({"uv.lock", "poetry.lock", "pdm.lock", "Pipfile.lock"})
PYTHON_REQ_LOCK_NAMES = frozenset({"requirements.txt", "requirements-lock.txt"})
_PIP_NO_VALUE_OPTIONS = frozenset(
    {
        "--no-index",
        "--prefer-binary",
        "--require-hashes",
        "--no-deps",
        "--pre",
        "--no-build-isolation",
    }
)
_PIP_VALUE_OPTIONS = frozenset(
    {
        "-i",
        "--index-url",
        "--extra-index-url",
        "-f",
        "--find-links",
        "--trusted-host",
        "--only-binary",
        "--no-binary",
        "--use-feature",
        "--abi",
        "--platform",
        "--python-version",
        "--implementation",
        "-C",
        "--config-settings",
        "--global-option",
        "--install-option",
        "--build-option",
    }
)
_PIP_TRAILING_HASHES = re.compile(
    r"(?:\s+--hash=(?:sha256:[0-9a-fA-F]{64}|sha384:[0-9a-fA-F]{96}|sha512:[0-9a-fA-F]{128}))+$"
)
_PIP_SHA256_HASH = re.compile(r"--hash=sha256:[0-9a-fA-F]{64}(?:\s|$)")
_PIP_EXACT_PIN = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"(?:\s*\[\s*[A-Za-z0-9._-]+(?:\s*,\s*[A-Za-z0-9._-]+)*\s*\])?"
    r"\s*={2,3}\s*(?P<version>(?:\d+!)?[A-Za-z0-9][A-Za-z0-9._+-]*)$"
)
_PIP_LEADING_NAME = re.compile(r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)(?:\s|$|\[|[=<>!~;@])")
_PIP_NAME_AT_URL = re.compile(
    r"^(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"(?:\s*\[\s*[A-Za-z0-9._-]+(?:\s*,\s*[A-Za-z0-9._-]+)*\s*\])?\s*@\s*\S+$"
)
_PIP_DIRECT_URL = re.compile(
    r"^(?:(?P<name>[A-Za-z0-9](?:[A-Za-z0-9._-]*[A-Za-z0-9])?)"
    r"(?:\s*\[\s*[A-Za-z0-9._-]+(?:\s*,\s*[A-Za-z0-9._-]+)*\s*\])?\s*@\s*)?(?P<url>\S+)$"
)
_PIP_LOCAL_PATH = re.compile(r"^(?P<path>\.(?:/[^\s;\[]+)?)(?:\[[^\]]+\])?(?:\s*;.*)?$")
_PINNED_VCS_URL = re.compile(r"^git\+https://[^\s@#]+@[0-9a-f]{40}(?:#[^\s]+)?$")
_HTTPS_URL = re.compile(r"^https://[^\s]+$")
_REMOTE_SCHEME = re.compile(r"^(?:(?:https?|ftp|ssh):|git\+|hg\+|svn\+|bzr\+)", re.IGNORECASE)
_USERINFO_HINT = re.compile(r"[^\s/]+:[^\s/]+@")
_NPM_EXACT_SEMVER = re.compile(
    r"^(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)\.(?:0|[1-9]\d*)"
    r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
)
_NPM_PINNED_GIT = re.compile(r"^(?:git\+https://|github:)[^\s#]+#[0-9a-f]{40}$")
_POETRY_EXACT_VERSION = re.compile(r"^(?:==)?(?:\d+!)?[0-9][A-Za-z0-9._+-]*$")
_LOCK_GIT_SHA = re.compile(r"#[0-9a-f]{40}$")
_DOCKER_NAME = (
    r"(?:[A-Za-z0-9][A-Za-z0-9.-]*(?::[0-9]{1,5})?/)?"
    r"[A-Za-z0-9][A-Za-z0-9._-]*(?:/[A-Za-z0-9][A-Za-z0-9._-]*)*"
)
_DOCKER_IMAGE = re.compile(
    rf"^(?P<repo>{_DOCKER_NAME})"
    rf"(?::(?P<tag>[A-Za-z0-9_][A-Za-z0-9._-]{{0,127}}))?"
    rf"(?:@(?P<digest>sha256:[0-9a-f]{{64}}))?$"
)
_DOCKER_PARSER_DIRECTIVE = re.compile(r"^#\s*[A-Za-z]+\s*=.*$")
_DOCKER_ESCAPE_DIRECTIVE = re.compile(r"^#\s*escape\s*=\s*(\S+)\s*$", re.IGNORECASE)


class _MalformedManifest(ValueError):
    """A dependency manifest or lockfile could not be parsed cleanly and must report UNKNOWN."""


class _BoundedIssues:
    """Keep at most `limit` finding strings in memory while recording whether more exist."""

    def __init__(self, limit: int = MAX_PIN_PROBLEMS) -> None:
        self.limit = limit
        self.items: list[str] = []
        self.has_more = False

    def add(self, message: str) -> bool:
        """Record `message` if under cap; return False once full so callers can stop scanning early."""
        if len(self.items) < self.limit:
            self.items.append(message)
            return True
        self.has_more = True
        return False

    @property
    def is_full(self) -> bool:
        return len(self.items) >= self.limit

    def __bool__(self) -> bool:
        return bool(self.items) or self.has_more

    def format(self, label: str) -> list[str]:
        if self.has_more:
            return [*self.items, f"... and more {label}"]
        return list(self.items)


def _normalize_py_name(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _safe_spec_for_report(value: str) -> str:
    """Sanitize a requirement or image spec without leaking URL credentials, queries, or paths."""
    stripped = value.strip()
    if "://" in stripped or "?" in stripped or _USERINFO_HINT.search(stripped) or _REMOTE_SCHEME.match(stripped):
        match = _PIP_NAME_AT_URL.fullmatch(stripped)
        if match:
            return f"{shown(match.group('name'))} @ <url>"
        return "<url>"
    return shown(stripped)


def manifest_kind(path: str) -> str | None:
    """Return the manifest family for a repository path, or None if it is not a dependency manifest."""
    parts = path.split("/")
    name = parts[-1]
    lower = name.lower()
    parent_lower = parts[-2].lower() if len(parts) >= 2 else ""
    if REQUIREMENTS_FILE_RE.fullmatch(lower) or (parent_lower == "requirements" and lower.endswith(".txt")):
        return "requirements"
    if lower == "pyproject.toml":
        return "pyproject"
    if lower == "package.json":
        return "package-json"
    if (
        lower in {"dockerfile", "containerfile"}
        or lower.endswith((".dockerfile", ".containerfile"))
        or lower.startswith(("dockerfile.", "dockerfile-", "containerfile.", "containerfile-"))
    ):
        return "dockerfile"
    return None


def _strip_inline_comment(line: str) -> str:
    return re.split(r"(?:^|\s)#", line, maxsplit=1)[0].strip()


def _pinned_python_req_name(spec: str, *, has_sha256: bool = False) -> tuple[bool, str | None]:
    """Return (is_pinned, normalized_package_name_or_None) for a PEP 508 requirement string."""
    req_part = spec.split(";", 1)[0].strip()
    if not req_part:
        return False, None
    exact = _PIP_EXACT_PIN.fullmatch(req_part)
    if exact:
        return True, _normalize_py_name(exact.group("name"))
    if "@" in req_part or _REMOTE_SCHEME.match(req_part):
        match = _PIP_DIRECT_URL.fullmatch(req_part)
        if match:
            url = match.group("url")
            raw_name = match.group("name")
            norm = _normalize_py_name(raw_name) if raw_name else None
            if _PINNED_VCS_URL.fullmatch(url):
                return True, norm
            if has_sha256 and _HTTPS_URL.fullmatch(url):
                return True, norm
            return False, norm
    lead = _PIP_LEADING_NAME.match(req_part)
    return False, _normalize_py_name(lead.group("name")) if lead else None


def _extract_pip_flag_target(tokens: list[str], short_prefix: str) -> str | None:
    """Extract the single argument for `-r`/`-c`/`-e` or `--requirement`/`--constraint`/`--editable`."""
    first = tokens[0]
    if "=" in first:
        if len(tokens) != 1:
            return None
        _, _, value = first.partition("=")
        return value.strip() or None
    if short_prefix and first.startswith(short_prefix) and len(first) > len(short_prefix):
        if len(tokens) != 1:
            return None
        return first[len(short_prefix) :].strip() or None
    if len(tokens) == 2:
        return tokens[1].strip() or None
    return None


def _resolve_repo_relative(
    base_file: str,
    target: str,
    *,
    allow_root: bool = False,
    non_regular_paths: set[str] | None = None,
) -> str | None:
    """Resolve a relative path step-by-step from `base_file`; return None if it escapes or crosses symlinks."""
    if not target or target.startswith("/") or "\\" in target or "\x00" in target or "://" in target:
        return None
    blocked = non_regular_paths or set()
    parent = base_file.rpartition("/")[0]
    stack: list[str] = []
    if parent:
        for part in parent.split("/"):
            stack.append(part)
            if "/".join(stack) in blocked:
                return None
    for part in target.split("/"):
        if part in {"", "."}:
            continue
        if part == "..":
            if not stack:
                return None
            stack.pop()
            continue
        stack.append(part)
        if "/".join(stack) in blocked:
            return None
    if not stack:
        return "." if allow_root else None
    return "/".join(stack)


def _is_confined_local_editable(
    base_file: str,
    target: str,
    *,
    non_regular_paths: set[str] | None = None,
) -> bool:
    if _REMOTE_SCHEME.match(target) or "://" in target:
        return False
    raw_path = target.split("[", 1)[0]
    if not (raw_path in {".", ".."} or raw_path.startswith(("./", "../"))):
        return False
    return _resolve_repo_relative(base_file, raw_path, allow_root=True, non_regular_paths=non_regular_paths) is not None


def _iter_requirement_lines(text: str) -> Iterator[tuple[int, str]]:
    """Stream logical requirement lines lazily, joining trailing backslashes without materializing the full file."""
    parts: list[str] = []
    start = 0
    for number, raw_line in enumerate(io.StringIO(text), start=1):
        raw = raw_line.rstrip("\r\n")
        if not parts:
            stripped = raw.strip()
            if not stripped or stripped.startswith("#"):
                continue
            start = number
        elif not raw.strip():
            raise _MalformedManifest(f"line {start}: incomplete line continuation")
        if raw.endswith("\\"):
            parts.append(raw[:-1])
            continue
        parts.append(raw)
        yield start, "".join(parts).strip()
        parts.clear()
    if parts:
        raise _MalformedManifest(f"line {start}: incomplete line continuation")


def requirements_pin_problems(
    path: str,
    text: str,
    *,
    checked_req_paths: set[str] | None = None,
    issues: _BoundedIssues | None = None,
    non_regular_paths: set[str] | None = None,
) -> tuple[list[str], set[str]]:
    """Return (problems, pinned_names) for a pip requirements file; raise _MalformedManifest on syntax errors."""
    if "\x00" in text:
        raise _MalformedManifest("NUL byte")

    sink = issues if issues is not None else _BoundedIssues()
    before_count = len(sink.items)
    had_problem = False
    pinned_names: set[str] = set()
    label = shown(path)
    for line_no, logical in _iter_requirement_lines(text):
        cleaned = _strip_inline_comment(logical)
        if not cleaned:
            continue
        if cleaned.startswith("-"):
            tokens = cleaned.split()
            flag = tokens[0]
            flag_name = flag.split("=", 1)[0]
            if flag_name in {"-r", "--requirement"} or (flag.startswith("-r") and not flag.startswith("--")):
                target = _extract_pip_flag_target(tokens, "-r")
                if not target:
                    raise _MalformedManifest(f"line {line_no}: missing include path")
                if _REMOTE_SCHEME.match(target) or "://" in target:
                    had_problem = True
                    if not sink.add(f"{label}:{line_no}: remote requirements include is not pinned"):
                        break
                    continue
                resolved = _resolve_repo_relative(path, target, non_regular_paths=non_regular_paths)
                if resolved is None:
                    had_problem = True
                    if not sink.add(f"{label}:{line_no}: invalid requirements include {_safe_spec_for_report(target)}"):
                        break
                    continue
                if checked_req_paths is not None:
                    if resolved not in checked_req_paths:
                        had_problem = True
                        if not sink.add(
                            f"{label}:{line_no}: included file {_safe_spec_for_report(resolved)} "
                            "is not a checked requirements manifest"
                        ):
                            break
                elif manifest_kind(resolved) != "requirements":
                    had_problem = True
                    if not sink.add(
                        f"{label}:{line_no}: included file {_safe_spec_for_report(resolved)} "
                        "is not a checked requirements manifest"
                    ):
                        break
                continue
            if flag_name in {"-c", "--constraint"} or (flag.startswith("-c") and not flag.startswith("--")):
                target = _extract_pip_flag_target(tokens, "-c")
                if not target:
                    raise _MalformedManifest(f"line {line_no}: missing constraint path")
                if _REMOTE_SCHEME.match(target) or "://" in target:
                    had_problem = True
                    if not sink.add(f"{label}:{line_no}: remote constraint include is not pinned"):
                        break
                continue
            if flag_name in {"-e", "--editable"} or (flag.startswith("-e") and not flag.startswith("--")):
                target = _extract_pip_flag_target(tokens, "-e")
                if not target:
                    raise _MalformedManifest(f"line {line_no}: missing editable target")
                if _is_confined_local_editable(
                    path, target, non_regular_paths=non_regular_paths
                ) or _PINNED_VCS_URL.fullmatch(target):
                    continue
                had_problem = True
                if not sink.add(
                    f"{label}:{line_no}: editable requirement {_safe_spec_for_report(target)} is not pinned"
                ):
                    break
                continue
            if flag_name in _PIP_NO_VALUE_OPTIONS:
                if len(tokens) != 1 or "=" in flag:
                    raise _MalformedManifest(f"line {line_no}: unexpected arguments on pip option")
                continue
            if flag_name in _PIP_VALUE_OPTIONS:
                if ("=" in flag and len(tokens) == 1) or ("=" not in flag and len(tokens) == 2):
                    continue
                raise _MalformedManifest(f"line {line_no}: unexpected arguments on pip option")
            raise _MalformedManifest(f"line {line_no}: unexpected pip option")

        local_match = _PIP_LOCAL_PATH.fullmatch(cleaned)
        if local_match:
            if (
                _resolve_repo_relative(
                    path, local_match.group("path"), allow_root=True, non_regular_paths=non_regular_paths
                )
                is not None
            ):
                continue
            had_problem = True
            if not sink.add(f"{label}:{line_no}: local requirement escapes repository"):
                break
            continue
        hash_match = _PIP_TRAILING_HASHES.search(cleaned)
        has_sha256 = bool(hash_match and _PIP_SHA256_HASH.search(hash_match.group(0)))
        without_hashes = cleaned[: hash_match.start()].strip() if hash_match else cleaned
        pinned, norm_name = _pinned_python_req_name(without_hashes, has_sha256=has_sha256)
        if pinned:
            if norm_name is not None:
                pinned_names.add(norm_name)
        else:
            had_problem = True
            raw_spec = without_hashes.split(";", 1)[0].strip()
            if not sink.add(f"{label}:{line_no}: unpinned requirement {_safe_spec_for_report(raw_spec)}"):
                break
    return sink.items[before_count:], set() if had_problem else pinned_names


def _poetry_spec_status(
    base_file: str,
    spec: object,
    *,
    non_regular_paths: set[str] | None = None,
) -> str:
    """Return 'pinned', 'unpinned', 'always_fail', or 'escape' for a Poetry dependency specification."""
    if type(spec) is str:
        return "pinned" if _POETRY_EXACT_VERSION.fullmatch(spec.strip()) is not None else "unpinned"
    if isinstance(spec, dict):
        if "git" in spec:
            rev = spec.get("rev")
            return "pinned" if (type(rev) is str and SHA.fullmatch(rev) is not None) else "always_fail"
        if "url" in spec:
            return "always_fail"
        if "path" in spec:
            raw_path = spec["path"]
            if type(raw_path) is not str or not raw_path.strip():
                raise _MalformedManifest("invalid poetry path specification")
            if (
                _resolve_repo_relative(
                    base_file, raw_path.strip(), allow_root=True, non_regular_paths=non_regular_paths
                )
                is None
            ):
                return "escape"
            return "pinned"
        version = spec.get("version")
        return "pinned" if (type(version) is str and _POETRY_EXACT_VERSION.fullmatch(version.strip())) else "unpinned"
    if isinstance(spec, list) and spec:
        statuses = [_poetry_spec_status(base_file, item, non_regular_paths=non_regular_paths) for item in spec]
        if "escape" in statuses:
            return "escape"
        if "always_fail" in statuses:
            return "always_fail"
        return "pinned" if all(s == "pinned" for s in statuses) else "unpinned"
    raise _MalformedManifest("invalid poetry dependency specification")


def _pyproject_unpinned_entries(
    path: str,
    text: str,
    *,
    non_regular_paths: set[str] | None = None,
) -> tuple[list[str], list[tuple[str, str | None]]]:
    """Parse pyproject.toml; return (always_fail_problems, [(problem_msg, normalized_pkg_name_or_None)])."""
    if "\x00" in text:
        raise _MalformedManifest("NUL byte")
    try:
        data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError) as err:
        raise _MalformedManifest(type(err).__name__) from None
    if not isinstance(data, dict):
        raise _MalformedManifest("root is not a table")

    always_fail: list[str] = []
    unpinned: list[tuple[str, str | None]] = []
    label = shown(path)

    def record_pep508(section_label: str, item: str) -> None:
        req_part = item.split(";", 1)[0].strip()
        pinned, norm_name = _pinned_python_req_name(item)
        if pinned:
            return
        msg = f"{label}: {section_label} unpinned ({_safe_spec_for_report(item)})"
        if "@" in req_part or _REMOTE_SCHEME.match(req_part):
            always_fail.append(msg)
        else:
            unpinned.append((msg, norm_name))

    project = data.get("project")
    if project is not None:
        if not isinstance(project, dict):
            raise _MalformedManifest("project is not a table")
        deps = project.get("dependencies")
        if deps is not None:
            if not _list_of_str(deps):
                raise _MalformedManifest("project.dependencies is not a list of strings")
            for item in deps:
                record_pep508("project.dependencies", item)
        opt_deps = project.get("optional-dependencies")
        if opt_deps is not None:
            if not isinstance(opt_deps, dict):
                raise _MalformedManifest("project.optional-dependencies is not a table")
            for group, items in opt_deps.items():
                if not isinstance(group, str) or not _list_of_str(items):
                    raise _MalformedManifest("project.optional-dependencies group is not a list of strings")
                for item in items:
                    record_pep508(f"project.optional-dependencies.{_safe_spec_for_report(group)}", item)

    dep_groups = data.get("dependency-groups")
    if dep_groups is not None:
        if not isinstance(dep_groups, dict):
            raise _MalformedManifest("dependency-groups is not a table")
        for group, items in dep_groups.items():
            if not isinstance(group, str) or not isinstance(items, list):
                raise _MalformedManifest("dependency-groups entry is not a list")
            for item in items:
                if type(item) is str:
                    record_pep508(f"dependency-groups.{_safe_spec_for_report(group)}", item)
                elif isinstance(item, dict) and set(item) == {"include-group"} and type(item["include-group"]) is str:
                    continue
                else:
                    raise _MalformedManifest("dependency-groups item is invalid")

    tool = data.get("tool")
    if tool is not None:
        if not isinstance(tool, dict):
            raise _MalformedManifest("tool is not a table")
        poetry = tool.get("poetry")
        if poetry is not None:
            if not isinstance(poetry, dict):
                raise _MalformedManifest("tool.poetry is not a table")
            poetry_tables: list[tuple[str, object]] = [
                ("tool.poetry.dependencies", poetry.get("dependencies")),
                ("tool.poetry.dev-dependencies", poetry.get("dev-dependencies")),
            ]
            poetry_groups = poetry.get("group")
            if poetry_groups is not None:
                if not isinstance(poetry_groups, dict):
                    raise _MalformedManifest("tool.poetry.group is not a table")
                for group_name, group_val in poetry_groups.items():
                    if not isinstance(group_name, str) or not isinstance(group_val, dict):
                        raise _MalformedManifest("tool.poetry.group entry is not a table")
                    poetry_tables.append(
                        (
                            f"tool.poetry.group.{_safe_spec_for_report(group_name)}.dependencies",
                            group_val.get("dependencies"),
                        )
                    )
            for table_name, table in poetry_tables:
                if table is None:
                    continue
                if not isinstance(table, dict):
                    raise _MalformedManifest(f"{table_name} is not a table")
                for pkg, spec in table.items():
                    if not isinstance(pkg, str):
                        raise _MalformedManifest(f"{table_name} has non-string key")
                    if pkg.lower() == "python":
                        continue
                    status = _poetry_spec_status(path, spec, non_regular_paths=non_regular_paths)
                    safe_pkg = _safe_spec_for_report(pkg)
                    if status == "escape":
                        always_fail.append(f"{label}: {table_name}.{safe_pkg} path escapes repository")
                    elif status == "always_fail":
                        always_fail.append(f"{label}: {table_name}.{safe_pkg} is unpinned")
                    elif status == "unpinned":
                        unpinned.append((f"{label}: {table_name}.{safe_pkg} is unpinned", _normalize_py_name(pkg)))
    return always_fail, unpinned


def _parse_python_lockfile(filename: str, text: str) -> set[str]:
    """Parse uv.lock, poetry.lock, pdm.lock, or Pipfile.lock and return normalized pinned package names."""
    if "\x00" in text:
        raise _MalformedManifest("NUL byte")
    pinned: set[str] = set()
    if filename == "Pipfile.lock":
        data = _load_json_strict(text)
        if not isinstance(data, dict) or not isinstance(data.get("_meta"), dict):
            raise _MalformedManifest("Pipfile.lock missing _meta object")
        has_section = False
        for section in ("default", "develop"):
            entries = data.get(section)
            if entries is None:
                continue
            if not isinstance(entries, dict):
                raise _MalformedManifest(f"Pipfile.lock {section} is not an object")
            has_section = True
            for pkg, spec in entries.items():
                if not isinstance(pkg, str) or not isinstance(spec, dict):
                    raise _MalformedManifest(f"Pipfile.lock {section} has invalid entry")
                ver = spec.get("version")
                ref = spec.get("ref")
                if (type(ver) is str and _PIP_EXACT_PIN.fullmatch(f"x{ver.strip()}")) or (
                    "git" in spec and type(ref) is str and SHA.fullmatch(ref)
                ):
                    pinned.add(_normalize_py_name(pkg))
        if not has_section:
            raise _MalformedManifest("Pipfile.lock has no dependency sections")
        return pinned

    try:
        toml_data = tomllib.loads(text)
    except (tomllib.TOMLDecodeError, ValueError, RecursionError) as err:
        raise _MalformedManifest(type(err).__name__) from None
    if not isinstance(toml_data, dict):
        raise _MalformedManifest("lockfile root is not a table")

    if filename == "uv.lock":
        if type(toml_data.get("version")) is not int:
            raise _MalformedManifest("uv.lock missing integer version")
    elif filename in {"poetry.lock", "pdm.lock"}:
        if not isinstance(toml_data.get("metadata"), dict):
            raise _MalformedManifest(f"{filename} missing metadata table")
    else:
        raise _MalformedManifest("unsupported lockfile")

    packages = toml_data.get("package")
    if not isinstance(packages, list) or not packages:
        raise _MalformedManifest(f"{filename} has no package entries")

    for entry in packages:
        if not isinstance(entry, dict):
            raise _MalformedManifest(f"{filename} package entry is not a table")
        name = entry.get("name")
        if type(name) is not str or not name.strip():
            raise _MalformedManifest(f"{filename} package entry missing name")
        version = entry.get("version")
        source = entry.get("source")
        if filename == "uv.lock" and isinstance(source, dict) and "git" in source:
            git_src = source.get("git")
            if type(git_src) is str and _LOCK_GIT_SHA.search(git_src):
                pinned.add(_normalize_py_name(name))
            continue
        if filename == "poetry.lock" and isinstance(source, dict) and source.get("type") == "git":
            resolved_ref = source.get("resolved_reference")
            if type(resolved_ref) is str and SHA.fullmatch(resolved_ref):
                pinned.add(_normalize_py_name(name))
            continue
        if filename == "pdm.lock" and "git" in entry:
            rev = entry.get("revision")
            if type(rev) is str and SHA.fullmatch(rev):
                pinned.add(_normalize_py_name(name))
            continue
        if type(version) is str and _POETRY_EXACT_VERSION.fullmatch(version.strip()):
            pinned.add(_normalize_py_name(name))
    return pinned


def _reject_json_constant(token: str) -> Any:
    raise _MalformedManifest(f"invalid JSON constant {token}")


def _check_json_depth(text: str, max_depth: int = MAX_JSON_DEPTH) -> None:
    """Fail closed before json.loads if JSON container nesting exceeds max_depth."""
    depth = 0
    in_string = False
    escaped = False
    for ch in text:
        if in_string:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_string = False
            continue
        if ch == '"':
            in_string = True
        elif ch in "{[":
            depth += 1
            if depth > max_depth:
                raise _MalformedManifest("excessive JSON nesting")
        elif ch in "}]":
            depth = max(0, depth - 1)


def _load_json_strict(text: str) -> object:
    """Parse JSON while rejecting duplicate keys, non-standard constants, and excessive nesting."""
    if "\x00" in text:
        raise _MalformedManifest("NUL byte")
    _check_json_depth(text)

    def no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
        out: dict[str, object] = {}
        for key, value in pairs:
            if key in out:
                raise _MalformedManifest("duplicate JSON key")
            out[key] = value
        return out

    try:
        return json.loads(text, object_pairs_hook=no_duplicates, parse_constant=_reject_json_constant)
    except _MalformedManifest:
        raise
    except (json.JSONDecodeError, ValueError, RecursionError) as err:
        raise _MalformedManifest(type(err).__name__) from None


def _is_pinned_npm_spec(
    base_file: str,
    spec: str,
    *,
    non_regular_paths: set[str] | None = None,
) -> bool:
    """True when a package.json version is exact SemVer, npm: exact alias, 40-hex git SHA, or confined file:."""
    value = spec.strip()
    if not value:
        return False
    if _NPM_EXACT_SEMVER.fullmatch(value):
        return True
    if value.startswith("npm:"):
        rest = value[4:]
        name, sep, version = rest.rpartition("@")
        return bool(sep and name and _NPM_EXACT_SEMVER.fullmatch(version))
    if _NPM_PINNED_GIT.fullmatch(value):
        return True
    if value.startswith("file:"):
        return (
            _resolve_repo_relative(base_file, value[5:], allow_root=True, non_regular_paths=non_regular_paths)
            is not None
        )
    return False


def package_json_pin_problems(
    path: str,
    text: str,
    *,
    issues: _BoundedIssues | None = None,
    non_regular_paths: set[str] | None = None,
) -> list[str]:
    """Return unpinned dependency problems for a package.json; raise _MalformedManifest on parse/schema errors."""
    data = _load_json_strict(text)
    if not isinstance(data, dict):
        raise _MalformedManifest("root is not a JSON object")
    sink = issues if issues is not None else _BoundedIssues()
    before_count = len(sink.items)
    label = shown(path)
    for section in ("dependencies", "devDependencies", "optionalDependencies"):
        mapping = data.get(section)
        if mapping is None:
            continue
        if not isinstance(mapping, dict):
            raise _MalformedManifest(f"{section} is not an object")
        for pkg, spec in mapping.items():
            if not isinstance(pkg, str):
                raise _MalformedManifest(f"{section} has non-string key")
            safe_pkg = _safe_spec_for_report(pkg)
            if type(spec) is not str:
                if not sink.add(f"{label}: {section}.{safe_pkg} has non-string version"):
                    return sink.items[before_count:]
            elif not _is_pinned_npm_spec(path, spec, non_regular_paths=non_regular_paths) and not sink.add(
                f"{label}: {section}.{safe_pkg} is unpinned ({_safe_spec_for_report(spec)})"
            ):
                return sink.items[before_count:]
    return sink.items[before_count:]


def _iter_docker_logical_lines(text: str) -> Iterator[tuple[int, str]]:
    """Stream Dockerfile instructions lazily, joining continuations and rejecting unsupported escape directives."""
    pending = ""
    start = 0
    in_directives = True
    for number, raw_line in enumerate(io.StringIO(text), start=1):
        line = raw_line.strip()
        if in_directives:
            if _DOCKER_PARSER_DIRECTIVE.fullmatch(line):
                directive = _DOCKER_ESCAPE_DIRECTIVE.fullmatch(line)
                if directive and directive.group(1) != "\\":
                    raise _MalformedManifest("unsupported Dockerfile escape directive")
                continue
            in_directives = False
        if line.startswith("#"):
            continue
        if not pending:
            start = number
        if line.endswith("\\"):
            pending += line[:-1] + " "
            continue
        full = (pending + line).strip()
        pending = ""
        if full:
            yield start, full
    if pending.strip():
        raise _MalformedManifest(f"line {start}: incomplete line continuation")


def _check_docker_external_ref(
    label: str,
    line_no: int,
    raw_ref: str,
    stages: set[str],
    stage_count: int,
    *,
    allow_scratch: bool,
    allow_stage_index: bool,
) -> str | None:
    if "$" in raw_ref:
        return f"{label}:{line_no}: image reference uses a build-time variable and is not immutably pinned"
    if allow_stage_index and raw_ref.isdigit() and int(raw_ref) < stage_count:
        return None
    if raw_ref.lower() in stages or (allow_scratch and raw_ref.lower() == "scratch"):
        return None
    match = _DOCKER_IMAGE.fullmatch(raw_ref)
    if not match:
        return f"{label}:{line_no}: {_safe_spec_for_report(raw_ref)} is not a valid digest-pinned image reference"
    if not match["digest"]:
        return f"{label}:{line_no}: {_safe_spec_for_report(raw_ref)} is not pinned by digest (@sha256:...)"
    return None


def dockerfile_pin_problems(path: str, text: str, *, issues: _BoundedIssues | None = None) -> list[str]:
    """Return unpinned image reference problems for a Dockerfile/Containerfile."""
    if "\x00" in text:
        raise _MalformedManifest("NUL byte")
    sink = issues if issues is not None else _BoundedIssues()
    before_count = len(sink.items)
    stages: set[str] = set()
    stage_count = 0
    seen_from = False
    label = shown(path)
    for number, line in _iter_docker_logical_lines(text):
        parts = line.split(None, 1)
        instruction = parts[0].upper()
        rest = parts[1] if len(parts) > 1 else ""
        is_onbuild = False
        while instruction == "ONBUILD":
            if not rest:
                raise _MalformedManifest(f"line {number}: bare ONBUILD instruction")
            is_onbuild = True
            parts = rest.split(None, 1)
            instruction = parts[0].upper()
            rest = parts[1] if len(parts) > 1 else ""
        if instruction == "FROM":
            if is_onbuild:
                raise _MalformedManifest(f"line {number}: invalid ONBUILD FROM instruction")
            seen_from = True
            tokens = rest.split()
            while tokens and tokens[0].startswith("--"):
                tokens.pop(0)
            if not tokens:
                raise _MalformedManifest(f"line {number}: FROM names no image")
            raw_image = tokens[0]
            new_stage: str | None = None
            if len(tokens) == 3 and tokens[1].upper() == "AS":
                new_stage = tokens[2].lower()
            elif len(tokens) != 1:
                raise _MalformedManifest(f"line {number}: malformed FROM instruction")
            problem = _check_docker_external_ref(
                label,
                number,
                raw_image,
                stages,
                stage_count,
                allow_scratch=True,
                allow_stage_index=False,
            )
            if problem and not sink.add(problem):
                return sink.items[before_count:]
            stage_count += 1
            if new_stage is not None:
                stages.add(new_stage)
            continue
        if instruction == "COPY":
            copy_stages = set() if is_onbuild else stages
            copy_stage_count = 0 if is_onbuild else stage_count
            for token in rest.split():
                if not token.startswith("--"):
                    break
                if token.lower().startswith("--from="):
                    from_val = token.split("=", 1)[1]
                    if not from_val:
                        raise _MalformedManifest(f"line {number}: empty COPY --from")
                    problem = _check_docker_external_ref(
                        label,
                        number,
                        from_val,
                        copy_stages,
                        copy_stage_count,
                        allow_scratch=False,
                        allow_stage_index=not is_onbuild,
                    )
                    if problem and not sink.add(problem):
                        return sink.items[before_count:]
            continue
        if instruction == "RUN":
            run_stages = set() if is_onbuild else stages
            run_stage_count = 0 if is_onbuild else stage_count
            for token in rest.split():
                if not token.startswith("--"):
                    break
                if token.lower().startswith("--mount="):
                    mount_spec = token.split("=", 1)[1]
                    for part in mount_spec.split(","):
                        key, sep, val = part.partition("=")
                        if sep and key.lower() == "from":
                            if not val:
                                raise _MalformedManifest(f"line {number}: empty RUN --mount from")
                            problem = _check_docker_external_ref(
                                label,
                                number,
                                val,
                                run_stages,
                                run_stage_count,
                                allow_scratch=False,
                                allow_stage_index=not is_onbuild,
                            )
                            if problem and not sink.add(problem):
                                return sink.items[before_count:]
    if not seen_from:
        raise _MalformedManifest("no FROM instruction")
    return sink.items[before_count:]


def _fetch_verified_tree_text(
    repo: str,
    fetch: Fetcher,
    branch: str,
    path: str,
    expected_sha: str,
    expected_size: int,
    max_bytes: int,
) -> tuple[str | None, str]:
    """Fetch a repository file at `branch`, verifying base64, size cap, UTF-8, and tree blob sha/size."""
    ref_q = urllib.parse.quote(branch, safe="")
    f_code, file = fetch(f"/repos/{repo}/contents/{urllib.parse.quote(path)}?ref={ref_q}")
    if f_code != 200:
        return None, f"{shown(path)}: could not read file (HTTP {f_code})"
    raw = plain_file_bytes(file, path)
    if raw is None:
        return None, f"{shown(path)}: the contents answer is not a plain base64 file"
    if len(raw) > max_bytes:
        return None, f"{shown(path)}: file exceeds {max_bytes} bytes"
    if b"\x00" in raw:
        return None, f"{shown(path)}: file contains NUL bytes"
    file_sha = file.get("sha") if isinstance(file, dict) else None
    if type(file_sha) is not str or file_sha != expected_sha or len(raw) != expected_size:
        return None, f"{shown(path)}: file contents changed since repository tree snapshot"
    try:
        return raw.decode("utf-8"), ""
    except UnicodeError:
        return None, f"{shown(path)}: file is not valid UTF-8"


def check_dependencies_pinned(
    repo: str,
    fetch: Fetcher,
    branch: str,
    *,
    tree_response: tuple[int, dict | list] | None = None,
) -> Result:
    """Verify dependency manifests in the repository pin exact versions or immutable digests."""
    check = "dependencies-pinned"
    code, body = (
        tree_response
        if tree_response is not None
        else fetch(f"/repos/{repo}/git/trees/{urllib.parse.quote(branch, safe='')}?recursive=1")
    )
    if code != 200 or not isinstance(body, dict) or not isinstance(body.get("tree"), list):
        return Result(repo, check, UNKNOWN, f"could not read repository tree (HTTP {code})")

    unread = _BoundedIssues()
    problems = _BoundedIssues()
    if body.get("truncated") is not False:
        unread.add("repository tree may be incomplete")

    manifests: dict[str, tuple[str, str, int]] = {}  # path -> (kind, blob_sha, size)
    sibling_lockfiles: dict[str, list[tuple[str, str, int]]] = {}  # dir -> [(path, blob_sha, size)]
    seen_tree_paths: set[str] = set()
    non_regular_paths: set[str] = set()
    for item in body["tree"]:
        if not isinstance(item, dict):
            unread.add("invalid repository tree entry")
            continue
        path = item.get("path")
        if (
            type(path) is not str
            or not path
            or "\x00" in path
            or "\\" in path
            or any(part in {"", ".", ".."} for part in path.split("/"))
        ):
            unread.add("invalid repository tree entry")
            continue
        if path in seen_tree_paths:
            unread.add(f"{shown(path)}: duplicate path in repository tree")
            continue
        seen_tree_paths.add(path)
        item_type = item.get("type")
        kind = manifest_kind(path)
        parent_dir, _, basename = path.rpartition("/")
        is_lockfile_name = basename in PYTHON_LOCKFILE_NAMES
        if item_type == "tree":
            tree_mode = item.get("mode")
            if tree_mode != "040000":
                non_regular_paths.add(path)
                unread.add(f"{shown(path)}: missing or invalid directory mode in repository tree")
            if kind is not None:
                unread.add(f"{shown(path)}: manifest is not a regular file")
            elif is_lockfile_name:
                unread.add(f"{shown(path)}: lockfile is not a regular file")
            continue
        if item_type == "commit":
            non_regular_paths.add(path)
            if kind is not None or is_lockfile_name:
                unread.add(f"{shown(path)}: manifest is not a regular file")
            continue
        if item_type != "blob":
            non_regular_paths.add(path)
            unread.add(f"{shown(path)}: missing or unexpected tree entry type")
            continue
        mode = item.get("mode")
        if type(mode) is not str:
            non_regular_paths.add(path)
            unread.add(f"{shown(path)}: missing or invalid file mode in repository tree")
            continue
        size = item.get("size")
        if type(size) is not int or size < 0:
            unread.add(f"{shown(path)}: missing or invalid file size in repository tree")
            continue
        blob_sha = item.get("sha")
        if type(blob_sha) is not str or not SHA.fullmatch(blob_sha):
            unread.add(f"{shown(path)}: missing or invalid blob sha in repository tree")
            continue
        is_regular = mode in {"100644", "100755"}
        if not is_regular:
            non_regular_paths.add(path)
        if is_lockfile_name:
            if not is_regular:
                unread.add(f"{shown(path)}: lockfile is not a regular file")
            elif size == 0:
                unread.add(f"{shown(path)}: empty lockfile")
            else:
                sibling_lockfiles.setdefault(parent_dir, []).append((path, blob_sha, size))
        if kind is None:
            continue
        if not is_regular:
            unread.add(f"{shown(path)}: manifest is not a regular file")
            continue
        if basename.lower() == "requirements-lock.txt" and size == 0:
            unread.add(f"{shown(path)}: empty lockfile")
            continue
        if size > MAX_MANIFEST_BYTES:
            unread.add(f"{shown(path)}: manifest exceeds {MAX_MANIFEST_BYTES} bytes")
            continue
        manifests[path] = (kind, blob_sha, size)

    sorted_paths = sorted(manifests)
    if len(sorted_paths) > MAX_MANIFEST_FILES:
        unread.add(f"repository has {len(sorted_paths)} dependency manifests, exceeding limit of {MAX_MANIFEST_FILES}")
        sorted_paths = sorted_paths[:MAX_MANIFEST_FILES]

    all_lockfiles = sorted(
        (lock_path, parent_dir, lock_sha, lock_size)
        for parent_dir, entries in sibling_lockfiles.items()
        for lock_path, lock_sha, lock_size in entries
    )
    if len(all_lockfiles) > MAX_MANIFEST_FILES:
        unread.add(f"repository has {len(all_lockfiles)} dependency lockfiles, exceeding limit of {MAX_MANIFEST_FILES}")
        all_lockfiles = all_lockfiles[:MAX_MANIFEST_FILES]

    checked_req_paths = {p for p in sorted_paths if manifests[p][0] == "requirements"}
    ordered_paths = [p for p in sorted_paths if manifests[p][0] != "pyproject"] + [
        p for p in sorted_paths if manifests[p][0] == "pyproject"
    ]
    req_locked_names: dict[str, set[str]] = {}
    parsed_lockfile_cache: dict[str, tuple[set[str] | None, str]] = {}
    checked_count = 0

    def load_sibling_lockfile(lock_path: str, lock_sha: str, lock_size: int) -> tuple[set[str] | None, str]:
        if lock_path in parsed_lockfile_cache:
            return parsed_lockfile_cache[lock_path]
        if lock_size > MAX_LOCKFILE_BYTES:
            res: tuple[set[str] | None, str] = (
                None,
                f"{shown(lock_path)}: lockfile exceeds {MAX_LOCKFILE_BYTES} bytes",
            )
            parsed_lockfile_cache[lock_path] = res
            return res
        lock_text, err_msg = _fetch_verified_tree_text(
            repo, fetch, branch, lock_path, lock_sha, lock_size, MAX_LOCKFILE_BYTES
        )
        if lock_text is None:
            res = (None, err_msg)
            parsed_lockfile_cache[lock_path] = res
            return res
        if not lock_text:
            res = (None, f"{shown(lock_path)}: empty lockfile")
            parsed_lockfile_cache[lock_path] = res
            return res
        try:
            names = _parse_python_lockfile(lock_path.rpartition("/")[2], lock_text)
        except _MalformedManifest as err:
            res = (None, f"{shown(lock_path)}: malformed lockfile ({shown(str(err))})")
        else:
            res = (names, "")
        parsed_lockfile_cache[lock_path] = res
        return res

    # Validate every discovered sibling lockfile independently so malformed or oversized lockfiles
    # always fail closed to UNKNOWN, even when pyproject.toml already uses exact pins.
    validated_lockfiles_by_dir: dict[str, list[tuple[str, str, int]]] = {}
    for lock_path, parent_dir, lock_sha, lock_size in all_lockfiles:
        validated_lockfiles_by_dir.setdefault(parent_dir, []).append((lock_path, lock_sha, lock_size))
        names, lock_err = load_sibling_lockfile(lock_path, lock_sha, lock_size)
        if names is None:
            unread.add(lock_err)

    for path in ordered_paths:
        if problems.is_full:
            problems.has_more = True
            break
        kind, blob_sha, expected_size = manifests[path]
        text, err_msg = _fetch_verified_tree_text(
            repo, fetch, branch, path, blob_sha, expected_size, MAX_MANIFEST_BYTES
        )
        if text is None:
            unread.add(err_msg)
            continue
        if path.rpartition("/")[2].lower() == "requirements-lock.txt" and len(text.encode("utf-8")) == 0:
            unread.add(f"{shown(path)}: empty lockfile")
            continue
        checked_count += 1
        try:
            if kind == "requirements":
                _, pinned_names = requirements_pin_problems(
                    path,
                    text,
                    checked_req_paths=checked_req_paths,
                    issues=problems,
                    non_regular_paths=non_regular_paths,
                )
                parent_dir, _, basename = path.rpartition("/")
                if pinned_names and basename.lower() in PYTHON_REQ_LOCK_NAMES:
                    req_locked_names.setdefault(parent_dir, set()).update(pinned_names)
            elif kind == "package-json":
                package_json_pin_problems(path, text, issues=problems, non_regular_paths=non_regular_paths)
            elif kind == "dockerfile":
                dockerfile_pin_problems(path, text, issues=problems)
            elif kind == "pyproject":
                always_fail, unpinned = _pyproject_unpinned_entries(path, text, non_regular_paths=non_regular_paths)
                for msg in always_fail:
                    if not problems.add(msg):
                        break
                if unpinned and not problems.is_full:
                    parent_dir = path.rpartition("/")[0]
                    locked_names: set[str] = set(req_locked_names.get(parent_dir, set()))
                    lockfile_unreadable = False
                    for lock_path, lock_sha, lock_size in validated_lockfiles_by_dir.get(parent_dir, []):
                        names, _ = load_sibling_lockfile(lock_path, lock_sha, lock_size)
                        if names is None:
                            lockfile_unreadable = True
                        else:
                            locked_names.update(names)
                    for msg, norm_name in unpinned:
                        if norm_name is not None and norm_name in locked_names:
                            continue
                        if lockfile_unreadable:
                            continue
                        if not problems.add(msg):
                            break
        except _MalformedManifest as err:
            unread.add(f"{shown(path)}: malformed manifest ({shown(str(err))})")

    if problems:
        detail_parts = problems.format("unpinned dependency issue(s)")
        if unread:
            detail_parts.extend(unread.format("unreadable manifest issue(s)"))
        return Result(repo, check, FAIL, "; ".join(detail_parts))
    if unread:
        return Result(repo, check, UNKNOWN, "; ".join(unread.format("unreadable manifest issue(s)")))
    if checked_count == 0:
        return Result(repo, check, PASS, "no dependency manifests found")
    return Result(repo, check, PASS, f"all {checked_count} dependency manifest(s) are pinned")


# --- organization checks -----------------------------------------------------

# What an organization hands every repository created (or transferred in) after
# it is set. A transfer into the organization re-applied these over five
# repositories' own settings, which is why they are audited.
NEW_REPO_DEFAULTS = (
    "secret_scanning_enabled_for_new_repositories",
    "secret_scanning_push_protection_enabled_for_new_repositories",
    "dependabot_alerts_enabled_for_new_repositories",
    "dependabot_security_updates_enabled_for_new_repositories",
    "dependency_graph_enabled_for_new_repositories",
)
ORG_ADMIN = "Organization administration: read"


def audit_org(org: str, fetch: Fetcher, cache: dict, repo_results: list[Result]) -> list[Result]:
    """The organization's own posture: the four `org-*` checks, once per organization per run.

    `repo_results` are the results of the organization's audited repositories,
    which decide the one case where the organization's Actions policy may be
    `all`: every repository narrows it itself.
    """
    name = f"{org} (organization)"
    results: list[Result] = []
    code, body = fetch(f"/orgs/{org}")
    readable = code == 200 and isinstance(body, dict)
    # Only an organization's owner (or an App with the administration permission)
    # is sent these fields; their absence is "could not ask", not "off".
    why = needs(code, body, ORG_ADMIN) if not readable else ""
    two_fa = body.get("two_factor_requirement_enabled") if readable and isinstance(body, dict) else None
    if not isinstance(two_fa, bool):
        detail = why or f"two_factor_requirement_enabled was not returned; needs {ORG_ADMIN}"
        results.append(Result(name, "org-2fa-required", UNKNOWN, detail))
    elif two_fa:
        results.append(Result(name, "org-2fa-required", PASS, "two-factor authentication is required of members"))
    else:
        results.append(Result(name, "org-2fa-required", FAIL, "two_factor_requirement_enabled is false"))

    values = {k: body.get(k) for k in NEW_REPO_DEFAULTS} if readable and isinstance(body, dict) else {}
    unread = sorted(k for k in NEW_REPO_DEFAULTS if not isinstance(values.get(k), bool))
    off = sorted(k for k in NEW_REPO_DEFAULTS if values.get(k) is False)
    if unread:
        detail = why or f"not returned: {', '.join(unread)}; needs {ORG_ADMIN}"
        results.append(Result(name, "org-new-repo-defaults", UNKNOWN, detail))
    elif off:
        results.append(Result(name, "org-new-repo-defaults", FAIL, f"off for new repositories: {', '.join(off)}"))
    else:
        results.append(Result(name, "org-new-repo-defaults", PASS, "all five security defaults are on"))

    results.append(check_org_actions_policy(name, org, fetch, repo_results))

    owners, owners_why = org_owners(org, fetch, cache)
    if owners is None:
        results.append(Result(name, "org-owner-collaborators", UNKNOWN, owners_why))
    elif not owners:
        results.append(Result(name, "org-owner-collaborators", FAIL, "the organization has no owner"))
    else:
        results.append(
            Result(
                name,
                "org-owner-collaborators",
                PASS,
                f"{len(owners)} owner(s) ({', '.join(owners)}), counted as owners and not as outside collaborators",
            )
        )
    return results


def check_org_actions_policy(name: str, org: str, fetch: Fetcher, repo_results: list[Result]) -> Result:
    check = "org-actions-policy"
    code, body = fetch(f"/orgs/{org}/actions/permissions")
    if code != 200 or not isinstance(body, dict):
        return Result(name, check, UNKNOWN, needs(code, body, ORG_ADMIN))
    code, wf = fetch(f"/orgs/{org}/actions/permissions/workflow")
    if code != 200 or not isinstance(wf, dict):
        return Result(name, check, UNKNOWN, needs(code, wf, ORG_ADMIN))
    problems = []
    allowed = body.get("allowed_actions")
    note = ""
    if allowed == "selected":
        note = "allowed_actions is 'selected'"
    elif allowed == "all":
        narrowing = [
            r for r in repo_results if r.check == "actions-allowlist" and r.repo.lower().startswith(f"{org.lower()}/")
        ]
        if narrowing and all(r.status == PASS for r in narrowing):
            note = f"allowed_actions is 'all' and every audited repository ({len(narrowing)}) narrows it itself"
        else:
            problems.append("allowed_actions is 'all' and not every audited repository narrows it itself")
    else:
        problems.append(f"allowed_actions is {allowed!r}, want 'selected'")
    default = wf.get("default_workflow_permissions")
    if default != "read":
        problems.append(f"default_workflow_permissions is {default!r}, want 'read'")
    if problems:
        return Result(name, check, FAIL, "; ".join(problems))
    return Result(name, check, PASS, f"{note}; GITHUB_TOKEN defaults to read")


def audit_repo(
    repo: str,
    fetch: Fetcher,
    register: list[dict] | None = None,
    orgs: dict[str, dict] | None = None,
    policy: SeverityPolicy | None = None,
) -> list[Result]:
    """Every repository check. `orgs` collects the organizations seen and the owners read for them."""
    _limits["repo"] = _clock() + REPO_DEADLINE
    try:
        return _audit_repo(repo, fetch, register, orgs, policy)
    except Exception as err:  # noqa: BLE001 - one repository never takes the fleet down; KeyboardInterrupt passes
        return [
            Result(repo, "repository", UNKNOWN, f"the audit raised {type(err).__name__}; the repository was skipped")
        ]
    finally:
        _limits["repo"] = None


def _guarded(repo: str, name: str, call: Callable[[], object]) -> list[Result]:
    """One check's results; an unexpected exception is UNKNOWN for that check alone, naming only its class."""
    try:
        out = call()
        return list(out) if isinstance(out, list) else [out]  # type: ignore[list-item]
    except Exception as err:  # noqa: BLE001 - last resort; KeyboardInterrupt and SystemExit still pass
        return [Result(repo, name, UNKNOWN, f"the check raised {type(err).__name__}; the answer could not be read")]


def _audit_repo(
    repo: str,
    fetch: Fetcher,
    register: list[dict] | None = None,
    orgs: dict[str, dict] | None = None,
    policy: SeverityPolicy | None = None,
) -> list[Result]:
    owner = repo.split("/", 1)[0]
    code, body = fetch(f"/repos/{repo}")
    if code != 200 or not isinstance(body, dict):
        return [Result(repo, "repository", UNKNOWN, unreadable(code, body))]
    owner_info = body.get("owner")
    is_org = isinstance(owner_info, dict) and owner_info.get("type") == "Organization"
    if is_org and orgs is not None:
        orgs.setdefault(owner, {})
    raw_branch = body.get("default_branch")
    default_branch = raw_branch if isinstance(raw_branch, str) else "main"
    # The workflows first: which gates branch protection must require is read from them.
    try:
        workflow_results, reads_doppler, exceptions, gates = check_workflows(repo, fetch)
    except Exception as err:  # noqa: BLE001
        detail = f"the check raised {type(err).__name__}; the answer could not be read"
        workflow_results, reads_doppler, exceptions, gates = (
            [Result(repo, "workflows-pinned", UNKNOWN, detail)],
            False,
            set(),
            set(),
        )
    cache = orgs.get(owner) if orgs is not None else None
    results = _guarded(repo, "collaborators", lambda: check_collaborators(repo, fetch, owner, is_org, cache))
    results += _guarded(
        repo,
        "branch-protection",
        lambda: check_branch_protection(repo, fetch, default_branch, required_checks_for(repo, gates)),
    )
    results += _guarded(repo, "security-features", lambda: check_security_features(repo, body))
    for name, call in (
        ("force-push-bypasses", lambda: check_force_push_bypasses(repo, fetch)),
        ("repository-secrets", lambda: check_repository_secrets(repo, fetch)),
        ("private-vulnerability-reporting", lambda: check_private_vulnerability_reporting(repo, fetch)),
        ("workflow-token-read-only", lambda: check_workflow_token(repo, fetch)),
        ("fork-pr-approval", lambda: check_fork_pr_approval(repo, fetch)),
        ("actions-allowlist", lambda: check_actions_allowlist(repo, fetch)),
        ("auto-merge-enabled", lambda: check_auto_merge(repo, body)),
        ("tag-ruleset", lambda: check_tag_ruleset(repo, fetch)),
    ):
        results += _guarded(repo, name, call)
    results += workflow_results
    tree_cache: dict[str, tuple[int, dict | list]] = {}

    def repo_tree() -> tuple[int, dict | list]:
        if "resp" not in tree_cache:
            tree_cache["resp"] = fetch(
                f"/repos/{repo}/git/trees/{urllib.parse.quote(default_branch, safe='')}?recursive=1"
            )
        return tree_cache["resp"]

    results += _guarded(
        repo,
        "trivyignore",
        lambda: check_trivyignore(
            repo,
            fetch,
            default_branch,
            register if register is not None else load_register(),
            tree_response=repo_tree(),
        ),
    )
    results += _guarded(
        repo,
        "dependencies-pinned",
        lambda: check_dependencies_pinned(repo, fetch, default_branch, tree_response=repo_tree()),
    )
    results += _guarded(
        repo,
        "risk-exceptions",
        lambda: check_risk_exceptions(repo, exceptions, register if register is not None else load_register()),
    )
    for name, call in (
        ("dependabot-config", lambda: check_dependabot(repo, fetch)),
        ("dependabot-ecosystem", lambda: check_dependabot_ecosystem(repo, fetch)),
        ("doppler-identity", lambda: check_doppler_variable(repo, fetch, reads_doppler)),
        ("pre-commit-hook", lambda: check_pre_commit_hook(repo, fetch)),
        ("open-alerts", lambda: check_open_alerts(repo, fetch, policy)),
    ):
        results += _guarded(repo, name, call)
    return results


# --- live repository enumeration & reporting --------------------------------

OWNER_SEGMENT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
REPO_PAGE_SIZE = 100
MAX_REPO_PAGES = 10
MAX_REPO_LIST_BYTES = 1024 * 1024
NUMERIC_USER_REPOS_PATH = re.compile(r"^/user/[1-9][0-9]{0,19}/repos$")
NUMERIC_ORG_REPOS_PATH = re.compile(r"^/organizations/[1-9][0-9]{0,19}/repos$")


class RepoListError(ValueError):
    """baseline/repos.txt is missing, unreadable or malformed."""


@dataclass(frozen=True)
class OwnerEnumeration:
    owner: str
    kind: str | None
    repos: tuple[str, ...]
    skipped_forks: int = 0
    skipped_archived: int = 0
    skipped_empty: int = 0
    error: str | None = None


@dataclass(frozen=True)
class RepoListDiff:
    live_count: int
    listed_count: int
    matched_count: int
    added: tuple[str, ...]
    removed: tuple[str, ...]


def _valid_repo_full_name(value: str) -> bool:
    owner, sep, name = value.partition("/")
    return (
        sep == "/"
        and "/" not in name
        and OWNER_SEGMENT.fullmatch(owner) is not None
        and REPO_SEGMENT.fullmatch(name) is not None
        and name not in {".", ".."}
    )


def read_repo_list(path: Path, *, root: Path | None = None) -> list[str]:
    if root is None and path == REPO_ROOT / "baseline" / "repos.txt":
        root = REPO_ROOT
    raw = _read_file_bytes_capped(path, MAX_REPO_LIST_BYTES, root, RepoListError, "repository list")
    if b"\x00" in raw:
        raise RepoListError("repository list contains NUL bytes")
    try:
        text = raw.decode("utf-8")
    except UnicodeError:
        raise RepoListError("repository list is not valid UTF-8") from None
    repos: list[str] = []
    for lineno, raw_line in enumerate(text.splitlines(), start=1):
        line = raw_line.strip()
        if not line or line.startswith("#"):
            continue
        if not _valid_repo_full_name(line):
            raise RepoListError(f"invalid repository entry on line {lineno}")
        repos.append(line)
    return repos


def _is_same_api_repo_url(
    url: str, base_path: str, alt_path_re: re.Pattern[str] | None
) -> urllib.parse.SplitResult | None:
    """Return parsed URL if it points to the expected same-origin GitHub API repository endpoint, else None."""
    parsed = urllib.parse.urlsplit(url)
    api = urllib.parse.urlsplit(API)
    path_ok = parsed.path.lower() == base_path.lower() or (
        alt_path_re is not None and alt_path_re.fullmatch(parsed.path) is not None
    )
    if (
        parsed.scheme != api.scheme
        or parsed.netloc.lower() != api.netloc.lower()
        or parsed.username is not None
        or parsed.password is not None
        or parsed.fragment != ""
        or not path_ok
    ):
        return None
    return parsed


def _parse_link_page(
    url: str,
    base_path: str,
    fixed_params: dict[str, str],
    alt_path_re: re.Pattern[str] | None,
) -> int | None:
    """Validate a Link URL against the expected API endpoint and return its integer page param, or None."""
    parsed = _is_same_api_repo_url(url, base_path, alt_path_re)
    if parsed is None:
        return None
    try:
        qs = urllib.parse.parse_qs(parsed.query, keep_blank_values=True, strict_parsing=True)
    except ValueError:
        return None
    for key, expected in fixed_params.items():
        if qs.get(key) != [expected]:
            return None
    if qs.get("per_page") != [str(REPO_PAGE_SIZE)]:
        return None
    if "page" not in qs or len(qs["page"]) != 1 or not re.fullmatch(r"[1-9][0-9]{0,5}", qs["page"][0]):
        return None
    return int(qs["page"][0])


def _parse_repo_link_header(
    link: object,
    base_path: str,
    fixed_params: dict[str, str],
    alt_path_re: re.Pattern[str] | None,
    seen_pages: set[int],
    current_page: int,
) -> tuple[str | None, bool, str]:
    """Validate all pagination relations in a Link header; return (next_path, confirmed_last_page, error_message)."""
    if not link:
        return None, False, ""
    if not isinstance(link, str) or type(link) is not str or len(link) > MAX_LINK_HEADER_CHARS:
        return None, False, "invalid Link header"

    rel_pages: dict[str, int] = {}
    for raw_entry in link.split(","):
        entry = raw_entry.strip()
        match = LINK_ENTRY.fullmatch(entry)
        if match is None:
            return None, False, "invalid Link header"
        url, params = match.group(1).strip(), match.group(2).strip()
        if not url or not params:
            return None, False, "invalid Link header"
        rels: set[str] = set()
        for raw_param in params.split(";"):
            param = raw_param.strip()
            key, sep, raw_val = param.partition("=")
            if not sep or not key.strip() or not raw_val.strip():
                return None, False, "invalid Link header"
            if key.strip().lower() == "rel":
                rel_tokens = raw_val.strip().strip('"').lower().split()
                if not rel_tokens:
                    return None, False, "invalid Link header"
                rels.update(rel_tokens)
        if not rels:
            return None, False, "invalid Link header"
        for rel in rels & {"next", "prev", "first", "last"}:
            if rel in rel_pages:
                return None, False, "invalid Link header"
            page = _parse_link_page(url, base_path, fixed_params, alt_path_re)
            if page is None:
                return None, False, "invalid Link header"
            rel_pages[rel] = page

    if "next" not in rel_pages and NEXT_REL_HINT.search(link):
        return None, False, "invalid Link header"
    if "first" in rel_pages and rel_pages["first"] != 1:
        return None, False, "invalid Link header"
    if "prev" in rel_pages and (current_page < 2 or rel_pages["prev"] != current_page - 1):
        return None, False, "invalid Link header"

    if "next" in rel_pages:
        next_page = rel_pages["next"]
        if next_page != current_page + 1 or next_page in seen_pages:
            return None, False, "non-contiguous pagination"
        if "last" in rel_pages and rel_pages["last"] < next_page:
            return None, False, "invalid Link header"
        seen_pages.add(next_page)
        query_parts = [
            *(f"{k}={urllib.parse.quote(v, safe='')}" for k, v in fixed_params.items()),
            f"per_page={REPO_PAGE_SIZE}",
            f"page={next_page}",
        ]
        return f"{base_path}?{'&'.join(query_parts)}", False, ""

    if "last" in rel_pages and rel_pages["last"] != current_page:
        return None, False, "invalid Link header"
    confirmed_terminal = ("last" in rel_pages) or ("prev" in rel_pages)
    return None, confirmed_terminal, ""


def _read_repo_pages(
    base_path: str,
    fixed_params: dict[str, str],
    alt_path_re: re.Pattern[str] | None,
    fetch: Fetcher,
    *,
    wrapped_key: str | None = None,
) -> tuple[int, int, list[object], str | None]:
    """Read bounded repository pages; returns (http_code, pages_succeeded, raw_items, error_or_None)."""
    query_parts = [
        *(f"{k}={urllib.parse.quote(v, safe='')}" for k, v in fixed_params.items()),
        f"per_page={REPO_PAGE_SIZE}",
    ]
    base_query = "&".join(query_parts)
    path = f"{base_path}?{base_query}"
    items: list[object] = []
    seen_pages: set[int] = {1}
    seen_feed_keys: set[str] = set()
    last_code = 0
    pages_succeeded = 0
    expected_total: int | None = None

    for page_num in range(1, MAX_REPO_PAGES + 1):
        audit_limit = _limits["audit"]
        if audit_limit is not None and _clock() >= audit_limit:
            return 599, pages_succeeded, items, "the audit deadline passed during repository enumeration"
        code, body, headers = _fetch_with_optional_headers(fetch, path)
        last_code = code
        if code != 200:
            return code, pages_succeeded, items, unreadable(code, body)
        if wrapped_key is not None:
            if (
                not isinstance(body, dict)
                or type(body.get("total_count")) is not int
                or body["total_count"] < 0
                or not isinstance(body.get(wrapped_key), list)
            ):
                return code, pages_succeeded, items, "malformed repository listing"
            selection = body.get("repository_selection")
            if not isinstance(selection, str) or type(selection) is not str:
                return code, pages_succeeded, items, "missing or invalid installation repository_selection"
            if selection != "all":
                return (
                    code,
                    pages_succeeded,
                    items,
                    f"installation repository_selection is {shown(selection)!r}, want 'all'",
                )
            total_count = body["total_count"]
            if expected_total is None:
                expected_total = total_count
            elif total_count != expected_total:
                return code, pages_succeeded, items, "repository listing total_count changed during pagination"
            page_items = body[wrapped_key]
        else:
            if not isinstance(body, list):
                return code, pages_succeeded, items, "malformed repository listing"
            page_items = body
        if len(page_items) > REPO_PAGE_SIZE:
            return code, pages_succeeded, items, "unexpected repository page size"
        for raw_item in page_items:
            if isinstance(raw_item, dict):
                raw_owner = raw_item.get("owner")
                raw_name = raw_item.get("name")
                if (
                    isinstance(raw_owner, dict)
                    and isinstance(raw_owner.get("login"), str)
                    and isinstance(raw_name, str)
                ):
                    item_key = f"{raw_owner['login'].lower()}/{raw_name.lower()}"
                    if item_key in seen_feed_keys:
                        return code, pages_succeeded, items, "duplicate repository entry in paginated listing"
                    seen_feed_keys.add(item_key)
        pages_succeeded += 1
        items.extend(page_items)

        next_path: str | None = None
        terminal = False
        link_val = headers.get("link", "") if headers is not None else ""
        if headers is not None:
            next_path, terminal, link_err = _parse_repo_link_header(
                link_val,
                base_path,
                fixed_params,
                alt_path_re,
                seen_pages,
                page_num,
            )
            if link_err:
                return code, pages_succeeded, items, link_err

        if next_path is not None:
            if page_num == MAX_REPO_PAGES:
                return code, pages_succeeded, items, f"repository listing truncated after {MAX_REPO_PAGES} pages"
            path = next_path
        elif terminal or len(page_items) < REPO_PAGE_SIZE:
            break
        elif page_num < MAX_REPO_PAGES:
            next_page = page_num + 1
            if next_page in seen_pages:
                return code, pages_succeeded, items, "non-contiguous pagination"
            seen_pages.add(next_page)
            path = f"{base_path}?{base_query}&page={next_page}"
        else:
            return code, pages_succeeded, items, f"repository listing truncated after {MAX_REPO_PAGES} pages"

    if expected_total is not None and len(items) != expected_total:
        return (
            last_code,
            pages_succeeded,
            items,
            f"repository listing incomplete ({len(items)} of {expected_total})",
        )

    return last_code, pages_succeeded, items, None


def _verify_repo_has_branches(owner: str, name: str, fetch: Fetcher) -> tuple[bool | None, str | None]:
    """Confirm whether a size=0 repository has at least one branch; fail closed on unreadable responses."""
    audit_limit = _limits["audit"]
    if audit_limit is not None and _clock() >= audit_limit:
        return None, f"{owner}/{name}: the audit deadline passed while checking if repository is empty"
    encoded_owner = urllib.parse.quote(owner, safe="")
    encoded_name = urllib.parse.quote(name, safe="")
    code, body = fetch(f"/repos/{encoded_owner}/{encoded_name}/branches?per_page=1")
    if code != 200 or not isinstance(body, list):
        return None, f"{owner}/{name}: cannot verify whether size=0 repository is empty ({unreadable(code, body)})"
    return len(body) > 0, None


def _unique_owner_repos(owner: str, items: list[object]) -> tuple[set[str], set[str]]:
    """Return (all_unique_keys, private_unique_keys) for valid owner-matching repository items."""
    all_keys: set[str] = set()
    private_keys: set[str] = set()
    owner_lower = owner.lower()
    for item in items:
        if not isinstance(item, dict):
            continue
        item_owner = item.get("owner")
        name = item.get("name")
        if (
            not isinstance(item_owner, dict)
            or not isinstance(item_owner.get("login"), str)
            or type(item_owner["login"]) is not str
            or not isinstance(name, str)
            or type(name) is not str
        ):
            continue
        login = item_owner["login"]
        if (
            login.lower() != owner_lower
            or not OWNER_SEGMENT.fullmatch(login)
            or not REPO_SEGMENT.fullmatch(name)
            or name in {".", ".."}
        ):
            continue
        key = f"{login.lower()}/{name.lower()}"
        all_keys.add(key)
        if item.get("private") is True:
            private_keys.add(key)
    return all_keys, private_keys


def _verify_org_private_coverage(org: str, org_items: list[object], fetch: Fetcher) -> str | None:
    """Ensure org enumeration is not silently missing private repos due to a selected-repos App or narrow PAT."""
    unique_org_repos, unique_org_private = _unique_owner_repos(org, org_items)
    audit_limit = _limits["audit"]
    if audit_limit is not None and _clock() >= audit_limit:
        return "the audit deadline passed while verifying organization repository scope"
    code, body = fetch("/installation/repositories?per_page=1")
    if code == 200:
        if (
            not isinstance(body, dict)
            or type(body.get("total_count")) is not int
            or body["total_count"] < 0
            or not isinstance(body.get("repositories"), list)
        ):
            return "malformed installation repository scope response"
        selection = body.get("repository_selection")
        if not isinstance(selection, str) or type(selection) is not str:
            return "missing or invalid installation repository_selection"
        if selection != "all":
            return f"installation repository_selection is {shown(selection)!r}, want 'all'"
        sample_repos = body["repositories"]
        inst_total = body["total_count"]
        if inst_total == 0 or not sample_repos:
            return "cannot verify installation account from empty installation repository listing"
        if inst_total > len(unique_org_repos):
            return (
                f"organization listing returned {len(unique_org_repos)} unique repo(s), "
                f"fewer than installation total_count {inst_total}"
            )
        for sample in sample_repos:
            if (
                not isinstance(sample, dict)
                or not isinstance(sample.get("owner"), dict)
                or not isinstance(sample["owner"].get("login"), str)
                or sample["owner"]["login"].lower() != org.lower()
            ):
                return "installation token does not belong to target organization"
        return None
    if code != 403:
        return f"cannot verify installation repository scope ({unreadable(code, body)})"

    audit_limit = _limits["audit"]
    if audit_limit is not None and _clock() >= audit_limit:
        return "the audit deadline passed while verifying organization repository scope"
    org_code, org_body = fetch(f"/orgs/{urllib.parse.quote(org, safe='')}")
    if org_code != 200 or not isinstance(org_body, dict):
        return f"cannot verify organization private repository coverage ({unreadable(org_code, org_body)})"
    total_private = org_body.get("total_private_repos")
    if type(total_private) is not int or total_private < 0:
        return (
            f"cannot verify organization private repository coverage (total_private_repos missing); needs {ORG_ADMIN}"
        )
    if len(unique_org_private) < total_private:
        return (
            f"organization listing returned {len(unique_org_private)} unique private repo(s), "
            f"expected at least {total_private}"
        )
    return None


def _verify_user_private_coverage(owner: str, user_items: list[object], fetch: Fetcher) -> str | None:
    """Ensure PAT /user/repos enumeration belongs to owner and covers every private repository."""
    _, unique_user_private = _unique_owner_repos(owner, user_items)
    audit_limit = _limits["audit"]
    if audit_limit is not None and _clock() >= audit_limit:
        return "the audit deadline passed while verifying user repository scope"
    code, body = fetch("/user")
    if code != 200 or not isinstance(body, dict):
        return f"cannot verify user private repository coverage ({unreadable(code, body)})"
    login = body.get("login")
    if not isinstance(login, str) or type(login) is not str or login.lower() != owner.lower():
        return "cannot verify user private repository coverage (token does not belong to target user)"
    total_private = body.get("total_private_repos")
    if type(total_private) is not int or total_private < 0:
        return "cannot verify user private repository coverage (total_private_repos missing)"
    if len(unique_user_private) < total_private:
        return (
            f"user listing returned {len(unique_user_private)} unique private repo(s), "
            f"expected at least {total_private}"
        )
    return None


def enumerate_owner_repos(owner: str, fetch: Fetcher) -> OwnerEnumeration:
    """Enumerate all non-fork, non-archived, non-empty repositories for a user or organization."""
    if type(owner) is not str or not OWNER_SEGMENT.fullmatch(owner):
        return OwnerEnumeration(owner=shown(owner), kind=None, repos=(), error="invalid owner name")

    encoded_owner = urllib.parse.quote(owner, safe="")
    code, body = fetch(f"/users/{encoded_owner}")
    if code != 200 or not isinstance(body, dict):
        return OwnerEnumeration(
            owner=owner,
            kind=None,
            repos=(),
            error=f"cannot determine owner type ({unreadable(code, body)})",
        )
    kind = body.get("type")
    if kind not in ("User", "Organization"):
        return OwnerEnumeration(
            owner=owner,
            kind=None,
            repos=(),
            error=f"unsupported owner type {shown(kind)!r}",
        )
    api_login = body.get("login")
    if api_login is not None:
        if type(api_login) is not str or not OWNER_SEGMENT.fullmatch(api_login) or api_login.lower() != owner.lower():
            return OwnerEnumeration(
                owner=owner,
                kind=kind,
                repos=(),
                error="mismatched owner login in API response",
            )
        canonical_owner = api_login
    else:
        canonical_owner = owner

    canonical_encoded = urllib.parse.quote(canonical_owner, safe="")
    errors: list[str] = []
    feeds: list[tuple[list[object], bool]] = []

    if kind == "Organization":
        _, _, org_items, org_err = _read_repo_pages(
            f"/orgs/{canonical_encoded}/repos",
            {"type": "all"},
            NUMERIC_ORG_REPOS_PATH,
            fetch,
        )
        if org_err:
            errors.append(f"org repos: {org_err}")
        else:
            scope_err = _verify_org_private_coverage(canonical_owner, org_items, fetch)
            if scope_err:
                errors.append(f"org scope: {scope_err}")
        feeds.append((org_items, False))
    else:
        _, _, pub_items, pub_err = _read_repo_pages(
            f"/users/{canonical_encoded}/repos",
            {"type": "owner"},
            NUMERIC_USER_REPOS_PATH,
            fetch,
        )
        if pub_err:
            errors.append(f"public repos: {pub_err}")
        feeds.append((pub_items, False))

        inst_code, inst_pages, inst_items, inst_err = _read_repo_pages(
            "/installation/repositories",
            {},
            None,
            fetch,
            wrapped_key="repositories",
        )
        if inst_err is None:
            feeds.append((inst_items, False))
            unique_pub_repos, _ = _unique_owner_repos(canonical_owner, pub_items)
            unique_inst_repos, _ = _unique_owner_repos(canonical_owner, inst_items)
            if not unique_inst_repos:
                errors.append("cannot verify installation account from empty installation repository listing")
            elif unique_pub_repos and not unique_pub_repos <= unique_inst_repos:
                errors.append("installation repos do not cover all public repositories of target user")
        elif inst_code == 403 and inst_pages == 0:
            _, _, user_items, user_err = _read_repo_pages(
                "/user/repos",
                {"affiliation": "owner"},
                None,
                fetch,
            )
            if user_err is None:
                feeds.append((user_items, True))
                scope_err = _verify_user_private_coverage(canonical_owner, user_items, fetch)
                if scope_err:
                    errors.append(f"private scope: {scope_err}")
            else:
                errors.append(f"private repos: {user_err}; needs Metadata: read")
        else:
            errors.append(f"installation repos: {inst_err}")

    repos_by_key: dict[str, str] = {}
    seen_keys: set[str] = set()
    skipped_forks = 0
    skipped_archived = 0
    skipped_empty = 0
    malformed = 0

    for raw_items, require_owner_match in feeds:
        for item in raw_items:
            if not isinstance(item, dict):
                malformed += 1
                continue
            item_owner = item.get("owner")
            if not isinstance(item_owner, dict) or not isinstance(item_owner.get("login"), str):
                malformed += 1
                continue
            login = item_owner["login"]
            if type(login) is not str or not OWNER_SEGMENT.fullmatch(login):
                malformed += 1
                continue
            if login.lower() != canonical_owner.lower():
                if require_owner_match:
                    continue
                malformed += 1
                continue

            name = item.get("name")
            if type(name) is not str or not REPO_SEGMENT.fullmatch(name) or name in {".", ".."}:
                malformed += 1
                continue
            full = f"{login}/{name}"
            key = full.lower()
            if key in seen_keys:
                continue

            fork = item.get("fork")
            archived = item.get("archived")
            if type(fork) is not bool or type(archived) is not bool:
                malformed += 1
                continue
            if fork:
                seen_keys.add(key)
                skipped_forks += 1
                continue
            if archived:
                seen_keys.add(key)
                skipped_archived += 1
                continue

            size = item.get("size")
            if type(size) is not int or size < 0:
                malformed += 1
                continue
            default_branch = item.get("default_branch")
            if default_branch is not None and type(default_branch) is not str:
                malformed += 1
                continue
            if not default_branch:
                if size == 0:
                    seen_keys.add(key)
                    skipped_empty += 1
                else:
                    malformed += 1
                continue
            if size == 0:
                has_branches, branch_err = _verify_repo_has_branches(login, name, fetch)
                if branch_err is not None:
                    seen_keys.add(key)
                    errors.append(branch_err)
                    continue
                if not has_branches:
                    seen_keys.add(key)
                    skipped_empty += 1
                    continue

            seen_keys.add(key)
            repos_by_key[key] = full

    if malformed:
        errors.append(f"{malformed} malformed repository entry/entries skipped")

    return OwnerEnumeration(
        owner=canonical_owner,
        kind=kind,
        repos=tuple(sorted(repos_by_key.values(), key=str.lower)),
        skipped_forks=skipped_forks,
        skipped_archived=skipped_archived,
        skipped_empty=skipped_empty,
        error="; ".join(errors) if errors else None,
    )


def owners_for_enumeration(
    listed_repos: list[str],
    explicit_owners: list[str],
    owner_token_specs: list[str],
) -> list[str]:
    """Ordered, case-insensitively deduplicated owners to enumerate."""
    raw: list[str] = []
    if explicit_owners:
        raw.extend(explicit_owners)
    else:
        raw.extend(repo.split("/", 1)[0] for repo in listed_repos)
        for spec in owner_token_specs:
            owner, sep, _ = spec.partition("=")
            if sep and owner:
                raw.append(owner)
    out: list[str] = []
    seen: set[str] = set()
    for owner in raw:
        if type(owner) is not str or not OWNER_SEGMENT.fullmatch(owner):
            sys.exit(f"invalid owner name: {owner!r}")
        key = owner.lower()
        if key not in seen:
            seen.add(key)
            out.append(owner)
    return out


def diff_repo_lists(
    live_repos: list[str],
    listed_repos: list[str],
    owners: list[str],
    incomplete_owners: set[str] | None = None,
) -> RepoListDiff:
    """Compare live enumerated repos against baseline/repos.txt scoped to the enumerated owners."""
    owner_keys = {o.lower() for o in owners}
    incomplete_keys = {o.lower() for o in (incomplete_owners or set())}
    scoped_listed: dict[str, str] = {}
    for repo in listed_repos:
        if repo.split("/", 1)[0].lower() in owner_keys:
            scoped_listed.setdefault(repo.lower(), repo)
    live_map: dict[str, str] = {}
    for repo in live_repos:
        live_map.setdefault(repo.lower(), repo)

    added = tuple(sorted((live_map[k] for k in live_map if k not in scoped_listed), key=str.lower))
    removed = tuple(
        sorted(
            (
                scoped_listed[k]
                for k in scoped_listed
                if k not in live_map and scoped_listed[k].split("/", 1)[0].lower() not in incomplete_keys
            ),
            key=str.lower,
        )
    )
    matched = sum(1 for k in live_map if k in scoped_listed)
    return RepoListDiff(
        live_count=len(live_map),
        listed_count=len(scoped_listed),
        matched_count=matched,
        added=added,
        removed=removed,
    )


def format_repo_diff(
    diff: RepoListDiff,
    list_label: str,
    incomplete_owners: list[str] | None = None,
) -> str:
    """Format a deterministic, single-line-safe diff between live enumeration and baseline/repos.txt."""
    label = one_line(list_label)
    lines = [
        f"Repository enumeration vs {label} "
        f"({diff.live_count} live, {diff.listed_count} listed, {diff.matched_count} matched):"
    ]
    if not diff.added and not diff.removed:
        lines.append(f"  No differences between live enumeration and {label}.")
    else:
        lines.append(f"  In live enumeration but missing from {label} ({len(diff.added)}):")
        if diff.added:
            lines.extend(f"    + {one_line(repo)}" for repo in diff.added)
        else:
            lines.append("    (none)")
        lines.append(f"  In {label} but not in live enumeration ({len(diff.removed)}):")
        if diff.removed:
            lines.extend(f"    - {one_line(repo)}" for repo in diff.removed)
        else:
            lines.append("    (none)")
    if incomplete_owners:
        who = ", ".join(one_line(o) for o in incomplete_owners)
        lines.append(f"  Note: enumeration incomplete for {who} (omitted from missing-from-live diff)")
    return "\n".join(lines)


def render(results: list[Result]) -> str:
    if not results:
        return ""
    width = max(len(one_line(r.check)) for r in results)
    lines = []
    current = None
    for r in results:
        if r.repo != current:
            current = r.repo
            lines.append(f"\n{one_line(current)}")
        lines.append(f"  {one_line(r.status):<7} {one_line(r.check):<{width}}  {one_line(r.detail)}")
    return "\n".join(lines)


def exit_code(results: list[Result], allow_unknown: bool) -> int:
    if any(r.status == FAIL for r in results):
        return 1
    if any(r.status == UNKNOWN for r in results) and not allow_unknown:
        return 2
    return 0


def parse_owner_tokens(specs: list[str]) -> dict[str, str] | None:
    """`OWNER=ENVVAR` pairs as {owner (lower-case): env var name}; None when none were given."""
    if not specs:
        return None
    out: dict[str, str] = {}
    for spec in specs:
        owner, sep, var = spec.partition("=")
        if not sep or not owner or not var:
            sys.exit(f"--owner-token wants OWNER=ENVVAR, got {spec!r}")
        out[owner.lower()] = var
    return out


def fetcher_for(owner: str, tokens: dict[str, str]) -> Fetcher | None:
    token = os.environ.get(tokens.get(owner.lower(), ""), "")
    return github_fetcher(token) if token else None


def no_token_reason(owner: str, tokens: dict[str, str]) -> str:
    var = tokens.get(owner.lower())
    if var is None:
        return f"no token for owner {owner}: add --owner-token {owner}=ENVVAR (an App installed on {owner})"
    return f"${var} is empty: the token for {owner} was not minted (is the App installed on {owner}?)"


def _deadline_minutes(text: str) -> float:
    try:
        value = float(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a number: {text!r}") from None
    if not math.isfinite(value) or not 1 <= value <= 720:
        raise argparse.ArgumentTypeError("must be a finite number of minutes from 1 to 720")
    return value


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    parser.add_argument(
        "repos",
        nargs="*",
        help="owner/name; default: live-enumerate non-fork, non-archived, non-empty repos for configured owners",
    )
    parser.add_argument("--allow-unknown", action="store_true", help="exit 0 when checks are UNKNOWN but none FAIL")
    parser.add_argument(
        "--expiring",
        type=int,
        metavar="DAYS",
        help="print register entries due within DAYS days or past, tab-separated; no token",
    )
    parser.add_argument(
        "--owner",
        action="append",
        default=[],
        metavar="OWNER",
        help="enumerate non-fork, non-archived, non-empty repositories for OWNER (repeatable)",
    )
    parser.add_argument(
        "--static-list",
        action="store_true",
        help="audit only the repositories in --list / --repos-file without live enumeration",
    )
    parser.add_argument(
        "--owner-token",
        action="append",
        default=[],
        metavar="OWNER=ENVVAR",
        help="read OWNER's repositories (and the organization, if it is one) with the token in ENVVAR; repeatable",
    )
    parser.add_argument(
        "--deadline-minutes",
        type=_deadline_minutes,
        default=AUDIT_DEADLINE / 60,
        help="stop starting new repositories after this many minutes, 1 to 720; the rest report UNKNOWN (default: 45)",
    )
    parser.add_argument("--today", type=dt.date.fromisoformat, help="the date --expiring counts from (default: today)")
    parser.add_argument(
        "--list",
        "--repos-file",
        dest="list",
        default=str(REPO_ROOT / "baseline" / "repos.txt"),
        help="path to the baseline repository list (default: baseline/repos.txt)",
    )
    args = parser.parse_args(argv)
    if args.expiring is not None:
        for line in format_expiring(expiring_entries(load_register(), args.expiring, args.today or dt.date.today())):
            print(line)
        return 0
    if args.repos and args.owner:
        parser.error("--owner cannot be combined with explicit repository arguments")
    if args.repos and args.static_list:
        parser.error("--static-list cannot be combined with explicit repository arguments")
    if args.static_list and args.owner:
        parser.error("--static-list cannot be combined with --owner")

    tokens = parse_owner_tokens(args.owner_token)
    listed_repos: list[str] = []
    if not args.repos:
        try:
            list_path = Path(args.list)
            list_root = REPO_ROOT if list_path == REPO_ROOT / "baseline" / "repos.txt" else None
            listed_repos = read_repo_list(list_path, root=list_root)
        except RepoListError as err:
            print(f"repository list error: {err}", file=sys.stderr)
            return 1

    register = load_register()
    try:
        policy = load_severity_policy()
    except SeverityPolicyError as err:
        print(f"severity policy error: {err}", file=sys.stderr)
        return 1

    default = None if tokens is not None else github_fetcher(find_token())
    results: list[Result] = []
    orgs: dict[str, dict] = {}
    by_org: dict[str, list[Result]] = {}
    diff_block = ""
    try:
        audit_deadline = _clock() + args.deadline_minutes * 60
        _limits["audit"] = audit_deadline
        if args.repos:
            repos = list(args.repos)
        elif args.static_list:
            repos = list(listed_repos)
        else:
            owners = owners_for_enumeration(listed_repos, args.owner, args.owner_token)
            if not owners:
                print("no owners configured for live repository enumeration", file=sys.stderr)
                return 1
            live_by_key: dict[str, str] = {}
            incomplete_owners: list[str] = []
            for owner in owners:
                owner_label = f"{owner} (owner)"
                if _clock() >= audit_deadline:
                    results.append(
                        Result(
                            owner_label,
                            "repository-enumeration",
                            UNKNOWN,
                            "the audit deadline passed before enumerating this owner",
                        )
                    )
                    incomplete_owners.append(owner)
                    continue
                fetch = default or fetcher_for(owner, tokens or {})
                if fetch is None:
                    results.append(
                        Result(owner_label, "repository-enumeration", UNKNOWN, no_token_reason(owner, tokens or {}))
                    )
                    incomplete_owners.append(owner)
                    continue
                try:
                    enum = enumerate_owner_repos(owner, fetch)
                except Exception as err:  # noqa: BLE001 - fail closed per owner without aborting the fleet
                    results.append(
                        Result(
                            owner_label,
                            "repository-enumeration",
                            UNKNOWN,
                            f"enumeration raised {type(err).__name__}",
                        )
                    )
                    incomplete_owners.append(owner)
                    continue
                if enum.kind == "Organization":
                    orgs.setdefault(enum.owner, {})
                for repo in enum.repos:
                    live_by_key.setdefault(repo.lower(), repo)
                if enum.error:
                    results.append(Result(f"{enum.owner} (owner)", "repository-enumeration", UNKNOWN, enum.error))
                    incomplete_owners.append(enum.owner)
            repos = sorted(live_by_key.values(), key=str.lower)
            diff = diff_repo_lists(repos, listed_repos, owners, set(incomplete_owners))
            list_label = "baseline/repos.txt" if Path(args.list) == REPO_ROOT / "baseline" / "repos.txt" else args.list
            diff_block = format_repo_diff(diff, list_label, incomplete_owners)

        for repo in repos:
            owner = repo.split("/", 1)[0]
            if _clock() >= audit_deadline:
                results.append(Result(repo, "repository", UNKNOWN, "the audit deadline passed before this repository"))
                continue
            fetch = default or fetcher_for(owner, tokens or {})
            if fetch is None:
                results.append(Result(repo, "repository", UNKNOWN, no_token_reason(owner, tokens or {})))
                continue
            try:
                found = audit_repo(repo, fetch, register, orgs, policy)
            except Exception as err:  # noqa: BLE001 - belt and braces beside audit_repo's own boundary
                found = [Result(repo, "repository", UNKNOWN, f"the audit raised {type(err).__name__}")]
            results.extend(found)
            by_org.setdefault(owner.lower(), []).extend(found)
        for org, org_cache in orgs.items():
            fetch = default or fetcher_for(org, tokens or {})
            if fetch is None:
                results.append(
                    Result(f"{org} (organization)", "org-checks", UNKNOWN, no_token_reason(org, tokens or {}))
                )
                continue
            try:
                results.extend(audit_org(org, fetch, org_cache, by_org.get(org.lower(), [])))
            except Exception as err:  # noqa: BLE001
                results.append(
                    Result(f"{org} (organization)", "org-checks", UNKNOWN, f"the audit raised {type(err).__name__}")
                )
        if diff_block:
            print(diff_block)
        rendered = render(results)
        if rendered:
            print(rendered)
        fails = sum(r.status == FAIL for r in results)
        unknowns = sum(r.status == UNKNOWN for r in results)
        scope = f"{len(repos)} repositories and {len(orgs)} organization(s)"
        print(f"\n{len(results)} checks over {scope}: {fails} FAIL, {unknowns} UNKNOWN")
        return exit_code(results, args.allow_unknown)
    finally:
        _limits["audit"] = None
        _limits["repo"] = None


if __name__ == "__main__":
    sys.exit(main())
