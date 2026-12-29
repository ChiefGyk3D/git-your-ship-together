#!/usr/bin/env python3
"""fleet_status.py: one page on the state of every repository an owner has, counts only.

For each non-archived, non-fork repository of the owner (user or organization; more than one owner with --owner,
repeated) it reports:

  - the GYST pins found in .github/workflows, each file read through the contents API, against the latest
    release tag of the shared repository: current, behind, unknown (a pin with no `# vX.Y.Z` comment), none,
    or n/a (unreadable);
  - the number of open Dependabot alerts by severity (counts only; a read the token is refused is `n/a`);
  - whether the default branch is protected (classic protection, or a ruleset) and the exact names of its
    required checks (`unknown` whenever protection or ruleset state cannot be read);
  - the conclusion of the newest default-branch push: success, failure, none, other, or n/a.

It writes a markdown table and a JSON file. No advisory text, package name or secret is ever read into either:
the only strings that come from the API into the output are repository and branch names (shape-checked), pin
versions (`vX.Y.Z`), required check names (control characters stripped, length capped) and fixed words.

REST only, standard library only. Every request has a timeout, a transient failure is retried a small number
of times, the rate-limit headers are respected, and a rate limit stops the run with a message and NO report: a
partial table would read as a clean fleet. Paginated listings that hit the page cap or end with a next-page Link
header are marked truncated instead of claiming complete totals. Totals report unreadable counts separately and
use null (never a false-good zero) when any repository in that category could not be read. The token goes to
api.github.com only and a redirect is refused.

The default job token of a workflow can read public repositories and nothing of the others' settings; whatever
it cannot read is `n/a` (or `unknown` for branch protection), never a guess. Run it with a token that can read
more and the table fills in.

  GITHUB_TOKEN=... python3 scripts/fleet_status.py --owner ChiefGyk3D --markdown fleet.md --json fleet.json

Exit status: 0 a report was written; 1 bad arguments or a failure before any report; 2 stopped by a rate limit
or the request cap.
"""

from __future__ import annotations

import argparse
import base64
import datetime as dt
import json
import os
import re
import stat
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable

API = "https://api.github.com"
SHARED_REPO = "ChiefGyk3D/git-your-ship-together"
TIMEOUT = 20.0  # seconds, per request
RETRIES = 2  # extra attempts after a transient failure (network error or 5xx)
BACKOFF = (1.0, 3.0)  # seconds before each retry
MAX_PAGES = 10  # pages of 100 for any list: 1000 repositories, 1000 alerts
MAX_REQUESTS = 3000  # the whole run, under the 5000 an hour a token has
MAX_FILE_BYTES = 512 * 1024  # a workflow file larger than this is not read
MAX_RESPONSE_BYTES = 10 * 1024 * 1024  # cap any single API response read
MAX_ERROR_BYTES = 64 * 1024  # error body read cap (rate-limit message only)
MAX_CHECK_LEN = 100
SEVERITIES = ("critical", "high", "medium", "low")

NAME = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,99}$")
BRANCH = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._/-]{0,99}$")
VERSION = re.compile(r"^v(\d+)\.(\d+)\.(\d+)$")
# A `uses:` of the shared repository's workflows or actions, with the comment after the pin (if any). A line that
# is itself a comment does not match: the pattern is anchored at the start of the line.
GYST_USES = re.compile(
    r"^\s*(?:-\s*)?uses:\s*" + re.escape(SHARED_REPO) + r"/\.github/(?:workflows|actions)/[^@\s]+@\S+(?P<rest>.*)$"
)
COMMENT_VERSION = re.compile(r"^\s*#\s*(v\d+\.\d+\.\d+)\s*$")
LINK_SEGMENT = re.compile(r"<[^>]+>([^<]*)")
LINK_REL = re.compile(r';\s*rel\s*=\s*(?:"([^"]*)"|([^\s;,]+))', re.IGNORECASE)

# A transport answers (status, lower-cased headers, body bytes) for a URL, or raises OSError.
Transport = Callable[[str, dict, float], tuple[int, dict, bytes]]


class Stop(Exception):
    """The run cannot go on: a rate limit or the request cap. Carries the exit status and the message."""

    def __init__(self, message: str, code: int = 2):
        super().__init__(message)
        self.code = code


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None  # a redirect would carry the Authorization header somewhere else


def build_opener() -> urllib.request.OpenerDirector:
    return urllib.request.build_opener(_NoRedirect)


def _normalize_headers(headers) -> dict[str, str]:
    result: dict[str, str] = {}
    for k, v in headers.items():
        key = str(k).lower()
        val = str(v)
        result[key] = f"{result[key]}, {val}" if key in result else val
    return result


def urllib_transport(url: str, headers: dict, timeout: float) -> tuple[int, dict, bytes]:
    request = urllib.request.Request(url, headers=headers, method="GET")
    try:
        with build_opener().open(request, timeout=timeout) as response:
            raw = response.read(MAX_RESPONSE_BYTES + 1)
            if len(raw) > MAX_RESPONSE_BYTES:
                raise OSError("response exceeded size limit")
            return response.status, _normalize_headers(response.headers), raw
    except urllib.error.HTTPError as err:
        try:
            return err.code, _normalize_headers(err.headers), err.read(MAX_ERROR_BYTES)
        finally:
            err.close()
    except urllib.error.URLError as err:
        raise OSError(str(err.reason)) from None


def quote_segment(segment: str) -> str:
    return urllib.parse.quote(segment, safe="")


def quote_repo(full: str) -> str:
    owner, name = full.split("/", 1)
    return f"{quote_segment(owner)}/{quote_segment(name)}"


def has_link_rel(headers: dict, rels: set[str]) -> bool:
    link = headers.get("link", "")
    if not isinstance(link, str) or not link:
        return False
    for seg in LINK_SEGMENT.finditer(link):
        params = seg.group(1)
        for match in LINK_REL.finditer(params):
            raw_rel = match.group(1) if match.group(1) is not None else match.group(2)
            tokens = {token.lower() for token in raw_rel.split()}
            if tokens & rels:
                return True
    return False


def has_next_page(headers: dict) -> bool:
    return has_link_rel(headers, {"next"})


def _pagination_step(headers: dict, item_count: int, page: int) -> tuple[bool, bool]:
    """Return (fetch_next_page, truncated) for a 100-per-page paginated list response."""
    if has_next_page(headers):
        if page >= MAX_PAGES:
            return False, True
        return True, False
    if has_link_rel(headers, {"prev", "first", "last"}):
        return False, False
    if item_count < 100:
        return False, False
    if page >= MAX_PAGES:
        return False, True
    return True, False


class Client:
    """GET JSON from api.github.com: bounded, polite, and the only place the token is used."""

    def __init__(self, transport: Transport, token: str, sleep: Callable[[float], None], max_requests: int):
        self.transport = transport
        self.token = token
        self.sleep = sleep
        self.max_requests = max_requests
        self.requests = 0
        self.exhausted = ""  # set when a response says the budget is spent

    def get_with_headers(self, path: str) -> tuple[int, dict[str, str], object]:
        """(status, lower-cased headers, decoded body); status 0 and {} when the network failed after retries."""
        if not path.startswith("/") or path.startswith("//"):
            raise ValueError(f"invalid API path: {path!r}")
        headers = {
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
            "User-Agent": "gyst-fleet-status",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        for attempt in range(RETRIES + 1):
            if self.exhausted:
                raise Stop(self.exhausted)
            if self.requests >= self.max_requests:
                raise Stop(f"stopped after {self.requests} requests (--max-requests); no report was written")
            self.requests += 1
            try:
                status, raw_headers, raw = self.transport(API + path, headers, TIMEOUT)
            except OSError:
                status, raw_headers, raw = 0, {}, b""
            reply_headers = _normalize_headers(raw_headers) if isinstance(raw_headers, dict) else {}
            body = self.decode(raw)
            self.check_rate_limit(status, reply_headers, body)
            if status == 0 or status >= 500:
                if attempt < RETRIES:
                    self.sleep(BACKOFF[min(attempt, len(BACKOFF) - 1)])
                    continue
                return 0, {}, {}
            return status, reply_headers, body
        return 0, {}, {}  # not reached

    def get(self, path: str):
        """(status, decoded body); status 0 and {} when the network failed after the retries."""
        status, _, body = self.get_with_headers(path)
        return status, body

    @staticmethod
    def decode(raw: bytes):
        try:
            return json.loads(raw) if raw else {}
        except ValueError:
            return {}

    def check_rate_limit(self, status: int, headers: dict, body) -> None:
        message = str(body.get("message", "")).lower() if isinstance(body, dict) else ""
        remaining = headers.get("x-ratelimit-remaining")
        limited = status == 429 or (
            status == 403 and ("rate limit" in message or remaining == "0" or "retry-after" in headers)
        )
        reset = ""
        if headers.get("x-ratelimit-reset", "").isdigit():
            reset = (
                " (resets at "
                + dt.datetime.fromtimestamp(int(headers["x-ratelimit-reset"]), dt.UTC).strftime("%H:%M:%SZ")
                + ")"
            )
        if limited:
            raise Stop(
                f"GitHub rate limit reached{reset}; stopped, no report was written. Run it again after the reset."
            )
        if remaining == "0":
            self.exhausted = (
                f"GitHub rate limit budget is spent{reset}; stopped before the next request, no report was written."
            )


# --- reading one repository ---------------------------------------------------------------------------------


def clean(text: object, limit: int = MAX_CHECK_LEN) -> str:
    """A name from the API made safe to print: control characters out, length capped."""
    return re.sub(r"[\x00-\x1f\x7f]+", " ", str(text)).strip()[:limit]


def version_key(tag: str):
    match = VERSION.match(tag)
    return tuple(int(g) for g in match.groups()) if match else None


def workflow_pins(text: str) -> list[str]:
    """The version comment of each GYST `uses:` line, in order; `unknown` where the comment is missing."""
    pins = []
    for line in text.splitlines():
        match = GYST_USES.match(line)
        if match:
            comment = COMMENT_VERSION.match(match["rest"])
            pins.append(comment[1] if comment else "unknown")
    return pins


def pin_status(versions: list[str], latest: str) -> str:
    if not versions:
        return "none"
    keys = [version_key(v) for v in versions]
    if any(k is None for k in keys):
        return "unknown"
    return "behind" if any(k < version_key(latest) for k in keys) else "current"


def read_pins(client: Client, full: str, latest: str) -> dict:
    repo = quote_repo(full)
    status, listing = client.get(f"/repos/{repo}/contents/.github/workflows")
    if status == 404:
        return {"status": "none", "versions": [], "count": 0}
    if status != 200 or not isinstance(listing, list):
        return {"status": "n/a", "versions": [], "count": 0}
    pins: list[str] = []
    for entry in listing:
        if not isinstance(entry, dict):
            return {"status": "n/a", "versions": [], "count": 0}
        name = entry.get("name")
        if not isinstance(name, str):
            continue
        if entry.get("type") != "file" or not re.fullmatch(r"[A-Za-z0-9._-]+\.ya?ml", name):
            continue
        size = entry.get("size")
        if not isinstance(size, int) or isinstance(size, bool) or size < 0 or size > MAX_FILE_BYTES:
            return {"status": "n/a", "versions": [], "count": 0}
        status, doc = client.get(f"/repos/{repo}/contents/.github/workflows/{quote_segment(name)}")
        if status != 200 or not isinstance(doc, dict) or doc.get("encoding") != "base64":
            return {"status": "n/a", "versions": [], "count": 0}
        raw_content = doc.get("content", "")
        if not isinstance(raw_content, str) or len(raw_content) > MAX_FILE_BYTES * 2:
            return {"status": "n/a", "versions": [], "count": 0}
        try:
            cleaned_b64 = re.sub(r"[\r\n]", "", raw_content)
            text = base64.b64decode(cleaned_b64, validate=True).decode("utf-8", "replace")
        except ValueError:
            return {"status": "n/a", "versions": [], "count": 0}
        pins += workflow_pins(text)
    versions = sorted({p for p in pins if p != "unknown"}, key=version_key) + (["unknown"] if "unknown" in pins else [])
    return {"status": pin_status(pins, latest), "versions": versions, "count": len(pins)}


def read_alerts(client: Client, full: str):
    """({severity: count}, truncated) or ("n/a", False). Only the severity word of each alert is looked at."""
    repo = quote_repo(full)
    counts = dict.fromkeys(SEVERITIES, 0)
    other = 0
    truncated = False
    for page in range(1, MAX_PAGES + 1):
        status, headers, body = client.get_with_headers(
            f"/repos/{repo}/dependabot/alerts?state=open&per_page=100&page={page}"
        )
        if status != 200 or not isinstance(body, list):
            return "n/a", False
        for item in body:
            advisory = item.get("security_advisory") if isinstance(item, dict) else None
            severity = advisory.get("severity") if isinstance(advisory, dict) else None
            if severity in counts:
                counts[severity] += 1
            else:
                other += 1
        fetch_next, truncated = _pagination_step(headers, len(body), page)
        if not fetch_next:
            break
    return counts | ({"other": other} if other else {}), truncated


def check_names(contexts, checks) -> list[str]:
    names = set()
    ctx_list = contexts if isinstance(contexts, list) else []
    chk_list = checks if isinstance(checks, list) else []
    for value in ctx_list + [c.get("context") for c in chk_list if isinstance(c, dict)]:
        if isinstance(value, str) and value:
            names.add(clean(value))
    return sorted(names)


def read_protection(client: Client, full: str, branch: str) -> tuple[dict, bool]:
    repo = quote_repo(full)
    encoded_branch = quote_segment(branch)
    status, body = client.get(f"/repos/{repo}/branches/{encoded_branch}/protection")
    if status == 200 and isinstance(body, dict):
        required = body.get("required_status_checks")
        if required is None:
            required = {}
        elif not isinstance(required, dict):
            return {"status": "unknown", "required_checks": []}, False
        contexts = required.get("contexts")
        checks = required.get("checks")
        if (
            contexts is not None and (not isinstance(contexts, list) or any(not isinstance(v, str) for v in contexts))
        ) or (
            checks is not None
            and (
                not isinstance(checks, list)
                or any(not isinstance(c, dict) or not isinstance(c.get("context"), str) for c in checks)
            )
        ):
            return {"status": "unknown", "required_checks": []}, False
        return {"status": "protected", "required_checks": check_names(contexts, checks)}, False
    if not (status == 404 and isinstance(body, dict) and body.get("message") == "Branch not protected"):
        return {"status": "unknown", "required_checks": []}, False
    # No classic protection; a ruleset that applies to the branch is protection too.
    rules: list[dict] = []
    truncated = False
    for page in range(1, MAX_PAGES + 1):
        status, headers, page_rules = client.get_with_headers(
            f"/repos/{repo}/rules/branches/{encoded_branch}?per_page=100&page={page}"
        )
        if status != 200 or not isinstance(page_rules, list) or any(not isinstance(r, dict) for r in page_rules):
            return {"status": "unknown", "required_checks": []}, False
        rules.extend(page_rules)
        fetch_next, truncated = _pagination_step(headers, len(page_rules), page)
        if not fetch_next:
            break
    if not rules:
        return {"status": "unknown" if truncated else "unprotected", "required_checks": []}, truncated
    names: list[str] = []
    for rule in rules:
        if rule.get("type") == "required_status_checks":
            parameters = rule.get("parameters")
            if not isinstance(parameters, dict):
                return {"status": "unknown", "required_checks": []}, False
            req_checks = parameters.get("required_status_checks")
            if not isinstance(req_checks, list) or any(
                not isinstance(c, dict) or not isinstance(c.get("context"), str) for c in req_checks
            ):
                return {"status": "unknown", "required_checks": []}, False
            names += [c["context"] for c in req_checks]
    return {"status": "ruleset", "required_checks": check_names(names, None)}, truncated


def read_ci(client: Client, full: str, branch: str) -> str:
    """The newest default-branch push: `failure` if any workflow failed, `success` if all completed green."""
    repo = quote_repo(full)
    first_query = urllib.parse.urlencode({"branch": branch, "event": "push", "per_page": 100, "page": 1})
    status, headers, body = client.get_with_headers(f"/repos/{repo}/actions/runs?{first_query}")
    if status != 200 or not isinstance(body, dict):
        return "n/a"
    raw_runs = body.get("workflow_runs")
    if not isinstance(raw_runs, list) or any(not isinstance(r, dict) for r in raw_runs):
        return "n/a"
    if not raw_runs:
        return "none"
    head_sha = raw_runs[0].get("head_sha")
    if not isinstance(head_sha, str) or not head_sha:
        return "n/a"
    fetch_next, truncated = _pagination_step(headers, len(raw_runs), 1)
    newest = [r for r in raw_runs if r.get("head_sha") == head_sha]
    if fetch_next or truncated:
        filtered_runs: list[dict] = []
        for page in range(1, MAX_PAGES + 1):
            query = urllib.parse.urlencode(
                {"branch": branch, "event": "push", "head_sha": head_sha, "per_page": 100, "page": page}
            )
            status, headers, body = client.get_with_headers(f"/repos/{repo}/actions/runs?{query}")
            if status != 200 or not isinstance(body, dict):
                return "n/a"
            page_runs = body.get("workflow_runs")
            if not isinstance(page_runs, list) or any(not isinstance(r, dict) for r in page_runs):
                return "n/a"
            filtered_runs.extend(r for r in page_runs if r.get("head_sha") == head_sha)
            fetch_next, truncated = _pagination_step(headers, len(page_runs), page)
            if not fetch_next:
                break
        newest.extend(filtered_runs)
        if not filtered_runs:
            truncated = True
    conclusions: set[str | None] = set()
    incomplete = False
    for r in newest:
        run_status = r.get("status")
        conclusion = r.get("conclusion")
        if not isinstance(run_status, str) or (conclusion is not None and not isinstance(conclusion, str)):
            return "n/a"
        conclusions.add(conclusion)
        if run_status != "completed":
            incomplete = True
    if conclusions & {"failure", "timed_out", "startup_failure", "cancelled", "action_required"}:
        return "failure"
    if truncated or not conclusions:
        return "n/a"
    if incomplete:
        return "other"
    return "success" if conclusions <= {"success", "skipped", "neutral"} else "other"


def read_repo(client: Client, full: str, branch: str, latest: str) -> dict:
    alerts, alerts_truncated = read_alerts(client, full)
    protection, protection_truncated = read_protection(client, full, branch)
    entry = {
        "repo": full,
        "default_branch": branch,
        "pins": read_pins(client, full, latest),
        "alerts": alerts,
        "protection": protection,
        "ci": read_ci(client, full, branch),
    }
    if alerts_truncated:
        entry["alerts_truncated"] = True
    if protection_truncated:
        entry["protection_truncated"] = True
    return entry


# --- the fleet -----------------------------------------------------------------------------------------------


def latest_tag(client: Client) -> str:
    repo = quote_repo(SHARED_REPO)
    status, body = client.get(f"/repos/{repo}/releases/latest")
    if (
        status == 200
        and isinstance(body, dict)
        and isinstance(body.get("tag_name"), str)
        and version_key(body["tag_name"])
    ):
        return body["tag_name"]
    status, body = client.get(f"/repos/{repo}/tags?per_page=100")
    tags = (
        [t["name"] for t in body if isinstance(t, dict) and isinstance(t.get("name"), str) and version_key(t["name"])]
        if status == 200 and isinstance(body, list)
        else []
    )
    if not tags:
        raise Stop(f"cannot find the latest tag of {SHARED_REPO}; no report was written", 1)
    return max(tags, key=version_key)


def owner_type(client: Client, owner: str) -> str:
    """Return 'User' or 'Organization' for a GitHub login, or stop if it cannot be determined."""
    status, body = client.get(f"/users/{quote_segment(owner)}")
    if status != 200 or not isinstance(body, dict):
        raise Stop(f"cannot determine owner type for {clean(owner)} (HTTP {status}); no report was written", 1)
    kind = body.get("type")
    if kind in ("User", "Organization"):
        return kind
    raise Stop(f"unsupported owner type {clean(kind)!r} for {clean(owner)}; no report was written", 1)


def list_repos(client: Client, owner: str) -> tuple[list[tuple[str, str]], bool, int]:
    kind = owner_type(client, owner)
    encoded_owner = quote_segment(owner)
    if kind == "Organization":
        base_path = f"/orgs/{encoded_owner}/repos?type=all&per_page=100"
    else:
        base_path = f"/users/{encoded_owner}/repos?type=owner&per_page=100"
    found: list[tuple[str, str]] = []
    truncated = False
    skipped = 0
    for page in range(1, MAX_PAGES + 1):
        status, headers, body = client.get_with_headers(f"{base_path}&page={page}")
        if status != 200 or not isinstance(body, list):
            raise Stop(f"cannot list the repositories of {clean(owner)} (HTTP {status}); no report was written", 1)
        for item in body:
            if not isinstance(item, dict):
                skipped += 1
                continue
            archived = item.get("archived")
            fork = item.get("fork")
            if not isinstance(archived, bool) or not isinstance(fork, bool):
                skipped += 1
                continue
            if archived or fork:
                continue
            name = item.get("name")
            branch = item.get("default_branch")
            if (
                isinstance(name, str)
                and isinstance(branch, str)
                and NAME.match(name)
                and BRANCH.match(branch)
                and ".." not in branch
                and "//" not in branch
                and not branch.endswith("/")
            ):
                found.append((f"{owner}/{name}", branch))
            else:
                skipped += 1
        fetch_next, truncated = _pagination_step(headers, len(body), page)
        if not fetch_next:
            break
    return sorted(found), truncated, skipped


def _sum_readable_alerts(repos: list[dict]) -> dict[str, int]:
    counts = dict.fromkeys(SEVERITIES, 0)
    other = 0
    for r in repos:
        if isinstance(r["alerts"], dict):
            for severity in SEVERITIES:
                counts[severity] += r["alerts"][severity]
            other += r["alerts"].get("other", 0)
    if other:
        counts["other"] = other
    return counts


def totals(repos: list[dict], *, repos_truncated: bool = False, skipped_repos: int = 0) -> dict:
    pins_unreadable = sum(r["pins"]["status"] == "n/a" for r in repos)
    alerts_unreadable = sum(not isinstance(r["alerts"], dict) for r in repos)
    protection_unreadable = sum(r["protection"]["status"] in ("unknown", "n/a") for r in repos)
    ci_unreadable = sum(r["ci"] == "n/a" for r in repos)
    alerts_truncated = sum(bool(r.get("alerts_truncated")) for r in repos)
    protection_truncated = sum(bool(r.get("protection_truncated")) for r in repos)
    incomplete = skipped_repos > 0

    return {
        "repos": len(repos),
        "repos_truncated": repos_truncated,
        "skipped_repos": skipped_repos,
        "pins_behind": None if (pins_unreadable or incomplete) else sum(r["pins"]["status"] == "behind" for r in repos),
        "unprotected": None
        if (protection_unreadable or incomplete)
        else sum(r["protection"]["status"] == "unprotected" for r in repos),
        "ci_red": None if (ci_unreadable or incomplete) else sum(r["ci"] == "failure" for r in repos),
        "alerts": None if (alerts_unreadable or incomplete) else _sum_readable_alerts(repos),
        "alerts_truncated": alerts_truncated,
        "protection_truncated": protection_truncated,
        "unreadable": {
            "pins": pins_unreadable,
            "alerts": alerts_unreadable,
            "protection": protection_unreadable,
            "ci": ci_unreadable,
        },
    }


def cell(text: object) -> str:
    return clean(text).replace("\\", "\\\\").replace("|", "\\|").replace("`", "'")


def render(report: dict) -> str:
    t = report["totals"]
    repos = report["repos"]
    n = t["repos"]
    unreadable = t["unreadable"]
    u_pins = unreadable["pins"]
    u_prot = unreadable["protection"]
    u_ci = unreadable["ci"]
    u_alerts = unreadable["alerts"]
    t_alerts = t["alerts_truncated"]
    t_prot = t["protection_truncated"]
    skipped = t["skipped_repos"]

    if n == 0 and skipped:
        pins_summary = f"pins unavailable (0 readable, {skipped} skipped)"
    elif n > 0 and u_pins == n:
        skip_note = f"; {skipped} skipped" if skipped else ""
        pins_summary = f"pins unreadable for all {n}{skip_note}"
    elif u_pins > 0 or skipped:
        known_behind = sum(r["pins"]["status"] == "behind" for r in repos)
        pin_notes = []
        if u_pins:
            pin_notes.append(f"pins unreadable for {u_pins} of {n}")
        if skipped:
            pin_notes.append(f"{skipped} skipped")
        pins_summary = f"{known_behind} of {n - u_pins} readable behind on pins ({'; '.join(pin_notes)})"
    else:
        known_behind = sum(r["pins"]["status"] == "behind" for r in repos)
        pins_summary = f"{known_behind} behind on pins"

    if n == 0 and skipped:
        prot_summary = f"default branch protection unavailable (0 readable, {skipped} skipped)"
    elif n > 0 and u_prot == n:
        skip_note = f"; {skipped} skipped" if skipped else ""
        prot_summary = f"default branch protection unreadable for all {n}{skip_note}"
    elif u_prot > 0 or skipped:
        known_unprot = sum(r["protection"]["status"] == "unprotected" for r in repos)
        prot_notes = []
        if u_prot:
            prot_notes.append(f"protection unreadable for {u_prot} of {n}")
        if t_prot:
            prot_notes.append(f"rulesets truncated for {t_prot} of {n}")
        if skipped:
            prot_notes.append(f"{skipped} skipped")
        prot_summary = (
            f"{known_unprot} of {n - u_prot} readable with an unprotected default branch ({'; '.join(prot_notes)})"
        )
    else:
        known_unprot = sum(r["protection"]["status"] == "unprotected" for r in repos)
        prot_note = f" (rulesets truncated for {t_prot} of {n})" if t_prot else ""
        prot_summary = f"{known_unprot} with an unprotected default branch{prot_note}"

    if n == 0 and skipped:
        ci_summary = f"newest push unavailable (0 readable, {skipped} skipped)"
    elif n > 0 and u_ci == n:
        skip_note = f"; {skipped} skipped" if skipped else ""
        ci_summary = f"newest push unreadable for all {n}{skip_note}"
    elif u_ci > 0 or skipped:
        known_red = sum(r["ci"] == "failure" for r in repos)
        ci_notes = []
        if u_ci:
            ci_notes.append(f"newest push unreadable for {u_ci} of {n}")
        if skipped:
            ci_notes.append(f"{skipped} skipped")
        ci_summary = f"{known_red} of {n - u_ci} readable with a red default branch ({'; '.join(ci_notes)})"
    else:
        known_red = sum(r["ci"] == "failure" for r in repos)
        ci_summary = f"{known_red} with a red default branch"

    if n == 0 and skipped:
        alerts_summary = f"open alerts unavailable (0 readable, {skipped} skipped)"
    elif n > 0 and u_alerts == n:
        skip_note = f"; {skipped} skipped" if skipped else ""
        alerts_summary = f"open alerts unreadable for all {n}{skip_note}"
    else:
        alert_counts = t["alerts"] if t["alerts"] is not None else _sum_readable_alerts(repos)
        parts = [f"{alert_counts[s]} {s}" for s in SEVERITIES]
        if alert_counts.get("other"):
            parts.append(f"{alert_counts['other']} other")
        counts_str = ", ".join(parts)
        notes = []
        if u_alerts:
            notes.append(f"alerts not readable for {u_alerts} of {n}")
        if t_alerts:
            notes.append(f"truncated for {t_alerts} of {n}")
        if skipped:
            notes.append(f"{skipped} skipped")
        note_str = f" ({'; '.join(notes)})" if notes else ""
        if u_alerts or skipped:
            alerts_summary = f"open alerts across {n - u_alerts} readable: {counts_str}{note_str}"
        elif t_alerts:
            alerts_summary = f"open alerts at least {counts_str}{note_str}"
        else:
            alerts_summary = f"open alerts {counts_str}"

    lines = [
        "### Fleet status",
        "",
        f"Owners: {', '.join(cell(o) for o in report['owners'])}. Latest GYST release: {cell(report['latest'])}. "
        f"Generated {report['generated_at']}. "
        "`n/a` (and `unknown` for branch protection) means the token could not read it.",
        "",
    ]
    if t["repos_truncated"]:
        truncated_owners = report.get("truncated_owners") or []
        who = f" for {', '.join(cell(o) for o in truncated_owners)}" if truncated_owners else ""
        lines += [
            f"WARNING: Repository listing was truncated{who}; totals cover only the {n} listed repositories.",
            "",
        ]
    if skipped:
        lines += [
            f"WARNING: {skipped} repository entries were skipped due to invalid or missing metadata; "
            f"totals cover only the {n} listed repositories.",
            "",
        ]
    listing_notes = []
    if t["repos_truncated"]:
        listing_notes.append("truncated listing")
    if skipped:
        listing_notes.append(f"{skipped} skipped")
    listing_note = f" ({'; '.join(listing_notes)})" if listing_notes else ""
    lines += [
        f"{n} repositories{listing_note}: {pins_summary}, {prot_summary}, {ci_summary}; {alerts_summary}.",
        "",
        "| Repo | GYST pins | Alerts (C/H/M/L) | Default branch | Required checks | Newest push |",
        "|---|---|---|---|---|---|",
    ]
    for r in repos:
        pins = r["pins"]
        pin_cell = pins["status"] + (f" ({', '.join(pins['versions'])})" if pins["versions"] else "")
        alerts = r["alerts"]
        if alerts == "n/a":
            alert_cell = "n/a"
        else:
            other_note = f" (+{alerts['other']} other)" if alerts.get("other") else ""
            trunc_note = " (truncated)" if r.get("alerts_truncated") else ""
            alert_cell = "/".join(str(alerts[s]) for s in SEVERITIES) + other_note + trunc_note
        prot_status = r["protection"]["status"] + (" (truncated)" if r.get("protection_truncated") else "")
        checks = r["protection"]["required_checks"]
        lines.append(
            f"| {cell(r['repo'])} | {cell(pin_cell)} | {alert_cell} | {cell(prot_status)} | "
            f"{cell(', '.join(checks)) if checks else '-'} | {cell(r['ci'])} |"
        )
    return "\n".join(lines) + "\n"


def run(client: Client, owners: list[str], now: dt.datetime) -> dict:
    deduped: list[str] = []
    seen_owners: set[str] = set()
    for owner in owners:
        key = owner.lower()
        if key not in seen_owners:
            seen_owners.add(key)
            deduped.append(owner)
    latest = latest_tag(client)
    repos: list[dict] = []
    truncated_owners: list[str] = []
    skipped_repos = 0
    for owner in deduped:
        owner_repos, owner_truncated, owner_skipped = list_repos(client, owner)
        if owner_truncated:
            truncated_owners.append(owner)
        skipped_repos += owner_skipped
        repos.extend(read_repo(client, full, branch, latest) for full, branch in owner_repos)
    repos_truncated = bool(truncated_owners)
    summary_totals = totals(repos, repos_truncated=repos_truncated, skipped_repos=skipped_repos)
    report: dict = {
        "generated_at": now.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "latest": latest,
        "owners": deduped,
        "truncated": bool(
            repos_truncated
            or summary_totals["alerts_truncated"]
            or summary_totals["protection_truncated"]
            or skipped_repos
        ),
        "totals": summary_totals,
        "repos": repos,
    }
    if truncated_owners:
        report["truncated_owners"] = truncated_owners
    return report


def _stage_atomic(path: str, data: str, mode: int | None = None) -> str:
    if os.path.islink(path):
        raise OSError(f"refusing to write to symlink: {path}")
    if os.path.lexists(path):
        st = os.lstat(path)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"refusing to write to non-regular file: {path}")
    parent = os.path.dirname(os.path.abspath(path))
    tmp_path = ""
    try:
        with tempfile.NamedTemporaryFile(
            mode="w", encoding="utf-8", dir=parent, prefix=".fleet_status.", delete=False
        ) as handle:
            tmp_path = handle.name
            if mode is not None:
                os.fchmod(handle.fileno(), mode)
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        return tmp_path
    except Exception:
        if tmp_path:
            try:
                os.unlink(tmp_path)
            except OSError:
                pass
        raise


def _backup_existing(path: str) -> tuple[str | None, int | None]:
    if not os.path.lexists(path):
        return None, None
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError(f"refusing to back up non-regular file: {path}")
        if st.st_size > MAX_RESPONSE_BYTES:
            raise OSError(f"existing file exceeds backup size limit: {path}")
        orig_mode = stat.S_IMODE(st.st_mode)
        parent = os.path.dirname(os.path.abspath(path))
        backup_path = ""
        try:
            with (
                os.fdopen(fd, "rb") as src,
                tempfile.NamedTemporaryFile(dir=parent, prefix=".fleet_status.bak.", delete=False) as dst,
            ):
                fd = -1
                backup_path = dst.name
                os.fchmod(dst.fileno(), orig_mode)
                copied = 0
                while True:
                    chunk = src.read(65536)
                    if not chunk:
                        break
                    copied += len(chunk)
                    if copied > MAX_RESPONSE_BYTES:
                        raise OSError(f"existing file exceeded backup size limit while reading: {path}")
                    dst.write(chunk)
                dst.flush()
                os.fsync(dst.fileno())
            return backup_path, orig_mode
        except Exception:
            if backup_path:
                try:
                    os.unlink(backup_path)
                except OSError:
                    pass
            raise
    finally:
        if fd >= 0:
            os.close(fd)


def write_outputs_atomic(outputs: list[tuple[str, str]]) -> None:
    """Stage and fsync all target files, back up existing targets, then commit via os.replace with rollback."""
    staged: list[tuple[str, str, str | None]] = []
    committed: list[tuple[str, str | None]] = []
    try:
        for path, data in outputs:
            backup_path, orig_mode = _backup_existing(path)
            try:
                tmp_path = _stage_atomic(path, data, mode=orig_mode)
            except Exception:
                if backup_path:
                    try:
                        os.unlink(backup_path)
                    except OSError:
                        pass
                raise
            staged.append((tmp_path, path, backup_path))
        while staged:
            tmp_path, path, backup_path = staged.pop(0)
            try:
                os.replace(tmp_path, path)
            except Exception:
                staged.insert(0, (tmp_path, path, backup_path))
                for committed_path, committed_backup in reversed(committed):
                    try:
                        if committed_backup is not None:
                            os.replace(committed_backup, committed_path)
                        else:
                            os.unlink(committed_path)
                    except OSError:
                        pass
                committed.clear()
                raise
            committed.append((path, backup_path))
    finally:
        for tmp_path, _, backup_path in staged:
            for p in (tmp_path, backup_path):
                if p:
                    try:
                        os.unlink(p)
                    except OSError:
                        pass
        for _, backup_path in committed:
            if backup_path:
                try:
                    os.unlink(backup_path)
                except OSError:
                    pass


def main(
    argv: list[str] | None = None,
    transport: Transport = urllib_transport,
    sleep: Callable[[float], None] = time.sleep,
    environ: dict | None = None,
    now: dt.datetime | None = None,
) -> int:
    parser = argparse.ArgumentParser(description="Fleet status: pins, alert counts, protection and CI, counts only.")
    parser.add_argument(
        "--owner", action="append", help="user or organization to report on (repeatable; default ChiefGyk3D)"
    )
    parser.add_argument("--json", dest="json_path", help="write the JSON report here")
    parser.add_argument("--markdown", help="write the markdown table here (default: standard output)")
    parser.add_argument("--max-requests", type=int, default=MAX_REQUESTS)
    args = parser.parse_args(argv)
    owners = args.owner or ["ChiefGyk3D"]
    if not all(NAME.match(o) for o in owners) or args.max_requests < 1:
        print("fleet_status: an owner must be a GitHub login; --max-requests must be positive", file=sys.stderr)
        return 1
    env = os.environ if environ is None else environ
    token = env.get("GITHUB_TOKEN") or env.get("GH_TOKEN") or ""
    if not token:
        print(
            "fleet_status: no GITHUB_TOKEN or GH_TOKEN; unauthenticated reads allow 60 requests an hour",
            file=sys.stderr,
        )
    client = Client(transport, token, sleep, args.max_requests)
    try:
        report = run(client, owners, now or dt.datetime.now(dt.UTC))
    except Stop as stop:
        print(f"fleet_status: {stop}", file=sys.stderr)
        return stop.code
    table = render(report)
    file_outputs: list[tuple[str, str]] = []
    if args.markdown:
        file_outputs.append((args.markdown, table))
    if args.json_path:
        file_outputs.append((args.json_path, json.dumps(report, indent=2, sort_keys=True) + "\n"))
    try:
        if file_outputs:
            write_outputs_atomic(file_outputs)
    except OSError as err:
        print(f"fleet_status: cannot write report: {err}", file=sys.stderr)
        return 1
    if not args.markdown:
        sys.stdout.write(table)
    return 0


if __name__ == "__main__":
    sys.exit(main())
