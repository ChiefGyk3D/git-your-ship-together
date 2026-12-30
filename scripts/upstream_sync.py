#!/usr/bin/env python3
"""Pin an upstream GitHub release to a full commit SHA, but only after this job has watched it for a while.

Stdlib only. The workflow `upstream-sync.yml` carries a byte-identical copy of this file
(tests/test_upstream_sync.py holds the two together); a caller can also run it locally.

Subcommands, each configured through UPSYNC_* environment variables (the workflow passes every input that way):

    validate   check every input against a strict pattern
    plan       find the newest eligible release, resolve its tag to a commit SHA (annotated tags are
               dereferenced), apply the first-seen record and decide: none, hold or update
    record     write the first-seen record to the `upstream-seen` branch (bounded, idempotent push)
    pin        write the tag and the SHA into the pin file
    recheck    resolve the tag again and fail if it no longer points at the planned SHA
    collect    copy only the pin file and the declared commit paths out of the build tree (the build job)
    apply      validate that output in a fresh checkout and copy it in (the publishing job)
    open-prs       count the open pull requests of this repository's own bot for the branch
    no-open-prs    fail if any open pull request of this repository uses the branch
    leftover       say whether an existing branch may be reused (no pull request uses it, the job created it)
    refresh-check  say whether a single stale open pull request of this job may be refreshed

The hold is measured from when THIS job first saw a tag and commit pair, kept in `seen.json` on the branch
`upstream-seen` as {tag: {"sha": ..., "first_seen": "YYYY-MM-DDTHH:MM:SSZ"}}. Git dates and the release date are
chosen by whoever publishes the tag, so they never start or shorten the hold. A tag seen for the first time is
recorded and held. A tag seen again with the same SHA is held until first_seen plus the hold. A tag whose SHA
CHANGED has moved: the record is overwritten with the new SHA and a fresh first_seen, a warning is printed and the
hold starts over; a PR is never opened for a moved tag in the same run.

Every value that reaches a command line, a ref name or a workflow output is validated first, and what the API
returns is validated again; nothing from the network is printed unescaped.
"""

from __future__ import annotations

import argparse
import atexit
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, Protocol, TypeGuard

SEEN_BRANCH = "upstream-seen"
SEEN_FILE = "seen.json"
SEEN_REF = "refs/upstream-sync/seen"
REPO_RE = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
TAG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,99}")
SHA_RE = re.compile(r"[0-9a-f]{40}")
PATH_RE = re.compile(r"[A-Za-z0-9._][A-Za-z0-9._/-]{0,199}")
PREFIX_RE = re.compile(r"(?:[A-Za-z0-9._-]{1,50}/){1,3}")
TITLE_RE = re.compile(r"[A-Za-z0-9 ._:/#()\[\]{}+,-]{1,200}")
# GitHub-hosted Linux labels only: a runner that is reused between jobs could carry state from the build job into
# the publishing job, so no other label is accepted.
HOSTED_RUNNERS = ("ubuntu-22.04", "ubuntu-22.04-arm", "ubuntu-24.04", "ubuntu-24.04-arm", "ubuntu-latest")
TIME_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
SERVER_RE = re.compile(r"https://[A-Za-z0-9.-]{1,100}")
PLACEHOLDERS = ("{tag}", "{repo}")
MAX_COMMAND = 4000
MAX_FILTER = 200
MAX_PATHS = 50
MAX_RELEASE_PAGES = 30
MAX_RULE_PAGES = 10
MAX_OPEN_PRS = 100
MAX_ACTIVITY_ITEMS = 100
REQUIRED_RECORD_RULES = frozenset({"deletion", "non_fast_forward"})
BOT_PUSH_ACTIVITIES = frozenset({"branch_creation", "push", "force_push"})
MAX_JSON_BYTES = 1 << 20
MAX_API_BYTES = 8 << 20
API_TIMEOUT = 30
API_RETRIES = 2
GIT_TIMEOUT = 120
PUSH_ATTEMPTS = 3
DEREFERENCE_HOPS = 5
SAFE_PATH_ENV = "/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin"
# Options given to every git call: they outrank any configuration file.
GIT_SAFE_OPTIONS = ("core.hooksPath=/dev/null", "core.fsmonitor=false", "protocol.ext.allow=never")
# A credential helper that reads the token from the environment when git asks for it: the token is never in an
# argument, a configuration file or a derived value.
CREDENTIAL_HELPER = '!f() { echo username=x-access-token; echo "password=$GH_TOKEN"; }; f'
BOT_LOGIN = "github-actions[bot]"
BOT_EMAIL = "41898282+github-actions[bot]@users.noreply.github.com"
MAX_OUTPUT_FILE = 10 << 20
MAX_OUTPUT_TOTAL = 50 << 20
MAX_OUTPUT_FILES = 1000
ACTION_NONE, ACTION_HOLD, ACTION_UPDATE = "none", "hold", "update"
OUTCOME_NEW, OUTCOME_SAME, OUTCOME_MOVED, OUTCOME_RESET = "new", "same", "moved", "reset"
MAX_SKEW = timedelta(minutes=5)


class SyncError(Exception):
    """A problem the job must fail on. The message never contains an unescaped value from outside."""


class NotFound(SyncError):
    """The API answered 404."""


def q(value: object) -> str:
    """A value from outside, safe to print: JSON-escaped, one line, bounded."""
    text = value if isinstance(value, str) else repr(value)
    return json.dumps(text[:200], ensure_ascii=True)


# --- inputs -----------------------------------------------------------------------------------------


@dataclass(frozen=True)
class Config:
    repo: str
    pin_file: str
    tag_filter: str
    stable_only: bool
    hold_days: int
    build_command: str
    check_command: str
    commit_paths: tuple[str, ...]
    branch_prefix: str
    title_template: str
    runner: str
    dry_run: bool
    require_protected_record: bool
    refresh_stale_pr: bool


def safe_path(value: str) -> bool:
    """A plain relative path: a short allow-listed alphabet, no empty, `.`, `..` or `.git` component."""
    return bool(PATH_RE.fullmatch(value)) and not any(p in ("", ".", "..", ".git") for p in value.split("/"))


def prefix_ok(prefix: str) -> bool:
    """Every directory name must be one git accepts in a ref, and the first may not be the record branch's name
    (`upstream-seen/x` cannot exist beside the branch `upstream-seen`)."""
    parts = prefix.split("/")[:-1]
    if parts[0] == SEEN_BRANCH:
        return False
    return not any(p.startswith(".") or p.endswith((".", ".lock")) or ".." in p for p in parts)


def parse_config(env: Mapping[str, str]) -> tuple[Config | None, list[str]]:
    """Validate every input. Returns (config, problems); config is None when there is any problem."""
    problems: list[str] = []

    def get(name: str) -> str:
        return env.get(f"UPSYNC_{name}", "")

    repo = get("UPSTREAM_REPO")
    if not REPO_RE.fullmatch(repo) or any(p in (".", "..") for p in repo.split("/")):
        problems.append("upstream-repo must look like owner/name (letters, digits, dot, dash, underscore)")

    pin_file = get("PIN_FILE")
    if not safe_path(pin_file):
        problems.append("pin-file must be a plain relative path (letters, digits, dot, dash, underscore, slash)")

    tag_filter = get("TAG_FILTER")
    if len(tag_filter) > MAX_FILTER or any(c in tag_filter for c in "\x00\r\n"):
        problems.append(f"tag-filter must be one line of at most {MAX_FILTER} characters")
    else:
        try:
            re.compile(tag_filter)
        except re.error as exc:
            problems.append(f"tag-filter is not a valid regular expression ({q(str(exc))})")

    stable = get("STABLE_ONLY")
    if stable not in ("true", "false"):
        problems.append("stable-only must be exactly true or false")

    hold = get("HOLD_DAYS")
    if not re.fullmatch(r"[0-9]{1,3}", hold) or not 1 <= int(hold) <= 365:
        problems.append("hold-days must be a whole number from 1 to 365")

    build = get("BUILD_COMMAND")
    if not build.strip() or len(build) > MAX_COMMAND or "\x00" in build:
        problems.append(f"build-command is required (at most {MAX_COMMAND} characters, no NUL)")
    check = get("CHECK_COMMAND")
    if len(check) > MAX_COMMAND or "\x00" in check:
        problems.append(f"check-command must be at most {MAX_COMMAND} characters, no NUL")

    paths = tuple(get("COMMIT_PATHS").split())
    if len(paths) > MAX_PATHS or not all(safe_path(p) for p in paths):
        problems.append(f"commit-paths must be at most {MAX_PATHS} plain relative paths separated by spaces")

    prefix = get("BRANCH_PREFIX")
    if not PREFIX_RE.fullmatch(prefix) or not prefix_ok(prefix):
        problems.append("branch-prefix must be one to three directory names, ending in a slash (for example upstream/)")

    title = get("TITLE_TEMPLATE")
    leftover = title
    for holder in PLACEHOLDERS:
        leftover = leftover.replace(holder, "")
    if not TITLE_RE.fullmatch(title) or "{" in leftover or "}" in leftover:
        problems.append(
            "pr-title-template must be plain text of at most 200 characters; only {tag} and {repo} are placeholders"
        )

    runner = get("RUNNER")
    if runner not in HOSTED_RUNNERS:
        problems.append(f"runner must be one of the GitHub-hosted labels {', '.join(HOSTED_RUNNERS)}")

    dry = get("DRY_RUN")
    if dry not in ("true", "false"):
        problems.append("dry-run must be exactly true or false")

    protected = get("REQUIRE_PROTECTED_RECORD")
    if protected not in ("true", "false"):
        problems.append("require-protected-record must be exactly true or false")

    refresh = get("REFRESH_STALE_PR")
    if refresh not in ("true", "false"):
        problems.append("refresh-stale-pr must be exactly true or false")

    if problems:
        return None, problems
    return (
        Config(
            repo=repo,
            pin_file=pin_file,
            tag_filter=tag_filter,
            stable_only=stable == "true",
            hold_days=int(hold),
            build_command=build,
            check_command=check,
            commit_paths=paths,
            branch_prefix=prefix,
            title_template=title,
            runner=runner,
            dry_run=dry == "true",
            require_protected_record=protected == "true",
            refresh_stale_pr=refresh == "true",
        ),
        [],
    )


def valid_tag(tag: object) -> TypeGuard[str]:
    return isinstance(tag, str) and bool(TAG_RE.fullmatch(tag)) and ".." not in tag and not tag.endswith((".", ".lock"))


def branch_name(cfg: Config, tag: str) -> str:
    branch = f"{cfg.branch_prefix}{tag}"
    if branch == SEEN_BRANCH or not valid_tag(tag):
        raise SyncError("the pull request branch name is not allowed")
    return branch


def render_title(cfg: Config, tag: str) -> str:
    return cfg.title_template.replace("{tag}", tag).replace("{repo}", cfg.repo)


# --- the GitHub API ---------------------------------------------------------------------------------


class ApiLike(Protocol):
    def get(self, path: str) -> Any: ...


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect would carry the Authorization header to wherever it points; refuse it instead."""

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Api:
    """GET-only client for api.github.com: bounded time and size, a few retries, no redirects."""

    def __init__(self, token: str = "", base: str = "https://api.github.com") -> None:
        if not base.startswith("https://"):
            raise SyncError("the API base must be https")
        self.token = token
        self.base = base
        self.opener = urllib.request.build_opener(_NoRedirect)

    def get(self, path: str) -> Any:
        request = urllib.request.Request(
            f"{self.base}/{path}",
            headers={"Accept": "application/vnd.github+json", "User-Agent": "gyst-upstream-sync"},
        )
        if self.token:
            request.add_header("Authorization", f"Bearer {self.token}")
        last = "no attempt"
        for attempt in range(API_RETRIES + 1):
            try:
                with self.opener.open(request, timeout=API_TIMEOUT) as response:
                    body = response.read(MAX_API_BYTES + 1)
                if len(body) > MAX_API_BYTES:
                    raise SyncError("an API answer was larger than the limit")
                return json.loads(body)
            except urllib.error.HTTPError as exc:
                last = f"HTTP {exc.code}"
                if exc.code == 404:
                    raise NotFound("the GitHub API answered 404") from exc
                if exc.code < 500:  # a client error will not get better by asking again
                    break
            except (urllib.error.URLError, TimeoutError, ValueError) as exc:
                last = type(exc).__name__
            time.sleep(2**attempt)
        raise SyncError(f"the GitHub API lookup failed ({last})")


def fetch_releases(api: ApiLike, repo: str) -> list[Any]:
    """Every release, newest first, read a page of 100 at a time. More than MAX_RELEASE_PAGES pages is an error:
    choosing from part of the list could miss the release the filter is after."""
    base = f"repos/{repo}/releases?per_page=100"
    releases: list[Any] = []
    for page in range(1, MAX_RELEASE_PAGES + 1):
        batch = api.get(base if page == 1 else f"{base}&page={page}")
        if not isinstance(batch, list):
            raise SyncError("the releases answer is not a list")
        releases.extend(batch)
        if len(batch) < 100:
            return releases
    raise SyncError(f"the upstream has more than {MAX_RELEASE_PAGES * 100} releases; narrow the tag filter")


def select_release(releases: object, tag_filter: str, stable_only: bool) -> str | None:
    """The newest release by publish time whose tag is safe, matches the filter and (optionally) is stable."""
    if not isinstance(releases, list):
        raise SyncError("the releases answer is not a list")
    pattern = re.compile(tag_filter)
    best: tuple[str, str] | None = None
    for item in releases:
        if not isinstance(item, dict):
            continue
        tag, published = item.get("tag_name"), item.get("published_at")
        if item.get("draft") is not False or not valid_tag(tag) or not isinstance(published, str):
            continue
        if stable_only and item.get("prerelease") is not False:
            continue
        if not pattern.search(tag):
            continue
        if best is None or published >= best[0]:
            best = (published, tag)
    return best[1] if best else None


def resolve_tag(api: ApiLike, repo: str, tag: str) -> str:
    """The commit a tag points at. An annotated tag (even one that points at another tag) is dereferenced."""
    if not valid_tag(tag):
        raise SyncError("the tag name is not allowed")
    ref = api.get(f"repos/{repo}/git/ref/tags/{tag}")
    for _ in range(DEREFERENCE_HOPS + 1):
        obj = ref.get("object") if isinstance(ref, dict) else None
        if not isinstance(obj, dict) or not isinstance(obj.get("sha"), str) or not SHA_RE.fullmatch(obj["sha"]):
            raise SyncError(f"tag {tag} has no usable object")
        if obj.get("type") == "commit":
            return obj["sha"]
        if obj.get("type") != "tag":
            raise SyncError(f"tag {tag} does not resolve to a commit")
        ref = api.get(f"repos/{repo}/git/tags/{obj['sha']}")
    raise SyncError(f"tag {tag} is nested more than {DEREFERENCE_HOPS} levels deep")


# --- the first-seen record --------------------------------------------------------------------------


def stamp(moment: datetime) -> str:
    return moment.astimezone(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def parse_stamp(text: object) -> datetime:
    if not isinstance(text, str) or not TIME_RE.fullmatch(text):
        raise SyncError(f"a first_seen value is not YYYY-MM-DDTHH:MM:SSZ: {q(text)}")
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=UTC)
    except ValueError as exc:
        raise SyncError(f"a first_seen value is not a real time: {q(text)}") from exc


def _no_duplicates(pairs: list[tuple[str, object]]) -> dict[str, object]:
    out: dict[str, object] = {}
    for key, value in pairs:
        if key in out:
            raise ValueError(f"duplicate key {key!r}")
        out[key] = value
    return out


def parse_seen(text: str) -> dict[str, dict[str, str]]:
    """The record, strictly. A damaged record is an error: silently starting over would hide that it was edited."""
    if len(text.encode("utf-8", "replace")) > MAX_JSON_BYTES:
        raise SyncError(f"{SEEN_FILE} is larger than {MAX_JSON_BYTES} bytes")
    if not text.strip():
        return {}
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError) as exc:
        raise SyncError(f"{SEEN_FILE} is not valid JSON ({type(exc).__name__})") from exc
    if not isinstance(data, dict):
        raise SyncError(f"{SEEN_FILE} must be a JSON object")
    for tag, entry in data.items():
        if not valid_tag(tag):
            raise SyncError(f"{SEEN_FILE} has a tag that is not allowed: {q(tag)}")
        if not isinstance(entry, dict) or set(entry) != {"sha", "first_seen"}:
            raise SyncError(f"{SEEN_FILE}: the entry for {tag} must have exactly sha and first_seen")
        if not isinstance(entry["sha"], str) or not SHA_RE.fullmatch(entry["sha"]):
            raise SyncError(f"{SEEN_FILE}: the sha of {tag} is not a 40-character commit id")
        parse_stamp(entry["first_seen"])
    return data


def dump_seen(record: Mapping[str, object]) -> str:
    return json.dumps(record, indent=2, sort_keys=True) + "\n"


def entry_valid(entry: Mapping[str, str], now: datetime, published: datetime | None) -> bool:
    """A recorded first_seen is believable: not in the future (a few minutes of clock skew allowed) and, when the
    release's publish time is known, not earlier than it."""
    seen = parse_stamp(entry["first_seen"])
    return seen <= now + MAX_SKEW and (published is None or seen >= published)


def record_seen(
    record: Mapping[str, dict[str, str]], tag: str, sha: str, now: datetime, published: datetime | None = None
) -> tuple[dict[str, dict[str, str]], str]:
    """Apply one sighting. Returns (new record, outcome): new, same, moved or reset. The input is not modified.

    new:   the tag was never seen; it is recorded now.
    reset: the tag has an entry whose first_seen is not believable (see entry_valid); it is recorded again now.
    same:  the tag was seen with this SHA; the record, and so first_seen, stays as it is.
    moved: the tag was seen with another SHA; the record is overwritten with this SHA and a fresh first_seen.
    """
    out = {k: dict(v) for k, v in record.items()}
    known = out.get(tag)
    fresh = {"sha": sha, "first_seen": stamp(now)}
    if known is None:
        out[tag] = fresh
        return out, OUTCOME_NEW
    if not entry_valid(known, now, published):
        out[tag] = fresh
        return out, OUTCOME_RESET
    if known["sha"] == sha:
        return out, OUTCOME_SAME
    out[tag] = fresh
    return out, OUTCOME_MOVED


def release_published(releases: object, tag: str) -> datetime:
    """When the upstream says the release of `tag` was published (never used to start a hold, only to sanity-check)."""
    if isinstance(releases, list):
        for item in releases:
            if isinstance(item, dict) and item.get("tag_name") == tag and item.get("draft") is False:
                return parse_stamp(item.get("published_at"))
    raise SyncError(f"no published release found for {tag}")


@dataclass(frozen=True)
class Plan:
    action: str
    tag: str
    sha: str
    current: str
    first_seen: str
    seen_changed: bool
    outcome: str
    warnings: tuple[str, ...]
    notices: tuple[str, ...]
    published: datetime | None = None


def decide(
    cfg: Config,
    api: ApiLike,
    record: Mapping[str, dict[str, str]],
    pin: Mapping[str, object],
    now: datetime,
) -> Plan:
    current = pin.get("tag")
    if not isinstance(current, str) or not valid_tag(current):
        raise SyncError("the pin file has no usable tag")
    releases = fetch_releases(api, cfg.repo)
    tag = select_release(releases, cfg.tag_filter, cfg.stable_only)
    if tag is None:
        raise SyncError("no release of the upstream matches the tag filter")
    sha = resolve_tag(api, cfg.repo, tag)
    pinned = pin.get("sha")
    # The pinned tag is current only while it still points at the pinned commit; a moved one goes through the hold.
    if tag == current and (not isinstance(pinned, str) or not SHA_RE.fullmatch(pinned) or pinned == sha):
        return Plan(ACTION_NONE, tag, sha, current, "", False, "", (), (f"Already on {tag}.",))
    published = release_published(releases, tag)
    new_record, outcome = record_seen(record, tag, sha, now, published)
    first_seen = new_record[tag]["first_seen"]
    hold = cfg.hold_days
    if outcome == OUTCOME_RESET:
        warning = (
            f"The recorded first sight of {tag} ({record[tag]['first_seen']}) is not believable (in the future, or "
            f"before the release was published). Recording it again now: the {hold}-day hold starts over and no "
            f"pull request is opened in this run."
        )
        return Plan(ACTION_HOLD, tag, sha, current, first_seen, True, outcome, (warning,), (), published)
    if outcome == OUTCOME_NEW:
        note = f"First sight of {tag} at {sha}; holding for {hold} day(s) from now."
        return Plan(ACTION_HOLD, tag, sha, current, first_seen, True, outcome, (), (note,), published)
    if outcome == OUTCOME_MOVED:
        old = record[tag]
        warning = (
            f"Tag {tag} moved from {old['sha']} to {sha} since it was first seen at {old['first_seen']}. "
            f"Treating it as new: the {hold}-day hold starts over and no pull request is opened in this run."
        )
        return Plan(ACTION_HOLD, tag, sha, current, first_seen, True, outcome, (warning,), (), published)
    seconds = (now - parse_stamp(first_seen)).total_seconds()
    if seconds < hold * 86400:
        note = f"{tag} was first seen {first_seen} ({seconds / 86400:.1f} day(s) ago); holding for {hold} days."
        return Plan(ACTION_HOLD, tag, sha, current, first_seen, False, outcome, (), (note,), published)
    note = f"{tag} was first seen {first_seen} ({seconds / 86400:.1f} day(s) ago); the hold of {hold} days is over."
    return Plan(ACTION_UPDATE, tag, sha, current, first_seen, False, outcome, (), (note,), published)


# --- git --------------------------------------------------------------------------------------------


_HOME: list[str] = []


def neutral_home() -> str:
    """A fresh empty directory used as HOME, so no user-level git configuration can be read."""
    if not _HOME:
        path = tempfile.mkdtemp(prefix="upstream-sync-home-")
        atexit.register(shutil.rmtree, path, True)
        _HOME.append(path)
    return _HOME[0]


def git_env(token: str, server_url: str) -> dict[str, str]:
    """The environment for a git command: neutral (no inherited GIT_* variable, no user or system configuration, an
    empty HOME, a fixed PATH) plus, when there is a token, a credential helper that reads it from the environment
    when git asks. Nothing derived from the token is built, printed or stored."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_") and k not in ("BASH_ENV", "ENV", "HOME")}
    home = neutral_home()
    env.update(
        {
            "PATH": SAFE_PATH_ENV,
            "HOME": home,
            "XDG_CONFIG_HOME": home,
            "GIT_CONFIG_GLOBAL": "/dev/null",
            "GIT_CONFIG_SYSTEM": "/dev/null",
            "GIT_CONFIG_NOSYSTEM": "1",
            "GIT_TERMINAL_PROMPT": "0",
        }
    )
    if token:
        if not SERVER_RE.fullmatch(server_url):
            raise SyncError("GITHUB_SERVER_URL must be an https URL")
        env["GH_TOKEN"] = token
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = f"credential.{server_url}.helper"
        env["GIT_CONFIG_VALUE_0"] = CREDENTIAL_HELPER
    else:
        env.pop("GH_TOKEN", None)
    return env


def run_git(
    args: list[str], env: Mapping[str, str], cwd: Path, input_text: str | None = None, check: bool = True
) -> subprocess.CompletedProcess[str]:
    try:
        done = subprocess.run(
            ["git", *[x for option in GIT_SAFE_OPTIONS for x in ("-c", option)], *args],
            cwd=cwd,
            env=dict(env),
            input=input_text,
            capture_output=True,
            text=True,
            errors="replace",
            timeout=GIT_TIMEOUT,
            check=False,
        )
    except subprocess.TimeoutExpired as exc:
        raise SyncError(f"git {args[0]} did not finish in {GIT_TIMEOUT} seconds") from exc
    if check and done.returncode != 0:
        # git's own words may carry a URL or a path from outside; the exit code and the subcommand are enough.
        raise SyncError(f"git {args[0]} failed with exit code {done.returncode}")
    return done


def fetch_seen(env: Mapping[str, str], cwd: Path) -> tuple[str | None, dict[str, dict[str, str]]]:
    """(tip commit or None when the branch does not exist yet, the record on it)."""
    ls = run_git(["ls-remote", "--exit-code", "--heads", "origin", f"refs/heads/{SEEN_BRANCH}"], env, cwd, check=False)
    if ls.returncode == 2:  # `--exit-code`: no matching ref
        return None, {}
    if ls.returncode != 0:
        raise SyncError(f"git ls-remote failed with exit code {ls.returncode}")
    run_git(["fetch", "--no-tags", "--depth=1", "origin", f"+refs/heads/{SEEN_BRANCH}:{SEEN_REF}"], env, cwd)
    tip = run_git(["rev-parse", "--verify", SEEN_REF], env, cwd).stdout.strip()
    shown = run_git(["show", f"{tip}:{SEEN_FILE}"], env, cwd, check=False)
    if shown.returncode != 0:  # the branch exists, so a record that cannot be read must not restart tracking
        raise SyncError(f"{SEEN_BRANCH} exists but {SEEN_FILE} could not be read from it")
    return tip, parse_seen(shown.stdout)


def commit_record(env: Mapping[str, str], cwd: Path, tip: str | None, text: str, message: str) -> str:
    """A commit on top of `tip` whose tree is tip's tree with seen.json replaced, built without touching the
    working tree or the index of the checkout."""
    with tempfile.TemporaryDirectory(prefix="upstream-sync-") as scratch:
        index_env = {
            **env,
            "GIT_INDEX_FILE": str(Path(scratch) / "index"),
            "GIT_AUTHOR_NAME": BOT_LOGIN,
            "GIT_AUTHOR_EMAIL": BOT_EMAIL,
            "GIT_COMMITTER_NAME": BOT_LOGIN,
            "GIT_COMMITTER_EMAIL": BOT_EMAIL,
        }
        if tip:
            run_git(["read-tree", tip], index_env, cwd)
        blob = run_git(["hash-object", "-w", "--stdin"], index_env, cwd, input_text=text).stdout.strip()
        run_git(["update-index", "--add", "--cacheinfo", f"100644,{blob},{SEEN_FILE}"], index_env, cwd)
        tree = run_git(["write-tree"], index_env, cwd).stdout.strip()
        parent = ["-p", tip] if tip else []
        return run_git(["commit-tree", tree, *parent, "-m", message], index_env, cwd).stdout.strip()


def publish_seen(
    env: Mapping[str, str],
    cwd: Path,
    tag: str,
    sha: str,
    now: datetime,
    sleep: Callable[[float], None] = time.sleep,
    published: datetime | None = None,
) -> str:
    """Record one sighting on the `upstream-seen` branch. Returns `unchanged` or `pushed`.

    Idempotent: the record is recomputed from what the branch holds right now, and nothing is pushed when it
    already says the same. A rejected push (someone else moved the branch) is retried from a fresh fetch, at
    most PUSH_ATTEMPTS times. The push names one ref and is never forced, so no other branch is touched.
    """
    for attempt in range(1, PUSH_ATTEMPTS + 1):
        tip, remote = fetch_seen(env, cwd)
        merged, _ = record_seen(remote, tag, sha, now, published)
        if tip is not None and merged == remote:
            return "unchanged"
        commit = commit_record(env, cwd, tip, dump_seen(merged), f"Record first sight of {tag}")
        pushed = run_git(["push", "origin", f"{commit}:refs/heads/{SEEN_BRANCH}"], env, cwd, check=False)
        if pushed.returncode == 0:
            return "pushed"
        print(f"::notice::Pushing {SEEN_BRANCH} was rejected (attempt {attempt} of {PUSH_ATTEMPTS}).")
        if attempt < PUSH_ATTEMPTS:
            sleep(2**attempt)
    raise SyncError(f"could not push {SEEN_BRANCH} in {PUSH_ATTEMPTS} attempts")


# --- the pin file -----------------------------------------------------------------------------------


def read_pin(root: Path, name: str, repo: str) -> dict[str, object]:
    path = (root / name).resolve()
    if not path.is_relative_to(root.resolve()) or not path.is_file():
        raise SyncError("the pin file is not a regular file inside the repository")
    if path.stat().st_size > MAX_JSON_BYTES:
        raise SyncError("the pin file is too large")
    try:
        pin = json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError, UnicodeDecodeError) as exc:
        raise SyncError(f"the pin file is not valid JSON ({type(exc).__name__})") from exc
    if not isinstance(pin, dict):
        raise SyncError("the pin file must be a JSON object")
    if pin.get("repo") != repo:
        raise SyncError("the pin file's repo is not the upstream-repo input")
    return pin


def write_pin(root: Path, name: str, repo: str, tag: str, sha: str) -> None:
    if not valid_tag(tag) or not SHA_RE.fullmatch(sha):
        raise SyncError("the tag or the commit id to pin is not valid")
    pin = read_pin(root, name, repo)
    pin["tag"], pin["sha"] = tag, sha
    path = (root / name).resolve()
    path.write_text(json.dumps(pin, indent=2) + "\n", encoding="utf-8")


def fetch_branch_rules(api: ApiLike, repo: str, branch: str) -> set[str]:
    """Active branch ruleset rule types for `branch` via `GET /repos/{repo}/rules/branches/{branch}`, which works
    with `contents: read`. Fails closed on any unexpected response or when pagination hits the cap."""
    encoded = urllib.parse.quote(branch, safe="")
    base = f"repos/{repo}/rules/branches/{encoded}?per_page=100"
    types: set[str] = set()
    for page in range(1, MAX_RULE_PAGES + 1):
        batch = api.get(base if page == 1 else f"{base}&page={page}")
        if not isinstance(batch, list):
            raise SyncError("the branch rules answer is not a list")
        for item in batch:
            if not isinstance(item, dict) or not isinstance(item.get("type"), str) or not item["type"]:
                raise SyncError("the branch rules answer has an unusable rule entry")
            types.add(item["type"])
        if len(batch) < 100:
            return types
    raise SyncError(f"branch {branch} has more than {MAX_RULE_PAGES * 100} active rules")


def record_branch_protection_problem(api: ApiLike, repo: str) -> str | None:
    """None when the record branch exists, GitHub reports it protected, and active branch rules enforce both
    `deletion` and `non_fast_forward`. Otherwise a plain reason why it fails; unexpected API answers raise."""
    try:
        data = api.get(f"repos/{repo}/branches/{SEEN_BRANCH}")
    except NotFound:
        return "does not exist yet"
    if not isinstance(data, dict) or not isinstance(data.get("protected"), bool):
        raise SyncError("the record branch answer has no usable `protected` value")
    if not data["protected"]:
        return "is not protected"
    rules = fetch_branch_rules(api, repo, SEEN_BRANCH)
    missing = sorted(REQUIRED_RECORD_RULES - rules)
    if missing:
        return f"has no active branch ruleset enforcing {', '.join(missing)}"
    return None


def record_branch_protected(api: ApiLike, repo: str) -> bool:
    """Whether the record branch exists, GitHub reports it protected, and active branch rules enforce deletion
    and non-fast-forward protection."""
    return record_branch_protection_problem(api, repo) is None


def require_protected_record(plan: Plan, cfg: Config, api: ApiLike, repo: str) -> Plan:
    """An update needs the record branch to be protected by active rules blocking deletion and force pushes:
    the hold is only as good as the record it is measured from. Otherwise the first sight is still recorded,
    and the plan stays a hold with a warning."""
    if plan.action != ACTION_UPDATE or not cfg.require_protected_record:
        return plan
    problem = record_branch_protection_problem(api, repo)
    if problem is None:
        return plan
    warning = (
        f"The {SEEN_BRANCH} branch {problem}, so {plan.tag} is held even though its hold is over. "
        f"Protect {SEEN_BRANCH} with an active branch ruleset enforcing deletion and non_fast_forward "
        f"(no force pushes, no deletion; classic branch protection alone cannot be verified with contents: read) "
        f"and run again, or set require-protected-record to false (not recommended)."
    )
    return replace(plan, action=ACTION_HOLD, warnings=(*plan.warnings, warning))


# --- what the build hands over ----------------------------------------------------------------------


def artifact_name(repo: str) -> str:
    return "upstream-sync-" + repo.replace("/", "__")


def allowed_output(cfg: Config, rel: str) -> bool:
    """The pin file itself, or a file at or below one of the declared commit paths. Nothing else leaves the build."""
    return safe_path(rel) and (
        rel == cfg.pin_file or any(rel == p or rel.startswith(p + "/") for p in cfg.commit_paths)
    )


def list_files(root: Path, rel: str) -> list[str]:
    """Every regular file at `rel` (a file) or below it (a directory), by relative path. A symlink, a device, a
    FIFO or a name outside the safe alphabet anywhere on the way is an error."""
    try:
        mode = os.lstat(root / rel).st_mode
    except OSError as exc:
        raise SyncError(f"the build left no file or directory at {q(rel)}") from exc
    if stat.S_ISREG(mode):
        return [rel]
    if not stat.S_ISDIR(mode):
        raise SyncError(f"{q(rel)} is not a regular file or a directory")
    found: list[str] = []
    for name in sorted(os.listdir(root / rel)):
        child = f"{rel}/{name}"
        if not safe_path(child):
            raise SyncError(f"a file name under {q(rel)} is not allowed")
        found.extend(list_files(root, child))
    return found


def check_sizes(root: Path, files: list[str]) -> None:
    if not files or len(files) > MAX_OUTPUT_FILES:
        raise SyncError(f"the output must be between 1 and {MAX_OUTPUT_FILES} files")
    total = 0
    for rel in files:
        size = os.lstat(root / rel).st_size
        if size > MAX_OUTPUT_FILE:
            raise SyncError(f"{q(rel)} is larger than {MAX_OUTPUT_FILE} bytes")
        total += size
    if total > MAX_OUTPUT_TOTAL:
        raise SyncError(f"the output is larger than {MAX_OUTPUT_TOTAL} bytes in all")


def collect_outputs(root: Path, cfg: Config, dest: Path) -> list[str]:
    """Copy the pin file and the declared commit paths out of the build tree into an empty `dest`."""
    if dest.exists() and any(dest.iterdir()):
        raise SyncError("the output directory is not empty")
    files: list[str] = []
    for rel in (cfg.pin_file, *cfg.commit_paths):
        for item in list_files(root, rel):
            if item not in files:
                files.append(item)
    check_sizes(root, files)
    for rel in files:
        target = dest / rel
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(root / rel, target)
    return files


def list_artifact(src: Path, cfg: Config) -> list[str]:
    """The files of a downloaded artifact, each checked: relative, allowed, a regular file, no link anywhere."""
    if src.is_symlink() or not src.is_dir():
        raise SyncError("the artifact is not a directory")
    files: list[str] = []
    for dirpath, dirnames, filenames in os.walk(src, followlinks=False):
        here = Path(dirpath)
        for name in dirnames:
            if (here / name).is_symlink():
                raise SyncError("the artifact holds a symbolic link")
        for name in filenames:
            path = here / name
            rel = path.relative_to(src).as_posix()
            if not stat.S_ISREG(os.lstat(path).st_mode):
                raise SyncError(f"the artifact holds something that is not a regular file: {q(rel)}")
            if not allowed_output(cfg, rel):
                raise SyncError(f"the artifact holds a file that is not the pin file or under a commit path: {q(rel)}")
            files.append(rel)
    files.sort()
    check_sizes(src, files)
    return files


def apply_outputs(src: Path, root: Path, cfg: Config, tag: str, sha: str) -> list[str]:
    """Validate a downloaded artifact and copy its files into the fresh checkout `root`."""
    files = list_artifact(src, cfg)
    if cfg.pin_file not in files:
        raise SyncError("the artifact has no pin file")
    try:
        pin = json.loads((src / cfg.pin_file).read_text(encoding="utf-8"), object_pairs_hook=_no_duplicates)
    except (ValueError, RecursionError, UnicodeDecodeError) as exc:
        raise SyncError("the pinned file in the artifact is not valid JSON") from exc
    if not isinstance(pin, dict) or pin.get("repo") != cfg.repo or pin.get("tag") != tag or pin.get("sha") != sha:
        raise SyncError("the pin file in the artifact does not hold the planned repo, tag and commit")
    base = root.resolve()
    for rel in files:
        target = root / rel
        parent = target.parent.resolve()
        if not parent.is_relative_to(base) or ".git" in parent.relative_to(base).parts:
            raise SyncError(f"{q(rel)} would be written outside the allowed tree")
        target.parent.mkdir(parents=True, exist_ok=True)
        if os.path.lexists(target) and not stat.S_ISREG(os.lstat(target).st_mode):
            raise SyncError(f"{q(rel)} exists in the repository and is not a regular file")
        shutil.copyfile(src / rel, target)
    return files


def same_repo_open_prs(api: ApiLike, repo: str, branch: str) -> list[dict[str, Any]]:
    """Open pull requests whose head is `branch` in THIS repository, whoever opened them. One from a fork is
    left out: its branch is not ours."""
    head = urllib.parse.quote(f"{repo.split('/')[0]}:{branch}", safe="")
    pulls = api.get(f"repos/{repo}/pulls?state=open&head={head}&per_page={MAX_OPEN_PRS}")
    if not isinstance(pulls, list):
        raise SyncError("the pull request answer is not a list")
    if len(pulls) >= MAX_OPEN_PRS:
        raise SyncError("too many open pull requests for this branch")
    found = []
    for pr in pulls:
        if not isinstance(pr, dict):
            continue
        head_info = pr.get("head")
        head_repo = head_info.get("repo") if isinstance(head_info, dict) else None
        if not isinstance(head_info, dict) or head_info.get("ref") != branch or not isinstance(head_repo, dict):
            continue
        if str(head_repo.get("full_name", "")).lower() == repo.lower():
            found.append(pr)
    return found


def is_own_pr(pr: Mapping[str, Any]) -> bool:
    user = pr.get("user")
    return isinstance(user, dict) and user.get("login") == BOT_LOGIN and user.get("type") == "Bot"


def own_open_prs(api: ApiLike, repo: str, branch: str) -> list[dict[str, Any]]:
    """Open pull requests that count as ours: head branch `branch` in THIS repository, opened by the Actions bot.
    A pull request from a fork, or by anyone else, does not count."""
    return [pr for pr in same_repo_open_prs(api, repo, branch) if is_own_pr(pr)]


def count_own_open_prs(api: ApiLike, repo: str, branch: str) -> int:
    return len(own_open_prs(api, repo, branch))


def pr_names_commit(pr: Mapping[str, Any], sha: str) -> bool:
    return sha in str(pr.get("body") or "")


def bot_commit_sha(commit: object) -> str | None:
    """The 40-character commit SHA when `commit` was created by this job's bot identity, else None."""
    info = commit.get("commit") if isinstance(commit, dict) else None
    author = info.get("author") if isinstance(info, dict) else None
    linked = commit.get("author") if isinstance(commit, dict) else None
    sha = commit.get("sha") if isinstance(commit, dict) else None
    if (
        isinstance(author, dict)
        and author.get("email") == BOT_EMAIL
        and author.get("name") == BOT_LOGIN
        and isinstance(linked, dict)
        and linked.get("login") == BOT_LOGIN
        and isinstance(sha, str)
        and bool(SHA_RE.fullmatch(sha))
    ):
        return sha
    return None


def bot_push_activity_problem(api: ApiLike, repo: str, branch: str, tip_sha: str) -> str | None:
    """None when the latest authenticated repository activity on `refs/heads/{branch}` pushed `tip_sha` as
    `github-actions[bot]` (`Bot`). Returns a plain problem string when activity is absent or non-bot; raises
    SyncError on malformed payloads or pagination overflow (fail closed)."""
    target_ref = f"refs/heads/{branch}"
    encoded = urllib.parse.quote(target_ref, safe="")
    activities = api.get(f"repos/{repo}/activity?ref={encoded}&per_page={MAX_ACTIVITY_ITEMS}")
    if not isinstance(activities, list):
        raise SyncError("the branch activity answer is not a list")
    if len(activities) >= MAX_ACTIVITY_ITEMS:
        raise SyncError("too many activity records for this branch")
    latest: dict[str, Any] | None = None
    for item in activities:
        if (
            not isinstance(item, dict)
            or not isinstance(item.get("ref"), str)
            or not isinstance(item.get("after"), str)
            or not isinstance(item.get("activity_type"), str)
        ):
            raise SyncError("the branch activity answer has an unusable entry")
        if latest is None and item["ref"] == target_ref:
            latest = item
    if latest is None:
        return "no authenticated push activity found for this branch; it is left as it is"
    actor = latest.get("actor")
    pushed_by_bot = (
        latest["after"] == tip_sha
        and latest["activity_type"] in BOT_PUSH_ACTIVITIES
        and isinstance(actor, dict)
        and actor.get("login") == BOT_LOGIN
        and actor.get("type") == "Bot"
    )
    if not pushed_by_bot:
        return "the branch tip was not pushed by this job; it is left as it is"
    return None


def refuse_stale_pr(prs: list[dict[str, Any]], tag: str, sha: str) -> None:
    """Our pull request names the commit it pins. When the tag has moved since, an open one is for an older commit
    and would hide the new one for good; fail with the way out instead of skipping silently."""
    if prs and not any(pr_names_commit(pr, sha) for pr in prs):
        raise SyncError(
            f"an open pull request of this job proposes an older commit of {tag}, which now points at {sha}; "
            f"close it (the branch is reused) or set refresh-stale-pr to true so the next run updates it"
        )


def inspect_stale_pr(
    api: ApiLike,
    repo: str,
    branch: str,
    sha: str,
    expected_pr: int | None = None,
    expected_tip: str | None = None,
) -> tuple[str, int | None, str]:
    """Check whether a stale bot pull request on `branch` may be refreshed to `sha`.

    Returns `(status, pr_number, tip_sha)`:
      - `("current", None, "")` when an open bot PR already names `sha` (only if `expected_tip` is None)
      - `("refresh", pr_number, tip_sha)` when exactly one same-repo open PR uses `branch`, it is owned by this
        job's bot, it does not yet name `sha`, its number and tip match any expected values, and the branch tip
        matches `pr.head.sha` and was created by this job's bot.
    Raises SyncError on any other state (fail closed).
    """
    same_prs = same_repo_open_prs(api, repo, branch)
    own_prs = [pr for pr in same_prs if is_own_pr(pr)]
    if any(pr_names_commit(pr, sha) for pr in own_prs):
        if expected_tip is not None:
            raise SyncError("the pull request was already updated to this commit; not pushing")
        return "current", None, ""
    if not own_prs:
        raise SyncError("no open pull request of this job uses this branch; not refreshing")
    if len(same_prs) != 1 or len(own_prs) != 1:
        raise SyncError("more than one open pull request of this repository uses this branch; leaving it alone")
    pr = own_prs[0]
    number = pr.get("number")
    if isinstance(number, bool) or not isinstance(number, int) or number <= 0:
        raise SyncError("the stale pull request answer has no usable number")
    if expected_pr is not None and number != expected_pr:
        raise SyncError("the open pull request number changed since it was inspected; not refreshing")
    head_info = pr.get("head")
    head_sha = head_info.get("sha") if isinstance(head_info, dict) else None
    if not isinstance(head_sha, str) or not SHA_RE.fullmatch(head_sha):
        raise SyncError("the stale pull request has no usable head commit")
    commit = api.get(f"repos/{repo}/commits/{urllib.parse.quote(branch, safe='')}")
    tip_sha = bot_commit_sha(commit)
    if tip_sha is None:
        raise SyncError("the branch tip was not created by this job; it is left as it is")
    if tip_sha != head_sha:
        raise SyncError("the branch tip does not match the pull request head; leaving it alone")
    if expected_tip is not None and tip_sha != expected_tip:
        raise SyncError("the branch tip moved since it was inspected; not pushing")
    activity_problem = bot_push_activity_problem(api, repo, branch, tip_sha)
    if activity_problem is not None:
        raise SyncError(activity_problem)
    return "refresh", number, tip_sha


def inspect_leftover(api: ApiLike, repo: str, branch: str, expected_tip: str | None = None) -> tuple[str | None, str]:
    """(problem, tip). A leftover branch is reused only when no open pull request of this repository uses it
    (whoever opened it), its tip was authored by this job's bot identity, and the latest authenticated repository
    activity confirms this job's bot pushed that tip; `tip` is the commit that was inspected, so the push can
    insist on it."""
    if same_repo_open_prs(api, repo, branch):
        return "an open pull request uses this branch name; it is left as it is", ""
    commit = api.get(f"repos/{repo}/commits/{urllib.parse.quote(branch, safe='')}")
    sha = bot_commit_sha(commit)
    if sha is None:
        return "the branch tip was not created by this job; it is left as it is", ""
    if expected_tip is not None and sha != expected_tip:
        return "the branch tip moved since it was inspected; not pushing", ""
    activity_problem = bot_push_activity_problem(api, repo, branch, sha)
    if activity_problem is not None:
        return activity_problem, ""
    return None, sha


def leftover_problem(api: ApiLike, repo: str, branch: str) -> str | None:
    return inspect_leftover(api, repo, branch)[0]


# --- command line -----------------------------------------------------------------------------------


def write_outputs(pairs: Mapping[str, str]) -> None:
    """Outputs are limited to validated values (tags, commit ids, times, titles): none can hold a newline."""
    if any("\n" in v or "\r" in v for v in pairs.values()):
        raise SyncError("an output value contains a newline")
    lines = "".join(f"{k}={v}\n" for k, v in pairs.items())
    target = os.environ.get("GITHUB_OUTPUT")
    if target:
        with open(target, "a", encoding="utf-8") as handle:
            handle.write(lines)
    else:
        print(lines, end="")


def load_config() -> Config:
    cfg, problems = parse_config(os.environ)
    if cfg is None:
        for problem in problems:
            print(f"::error title=input::{problem}")
        raise SyncError("an input is not valid")
    return cfg


def env_tag_sha() -> tuple[str, str]:
    tag, sha = os.environ.get("UPSYNC_TAG", ""), os.environ.get("UPSYNC_SHA", "")
    if not valid_tag(tag) or not SHA_RE.fullmatch(sha):
        raise SyncError("UPSYNC_TAG or UPSYNC_SHA is missing or not valid")
    return tag, sha


def env_repository() -> str:
    """The repository this job runs in (the caller's), not the upstream."""
    repo = os.environ.get("GITHUB_REPOSITORY", "")
    if not REPO_RE.fullmatch(repo):
        raise SyncError("GITHUB_REPOSITORY is missing or not valid")
    return repo


def env_optional_tip() -> str | None:
    tip = os.environ.get("UPSYNC_EXPECT_TIP", "")
    if not tip:
        return None
    if not SHA_RE.fullmatch(tip):
        raise SyncError("UPSYNC_EXPECT_TIP is not a 40-character commit id")
    return tip


def env_optional_pr() -> int | None:
    raw = os.environ.get("UPSYNC_REFRESH_PR", "")
    if not raw:
        return None
    if not re.fullmatch(r"[1-9][0-9]{0,9}", raw):
        raise SyncError("UPSYNC_REFRESH_PR is not a positive pull request number")
    return int(raw)


def env_git() -> dict[str, str]:
    return git_env(os.environ.get("GH_TOKEN", ""), os.environ.get("GITHUB_SERVER_URL", "https://github.com"))


def cmd_validate() -> int:
    load_config()
    print("ok   every input is valid")
    return 0


def cmd_plan() -> int:
    cfg = load_config()
    root = Path.cwd()
    pin = read_pin(root, cfg.pin_file, cfg.repo)
    _, record = fetch_seen(env_git(), root)
    now = datetime.now(UTC).replace(microsecond=0)
    api = Api(os.environ.get("GH_TOKEN", ""))
    plan = decide(cfg, api, record, pin, now)
    plan = require_protected_record(plan, cfg, api, env_repository())
    branch = branch_name(cfg, plan.tag)
    opened = 0
    refresh_pr = ""
    if plan.action == ACTION_UPDATE:
        prs = own_open_prs(api, env_repository(), branch)
        if prs and not any(pr_names_commit(pr, plan.sha) for pr in prs):
            if not cfg.refresh_stale_pr:
                refuse_stale_pr(prs, plan.tag, plan.sha)
            status, number, _ = inspect_stale_pr(api, env_repository(), branch, plan.sha)
            if status == "refresh" and number is not None:
                refresh_pr = str(number)
        opened = len(prs)
    # A dry run builds and checks whatever candidate there is (held or already proposed); it still writes nothing.
    build = (plan.action == ACTION_UPDATE and (opened == 0 or bool(refresh_pr))) or (
        cfg.dry_run and plan.action != ACTION_NONE
    )
    for message in plan.warnings:
        print(f"::warning title=upstream sync::{message}")
    for message in plan.notices:
        print(f"::notice::{message}")
    write_outputs(
        {
            "action": plan.action,
            "tag": plan.tag,
            "sha": plan.sha,
            "current": plan.current,
            "first_seen": plan.first_seen,
            "now": stamp(now),
            "published": stamp(plan.published) if plan.published else "",
            "seen_changed": "true" if plan.seen_changed else "false",
            "branch": branch,
            "title": render_title(cfg, plan.tag),
            "artifact": artifact_name(cfg.repo),
            "open": str(opened),
            "refresh_pr": refresh_pr,
            "build": "true" if build else "false",
        }
    )
    return 0


def cmd_record() -> int:
    tag, sha = env_tag_sha()
    now = parse_stamp(os.environ.get("UPSYNC_NOW", ""))
    published = parse_stamp(os.environ.get("UPSYNC_PUBLISHED", ""))
    result = publish_seen(env_git(), Path.cwd(), tag, sha, now, published=published)
    print(f"ok   {SEEN_BRANCH} {result}")
    return 0


def cmd_pin() -> int:
    cfg = load_config()
    tag, sha = env_tag_sha()
    write_pin(Path.cwd(), cfg.pin_file, cfg.repo, tag, sha)
    print(f"ok   pinned {tag} at {sha}")
    return 0


def cmd_collect() -> int:
    cfg = load_config()
    dest = Path(os.environ.get("UPSYNC_ARTIFACT_DIR", ""))
    if not dest.is_absolute():
        raise SyncError("UPSYNC_ARTIFACT_DIR must be an absolute path")
    files = collect_outputs(Path.cwd(), cfg, dest)
    print(f"ok   {len(files)} file(s) collected")
    return 0


def cmd_apply() -> int:
    cfg = load_config()
    tag, sha = env_tag_sha()
    src = Path(os.environ.get("UPSYNC_ARTIFACT_DIR", ""))
    if not src.is_absolute():
        raise SyncError("UPSYNC_ARTIFACT_DIR must be an absolute path")
    files = apply_outputs(src, Path.cwd(), cfg, tag, sha)
    write_outputs({"branch": branch_name(cfg, tag), "title": render_title(cfg, tag)})
    print(f"ok   {len(files)} file(s) applied")
    return 0


def cmd_open_prs() -> int:
    cfg = load_config()
    tag, _ = env_tag_sha()
    print(count_own_open_prs(Api(os.environ.get("GH_TOKEN", "")), env_repository(), branch_name(cfg, tag)))
    return 0


def cmd_no_open_prs() -> int:
    """Fail closed if any open pull request of this repository uses the target branch."""
    cfg = load_config()
    tag, _ = env_tag_sha()
    if same_repo_open_prs(Api(os.environ.get("GH_TOKEN", "")), env_repository(), branch_name(cfg, tag)):
        print("::error title=reserved branch::an open pull request uses this branch name; it is left as it is")
        return 1
    print("ok   no open pull request uses the branch")
    return 0


def cmd_leftover() -> int:
    """Exit 0 and print the inspected tip only when the existing branch may be reused; otherwise fail with a message."""
    cfg = load_config()
    tag, _ = env_tag_sha()
    problem, tip = inspect_leftover(
        Api(os.environ.get("GH_TOKEN", "")),
        env_repository(),
        branch_name(cfg, tag),
        expected_tip=env_optional_tip(),
    )
    if problem:
        print(f"::error title=reserved branch::{problem}")
        return 1
    print(tip)  # the one line the workflow reads: the tip that was inspected
    return 0


def cmd_refresh_check() -> int:
    """Verify that a stale open bot pull request may be refreshed, and print `current` or `<number> <tip>`."""
    cfg = load_config()
    if not cfg.refresh_stale_pr:
        raise SyncError("refresh-stale-pr is false; refusing to refresh an open pull request")
    tag, sha = env_tag_sha()
    status, number, tip = inspect_stale_pr(
        Api(os.environ.get("GH_TOKEN", "")),
        env_repository(),
        branch_name(cfg, tag),
        sha,
        expected_pr=env_optional_pr(),
        expected_tip=env_optional_tip(),
    )
    if status == "current":
        print("current")
        return 0
    print(f"{number} {tip}")
    return 0


def cmd_recheck() -> int:
    cfg = load_config()
    tag, sha = env_tag_sha()
    now = resolve_tag(Api(os.environ.get("GH_TOKEN", "")), cfg.repo, tag)
    if now != sha:
        print(
            f"::error title=tag moved::Tag {tag} moved from {sha} to {now} during the run; not opening a pull request."
        )
        return 1
    print(f"ok   {tag} still points at {sha}")
    return 0


COMMANDS = {
    "validate": cmd_validate,
    "plan": cmd_plan,
    "record": cmd_record,
    "pin": cmd_pin,
    "recheck": cmd_recheck,
    "collect": cmd_collect,
    "apply": cmd_apply,
    "open-prs": cmd_open_prs,
    "no-open-prs": cmd_no_open_prs,
    "leftover": cmd_leftover,
    "refresh-check": cmd_refresh_check,
}


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=(__doc__ or "").split("\n")[0])
    parser.add_argument("command", choices=sorted(COMMANDS))
    args = parser.parse_args(argv)
    try:
        return COMMANDS[args.command]()
    except SyncError as exc:
        print(f"::error title=upstream sync::{exc}")
        return 1


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
