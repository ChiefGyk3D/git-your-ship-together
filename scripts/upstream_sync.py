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
import base64
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, Protocol

SEEN_BRANCH = "upstream-seen"
SEEN_FILE = "seen.json"
SEEN_REF = "refs/upstream-sync/seen"
REPO_RE = re.compile(r"[A-Za-z0-9_.-]{1,100}/[A-Za-z0-9_.-]{1,100}")
TAG_RE = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]{0,99}")
SHA_RE = re.compile(r"[0-9a-f]{40}")
PATH_RE = re.compile(r"[A-Za-z0-9._][A-Za-z0-9._/-]{0,199}")
PREFIX_RE = re.compile(r"(?:[A-Za-z0-9._-]{1,50}/){1,3}")
TITLE_RE = re.compile(r"[A-Za-z0-9 ._:/#()\[\]{}+,-]{1,200}")
RUNNER_RE = re.compile(r"[A-Za-z0-9._-]{1,64}")
TIME_RE = re.compile(r"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z")
SERVER_RE = re.compile(r"https://[A-Za-z0-9.-]{1,100}")
PLACEHOLDERS = ("{tag}", "{repo}")
MAX_COMMAND = 4000
MAX_FILTER = 200
MAX_PATHS = 50
MAX_JSON_BYTES = 1 << 20
MAX_API_BYTES = 8 << 20
API_TIMEOUT = 30
API_RETRIES = 2
GIT_TIMEOUT = 120
PUSH_ATTEMPTS = 3
DEREFERENCE_HOPS = 5
ACTION_NONE, ACTION_HOLD, ACTION_UPDATE = "none", "hold", "update"
OUTCOME_NEW, OUTCOME_SAME, OUTCOME_MOVED = "new", "same", "moved"


class SyncError(Exception):
    """A problem the job must fail on. The message never contains an unescaped value from outside."""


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


def safe_path(value: str) -> bool:
    """A plain relative path: a short allow-listed alphabet, no empty, `.`, `..` or `.git` component."""
    return bool(PATH_RE.fullmatch(value)) and not any(p in ("", ".", "..", ".git") for p in value.split("/"))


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
    if not PREFIX_RE.fullmatch(prefix) or any(p in (".", "..") or p.endswith(".lock") for p in prefix.split("/")):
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
    if not RUNNER_RE.fullmatch(runner):
        problems.append("runner must be one runner label (letters, digits, dot, dash, underscore)")

    dry = get("DRY_RUN")
    if dry not in ("true", "false"):
        problems.append("dry-run must be exactly true or false")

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
        ),
        [],
    )


def valid_tag(tag: object) -> bool:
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
                if exc.code < 500:  # a client error will not get better by asking again
                    break
            except (urllib.error.URLError, TimeoutError, ValueError) as exc:
                last = type(exc).__name__
            time.sleep(2**attempt)
        raise SyncError(f"the GitHub API lookup failed ({last})")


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


def record_seen(
    record: Mapping[str, dict[str, str]], tag: str, sha: str, now: datetime
) -> tuple[dict[str, dict[str, str]], str]:
    """Apply one sighting. Returns (new record, outcome): new, same or moved. The input is not modified.

    new:   the tag was never seen; it is recorded now.
    same:  the tag was seen with this SHA; the record, and so first_seen, stays as it is.
    moved: the tag was seen with another SHA; the record is overwritten with this SHA and a fresh first_seen.
    """
    out = {k: dict(v) for k, v in record.items()}
    known = out.get(tag)
    if known is None:
        out[tag] = {"sha": sha, "first_seen": stamp(now)}
        return out, OUTCOME_NEW
    if known["sha"] == sha:
        return out, OUTCOME_SAME
    out[tag] = {"sha": sha, "first_seen": stamp(now)}
    return out, OUTCOME_MOVED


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
    releases = api.get(f"repos/{cfg.repo}/releases?per_page=100")
    tag = select_release(releases, cfg.tag_filter, cfg.stable_only)
    if tag is None:
        raise SyncError("no release of the upstream matches the tag filter")
    sha = resolve_tag(api, cfg.repo, tag)
    if tag == current:
        return Plan(ACTION_NONE, tag, sha, current, "", False, "", (), (f"Already on {tag}.",))
    new_record, outcome = record_seen(record, tag, sha, now)
    first_seen = new_record[tag]["first_seen"]
    hold = cfg.hold_days
    if outcome == OUTCOME_NEW:
        note = f"First sight of {tag} at {sha}; holding for {hold} day(s) from now."
        return Plan(ACTION_HOLD, tag, sha, current, first_seen, True, outcome, (), (note,))
    if outcome == OUTCOME_MOVED:
        old = record[tag]
        warning = (
            f"Tag {tag} moved from {old['sha']} to {sha} since it was first seen at {old['first_seen']}. "
            f"Treating it as new: the {hold}-day hold starts over and no pull request is opened in this run."
        )
        return Plan(ACTION_HOLD, tag, sha, current, first_seen, True, outcome, (warning,), ())
    seconds = (now - parse_stamp(first_seen)).total_seconds()
    if seconds < hold * 86400:
        note = f"{tag} was first seen {first_seen} ({seconds / 86400:.1f} day(s) ago); holding for {hold} days."
        return Plan(ACTION_HOLD, tag, sha, current, first_seen, False, outcome, (), (note,))
    note = f"{tag} was first seen {first_seen} ({seconds / 86400:.1f} day(s) ago); the hold of {hold} days is over."
    return Plan(ACTION_UPDATE, tag, sha, current, first_seen, False, outcome, (), (note,))


# --- git --------------------------------------------------------------------------------------------


def git_env(token: str, server_url: str) -> dict[str, str]:
    """The environment for a git command: the one-shot extraheader token, set through GIT_CONFIG_* so it never
    appears in a command line and is never written to .git/config."""
    env = {k: v for k, v in os.environ.items() if not k.startswith("GIT_CONFIG_")}
    env["GIT_TERMINAL_PROMPT"] = "0"
    if token:
        if not SERVER_RE.fullmatch(server_url):
            raise SyncError("GITHUB_SERVER_URL must be an https URL")
        auth = base64.b64encode(f"x-access-token:{token}".encode()).decode()
        print(f"::add-mask::{auth}")
        env["GIT_CONFIG_COUNT"] = "1"
        env["GIT_CONFIG_KEY_0"] = f"http.{server_url}/.extraheader"
        env["GIT_CONFIG_VALUE_0"] = f"AUTHORIZATION: basic {auth}"
    return env


def run_git(
    args: list[str], env: Mapping[str, str], cwd: Path, input_text: str | None = None, check: bool = True
) -> subprocess.CompletedProcess[str]:
    try:
        done = subprocess.run(
            ["git", *args],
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
    return tip, parse_seen(shown.stdout if shown.returncode == 0 else "")


def commit_record(env: Mapping[str, str], cwd: Path, tip: str | None, text: str, message: str) -> str:
    """A commit on top of `tip` whose tree is tip's tree with seen.json replaced, built without touching the
    working tree or the index of the checkout."""
    bot = "41898282+github-actions[bot]@users.noreply.github.com"
    with tempfile.TemporaryDirectory(prefix="upstream-sync-") as scratch:
        index_env = {
            **env,
            "GIT_INDEX_FILE": str(Path(scratch) / "index"),
            "GIT_AUTHOR_NAME": "github-actions[bot]",
            "GIT_AUTHOR_EMAIL": bot,
            "GIT_COMMITTER_NAME": "github-actions[bot]",
            "GIT_COMMITTER_EMAIL": bot,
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
) -> str:
    """Record one sighting on the `upstream-seen` branch. Returns `unchanged` or `pushed`.

    Idempotent: the record is recomputed from what the branch holds right now, and nothing is pushed when it
    already says the same. A rejected push (someone else moved the branch) is retried from a fresh fetch, at
    most PUSH_ATTEMPTS times. The push names one ref and is never forced, so no other branch is touched.
    """
    for attempt in range(1, PUSH_ATTEMPTS + 1):
        tip, remote = fetch_seen(env, cwd)
        merged, _ = record_seen(remote, tag, sha, now)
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
    plan = decide(cfg, Api(os.environ.get("GH_TOKEN", "")), record, pin, now)
    for message in plan.warnings:
        print(f"::warning title=tag moved::{message}")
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
            "seen_changed": "true" if plan.seen_changed else "false",
            "branch": branch_name(cfg, plan.tag),
            "title": render_title(cfg, plan.tag),
        }
    )
    return 0


def cmd_record() -> int:
    tag, sha = env_tag_sha()
    now = parse_stamp(os.environ.get("UPSYNC_NOW", ""))
    result = publish_seen(env_git(), Path.cwd(), tag, sha, now)
    print(f"ok   {SEEN_BRANCH} {result}")
    return 0


def cmd_pin() -> int:
    cfg = load_config()
    tag, sha = env_tag_sha()
    write_pin(Path.cwd(), cfg.pin_file, cfg.repo, tag, sha)
    print(f"ok   pinned {tag} at {sha}")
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


COMMANDS = {"validate": cmd_validate, "plan": cmd_plan, "record": cmd_record, "pin": cmd_pin, "recheck": cmd_recheck}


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
