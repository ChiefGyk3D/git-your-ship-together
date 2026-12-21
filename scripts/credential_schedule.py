"""Validate the public rotation schedule and maintain one open reminder per due credential."""

from __future__ import annotations

import json
import os
import re
import subprocess
import sys
from datetime import UTC, date, datetime
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEDULE = REPO_ROOT / "baseline" / "credential-schedule.yaml"
MAX_BYTES = 64 * 1024
ISSUE_LIMIT = 1000
MAX_REMINDERS = 10
WARN_DAYS = 21
TEXT_FIELDS = ("id", "name", "store", "project", "config", "owner", "notes")
FIELDS = {*TEXT_FIELDS, "rotated_on", "rotation_by", "cadence_days"}
ISO_DATE = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}")
# Reject opaque strings, assignments and URLs even in free-form notes.
SENSITIVE = re.compile(
    r"[a-zA-Z0-9]{24,}|[a-zA-Z0-9_+./-]{32,}|=|://|-----BEGIN"
    r"|(?i:\bbearer\s+|\b(?:bearer|password|secret|token|key)\s*:)"
)


def _check_nodes(node: yaml.Node, depth: int = 0) -> None:
    """Check the original keys and dates before safe_load normalizes them."""
    if depth > 3:
        raise ValueError("unexpected nesting")
    if isinstance(node, yaml.MappingNode):
        seen = set()
        for key, value in node.value:
            if key.tag != "tag:yaml.org,2002:str" or key.value in seen:
                raise ValueError("invalid or duplicate key")
            seen.add(key.value)
            _check_nodes(value, depth + 1)
    elif isinstance(node, yaml.SequenceNode):
        for item in node.value:
            _check_nodes(item, depth + 1)
    elif node.tag == "tag:yaml.org,2002:timestamp" and not ISO_DATE.fullmatch(node.value):
        raise ValueError("expected YYYY-MM-DD")


def _load(path: Path, root: Path | None = None) -> list[dict]:
    if root is None and path == SCHEDULE:
        root = REPO_ROOT
    if root is not None:
        path = root / path
    path = path.absolute()
    # Check each component before resolution erases evidence of symlinks.
    if any(part.is_symlink() for part in (*reversed(path.parents), path)):
        raise ValueError("schedule path contains a symlink")
    if root is not None and not path.resolve().is_relative_to(root.resolve()):
        raise ValueError("schedule outside expected root")
    if not path.is_file() or path.stat().st_size > MAX_BYTES:
        raise ValueError("expected a small regular schedule file")
    with path.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        raise ValueError("schedule too large")
    try:
        text = raw.decode()
        if any(isinstance(t, (yaml.AliasToken, yaml.AnchorToken, yaml.TagToken)) for t in yaml.scan(text)):
            raise ValueError
        node = yaml.compose(text, Loader=yaml.SafeLoader)
        if not isinstance(node, yaml.MappingNode):
            raise ValueError
        _check_nodes(node)
        data = yaml.safe_load(text)
    except (yaml.YAMLError, ValueError, OverflowError, RecursionError):
        # Parser diagnostics can include the offending input.
        raise ValueError("invalid schedule YAML or duplicate key") from None
    if set(data) != {"version", "warn_days_before", "credentials"}:
        raise ValueError("unexpected or missing schedule fields")
    if type(data["version"]) is not int or data["version"] != 1:
        raise ValueError("expected schedule version 1")
    if type(data["warn_days_before"]) is not int or data["warn_days_before"] != WARN_DAYS:
        raise ValueError(f"expected a {WARN_DAYS}-day warning window")
    if not isinstance(data["credentials"], list):
        raise ValueError("expected a credentials list")
    return data["credentials"]


def _date(value: object) -> date:
    if type(value) is date:
        return value
    if isinstance(value, str) and ISO_DATE.fullmatch(value):
        return date.fromisoformat(value)
    raise ValueError("expected YYYY-MM-DD")


def _due(path: Path, today: date, root: Path | None = None) -> dict[str, str]:
    reminders = {}
    seen = set()
    for index, entry in enumerate(_load(path, root), 1):
        if not isinstance(entry, dict) or set(entry) != FIELDS:
            raise ValueError(f"credential {index}: unexpected or missing fields")
        for key in TEXT_FIELDS:
            value = entry[key]
            if not isinstance(value, str) or not value.strip() or not value.isprintable() or SENSITIVE.search(value):
                raise ValueError(f"credential {index}: invalid public metadata in {key}")
        slug = entry["id"]
        if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_-]{0,63}", slug) or slug in seen:
            raise ValueError(f"credential {index}: invalid or duplicate id")
        seen.add(slug)
        if type(entry["cadence_days"]) is not int or entry["cadence_days"] <= 0:
            raise ValueError(f"credential {index}: expected positive cadence_days")
        deadline = _date(entry["rotation_by"])
        if not 0 <= (deadline - _date(entry["rotated_on"])).days <= entry["cadence_days"]:
            raise ValueError(f"credential {index}: rotation_by outside allowed cadence")
        days = (deadline - today).days
        if days <= WARN_DAYS:
            status = "overdue" if days < 0 else "expiring soon"
            reminders[slug] = f"{status} {deadline}"
    if len(reminders) > MAX_REMINDERS:
        raise ValueError("too many due reminders for one run")
    return reminders


def _gh(action: str, *args: str) -> str:
    try:
        result = subprocess.run(["gh", "issue", action, *args], capture_output=True, text=True, timeout=30, check=True)
    except (OSError, subprocess.SubprocessError, UnicodeError):
        raise RuntimeError(f"gh issue {action} failed") from None
    return result.stdout


def _open_issues() -> list[dict]:
    try:
        issues = json.loads(
            _gh("list", "--state", "open", "--limit", str(ISSUE_LIMIT), "--json", "number,title,body,author")
        )
    except (ValueError, RecursionError):
        raise RuntimeError("invalid gh issue list output") from None
    if not isinstance(issues, list) or len(issues) >= ISSUE_LIMIT:
        raise RuntimeError("invalid or incomplete open issue list")
    for issue in issues:
        if (
            not isinstance(issue, dict)
            or type(issue.get("number")) is not int
            or issue["number"] <= 0
            or not isinstance(issue.get("title"), str)
        ):
            raise RuntimeError("invalid open issue")
    return issues


def check(path: Path, today: date, root: Path | None = None) -> None:
    reminders = _due(path, today, root)
    if not reminders:
        print(f"No credential rotations due within {WARN_DAYS} days.")
        return
    issues = _open_issues()
    owner = os.environ.get("GH_REPO", "").partition("/")[0] or "ChiefGyk3D"
    trusted = (owner, "github-actions[bot]", "app/github-actions")
    for slug, suffix in reminders.items():
        prefix = f"Credential rotation: {slug} "
        marker = f"<!-- gyst-credential-schedule: {slug} -->"
        title = prefix + suffix
        matches = [
            issue
            for issue in issues
            if issue["title"].startswith(prefix)
            and isinstance(issue.get("author"), dict)
            and issue["author"].get("login") in trusted
            and isinstance(issue.get("body"), str)
            and marker in issue["body"].splitlines()
        ]
        if len(matches) > 1:
            raise RuntimeError("multiple open issues track the same credential")
        if not matches:
            body = (
                f"{marker}\n\n"
                "Rotate this credential and update rotated_on and rotation_by in baseline/credential-schedule.yaml. "
                "Keep all credential values out of the repository and issue. Close this reminder after rotation."
            )
            _gh("create", "--title", title, "--body", body)
        elif matches[0]["title"] != title:
            _gh("edit", str(matches[0]["number"]), "--title", title)
        print(title)


def main() -> int:
    try:
        check(SCHEDULE, datetime.now(UTC).date())
    except (ValueError, RuntimeError) as exc:
        print(f"Credential schedule: {exc}", file=sys.stderr)
        return 1
    except OSError:
        print("Cannot read credential schedule.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
