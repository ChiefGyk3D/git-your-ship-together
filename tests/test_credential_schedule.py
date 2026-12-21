"""Validate rotation metadata before making any calls to GitHub."""

import json
import subprocess
from datetime import date
from unittest.mock import Mock

import pytest
import yaml

from scripts import credential_schedule as schedule

ENTRY = {
    "id": "reporting",
    "name": "Reporting",
    "store": "Doppler",
    "project": "reports",
    "config": "ci",
    "owner": "maintainers",
    "rotated_on": "2026-01-01",
    "rotation_by": "2026-04-01",
    "cadence_days": 90,
    "notes": "Review with the maintainers.",
}
DUE = date(2026, 4, 1)


@pytest.fixture
def gh(monkeypatch):
    run = Mock(return_value=subprocess.CompletedProcess([], 0, stdout="[]", stderr=""))
    monkeypatch.setattr(schedule.subprocess, "run", run)
    return run


@pytest.fixture
def path(tmp_path):
    return tmp_path / "schedule.yaml"


def write(path, *entries, **overrides):
    data = {"version": 1, "warn_days_before": 21, "credentials": list(entries)}
    path.write_text(yaml.safe_dump({**data, **overrides}))


def test_checked_in_schedule(gh):
    schedule.check(schedule.SCHEDULE, date.today())
    entries = yaml.safe_load(schedule.SCHEDULE.read_text())["credentials"]
    assert any(e["id"] == "snyk-pat" and e["cadence_days"] == 90 for e in entries)


@pytest.mark.parametrize("field", ENTRY)
def test_all_fields_required(path, gh, field):
    write(path, {k: v for k, v in ENTRY.items() if k != field})
    with pytest.raises(ValueError):
        schedule.check(path, DUE)
    gh.assert_not_called()


@pytest.mark.parametrize(
    "overrides",
    [{"version": True}, {"version": 2}, {"warn_days_before": -1}, {"credentials": {}}, {"credentials": [None]}],
)
def test_invalid_schedule(path, gh, overrides):
    write(path, ENTRY, **overrides)
    with pytest.raises(ValueError):
        schedule.check(path, DUE)
    gh.assert_not_called()


@pytest.mark.parametrize(
    "change",
    [
        {"id": "two words"},
        {"owner": " "},
        {"rotation_by": "2025-12-31"},
        {"rotation_by": "2026-02-29"},
        {"rotated_on": "20260101"},
        {"cadence_days": 0},
        {"cadence_days": True},
        {"notes": "a" * 40},
        *({field: "redacted"} for field in ("value", "token", "secret", "key", "password")),
    ],
)
def test_validate_entire_schedule_before_contacting_github(path, gh, change):
    write(path, ENTRY, {**ENTRY, "id": "second", **change})
    with pytest.raises(ValueError):
        schedule.check(path, DUE)
    gh.assert_not_called()


def test_duplicate_ids(path, gh):
    write(path, ENTRY, ENTRY.copy())
    with pytest.raises(ValueError):
        schedule.check(path, DUE)
    gh.assert_not_called()


@pytest.mark.parametrize("problem", ["duplicate", "oversize", "symlink", "malformed", "unsafe_tag"])
def test_untrusted_yaml(path, gh, problem):
    write(path, ENTRY)
    if problem == "symlink":
        path.symlink_to(path.rename(path.with_suffix(".target")))
    elif problem == "oversize":
        path.write_text(path.read_text() + "#" + " " * schedule.MAX_BYTES)
    elif problem == "malformed":
        path.write_text("credentials: [")
    elif problem == "duplicate":
        path.write_text(path.read_text() + "version: 1\n")
    else:
        path.write_text(path.read_text().replace("version: 1", "version: !!python/object/apply:builtins.int ['1']"))
    with pytest.raises(ValueError):
        schedule.check(path, DUE)
    gh.assert_not_called()


def test_outside_window(path, gh):
    write(path, ENTRY)
    schedule.check(path, date(2026, 3, 10))
    gh.assert_not_called()


@pytest.mark.parametrize(
    ("today", "state"),
    [(date(2026, 3, 11), "expiring soon"), (DUE, "expiring soon"), (date(2026, 4, 2), "overdue")],
)
def test_create_when_due(path, gh, today, state):
    write(path, ENTRY)
    schedule.check(path, today)
    listing, create = gh.call_args_list
    for call in (listing, create):
        assert isinstance(call.args[0], list)
        assert not call.kwargs.get("shell")
        assert 0 < call.kwargs["timeout"] <= 120
    args = listing.args[0]
    assert args[:3] == ["gh", "issue", "list"]
    assert args[args.index("--state") + 1] == "open"
    assert args[args.index("--json") + 1] == "number,title"
    args = create.args[0]
    assert args[:3] == ["gh", "issue", "create"]
    assert args[args.index("--title") + 1] == f"Credential rotation: reporting {state} 2026-04-01"


def test_edit_existing_issue_by_exact_id(path, gh):
    write(path, ENTRY)
    gh.return_value.stdout = json.dumps(
        [
            {"number": 7, "title": "Credential rotation: reporting-extra overdue 2026-03-01"},
            {"number": 8, "title": "Credential rotation: reporting expiring soon 2026-04-01"},
        ]
    )
    schedule.check(path, date(2026, 4, 2))
    listing, edit = gh.call_args_list
    assert listing.args[0][:3] == ["gh", "issue", "list"]
    args = edit.args[0]
    assert args[:4] == ["gh", "issue", "edit", "8"]
    assert args[args.index("--title") + 1] == "Credential rotation: reporting overdue 2026-04-01"


@pytest.mark.parametrize("response", ["", "{}", "[{}]", "invalid"])
def test_bad_listing_never_creates_issue(path, gh, response):
    write(path, ENTRY)
    gh.return_value.stdout = response
    with pytest.raises(RuntimeError):
        schedule.check(path, DUE)
    gh.assert_called_once()


def test_github_failure_stops_processing(path, gh):
    write(path, ENTRY)
    gh.side_effect = subprocess.CalledProcessError(1, "gh")
    with pytest.raises(RuntimeError):
        schedule.check(path, DUE)
    gh.assert_called_once()


def test_unchanged_title_needs_no_write(path, gh):
    write(path, ENTRY)
    gh.return_value.stdout = json.dumps(
        [{"number": 8, "title": "Credential rotation: reporting expiring soon 2026-04-01"}]
    )
    schedule.check(path, DUE)
    gh.assert_called_once()
    assert gh.call_args.args[0][:3] == ["gh", "issue", "list"]


@pytest.mark.parametrize("count", [2, schedule.ISSUE_LIMIT])
def test_ambiguous_or_incomplete_search_stops_before_writes(path, gh, count):
    write(path, ENTRY)
    slug = "reporting" if count == 2 else "unrelated"
    gh.return_value.stdout = json.dumps(
        [{"number": n + 1, "title": f"Credential rotation: {slug} {n}"} for n in range(count)]
    )
    with pytest.raises(RuntimeError):
        schedule.check(path, DUE)
    gh.assert_called_once()


def test_too_many_due_entries_stops_before_writes(path, gh):
    write(path, *({**ENTRY, "id": f"item-{n}"} for n in range(schedule.MAX_REMINDERS + 1)))
    with pytest.raises(ValueError):
        schedule.check(path, DUE)
    gh.assert_not_called()
