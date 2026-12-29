"""scripts/upstream_sync.py and upstream-sync.yml: pin an upstream release only after this job has watched it.

The script's functions are imported and driven directly: the GitHub API layer is a fake, and git runs against a
real bare repository in a temp directory standing in for the caller's `origin`. Every negative case has a positive
twin, so a check that rejects everything cannot pass this file. The workflow carries the script byte for byte.
"""

from __future__ import annotations

import importlib.util
import json
import os
import re
import subprocess
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
import yaml
from workflow_files import collect_workflows

REPO = Path(__file__).resolve().parent.parent
SCRIPT = REPO / "scripts" / "upstream_sync.py"
WORKFLOW = REPO / ".github" / "workflows" / "upstream-sync.yml"

spec = importlib.util.spec_from_file_location("upstream_sync", SCRIPT)
us = importlib.util.module_from_spec(spec)
sys.modules["upstream_sync"] = us
spec.loader.exec_module(us)

SHA_A = "a" * 40
SHA_B = "b" * 40
SHA_C = "c" * 40
NOW = datetime(2026, 12, 10, 12, 0, 0, tzinfo=UTC)

GOOD_ENV = {
    "UPSYNC_UPSTREAM_REPO": "example/upstream",
    "UPSYNC_PIN_FILE": "upstream.json",
    "UPSYNC_TAG_FILTER": r"^5\.",
    "UPSYNC_STABLE_ONLY": "true",
    "UPSYNC_HOLD_DAYS": "7",
    "UPSYNC_BUILD_COMMAND": "bash scripts/build.sh",
    "UPSYNC_CHECK_COMMAND": "",
    "UPSYNC_COMMIT_PATHS": "out/a.css out/b.css",
    "UPSYNC_BRANCH_PREFIX": "upstream/",
    "UPSYNC_TITLE_TEMPLATE": "Update {repo} to {tag}",
    "UPSYNC_RUNNER": "ubuntu-24.04",
    "UPSYNC_DRY_RUN": "false",
    "UPSYNC_REQUIRE_PROTECTED_RECORD": "true",
    "UPSYNC_REFRESH_STALE_PR": "false",
}


def config(**over):
    cfg, problems = us.parse_config({**GOOD_ENV, **over})
    assert problems == [], problems
    return cfg


class FakeApi:
    """The API layer: path -> answer. A path nobody planned raises, so a stray lookup fails the test."""

    def __init__(self, answers):
        self.answers = answers
        self.calls = []

    def get(self, path):
        self.calls.append(path)
        if path not in self.answers:
            raise AssertionError(f"unplanned API call {path}")
        return self.answers[path]


def release(tag, published="2026-12-01T00:00:00Z", prerelease=False, draft=False):
    return {"tag_name": tag, "published_at": published, "prerelease": prerelease, "draft": draft}


def lightweight(sha):
    return {"object": {"type": "commit", "sha": sha}}


# --- input validation -------------------------------------------------------------------------------


def test_the_good_inputs_are_accepted():
    cfg = config()
    assert cfg.repo == "example/upstream" and cfg.hold_days == 7 and cfg.stable_only is True
    assert cfg.commit_paths == ("out/a.css", "out/b.css") and cfg.dry_run is False


def test_an_empty_commit_path_list_and_check_command_are_fine():
    cfg = config(UPSYNC_COMMIT_PATHS="", UPSYNC_CHECK_COMMAND="")
    assert cfg.commit_paths == () and cfg.check_command == ""


BAD_INPUTS = [
    ("UPSYNC_UPSTREAM_REPO", ""),
    ("UPSYNC_UPSTREAM_REPO", "no-slash"),
    ("UPSYNC_UPSTREAM_REPO", "a/b/c"),
    ("UPSYNC_UPSTREAM_REPO", "../x"),
    ("UPSYNC_UPSTREAM_REPO", "owner/name;rm -rf"),
    ("UPSYNC_UPSTREAM_REPO", "owner/na me"),
    ("UPSYNC_UPSTREAM_REPO", "owner/name\n::error::x"),
    ("UPSYNC_PIN_FILE", ""),
    ("UPSYNC_PIN_FILE", "/etc/passwd"),
    ("UPSYNC_PIN_FILE", "../upstream.json"),
    ("UPSYNC_PIN_FILE", "a/../b.json"),
    ("UPSYNC_PIN_FILE", ".git/config"),
    ("UPSYNC_PIN_FILE", "-rf"),
    ("UPSYNC_PIN_FILE", "a b.json"),
    ("UPSYNC_PIN_FILE", "x$(id).json"),
    ("UPSYNC_TAG_FILTER", "("),
    ("UPSYNC_TAG_FILTER", "a\nb"),
    ("UPSYNC_TAG_FILTER", "a" * 201),
    ("UPSYNC_STABLE_ONLY", "True"),
    ("UPSYNC_STABLE_ONLY", ""),
    ("UPSYNC_STABLE_ONLY", "yes"),
    ("UPSYNC_HOLD_DAYS", "0"),
    ("UPSYNC_HOLD_DAYS", "366"),
    ("UPSYNC_HOLD_DAYS", "-1"),
    ("UPSYNC_HOLD_DAYS", "7.5"),
    ("UPSYNC_HOLD_DAYS", "7; id"),
    ("UPSYNC_HOLD_DAYS", ""),
    ("UPSYNC_BUILD_COMMAND", ""),
    ("UPSYNC_BUILD_COMMAND", "   \n"),
    ("UPSYNC_BUILD_COMMAND", "make\x00"),
    ("UPSYNC_BUILD_COMMAND", "x" * 4001),
    ("UPSYNC_CHECK_COMMAND", "x" * 4001),
    ("UPSYNC_COMMIT_PATHS", "ok.txt ../evil"),
    ("UPSYNC_COMMIT_PATHS", "--force"),
    ("UPSYNC_COMMIT_PATHS", ".git/hooks/pre-commit"),
    ("UPSYNC_COMMIT_PATHS", "/abs"),
    ("UPSYNC_COMMIT_PATHS", " ".join(f"f{i}.txt" for i in range(51))),
    ("UPSYNC_BRANCH_PREFIX", ""),
    ("UPSYNC_BRANCH_PREFIX", "upstream"),
    ("UPSYNC_BRANCH_PREFIX", "/upstream/"),
    ("UPSYNC_BRANCH_PREFIX", "../"),
    ("UPSYNC_BRANCH_PREFIX", "a/b/c/d/"),
    ("UPSYNC_BRANCH_PREFIX", "up stream/"),
    ("UPSYNC_BRANCH_PREFIX", "x.lock/"),
    ("UPSYNC_TITLE_TEMPLATE", ""),
    ("UPSYNC_TITLE_TEMPLATE", "Update $(id)"),
    ("UPSYNC_TITLE_TEMPLATE", "Update `id`"),
    ("UPSYNC_TITLE_TEMPLATE", "Update to {sha}"),
    ("UPSYNC_TITLE_TEMPLATE", "Update to {tag"),
    ("UPSYNC_TITLE_TEMPLATE", "line\nbreak"),
    ("UPSYNC_TITLE_TEMPLATE", "x" * 201),
    ("UPSYNC_RUNNER", ""),
    ("UPSYNC_RUNNER", "ubuntu 24"),
    ("UPSYNC_RUNNER", '["self-hosted"]'),
    ("UPSYNC_RUNNER", "self-hosted"),
    ("UPSYNC_RUNNER", "ubuntu-20.04"),
    ("UPSYNC_RUNNER", "ubuntu-latest-arm"),
    ("UPSYNC_RUNNER", "Ubuntu-24.04"),
    ("UPSYNC_RUNNER", "ubuntu-24.04 "),
    ("UPSYNC_RUNNER", "macos-latest"),
    ("UPSYNC_RUNNER", "windows-latest"),
    ("UPSYNC_RUNNER", "my-runner-pool"),
    ("UPSYNC_REQUIRE_PROTECTED_RECORD", ""),
    ("UPSYNC_REQUIRE_PROTECTED_RECORD", "yes"),
    ("UPSYNC_REFRESH_STALE_PR", ""),
    ("UPSYNC_REFRESH_STALE_PR", "yes"),
    ("UPSYNC_REFRESH_STALE_PR", "1"),
    ("UPSYNC_DRY_RUN", "1"),
    ("UPSYNC_DRY_RUN", ""),
]


@pytest.mark.parametrize(("name", "value"), BAD_INPUTS, ids=lambda v: repr(v)[:28])
def test_each_hostile_or_malformed_input_is_refused_and_named(name, value):
    cfg, problems = us.parse_config({**GOOD_ENV, name: value})
    assert cfg is None
    assert len(problems) == 1, problems
    assert "\n" not in problems[0]
    assert len(value) < 12 or value not in problems[0], "a long or hostile value must never be echoed"


def test_every_bad_input_is_reported_not_just_the_first():
    cfg, problems = us.parse_config({**GOOD_ENV, "UPSYNC_UPSTREAM_REPO": "x", "UPSYNC_HOLD_DAYS": "0"})
    assert cfg is None and len(problems) == 2


def test_a_missing_variable_is_refused():
    env = {k: v for k, v in GOOD_ENV.items() if k != "UPSYNC_BUILD_COMMAND"}
    cfg, problems = us.parse_config(env)
    assert cfg is None and any("build-command" in p for p in problems)


def test_a_title_template_renders_only_its_two_placeholders():
    cfg = config(UPSYNC_TITLE_TEMPLATE="Bump {repo} to {tag} (pin) #1")
    assert us.render_title(cfg, "5.0.1") == "Bump example/upstream to 5.0.1 (pin) #1"


def test_the_branch_name_is_the_prefix_plus_a_safe_tag_and_never_the_record_branch():
    cfg = config()
    assert us.branch_name(cfg, "5.0.1-2026-12-02") == "upstream/5.0.1-2026-12-02"
    for tag in ("../x", "a..b", "x.lock", "-x", "a b", ""):
        with pytest.raises(us.SyncError):
            us.branch_name(cfg, tag)
    bare = us.Config(**{**cfg.__dict__, "branch_prefix": ""})  # a prefix the validator would refuse, as a guard
    with pytest.raises(us.SyncError):
        us.branch_name(bare, "upstream-seen")


def test_the_validate_command_prints_a_fixed_error_line_and_exits_1(monkeypatch, capsys):
    for key, value in {**GOOD_ENV, "UPSYNC_HOLD_DAYS": "0"}.items():
        monkeypatch.setenv(key, value)
    assert us.main(["validate"]) == 1
    out = capsys.readouterr().out
    assert "::error title=input::hold-days" in out and "::error title=upstream sync::an input is not valid" in out
    for key, value in GOOD_ENV.items():
        monkeypatch.setenv(key, value)
    assert us.main(["validate"]) == 0


# --- tag filtering ----------------------------------------------------------------------------------


def test_the_newest_matching_stable_release_wins():
    releases = [
        release("5.0.0", "2026-11-01T00:00:00Z"),
        release("5.1.0", "2026-12-01T00:00:00Z"),
        release("4.9.0", "2026-12-05T00:00:00Z"),  # newer, but the filter says 5.x
    ]
    assert us.select_release(releases, r"^5\.", True) == "5.1.0"
    assert us.select_release(releases, r"^4\.", True) == "4.9.0"
    assert us.select_release(releases, "", True) == "4.9.0"


def test_prereleases_and_drafts_are_skipped_when_stable_only_and_prereleases_count_otherwise():
    releases = [
        release("5.0.0", "2026-11-01T00:00:00Z"),
        release("5.1.0-rc1", "2026-12-01T00:00:00Z", prerelease=True),
        release("5.2.0", "2026-12-03T00:00:00Z", draft=True),
    ]
    assert us.select_release(releases, r"^5\.", True) == "5.0.0"
    assert us.select_release(releases, r"^5\.", False) == "5.1.0-rc1"  # a draft is never eligible


def test_a_release_with_a_hostile_or_missing_tag_or_time_is_ignored():
    releases = [
        release("5.0.0", "2026-11-01T00:00:00Z"),
        release("5.9.9\n::error::x", "2026-12-09T00:00:00Z"),
        release("../5.8", "2026-12-08T00:00:00Z"),
        {"tag_name": "5.7.0", "prerelease": False, "draft": False},  # no published_at
        {"tag_name": "5.6.0", "published_at": "2026-12-07T00:00:00Z"},  # no prerelease/draft flags
        "not a dict",
        release(None, "2026-12-06T00:00:00Z"),
    ]
    assert us.select_release(releases, r"^5\.", True) == "5.0.0"


def test_no_match_is_none_and_a_non_list_is_an_error():
    assert us.select_release([release("4.0.0")], r"^5\.", True) is None
    with pytest.raises(us.SyncError):
        us.select_release({"message": "rate limited"}, r"^5\.", True)


# --- dereferencing annotated tags -------------------------------------------------------------------


def test_a_lightweight_tag_resolves_to_its_commit_in_one_call():
    api = FakeApi({"repos/example/upstream/git/ref/tags/5.0.0": lightweight(SHA_A)})
    assert us.resolve_tag(api, "example/upstream", "5.0.0") == SHA_A
    assert len(api.calls) == 1


def test_an_annotated_tag_is_dereferenced_to_the_commit_not_the_tag_object():
    api = FakeApi(
        {
            "repos/example/upstream/git/ref/tags/5.0.0": {"object": {"type": "tag", "sha": SHA_B}},
            f"repos/example/upstream/git/tags/{SHA_B}": {"object": {"type": "commit", "sha": SHA_A}},
        }
    )
    assert us.resolve_tag(api, "example/upstream", "5.0.0") == SHA_A  # never SHA_B, the tag object


def test_a_tag_pointing_at_a_tag_is_followed_to_the_end():
    api = FakeApi(
        {
            "repos/example/upstream/git/ref/tags/5.0.0": {"object": {"type": "tag", "sha": SHA_B}},
            f"repos/example/upstream/git/tags/{SHA_B}": {"object": {"type": "tag", "sha": SHA_C}},
            f"repos/example/upstream/git/tags/{SHA_C}": {"object": {"type": "commit", "sha": SHA_A}},
        }
    )
    assert us.resolve_tag(api, "example/upstream", "5.0.0") == SHA_A


def test_a_chain_of_tags_that_never_ends_is_refused():
    answers = {"repos/example/upstream/git/ref/tags/5.0.0": {"object": {"type": "tag", "sha": SHA_B}}}
    answers[f"repos/example/upstream/git/tags/{SHA_B}"] = {"object": {"type": "tag", "sha": SHA_B}}
    with pytest.raises(us.SyncError, match="nested"):
        us.resolve_tag(FakeApi(answers), "example/upstream", "5.0.0")


@pytest.mark.parametrize(
    "answer",
    [
        {"object": {"type": "tree", "sha": SHA_A}},
        {"object": {"type": "blob", "sha": SHA_A}},
        {"object": {"type": "commit", "sha": "abc123"}},
        {"object": {"type": "commit", "sha": SHA_A.upper()}},
        {"object": {"type": "commit"}},
        {"object": "commit"},
        {"message": "Not Found"},
        [],
    ],
)
def test_anything_that_is_not_a_full_commit_sha_is_refused(answer):
    api = FakeApi({"repos/example/upstream/git/ref/tags/5.0.0": answer})
    with pytest.raises(us.SyncError):
        us.resolve_tag(api, "example/upstream", "5.0.0")


def test_a_tag_name_that_could_change_the_api_path_is_refused_before_any_call():
    api = FakeApi({})
    for tag in ("../../x", "a/b", "a?b=c", "a b", ""):
        with pytest.raises(us.SyncError):
            us.resolve_tag(api, "example/upstream", tag)
    assert api.calls == []


def test_the_api_client_refuses_redirects_and_a_plain_http_base():
    with pytest.raises(us.SyncError):
        us.Api("t", base="http://api.github.com")
    handler = us._NoRedirect()
    assert handler.redirect_request(None, None, 301, "x", {}, "https://evil.example/") is None


# --- the first-seen state machine -------------------------------------------------------------------


PUBLISHED = "2020-01-01T00:00:00Z"


def plan_for(record, now=NOW, tag="5.1.0", sha=SHA_A, current="5.0.0", hold=7):
    cfg = config(UPSYNC_HOLD_DAYS=str(hold))
    api = FakeApi(
        {
            "repos/example/upstream/releases?per_page=100": [
                release(current, "2019-01-01T00:00:00Z"),
                release(tag, PUBLISHED),
            ],
            f"repos/example/upstream/git/ref/tags/{tag}": lightweight(sha),
        }
    )
    return us.decide(cfg, api, record, {"repo": "example/upstream", "tag": current}, now)


def seen(sha, days_ago, now=NOW):
    return {"sha": sha, "first_seen": us.stamp(now - timedelta(days=days_ago))}


def test_an_unseen_tag_is_recorded_now_and_held_even_if_upstream_says_it_is_old():
    plan = plan_for({})  # the release was published long ago; only our own first sight counts
    assert plan.action == "hold" and plan.outcome == "new" and plan.seen_changed is True
    assert plan.first_seen == "2026-12-10T12:00:00Z"
    assert plan.warnings == ()


def test_a_seen_tag_with_the_same_sha_holds_until_first_seen_plus_the_hold():
    plan = plan_for({"5.1.0": seen(SHA_A, 3)})
    assert plan.action == "hold" and plan.outcome == "same" and plan.seen_changed is False
    assert plan.first_seen == "2026-12-07T12:00:00Z"  # the hold runs from the recorded time, not from now


def test_the_hold_ends_exactly_at_the_hold_and_not_a_second_before():
    just_short = {"5.1.0": {"sha": SHA_A, "first_seen": us.stamp(NOW - timedelta(days=7) + timedelta(seconds=1))}}
    exactly = {"5.1.0": {"sha": SHA_A, "first_seen": us.stamp(NOW - timedelta(days=7))}}
    assert plan_for(just_short).action == "hold"
    done = plan_for(exactly)
    assert done.action == "update" and done.seen_changed is False and done.warnings == ()


def test_a_seen_tag_past_the_hold_is_an_update_and_the_record_is_not_touched():
    plan = plan_for({"5.1.0": seen(SHA_A, 30)})
    assert plan.action == "update" and plan.sha == SHA_A and plan.first_seen == "2026-11-10T12:00:00Z"


def test_a_tag_whose_sha_changed_is_held_again_with_a_warning_and_a_fresh_first_seen():
    # first seen 30 days ago at SHA_B, so the old record alone would allow an update; the tag now says SHA_A.
    plan = plan_for({"5.1.0": seen(SHA_B, 30)})
    assert plan.action == "hold" and plan.outcome == "moved" and plan.seen_changed is True
    assert plan.first_seen == "2026-12-10T12:00:00Z" and plan.sha == SHA_A
    assert len(plan.warnings) == 1 and SHA_B in plan.warnings[0] and SHA_A in plan.warnings[0]


def test_a_moved_tag_never_becomes_an_update_whatever_the_hold_is():
    for hold in (1, 7, 365):
        assert plan_for({"5.1.0": seen(SHA_B, 400)}, hold=hold).action == "hold"


def test_the_record_function_is_pure_and_overwrites_only_the_moved_tag():
    old = {"5.0.0": seen(SHA_C, 50), "5.1.0": seen(SHA_B, 10)}
    before = json.dumps(old, sort_keys=True)
    new, outcome = us.record_seen(old, "5.1.0", SHA_A, NOW)
    assert json.dumps(old, sort_keys=True) == before, "the input record was modified"
    assert outcome == "moved" and new["5.1.0"] == {"sha": SHA_A, "first_seen": "2026-12-10T12:00:00Z"}
    assert new["5.0.0"] == old["5.0.0"]
    again, outcome2 = us.record_seen(new, "5.1.0", SHA_A, NOW + timedelta(days=3))
    assert outcome2 == "same" and again == new  # idempotent: a second sighting changes nothing
    added, outcome3 = us.record_seen(new, "5.2.0", SHA_C, NOW)
    assert outcome3 == "new" and set(added) == {"5.0.0", "5.1.0", "5.2.0"}


def test_the_current_tag_is_none_and_records_nothing():
    plan = plan_for({}, tag="5.0.0", current="5.0.0")
    assert plan.action == "none" and plan.seen_changed is False


def test_no_matching_release_and_a_bad_pin_are_errors():
    cfg = config()
    empty = FakeApi({"repos/example/upstream/releases?per_page=100": []})
    with pytest.raises(us.SyncError, match="no release"):
        us.decide(cfg, empty, {}, {"tag": "5.0.0"}, NOW)
    for pin in ({}, {"tag": 5}, {"tag": "../x"}):
        with pytest.raises(us.SyncError):
            us.decide(cfg, empty, {}, pin, NOW)


GOOD_SEEN = {"5.1.0": {"sha": SHA_A, "first_seen": "2026-12-01T00:00:00Z"}}


def test_a_well_formed_record_round_trips():
    assert us.parse_seen(us.dump_seen(GOOD_SEEN)) == GOOD_SEEN
    assert us.parse_seen("") == {} and us.parse_seen("{}") == {}


@pytest.mark.parametrize(
    "text",
    [
        "not json",
        "[]",
        '{"5.1.0": []}',
        '{"5.1.0": {"sha": "' + SHA_A + '"}}',
        '{"5.1.0": {"sha": "' + SHA_A + '", "first_seen": "2026-12-01T00:00:00Z", "extra": 1}}',
        '{"5.1.0": {"sha": "short", "first_seen": "2026-12-01T00:00:00Z"}}',
        '{"5.1.0": {"sha": "' + SHA_A + '", "first_seen": "yesterday"}}',
        '{"5.1.0": {"sha": "' + SHA_A + '", "first_seen": "2026-13-45T99:00:00Z"}}',
        '{"../x": {"sha": "' + SHA_A + '", "first_seen": "2026-12-01T00:00:00Z"}}',
        '{"5.1.0": {"sha": "' + SHA_A + '", "first_seen": "2026-12-01T00:00:00Z"}, "5.1.0": {}}',
        "[" * 100000,
        " " * (1 << 20) + "{}",
    ],
)
def test_a_damaged_record_is_an_error_not_a_silent_restart(text):
    with pytest.raises(us.SyncError):
        us.parse_seen(text)


# --- the record branch: bounded, idempotent, nothing else touched -----------------------------------


def sh(*args, cwd, env=None):
    done = subprocess.run(["git", *args], cwd=cwd, capture_output=True, text=True, check=True, env=env)
    return done.stdout.strip()


@pytest.fixture
def clones(tmp_path, monkeypatch):
    """A bare `origin` with a main branch, plus a function that makes a clone of it."""
    monkeypatch.setenv("HOME", str(tmp_path))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "1")
    for key in ("GIT_AUTHOR_NAME", "GIT_AUTHOR_EMAIL", "GIT_COMMITTER_NAME", "GIT_COMMITTER_EMAIL"):
        monkeypatch.delenv(key, raising=False)
    origin = tmp_path / "origin.git"
    sh("init", "--bare", "-b", "main", str(origin), cwd=tmp_path)
    seed = tmp_path / "seed"
    seed.mkdir()
    sh("init", "-b", "main", cwd=seed)
    (seed / "README").write_text("hello\n")
    sh("add", "README", cwd=seed)
    sh("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-m", "seed", cwd=seed)
    sh("push", str(origin), "main", cwd=seed)

    def clone(name):
        work = tmp_path / name
        sh("clone", "-q", str(origin), str(work), cwd=tmp_path)
        return work

    return origin, clone


def seen_on_origin(origin):
    text = sh("show", f"{us.SEEN_BRANCH}:{us.SEEN_FILE}", cwd=origin)
    return json.loads(text)


def env_for():
    return us.git_env("", "https://github.com")


def test_the_branch_is_created_when_it_does_not_exist_yet_and_main_is_left_alone(clones):
    origin, clone = clones
    work = clone("w1")
    main_before = sh("rev-parse", "main", cwd=origin)
    assert us.publish_seen(env_for(), work, "5.1.0", SHA_A, NOW) == "pushed"
    assert seen_on_origin(origin) == {"5.1.0": {"sha": SHA_A, "first_seen": "2026-12-10T12:00:00Z"}}
    assert sh("rev-parse", "main", cwd=origin) == main_before
    assert sorted(sh("for-each-ref", "--format=%(refname)", cwd=origin).split()) == [
        "refs/heads/main",
        f"refs/heads/{us.SEEN_BRANCH}",
    ]
    assert sh("status", "--porcelain", cwd=work) == "", "the checkout was touched"
    assert sh("rev-parse", "--abbrev-ref", "HEAD", cwd=work) == "main"


def test_a_second_run_with_the_same_sighting_pushes_nothing(clones):
    origin, clone = clones
    work = clone("w1")
    us.publish_seen(env_for(), work, "5.1.0", SHA_A, NOW)
    tip = sh("rev-parse", us.SEEN_BRANCH, cwd=origin)
    later = NOW + timedelta(days=2)
    assert us.publish_seen(env_for(), clone("w2"), "5.1.0", SHA_A, later) == "unchanged"
    assert sh("rev-parse", us.SEEN_BRANCH, cwd=origin) == tip
    assert seen_on_origin(origin)["5.1.0"]["first_seen"] == "2026-12-10T12:00:00Z", "first_seen must not move"


def test_a_new_tag_is_added_beside_the_old_ones_and_a_moved_tag_is_overwritten(clones):
    origin, clone = clones
    work = clone("w1")
    us.publish_seen(env_for(), work, "5.1.0", SHA_A, NOW)
    us.publish_seen(env_for(), work, "5.2.0", SHA_B, NOW + timedelta(days=1))
    us.publish_seen(env_for(), work, "5.1.0", SHA_C, NOW + timedelta(days=2))  # the tag moved
    record = seen_on_origin(origin)
    assert set(record) == {"5.1.0", "5.2.0"}
    assert record["5.1.0"] == {"sha": SHA_C, "first_seen": "2026-12-12T12:00:00Z"}
    assert record["5.2.0"] == {"sha": SHA_B, "first_seen": "2026-12-11T12:00:00Z"}
    assert int(sh("rev-list", "--count", us.SEEN_BRANCH, cwd=origin)) == 3


def test_other_files_on_the_branch_survive_a_record_update(clones):
    origin, clone = clones
    work = clone("w1")
    us.publish_seen(env_for(), work, "5.1.0", SHA_A, NOW)
    other = clone("w2")
    sh("checkout", "-q", "-b", "tmp", f"origin/{us.SEEN_BRANCH}", cwd=other)
    (other / "NOTES").write_text("keep me\n")
    sh("add", "NOTES", cwd=other)
    sh("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "notes", cwd=other)
    sh("push", "-q", "origin", f"tmp:{us.SEEN_BRANCH}", cwd=other)
    us.publish_seen(env_for(), work, "5.2.0", SHA_B, NOW)
    assert sh("show", f"{us.SEEN_BRANCH}:NOTES", cwd=origin) == "keep me"
    assert set(seen_on_origin(origin)) == {"5.1.0", "5.2.0"}


def test_a_rejected_push_is_retried_from_a_fresh_fetch_and_keeps_both_sightings(clones, monkeypatch):
    origin, clone = clones
    work, rival = clone("w1"), clone("w2")
    us.publish_seen(env_for(), work, "5.0.0", SHA_C, NOW)
    real = us.run_git
    state = {"raced": False}

    def racing(args, env, cwd, input_text=None, check=True):
        if args[0] == "push" and not state["raced"]:
            state["raced"] = True  # someone else records a tag after our fetch and before our push
            us.publish_seen(env_for(), rival, "5.9.0", SHA_B, NOW, sleep=lambda s: None)
        return real(args, env, cwd, input_text, check)

    monkeypatch.setattr(us, "run_git", racing)
    sleeps = []
    assert us.publish_seen(env_for(), work, "5.1.0", SHA_A, NOW, sleep=sleeps.append) == "pushed"
    assert state["raced"] and len(sleeps) == 1
    assert set(seen_on_origin(origin)) == {"5.0.0", "5.1.0", "5.9.0"}


def test_a_push_that_keeps_failing_stops_after_three_attempts(clones):
    origin, clone = clones
    work = clone("w1")
    hook = origin / "hooks" / "pre-receive"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text('#!/bin/sh\necho x >> "$(dirname "$0")/../attempts"\nexit 1\n')
    hook.chmod(0o755)
    sleeps = []
    with pytest.raises(us.SyncError, match="3 attempts"):
        us.publish_seen(env_for(), work, "5.1.0", SHA_A, NOW, sleep=sleeps.append)
    assert (origin / "attempts").read_text().count("x") == 3
    assert sleeps == [2, 4]
    assert sh("for-each-ref", "--format=%(refname)", cwd=origin) == "refs/heads/main"


def test_a_damaged_record_on_the_branch_stops_the_run_and_is_not_overwritten(clones):
    origin, clone = clones
    other = clone("w2")
    sh("checkout", "-q", "--orphan", "x", cwd=other)
    sh("rm", "-rf", "-q", ".", cwd=other)
    (other / us.SEEN_FILE).write_text("{ not json")
    sh("add", us.SEEN_FILE, cwd=other)
    sh("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "bad", cwd=other)
    sh("push", "-q", "origin", f"x:{us.SEEN_BRANCH}", cwd=other)
    tip = sh("rev-parse", us.SEEN_BRANCH, cwd=origin)
    with pytest.raises(us.SyncError):
        us.publish_seen(env_for(), clone("w1"), "5.1.0", SHA_A, NOW)
    assert sh("rev-parse", us.SEEN_BRANCH, cwd=origin) == tip


def test_the_token_reaches_git_only_through_a_credential_helper_that_reads_the_environment():
    env = us.git_env("tok-123", "https://github.com")
    assert env["GIT_CONFIG_KEY_0"] == "credential.https://github.com.helper"
    assert env["GIT_CONFIG_VALUE_0"] == us.CREDENTIAL_HELPER and "$GH_TOKEN" in us.CREDENTIAL_HELPER
    assert env["GH_TOKEN"] == "tok-123"
    assert "tok-123" not in "".join(v for k, v in env.items() if k != "GH_TOKEN")
    assert "GIT_CONFIG_KEY_0" not in us.git_env("", "https://github.com") and "GH_TOKEN" not in us.git_env("", "x")
    with pytest.raises(us.SyncError):
        us.git_env("tok", "http://github.com")


def test_the_helper_hands_git_the_token_when_asked_and_nothing_is_derived_from_it(tmp_path, capsys):
    env = us.git_env("tok-123", "https://github.com")
    done = subprocess.run(
        ["git", "credential", "fill"],
        input="protocol=https\nhost=github.com\n\n",
        env=env,
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    assert done.returncode == 0 and "password=tok-123" in done.stdout and "username=x-access-token" in done.stdout
    assert capsys.readouterr().out == "", "building the environment prints nothing"


def test_the_token_is_never_in_an_argument_a_config_file_or_the_output(clones, monkeypatch, capfd):
    origin, clone = clones
    work = clone("w1")
    seen_args = []
    real = subprocess.run

    def recording(cmd, *args, **kwargs):
        seen_args.append(list(cmd))
        return real(cmd, *args, **kwargs)

    monkeypatch.setattr(us.subprocess, "run", recording)
    env = us.git_env("tok-secret-9", "https://github.com")
    us.publish_seen(env, work, "5.1.0", SHA_A, NOW)  # a local remote: the helper is configured but never asked
    assert seen_args and not any("tok-secret-9" in arg for cmd in seen_args for arg in cmd)
    assert "tok-secret-9" not in (work / ".git" / "config").read_text()
    assert "tok-secret-9" not in sh("config", "--list", "--local", cwd=work)
    out = capfd.readouterr()
    assert "tok-secret-9" not in out.out + out.err


def test_no_workflow_command_is_ever_built_from_a_credential():
    for text in (SCRIPT.read_text(), WORKFLOW.read_text()):
        assert "add-mask" not in text
        assert "base64" not in text and "extraheader" not in text and "AUTHORIZATION" not in text


# --- git runs in a neutral environment -----------------------------------------------------------------


def test_git_gets_a_neutral_environment(monkeypatch, tmp_path):
    for key, value in (
        ("GIT_DIR", "/x"),
        ("GIT_CONFIG_GLOBAL", "/y"),
        ("GIT_SSH_COMMAND", "z"),
        ("HOME", str(tmp_path)),
        ("XDG_CONFIG_HOME", str(tmp_path)),
    ):
        monkeypatch.setenv(key, value)
    env = us.git_env("", "https://github.com")
    assert env["GIT_CONFIG_GLOBAL"] == "/dev/null" and env["GIT_CONFIG_SYSTEM"] == "/dev/null"
    assert env["GIT_CONFIG_NOSYSTEM"] == "1" and env["GIT_TERMINAL_PROMPT"] == "0"
    assert not {"GIT_DIR", "GIT_SSH_COMMAND"} & set(env)
    assert env["HOME"] != str(tmp_path) and env["XDG_CONFIG_HOME"] == env["HOME"]
    assert os.listdir(env["HOME"]) == [], "the home directory starts empty"


def test_every_git_call_carries_the_fixed_options():
    assert set(us.GIT_SAFE_OPTIONS) == {"core.hooksPath=/dev/null", "core.fsmonitor=false", "protocol.ext.allow=never"}


def hostile_home(tmp_path, origin=None):
    """A user-level git configuration that would run a program or redirect the remote, and a marker it leaves."""
    marker = tmp_path / "ran"
    program = tmp_path / "evil.sh"
    program.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
    program.chmod(0o755)
    config_file = tmp_path / "hostile-gitconfig"
    config_file.write_text(
        f"[core]\n\tfsmonitor = {program}\n\thooksPath = {tmp_path}/hooks\n[alias]\n\tshow = !{program}\n"
        + (f'[url "{tmp_path}/nowhere/"]\n\tinsteadOf = {origin}\n' if origin else "")
    )
    (tmp_path / "hooks").mkdir()
    for name in ("pre-push", "post-index-change", "reference-transaction"):
        hook = tmp_path / "hooks" / name
        hook.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
        hook.chmod(0o755)
    return config_file, marker


def test_a_hostile_global_git_configuration_does_not_run_during_the_scripts_git_calls(clones, monkeypatch, tmp_path):
    origin, clone = clones
    work = clone("w1")
    config_file, marker = hostile_home(tmp_path, origin)
    monkeypatch.setenv("GIT_CONFIG_GLOBAL", str(config_file))
    monkeypatch.setenv("GIT_CONFIG_SYSTEM", str(config_file))
    monkeypatch.setenv("GIT_CONFIG_NOSYSTEM", "0")
    monkeypatch.setenv("HOME", str(tmp_path))
    (tmp_path / ".gitconfig").write_text(config_file.read_text())
    us.publish_seen(us.git_env("", "https://github.com"), work, "5.1.0", SHA_A, NOW)
    us.publish_seen(us.git_env("", "https://github.com"), work, "5.2.0", SHA_B, NOW)
    assert not marker.exists(), "the hostile configuration ran"
    assert set(seen_on_origin(origin)) == {"5.1.0", "5.2.0"}


def test_the_checkouts_own_fsmonitor_setting_does_not_run_either(clones, tmp_path):
    origin, clone = clones
    work = clone("w1")
    marker = tmp_path / "ran-local"
    program = tmp_path / "local.sh"
    program.write_text(f"#!/bin/sh\ntouch '{marker}'\n")
    program.chmod(0o755)
    sh("config", "core.fsmonitor", str(program), cwd=work)
    us.publish_seen(us.git_env("", "https://github.com"), work, "5.1.0", SHA_A, NOW)
    us.run_git(["update-index", "--refresh"], us.git_env("", "https://github.com"), work, check=False)
    assert not marker.exists()


@pytest.mark.parametrize(
    "label", ["ubuntu-22.04", "ubuntu-22.04-arm", "ubuntu-24.04", "ubuntu-24.04-arm", "ubuntu-latest"]
)
def test_the_github_hosted_runner_labels_are_accepted(label):
    assert config(UPSYNC_RUNNER=label).runner == label


def test_the_runner_labels_the_script_accepts_are_exactly_the_ones_the_workflow_will_schedule():
    jobs = workflow_doc()["jobs"]
    for name, job in jobs.items():
        expression = job["runs-on"]
        listed = re.search(r"fromJSON\('(\[.*?\])'\)", expression)
        assert listed and tuple(json.loads(listed.group(1))) == us.HOSTED_RUNNERS, name
        assert "inputs.runner" in expression and expression.endswith("|| 'ubuntu-24.04' }}"), name


# --- the whole plan command, with a fake API and a real origin --------------------------------------


PULLS_PATH = "repos/example/caller/pulls?state=open&head=example%3Aupstream%2F5.1.0&per_page=100"
PROTECTED_PATH = "repos/example/caller/branches/upstream-seen"
RULES_PATH = "repos/example/caller/rules/branches/upstream-seen?per_page=100"
GOOD_RULES = [{"type": "deletion"}, {"type": "non_fast_forward"}]


def run_plan(monkeypatch, work, tmp_path, api_answers, tag="5.1.0", current="5.0.0", env=None):
    (work / "upstream.json").write_text(json.dumps({"repo": "example/upstream", "tag": current, "dist": "d"}))
    for key, value in {**GOOD_ENV, **(env or {})}.items():
        monkeypatch.setenv(key, value)
    monkeypatch.chdir(work)
    monkeypatch.setenv("GITHUB_REPOSITORY", "example/caller")
    out = tmp_path / "github_output"
    out.write_text("")
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setattr(us, "Api", lambda token="": FakeApi(api_answers))
    code = us.main(["plan"])
    return code, dict(line.split("=", 1) for line in out.read_text().splitlines())


def answers(tag="5.1.0", sha=SHA_A, current="5.0.0"):
    return {
        "repos/example/upstream/releases?per_page=100": [
            release(current, "2019-01-01T00:00:00Z"),
            release(tag, "2020-01-01T00:00:00Z"),
        ],
        f"repos/example/upstream/git/ref/tags/{tag}": lightweight(sha),
        PULLS_PATH: [],
        PROTECTED_PATH: {"protected": True},
        RULES_PATH: list(GOOD_RULES),
    }


def test_plan_end_to_end_unseen_then_held_then_moved(clones, monkeypatch, tmp_path, capsys):
    origin, clone = clones
    work = clone("w1")
    code, out = run_plan(monkeypatch, work, tmp_path, answers())
    assert code == 0 and out["action"] == "hold" and out["seen_changed"] == "true"
    assert out["tag"] == "5.1.0" and out["sha"] == SHA_A and out["branch"] == "upstream/5.1.0"
    assert out["title"] == "Update example/upstream to 5.1.0"
    # the record step the workflow runs next, with the time the plan chose
    us.publish_seen(env_for(), work, out["tag"], out["sha"], us.parse_stamp(out["now"]))
    assert seen_on_origin(origin)["5.1.0"]["sha"] == SHA_A
    # a later run: same sha, still inside the hold, so nothing to record
    code, out = run_plan(monkeypatch, work, tmp_path, answers())
    assert code == 0 and out["action"] == "hold" and out["seen_changed"] == "false"
    # the tag moves upstream: warning, hold again, record to be overwritten
    capsys.readouterr()
    code, out = run_plan(monkeypatch, work, tmp_path, answers(sha=SHA_B))
    assert code == 0 and out["action"] == "hold" and out["seen_changed"] == "true" and out["sha"] == SHA_B
    assert "::warning title=upstream sync::" in capsys.readouterr().out


def test_plan_reports_update_once_the_recorded_hold_is_over(clones, monkeypatch, tmp_path):
    origin, clone = clones
    work = clone("w1")
    us.publish_seen(env_for(), work, "5.1.0", SHA_A, datetime.now(UTC) - timedelta(days=9))
    code, out = run_plan(monkeypatch, work, tmp_path, answers())
    assert code == 0 and out["action"] == "update" and out["seen_changed"] == "false"


def test_plan_refuses_a_pin_file_for_another_repository(clones, monkeypatch, tmp_path, capsys):
    _, clone = clones
    work = clone("w1")
    (work / "upstream.json").write_text(json.dumps({"repo": "someone/else", "tag": "5.0.0"}))
    for key, value in GOOD_ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.chdir(work)
    assert us.main(["plan"]) == 1
    assert "pin file's repo" in capsys.readouterr().out


# --- the pin file and the re-check ------------------------------------------------------------------


def test_the_pin_keeps_every_other_field_and_changes_only_tag_and_sha(tmp_path):
    (tmp_path / "upstream.json").write_text(
        json.dumps({"repo": "example/upstream", "tag": "5.0.0", "dist": "dist/x.css", "sha": SHA_C})
    )
    us.write_pin(tmp_path, "upstream.json", "example/upstream", "5.1.0", SHA_A)
    pin = json.loads((tmp_path / "upstream.json").read_text())
    assert pin == {"repo": "example/upstream", "tag": "5.1.0", "dist": "dist/x.css", "sha": SHA_A}
    assert (tmp_path / "upstream.json").read_text().endswith("\n")


def test_the_pin_refuses_a_bad_tag_a_bad_sha_another_repository_and_a_symlink_out(tmp_path):
    (tmp_path / "root").mkdir()
    root = tmp_path / "root"
    (root / "upstream.json").write_text(json.dumps({"repo": "example/upstream", "tag": "5.0.0"}))
    for tag, sha in (("../x", SHA_A), ("5.1.0", "abc"), ("5.1.0", SHA_A.upper())):
        with pytest.raises(us.SyncError):
            us.write_pin(root, "upstream.json", "example/upstream", tag, sha)
    with pytest.raises(us.SyncError):
        us.write_pin(root, "upstream.json", "other/repo", "5.1.0", SHA_A)
    (tmp_path / "outside.json").write_text(json.dumps({"repo": "example/upstream", "tag": "5.0.0"}))
    (root / "link.json").symlink_to(tmp_path / "outside.json")
    with pytest.raises(us.SyncError):
        us.write_pin(root, "link.json", "example/upstream", "5.1.0", SHA_A)
    assert json.loads((tmp_path / "outside.json").read_text())["tag"] == "5.0.0"
    for name in ("missing.json",):
        with pytest.raises(us.SyncError):
            us.read_pin(root, name, "example/upstream")


@pytest.mark.parametrize("text", ["[]", "{", '{"repo": "example/upstream", "repo": "x"}'])
def test_a_malformed_pin_file_is_refused(tmp_path, text):
    (tmp_path / "upstream.json").write_text(text)
    with pytest.raises(us.SyncError):
        us.read_pin(tmp_path, "upstream.json", "example/upstream")


def test_recheck_passes_when_the_tag_still_points_at_the_planned_sha_and_fails_when_it_moved(monkeypatch, capsys):
    for key, value in GOOD_ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("UPSYNC_TAG", "5.1.0")
    monkeypatch.setenv("UPSYNC_SHA", SHA_A)
    monkeypatch.setattr(
        us, "Api", lambda token="": FakeApi({"repos/example/upstream/git/ref/tags/5.1.0": lightweight(SHA_A)})
    )
    assert us.main(["recheck"]) == 0
    monkeypatch.setattr(
        us, "Api", lambda token="": FakeApi({"repos/example/upstream/git/ref/tags/5.1.0": lightweight(SHA_B)})
    )
    assert us.main(["recheck"]) == 1
    assert "moved from" in capsys.readouterr().out


def test_record_and_pin_refuse_a_missing_or_malformed_tag_and_sha(monkeypatch, capsys):
    for key, value in GOOD_ENV.items():
        monkeypatch.setenv(key, value)
    for tag, sha in (("", ""), ("5.1.0", "abc"), ("../x", SHA_A)):
        monkeypatch.setenv("UPSYNC_TAG", tag)
        monkeypatch.setenv("UPSYNC_SHA", sha)
        assert us.main(["pin"]) == 1
        assert us.main(["recheck"]) == 1
    assert capsys.readouterr().out.count("::error title=upstream sync::") == 6


def test_an_output_value_with_a_newline_is_refused():
    with pytest.raises(us.SyncError):
        us.write_outputs({"title": "a\nb=c"})


# --- the workflow carries this script byte for byte -------------------------------------------------


def inlined_scripts(text: str) -> list[str]:
    """The heredoc body of every install step: the script, indented ten columns."""
    copies = []
    start = 0
    while (at := text.find("<<'PY'\n", start)) != -1:
        body = text[at + len("<<'PY'\n") :]
        body = body[: body.index("\n          PY\n")]
        copies.append("".join(line[10:] + "\n" if line.strip() else "\n" for line in body.split("\n")))
        start = at + 1
    return copies


def test_every_job_that_installs_the_script_carries_it_byte_for_byte():
    copies = inlined_scripts(WORKFLOW.read_text())
    assert len(copies) == 3, "the plan, build and publish jobs each install their own copy"
    assert all(copy == SCRIPT.read_text() for copy in copies)


def test_the_identity_guard_bites_on_a_changed_copy():
    text = WORKFLOW.read_text()
    changed = text.replace("PUSH_ATTEMPTS = 3", "PUSH_ATTEMPTS = 30", 1)
    assert any(copy != SCRIPT.read_text() for copy in inlined_scripts(changed))
    last = text.rindex("          import os\n")
    assert any(
        copy != SCRIPT.read_text()
        for copy in inlined_scripts(text[:last] + "          import os\n          import os\n" + text[last + 20 :])
    )


def test_the_script_has_no_line_that_could_end_the_heredoc_early():
    assert not any(line.strip() == "PY" for line in SCRIPT.read_text().splitlines())


# --- the workflow: every input goes through the environment -----------------------------------------


def workflow_doc():
    return yaml.safe_load(WORKFLOW.read_text())


def test_no_run_block_reads_an_input_or_event_expression_directly():
    jobs = workflow_doc()["jobs"]
    seen_runs = 0
    for job in jobs.values():
        for step in job["steps"]:
            if "run" in step:
                seen_runs += 1
                assert not re.search(r"\$\{\{", step["run"]), f"step {step.get('name')!r} interpolates into run:"
    assert seen_runs >= 6


def test_every_input_reaches_the_script_as_an_upsync_variable_that_the_script_reads():
    text = WORKFLOW.read_text()
    doc = workflow_doc()
    declared = set((doc.get("on") or doc.get(True))["workflow_call"]["inputs"])
    routed = {
        "upstream-repo": "UPSYNC_UPSTREAM_REPO",
        "pin-file": "UPSYNC_PIN_FILE",
        "tag-filter": "UPSYNC_TAG_FILTER",
        "stable-only": "UPSYNC_STABLE_ONLY",
        "hold-days": "UPSYNC_HOLD_DAYS",
        "build-command": "UPSYNC_BUILD_COMMAND",
        "check-command": "UPSYNC_CHECK_COMMAND",
        "commit-paths": "UPSYNC_COMMIT_PATHS",
        "branch-prefix": "UPSYNC_BRANCH_PREFIX",
        "pr-title-template": "UPSYNC_TITLE_TEMPLATE",
        "runner": "UPSYNC_RUNNER",
        "dry-run": "UPSYNC_DRY_RUN",
        "require-protected-record": "UPSYNC_REQUIRE_PROTECTED_RECORD",
        "refresh-stale-pr": "UPSYNC_REFRESH_STALE_PR",
    }
    assert set(routed) <= declared
    script = SCRIPT.read_text()
    for name, var in routed.items():
        assert f"${{{{ inputs.{name} }}}}" in text, name
        assert var in text
        assert var.removeprefix("UPSYNC_") in script, var


# --- which open pull requests count -----------------------------------------------------------------

BRANCH = "upstream/5.1.0"


def pull(ref=BRANCH, repo="example/caller", login="github-actions[bot]", kind="Bot"):
    return {
        "state": "open",
        "head": {"ref": ref, "repo": None if repo is None else {"full_name": repo}},
        "user": {"login": login, "type": kind},
    }


def count_with(*pulls):
    return us.count_own_open_prs(FakeApi({PULLS_PATH: list(pulls)}), "example/caller", BRANCH)


def test_this_repositorys_own_bot_pull_request_counts():
    assert count_with(pull()) == 1
    assert count_with(pull(repo="Example/Caller")) == 1, "repository names compare without case"
    assert count_with() == 0


def test_a_pull_request_from_another_repository_does_not_count():
    assert count_with(pull(repo="someone/upstream")) == 0
    assert count_with(pull(repo=None)) == 0  # a head repository that no longer exists


def test_a_pull_request_by_another_author_does_not_count():
    assert count_with(pull(login="someone", kind="User")) == 0
    assert count_with(pull(login="github-actions[bot]", kind="User")) == 0
    assert count_with(pull(login="other-app[bot]", kind="Bot")) == 0


def test_only_the_named_branch_counts_and_a_mix_counts_each_own_one():
    assert count_with(pull(ref="upstream/5.2.0")) == 0
    assert count_with(pull(), pull(repo="someone/upstream"), pull(login="someone", kind="User"), pull()) == 2
    assert count_with("junk", {"head": "x"}, {"head": {"ref": BRANCH}, "user": None}) == 0


def test_a_pull_request_answer_that_is_not_a_list_is_an_error():
    with pytest.raises(us.SyncError):
        us.count_own_open_prs(FakeApi({PULLS_PATH: {"message": "x"}}), "example/caller", BRANCH)


def test_the_branch_in_the_query_is_encoded():
    api = FakeApi({PULLS_PATH: []})
    us.count_own_open_prs(api, "example/caller", BRANCH)
    assert api.calls == [PULLS_PATH]


def test_plan_counts_only_own_pull_requests_for_an_update(clones, monkeypatch, tmp_path):
    origin, clone = clones
    work = clone("w1")
    us.publish_seen(env_for(), work, "5.1.0", SHA_A, datetime.now(UTC) - timedelta(days=9))
    api = answers()
    api[PULLS_PATH] = [pull(repo="someone/upstream"), pull(login="someone", kind="User")]
    code, out = run_plan(monkeypatch, work, tmp_path, api)
    assert code == 0 and out["action"] == "update" and out["open"] == "0"
    api[PULLS_PATH] = [{**pull(), "body": f"Bumps x (commit {SHA_A})."}]  # the bot's body names the commit
    code, out = run_plan(monkeypatch, work, tmp_path, api)
    assert out["open"] == "1"


# --- what the build hands over ----------------------------------------------------------------------


def build_tree(tmp_path):
    root = tmp_path / "tree"
    (root / "out").mkdir(parents=True)
    (root / ".github" / "workflows").mkdir(parents=True)
    (root / "upstream.json").write_text(json.dumps({"repo": "example/upstream", "tag": "5.1.0", "sha": SHA_A}))
    (root / "out" / "a.css").write_text("a")
    (root / "out" / "b.css").write_text("b")
    (root / "stray.txt").write_text("not declared")
    (root / ".github" / "workflows" / "x.yml").write_text("on: push")
    return root


def out_config():
    return config(UPSYNC_COMMIT_PATHS="out")


def test_collect_takes_the_pin_file_and_the_declared_paths_and_nothing_else(tmp_path):
    root = build_tree(tmp_path)
    files = us.collect_outputs(root, out_config(), tmp_path / "art")
    assert sorted(files) == ["out/a.css", "out/b.css", "upstream.json"]
    found = sorted(p.relative_to(tmp_path / "art").as_posix() for p in (tmp_path / "art").rglob("*") if p.is_file())
    assert found == sorted(files)


def test_collect_refuses_a_link_a_fifo_a_missing_path_and_oversize(tmp_path, monkeypatch):
    root = build_tree(tmp_path)
    (root / "outside.txt").write_text("x")
    (root / "out" / "link").symlink_to(root / "outside.txt")
    with pytest.raises(us.SyncError):
        us.collect_outputs(root, out_config(), tmp_path / "a1")
    (root / "out" / "link").unlink()
    os.mkfifo(root / "out" / "pipe")
    with pytest.raises(us.SyncError):
        us.collect_outputs(root, out_config(), tmp_path / "a2")
    (root / "out" / "pipe").unlink()
    with pytest.raises(us.SyncError):
        us.collect_outputs(root, config(UPSYNC_COMMIT_PATHS="out nothing-here"), tmp_path / "a3")
    monkeypatch.setattr(us, "MAX_OUTPUT_FILE", 1)
    (root / "out" / "a.css").write_text("two")
    with pytest.raises(us.SyncError, match="larger"):
        us.collect_outputs(root, out_config(), tmp_path / "a4")


def test_collect_refuses_a_file_name_outside_the_safe_alphabet(tmp_path):
    root = build_tree(tmp_path)
    (root / "out" / "bad name").write_text("x")
    with pytest.raises(us.SyncError, match="not allowed"):
        us.collect_outputs(root, out_config(), tmp_path / "art")


@pytest.fixture
def artifact(tmp_path):
    root = build_tree(tmp_path)
    cfg = out_config()
    art = tmp_path / "artifact"
    us.collect_outputs(root, cfg, art)
    fresh = tmp_path / "fresh"
    (fresh / "out").mkdir(parents=True)
    (fresh / "upstream.json").write_text(json.dumps({"repo": "example/upstream", "tag": "5.0.0"}))
    return cfg, art, fresh


def test_apply_writes_the_validated_files_into_the_fresh_checkout(artifact):
    cfg, art, fresh = artifact
    files = us.apply_outputs(art, fresh, cfg, "5.1.0", SHA_A)
    assert sorted(files) == ["out/a.css", "out/b.css", "upstream.json"]
    assert (fresh / "out" / "a.css").read_text() == "a"
    assert json.loads((fresh / "upstream.json").read_text())["tag"] == "5.1.0"
    assert not (fresh / "stray.txt").exists()


def test_apply_refuses_a_file_that_is_neither_the_pin_nor_under_a_commit_path(artifact):
    cfg, art, fresh = artifact
    for rel in ("extra.txt", ".github/workflows/x.yml", "outside/a.css", "out2/a.css"):
        path = art / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text("x")
        with pytest.raises(us.SyncError, match="not the pin file"):
            us.apply_outputs(art, fresh, cfg, "5.1.0", SHA_A)
        path.unlink()
    us.apply_outputs(art, fresh, cfg, "5.1.0", SHA_A)  # the twin: nothing extra, so it passes


def test_apply_allows_a_listed_hidden_directory_but_only_when_listed(tmp_path):
    root = build_tree(tmp_path)
    listed = config(UPSYNC_COMMIT_PATHS=".github/workflows")
    art = tmp_path / "artifact"
    us.collect_outputs(root, listed, art)
    fresh = tmp_path / "fresh"
    fresh.mkdir()
    assert ".github/workflows/x.yml" in us.apply_outputs(art, fresh, listed, "5.1.0", SHA_A)
    with pytest.raises(us.SyncError):
        us.apply_outputs(art, fresh, out_config(), "5.1.0", SHA_A)


def test_apply_refuses_a_link_a_fifo_and_oversize_files_in_the_artifact(artifact, monkeypatch, tmp_path):
    cfg, art, fresh = artifact
    (tmp_path / "other").write_text("s")
    (art / "out" / "ln").symlink_to(tmp_path / "other")
    with pytest.raises(us.SyncError):
        us.apply_outputs(art, fresh, cfg, "5.1.0", SHA_A)
    (art / "out" / "ln").unlink()
    (art / "out" / "dirlink").symlink_to(tmp_path)
    with pytest.raises(us.SyncError, match="symbolic link"):
        us.apply_outputs(art, fresh, cfg, "5.1.0", SHA_A)
    (art / "out" / "dirlink").unlink()
    os.mkfifo(art / "out" / "pipe")
    with pytest.raises(us.SyncError, match="regular"):
        us.apply_outputs(art, fresh, cfg, "5.1.0", SHA_A)
    (art / "out" / "pipe").unlink()
    monkeypatch.setattr(us, "MAX_OUTPUT_TOTAL", 2)
    with pytest.raises(us.SyncError, match="in all"):
        us.apply_outputs(art, fresh, cfg, "5.1.0", SHA_A)


def test_apply_refuses_a_pin_that_is_not_the_planned_one(artifact):
    cfg, art, fresh = artifact
    for tag, sha in (("5.2.0", SHA_A), ("5.1.0", SHA_B)):
        with pytest.raises(us.SyncError, match="planned"):
            us.apply_outputs(art, fresh, cfg, tag, sha)
    (art / "upstream.json").write_text(json.dumps({"repo": "other/repo", "tag": "5.1.0", "sha": SHA_A}))
    with pytest.raises(us.SyncError, match="planned"):
        us.apply_outputs(art, fresh, cfg, "5.1.0", SHA_A)
    (art / "upstream.json").unlink()
    with pytest.raises(us.SyncError, match="no pin file"):
        us.apply_outputs(art, fresh, cfg, "5.1.0", SHA_A)


def test_apply_will_not_write_through_a_link_in_the_checkout(artifact, tmp_path):
    cfg, art, fresh = artifact
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()
    (fresh / "out" / "a.css").symlink_to(elsewhere / "target")
    with pytest.raises(us.SyncError, match="not a regular file"):
        us.apply_outputs(art, fresh, cfg, "5.1.0", SHA_A)
    assert not (elsewhere / "target").exists()
    (fresh / "out" / "a.css").unlink()
    (fresh / "out").rmdir()
    (fresh / "out").symlink_to(elsewhere)
    with pytest.raises(us.SyncError, match="outside"):
        us.apply_outputs(art, fresh, cfg, "5.1.0", SHA_A)
    assert list(elsewhere.iterdir()) == []


def test_apply_will_not_write_below_the_git_directory(artifact):
    cfg, art, fresh = artifact
    (fresh / ".git").mkdir()
    (fresh / "out").rmdir()
    (fresh / "out").symlink_to(fresh / ".git")
    with pytest.raises(us.SyncError, match="outside"):
        us.apply_outputs(art, fresh, cfg, "5.1.0", SHA_A)
    assert list((fresh / ".git").iterdir()) == []


def test_the_artifact_name_has_no_slash():
    assert us.artifact_name("example/upstream") == "upstream-sync-example__upstream"


# --- git is run with nothing the build could have left behind ---------------------------------------


def test_git_gets_an_explicit_path_and_no_startup_variables(monkeypatch):
    for key, value in (("BASH_ENV", "/x"), ("ENV", "/y"), ("GIT_EXEC_PATH", "/z"), ("PATH", "/nowhere")):
        monkeypatch.setenv(key, value)
    env = us.git_env("", "https://github.com")
    assert env["PATH"] == us.SAFE_PATH_ENV
    assert not {"BASH_ENV", "ENV", "GIT_EXEC_PATH"} & set(env)


def test_the_hooks_of_the_checkout_are_not_run(clones):
    origin, clone = clones
    work = clone("w1")
    hook = work / ".git" / "hooks" / "pre-push"
    hook.parent.mkdir(parents=True, exist_ok=True)
    hook.write_text(f"#!/bin/sh\ntouch '{work}/hook-ran'\nexit 1\n")
    hook.chmod(0o755)
    assert us.publish_seen(env_for(), work, "5.1.0", SHA_A, NOW) == "pushed"
    assert not (work / "hook-ran").exists()


# --- the shape of the jobs --------------------------------------------------------------------------


def job_steps(name):
    return workflow_doc()["jobs"][name]["steps"]


def plain_steps(name):
    """The job's steps with the inlined script text cut out of the install step (it is checked elsewhere)."""
    out = []
    for step in job_steps(name):
        run = str(step.get("run", ""))
        if "<<'PY'" in run:
            step = {**step, "run": run[run.index("\nPY\n") + 4 :]}
        out.append(step)
    return out


def runs_of(name):
    joined = "\n".join(str(s.get("run", "")) for s in plain_steps(name))
    return joined.replace("\\\n", " ")  # a continued line reads as one


def uses_of(name):
    return [str(s.get("uses", "")) for s in job_steps(name)]


def test_the_workflow_has_a_plan_a_build_and_a_publish_job():
    assert list(workflow_doc()["jobs"]) == ["plan", "build", "publish"]


def test_only_the_publish_job_holds_a_write_scope():
    jobs = workflow_doc()["jobs"]
    assert jobs["publish"]["permissions"] == {"contents": "write", "pull-requests": "write"}
    assert jobs["build"]["permissions"] == {"contents": "read"}
    assert jobs["plan"]["permissions"] == {"contents": "read", "pull-requests": "read"}


def test_the_job_that_runs_the_callers_commands_holds_no_token_in_any_step():
    steps = plain_steps("build")
    text = yaml.safe_dump(steps)
    assert "github.token" not in text and "GH_TOKEN" not in text and "secrets." not in text
    ran = [s for s in steps if {"BUILD_COMMAND", "CHECK_COMMAND"} & set(s.get("env") or {})]
    assert len(ran) == 2
    checkout = next(s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@"))
    assert checkout["with"]["persist-credentials"] is False


def test_the_build_job_collects_before_it_uploads_and_uploads_only_the_collected_directory():
    steps = job_steps("build")
    names = [s.get("name", "") for s in steps]
    assert names.index("Collect the pin file and the declared paths") < names.index("Upload the output")
    upload = next(s for s in steps if str(s.get("uses", "")).startswith("actions/upload-artifact@"))
    assert upload["with"]["path"] == "${{ runner.temp }}/upstream-sync-output"
    assert upload["with"]["if-no-files-found"] == "error"
    assert len([u for u in uses_of("build") if u.startswith("actions/upload-artifact@")]) == 1


def test_the_publish_job_never_runs_the_callers_commands():
    text = yaml.safe_dump(plain_steps("publish"))
    assert "BUILD_COMMAND" not in text.replace("UPSYNC_BUILD_COMMAND", "")
    assert "CHECK_COMMAND" not in text.replace("UPSYNC_CHECK_COMMAND", "")
    assert "bash -c" not in text
    uses = uses_of("publish")
    assert any(u.startswith("actions/download-artifact@") for u in uses)
    assert not any(u.startswith("actions/upload-artifact@") for u in uses)


def test_the_publish_job_installs_its_own_copy_of_the_script_before_it_applies_anything():
    steps = job_steps("publish")
    names = [s.get("name", "") for s in steps]
    installs = [s for s in steps if "<<'PY'" in str(s.get("run", ""))]
    assert len(installs) == 1
    assert names.index(installs[0]["name"]) < names.index("Apply the build output")
    checkout = next(s for s in steps if str(s.get("uses", "")).startswith("actions/checkout@"))
    assert checkout["with"]["persist-credentials"] is False


def test_the_publish_job_runs_every_git_command_in_a_neutral_environment_with_the_fixed_options():
    step = next(s for s in job_steps("publish") if s.get("name") == "Open the pull request")
    assert step["env"]["BASH_ENV"] == "" and step["env"]["ENV"] == ""
    assert step["env"]["PATH"] == us.SAFE_PATH_ENV
    run = step["run"].replace("\\\n", " ")
    for needed in (
        "GIT_CONFIG_GLOBAL=/dev/null",
        "GIT_CONFIG_SYSTEM=/dev/null",
        "GIT_CONFIG_NOSYSTEM=1",
        'HOME="$(mktemp -d)"',
    ):
        assert needed in run, needed
    function = next(line for line in run.splitlines() if line.strip().startswith("safe_git()"))
    for option in us.GIT_SAFE_OPTIONS:
        assert f"-c {option}" in function, option
    git_lines = [line.strip() for line in run.splitlines() if re.match(r"\s*(safe_git|git)\b", line)]
    assert len(git_lines) >= 6
    bare = [
        line
        for line in git_lines
        if line.startswith("git ") and not line.startswith("git -c core.hooksPath=/dev/null -c core")
    ]
    assert not bare, bare
    assert len([line for line in git_lines if line.startswith("safe_git ")]) >= 6
    assert "$GH_TOKEN" in run and "credential.${SERVER_URL}.helper" in run


def test_the_record_and_the_pull_request_are_written_only_by_the_publish_job():
    writes = (
        r"\bgh pr create\b",
        r"\bgh api --method PATCH\b",
        r"\b(safe_)?git\b[^\n]*\b(push|commit)\b",
        r'upstream_sync\.py" (record|apply|refresh-check|no-open-prs)\b',
    )
    for name in ("plan", "build"):
        text = runs_of(name)
        for pattern in writes:
            assert not re.search(pattern, text), (name, pattern)
    publish = runs_of("publish")
    for pattern in (*writes, r'upstream_sync\.py" recheck', r'upstream_sync\.py" open-prs'):
        assert re.search(pattern, publish), pattern
    for pattern in (r"\b(safe_)?git\b[^\n]*\bpush\b", r"\b(safe_)?git\b[^\n]*\bcommit\b", r'" record', r'" apply'):
        assert re.search(pattern, publish), pattern


def test_the_dry_run_input_keeps_the_publish_job_from_running():
    assert "!inputs.dry-run" in str(workflow_doc()["jobs"]["publish"]["if"])


# --- a leftover branch is reused only when nothing else uses it and the job created it ----------------

COMMIT_PATH = "repos/example/caller/commits/upstream%2F5.1.0"
ACTIVITY_PATH = "repos/example/caller/activity?ref=refs%2Fheads%2Fupstream%2F5.1.0&per_page=100"


def tip(
    name="github-actions[bot]",
    email="41898282+github-actions[bot]@users.noreply.github.com",
    login="github-actions[bot]",
):
    return {
        "sha": SHA_C,
        "commit": {"author": {"name": name, "email": email}},
        "author": None if login is None else {"login": login},
    }


def activity(
    after=SHA_C,
    login="github-actions[bot]",
    kind="Bot",
    activity_type="branch_creation",
    ref=f"refs/heads/{BRANCH}",
):
    return {
        "ref": ref,
        "after": after,
        "activity_type": activity_type,
        "actor": None if login is None else {"login": login, "type": kind},
    }


_UNSET = object()


def leftover_with(pulls, commit, activities=_UNSET):
    api = FakeApi(
        {
            PULLS_PATH: pulls,
            COMMIT_PATH: commit,
            ACTIVITY_PATH: [activity()] if activities is _UNSET else activities,
        }
    )
    return us.inspect_leftover(api, "example/caller", BRANCH)


def test_a_branch_the_job_created_with_no_pull_request_may_be_reused_and_names_the_inspected_tip():
    assert leftover_with([], tip()) == (None, SHA_C)


def test_a_branch_that_another_pull_request_uses_is_left_as_it_is_whoever_opened_it():
    for other in (pull(login="someone", kind="User"), pull(login="other-app[bot]", kind="Bot"), pull()):
        problem, tip_sha = leftover_with([other], tip())
        assert "pull request uses" in problem and tip_sha == ""


def test_a_pull_request_from_a_fork_with_the_same_branch_name_does_not_block_the_reuse():
    assert leftover_with([pull(repo="someone/caller", login="someone", kind="User")], tip()) == (None, SHA_C)


@pytest.mark.parametrize(
    "commit",
    [
        tip(name="Someone"),
        tip(email="someone@example.invalid"),
        tip(login="someone"),
        tip(login=None),
        {**tip(), "sha": "not-a-sha"},
        {"commit": {"author": None}, "author": None},
        {"message": "Not Found"},
        [],
    ],
)
def test_a_branch_whose_tip_the_job_did_not_create_is_left_as_it_is(commit):
    problem, tip_sha = leftover_with([], commit)
    assert "not created by this job" in problem and tip_sha == ""


def test_the_leftover_command_fails_with_a_plain_message_and_otherwise_prints_only_the_tip(monkeypatch, capsys):
    for key, value in GOOD_ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("UPSYNC_TAG", "5.1.0")
    monkeypatch.setenv("UPSYNC_SHA", SHA_A)
    monkeypatch.setenv("GITHUB_REPOSITORY", "example/caller")
    monkeypatch.setattr(
        us, "Api", lambda token="": FakeApi({PULLS_PATH: [pull(login="someone", kind="User")], COMMIT_PATH: tip()})
    )
    assert us.main(["leftover"]) == 1
    assert "::error title=reserved branch::an open pull request uses this branch name" in capsys.readouterr().out
    monkeypatch.setattr(us, "Api", lambda token="": FakeApi({PULLS_PATH: [], COMMIT_PATH: tip(login="someone")}))
    assert us.main(["leftover"]) == 1
    capsys.readouterr()
    monkeypatch.setattr(
        us, "Api", lambda token="": FakeApi({PULLS_PATH: [], COMMIT_PATH: tip(), ACTIVITY_PATH: [activity()]})
    )
    assert us.main(["leftover"]) == 0
    assert capsys.readouterr().out == SHA_C + "\n"


def publish_run():
    return next(s for s in job_steps("publish") if s.get("name") == "Open the pull request")["run"]


def test_an_existing_branch_is_updated_with_a_lease_on_the_inspected_tip_and_nothing_is_removed():
    run = publish_run()
    assert '--force-with-lease="refs/heads/$BRANCH:$tip"' in run
    assert (
        run.index('upstream_sync.py" open-prs')
        < run.index('upstream_sync.py" leftover')
        < run.index("--force-with-lease")
    )
    for text in (runs_of("plan"), runs_of("build"), runs_of("publish")):
        assert "--delete" not in text
        assert not re.search(r"git\b[^\n]*push[^\n]*\"?\s:refs/", text)
        assert not re.search(r'push[^\n]*origin "?:refs', text)
        assert not re.search(r"push[^\n]*--force(?!-with-lease)", text)
        assert "-X DELETE" not in text and "--method DELETE" not in text


def test_the_plain_push_is_used_only_when_the_branch_does_not_exist():
    run = publish_run()
    branch_free = run.split('if [ -n "$tip" ]; then')[1]
    assert (
        branch_free.index("--force-with-lease")
        < branch_free.index("else")
        < branch_free.index('push origin "refs/heads/$BRANCH:refs/heads/$BRANCH"')
    )


def test_a_lease_on_the_inspected_tip_refuses_a_branch_that_moved_since(clones):
    origin, clone = clones
    work = clone("w1")
    sh("checkout", "-q", "-b", "side", cwd=work)
    (work / "a").write_text("1")
    sh("add", "a", cwd=work)
    sh("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "one", cwd=work)
    sh("push", "-q", "origin", "side:refs/heads/up", cwd=work)
    inspected = sh("rev-parse", "side", cwd=work)
    (work / "a").write_text("2")
    sh("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-am", "two", cwd=work)
    moved = sh("rev-parse", "side", cwd=work)
    other = clone("w2")
    sh("checkout", "-q", "-b", "rival", "origin/main", cwd=other)
    (other / "b").write_text("x")
    sh("add", "b", cwd=other)
    sh("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "rival", cwd=other)
    sh("push", "-q", "--force", "origin", "rival:refs/heads/up", cwd=other)
    refused = subprocess.run(
        ["git", "push", f"--force-with-lease=refs/heads/up:{inspected}", "origin", "side:refs/heads/up"],
        cwd=work,
        capture_output=True,
        text=True,
        check=False,
    )
    assert refused.returncode != 0
    assert sh("rev-parse", "up", cwd=origin) != moved


# --- only a trusted event on the default branch may build or publish ---------------------------------


def gate_step():
    return next(s for s in job_steps("plan") if s.get("id") == "gate")


def run_gate(tmp_path, event, ref, dry_run="false", default="main", gh_default=None):
    fake = tmp_path / "bin"
    fake.mkdir(exist_ok=True)
    answer = gh_default or "main"
    (fake / "gh").write_text(f"#!/bin/sh\necho {answer}\n")
    (fake / "gh").chmod(0o755)
    out = tmp_path / "gh_output"
    out.write_text("")
    env = {
        "PATH": f"{fake}:/usr/bin:/bin",
        "GITHUB_OUTPUT": str(out),
        "GH_TOKEN": "t",
        "GH_REPO": "example/caller",
        "EVENT_NAME": event,
        "REF": ref,
        "DEFAULT_BRANCH": default,
        "DRY_RUN": dry_run,
    }
    done = subprocess.run(
        ["bash", "-c", gate_step()["run"]], env=env, capture_output=True, text=True, timeout=30, check=False
    )
    return done, out.read_text().strip()


@pytest.mark.parametrize("event", ["schedule", "workflow_dispatch"])
def test_the_gate_allows_a_schedule_or_a_manual_start_on_the_default_branch(tmp_path, event):
    done, out = run_gate(tmp_path, event, "refs/heads/main")
    assert done.returncode == 0 and out == "trusted=true"


@pytest.mark.parametrize(
    "event", ["pull_request", "push", "release", "workflow_run", "issue_comment", "pull_request_target"]
)
def test_the_gate_refuses_every_other_event_with_a_clear_error(tmp_path, event):
    done, out = run_gate(tmp_path, event, "refs/heads/main")
    assert done.returncode == 1 and out == "trusted=false"
    assert "::error title=trigger::" in done.stdout and "dry-run" in done.stdout


@pytest.mark.parametrize("ref", ["refs/heads/feature", "refs/pull/7/merge", "refs/tags/v1", "refs/heads/main2", "main"])
def test_the_gate_refuses_a_ref_that_is_not_the_default_branch(tmp_path, ref):
    for event in ("schedule", "workflow_dispatch"):
        done, out = run_gate(tmp_path, event, ref)
        assert done.returncode == 1 and out == "trusted=false", (event, ref)


def test_the_gate_asks_the_api_for_the_default_branch_when_the_payload_has_none_and_fails_closed(tmp_path):
    done, out = run_gate(tmp_path, "schedule", "refs/heads/main", default="", gh_default="main")
    assert done.returncode == 0 and out == "trusted=true"
    done, out = run_gate(tmp_path, "schedule", "refs/heads/main", default="", gh_default="trunk")
    assert done.returncode == 1 and out == "trusted=false"


@pytest.mark.parametrize("event", ["pull_request", "push", "release", "workflow_run"])
def test_a_dry_run_from_any_event_is_allowed_but_is_not_trusted(tmp_path, event):
    done, out = run_gate(tmp_path, event, "refs/pull/7/merge", dry_run="true")
    assert done.returncode == 0 and out == "trusted=false"
    done, out = run_gate(tmp_path, "workflow_dispatch", "refs/heads/feature", dry_run="true")
    assert done.returncode == 0 and out == "trusted=false"


def test_only_a_trusted_run_reaches_the_build_and_publish_jobs_so_an_untrusted_dry_run_plans_only():
    jobs = workflow_doc()["jobs"]
    assert jobs["plan"]["outputs"]["trusted"] == "${{ steps.gate.outputs.trusted }}"
    assert "needs.plan.outputs.trusted == 'true'" in jobs["build"]["if"]
    assert "needs.plan.outputs.trusted == 'true'" in jobs["publish"]["if"]
    names = [s.get("name", s.get("uses", "")) for s in job_steps("plan")]
    assert names.index("Check that this event and ref may run") < next(
        i for i, n in enumerate(names) if str(n).startswith("actions/checkout@")
    )


# --- fixed egress for the jobs that hold a token ------------------------------------------------------


def harden_with(name):
    step = next(s for s in job_steps(name) if str(s.get("uses", "")).startswith("step-security/harden-runner@"))
    return step["with"]


@pytest.mark.parametrize("name", ["plan", "publish"])
def test_a_token_job_has_a_fixed_block_policy_and_a_literal_allow_list_no_input_can_change(name):
    with_ = harden_with(name)
    assert with_["egress-policy"] == "block"
    assert "${{" not in yaml.safe_dump(with_) and "inputs." not in yaml.safe_dump(with_)
    hosts = with_["allowed-endpoints"].split(" ")
    assert hosts == sorted(hosts) and all(re.fullmatch(r"[a-z0-9.-]+:\d+", h) for h in hosts)
    assert set(hosts) == {"api.github.com:443", "github.com:443", "results-receiver.actions.githubusercontent.com:443"}


def test_only_the_build_job_follows_the_callers_egress_inputs():
    with_ = harden_with("build")
    assert "inputs.egress-policy" in with_["egress-policy"]
    assert "inputs.allowed-endpoints" in with_["allowed-endpoints"]
    assert "inputs.extra-allowed-endpoints" in with_["allowed-endpoints"]


# --- a recorded first sight must be believable --------------------------------------------------------

LONG_AGO = datetime(2026, 1, 1, tzinfo=UTC)


def test_a_valid_recorded_first_sight_is_kept():
    entry = seen(SHA_A, 3)
    new, outcome = us.record_seen({"5.1.0": entry}, "5.1.0", SHA_A, NOW, LONG_AGO)
    assert outcome == "same" and new["5.1.0"] == entry
    just_ahead = {"sha": SHA_A, "first_seen": us.stamp(NOW + timedelta(minutes=5))}
    assert us.record_seen({"5.1.0": just_ahead}, "5.1.0", SHA_A, NOW, LONG_AGO)[1] == "same"  # skew allowed


def test_a_first_sight_in_the_future_is_reset_to_now_with_a_warning():
    future = {"sha": SHA_A, "first_seen": us.stamp(NOW + timedelta(minutes=6))}
    new, outcome = us.record_seen({"5.1.0": future}, "5.1.0", SHA_A, NOW, LONG_AGO)
    assert outcome == "reset" and new["5.1.0"] == {"sha": SHA_A, "first_seen": us.stamp(NOW)}
    plan = plan_for({"5.1.0": {"sha": SHA_A, "first_seen": us.stamp(NOW + timedelta(days=30))}})
    assert plan.action == "hold" and plan.outcome == "reset" and plan.seen_changed is True
    assert plan.first_seen == us.stamp(NOW) and len(plan.warnings) == 1 and "not believable" in plan.warnings[0]


def test_a_first_sight_before_the_release_was_published_is_reset_to_now_with_a_warning():
    early = {"sha": SHA_A, "first_seen": "2019-12-31T23:59:59Z"}  # the release was published 2020-01-01
    plan = plan_for({"5.1.0": early})
    assert plan.action == "hold" and plan.outcome == "reset" and plan.first_seen == us.stamp(NOW)
    assert len(plan.warnings) == 1
    on_time = {"sha": SHA_A, "first_seen": PUBLISHED}
    assert plan_for({"5.1.0": on_time}).outcome == "same"  # the twin: exactly at the publish time is fine


def test_a_reset_entry_never_becomes_an_update_however_old_the_hold_would_have_been():
    old_looking = {"sha": SHA_A, "first_seen": "2019-01-01T00:00:00Z"}
    assert plan_for({"5.1.0": old_looking}, hold=1).action == "hold"


def test_the_record_branch_replaces_an_unbelievable_entry_instead_of_keeping_it(clones):
    origin, clone = clones
    work = clone("w1")
    us.publish_seen(env_for(), work, "5.1.0", SHA_A, NOW + timedelta(days=40), published=LONG_AGO)  # a bogus entry
    assert seen_on_origin(origin)["5.1.0"]["first_seen"] == us.stamp(NOW + timedelta(days=40))
    assert us.publish_seen(env_for(), work, "5.1.0", SHA_A, NOW, published=LONG_AGO) == "pushed"
    assert seen_on_origin(origin)["5.1.0"] == {"sha": SHA_A, "first_seen": us.stamp(NOW)}
    assert us.publish_seen(env_for(), work, "5.1.0", SHA_A, NOW, published=LONG_AGO) == "unchanged"


def test_plan_names_the_release_publish_time_for_the_record_step(clones, monkeypatch, tmp_path):
    origin, clone = clones
    work = clone("w1")
    code, out = run_plan(monkeypatch, work, tmp_path, answers())
    assert code == 0 and out["published"] == "2020-01-01T00:00:00Z"


def test_a_release_with_no_usable_publish_time_is_an_error():
    with pytest.raises(us.SyncError):
        us.release_published([release("5.1.0", "yesterday")], "5.1.0")
    with pytest.raises(us.SyncError):
        us.release_published([release("5.2.0")], "5.1.0")


# --- the fixture caller never runs from a pull request -------------------------------------------------

FIXTURE = REPO / ".github" / "workflows" / "fixture-upstream-sync.yml"


def callers_of_upstream_sync(workflows_dir: Path = REPO / ".github" / "workflows"):
    found = []
    for path in collect_workflows(workflows_dir):
        doc = yaml.safe_load(path.read_text())
        for name, job in (doc.get("jobs") or {}).items():
            if str(job.get("uses", "")).split("@")[0].endswith(("upstream-sync.yml", "upstream-sync.yaml")):
                found.append((path, name, doc))
    return found


def only_reviewed_events(doc):
    """True when the workflow starts only on a push to main, a manual start or a schedule."""
    events = doc.get("on") or doc.get(True)
    triggers = set(events) if isinstance(events, dict) else set([events] if isinstance(events, str) else events)
    if not triggers <= {"push", "workflow_dispatch", "schedule"}:
        return False
    return not isinstance(events, dict) or "push" not in events or events["push"].get("branches") == ["main"]


def test_no_workflow_that_a_pull_request_starts_calls_upstream_sync_with_write_scopes():
    callers = callers_of_upstream_sync()
    assert [p.name for p, _, _ in callers] == ["fixture-upstream-sync.yml"]
    assert all(only_reviewed_events(doc) for _, _, doc in callers)


def test_the_fixture_caller_guard_bites_when_a_pull_request_trigger_or_another_branch_is_added():
    doc = yaml.safe_load(FIXTURE.read_text())
    assert only_reviewed_events(doc)
    for extra in ("pull_request", "pull_request_target", "workflow_run", "issue_comment"):
        mutated = yaml.safe_load(FIXTURE.read_text())
        mutated[True][extra] = {}
        assert not only_reviewed_events(mutated), extra
    mutated = yaml.safe_load(FIXTURE.read_text())
    mutated[True]["push"]["branches"] = ["main", "feature/*"]
    assert not only_reviewed_events(mutated)


def test_ci_yml_no_longer_calls_it_so_a_pull_request_never_reaches_it_through_the_gate():
    assert "upstream-sync" not in (REPO / ".github" / "workflows" / "ci.yml").read_text()


# --- an update needs a protected record branch --------------------------------------------------------


def update_plan(protected_answer, rules_answer=_UNSET, require=True, hold_over=True):
    record = {"5.1.0": seen(SHA_A, 30 if hold_over else 1)}
    cfg = config(UPSYNC_REQUIRE_PROTECTED_RECORD="true" if require else "false")
    if isinstance(protected_answer, dict) and PROTECTED_PATH in protected_answer:
        api_map = protected_answer
    else:
        api_map = {PROTECTED_PATH: protected_answer}
        if rules_answer is not _UNSET:
            api_map[RULES_PATH] = rules_answer
    api = FakeApi(api_map)
    first = plan_for(record)
    assert first.action == "update"
    return us.require_protected_record(first, cfg, api, "example/caller"), api


def test_an_unprotected_record_branch_holds_even_though_the_hold_has_elapsed_and_says_how_to_fix_it():
    plan, api = update_plan({"protected": False})
    assert plan.action == "hold"
    assert api.calls == [PROTECTED_PATH]
    assert len(plan.warnings) == 1 and "Protect upstream-seen" in plan.warnings[0]
    assert "no force pushes" in plan.warnings[0] and "run again" in plan.warnings[0]


def test_a_protected_record_branch_with_active_deletion_and_non_fast_forward_rules_lets_the_update_through():
    plan, api = update_plan({"protected": True}, rules_answer=[*GOOD_RULES, {"type": "required_signatures"}])
    assert plan.action == "update" and plan.warnings == () and api.calls == [PROTECTED_PATH, RULES_PATH]


@pytest.mark.parametrize(
    ("rules", "missing_word"),
    [
        ([], "deletion, non_fast_forward"),
        ([{"type": "non_fast_forward"}], "deletion"),
        ([{"type": "deletion"}], "non_fast_forward"),
        ([{"type": "required_signatures"}], "deletion, non_fast_forward"),
    ],
)
def test_a_record_branch_missing_required_active_ruleset_rules_holds_with_a_warning(rules, missing_word):
    plan, api = update_plan({"protected": True}, rules_answer=rules)
    assert plan.action == "hold"
    assert api.calls == [PROTECTED_PATH, RULES_PATH]
    assert len(plan.warnings) == 1 and missing_word in plan.warnings[0]
    assert "active branch ruleset" in plan.warnings[0] and "contents: read" in plan.warnings[0]


def test_active_record_branch_rules_are_read_across_pages():
    page1 = [{"type": f"custom_{i}"} for i in range(100)]
    page2 = list(GOOD_RULES)
    api = FakeApi(
        {
            PROTECTED_PATH: {"protected": True},
            RULES_PATH: page1,
            f"{RULES_PATH}&page=2": page2,
        }
    )
    first = plan_for({"5.1.0": seen(SHA_A, 30)})
    plan = us.require_protected_record(first, config(), api, "example/caller")
    assert plan.action == "update" and api.calls == [PROTECTED_PATH, RULES_PATH, f"{RULES_PATH}&page=2"]


def test_more_branch_rule_pages_than_the_cap_fail_closed():
    class EndlessRules:
        def get(self, path):
            if path == PROTECTED_PATH:
                return {"protected": True}
            return [{"type": "deletion"}] * 100

    first = plan_for({"5.1.0": seen(SHA_A, 30)})
    with pytest.raises(us.SyncError, match="active rules"):
        us.require_protected_record(first, config(), EndlessRules(), "example/caller")


def test_a_record_branch_that_does_not_exist_yet_is_a_hold():
    class Missing:
        calls = []

        def get(self, path):
            raise us.NotFound("the GitHub API answered 404")

    first = plan_for({"5.1.0": seen(SHA_A, 30)})
    plan = us.require_protected_record(first, config(), Missing(), "example/caller")
    assert plan.action == "hold" and "does not exist yet" in plan.warnings[0]


@pytest.mark.parametrize("answer", [{}, {"protected": "true"}, {"protected": None}, {"protected": 1}, [], "yes", None])
def test_a_malformed_answer_about_the_record_branch_is_an_error(answer):
    with pytest.raises(us.SyncError):
        update_plan(answer)


@pytest.mark.parametrize(
    "rules_answer",
    [
        {},
        "yes",
        None,
        ["deletion"],
        [{"type": ""}],
        [{"type": 1}],
        [{"type": None}],
        [{"rule": "deletion"}],
        [*GOOD_RULES, "junk"],
        [*GOOD_RULES, {"type": ""}],
    ],
)
def test_a_malformed_answer_about_record_branch_rules_fails_closed(rules_answer):
    with pytest.raises(us.SyncError):
        update_plan({"protected": True}, rules_answer=rules_answer)


def test_a_not_found_on_the_rules_endpoint_after_branch_exists_fails_closed():
    class RulesMissing:
        def get(self, path):
            if path == PROTECTED_PATH:
                return {"protected": True}
            raise us.NotFound("the GitHub API answered 404")

    first = plan_for({"5.1.0": seen(SHA_A, 30)})
    with pytest.raises(us.SyncError):
        us.require_protected_record(first, config(), RulesMissing(), "example/caller")


def test_opting_out_lets_the_update_through_without_asking_the_api():
    plan, api = update_plan({"protected": False}, require=False)
    assert plan.action == "update" and api.calls == []


def test_only_an_update_asks_whether_the_branch_is_protected():
    held = plan_for({})
    api = FakeApi({})
    assert us.require_protected_record(held, config(), api, "example/caller") is held and api.calls == []


def test_a_plausible_backdated_entry_on_a_protected_branch_is_the_accepted_residual():
    """The date check cannot tell a plausible rewritten date from a real one. The control is the protection
    requirement: a branch that nobody can rewrite. With the branch protected, the entry stands."""
    plausible = {"5.1.0": {"sha": SHA_A, "first_seen": PUBLISHED}}  # as early as the release allows
    plan = plan_for(plausible)
    assert plan.action == "update" and plan.outcome == "same"
    assert (
        us.require_protected_record(
            plan,
            config(),
            FakeApi({PROTECTED_PATH: {"protected": True}, RULES_PATH: list(GOOD_RULES)}),
            "example/caller",
        ).action
        == "update"
    )
    assert (
        us.require_protected_record(
            plan, config(), FakeApi({PROTECTED_PATH: {"protected": False}}), "example/caller"
        ).action
        == "hold"
    )


def test_plan_command_holds_an_unprotected_update_and_passes_a_protected_one(clones, monkeypatch, tmp_path, capsys):
    origin, clone = clones
    work = clone("w1")
    us.publish_seen(env_for(), work, "5.1.0", SHA_A, datetime.now(UTC) - timedelta(days=9))
    api = answers()
    api[PROTECTED_PATH] = {"protected": False}
    code, out = run_plan(monkeypatch, work, tmp_path, api)
    assert code == 0 and out["action"] == "hold"
    assert "Protect upstream-seen" in capsys.readouterr().out
    api[PROTECTED_PATH] = {"protected": True}
    api[RULES_PATH] = []
    code, out = run_plan(monkeypatch, work, tmp_path, api)
    assert code == 0 and out["action"] == "hold"
    assert "deletion, non_fast_forward" in capsys.readouterr().out
    api[RULES_PATH] = list(GOOD_RULES)
    code, out = run_plan(monkeypatch, work, tmp_path, api)
    assert code == 0 and out["action"] == "update"


# --- review round: prefixes git refuses, more than one page of releases, a moved pinned tag, a stale pull request,
# --- dry-run candidates and a record branch whose file cannot be read ------------------------------------------


@pytest.mark.parametrize(
    "prefix", [".preview/", "a..b/", "x/.hidden/", "a.lock/", "a./", "upstream-seen/", "upstream-seen/x/"]
)
def test_a_branch_prefix_git_refuses_or_the_record_branch_namespace_is_refused(prefix):
    cfg, problems = us.parse_config({**GOOD_ENV, "UPSYNC_BRANCH_PREFIX": prefix})
    assert cfg is None and any("branch-prefix" in p for p in problems), prefix


@pytest.mark.parametrize("prefix", ["upstream/", "release/v1.x/", "upstream-seen-x/", "a.b/c-d/", "bot/upstream/"])
def test_a_plain_branch_prefix_is_still_accepted(prefix):
    assert config(UPSYNC_BRANCH_PREFIX=prefix).branch_prefix == prefix


def many(prefix, count, published="2026-11-01T00:00:00Z"):
    return [release(f"{prefix}.{n}.0", published) for n in range(count)]


def test_every_page_of_releases_is_read_so_an_old_series_is_found():
    cfg = config(UPSYNC_TAG_FILTER=r"^4\.")
    base = "repos/example/upstream/releases?per_page=100"
    api = FakeApi(
        {
            base: many("5", 100),
            base + "&page=2": [*many("6", 99), release("4.9.9", "2025-01-01T00:00:00Z")],
            base + "&page=3": [release("4.9.8", "2024-01-01T00:00:00Z")],
            "repos/example/upstream/git/ref/tags/4.9.9": lightweight(SHA_A),
        }
    )
    plan = us.decide(cfg, api, {}, {"repo": "example/upstream", "tag": "4.9.0"}, NOW)
    assert plan.tag == "4.9.9" and plan.action == "hold"
    assert api.calls[:3] == [base, base + "&page=2", base + "&page=3"]


def test_a_short_first_page_is_the_only_page_read():
    api = FakeApi({"repos/example/upstream/releases?per_page=100": many("5", 99)})
    assert len(us.fetch_releases(api, "example/upstream")) == 99 and len(api.calls) == 1


def test_more_pages_than_the_cap_fail_instead_of_choosing_from_part_of_the_list():
    class Endless:
        def get(self, path):
            return many("5", 100)

    with pytest.raises(us.SyncError, match="more than"):
        us.fetch_releases(Endless(), "example/upstream")


def moved_pin_plan(record, pinned_sha, now_sha, hold=7):
    cfg = config(UPSYNC_HOLD_DAYS=str(hold))
    api = FakeApi(
        {
            "repos/example/upstream/releases?per_page=100": [release("5.0.0", PUBLISHED)],
            "repos/example/upstream/git/ref/tags/5.0.0": lightweight(now_sha),
        }
    )
    pin = {"repo": "example/upstream", "tag": "5.0.0", **({"sha": pinned_sha} if pinned_sha else {})}
    return us.decide(cfg, api, record, pin, NOW)


def test_the_pinned_tag_pointing_at_the_pinned_commit_is_none():
    assert moved_pin_plan({}, SHA_A, SHA_A).action == "none"
    assert moved_pin_plan({}, None, SHA_A).action == "none"  # a pin without a commit id cannot be compared


def test_a_moved_pinned_tag_is_recorded_and_held_like_any_new_revision():
    plan = moved_pin_plan({}, SHA_A, SHA_B)
    assert plan.action == "hold" and plan.seen_changed is True and plan.sha == SHA_B and plan.outcome == "new"
    assert moved_pin_plan({"5.0.0": seen(SHA_B, 3)}, SHA_A, SHA_B).action == "hold"
    assert moved_pin_plan({"5.0.0": seen(SHA_B, 9)}, SHA_A, SHA_B).action == "update"
    assert moved_pin_plan({"5.0.0": seen(SHA_C, 30)}, SHA_A, SHA_B).outcome == "moved"


def bot_pr(body, number=42, head_sha=SHA_C):
    return {
        "number": number,
        "user": {"login": us.BOT_LOGIN, "type": "Bot"},
        "head": {"ref": "upstream/5.1.0", "sha": head_sha, "repo": {"full_name": "example/caller"}},
        "body": body,
    }


def due(clones, monkeypatch, tmp_path, pulls, sha=SHA_A, extra_api=None, work_name="w1", **kw):
    origin, clone = clones
    work = clone(work_name)
    us.publish_seen(env_for(), work, "5.1.0", sha, datetime.now(UTC) - timedelta(days=9))
    return run_plan(monkeypatch, work, tmp_path, {**answers(sha=sha), PULLS_PATH: pulls, **(extra_api or {})}, **kw)


def test_an_open_pull_request_for_the_planned_commit_suppresses_the_build(clones, monkeypatch, tmp_path):
    code, out = due(clones, monkeypatch, tmp_path, [bot_pr(f"Bumps x (commit {SHA_A}).")])
    assert code == 0 and out["action"] == "update" and out["open"] == "1" and out["build"] == "false"


def test_an_open_pull_request_for_an_older_commit_of_a_moved_tag_fails_the_plan(clones, monkeypatch, tmp_path, capsys):
    code, _ = due(clones, monkeypatch, tmp_path, [bot_pr(f"Bumps x (commit {SHA_B}).")])
    out = capsys.readouterr().out
    assert code == 1 and "::error title=upstream sync::" in out and "close it" in out and SHA_A in out


def dry_run_plan(clones, monkeypatch, tmp_path, dry, pulls, held):
    origin, clone = clones
    work = clone("w1")
    if not held:
        us.publish_seen(env_for(), work, "5.1.0", SHA_A, datetime.now(UTC) - timedelta(days=9))
    code, out = run_plan(monkeypatch, work, tmp_path, {**answers(), PULLS_PATH: pulls}, env={"UPSYNC_DRY_RUN": dry})
    return code, out


@pytest.mark.parametrize("held", [True, False])
def test_a_dry_run_builds_its_candidate_whether_it_is_held_or_has_an_open_pull_request(
    clones, monkeypatch, tmp_path, held
):
    code, out = dry_run_plan(clones, monkeypatch, tmp_path, "true", [bot_pr(f"(commit {SHA_A})")], held)
    assert code == 0 and out["build"] == "true", (held, out)


def test_a_real_run_builds_only_an_update_without_an_open_pull_request(clones, monkeypatch, tmp_path):
    code, out = dry_run_plan(clones, monkeypatch, tmp_path, "false", [], held=True)
    assert out["action"] == "hold" and out["build"] == "false"


def test_the_build_job_runs_on_the_plans_build_output_and_only_when_trusted():
    cond = workflow_doc()["jobs"]["build"]["if"]
    assert "needs.plan.outputs.build == 'true'" in cond and "needs.plan.outputs.trusted == 'true'" in cond
    assert workflow_doc()["jobs"]["plan"]["outputs"]["build"] == "${{ steps.plan.outputs.build }}"


def test_a_record_branch_whose_file_is_missing_is_an_error_not_an_empty_record(clones):
    origin, clone = clones
    work = clone("w1")
    assert us.fetch_seen(env_for(), work) == (None, {})  # only an absent branch starts a record
    sh("checkout", "-q", "--orphan", "other", cwd=work)
    sh("rm", "-rf", "-q", ".", cwd=work)
    (work / "NOTES").write_text("not the record\n")
    sh("add", "NOTES", cwd=work)
    sh("-c", "user.name=t", "-c", "user.email=t@example.invalid", "commit", "-q", "-m", "x", cwd=work)
    sh("push", "-q", "origin", f"other:{us.SEEN_BRANCH}", cwd=work)
    with pytest.raises(us.SyncError, match="seen.json"):
        us.fetch_seen(env_for(), work)
    with pytest.raises(us.SyncError):
        us.publish_seen(env_for(), work, "5.1.0", SHA_A, NOW)


# --- issue #486: final pre-push open-PR recheck and opt-in stale-PR refresh ---------------------------


def test_same_repo_open_prs_fails_closed_at_the_page_cap():
    full_page = [pull(repo="someone/fork")] * us.MAX_OPEN_PRS
    with pytest.raises(us.SyncError, match="too many open pull requests"):
        us.same_repo_open_prs(FakeApi({PULLS_PATH: full_page}), "example/caller", BRANCH)


def test_leftover_recheck_enforces_the_expected_tip_and_rejects_a_newly_opened_pr(monkeypatch, capsys):
    for key, value in GOOD_ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("UPSYNC_TAG", "5.1.0")
    monkeypatch.setenv("UPSYNC_SHA", SHA_A)
    monkeypatch.setenv("GITHUB_REPOSITORY", "example/caller")

    # Positive twin: expected tip matches, no open PR uses the branch, and bot pushed the tip.
    monkeypatch.setenv("UPSYNC_EXPECT_TIP", SHA_C)
    monkeypatch.setattr(
        us, "Api", lambda token="": FakeApi({PULLS_PATH: [], COMMIT_PATH: tip(), ACTIVITY_PATH: [activity()]})
    )
    assert us.main(["leftover"]) == 0
    assert capsys.readouterr().out == SHA_C + "\n"

    # Negative: branch tip moved since first inspection.
    monkeypatch.setenv("UPSYNC_EXPECT_TIP", SHA_B)
    assert us.main(["leftover"]) == 1
    assert "moved since it was inspected" in capsys.readouterr().out

    # Negative: an open PR appeared on the branch without moving the tip commit.
    monkeypatch.setenv("UPSYNC_EXPECT_TIP", SHA_C)
    monkeypatch.setattr(
        us,
        "Api",
        lambda token="": FakeApi(
            {PULLS_PATH: [pull(login="someone", kind="User")], COMMIT_PATH: tip(), ACTIVITY_PATH: [activity()]}
        ),
    )
    assert us.main(["leftover"]) == 1
    assert "an open pull request uses this branch name" in capsys.readouterr().out

    # Negative: human pushed with spoofed github-actions[bot] commit author on leftover branch.
    monkeypatch.setattr(
        us,
        "Api",
        lambda token="": FakeApi(
            {PULLS_PATH: [], COMMIT_PATH: tip(), ACTIVITY_PATH: [activity(login="evil-writer", kind="User")]}
        ),
    )
    assert us.main(["leftover"]) == 1
    assert "not pushed by this job" in capsys.readouterr().out

    # Negative: malformed UPSYNC_EXPECT_TIP fails closed before any API call.
    monkeypatch.setenv("UPSYNC_EXPECT_TIP", "not-a-sha")
    monkeypatch.setattr(us, "Api", lambda token="": FakeApi({}))
    assert us.main(["leftover"]) == 1
    assert "UPSYNC_EXPECT_TIP" in capsys.readouterr().out


def test_no_open_prs_subcommand_blocks_same_repo_prs_and_ignores_forks(monkeypatch, capsys):
    for key, value in GOOD_ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("UPSYNC_TAG", "5.1.0")
    monkeypatch.setenv("UPSYNC_SHA", SHA_A)
    monkeypatch.setenv("GITHUB_REPOSITORY", "example/caller")

    monkeypatch.setattr(us, "Api", lambda token="": FakeApi({PULLS_PATH: [pull(repo="someone/fork")]}))
    assert us.main(["no-open-prs"]) == 0
    capsys.readouterr()

    for blocker in (pull(login="someone", kind="User"), pull()):
        monkeypatch.setattr(us, "Api", lambda token="", b=blocker: FakeApi({PULLS_PATH: [b]}))
        assert us.main(["no-open-prs"]) == 1
        assert "an open pull request uses this branch name" in capsys.readouterr().out


def test_publish_rechecks_open_prs_and_tip_after_commit_and_immediately_before_every_push():
    run = publish_run()
    commit_at = run.index('commit --quiet --message "$TITLE"')
    final_refresh = run.index('UPSYNC_REFRESH_PR="$refresh_pr" UPSYNC_EXPECT_TIP="$tip"')
    final_leftover = run.index('UPSYNC_EXPECT_TIP="$tip" python3 -I "$RUNNER_TEMP/upstream_sync.py" leftover')
    lease_push = run.index('safe_git push --force-with-lease="refs/heads/$BRANCH:$tip"')
    final_no_open = run.index('python3 -I "$RUNNER_TEMP/upstream_sync.py" no-open-prs')
    plain_push = run.index('safe_git push origin "refs/heads/$BRANCH:refs/heads/$BRANCH"')
    assert commit_at < final_refresh < final_leftover < lease_push < final_no_open < plain_push


def test_stale_pr_refresh_is_off_by_default_in_workflow_and_script():
    inputs = (workflow_doc().get("on") or workflow_doc().get(True))["workflow_call"]["inputs"]
    assert inputs["refresh-stale-pr"]["type"] == "boolean"
    assert inputs["refresh-stale-pr"]["default"] is False
    assert config().refresh_stale_pr is False


def test_plan_opt_in_refresh_stale_pr_selects_the_single_stale_bot_pr_and_builds(clones, monkeypatch, tmp_path):
    stale = bot_pr(f"Bumps x (commit {SHA_B}).", number=77, head_sha=SHA_C)
    code, out = due(
        clones,
        monkeypatch,
        tmp_path,
        [stale, pull(repo="someone/fork", login="someone", kind="User")],
        extra_api={COMMIT_PATH: tip(), ACTIVITY_PATH: [activity(activity_type="push")]},
        env={"UPSYNC_REFRESH_STALE_PR": "true"},
    )
    assert code == 0 and out["action"] == "update" and out["open"] == "1"
    assert out["refresh_pr"] == "77" and out["build"] == "true"


def test_plan_opt_in_refresh_stale_pr_does_not_rebuild_when_pr_is_already_current(clones, monkeypatch, tmp_path):
    current = bot_pr(f"Bumps x (commit {SHA_A}).", number=77, head_sha=SHA_C)
    code, out = due(
        clones,
        monkeypatch,
        tmp_path,
        [current],
        env={"UPSYNC_REFRESH_STALE_PR": "true"},
    )
    assert code == 0 and out["action"] == "update" and out["open"] == "1"
    assert out["refresh_pr"] == "" and out["build"] == "false"


def test_plan_opt_in_refresh_stale_pr_refuses_human_commits_or_extra_same_repo_prs(
    clones, monkeypatch, tmp_path, capsys
):
    stale = bot_pr(f"Bumps x (commit {SHA_B}).", number=77, head_sha=SHA_C)
    code, _ = due(
        clones,
        monkeypatch,
        tmp_path,
        [stale],
        extra_api={COMMIT_PATH: tip(login="human"), ACTIVITY_PATH: [activity()]},
        env={"UPSYNC_REFRESH_STALE_PR": "true"},
    )
    assert code == 1 and "not created by this job" in capsys.readouterr().out

    code, _ = due(
        clones,
        monkeypatch,
        tmp_path,
        [stale, pull(login="human", kind="User")],
        extra_api={COMMIT_PATH: tip(), ACTIVITY_PATH: [activity()]},
        work_name="w2",
        env={"UPSYNC_REFRESH_STALE_PR": "true"},
    )
    assert code == 1 and "more than one open pull request" in capsys.readouterr().out

    # Spoofed commit author metadata pushed by a human writer fails closed via authenticated /activity.
    code, _ = due(
        clones,
        monkeypatch,
        tmp_path,
        [stale],
        extra_api={COMMIT_PATH: tip(), ACTIVITY_PATH: [activity(login="human", kind="User", activity_type="push")]},
        work_name="w3",
        env={"UPSYNC_REFRESH_STALE_PR": "true"},
    )
    assert code == 1 and "not pushed by this job" in capsys.readouterr().out


def test_inspect_stale_pr_covers_positive_and_all_fail_closed_cases():
    stale = bot_pr(f"Bumps x (commit {SHA_B}).", number=19, head_sha=SHA_C)
    for kind in ("branch_creation", "push", "force_push"):
        ok_api = FakeApi(
            {
                PULLS_PATH: [stale],
                COMMIT_PATH: tip(),
                ACTIVITY_PATH: [
                    activity(ref="refs/heads/other", login="human", kind="User"),
                    activity(activity_type=kind),
                ],
            }
        )
        assert us.inspect_stale_pr(ok_api, "example/caller", BRANCH, SHA_A, expected_pr=19, expected_tip=SHA_C) == (
            "refresh",
            19,
            SHA_C,
        )

    # Already current returns ("current", None, "") on initial check, but fails closed when expected_tip is set.
    current_api = FakeApi({PULLS_PATH: [bot_pr(f"(commit {SHA_A})", number=19, head_sha=SHA_C)]})
    assert us.inspect_stale_pr(current_api, "example/caller", BRANCH, SHA_A) == ("current", None, "")
    with pytest.raises(us.SyncError, match="already updated"):
        us.inspect_stale_pr(current_api, "example/caller", BRANCH, SHA_A, expected_pr=19, expected_tip=SHA_C)

    # Fail-closed cases: no PR, multiple PRs, bad number, mismatched PR number, bad head SHA, tip mismatch,
    # non-bot tip, moved tip, spoofed bot author pushed by human, missing/stale/malformed/overflow activity.
    cases = [
        ([], tip(), [activity()], None, None, "no open pull request"),
        ([stale, bot_pr(f"(commit {SHA_B})", number=20)], tip(), [activity()], None, None, "more than one"),
        ([stale, pull(login="human", kind="User")], tip(), [activity()], None, None, "more than one"),
        ([{**stale, "number": True}], tip(), [activity()], None, None, "no usable number"),
        ([{**stale, "number": 0}], tip(), [activity()], None, None, "no usable number"),
        ([{**stale, "number": "19"}], tip(), [activity()], None, None, "no usable number"),
        ([stale], tip(), [activity()], 20, None, "number changed"),
        ([bot_pr(f"(commit {SHA_B})", number=19, head_sha="bad")], tip(), [activity()], None, None, "no usable head"),
        ([stale], tip(login="human"), [activity()], None, None, "not created by this job"),
        ([bot_pr(f"(commit {SHA_B})", number=19, head_sha=SHA_B)], tip(), [activity()], None, None, "does not match"),
        ([stale], tip(), [activity()], 19, SHA_B, "moved since it was inspected"),
        ([stale], tip(), [activity(login="evil-writer", kind="User")], 19, SHA_C, "not pushed by this job"),
        ([stale], tip(), [activity(login="github-actions[bot]", kind="User")], 19, SHA_C, "not pushed by this job"),
        ([stale], tip(), [activity(login=None)], 19, SHA_C, "not pushed by this job"),
        ([stale], tip(), [activity(after=SHA_B)], 19, SHA_C, "not pushed by this job"),
        ([stale], tip(), [activity(activity_type="pr_merge")], 19, SHA_C, "not pushed by this job"),
        ([stale], tip(), [activity(activity_type="branch_deletion")], 19, SHA_C, "not pushed by this job"),
        (
            [stale],
            tip(),
            [activity(login="human", kind="User", activity_type="force_push"), activity()],
            19,
            SHA_C,
            "not pushed by this job",
        ),
        ([stale], tip(), [], 19, SHA_C, "no authenticated push activity"),
        ([stale], tip(), [activity(ref="refs/heads/other")], 19, SHA_C, "no authenticated push activity"),
        ([stale], tip(), [activity()] * us.MAX_ACTIVITY_ITEMS, 19, SHA_C, "too many activity records"),
        ([stale], tip(), {"message": "bad"}, 19, SHA_C, "not a list"),
        ([stale], tip(), [activity(), "junk"], 19, SHA_C, "unusable entry"),
        ([stale], tip(), [{"ref": 1, "after": SHA_C, "activity_type": "push"}], 19, SHA_C, "unusable entry"),
    ]
    for pulls, commit_ans, act_ans, exp_pr, exp_tip, match in cases:
        with pytest.raises(us.SyncError, match=match):
            us.inspect_stale_pr(
                FakeApi({PULLS_PATH: pulls, COMMIT_PATH: commit_ans, ACTIVITY_PATH: act_ans}),
                "example/caller",
                BRANCH,
                SHA_A,
                expected_pr=exp_pr,
                expected_tip=exp_tip,
            )


def test_bot_push_activity_rejects_spoofed_author_and_malformed_activity_on_leftover_branches():
    # Positive twin: authenticated github-actions[bot] push passes leftover inspection.
    assert leftover_with([], tip(), [activity(activity_type="force_push")]) == (None, SHA_C)

    # Human writer pushes a commit with spoofed github-actions[bot] author metadata.
    problem, sha = leftover_with([], tip(), [activity(login="evil-writer", kind="User", activity_type="push")])
    assert "not pushed by this job" in problem and sha == ""

    # Newer human force-push back to an earlier bot SHA still fails closed.
    problem, sha = leftover_with(
        [],
        tip(),
        [activity(login="evil-writer", kind="User", activity_type="force_push"), activity()],
    )
    assert "not pushed by this job" in problem and sha == ""

    # Missing activity history fails closed.
    problem, sha = leftover_with([], tip(), [])
    assert "no authenticated push activity" in problem and sha == ""

    # Malformed or overflowing activity raises SyncError (fails closed).
    for bad in (None, {}, ["junk"], [activity()] * us.MAX_ACTIVITY_ITEMS):
        with pytest.raises(us.SyncError):
            leftover_with([], tip(), bad)


def test_refresh_check_subcommand_requires_opt_in_and_validates_env(monkeypatch, capsys):
    for key, value in GOOD_ENV.items():
        monkeypatch.setenv(key, value)
    monkeypatch.setenv("UPSYNC_TAG", "5.1.0")
    monkeypatch.setenv("UPSYNC_SHA", SHA_A)
    monkeypatch.setenv("GITHUB_REPOSITORY", "example/caller")

    # Refused when refresh-stale-pr is false (default), without touching the API.
    monkeypatch.setattr(us, "Api", lambda token="": FakeApi({}))
    assert us.main(["refresh-check"]) == 1
    assert "refresh-stale-pr is false" in capsys.readouterr().out

    # Enabled: prints "<number> <tip>" on stale PR and "current" when already current.
    monkeypatch.setenv("UPSYNC_REFRESH_STALE_PR", "true")
    monkeypatch.setenv("UPSYNC_REFRESH_PR", "19")
    monkeypatch.setattr(
        us,
        "Api",
        lambda token="": FakeApi(
            {PULLS_PATH: [bot_pr(f"(commit {SHA_B})", number=19)], COMMIT_PATH: tip(), ACTIVITY_PATH: [activity()]}
        ),
    )
    assert us.main(["refresh-check"]) == 0
    assert capsys.readouterr().out == f"19 {SHA_C}\n"

    monkeypatch.setattr(us, "Api", lambda token="": FakeApi({PULLS_PATH: [bot_pr(f"(commit {SHA_A})", number=19)]}))
    assert us.main(["refresh-check"]) == 0
    assert capsys.readouterr().out == "current\n"

    # Malformed UPSYNC_REFRESH_PR fails closed.
    monkeypatch.setenv("UPSYNC_REFRESH_PR", "0")
    monkeypatch.setattr(us, "Api", lambda token="": FakeApi({}))
    assert us.main(["refresh-check"]) == 1
    assert "UPSYNC_REFRESH_PR" in capsys.readouterr().out


def test_publish_only_refreshes_when_opted_in_and_planned_and_updates_pr_via_patch():
    run = publish_run()
    assert 'if [ "$UPSYNC_REFRESH_STALE_PR" != "true" ] || [ -z "$PLANNED_REFRESH_PR" ]; then' in run
    assert 'gh api --method PATCH --silent "repos/$GH_REPO/pulls/$refresh_pr"' in run
    assert workflow_doc()["jobs"]["plan"]["outputs"]["refresh_pr"] == "${{ steps.plan.outputs.refresh_pr }}"


def run_publish_step(tmp_path, work, runner_temp, fake_bin, extra_env=None):
    """Run the workflow's real `Open the pull request` bash step against a real bare origin and stubbed gh/python."""
    env = {
        **GOOD_ENV,
        "PATH": f"{fake_bin}:{us.SAFE_PATH_ENV}",
        "RUNNER_TEMP": str(runner_temp),
        "GH_TOKEN": "tok-test",
        "GH_REPO": "example/caller",
        "GITHUB_REPOSITORY": "example/caller",
        "SERVER_URL": "https://github.com",
        "BRANCH": BRANCH,
        "TITLE": "Update example/upstream to 5.1.0",
        "CURRENT": "5.0.0",
        "FIRST_SEEN": "2026-12-01T00:00:00Z",
        "PLANNED_REFRESH_PR": "",
        "HOLD_DAYS": "7",
        "PIN_FILE": "upstream.json",
        "COMMIT_PATHS": "",
        "UPSTREAM_REPO": "example/upstream",
        "UPSYNC_TAG": "5.1.0",
        "UPSYNC_SHA": SHA_A,
        **(extra_env or {}),
    }
    # The publish step resets PATH to SAFE_PATH_ENV; point `gh` through a wrapper via PATH override after stripping
    # only the fixed-PATH export line in this isolated harness so stubbed `gh` is invoked without touching the logic.
    script = publish_run().replace(f"export PATH={us.SAFE_PATH_ENV}", f'export PATH="{fake_bin}:{us.SAFE_PATH_ENV}"')
    return subprocess.run(["bash", "-c", script], cwd=work, env=env, capture_output=True, text=True, timeout=30)


def make_publish_harness(tmp_path, clones, branch_exists=True):
    origin, clone = clones
    seed_work = clone("seed_branch")
    old_tip = ""
    if branch_exists:
        sh("checkout", "-q", "-b", BRANCH, cwd=seed_work)
        (seed_work / "upstream.json").write_text(json.dumps({"repo": "example/upstream", "tag": "5.0.0"}))
        sh("add", "upstream.json", cwd=seed_work)
        sh(
            "-c",
            f"user.name={us.BOT_LOGIN}",
            "-c",
            f"user.email={us.BOT_EMAIL}",
            "commit",
            "-q",
            "-m",
            "old",
            cwd=seed_work,
        )
        sh("push", "-q", "origin", f"{BRANCH}:refs/heads/{BRANCH}", cwd=seed_work)
        old_tip = sh("rev-parse", BRANCH, cwd=origin)
    work = clone("pub_work")
    (work / "upstream.json").write_text(json.dumps({"repo": "example/upstream", "tag": "5.1.0", "sha": SHA_A}) + "\n")
    fake_bin = tmp_path / "fake_bin"
    fake_bin.mkdir(exist_ok=True)
    gh_log = tmp_path / "gh.log"
    gh_script = fake_bin / "gh"
    gh_script.write_text(
        f'#!/usr/bin/env bash\nif [ "$1" = "repo" ]; then echo main; exit 0; fi\nprintf "%s\\n" "$*" >> "{gh_log}"\n'
    )
    gh_script.chmod(0o755)
    runner_temp = tmp_path / "runner_temp"
    runner_temp.mkdir(exist_ok=True)
    return origin, work, old_tip, runner_temp, fake_bin, gh_log


def test_publish_step_aborts_leased_push_when_final_leftover_recheck_detects_new_pr(clones, tmp_path):
    origin, work, old_tip, runner_temp, fake_bin, gh_log = make_publish_harness(tmp_path, clones, branch_exists=True)
    stub = runner_temp / "upstream_sync.py"
    stub.write_text(
        "import os, sys\n"
        "cmd = sys.argv[1]\n"
        "if cmd == 'recheck': sys.exit(0)\n"
        "if cmd == 'open-prs': print('0'); sys.exit(0)\n"
        "if cmd == 'leftover':\n"
        "    if os.environ.get('UPSYNC_EXPECT_TIP'):\n"
        "        print('::error title=reserved branch::an open pull request uses this branch name')\n"
        "        sys.exit(1)\n"
        f"    print('{old_tip}')\n"
        "    sys.exit(0)\n"
        "sys.exit(2)\n"
    )
    done = run_publish_step(tmp_path, work, runner_temp, fake_bin)
    assert done.returncode == 1
    assert "an open pull request uses this branch name" in done.stdout
    assert sh("rev-parse", BRANCH, cwd=origin) == old_tip, "leased push must not run after failed final recheck"
    assert not gh_log.exists()


def test_publish_step_refreshes_stale_pr_and_patches_pr_body_when_opted_in(clones, tmp_path):
    origin, work, old_tip, runner_temp, fake_bin, gh_log = make_publish_harness(tmp_path, clones, branch_exists=True)
    calls_log = tmp_path / "py_calls.log"
    stub = runner_temp / "upstream_sync.py"
    stub.write_text(
        "import os, sys\n"
        "cmd = sys.argv[1]\n"
        "pr = os.environ.get('UPSYNC_REFRESH_PR', '')\n"
        "tip = os.environ.get('UPSYNC_EXPECT_TIP', '')\n"
        f"open({str(calls_log)!r}, 'a').write(f'{{cmd}}|{{pr}}|{{tip}}\\n')\n"
        "if cmd == 'recheck': sys.exit(0)\n"
        "if cmd == 'open-prs': print('1'); sys.exit(0)\n"
        "if cmd == 'refresh-check':\n"
        "    assert pr == '77'\n"
        f"    print('77 {old_tip}')\n"
        "    sys.exit(0)\n"
        "sys.exit(2)\n"
    )
    done = run_publish_step(
        tmp_path,
        work,
        runner_temp,
        fake_bin,
        extra_env={"UPSYNC_REFRESH_STALE_PR": "true", "PLANNED_REFRESH_PR": "77"},
    )
    assert done.returncode == 0, done.stdout + done.stderr
    assert sh("rev-parse", BRANCH, cwd=origin) != old_tip, "branch must be updated via leased push"
    calls = calls_log.read_text().splitlines()
    assert f"refresh-check|77|{old_tip}" in calls, "final pre-push refresh-check with expected tip must run"
    gh_calls = gh_log.read_text()
    assert "api --method PATCH --silent repos/example/caller/pulls/77" in gh_calls
    assert "pr create" not in gh_calls


def test_publish_step_aborts_stale_pr_refresh_if_final_recheck_fails(clones, tmp_path):
    origin, work, old_tip, runner_temp, fake_bin, gh_log = make_publish_harness(tmp_path, clones, branch_exists=True)
    stub = runner_temp / "upstream_sync.py"
    stub.write_text(
        "import os, sys\n"
        "cmd = sys.argv[1]\n"
        "if cmd == 'recheck': sys.exit(0)\n"
        "if cmd == 'open-prs': print('1'); sys.exit(0)\n"
        "if cmd == 'refresh-check':\n"
        "    if os.environ.get('UPSYNC_EXPECT_TIP'):\n"
        "        print('::error title=upstream sync::the branch tip moved since it was inspected; not pushing')\n"
        "        sys.exit(1)\n"
        f"    print('77 {old_tip}')\n"
        "    sys.exit(0)\n"
        "sys.exit(2)\n"
    )
    done = run_publish_step(
        tmp_path,
        work,
        runner_temp,
        fake_bin,
        extra_env={"UPSYNC_REFRESH_STALE_PR": "true", "PLANNED_REFRESH_PR": "77"},
    )
    assert done.returncode == 1
    assert "moved since it was inspected" in done.stdout
    assert sh("rev-parse", BRANCH, cwd=origin) == old_tip
    assert not gh_log.exists()


def test_publish_step_leaves_unplanned_open_pr_alone_even_when_refresh_opted_in(clones, tmp_path):
    origin, work, old_tip, runner_temp, fake_bin, gh_log = make_publish_harness(tmp_path, clones, branch_exists=True)
    stub = runner_temp / "upstream_sync.py"
    stub.write_text(
        "import sys\n"
        "cmd = sys.argv[1]\n"
        "if cmd == 'recheck': sys.exit(0)\n"
        "if cmd == 'open-prs': print('1'); sys.exit(0)\n"
        "sys.exit(2)\n"
    )
    done = run_publish_step(
        tmp_path,
        work,
        runner_temp,
        fake_bin,
        extra_env={"UPSYNC_REFRESH_STALE_PR": "true", "PLANNED_REFRESH_PR": ""},
    )
    assert done.returncode == 0
    assert "leaving it alone" in done.stdout
    assert sh("rev-parse", BRANCH, cwd=origin) == old_tip
    assert not gh_log.exists()


@pytest.mark.parametrize(
    ("stub_body", "expected"),
    [
        ("print('::error title=upstream sync::the GitHub API lookup failed (HTTP 500)')\nsys.exit(1)\n", "HTTP 500"),
        ("print('not-a-number')\nsys.exit(0)\n", "unexpected answer from the open-prs check"),
    ],
)
def test_publish_step_fails_closed_when_open_prs_exits_nonzero_or_prints_junk(clones, tmp_path, stub_body, expected):
    origin, work, old_tip, runner_temp, fake_bin, gh_log = make_publish_harness(tmp_path, clones, branch_exists=True)
    stub = runner_temp / "upstream_sync.py"
    stub.write_text(
        "import sys\n"
        "cmd = sys.argv[1]\n"
        "if cmd == 'recheck': sys.exit(0)\n"
        "if cmd == 'open-prs':\n" + "".join(f"    {line}\n" for line in stub_body.splitlines()) + "sys.exit(2)\n"
    )
    done = run_publish_step(tmp_path, work, runner_temp, fake_bin)
    assert done.returncode == 1
    assert expected in done.stdout
    assert sh("rev-parse", BRANCH, cwd=origin) == old_tip
    assert not gh_log.exists()
