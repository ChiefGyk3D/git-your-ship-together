"""Live repository enumeration, filtering, diffing, and pagination tests for scripts/audit_baseline.py."""

from __future__ import annotations

import http.server
import json
import os
import threading
from pathlib import Path

import pytest
from test_audit_baseline import (
    ORG,
    ORG_REPO,
    OWNER,
    REPO_NAME,
    _Resp,
    _RespWithHeaders,
    audit,
    fetcher,
    good_answers,
    org_answers,
    org_posture,
)


def _repo_item(
    name: str,
    *,
    owner: str = OWNER,
    fork: bool = False,
    archived: bool = False,
    size: int = 42,
    default_branch: str | None = "main",
    include_owner: bool = True,
    private: bool = False,
) -> dict:
    item: dict = {
        "name": name,
        "full_name": f"{owner}/{name}",
        "fork": fork,
        "archived": archived,
        "size": size,
        "default_branch": default_branch,
        "private": private,
    }
    if include_owner:
        item["owner"] = {"login": owner}
    return item


def _inst_body(repos: list[dict], *, total_count: int | None = None, selection: object = "all") -> dict:
    return {
        "total_count": len(repos) if total_count is None else total_count,
        "repository_selection": selection,
        "repositories": repos,
    }


def _org_scope_ok(repos: list[dict] | None = None, *, total_count: int | None = None) -> tuple[int, dict, dict]:
    sample = [_repo_item("Hammunition", owner=ORG)] if repos is None else repos[:1]
    total = len(sample) if total_count is None else total_count
    return (200, _inst_body(sample, total_count=total), {})


class _HeaderFetcher:
    """Offline Fetcher supporting `.with_headers(path)` for pagination tests."""

    def __init__(self, answers: dict[str, tuple[int, dict | list, dict[str, str]]]):
        self.answers = answers
        self.calls: list[str] = []

    def with_headers(self, path: str, payload: dict | None = None) -> tuple[int, dict | list, dict[str, str]]:
        self.calls.append(path)
        if path not in self.answers:
            raise AssertionError(f"unexpected API call {path}")
        return self.answers[path]

    def __call__(self, path: str, payload: dict | None = None) -> tuple[int, dict | list]:
        code, body, _ = self.with_headers(path, payload)
        return code, body


# --- multi-owner enumeration & filtering -------------------------------------


def test_enumerate_user_merges_public_and_installation_private_repos_and_filters():
    fetch = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (
                200,
                [
                    _repo_item("public-ok"),
                    _repo_item("shared-repo"),
                    _repo_item(".github"),
                    _repo_item("a-fork", fork=True),
                    _repo_item("an-archived", archived=True),
                    _repo_item("zero-size", size=0),
                    _repo_item("tiny-non-empty", size=0),
                    _repo_item("no-branch", size=0, default_branch=None),
                    _repo_item("empty-branch", size=0, default_branch=""),
                ],
                {},
            ),
            f"/repos/{OWNER}/zero-size/branches?per_page=1": (200, [], {}),
            f"/repos/{OWNER}/tiny-non-empty/branches?per_page=1": (200, [{"name": "main"}], {}),
            "/installation/repositories?per_page=100": (
                200,
                _inst_body(
                    [
                        _repo_item("public-ok"),
                        _repo_item("shared-repo"),
                        _repo_item(".github"),
                        _repo_item("a-fork", fork=True),
                        _repo_item("an-archived", archived=True),
                        _repo_item("zero-size", size=0),
                        _repo_item("tiny-non-empty", size=0),
                        _repo_item("no-branch", size=0, default_branch=None),
                        _repo_item("empty-branch", size=0, default_branch=""),
                        _repo_item("private-ok", private=True),
                    ]
                ),
                {},
            ),
        }
    )
    enum = audit.enumerate_owner_repos(OWNER, fetch)
    assert enum.error is None
    assert enum.owner == OWNER
    assert enum.kind == "User"
    assert enum.repos == (
        f"{OWNER}/.github",
        f"{OWNER}/private-ok",
        f"{OWNER}/public-ok",
        f"{OWNER}/shared-repo",
        f"{OWNER}/tiny-non-empty",
    )
    assert enum.skipped_forks == 1
    assert enum.skipped_archived == 1
    assert enum.skipped_empty == 3


def test_enumerate_user_falls_back_to_user_repos_for_pat_when_installation_returns_403():
    fetch = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (
                200,
                [_repo_item("public-a")],
                {},
            ),
            "/installation/repositories?per_page=100": (
                403,
                {"message": "Resource not accessible by personal access token"},
                {},
            ),
            "/user/repos?affiliation=owner&per_page=100": (
                200,
                [
                    _repo_item("public-a"),
                    _repo_item("private-b", private=True),
                    _repo_item("wrong-owner", owner="OtherUser", private=True),
                ],
                {},
            ),
            "/user": (200, {"login": OWNER, "total_private_repos": 1}, {}),
        }
    )
    enum = audit.enumerate_owner_repos(OWNER, fetch)
    assert enum.error is None
    assert enum.repos == (f"{OWNER}/private-b", f"{OWNER}/public-a")


def test_enumerate_user_does_not_fall_back_after_mid_pagination_403_on_installation():
    page1_items = [_repo_item(f"repo-{i:03d}") for i in range(100)]
    fetch = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (200, [], {}),
            "/installation/repositories?per_page=100": (
                200,
                _inst_body(page1_items, total_count=150),
                {"Link": '<https://api.github.com/installation/repositories?per_page=100&page=2>; rel="next"'},
            ),
            "/installation/repositories?per_page=100&page=2": (403, {"message": "Forbidden"}, {}),
        }
    )
    enum = audit.enumerate_owner_repos(OWNER, fetch)
    assert enum.error is not None and "installation repos: HTTP 403" in enum.error
    assert "/user/repos?affiliation=owner&per_page=100" not in fetch.calls


def test_enumerate_user_fails_closed_when_both_private_endpoints_refuse():
    fetch = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (200, [_repo_item("public-a")], {}),
            "/installation/repositories?per_page=100": (403, {"message": "Forbidden"}, {}),
            "/user/repos?affiliation=owner&per_page=100": (403, {"message": "Forbidden"}, {}),
        }
    )
    enum = audit.enumerate_owner_repos(OWNER, fetch)
    assert enum.repos == (f"{OWNER}/public-a",)
    assert enum.error is not None and "private repos: HTTP 403" in enum.error


def test_enumerate_organization_uses_orgs_repos_endpoint_and_skips_filtered():
    fetch = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (
                200,
                [
                    _repo_item("Hammunition", owner=ORG),
                    _repo_item("archived-tool", owner=ORG, archived=True),
                    _repo_item("forked-tool", owner=ORG, fork=True),
                    _repo_item("empty-tool", owner=ORG, size=0),
                ],
                {},
            ),
            f"/repos/{ORG}/empty-tool/branches?per_page=1": (200, [], {}),
            "/installation/repositories?per_page=1": _org_scope_ok(total_count=4),
        }
    )
    enum = audit.enumerate_owner_repos(ORG, fetch)
    assert enum.error is None
    assert enum.kind == "Organization"
    assert enum.repos == (f"{ORG}/Hammunition",)
    assert (enum.skipped_forks, enum.skipped_archived, enum.skipped_empty) == (1, 1, 1)


@pytest.mark.parametrize(
    ("owner", "answers", "expect"),
    [
        ("../evil", {}, "invalid owner name"),
        ("bad/owner", {}, "invalid owner name"),
        (OWNER, {f"/users/{OWNER}": (404, {"message": "Not Found"}, {})}, "cannot determine owner type"),
        (OWNER, {f"/users/{OWNER}": (200, {"login": OWNER, "type": "Bot"}, {})}, "unsupported owner type"),
        (
            OWNER,
            {f"/users/{OWNER}": (200, {"login": "SomeoneElse", "type": "User"}, {})},
            "mismatched owner login",
        ),
    ],
)
def test_enumerate_owner_rejects_invalid_or_unreadable_owner(owner, answers, expect):
    enum = audit.enumerate_owner_repos(owner, _HeaderFetcher(answers))
    assert enum.error is not None and expect in enum.error
    assert enum.repos == ()


@pytest.mark.parametrize(
    "bad_item",
    [
        "not-a-dict",
        {"name": "ok", "fork": False, "archived": False, "size": 10, "default_branch": "main"},
        {"name": "ok", "owner": None, "fork": False, "archived": False, "size": 10, "default_branch": "main"},
        {"name": "ok", "owner": {}, "fork": False, "archived": False, "size": 10, "default_branch": "main"},
        {
            "name": "ok",
            "owner": {"login": "WrongOwner"},
            "fork": False,
            "archived": False,
            "size": 10,
            "default_branch": "main",
        },
        {
            "name": "ok",
            "owner": {"login": ORG},
            "fork": "false",
            "archived": False,
            "size": 10,
            "default_branch": "main",
        },
        {
            "name": "ok",
            "owner": {"login": ORG},
            "fork": False,
            "archived": 0,
            "size": 10,
            "default_branch": "main",
        },
        {
            "name": "ok",
            "owner": {"login": ORG},
            "fork": False,
            "archived": False,
            "size": True,
            "default_branch": "main",
        },
        {
            "name": "ok",
            "owner": {"login": ORG},
            "fork": False,
            "archived": False,
            "size": -1,
            "default_branch": "main",
        },
        {
            "name": "ok",
            "owner": {"login": ORG},
            "fork": False,
            "archived": False,
            "size": None,
            "default_branch": "main",
        },
        {
            "name": "ok",
            "owner": {"login": ORG},
            "fork": False,
            "archived": False,
            "size": 10,
            "default_branch": 123,
        },
        {
            "name": "../escape",
            "owner": {"login": ORG},
            "fork": False,
            "archived": False,
            "size": 10,
            "default_branch": "main",
        },
        {
            "name": "..",
            "owner": {"login": ORG},
            "fork": False,
            "archived": False,
            "size": 10,
            "default_branch": "main",
        },
        {
            "name": ".",
            "owner": {"login": ORG},
            "fork": False,
            "archived": False,
            "size": 10,
            "default_branch": "main",
        },
        {
            "name": "ok",
            "owner": {"login": "../bad"},
            "fork": False,
            "archived": False,
            "size": 10,
            "default_branch": "main",
        },
    ],
)
def test_enumerate_owner_fails_closed_on_malformed_repo_entries(bad_item):
    fetch = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (200, [bad_item], {}),
            "/installation/repositories?per_page=1": _org_scope_ok([]),
        }
    )
    enum = audit.enumerate_owner_repos(ORG, fetch)
    assert enum.error is not None and "malformed repository entry" in enum.error
    assert enum.repos == ()


def test_user_feed_missing_owner_fails_closed_and_dependabot_helpers_preserve_return_types():
    missing_user_owner = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (
                200,
                [_repo_item("no-owner", include_owner=False)],
                {},
            ),
            "/installation/repositories?per_page=100": (200, _inst_body([]), {}),
        }
    )
    enum = audit.enumerate_owner_repos(OWNER, missing_user_owner)
    assert enum.repos == ()
    assert enum.error is not None and "malformed repository entry" in enum.error

    assert audit.pip_updated_roots(["not-a-dict"]) is False
    assert audit.unlisted_ecosystems(["not-a-dict"]) == []


def test_installation_repositories_requires_owner_login_and_valid_total_count():
    bad_wrapped = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (200, [], {}),
            "/installation/repositories?per_page=100": (
                200,
                {"total_count": True, "repository_selection": "all", "repositories": []},
                {},
            ),
        }
    )
    enum = audit.enumerate_owner_repos(OWNER, bad_wrapped)
    assert enum.error is not None and "malformed repository listing" in enum.error

    missing_owner = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (200, [], {}),
            "/installation/repositories?per_page=100": (
                200,
                _inst_body([_repo_item("no-owner", include_owner=False)]),
                {},
            ),
        }
    )
    enum2 = audit.enumerate_owner_repos(OWNER, missing_owner)
    assert enum2.error is not None and "malformed repository entry" in enum2.error


def test_selected_repos_installation_and_unverified_private_scope_fail_closed():
    # E1-01: Org App installed with "selected" instead of "all" must fail closed (UNKNOWN).
    org_selected = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (200, [_repo_item("public-only", owner=ORG)], {}),
            "/installation/repositories?per_page=1": (
                200,
                _inst_body([_repo_item("public-only", owner=ORG)], selection="selected"),
                {},
            ),
        }
    )
    enum_org_sel = audit.enumerate_owner_repos(ORG, org_selected)
    assert enum_org_sel.error is not None and "repository_selection is 'selected', want 'all'" in enum_org_sel.error

    # Missing or non-string repository_selection on org fails closed.
    org_no_sel = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (200, [_repo_item("public-only", owner=ORG)], {}),
            "/installation/repositories?per_page=1": (
                200,
                {"total_count": 1, "repositories": [_repo_item("public-only", owner=ORG)]},
                {},
            ),
        }
    )
    enum_org_nosel = audit.enumerate_owner_repos(ORG, org_no_sel)
    assert (
        enum_org_nosel.error is not None
        and "missing or invalid installation repository_selection" in enum_org_nosel.error
    )

    # Wrong-owner App installation token on org fails closed.
    org_wrong_inst = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (200, [_repo_item("public-only", owner=ORG)], {}),
            "/installation/repositories?per_page=1": (
                200,
                _inst_body([_repo_item("user-repo", owner=OWNER)], total_count=1),
                {},
            ),
        }
    )
    enum_org_wrong = audit.enumerate_owner_repos(ORG, org_wrong_inst)
    assert enum_org_wrong.error is not None and "does not belong to target organization" in enum_org_wrong.error

    # Installation reporting fewer org repos than installation total_count fails closed.
    org_short_inst = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (200, [_repo_item("one", owner=ORG)], {}),
            "/installation/repositories?per_page=1": _org_scope_ok(total_count=5),
        }
    )
    enum_org_short = audit.enumerate_owner_repos(ORG, org_short_inst)
    assert enum_org_short.error is not None and "fewer than installation total_count 5" in enum_org_short.error

    # User App installed with "selected" fails closed.
    user_selected = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (200, [_repo_item("pub")], {}),
            "/installation/repositories?per_page=100": (
                200,
                _inst_body([_repo_item("pub")], selection="selected"),
                {},
            ),
        }
    )
    enum_user_sel = audit.enumerate_owner_repos(OWNER, user_selected)
    assert enum_user_sel.error is not None and "repository_selection is 'selected', want 'all'" in enum_user_sel.error

    # Org PAT fallback (403 on /installation/repositories) verifies total_private_repos on /orgs/{org}.
    org_pat_ok = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (
                200,
                [_repo_item("pub", owner=ORG), _repo_item("priv", owner=ORG, private=True)],
                {},
            ),
            "/installation/repositories?per_page=1": (403, {"message": "PAT"}, {}),
            f"/orgs/{ORG}": (200, {"login": ORG, "total_private_repos": 1}, {}),
        }
    )
    assert audit.enumerate_owner_repos(ORG, org_pat_ok).error is None

    org_pat_missing_private = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (200, [_repo_item("pub", owner=ORG)], {}),
            "/installation/repositories?per_page=1": (403, {"message": "PAT"}, {}),
            f"/orgs/{ORG}": (200, {"login": ORG, "total_private_repos": 2}, {}),
        }
    )
    enum_pat_short = audit.enumerate_owner_repos(ORG, org_pat_missing_private)
    assert (
        enum_pat_short.error is not None
        and "returned 0 unique private repo(s), expected at least 2" in enum_pat_short.error
    )

    org_pat_no_count = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (200, [_repo_item("pub", owner=ORG)], {}),
            "/installation/repositories?per_page=1": (403, {"message": "PAT"}, {}),
            f"/orgs/{ORG}": (200, {"login": ORG}, {}),
        }
    )
    enum_pat_nocount = audit.enumerate_owner_repos(ORG, org_pat_no_count)
    assert enum_pat_nocount.error is not None and "total_private_repos missing" in enum_pat_nocount.error

    # User PAT fallback fails closed when /user belongs to another user or misses private repos.
    user_pat_wrong_user = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (200, [_repo_item("pub")], {}),
            "/installation/repositories?per_page=100": (403, {"message": "PAT"}, {}),
            "/user/repos?affiliation=owner&per_page=100": (200, [], {}),
            "/user": (200, {"login": "SomeoneElse", "total_private_repos": 0}, {}),
        }
    )
    enum_user_wrong = audit.enumerate_owner_repos(OWNER, user_pat_wrong_user)
    assert enum_user_wrong.error is not None and "does not belong to target user" in enum_user_wrong.error

    user_pat_short = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (200, [_repo_item("pub")], {}),
            "/installation/repositories?per_page=100": (403, {"message": "PAT"}, {}),
            "/user/repos?affiliation=owner&per_page=100": (200, [_repo_item("pub")], {}),
            "/user": (200, {"login": OWNER, "total_private_repos": 1}, {}),
        }
    )
    enum_user_short = audit.enumerate_owner_repos(OWNER, user_pat_short)
    assert (
        enum_user_short.error is not None
        and "returned 0 unique private repo(s), expected at least 1" in enum_user_short.error
    )

    # E1-03: User App installation belonging to another account or missing public repos must fail closed.
    user_wrong_inst = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (200, [_repo_item("pub")], {}),
            "/installation/repositories?per_page=100": (
                200,
                _inst_body([_repo_item("other-repo", owner="SomeoneElse")]),
                {},
            ),
        }
    )
    enum_wrong_inst = audit.enumerate_owner_repos(OWNER, user_wrong_inst)
    assert enum_wrong_inst.error is not None
    assert "cannot verify installation account from empty installation repository listing" in enum_wrong_inst.error
    assert "malformed repository entry" in enum_wrong_inst.error

    user_partial_inst = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (
                200,
                [_repo_item("pub-a"), _repo_item("pub-b")],
                {},
            ),
            "/installation/repositories?per_page=100": (200, _inst_body([_repo_item("pub-a")]), {}),
        }
    )
    enum_partial_inst = audit.enumerate_owner_repos(OWNER, user_partial_inst)
    assert enum_partial_inst.error is not None
    assert "installation repos do not cover all public repositories" in enum_partial_inst.error

    user_empty_inst = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (200, [_repo_item("pub")], {}),
            "/installation/repositories?per_page=100": (200, _inst_body([]), {}),
        }
    )
    enum_empty_inst = audit.enumerate_owner_repos(OWNER, user_empty_inst)
    assert enum_empty_inst.error is not None
    assert "cannot verify installation account from empty installation repository listing" in enum_empty_inst.error

    # E1-04: Both public and installation listings empty cannot prove installation belongs to target owner.
    user_both_empty = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (200, [], {}),
            "/installation/repositories?per_page=100": (200, _inst_body([]), {}),
        }
    )
    enum_both_empty = audit.enumerate_owner_repos(OWNER, user_both_empty)
    assert enum_both_empty.error is not None
    assert "cannot verify installation account from empty installation repository listing" in enum_both_empty.error

    org_both_empty_inst = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (200, [], {}),
            "/installation/repositories?per_page=1": _org_scope_ok([]),
        }
    )
    enum_org_empty_inst = audit.enumerate_owner_repos(ORG, org_both_empty_inst)
    assert enum_org_empty_inst.error is not None
    assert "cannot verify installation account from empty installation repository listing" in enum_org_empty_inst.error


def test_duplicate_repo_entries_in_paginated_listing_fail_closed():
    # E1-02: duplicate repo A returned twice to satisfy total_count=2 while omitting B must fail closed.
    dup_inst = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (200, [], {}),
            "/installation/repositories?per_page=100": (
                200,
                _inst_body([_repo_item("priv-a", private=True), _repo_item("Priv-A", private=True)], total_count=2),
                {},
            ),
        }
    )
    enum_dup_inst = audit.enumerate_owner_repos(OWNER, dup_inst)
    assert enum_dup_inst.error is not None and "duplicate repository entry in paginated listing" in enum_dup_inst.error

    # Duplicate across pages of an org feed fails closed even when counts match.
    dup_org = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (
                200,
                [_repo_item("priv-a", owner=ORG, private=True)],
                {"Link": f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=2>; rel="next"'},
            ),
            f"/orgs/{ORG}/repos?type=all&per_page=100&page=2": (
                200,
                [_repo_item("priv-a", owner=ORG, private=True)],
                {},
            ),
        }
    )
    enum_dup_org = audit.enumerate_owner_repos(ORG, dup_org)
    assert enum_dup_org.error is not None and "duplicate repository entry in paginated listing" in enum_dup_org.error

    # Direct helper check: _verify_org_private_coverage and _verify_user_private_coverage count unique repos only.
    dup_items = [_repo_item("priv-a", owner=ORG, private=True), _repo_item("Priv-A", owner=ORG, private=True)]
    org_pat_fetch = _HeaderFetcher(
        {
            "/installation/repositories?per_page=1": (403, {"message": "PAT"}, {}),
            f"/orgs/{ORG}": (200, {"login": ORG, "total_private_repos": 2}, {}),
        }
    )
    org_err = audit._verify_org_private_coverage(ORG, dup_items, org_pat_fetch)
    assert org_err is not None and "returned 1 unique private repo(s), expected at least 2" in org_err

    user_dup_items = [_repo_item("priv-a", private=True), _repo_item("Priv-A", private=True)]
    user_pat_fetch = _HeaderFetcher({"/user": (200, {"login": OWNER, "total_private_repos": 2}, {})})
    user_err = audit._verify_user_private_coverage(OWNER, user_dup_items, user_pat_fetch)
    assert user_err is not None and "returned 1 unique private repo(s), expected at least 2" in user_err


def test_zero_size_repo_with_branch_is_audited_and_unreadable_branch_check_fails_closed():
    non_empty = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (
                200,
                [_repo_item("tiny-live", owner=ORG, size=0, default_branch="main")],
                {},
            ),
            f"/repos/{ORG}/tiny-live/branches?per_page=1": (200, [{"name": "main"}], {}),
            "/installation/repositories?per_page=1": _org_scope_ok(total_count=1),
        }
    )
    enum_ok = audit.enumerate_owner_repos(ORG, non_empty)
    assert enum_ok.error is None
    assert enum_ok.repos == (f"{ORG}/tiny-live",)
    assert enum_ok.skipped_empty == 0

    for bad_answer in (
        (403, {"message": "Forbidden"}, {}),
        (500, {"message": "Server Error"}, {}),
        (200, {"unexpected": "dict"}, {}),
    ):
        unreadable_branch = _HeaderFetcher(
            {
                f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
                f"/orgs/{ORG}/repos?type=all&per_page=100": (
                    200,
                    [_repo_item("tiny-unknown", owner=ORG, size=0, default_branch="main")],
                    {},
                ),
                f"/repos/{ORG}/tiny-unknown/branches?per_page=1": bad_answer,
                "/installation/repositories?per_page=1": _org_scope_ok(total_count=1),
            }
        )
        enum_bad = audit.enumerate_owner_repos(ORG, unreadable_branch)
        assert enum_bad.repos == ()
        assert enum_bad.skipped_empty == 0
        assert enum_bad.error is not None and "cannot verify whether size=0 repository is empty" in enum_bad.error

    nonzero_missing_branch = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (
                200,
                [_repo_item("corrupt-entry", owner=ORG, size=12, default_branch=None)],
                {},
            ),
            "/installation/repositories?per_page=1": _org_scope_ok(total_count=1),
        }
    )
    enum_corrupt = audit.enumerate_owner_repos(ORG, nonzero_missing_branch)
    assert enum_corrupt.repos == ()
    assert enum_corrupt.skipped_empty == 0
    assert enum_corrupt.error is not None and "malformed repository entry" in enum_corrupt.error


def test_installation_repositories_total_count_mismatch_or_drift_fails_closed():
    short_page = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (200, [], {}),
            "/installation/repositories?per_page=100": (
                200,
                _inst_body([_repo_item("one"), _repo_item("two")], total_count=150),
                {},
            ),
        }
    )
    enum_short = audit.enumerate_owner_repos(OWNER, short_page)
    assert enum_short.error is not None and "incomplete (2 of 150)" in enum_short.error

    extra_items = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (200, [], {}),
            "/installation/repositories?per_page=100": (
                200,
                _inst_body([_repo_item("one"), _repo_item("two")], total_count=1),
                {},
            ),
        }
    )
    enum_extra = audit.enumerate_owner_repos(OWNER, extra_items)
    assert enum_extra.error is not None and "incomplete (2 of 1)" in enum_extra.error

    drifted_total = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (200, [], {}),
            "/installation/repositories?per_page=100": (
                200,
                _inst_body([_repo_item("one")], total_count=2),
                {"Link": '<https://api.github.com/installation/repositories?per_page=100&page=2>; rel="next"'},
            ),
            "/installation/repositories?per_page=100&page=2": (
                200,
                _inst_body([_repo_item("two")], total_count=3),
                {},
            ),
        }
    )
    enum_drift = audit.enumerate_owner_repos(OWNER, drifted_total)
    assert enum_drift.error is not None and "total_count changed during pagination" in enum_drift.error


# --- pagination, Link validation & truncation --------------------------------


def test_pagination_accepts_github_numeric_user_and_org_link_paths():
    user_fetch = _HeaderFetcher(
        {
            f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
            f"/users/{OWNER}/repos?type=owner&per_page=100": (
                200,
                [_repo_item("alpha")],
                {
                    "Link": '<https://api.github.com/user/19499446/repos?type=owner&per_page=100&page=2>; rel="next", '
                    '<https://api.github.com/user/19499446/repos?type=owner&per_page=100&page=2>; rel="last"'
                },
            ),
            f"/users/{OWNER}/repos?type=owner&per_page=100&page=2": (
                200,
                [_repo_item("beta")],
                {"Link": '<https://api.github.com/user/19499446/repos?type=owner&per_page=100&page=1>; rel="prev"'},
            ),
            "/installation/repositories?per_page=100": (
                200,
                _inst_body([_repo_item("alpha"), _repo_item("beta")]),
                {},
            ),
        }
    )
    user_enum = audit.enumerate_owner_repos(OWNER, user_fetch)
    assert user_enum.error is None
    assert user_enum.repos == (f"{OWNER}/alpha", f"{OWNER}/beta")

    org_fetch = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (
                200,
                [_repo_item("one", owner=ORG)],
                {
                    "Link": (
                        '<https://api.github.com/organizations/987654/repos?type=all&per_page=100&page=2>; rel="next"'
                    )
                },
            ),
            f"/orgs/{ORG}/repos?type=all&per_page=100&page=2": (
                200,
                [_repo_item("two", owner=ORG)],
                {},
            ),
            "/installation/repositories?per_page=1": _org_scope_ok(total_count=2),
        }
    )
    org_enum = audit.enumerate_owner_repos(ORG, org_fetch)
    assert org_enum.error is None
    assert org_enum.repos == (f"{ORG}/one", f"{ORG}/two")


def test_full_100_item_page_without_link_header_probes_next_page():
    page1 = [_repo_item(f"r-{i:03d}", owner=ORG) for i in range(100)]
    fetch = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (200, page1, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100&page=2": (200, [], {}),
            "/installation/repositories?per_page=1": _org_scope_ok(total_count=100),
        }
    )
    enum = audit.enumerate_owner_repos(ORG, fetch)
    assert enum.error is None
    assert len(enum.repos) == 100
    assert f"/orgs/{ORG}/repos?type=all&per_page=100&page=2" in fetch.calls


def test_full_100_item_last_page_with_valid_prev_link_does_not_probe_extra_page():
    page1 = [_repo_item(f"a-{i:03d}", owner=ORG) for i in range(100)]
    page2 = [_repo_item(f"b-{i:03d}", owner=ORG) for i in range(100)]
    fetch = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (
                200,
                page1,
                {"Link": f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=2>; rel="next"'},
            ),
            f"/orgs/{ORG}/repos?type=all&per_page=100&page=2": (
                200,
                page2,
                {"Link": f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=1>; rel="prev"'},
            ),
            "/installation/repositories?per_page=1": _org_scope_ok(total_count=200),
        }
    )
    enum = audit.enumerate_owner_repos(ORG, fetch)
    assert enum.error is None
    assert len(enum.repos) == 200


def test_terminal_and_contradictory_non_next_link_headers_fail_closed():
    page1 = [_repo_item(f"a-{i:03d}", owner=ORG) for i in range(100)]
    # Same-origin rel="last" pointing to page=2 on page 1 without rel="next" must fail closed, never stop early.
    contradictory_last = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (
                200,
                page1,
                {"Link": f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=2>; rel="last"'},
            ),
        }
    )
    enum_last = audit.enumerate_owner_repos(ORG, contradictory_last)
    assert enum_last.error is not None and "invalid Link header" in enum_last.error

    # Cross-host rel="last" must fail closed too.
    cross_host_last = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (
                200,
                page1,
                {"Link": '<https://evil.example/orgs/x/repos?page=1>; rel="last"'},
            ),
        }
    )
    enum_cross = audit.enumerate_owner_repos(ORG, cross_host_last)
    assert enum_cross.error is not None and "invalid Link header" in enum_cross.error

    # Unrelated rel="first" alone on a full page does not end enumeration early; it probes page 2.
    first_only = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (
                200,
                page1,
                {"Link": f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=1>; rel="first"'},
            ),
            f"/orgs/{ORG}/repos?type=all&per_page=100&page=2": (
                200,
                [_repo_item("hidden-repo", owner=ORG)],
                {},
            ),
            "/installation/repositories?per_page=1": _org_scope_ok(total_count=101),
        }
    )
    enum_first = audit.enumerate_owner_repos(ORG, first_only)
    assert enum_first.error is None
    assert f"{ORG}/hidden-repo" in enum_first.repos

    # rel="prev" on page 1 is invalid and fails closed.
    prev_on_page1 = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (
                200,
                [_repo_item("only", owner=ORG)],
                {"Link": f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=1>; rel="prev"'},
            ),
        }
    )
    enum_prev = audit.enumerate_owner_repos(ORG, prev_on_page1)
    assert enum_prev.error is not None and "invalid Link header" in enum_prev.error

    # R3-2: rel="last" with wrong per_page (e.g. per_page=1) on a full page must fail closed, never end early.
    wrong_per_page_last = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (
                200,
                page1,
                {"Link": f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=1&page=1>; rel="last"'},
            ),
        }
    )
    enum_per_page = audit.enumerate_owner_repos(ORG, wrong_per_page_last)
    assert enum_per_page.error is not None and "invalid Link header" in enum_per_page.error

    # R3-1: valid rel="next" paired with cross-host or contradictory rel="last"/rel="prev" must fail closed.
    for bad_paired in (
        (
            f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=2>; rel="next", '
            '<https://evil.example/orgs/x/repos?type=all&per_page=100&page=2>; rel="last"'
        ),
        (
            f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=2>; rel="next", '
            f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=1>; rel="last"'
        ),
        (
            f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=2>; rel="next", '
            f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=1>; rel="prev"'
        ),
        (
            f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=2>; rel="next", '
            '<https://evil.example/repos?per_page=1&page=2> rel="last"'
        ),
        f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=2>; rel="next", ',
        f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=2>; rel="next"; malformed',
    ):
        paired_fetch = _HeaderFetcher(
            {
                f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
                f"/orgs/{ORG}/repos?type=all&per_page=100": (
                    200,
                    [_repo_item("one", owner=ORG)],
                    {"Link": bad_paired},
                ),
            }
        )
        enum_paired = audit.enumerate_owner_repos(ORG, paired_fetch)
        assert enum_paired.error is not None and "invalid Link header" in enum_paired.error


def test_pagination_cap_fails_closed_on_truncation(monkeypatch):
    monkeypatch.setattr(audit, "MAX_REPO_PAGES", 2)
    fetch = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (
                200,
                [_repo_item("p1", owner=ORG)],
                {"Link": f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=2>; rel="next"'},
            ),
            f"/orgs/{ORG}/repos?type=all&per_page=100&page=2": (
                200,
                [_repo_item("p2", owner=ORG)],
                {"Link": f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=3>; rel="next"'},
            ),
        }
    )
    enum = audit.enumerate_owner_repos(ORG, fetch)
    assert enum.error is not None and "truncated after 2 pages" in enum.error


@pytest.mark.parametrize(
    "bad_link",
    [
        f'<https://evil.example/orgs/{ORG}/repos?type=all&per_page=100&page=2>; rel="next"',
        f'<http://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=2>; rel="next"',
        f'<https://user@api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=2>; rel="next"',
        f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=2#frag>; rel="next"',
        '<https://api.github.com/orgs/OtherOrg/repos?type=all&per_page=100&page=2>; rel="next"',
        f'<https://api.github.com/orgs/{ORG}/repos?type=member&per_page=100&page=2>; rel="next"',
        f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=50&page=2>; rel="next"',
        f'<https://api.github.com/orgs/{ORG}/repos?type=all&page=2>; rel="next"',
        f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=1>; rel="next"',
        f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=3>; rel="next"',
        f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=0>; rel="next"',
        f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=2>; rel="next", '
        f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=3>; rel="next"',
        'rel="next" without brackets',
        "x" * 9000,
    ],
)
def test_hostile_link_headers_fail_closed(bad_link):
    fetch = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (
                200,
                [_repo_item("one", owner=ORG)],
                {"Link": bad_link},
            ),
        }
    )
    enum = audit.enumerate_owner_repos(ORG, fetch)
    assert enum.error is not None
    assert any(msg in enum.error for msg in ("invalid Link header", "non-contiguous pagination"))


def test_oversized_repo_page_fails_closed():
    too_many = [_repo_item(f"r-{i:03d}", owner=ORG) for i in range(101)]
    fetch = _HeaderFetcher(
        {
            f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
            f"/orgs/{ORG}/repos?type=all&per_page=100": (200, too_many, {}),
        }
    )
    enum = audit.enumerate_owner_repos(ORG, fetch)
    assert enum.error is not None and "unexpected repository page size" in enum.error


# --- live loopback redirect refusal proof ------------------------------------


def test_enumeration_refuses_cross_host_redirect_without_forwarding_token(monkeypatch):
    target_hits: list[dict[str, str]] = []

    class TargetHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            target_hits.append(dict(self.headers.items()))
            self.send_response(200)
            self.end_headers()
            self.wfile.write(b"[]")

        def log_message(self, format, *args):
            pass

    target_server = http.server.HTTPServer(("127.0.0.1", 0), TargetHandler)
    target_port = target_server.server_address[1]

    class RedirectHandler(http.server.BaseHTTPRequestHandler):
        def do_GET(self):
            if self.path == f"/users/{ORG}":
                body = json.dumps({"login": ORG, "type": "Organization"}).encode()
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.end_headers()
                self.wfile.write(body)
                return
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{target_port}/steal")
            self.end_headers()

        def log_message(self, format, *args):
            pass

    redirect_server = http.server.HTTPServer(("127.0.0.1", 0), RedirectHandler)
    redirect_port = redirect_server.server_address[1]

    t1 = threading.Thread(target=target_server.serve_forever, daemon=True)
    t2 = threading.Thread(target=redirect_server.serve_forever, daemon=True)
    t1.start()
    t2.start()
    try:
        monkeypatch.setattr(audit, "API", f"http://127.0.0.1:{redirect_port}")
        enum = audit.enumerate_owner_repos(ORG, audit.github_fetcher("secret-audit-token"))
        assert enum.error is not None and "redirect refused" in enum.error
        assert target_hits == [], "redirect target must never receive a request or Authorization header"
    finally:
        redirect_server.shutdown()
        redirect_server.server_close()
        target_server.shutdown()
        target_server.server_close()
        t1.join(timeout=2)
        t2.join(timeout=2)


# --- diffing & formatting ----------------------------------------------------


def test_diff_repo_lists_is_case_insensitive_deterministic_and_owner_scoped():
    listed = [
        f"{OWNER}/alpha",
        f"{OWNER}/Removed-One",
        f"{ORG}/Hammunition",
        "OtherOwner/untouched",
    ]
    live = [
        f"{OWNER}/Alpha",
        f"{OWNER}/zeta",
        f"{OWNER}/beta",
        f"{ORG}/hammunition",
        f"{ORG}/new-org-repo",
    ]
    diff = audit.diff_repo_lists(live, listed, [OWNER, ORG])
    assert diff.live_count == 5
    assert diff.listed_count == 3
    assert diff.matched_count == 2
    assert diff.added == (f"{OWNER}/beta", f"{OWNER}/zeta", f"{ORG}/new-org-repo")
    assert diff.removed == (f"{OWNER}/Removed-One",)

    text = audit.format_repo_diff(diff, "baseline/repos.txt")
    assert "(5 live, 3 listed, 2 matched)" in text
    assert f"+ {OWNER}/beta" in text
    assert f"+ {OWNER}/zeta" in text
    assert f"+ {ORG}/new-org-repo" in text
    assert f"- {OWNER}/Removed-One" in text
    assert "OtherOwner/untouched" not in text


def test_diff_repo_lists_omits_incomplete_owners_from_removed_and_notes_them():
    listed = [f"{OWNER}/a", f"{ORG}/b"]
    live = [f"{OWNER}/a"]
    diff = audit.diff_repo_lists(live, listed, [OWNER, ORG], incomplete_owners={ORG})
    assert diff.added == ()
    assert diff.removed == ()
    text = audit.format_repo_diff(diff, "baseline/repos.txt", [ORG])
    assert "No differences between live enumeration and baseline/repos.txt." in text
    assert f"enumeration incomplete for {ORG}" in text


def test_format_repo_diff_neutralizes_workflow_commands_and_newlines():
    diff = audit.RepoListDiff(live_count=1, listed_count=0, matched_count=0, added=(f"{OWNER}/ok",), removed=())
    text = audit.format_repo_diff(diff, "bad\n::error::path")
    assert "::error::" not in text
    assert "bad\n" not in text


# --- read_repo_list safety (F1) ----------------------------------------------


def test_read_repo_list_rejects_symlinks_nul_bytes_traversal_and_bad_lines(tmp_path):
    real = tmp_path / "real.txt"
    real.write_text(f"{OWNER}/ok\n")
    link = tmp_path / "link.txt"
    link.symlink_to(real)
    with pytest.raises(audit.RepoListError, match="symlink"):
        audit.read_repo_list(link)

    nul_file = tmp_path / "nul.txt"
    nul_file.write_bytes(f"{OWNER}/ok\x00\n".encode())
    with pytest.raises(audit.RepoListError, match="NUL"):
        audit.read_repo_list(nul_file)

    bad_entry = tmp_path / "bad.txt"
    bad_entry.write_text("not-a-repo\n")
    with pytest.raises(audit.RepoListError, match="line 1"):
        audit.read_repo_list(bad_entry)

    with pytest.raises(audit.RepoListError, match="parent traversal"):
        audit.read_repo_list(Path("../repos.txt"))

    if hasattr(os, "mkfifo"):
        fifo = tmp_path / "fifo.txt"
        os.mkfifo(fifo)
        with pytest.raises(audit.RepoListError, match="not a regular file"):
            audit.read_repo_list(fifo)


# --- end-to-end main() CLI tests --------------------------------------------


def _answers_for_repo(full_name: str) -> dict[str, tuple[int, dict | list]]:
    base = good_answers()
    return {k.replace(REPO_NAME, full_name): v for k, v in base.items()}


def test_main_live_enumeration_isolates_owner_tokens_and_prints_diff(monkeypatch, capsys, tmp_path):
    org_repo_name = ORG_REPO.split("/", 1)[1]
    repos_file = tmp_path / "repos.txt"
    repos_file.write_text(f"# tracked\n{REPO_NAME}\n{OWNER}/stale-archived\n{ORG_REPO}\n")

    extra_repo = f"{OWNER}/unlisted-live"
    answers = {
        **good_answers(),
        **_answers_for_repo(extra_repo),
        **org_answers(),
        **org_posture(),
    }
    user_enum = {
        f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
        f"/users/{OWNER}/repos?type=owner&per_page=100": (
            200,
            [
                _repo_item("example"),
                _repo_item("unlisted-live"),
                _repo_item("stale-archived", archived=True),
                _repo_item("some-fork", fork=True),
                _repo_item("brand-new-empty", size=0),
            ],
            {},
        ),
        f"/repos/{OWNER}/brand-new-empty/branches?per_page=1": (200, [], {}),
        "/installation/repositories?per_page=100": (
            200,
            _inst_body(
                [
                    _repo_item("example"),
                    _repo_item("unlisted-live"),
                    _repo_item("stale-archived", archived=True),
                    _repo_item("some-fork", fork=True),
                    _repo_item("brand-new-empty", size=0),
                ]
            ),
            {},
        ),
    }
    org_enum = {
        f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
        f"/orgs/{ORG}/repos?type=all&per_page=100": (
            200,
            [_repo_item(org_repo_name, owner=ORG)],
            {},
        ),
        "/installation/repositories?per_page=1": _org_scope_ok([_repo_item(org_repo_name, owner=ORG)]),
    }

    seen: dict[str, list[str]] = {"me": [], "org": []}
    inner = fetcher(answers)

    def fake_github_fetcher(token: str):
        enum_map = user_enum if token == "me" else org_enum

        class _Combined:
            def with_headers(self, path: str, payload=None):
                seen[token].append(path)
                if path in enum_map:
                    return enum_map[path]
                code, body = inner(path, payload)
                return code, body, {}

            def __call__(self, path: str, payload=None):
                code, body, _ = self.with_headers(path, payload)
                return code, body

        return _Combined()

    monkeypatch.setattr(audit, "github_fetcher", fake_github_fetcher)
    monkeypatch.setattr(audit, "load_register", lambda: [])
    monkeypatch.setattr(audit, "find_token", lambda: pytest.fail("must not call find_token when --owner-token is set"))
    monkeypatch.setenv("TOK_ME", "me")
    monkeypatch.setenv("TOK_ORG", "org")

    code = audit.main(
        [
            "--list",
            str(repos_file),
            "--owner-token",
            f"{OWNER}=TOK_ME",
            "--owner-token",
            f"{ORG}=TOK_ORG",
        ]
    )
    out = capsys.readouterr().out
    assert code == 0, out
    assert f"+ {extra_repo}" in out
    assert f"- {OWNER}/stale-archived" in out
    assert f"\n{extra_repo}\n" in out
    assert f"\n{ORG_REPO}\n" in out
    assert "3 repositories and 1 organization(s): 0 FAIL, 0 UNKNOWN" in out
    assert not any(ORG in p for p in seen["me"]), "user token must never touch org endpoints"
    assert not any(REPO_NAME in p or extra_repo in p or f"/users/{OWNER}" in p for p in seen["org"]), (
        "org token must never touch user repositories or user enumeration"
    )


def test_main_static_list_skips_live_enumeration_and_diff(monkeypatch, capsys, tmp_path):
    repos_file = tmp_path / "repos.txt"
    repos_file.write_text(f"{REPO_NAME}\n")
    answers = good_answers()
    monkeypatch.setattr(audit, "github_fetcher", lambda _tok: fetcher(answers))
    monkeypatch.setattr(audit, "load_register", lambda: [])
    monkeypatch.setenv("GITHUB_TOKEN", "tok")

    code = audit.main(["--static-list", "--repos-file", str(repos_file)])
    out = capsys.readouterr().out
    assert code == 0, out
    assert "Repository enumeration vs" not in out
    assert "1 repositories and 0 organization(s): 0 FAIL, 0 UNKNOWN" in out


def test_main_missing_owner_token_during_enumeration_exits_2_unknown(monkeypatch, capsys, tmp_path):
    repos_file = tmp_path / "repos.txt"
    repos_file.write_text(f"{REPO_NAME}\n{ORG}/hammunition-bunker\n")
    answers = good_answers()
    user_enum = {
        f"/users/{OWNER}": (200, {"login": OWNER, "type": "User"}, {}),
        f"/users/{OWNER}/repos?type=owner&per_page=100": (200, [_repo_item("example")], {}),
        "/installation/repositories?per_page=100": (200, _inst_body([_repo_item("example")]), {}),
    }
    inner = fetcher(answers)

    def fake_github_fetcher(_token: str):
        class _UserOnly:
            def with_headers(self, path: str, payload=None):
                if path in user_enum:
                    return user_enum[path]
                code, body = inner(path, payload)
                return code, body, {}

            def __call__(self, path: str, payload=None):
                code, body, _ = self.with_headers(path, payload)
                return code, body

        return _UserOnly()

    monkeypatch.setattr(audit, "github_fetcher", fake_github_fetcher)
    monkeypatch.setattr(audit, "load_register", lambda: [])
    monkeypatch.setenv("TOK_ME", "me")
    monkeypatch.delenv("TOK_ORG", raising=False)

    code = audit.main(
        [
            "--list",
            str(repos_file),
            "--owner-token",
            f"{OWNER}=TOK_ME",
            "--owner-token",
            f"{ORG}=TOK_ORG",
        ]
    )
    out = capsys.readouterr().out
    assert code == 2, out
    assert "repository-enumeration" in out
    assert "$TOK_ORG is empty" in out
    assert f"enumeration incomplete for {ORG}" in out
    assert f"- {ORG}/hammunition-bunker" not in out


def test_main_empty_org_enumeration_does_not_crash_and_audits_org(monkeypatch, capsys, tmp_path):
    repos_file = tmp_path / "repos.txt"
    repos_file.write_text("# empty\n")
    answers = org_posture()
    org_enum = {
        f"/users/{ORG}": (200, {"login": ORG, "type": "Organization"}, {}),
        f"/orgs/{ORG}/repos?type=all&per_page=100": (200, [], {}),
        "/installation/repositories?per_page=1": (403, {"message": "PAT"}, {}),
        f"/orgs/{ORG}": (200, {**org_posture()[f"/orgs/{ORG}"][1], "total_private_repos": 0}, {}),
    }
    inner = fetcher(answers)

    class _OrgOnly:
        def with_headers(self, path: str, payload=None):
            if path in org_enum:
                return org_enum[path]
            code, body = inner(path, payload)
            return code, body, {}

        def __call__(self, path: str, payload=None):
            code, body, _ = self.with_headers(path, payload)
            return code, body

    monkeypatch.setattr(audit, "github_fetcher", lambda _tok: _OrgOnly())
    monkeypatch.setattr(audit, "load_register", lambda: [])
    monkeypatch.setenv("GITHUB_TOKEN", "tok")

    code = audit.main(["--owner", ORG, "--list", str(repos_file)])
    out = capsys.readouterr().out
    assert code == 0, out
    assert f"{ORG} (organization)" in out
    assert "0 repositories and 1 organization(s): 0 FAIL, 0 UNKNOWN" in out


def test_main_rejects_conflicting_cli_flags(tmp_path):
    repos_file = tmp_path / "repos.txt"
    repos_file.write_text(f"{REPO_NAME}\n")
    for argv in (
        [REPO_NAME, "--owner", OWNER],
        [REPO_NAME, "--static-list"],
        ["--static-list", "--owner", OWNER, "--list", str(repos_file)],
    ):
        with pytest.raises(SystemExit) as exc:
            audit.main(argv)
        assert exc.value.code == 2


def test_main_enumeration_respects_audit_deadline_and_clears_limits(monkeypatch, capsys, tmp_path):
    repos_file = tmp_path / "repos.txt"
    repos_file.write_text(f"{REPO_NAME}\n")
    now = [100.0]

    def clock():
        now[0] += 100.0
        return now[0]

    monkeypatch.setattr(audit, "_clock", clock)
    monkeypatch.setattr(audit, "github_fetcher", lambda _tok: fetcher({}))
    monkeypatch.setattr(audit, "load_register", lambda: [])
    monkeypatch.setenv("GITHUB_TOKEN", "tok")

    code = audit.main(["--list", str(repos_file), "--deadline-minutes", "1"])
    out = capsys.readouterr().out
    assert code == 2, out
    assert "repository-enumeration" in out
    assert "deadline passed" in out
    assert audit._limits == {"repo": None, "audit": None}


def test_github_fetcher_exposes_link_header_to_enumeration(monkeypatch):
    seen_urls: list[str] = []

    def opened(req, timeout):
        seen_urls.append(req.full_url)
        if req.full_url.endswith(f"/users/{ORG}"):
            return _Resp(json.dumps({"login": ORG, "type": "Organization"}).encode())
        if req.full_url.endswith("per_page=100"):
            return _RespWithHeaders(
                json.dumps([_repo_item("one", owner=ORG)]).encode(),
                {"Link": f'<https://api.github.com/orgs/{ORG}/repos?type=all&per_page=100&page=2>; rel="next"'},
            )
        if req.full_url.endswith("/installation/repositories?per_page=1"):
            return _Resp(json.dumps(_inst_body([_repo_item("one", owner=ORG)], total_count=2)).encode())
        return _Resp(json.dumps([_repo_item("two", owner=ORG)]).encode())

    monkeypatch.setattr(audit._OPENER, "open", opened)
    enum = audit.enumerate_owner_repos(ORG, audit.github_fetcher("tok"))
    assert enum.error is None
    assert enum.repos == (f"{ORG}/one", f"{ORG}/two")
    assert len(seen_urls) == 4
