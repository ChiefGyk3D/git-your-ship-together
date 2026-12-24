"""Deterministic, fail-closed test sharding for CI (issue #539).

Local `pytest` runs with neither GYST_SHARD_INDEX nor GYST_SHARD_TOTAL set and executes 100% of the
suite untouched. In `.github/workflows/ci.yml`, the `test` job fans out across shards `0..N-1` by
setting both variables via step `env:`.

Every invalid or partial configuration fails closed with `pytest.UsageError` rather than silently
running the wrong subset or skipping tests. Sorting collected items by `item.nodeid` before
selecting `position % total == index` guarantees every `pytest-xdist` worker computes the exact
same shard slice in the exact same order.
"""

from __future__ import annotations

import os
import re

import pytest

SHARD_INDEX_ENV = "GYST_SHARD_INDEX"
SHARD_TOTAL_ENV = "GYST_SHARD_TOTAL"
_PLAIN_UINT = re.compile(r"(?:0|[1-9][0-9]*)")


def parse_shard_env(environ: dict[str, str] | os._Environ[str] | None = None) -> tuple[int, int] | None:
    """Return `(index, total)` when sharding is enabled, `None` when both env vars are unset/empty.

    Raises `pytest.UsageError` on partial, non-integer, negative, zero-total, or out-of-range values.
    """
    env = os.environ if environ is None else environ
    raw_index = env.get(SHARD_INDEX_ENV)
    raw_total = env.get(SHARD_TOTAL_ENV)
    if not raw_index and not raw_total:
        return None
    if not raw_index or not raw_total:
        raise pytest.UsageError(
            f"{SHARD_INDEX_ENV} and {SHARD_TOTAL_ENV} must either both be unset/empty or both be set"
        )
    if not _PLAIN_UINT.fullmatch(raw_index):
        raise pytest.UsageError(f"{SHARD_INDEX_ENV} must be a plain base-10 non-negative integer, got {raw_index!r}")
    if not _PLAIN_UINT.fullmatch(raw_total):
        raise pytest.UsageError(f"{SHARD_TOTAL_ENV} must be a plain base-10 positive integer, got {raw_total!r}")
    index = int(raw_index)
    total = int(raw_total)
    if total < 1:
        raise pytest.UsageError(f"{SHARD_TOTAL_ENV} must be >= 1, got {total}")
    if index >= total:
        raise pytest.UsageError(f"{SHARD_INDEX_ENV} ({index}) must be < {SHARD_TOTAL_ENV} ({total})")
    return index, total


def pytest_configure(config: pytest.Config) -> None:
    # Validate early so bad env vars fail closed before xdist spawns workers.
    parse_shard_env()


@pytest.hookimpl(trylast=True)
def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    shard = parse_shard_env()
    if shard is None:
        return
    index, total = shard
    ordered = sorted(items, key=lambda item: item.nodeid)
    selected: list[pytest.Item] = []
    deselected: list[pytest.Item] = []
    for position, item in enumerate(ordered):
        if position % total == index:
            selected.append(item)
        else:
            deselected.append(item)
    if deselected:
        config.hook.pytest_deselected(items=deselected)
    items[:] = selected
