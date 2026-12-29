#!/usr/bin/env python3
"""The `CI green` verdict for a caller's own aggregate job, with deliberate skips.

A job counts as passed only when its result is `success`. Three explicit excuses,
and no others, allow a job to be `skipped`:

1. Docs-only skip: a job the caller lists in GATE_SKIPPABLE may be `skipped` when
   the classifier job (GATE_CLASSIFIER) itself succeeded and reported
   `docs-only=true`.
2. Per-area skip: a job the caller maps in GATE_AREA_SKIPPABLE as
   `<job_id>:<output_key>` may be `skipped` when the classifier job
   (GATE_CLASSIFIER) itself succeeded and its `<output_key>` output is the exact
   string `"false"` (meaning no files in that area changed). Any malformed token,
   duplicate job mapping, invalid identifier, self-skip of the classifier,
   missing classifier, or non-`"false"` value fails closed.
3. Fork skip: a job the caller lists in GATE_FORK_SKIPPABLE may be `skipped` when
   GATE_FORK_PR is `true` (the caller computes that from the event; this script
   trusts nothing else).

A skip for any other reason (a failed upstream job, a typo in an `if:`, a
classifier that did not run or said otherwise) fails the gate, as do `failure`,
`cancelled` and a job that is missing. Unset, GATE_AREA_SKIPPABLE and
GATE_FORK_SKIPPABLE change nothing.

Inputs, all through the environment:

  GATE_NEEDS           ${{ toJSON(needs) }} of the aggregate job
  GATE_REQUIRED        space-separated job ids that must be present in it (so a job cannot be
                       dropped from `needs:` and merge unchecked); empty means no such check
  GATE_SKIPPABLE       space-separated job ids that a docs-only change may skip
  GATE_CLASSIFIER      the job id of the classify-changes step's job; needed when GATE_SKIPPABLE
                       or GATE_AREA_SKIPPABLE is set
  GATE_AREA_SKIPPABLE  space-separated `<job_id>:<output_key>` pairs that may be skipped when the
                       classifier job succeeded and reported `<output_key>=false`
  GATE_FORK_SKIPPABLE  space-separated job ids that a fork's pull request may skip (they need a token a fork lacks)
  GATE_FORK_PR         `true` only when the run is a pull request from a fork; anything else is not
"""

from __future__ import annotations

import json
import os
import re
import sys
from collections.abc import Sequence

# GitHub Actions job ids and output keys start with an ASCII letter or underscore and contain only
# ASCII alphanumerics, hyphens, and underscores. Cap length to keep diagnostics bounded.
_IDENT_RE = re.compile(r"\A[A-Za-z_][A-Za-z0-9_-]{0,127}\Z")
_ASCII_WS_RE = re.compile(r"[ \t\r\n]+")
_MAX_AREA_MAPPINGS = 256


def _safe_repr(value: str, limit: int = 80) -> str:
    rendered = ascii(value)
    if len(rendered) > limit:
        return rendered[: limit - 3] + "..."
    return rendered


def _escape_workflow_cmd(text: str) -> str:
    return text.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def split_area_tokens(raw: str) -> list[str]:
    """Split GATE_AREA_SKIPPABLE on ASCII whitespace only so exotic whitespace fails validation."""
    stripped = raw.strip(" \t\r\n")
    if not stripped:
        return []
    return _ASCII_WS_RE.split(stripped)


def parse_area_skippable(tokens: object) -> tuple[dict[str, str], set[str], list[str]]:
    """Parse and strictly validate `<job_id>:<output_key>` tokens.

    Returns (area_map, seen_jobs_lower, errors). When any error is present, `area_map` is empty so
    an invalid configuration never excuses any skip.
    """
    if not isinstance(tokens, (list, tuple)):
        return {}, set(), ["area-skippable: must be a list of '<job_id>:<output_key>' tokens"]
    if len(tokens) > _MAX_AREA_MAPPINGS:
        return {}, set(), [f"area-skippable: too many entries ({len(tokens)} > {_MAX_AREA_MAPPINGS})"]
    area_map: dict[str, str] = {}
    seen_jobs_lower: set[str] = set()
    errors: list[str] = []
    for token in tokens:
        if not isinstance(token, str):
            errors.append(f"area-skippable: token must be a string, got {type(token).__name__}")
            continue
        if token.count(":") != 1:
            errors.append(f"area-skippable: invalid token {_safe_repr(token)} (expected '<job_id>:<output_key>')")
            continue
        job_id, output_key = token.split(":", 1)
        if not job_id or not output_key:
            errors.append(f"area-skippable: empty job id or output key in {_safe_repr(token)}")
            continue
        if not _IDENT_RE.fullmatch(job_id):
            errors.append(f"area-skippable: invalid job id {_safe_repr(job_id)}")
            continue
        if not _IDENT_RE.fullmatch(output_key):
            errors.append(f"area-skippable: invalid output key {_safe_repr(output_key)}")
            continue
        if output_key.lower() == "docs-only":
            errors.append(f"area-skippable: {job_id}: output key 'docs-only' cannot be used here (use GATE_SKIPPABLE)")
            continue
        folded_job = job_id.lower()
        if folded_job in seen_jobs_lower:
            errors.append(f"area-skippable: duplicate mapping for job {job_id}")
            continue
        seen_jobs_lower.add(folded_job)
        area_map[job_id] = output_key
    if errors:
        return {}, seen_jobs_lower, errors
    return area_map, seen_jobs_lower, []


def verdict(
    needs: dict,
    required: list[str],
    skippable: list[str],
    classifier: str,
    fork_skippable: list[str] | None = None,
    fork_pr: bool = False,
    area_skippable: Sequence[str] | None = None,
) -> tuple[list[str], list[str]]:
    """Returns (problems, notes). No problems means green."""
    problems: list[str] = []
    notes: list[str] = []
    for job in required:
        if job not in needs:
            problems.append(f"{job}: required but not in needs")
    area_map: dict[str, str] = {}
    seen_area_jobs: set[str] = set()
    has_area_config = area_skippable is not None and (
        not isinstance(area_skippable, (list, tuple)) or len(area_skippable) > 0
    )
    if has_area_config:
        area_map, seen_area_jobs, area_errors = parse_area_skippable(area_skippable)
        problems.extend(area_errors)
    fork_list = list(fork_skippable) if fork_skippable else []
    classifier_self_skip = False
    if skippable or has_area_config:
        if not classifier or classifier not in needs:
            problems.append("classifier: skippable jobs are named but the classifier job is not in needs")
    if classifier:
        folded_cls = classifier.lower()
        if (
            any(j.lower() == folded_cls for j in skippable)
            or folded_cls in seen_area_jobs
            or any(j.lower() == folded_cls for j in fork_list)
        ):
            classifier_self_skip = True
            problems.append(f"{classifier}: the classifier cannot skip itself")
            area_map = {}
    cls = needs.get(classifier) if classifier else None
    cls_dict = cls if isinstance(cls, dict) else None
    cls_result = cls_dict.get("result") if cls_dict is not None else None
    cls_ok = type(cls_result) is str and cls_result == "success"
    raw_outputs = cls_dict.get("outputs") if cls_dict is not None and cls_ok else None
    cls_outputs = raw_outputs if isinstance(raw_outputs, dict) else {}
    docs_only_val = cls_outputs.get("docs-only")
    skip_allowed = cls_ok and not classifier_self_skip and type(docs_only_val) is str and docs_only_val == "true"
    for job, info in needs.items():
        result = info.get("result") if isinstance(info, dict) else None
        if type(result) is str and result == "success":
            continue
        if type(result) is str and result == "skipped":
            if job in skippable and skip_allowed:
                reason = cls_outputs.get("reason", "")
                if not isinstance(reason, str):
                    reason = ""
                notes.append(f"{job}: skipped on purpose (docs only: {reason})")
                continue
            if job in area_map and cls_ok:
                area_key = area_map[job]
                area_val = cls_outputs.get(area_key)
                if type(area_val) is str and area_val == "false":
                    notes.append(f"{job}: skipped on purpose (area {area_key} unchanged)")
                    continue
            if fork_pr and job in fork_list and not (classifier and job.lower() == classifier.lower()):
                notes.append(f"{job}: skipped on purpose (a pull request from a fork has no token for it)")
                continue
        problems.append(f"{job}: {result}")
    return problems, notes


def main() -> int:
    raw = os.environ.get("GATE_NEEDS", "")
    try:
        if not raw.strip():
            raise ValueError("the `needs` input is empty; pass `needs: ${{ toJSON(needs) }}` from the calling job")
        needs = json.loads(raw)
        if not isinstance(needs, dict) or not needs:
            raise ValueError("the `needs` input must be a non-empty JSON object (`toJSON(needs)`)")
    except ValueError as err:
        print(f"::error title=ci-gate::cannot read the needs of this job: {_escape_workflow_cmd(str(err))}")
        return 1
    problems, notes = verdict(
        needs,
        os.environ.get("GATE_REQUIRED", "").split(),
        os.environ.get("GATE_SKIPPABLE", "").split(),
        os.environ.get("GATE_CLASSIFIER", "").strip(),
        os.environ.get("GATE_FORK_SKIPPABLE", "").split(),
        os.environ.get("GATE_FORK_PR", "").strip() == "true",
        split_area_tokens(os.environ.get("GATE_AREA_SKIPPABLE", "")),
    )
    for job, info in sorted(needs.items()):
        print(f"{job}: {info.get('result') if isinstance(info, dict) else info!r}")
    for note in notes:
        print(f"::notice title=ci-gate::{_escape_workflow_cmd(note)}")
    if problems:
        print("::error title=ci-gate::not green: " + _escape_workflow_cmd("; ".join(problems)))
        return 1
    print("every needed job passed or was deliberately skipped")
    return 0


if __name__ == "__main__":
    sys.exit(main())
