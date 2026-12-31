# Exit codes

**What this is.** The exit-code convention shared by GYST and SAFO (`errors.py`),
every script in [`scripts/`](../../scripts) with its verified exit codes, and the
explicit exceptions where a tool assigns a different meaning to a code.

## Why it exists

Automation, CI jobs, and wrapper scripts branch on exit codes without parsing
human-readable prose. The most expensive mistake a check can make is folding
"we could not verify this" into "it passed" or silently into the same bucket as
a confirmed failure:

- Treating an unreadable API response or bad configuration as `0` hides broken
  credentials and lets drift slip through.
- Treating a known exception or busy signal as a generic `1` hides whether the
  caller should fix drift, fix a token, or retry later.

Writing the standard convention and its exceptions in one place keeps callers
from guessing when they inspect `$?`.

## The standard convention

Across GYST (starting with [`scripts/audit_baseline.py`](../../scripts/audit_baseline.py))
and SAFO (`errors.py`), checks and auditors follow a three-code contract:

| Code | Name | Meaning | Caller action |
|---|---|---|---|
| `0` | `OK` / `PASS` | Every check passed, or the requested action succeeded with no drift or unverified state. | Continue. |
| `1` | `FAIL` / drift | At least one check failed, drift was found, or a runtime action failed. | Fix the failing setting, file, or run. |
| `2` | `UNKNOWN` / usage | No confirmed `FAIL`, but the state could not be verified (for example, an API 403/404, missing permission, rate limit, or deadline), or the invocation itself was invalid (bad CLI flags or bad configuration). | Fix the token, configuration, or invocation; never treat `2` as `PASS`. |

When a run produces both `FAIL` and `UNKNOWN` results (as in
`scripts/audit_baseline.py`), `1` takes precedence over `2` so confirmed drift is
never masked by an unreadable check elsewhere in the run.

Standard Python `argparse` errors also exit `2`, which aligns CLI usage errors
with the third bucket rather than conflating them with confirmed drift (`1`).

## Named exceptions in SAFO

Two SAFO tools intentionally diverge from the `0` / `1` / `2` convention and must
be handled according to their own contracts:

| Tool | Code | How it differs from the standard convention |
|---|---|---|
| SAFO `ship.py` | `1` | Reuses exit code `1` with a workflow-specific meaning distinct from the `audit_baseline.py` / `errors.py` drift/FAIL convention. Callers wrapping `ship.py` must read its own command contract rather than assuming `1` means baseline drift. |
| SAFO `ratebudget` | `75` | Uses BSD `EX_TEMPFAIL` (`75`) to signal **busy / rate-limited**, not down or failed. Callers should treat `75` as a temporary refusal and retry or wait rather than alerting on an outage. |

## Named exceptions in GYST

Most scripts in [`scripts/`](../../scripts) follow `0` / `1` / `2` (or binary
`0` / `1` for simple pass/fail gates, with `2` from `argparse` on bad CLI flags).
Four scripts in GYST diverge deliberately:

| Script | Codes | Why it differs |
|---|---|---|
| [`scripts/wait-ci.sh`](../../scripts/wait-ci.sh) | `0`..`7`, `64` | CI watcher needs callers (workflows and merge automation) to distinguish gate failure (`1`), timeout/missing check (`2`), hung run (`3`), head moved (`4`), queued in merge queue/auto-merge (`5`), other non-gate check red (`6`), merge conflict (`7`), and bad usage (`64`, BSD `EX_USAGE`). Full table in [wait-ci](Action-wait-ci.md#exit-codes). |
| [`scripts/repin.sh`](../../scripts/repin.sh) | `0`, `1`, `3`, `4`, `5`, `10`, `11`, `64` | Separates routine operational states (`10` pins behind in `status`, `11` literal copies of the old SHA still outside workflows after `apply`/`pr`) from safety refusals (`3` non-canonical pin/downgrade/dirty tree, `4` pin-only guard tripped, `5` incompatible workflow input change), general errors (`1`), and bad usage (`64`, BSD `EX_USAGE`). Details in [repin](Script-repin.md). |
| [`scripts/trivy_sarif_summary.py`](../../scripts/trivy_sarif_summary.py) | `0` only | Runs only in a post-failure diagnostic step (`container-release.yml`). It always exits `0` even on missing, oversized, or malformed SARIF so it can never mask or alter the Trivy scan's own verdict. |
| [`scripts/classify_changes.py`](../../scripts/classify_changes.py) | `0`, `1` | Exits `1` only on invalid caller pattern configuration (`CC_PATTERNS` / `CC_NEVER_SKIP`). On API or file-count verification errors it warns, writes `docs-only=false` (fail closed, so every job runs), and exits `0`. |

One additional nuance: [`scripts/check_pin_comments.py`](../../scripts/check_pin_comments.py)
distinguishes `FAIL` from `UNVERIFIED` in its output and fails closed on
`UNVERIFIED` by default (`--unverified fail`), but returns `1` for both and
reserves `2` for CLI usage errors.

## Every script in GYST

Every script currently under [`scripts/`](../../scripts), verified against its
implementation:

| Script | `0` | `1` | `2` | Other codes |
|---|---|---|---|---|
| [`scripts/audit_baseline.py`](../../scripts/audit_baseline.py) | Every check `PASS` (or no `FAIL` with `--allow-unknown`, or `--expiring` report) | At least one `FAIL`, or startup error (no token, bad `--owner-token`) | No `FAIL`, at least one `UNKNOWN` (unless `--allow-unknown`), or `argparse` usage error | None |
| [`scripts/audit_locks.py`](../../scripts/audit_locks.py) | Every lockfile parsed and passed `pip-audit` | No lockfile passed, invalid/unreadable lockfile, or any `pip-audit` batch failed | None | None |
| [`scripts/base_image_digest.py`](../../scripts/base_image_digest.py) | `list`: valid digest pins printed; `diff`: current digest fixes no vulnerability | `list`: unreadable Dockerfile, unpinned/invalid `FROM`, or no external pin; `diff`: unreadable report or bump fixes a vulnerability | `argparse` usage error | None |
| [`scripts/check_linked_issue.py`](../../scripts/check_linked_issue.py) | Valid issue link found in title or body (outside comments and code spans), or repository/bot author is exempt | No valid issue link found (including self-reference-only pull requests) | Invalid configuration (`EXEMPT_AUTHORS`, `EXEMPT_REPOS`, `ALLOW_JIRA`), malformed event metadata (`PR_REPO`, `PR_NUMBER`), or oversized/NUL-containing input | None |
| [`scripts/check_pin_comments.py`](../../scripts/check_pin_comments.py) | Every SHA-pinned `uses:` matches its `# vX.Y.Z` tag (or only `UNVERIFIED` with `--unverified warn`) | Any `FAIL` (missing comment, unknown tag, mismatch, unreadable file, no workflow files) or any `UNVERIFIED` under default `--unverified fail` | CLI usage error (`--root` not a directory, invalid `--api-base`, bad flags) | None |
| [`scripts/check_pr_title.py`](../../scripts/check_pr_title.py) | Title matches `PATTERN` or an `ALLOW_PREFIXES` entry | Title exceeds `MAX_LENGTH` or does not match `PATTERN` | Invalid configuration (`MAX_LENGTH`, `PATTERN` > 4096 chars, invalid regex) or regex timeout (0.25 s) | None |
| [`scripts/check_token_drift.py`](../../scripts/check_token_drift.py) | Vendored file matches lock (and live source with `--check-live`), or drift only under `--advisory` | Malformed/unreadable lock, expectation mismatch, API/network error, or drift (without `--advisory`) | CLI usage error (`--root`, missing `--lock`, `--source-ref` without `--check-live`) | None |
| [`scripts/check_vendored_drift.py`](../../scripts/check_vendored_drift.py) | Every lock matches its vendored file, pinned generators/outputs, and optional generator `--check` exited `0` | Missing lock list, malformed/duplicate lock, unknown keys, hash mismatch, symlink/non-regular output, or generator `--check` failed/timed out | CLI usage error (`--root` not a directory, bad flags) | None |
| [`scripts/ci_gate.py`](../../scripts/ci_gate.py) | Every needed job concluded `success` or matched an authorized skip | Missing/invalid `GATE_NEEDS`, invalid skip/classifier config, missing required job, unauthorized skip, or failed/`cancelled` job | None | None |
| [`scripts/classify_changes.py`](../../scripts/classify_changes.py) | Classified (non-PR events and API/count errors fail closed via `docs-only=false`) | Invalid `CC_PATTERNS` or `CC_NEVER_SKIP` glob syntax | None | None |
| [`scripts/credential_schedule.py`](../../scripts/credential_schedule.py) | Schedule valid and due reminders processed | Invalid/unreadable schedule YAML, policy error, or `gh issue` failure | None | None |
| [`scripts/doppler-ci-set.sh`](../../scripts/doppler-ci-set.sh) | Secret written to every target Doppler project/config | Unreadable/empty `--from-file`, empty/mismatched confirmation, or `doppler secrets set` failure | Usage error (missing arguments or invalid secret name) | None |
| [`scripts/fetch-release.sh`](../../scripts/fetch-release.sh) (`fetch_release`) | Downloaded and matched pinned 64-hex SHA-256 | Temp file error, SHA-256 mismatch (fatal, never retried), or download failed after retries/budget | Bad arguments (non-HTTPS URL, empty output path, or missing/malformed 64-hex SHA-256) | None |
| [`scripts/fleet_status.py`](../../scripts/fleet_status.py) | Report written (unreadable per-repo fields marked `n/a`) | Invalid `--owner` or `--max-requests < 1`, or fatal API failure before report (cannot read latest GYST tag or repo list) | Stopped by GitHub API rate limit or `--max-requests` cap (no report written), or `argparse` usage error | None |
| [`scripts/gen_wiki.py`](../../scripts/gen_wiki.py) | Wiki rendered cleanly, or `--check` confirmed wiki output and README tables, count heading, and caller examples are current | `WikiError` (broken link, missing marker/page/tags, README drift) or `--check` detected stale output | CLI usage error (missing `--out` without `--check`, bad flags) | None |
| [`scripts/gitleaks_findings.py`](../../scripts/gitleaks_findings.py) | Safe location fields printed (up to 100 findings) | Non-JSON or non-list input (uncaught exception) | None | None |
| [`scripts/new-repo.sh`](../../scripts/new-repo.sh) | Dry-run completed or repository onboarded | Validation or explicit error (`die`) | Usage printed (`-h`/`--help` or missing `OWNER/NAME`) | Propagated non-zero exit status from an unhandled failed subprocess (`gh`, `git`, `python3`, etc.) under `set -euo pipefail` (for example, `2` or `128`) |
| [`scripts/parallel_ci_gate.py`](../../scripts/parallel_ci_gate.py) | Every needed job concluded `success` or was in `DELIBERATE` / `--deliberate` | Invalid/empty `NEEDS`, invalid/empty `EXPECTED` (when set) or a job named by `EXPECTED` missing from `NEEDS`, invalid/unused/duplicate `DELIBERATE` or `--deliberate`, or failed/unexcused-skipped job | `argparse` usage error | None |
| [`scripts/parallel_ci_plan.py`](../../scripts/parallel_ci_plan.py) | Inputs valid and matrix written to `--output` (bad/empty diff fails closed to all jobs) | Invalid input (`PlanError`) or output value containing a line break | `argparse` usage error | None |
| [`scripts/python_support.py`](../../scripts/python_support.py) | No listed CPython version or grace period has expired | At least one version past `security_end` or lapsed grace period | `argparse` usage error | None |
| [`scripts/repin.sh`](../../scripts/repin.sh) | Done or already current | General/API error (bad tag, `gh` error, `mktemp` failure) | Not used | `3` refused, `4` pin-only check failed, `5` input change, `10` pins behind (`status`), `11` literal old-SHA copies remain, `64` bad usage |
| [`scripts/run_markdown_lint.py`](../../scripts/run_markdown_lint.py) | All matched Markdown files passed, or findings were reported with `--fail-on-findings false` and zero errors | Confirmed Markdown lint findings with `--fail-on-findings true` and zero errors | Invalid input/config/glob, symlink/FIFO/escape/oversize file, empty match, timeout, oversize output, or unexpected `rumdl` exit status (takes precedence over `1` and fails even when `--fail-on-findings false`) | None |
| [`scripts/semgrep_findings.py`](../../scripts/semgrep_findings.py) | Redacted JSON written and safe location fields printed (up to 100 findings) | Non-JSON or non-object SARIF input (uncaught exception) | None | None |
| [`scripts/stale_actions.py`](../../scripts/stale_actions.py) | Scan and lookups completed cleanly, and either no action is behind or `--fail-on-stale` is off | Scan and all lookups completed cleanly, at least one SHA-pinned action is behind its latest release, and `--fail-on-stale` is set | CLI usage error, scan error (no workflow files, symlink/FIFO/escape/unreadable/oversize file), summary write error, or any unverified API lookup (network/timeout/401/403/429/5xx/redirect/malformed response/budget exhausted); takes precedence over `1` | None |
| [`scripts/tool_locks.py`](../../scripts/tool_locks.py) | Workflow locks match `.github/requirements/*.txt` (or updated in place) | `--check` found drift, missing binary wheel, or missing workflow `REQUIREMENTS` block | None | None |
| [`scripts/trivy_sarif_summary.py`](../../scripts/trivy_sarif_summary.py) | Always `0` (diagnostic never alters scan verdict) | Never | Never | None |
| [`scripts/upstream_sync.py`](../../scripts/upstream_sync.py) | Subcommand succeeded | `SyncError`, open PR blocking branch (`no-open-prs`), unsafe leftover branch (`leftover`), or tag moved (`recheck`) | `argparse` usage error | None |
| [`scripts/verify_main.py`](../../scripts/verify_main.py) | Phase (`assess`, `dispatch`, `confirm`) succeeded | `Failure` or `ApiError` (red required check, missing/running check after wait, API error) | CLI usage error (`parser.error`) | None |
| [`scripts/wait-ci.sh`](../../scripts/wait-ci.sh) | Green (and merged with `--merge`) | Red gate, control char in check name, merge blocked, unreadable head, or PR unreadable after merge | Timeout or missing required check | `3` hung, `4` head moved, `5` queued, `6` other checks red, `7` conflict (`--pr`), `64` bad usage |
| [`scripts/wiki_build.py`](../../scripts/wiki_build.py) | Wiki built cleanly, or `--check` confirmed source docs (and `--out` when set) match with zero drift | `WikiError` (broken/disallowed link, invalid config/filename, symlink/FIFO/traversal/oversize refusal, or `--check` drift) | `argparse` CLI usage error (missing `--out` without `--check`, bad flags) | None |

## Rules for new scripts

- Default to `0` (ok/pass), `1` (FAIL/drift), and `2` (UNKNOWN/unverifiable/usage)
  so callers can tell confirmed drift apart from unreadable state or bad flags.
- Never return `0` when a check could not read the state it was asked to verify
  (unless the script's explicit contract is a fail-closed classifier or a
  best-effort diagnostic whose exit code is ignored by design).
- If a script needs additional domain exit codes (like `wait-ci.sh`, `repin.sh`,
  or `ratebudget`), document every code in the script header and add it to this
  page in the same pull request.
