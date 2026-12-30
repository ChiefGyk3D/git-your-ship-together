# Versioning and deprecation

**What this is.** The Semantic Versioning, breaking-change, and deprecation policy
for GYST reusable workflows (`.github/workflows/*.yml`) and composite actions
(`.github/actions/*`). It defines what each release bump means, how long
deprecated interfaces stay alive before removal, and how SHA-pinned callers are
protected during upgrades.

## Why it exists

In early November 2026, GYST shipped 8 releases in 13 days, flipped defaults in
minor releases, and carried deprecated inputs without removal dates (captured in
the 2026-11-07 reviews, issues #301 and #302). Callers cannot evaluate a re-pin
quickly when a minor release might quietly break a workflow or when deprecated
inputs linger indefinitely with no removal schedule.

## Semantic versioning rules

GYST tags releases with annotated SemVer 2.0.0 tags of the form `vMAJOR.MINOR.PATCH`
(for example `v1.45.0`). Version tags are immutable by GitHub tag ruleset: a
mistaken tag is superseded by the next version, never moved or deleted.

| Bump | Tag shape | What belongs here | Expected caller impact on re-pin |
|---|---|---|---|
| **Patch** | `vX.Y.Z` | Bug fixes, diagnostic improvements, documentation fixes, hash-lock refreshes for existing supported runtimes, and internal hardening that preserve all existing caller contracts. | Safe drop-in re-pin; no caller workflow edits required. |
| **Minor** | `vX.Y.0` | Backward-compatible additions: new reusable workflows or composite actions, new optional inputs with non-breaking defaults, new outputs, opt-in capabilities (off by default), and newly announced deprecations that keep existing behavior working during the deprecation window. | Safe to re-pin without workflow edits; callers adopt new features or start migrating off deprecated inputs on their own schedule. |
| **Major (Breaking)** | `vX.0.0` | Any change that can break an existing caller on re-pin without an opt-in, including removals after a deprecation window has elapsed. | Caller workflow changes may be required; inspect `### Breaking` in [`CHANGELOG.md`](../../CHANGELOG.md) before re-pinning. |

### What counts as a breaking change

A change to a reusable workflow or composite action is **breaking** if it does any
of the following:

- **Removes or renames** a reusable workflow, composite action, `workflow_call`
  input, secret, or output.
- **Changes an input's type** or tightens input validation so previously valid
  caller values are rejected.
- **Adds a required input** (an input with `required: true` and no default), or
  removes the default from an existing `required: true` input so callers that
  previously omitted it now fail at workflow startup.
- **Raises a required permission** (adds a new permission or widens a `read`
  scope to `write` on a reusable workflow job), because GitHub Actions fails a
  caller at workflow startup when the caller's static `permissions:` block does
  not grant every permission the called workflow declares.
- **Flips a default** in a way that breaks existing callers without a documented
  opt-out or migration window (for example, turning on a stricter gate or
  switching a default execution mode that assumes new caller state).
- **Drops a supported runtime or distro floor** (for example, dropping a CPython
  version from [`.github/python-support.json`](../../.github/python-support.json)
  and tool locks, or removing a default distro image so callers pinning that
  runtime fail on re-pin).

**Security exception.** If an urgent security fix must tighten a trust boundary,
token scope, or default immediately to stop an active risk, it may ship without
waiting for a full deprecation window. In that case, the change is still marked
explicitly under `### Breaking` and `### Security` in
[`CHANGELOG.md`](../../CHANGELOG.md) with exact migration steps, and callers
remain insulated by their SHA pins until they choose to re-pin.

## Deprecation window and removal rules

Before removing a workflow, composite action, input, secret, or output, GYST
announces the deprecation and keeps the old interface working through a minimum
notice window:

- **Minimum deprecation window:** At least **2 minor releases** and at least
  **30 calendar days** (whichever is longer) between the release that announces
  the deprecation and the release that removes it. Requiring both a release
  count and a calendar floor ensures rapid release bursts (such as multiple
  minor releases in a single week) cannot shorten caller migration time below
  30 days.
- **Explicit removal target:** Every deprecation must state a concrete removal
  version (for example `remove in v2.0.0`) or calendar date (for example
  `remove after 2027-03-01`). Open-ended notices such as "will be removed" with
  no version or date are not allowed for new deprecations.
- **Two required places for the notice:**
  1. **`CHANGELOG.md` under `### Deprecated`.** Record the workflow or action
     name, the deprecated input/output/alias, the removal target (version or
     date), and the replacement or opt-out path. This heading matches the
     `Deprecated` category in
     [`scripts/changelog_fragments.py`](../../scripts/changelog_fragments.py).
  2. **The workflow or action definition.** State the deprecation, the removal
     target, and the replacement directly in the input's `description:` (and
     emit a non-failing `::notice::` or `::warning::` annotation at runtime when
     practical).
- **Documented opt-out or migration path:** Every deprecation and every default
  flip must document either an explicit opt-out input or a concrete before/after
  migration step in [`CHANGELOG.md`](../../CHANGELOG.md) and the corresponding
  workflow wiki page before removal.

### Standard `### Deprecated` entry format

```markdown
### Deprecated

- **`<workflow-or-action>` (`<input-or-alias>`).** Deprecated in `vX.Y.0`;
  remove in `vA.B.C` (or after `YYYY-MM-DD`). Use `<replacement>` (or set
  `<opt-out-input>: <value>` to keep the previous behavior).
```

### Existing legacy deprecations

Several deprecations predated this policy and currently appear in workflow
definitions without a removal version or date:

- [`python-ci.yml`](Workflow-python-ci.md): `doppler-project`, `doppler-config`,
  `doppler-identity-id`, `doppler-trusted-refs-only`, and secret `DOPPLER_TOKEN`
  (deprecated no-ops since Codecov moved to OIDC).
- [`security.yml`](Workflow-security.md): `semgrep-version` (deprecated because
  Semgrep is installed from `.github/requirements/semgrep.txt`).
- [`project-sync.yml`](Workflow-project-sync.md): `app-id` (deprecated in favor
  of `client-id`).
- [`python-docker-release.yml`](Workflow-python-docker-release.md): forwarding
  alias for [`container-release.yml`](Workflow-container-release.md).

None of these may be removed until an explicit removal target (version or date)
is announced in [`CHANGELOG.md`](../../CHANGELOG.md) and the minimum deprecation
window (at least 2 minor releases and 30 calendar days) has elapsed.

## How SHA-pinned callers are insulated

Every caller pins GYST workflows and composite actions to a full 40-character
commit SHA with a version comment:

```yaml
uses: ChiefGyk3D/git-your-ship-together/.github/workflows/python-ci.yml@<sha> # vX.Y.Z
```

Because GitHub Actions executes the immutable commit SHA rather than a moving
branch or tag, no GYST release (breaking or otherwise) changes a caller's
pipeline until the caller deliberately opens and merges a re-pin pull request.

When callers automate re-pins with [`repin.yml`](Workflow-repin.md) or
[`scripts/repin.sh`](Script-repin.md), the tool adds a second contract guard
before rewriting pins:

- It inspects each called workflow's `workflow_call.inputs` at both the old and
  new commits and compares them against the `with:` keys the caller passes.
- It **refuses automatic re-pin** by default (exits `5`, opens no pull request,
  and names every incompatible input; `repin.yml` never overrides this, while
  operators running `scripts/repin.sh` by hand can explicitly pass
  `--allow-input-changes`) whenever the new release **drops** an input the
  caller uses, **changes its type**, or **adds a newly required input** (an
  input that was absent or not `required: true` in the old release and is now
  `required: true` with no default) that the caller does not supply.
- When a release changes or removes the default of an existing input the caller
  does not set (including removing the default from an input that was already
  `required: true`, which `scripts/repin.sh` does not block as a newly required
  input), `repin` lists the default change as a note in the pull request body so
  the maintainer sees it during review.
- `repin.yml` and `scripts/repin.sh` never merge pull requests; the caller's own
  CI runs against the new pin before a human merges.

See [Releases and supply chain](Releases-and-supply-chain.md) for tag
immutability and signing, and [Contributing and developing](Contributing-and-developing.md)
for the release checklist.

## What this policy refuses to do

- It refuses silent breaking changes: removing inputs, raising required
  permissions, or flipping breaking defaults without a `CHANGELOG.md` entry and
  migration path.
- It refuses open-ended deprecations with no removal version or date.
- It refuses moving, deleting, or reusing a published `vX.Y.Z` tag.
