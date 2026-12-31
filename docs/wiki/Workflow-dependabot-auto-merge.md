# dependabot-auto-merge

**What it does.** On a Dependabot pull request, reads what the bump changes and queues the merge for when the required checks
pass, up to a size the caller chooses (`max-update-type`: patch, minor or major).

**Why it exists.** Three things already stand between a dependency bump and the default branch: the seven-day cooldown in
`dependabot.yml`, the `CI green` gate, and a required pull request. What was left was a human clicking merge on a patch bump that
all three had cleared. This workflow removes that click and nothing else.

## Jobs and trust boundaries

One job, `auto-merge`, with `contents: write` and `pull-requests: write`. A write permission on a pull-request trigger is
normally the shape to avoid. It is safe here because **the job never checks the pull request out**: it runs pinned actions and
the `gh` CLI against the API, so none of the proposed code executes beside the grant. `dependabot/fetch-metadata` verifies the
commits really are Dependabot's before reporting what they change, the job is gated on the pull request's author and
same-repository head, and GitHub gives a fork's pull request a read-only token and no secrets whatever the workflow asks for.
No `pull_request_target`, no checkout, no code.

A major bump, or a pull request whose update type Dependabot did not report, is left open with a notice. The decision **fails closed**:
an update type the workflow does not recognise is never merged, `gh pr merge --auto` pins the verified head commit with
`--match-head-commit`, and if a subsequent push makes a pull request ineligible (or fails metadata/token checks), any previously
queued auto-merge is turned back off with `--disable-auto`.

**Optional GitHub App for workflow updates.** When a Dependabot pull request touches `.github/workflows/` and falls behind the
base branch, GitHub refuses `enablePullRequestAutoMerge` with `GITHUB_TOKEN` because `GITHUB_TOKEN` cannot hold the `workflows`
permission. A caller may pass an optional GitHub App's `client-id` and `AUTO_MERGE_APP_PRIVATE_KEY` secret (never a PAT); the
workflow inspects the pull request's changed files with `GITHUB_TOKEN` and mints a one-hour repository-scoped installation token
(`contents: write`, `pull-requests: write`, `workflows: write`, revoked at job end) only when a verified bump within
`max-update-type` touches `.github/workflows/`. On a `pull_request` trigger from Dependabot, store `AUTO_MERGE_APP_PRIVATE_KEY`
under Dependabot secrets rather than Actions secrets. Callers that omit both stay unchanged on `GITHUB_TOKEN`.

## A minimal caller

```yaml
name: Dependabot auto-merge
on: pull_request

permissions:
  contents: read

concurrency:
  group: ${{ github.workflow }}-${{ github.event.pull_request.number || github.ref }}
  cancel-in-progress: false

jobs:
  auto-merge:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/dependabot-auto-merge.yml@<sha> # vX.Y.Z
    permissions:
      contents: write        # enable auto-merge on the pull request
      pull-requests: write   # read its Dependabot metadata
```

The reusable `auto-merge` job also declares its own per-pull-request concurrency group (`gyst-dependabot-auto-merge-...`,
`cancel-in-progress: false`) and re-checks the live head SHA before disabling auto-merge, so a delayed older run cannot revoke a
newer run's authorization and an in-progress cleanup is not cancelled before finishing (callers must not reuse the
`gyst-dependabot-auto-merge-...` group name).

Two repository settings must be on or nothing happens: **Allow auto-merge** (`gh api -X PATCH repos/OWNER/REPO -F
allow_auto_merge=true`) and a required status check for the merge to wait on. Both are in the baseline and the audit checks
`auto-merge-enabled`. Squash is the default method because a repository that requires linear history refuses a merge commit. The
default egress list is not measured from a run of this workflow, only taken from the GitHub subset of the CI measurement, so it
defaults to `audit` until a real Dependabot bump confirms it.

<!-- inputs -->

## What it refuses to do

It never merges a major bump by default, never merges something it could not classify, never mints the optional GitHub App token
for pull requests that do not touch `.github/workflows/`, never accepts a personal access token, and never checks out or runs a
pull request.
