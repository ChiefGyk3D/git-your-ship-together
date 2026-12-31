# tofu-ci

**What it does.** CI for infrastructure as code (OpenTofu or Terraform): `fmt -check`, `validate` with no backend, tflint and a
Trivy configuration scan on every push and pull request, none of which needs a cloud credential; two opt-in legs that need none
either, **`tofu test`** for tests that mock their providers and **`opa test`** for Rego policies kept beside the configuration;
a **plan** on the default branch only, with credentials through the Doppler gate; the same **`CI green`** gate. **Nothing
applies, ever.**

**Why it exists.** A repository with Terraform wants the checks that need no credential on every pull request and the one that
needs a credential on a trusted ref only. The first consumer's modules use the AWS provider and an `aws_region` data source,
so `plan` cannot run on a pull request even with no state; that measurement rewrote the roadmap item from "plan on pull
requests" to this shape. The second consumer, Clouds-Against-Humanity, carried its own `tofu test` loop and needed a place to
test a Spacelift push policy; both are the same job in every repository with tests or policies, so they live here now.

## Jobs and trust boundaries

| Job | Holds | Notes |
|---|---|---|
| `fmt`, `validate`, `tflint`, `trivy`, `workflow-lint` | `contents: read` | No credential. OpenTofu and tflint are downloaded at a pinned version and sha256 |
| `test` (with `test: true`) | `contents: read` | `init -backend=false`, then `tofu test`, in each directory. No credential, so a test that reaches a real provider fails here; that is what `mock_provider` is for |
| `policy` (with `policy-directories`) | `contents: read` | `opa fmt --list --fail`, `opa check --strict` and `opa test` in each policy directory. OPA is downloaded at a pinned version and sha256 |
| `plan` | `contents: read`, `id-token: write` | Runs only on a push to the default branch, a version tag (vN.N.N) or a schedule; fetches the Doppler config's secrets into the environment and runs `plan-command`. The one place in this workflow a secret exists |
| `ci-green` | none | Needs all of the above |

## A minimal caller

```yaml
jobs:
  tofu:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/tofu-ci.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
      pull-requests: read
      id-token: write   # the plan job's Doppler fetch, off pull requests only
    secrets:
      DOPPLER_TOKEN: ${{ secrets.DOPPLER_TOKEN }}   # optional fallback; unset means OIDC only
    with:
      directories: infra/terraform/examples/ecs-fargate
      test: true                      # only when the tests use mock_provider
      policy-directories: policies    # Rego plus its _test.rego files
      plan-command: |
        cd infra/terraform/examples/ecs-fargate
        tofu init -input=false && tofu plan -input=false
      egress-policy: block
      extra-allowed-endpoints: registry.terraform.io:443 sts.amazonaws.com:443
      doppler-project: ci
      doppler-config: ci
      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}
```

`binary: terraform` uses the Terraform the runner image ships instead of downloading OpenTofu. A provider registry or a
cloud API your plan reaches goes in `extra-allowed-endpoints`. A plan that needs a credential means the Doppler `ci`
config (or your own) holds a read-only role for it; the maintainer's first consumer still needed that role in Doppler
before `plan-command` was set. Right after checkout, the always-required `fmt` job runs an inlined byte-for-byte copy
of `scripts/check-claude-gitlinks.sh` (`claude-gitlink-check: true` by default; set `require-claude-worktrees-ignore: true`
to also require `.claude/worktrees/` in a repository `.gitignore`).

<!-- inputs -->

## Choosing the runner

`runs-on` is a JSON string that every job reads through `fromJSON(inputs.runs-on)`, because `runs-on` takes a string, an
array or an object: `'"ubuntu-latest"'` (the default), `'["self-hosted","linux"]'` or `'{"group":"my-group","labels":["linux"]}'`.
Invalid JSON fails the job at expression time. `allow-self-hosted` (default `false`) is the caller's attestation that a
self-hosted runner is ephemeral, one job per VM, and isolated from secrets and the network. Without it, a step right after harden-runner in every
job fails on any runner that is not GitHub-hosted. With it, a self-hosted runner still takes only `push`, `schedule`,
`workflow_dispatch`, `release` and same-repository `pull_request` events.

## Skipping the tests on a docs-only pull request

Set `skip-docs-only: true` (off by default) and a pull request that changes only `*.md` or `docs/**/*.md` leaves the `test-dirs`
and `test` jobs out; format, validate, tflint, Trivy, policy and workflow lint still run, and `CI green` still fails on any
failed job. The `never-skip-patterns` default (`**/*.tf`, `**/*.tfvars`, `**/*.hcl`, `**/*.lock`) keeps every Terraform and lock
file on the run list, even when `docs-only-patterns` names it. Every caller grants `pull-requests: read` in its `permissions:`, whether or not it sets this input, because a
reusable job cannot exceed the caller's grant. The classifier reads the changed files with it. See [Docs-only fast path](Docs-only-fast-path.md).

## What it refuses to do

It never applies, never plans on a pull request, and never lets a pull request's code run beside the plan's credentials.
`test` is off by default for the same reason: switching it on is the caller saying its tests need nothing the job does not
have.
