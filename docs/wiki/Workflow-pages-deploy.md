# pages-deploy

**What it does.** Builds a static site with a command you supply, on every event, and deploys it to a Cloudflare Pages project with a
pinned `wrangler` from a push or manual run of the default branch or a version tag. The Cloudflare token and account id are fetched from
Doppler over the job's own OIDC identity and reach one step, the `wrangler` deploy. Nothing is stored in a workflow file or a GitHub
secret. An optional last job checks that the live URL serves the deployed content.

**Why it exists.** The blog, the Reach Around site and the Renegade Penguin site each carried their own copy of the same deploy, with the
same care taken (build before secrets, one step holds the token, pinned wrangler) and the same chance of one copy drifting. This is that
deploy, held by tests.

## Jobs and trust boundaries

| Job | Holds | Notes |
|---|---|---|
| `build` | `contents: read`, no OIDC token, no secret | Runs your install and build commands on every event, including a pull request. Uploads the output directory only when the deploy will run, with a digest of its files |
| `deploy` | `contents: read`, `id-token: write` | Never on a pull request, only on a push or manual run of the default branch or a `v` tag. Runs none of your commands. Installs the pinned `wrangler`, re-checks the build against the digest, then fetches the credentials, then deploys. Fixed concurrency group `pages-deploy`: queues behind a running deployment, never cancels one |
| `verify` | `contents: read` | Only when `verify-url` is set and the deploy succeeded. Fetches the URL a bounded number of times until the body contains `verify-grep`, then fails the job |

The build and the credentials are in different jobs on purpose. A job that holds `id-token: write` has the request URL and token for a
GitHub-signed JWT in the environment of every step, so a build command running there could exchange it with Doppler itself.

## Order inside the deploy job

1. Validate the inputs it uses (project name, branch, `wrangler` version and integrity).
2. For a tag only: a full checkout, and a step that fails the job unless the tagged commit is proven to be in the default branch's history (a missing ref, a shallow history or a git error all stop it). Nothing in the checkout is run. The wrangler install runs from a clean directory under `RUNNER_TEMP` with two separate empty npm config files and the public registry named, so a committed `.npmrc` cannot steer it.
3. Install `wrangler` and all transitive dependencies from the inlined lockfile (`.github/npm/wrangler/package-lock.json`) with `npm ci --ignore-scripts --no-audit --no-fund`, after verifying `wrangler-version` and `wrangler-integrity` match the lockfile. No credential exists yet. Never `npx` and never ad-hoc `npm install`.
4. Download the build to the runner's temp directory and compare its digest with the one the build job recorded.
5. Decide how to authenticate (the same script as `.github/actions/doppler-secrets`: trusted refs only), then fetch from Doppler. The values are masked step outputs, never environment variables for the rest of the job.
6. `wrangler pages deploy`, run from the temp directory so a `wrangler.toml` in the repository cannot steer it. This is the one step that reads the token. A missing credential fails the job; the step never skips.

## A minimal caller

```yaml
on:
  push: { branches: [main] }
  pull_request:
  workflow_dispatch:

permissions:
  contents: read

jobs:
  site:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/pages-deploy.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
      id-token: write      # the deploy job only: the Doppler OIDC fetch
    with:
      project-name: my-site
      build-command: hugo --minify
      output-dir: public
      doppler-project: my-site
      doppler-config: ci
      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}
      verify-url: https://my-site.pages.dev/
      verify-grep: ${{ github.sha }}
```

Put a gate such as `CI green` over this job in your own workflow; a skipped deploy (a pull request) counts as skipped.

## What you set up once

- A Cloudflare Pages project named `project-name`. This workflow does not create it.
- A Doppler config that holds exactly `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID`. The action reads the whole config, so a dedicated
  CI config is the least privilege. The token needs Account, Cloudflare Pages, Edit and nothing else.
- A Doppler Service Account Identity trusted for your repository, its UUID in a repository variable.

## Public build variables

`build-env` is a JSON object of public values for the build, for example `{"HUGO_PARAMS_ENVIRONMENT":"staging"}`. They come from your own
workflow, not from Doppler: the build job has no Doppler access, because that would need the OIDC grant. Do not put a secret in it.

## The egress lists

`egress-policy` defaults to `audit`, as in the other workflows whose build hosts cannot be listed in advance (the artifact transfer uses a
blob host whose name varies per run). The lists for `block` are separate: `allowed-endpoints` plus `extra-allowed-endpoints` for the build job,
`deploy-allowed-endpoints` for the deploy job (nothing from the build's list reaches it), and `verify-allowed-endpoints` for the verify job,
where you add the host of `verify-url`. The defaults have not been measured against a caller.

<!-- inputs -->

## What it refuses to do

- It never deploys from a pull request, whatever `deploy` says, and never from a branch that is not the default branch or a tag that is not `v` plus a version.
- It never runs a command you supply in the job that holds the OIDC grant or the Cloudflare token.
- It never fetches credentials on an untrusted ref; a deploy that reaches the fetch on one fails.
- It never installs an unpinned `wrangler`, never runs `npx` or ad-hoc `npm install`, and installs `wrangler` and every transitive package from the hash-pinned lockfile (`.github/npm/wrangler/package-lock.json`) with `npm ci --ignore-scripts` before any credential exists.
- It never passes the token to any step but the deploy, never writes it to the environment, an output or a summary, and never deploys a build that differs from the one the build job recorded.
- It never follows a symbolic link in the output directory, and never deploys an empty or missing one.
