# node-typecheck

**What it does.** Installs a Node project's locked dependencies with install scripts off and runs the project's own TypeScript
compiler over it. It is read-only and holds no secret.

**Why it exists.** A repository whose only Node code is a small module (an editor pane, a tooling script) does not need a full
language CI, but it does need its types checked on every pull request. The check is the same for any such repository, and
a merge watcher can accept a reusable workflow pinned by commit where it cannot read inline `npm` steps, so it lives here.

## What it runs

Two commands, in this order, from `working-directory`:

```
npm ci --ignore-scripts --no-audit --no-fund
npx --no-install tsc -p .
```

They are not inputs. A caller cannot hand this workflow a command, so a pinned `uses:` of it is a unit that can be reviewed once.
`npm ci` installs exactly what the lockfile says, with its integrity hashes, and runs no lifecycle script. `--no-install` makes a
missing compiler a failure instead of a download, so `typescript` has to be in the lockfile.

## What fails the job

1. `egress-policy` that is not exactly `audit` or `block`.
2. A `working-directory` that is absolute, has a `..` segment, starts with `-` or uses a character outside letters, digits,
   `.`, `_`, `-` and `/`; a `node-version` that is not digits and dots.
3. A missing or out-of-date lockfile (`npm ci` refuses), a dependency that resolves outside `registry.npmjs.org`, or a type error.

## The egress list

Fixed, with no extension input: `github.com` and `api.github.com` for the checkout, `registry.npmjs.org` for `npm ci`, and the
runner's results receiver. Node itself comes from the GitHub-hosted image's tool cache (`actions/setup-node` with
`package-manager-cache: false`), so `node-version` must be a version the image carries; one that needs a download is blocked
and the job fails instead of widening the list.

## A minimal caller

```yaml
jobs:
  typecheck:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/node-typecheck.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
    with:
      working-directory: mods/claude-fafo
```

Add the job to the `needs` of your own `CI green` gate.

<!-- inputs -->

## What it refuses to do

- It runs no command a caller supplies: there is no input that reaches a shell line, only the two fixed commands above.
- It runs no install script (`--ignore-scripts`) and never fetches a compiler that is not in the lockfile (`--no-install`).
- It allows no host beyond `github.com`, `api.github.com`, `registry.npmjs.org` and the results receiver, and has no input to add one.
- It accepts no working directory that is absolute, climbs with `..` or holds characters outside letters, digits, `.`, `_`, `-` and `/`.
- It holds no secret and no token beyond the read-only `contents: read` job token, and the checkout does not persist it.
