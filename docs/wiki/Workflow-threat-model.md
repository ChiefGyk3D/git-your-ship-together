# threat-model

**What it does.** Checks that a repository with AI components keeps an OWASP Threat Dragon model, and that the model moves when the
AI surface moves. It reads the model files and, on a pull request, the list of changed files. It writes nothing and holds only
`contents: read`.

**Why it exists.** A prompt, a tool config or a model integration can change with no one asking whether the threat model still holds.
Process alone loses that. A red check does not. It pairs with the `threat-model` step in
[Scrum Around and Find Out](https://github.com/ChiefGyk3D/scrum-around-and-find-out), which requires the model (or a stated reason
there is none) before AI-facing work is built; this workflow is the half that checks the file.

## The two checks

| Check | When | Fails on |
|---|---|---|
| The model | Every run | Invalid v2 model, duplicate IDs, a flow to a missing cell, no trust boundary, no flow, no threat, invalid severity or status, `TBD` severity on an `Open` or `Mitigated` threat, missing mitigation text on a `Mitigated` threat, a stale `threatTop`, missing required topics or taxonomy tags, or an `Open` threat at or above `fail-on-open-severity` |
| The change | Pull requests, when `ai-paths` is set | A changed file matches `ai-paths`, no changed file matches `model-glob`, and the description has no `threat-model: n/a - <reason>` line |

## A minimal caller

```yaml
on:
  push: { branches: [main] }
  pull_request:

jobs:
  threat-model:
    uses: ChiefGyk3D/git-your-ship-together/.github/workflows/threat-model.yml@<sha> # vX.Y.Z
    permissions:
      contents: read
    with:
      ai-paths: |
        prompts/**
        **/mcp*.json
      required-topics: prompt injection, data leakage, tool abuse
```

Author the model in Threat Dragon (the desktop app or the web app), save it as `docs/threat-model/<name>.threat-dragon.json`, and
commit it. The first run tells you what the file still lacks.

## Model paths and coverage

Keep each model at or below 5 MiB. The validator rejects duplicate JSON keys at any depth. Use repository-relative
patterns without `..`. Each matching path component must be a regular file or directory. A symlink encountered
during expansion fails the check, even when `require-model` is false.

All `model-glob` patterns share the same limits. The validator searches up to 32 directories deep below the
repository root, examines up to 10,000 directory entries and queues up to 20,000 pairs of directory and
remaining pattern in total. Repeated scans and skipped entries count toward the entry limit. Exceeding any
limit fails the check even when `require-model` is false. Narrow broad patterns such as `**/*.json` to the
directory that holds your models.

Only `Mitigated` threats require nonblank `mitigation` text to pass model validation. An `Open` threat can leave
it blank and still count toward topic and taxonomy coverage. A `NotApplicable` threat can use `TBD` severity
and leave `mitigation` blank, but it counts toward coverage only with a written reason in `mitigation`.

`required-topics` looks for each comma-separated phrase within a single threat's title, type, description or
mitigation, ignoring case.

Set `require-taxonomy: STRIDE, ATLAS, LLM` to check all three, or select a subset. Separate names with commas or
newlines. Names and tags are case-insensitive. Different threats across the selected files can provide coverage.
The default leaves taxonomy checks off.

| Name | What counts |
|---|---|
| `STRIDE` | A threat type of Spoofing, Tampering, Repudiation, Information Disclosure, Denial of Service, or Elevation of Privilege |
| `ATLAS` | A MITRE ATLAS technique or subtechnique tag such as `AML.T0051` or `AML.T0051.001` |
| `LLM` | An OWASP LLM tag from `LLM01` through `LLM10` |

The validator checks ATLAS and LLM tag syntax in the title, type, description, or mitigation. Reviewers verify that
the tags describe the threat and that each justification fits the system.

<!-- inputs -->

## What it refuses to do

It writes nothing, comments on nothing and holds no secret. It also cannot tell that the model is true of the running system or that an edit to it is a good one. The `n/a` line is written by the
pull request's author, so it is a recorded decision for the reviewer to read, not a control the author cannot bypass. Reading the
model is still a person's job; this makes skipping it visible.

## Why the script is inline

A reusable workflow cannot check out its own repository, so the validator lives in the workflow file. `tests/test_threat_model.py`
extracts that exact text and runs it against models and throwaway git repositories, and a mutation of any rule turns a test red.
