#!/usr/bin/env bash
# Adopt a repository into the shared workflows and the baseline, or start a
# new one. Reads the repository as it is, writes the caller workflows from
# what it finds, commits them on a branch, pushes over SSH, opens the pull
# request, applies every BASELINE.md setting through the API, and appends
# the repository to baseline/repos.txt for the audit to confirm.
#
#   scripts/new-repo.sh OWNER/NAME [--path DIR]
#                       [--language|--lang python|bash|tofu|arduino|pages]...
#                       [--container|--no-container] [--package|--no-package]
#                       [--pypi] [--doppler-identity UUID] [--pin vX.Y.Z]
#                       [--dry-run --out DIR [--sha SHA]]
#
# What it reads: pyproject.toml, requirements*.txt, ruff and mypy config,
# the Dockerfile, the shell scripts and their indent, *.tf modules, *.ino
# sketches, hugo.toml, a yamllint config, an ansible/ directory, and the
# workflows already there (a PyPI publish step there turns PyPI on; the rest
# are replaced and listed in the pull request).
# What it asks a person for: the Doppler service account and identity, which
# are made in the Doppler dashboard; pass --doppler-identity once you have
# the UUID and the variable is set, or run again with just that flag.
#
# --dry-run writes the files under --out and prints the settings it would
# apply, touching neither GitHub nor the repository's git history. That is
# what tests/test_new_repo.py runs.
#
# Needs: gh (authenticated as the owner), git with SSH push access, python3.
# The gh token does not need the `workflow` scope: workflow files are
# committed locally and pushed over SSH.
set -euo pipefail

SHARED="ChiefGyk3D/git-your-ship-together"
HERE=$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)
BRANCH="ci/git-your-ship-together"

usage() {
  sed -n '2,27p' "${BASH_SOURCE[0]}" | sed 's/^# \{0,1\}//' >&2
  exit 2
}

die() {
  echo "error: $*" >&2
  exit 1
}

# ---- arguments -------------------------------------------------------------

repo=""
path=""
out=""
pin=""
sha=""
identity=""
dry_run=false
want_container=""
want_package=""
want_pypi=""
declare -a languages=()

while [ $# -gt 0 ]; do
  case $1 in
    --path)
      [ $# -ge 2 ] || die "$1 requires a value"
      path=$2
      shift 2
      ;;
    --out)
      [ $# -ge 2 ] || die "$1 requires a value"
      out=$2
      shift 2
      ;;
    --language | --lang)
      [ $# -ge 2 ] || die "$1 requires a value"
      languages+=("$2")
      shift 2
      ;;
    --container)
      want_container=true
      shift
      ;;
    --no-container)
      want_container=false
      shift
      ;;
    --package)
      want_package=true
      shift
      ;;
    --no-package)
      want_package=false
      shift
      ;;
    --pypi)
      want_pypi=true
      shift
      ;;
    --doppler-identity)
      [ $# -ge 2 ] || die "$1 requires a value"
      identity=$2
      shift 2
      ;;
    --pin)
      [ $# -ge 2 ] || die "$1 requires a value"
      pin=$2
      shift 2
      ;;
    --sha)
      [ $# -ge 2 ] || die "$1 requires a value"
      sha=$2
      shift 2
      ;;
    --dry-run)
      dry_run=true
      shift
      ;;
    -h | --help) usage ;;
    -*) die "unknown option $1" ;;
    *)
      [ -z "$repo" ] || die "one repository at a time"
      repo=$1
      shift
      ;;
  esac
done
[ -n "$repo" ] || usage
case $repo in */*) ;; *) die "repository must be OWNER/NAME" ;; esac
owner=${repo%%/*}
name=${repo#*/}
[[ $owner =~ ^[A-Za-z0-9]([A-Za-z0-9-]{0,38})$ ]] || die "invalid owner '$owner'"
if [[ ! $name =~ ^[A-Za-z0-9._-]{1,100}$ ]] || [ "$name" = "." ] || [ "$name" = ".." ]; then
  die "invalid repository name '$name'"
fi
if $dry_run; then
  [ -n "$out" ] || die "--dry-run needs --out DIR"
  [ -n "$path" ] || die "--dry-run needs --path DIR, the tree to read"
fi
if [ -n "$identity" ] && ! [[ $identity =~ ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$ ]]; then
  die "--doppler-identity is not a UUID"
fi

# ---- the pin ---------------------------------------------------------------
# A tag's SHA is not a commit's SHA: an annotated tag points at a tag object,
# and a caller must pin the commit. Dereference.

resolve_pin() {
  if [ -z "$pin" ]; then
    pin=$(gh api "repos/$SHARED/releases/latest" --jq .tag_name)
  fi
  if [ -z "$sha" ]; then
    local type
    type=$(gh api "repos/$SHARED/git/ref/tags/$pin" --jq .object.type)
    sha=$(gh api "repos/$SHARED/git/ref/tags/$pin" --jq .object.sha)
    if [ "$type" = "tag" ]; then
      sha=$(gh api "repos/$SHARED/git/tags/$sha" --jq .object.sha)
    fi
  fi
  [[ $sha =~ ^[0-9a-f]{40}$ ]] || die "pin $pin resolved to '$sha', not a commit SHA"
  [[ $pin =~ ^v[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || die "pin '$pin' is not a vX.Y.Z tag"
}

# ---- the tree --------------------------------------------------------------

clone_if_needed() {
  if [ -z "$path" ]; then
    path=$(pwd)/$name
    if [ ! -d "$path/.git" ]; then
      echo "cloning git@github.com:$repo.git into $path"
      git clone -q "git@github.com:$repo.git" "$path"
    fi
  fi
  [ -d "$path" ] || die "$path does not exist"
}

has_python=false
has_bash=false
has_tofu=false
has_arduino=false
has_pages=false
dockerfile=""
package=false
pypi=false
py_versions=""
install_cmd=""
lint_install=""
lint_cmd=""
smoke_cmd=""
shfmt_indent=4
shell_test_hint=""
tofu_dirs=""
tofu_test_hint=false
tofu_policy_dirs=""
arduino_sketches=""
pages_project=""
pages_output_dir="public"
config_install=""
config_cmd=""
declare -a old_workflows=()
declare -a kept_workflows=()
declare -a tracked_files=()
default_branch="main"

is_safe_file() {
  # True when $path/$1 is a regular file and no component along $1 is a symlink.
  local rel=$1
  case $rel in
    "" | /* | */ | *//*) return 1 ;;
  esac
  local cur=$path
  local seg
  local -a segs=()
  IFS='/' read -r -a segs <<<"$rel"
  for seg in "${segs[@]}"; do
    [ -n "$seg" ] || return 1
    [ "$seg" != "." ] && [ "$seg" != ".." ] || return 1
    cur="$cur/$seg"
    [ ! -L "$cur" ] || return 1
  done
  [ -f "$cur" ]
}

is_safe_rel_dir() {
  # A relative directory path safe to place in a space-separated workflow input.
  local LC_ALL=C
  local d=$1
  [ "$d" = "." ] && return 0
  [[ $d =~ ^[A-Za-z0-9._/-]+$ ]] || return 1
  case $d in
    /* | */ | *//* | -*) return 1 ;;
  esac
  local seg
  local -a segs=()
  IFS='/' read -r -a segs <<<"$d"
  for seg in "${segs[@]}"; do
    case $seg in
      "" | . | .. | -*) return 1 ;;
    esac
  done
  return 0
}

tracked_nul() {
  # Every tracked regular file, or every regular file when the tree is not a
  # git checkout, NUL-delimited and sorted. Symlinks and paths traversing a
  # symlink are skipped so an escaping link is never read or detected.
  python3 - "$path" <<'PY'
import os
import subprocess
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve(strict=True)
git = subprocess.run(
    ["git", "-C", str(root), "rev-parse", "--show-toplevel"],
    stdout=subprocess.PIPE,
    stderr=subprocess.DEVNULL,
    text=True,
    check=False,
)
is_git_root = git.returncode == 0 and bool(git.stdout.strip()) and Path(git.stdout.strip()).resolve() == root
candidates: list[str] = []
if is_git_root:
    ls = subprocess.run(
        ["git", "-C", str(root), "ls-files", "-z"],
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        check=True,
    )
    candidates = [p.decode("utf-8", "surrogateescape") for p in ls.stdout.split(b"\0") if p]
else:
    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d != ".git" and not (Path(dirpath) / d).is_symlink())
        rel_dir = Path(dirpath).relative_to(root)
        for fname in sorted(filenames):
            rel = fname if rel_dir == Path(".") else str(rel_dir / fname)
            candidates.append(rel)

safe: set[str] = set()
for rel in candidates:
    if not rel or rel.startswith("/"):
        continue
    parts = rel.split("/")
    if any(p in ("", ".", "..", ".git") for p in parts):
        continue
    cur = root
    ok = True
    for part in parts:
        cur = cur / part
        if cur.is_symlink():
            ok = False
            break
    if not ok or not cur.is_file():
        continue
    try:
        resolved = cur.resolve(strict=True)
    except OSError:
        continue
    if not resolved.is_relative_to(root):
        continue
    safe.add(rel)

out = sys.stdout.buffer
for rel in sorted(safe):
    out.write(rel.encode("utf-8", "surrogateescape") + b"\0")
PY
}

detect() {
  # Python: a project file or a requirements file at the root.
  if is_safe_file pyproject.toml || is_safe_file requirements.txt || is_safe_file setup.py; then
    has_python=true
  fi
  # Scan tracked regular files once (NUL-delimited, no symlink following) and
  # reuse the cached inventory across every language detector.
  tracked_files=()
  local f
  while IFS= read -r -d '' f; do
    tracked_files+=("$f")
  done < <(tracked_nul)
  if [ ${#tracked_files[@]} -gt 0 ]; then
    for f in "${tracked_files[@]}"; do
      case "$f" in
        *.sh | *.bash)
          has_bash=true
          ;;
        *.tf)
          case "/$f" in
            */.terraform/* | */.tofu/*) ;;
            *) has_tofu=true ;;
          esac
          ;;
        *.ino)
          has_arduino=true
          ;;
        hugo.toml)
          has_pages=true
          ;;
      esac
      if ! $has_bash; then
        if head -c 200 -- "$path/$f" 2>/dev/null | head -n 1 | grep -Eq '^#!.*\b(ba)?sh\b'; then
          has_bash=true
        fi
      fi
    done
  fi
  if [ ${#languages[@]} -gt 0 ]; then
    has_python=false
    has_bash=false
    has_tofu=false
    has_arduino=false
    has_pages=false
    local l
    for l in "${languages[@]}"; do
      case $l in
        python) has_python=true ;;
        bash | shell) has_bash=true ;;
        tofu | terraform) has_tofu=true ;;
        arduino) has_arduino=true ;;
        pages | hugo) has_pages=true ;;
        *) die "unknown language $l (python, bash, tofu, arduino, pages)" ;;
      esac
    done
  fi
  $has_python || $has_bash || $has_tofu || $has_arduino || $has_pages ||
    die "found no supported language (python, bash, tofu, arduino, pages) in $path; pass --language"

  # Container: the first Dockerfile in the usual places.
  local d
  for d in Dockerfile docker/Dockerfile Docker/Dockerfile; do
    if is_safe_file "$d"; then
      dockerfile=$d
      break
    fi
  done
  if [ "$want_container" = false ]; then dockerfile=""; fi
  if [ "$want_container" = true ] && [ -z "$dockerfile" ]; then die "--container but no Dockerfile found"; fi

  # Package: a build system in pyproject.toml. PyPI only where a workflow
  # already publishes there; a Trusted Publisher has to exist first.
  if $has_python && is_safe_file pyproject.toml && grep -q '^\[build-system\]' "$path/pyproject.toml"; then
    package=true
  fi
  if [ "$want_package" = false ]; then package=false; fi
  if [ "$want_package" = true ]; then package=true; fi
  if [ ! -L "$path/.github" ] && [ ! -L "$path/.github/workflows" ] && [ -d "$path/.github/workflows" ] &&
    grep -rlq 'gh-action-pypi-publish' "$path/.github/workflows" 2>/dev/null; then
    pypi=true
  fi
  if [ "$want_pypi" = true ]; then pypi=true; fi

  if $has_python; then detect_python; fi
  if $has_bash; then detect_bash; fi
  if $has_tofu; then detect_tofu; fi
  if $has_arduino; then detect_arduino; fi
  if $has_pages; then detect_pages; fi
  detect_config_lint
  detect_old_workflows
}

detect_python() {
  local pp="$path/pyproject.toml"
  # Versions: the classifiers when present, else from requires-python (clamped to 3.12) to 3.15.
  if is_safe_file pyproject.toml; then
    py_versions=$(
      python3 - "$pp" <<'PY'
import re, sys, tomllib
data = tomllib.load(open(sys.argv[1], "rb"))
project = data.get("project", {})
versions = sorted({m.group(1) for c in project.get("classifiers", []) for m in [re.search(r"Python :: (3\.\d+)$", c)] if m}, key=lambda v: int(v.split(".")[1]))
if not versions:
    m = re.search(r">=\s*3\.(\d+)", project.get("requires-python", ""))
    low = int(m.group(1)) if m else 12
    versions = [f"3.{n}" for n in range(max(low, 12), 16)]
print(", ".join(f'"{v}"' for v in versions))
PY
    )
  fi
  [ -n "$py_versions" ] || py_versions='"3.12", "3.13", "3.14", "3.15"'

  # Install: a hash-pinned dev lock, a dev extra, or the project itself.
  if is_safe_file requirements-dev.txt; then
    if grep -q -- '--hash=sha256:' "$path/requirements-dev.txt"; then
      install_cmd='pip install --require-hashes -r requirements-dev.txt'
    else
      install_cmd='pip install -r requirements-dev.txt'
    fi
    if is_safe_file pyproject.toml; then install_cmd="$install_cmd"$'\n''pip install --no-deps -e .'; fi
  elif is_safe_file pyproject.toml && python3 -c 'import sys, tomllib; d = tomllib.load(open(sys.argv[1], "rb")); sys.exit(0 if "dev" in d.get("project", {}).get("optional-dependencies", {}) else 1)' "$pp"; then
    install_cmd='pip install -e ".[dev]"'
  elif is_safe_file requirements.txt; then
    install_cmd='pip install -r requirements.txt'$'\n''pip install pytest'
  else
    install_cmd='pip install -e .'$'\n''pip install pytest'
  fi

  # Lint: ruff where it is configured, mypy beside it where it is.
  local ruff=false mypy=false
  if is_safe_file ruff.toml || is_safe_file .ruff.toml || { is_safe_file pyproject.toml && grep -q '^\[tool.ruff' "$pp"; }; then ruff=true; fi
  if is_safe_file mypy.ini || { is_safe_file pyproject.toml && grep -q '^\[tool.mypy\]' "$pp"; }; then mypy=true; fi
  if $ruff && $mypy; then
    lint_install="$install_cmd"
    lint_cmd='ruff check .'$'\n''ruff format --check . || echo "::warning title=ruff format::formatting drift (advisory)"'$'\n''mypy'
  elif $ruff; then
    lint_install='pip install "ruff==0.17.3"'
    lint_cmd='ruff check .'$'\n''ruff format --check . || echo "::warning title=ruff format::formatting drift (advisory)"'
  else
    lint_install='pip install "ruff==0.17.3"'
    lint_cmd='ruff check .'
  fi

  # Smoke: the first console script, asked for its help.
  if is_safe_file pyproject.toml; then
    local script
    script=$(python3 -c 'import sys, tomllib; d = tomllib.load(open(sys.argv[1], "rb")); s = d.get("project", {}).get("scripts", {}); print(next(iter(s), ""))' "$pp")
    if [ -n "$script" ]; then smoke_cmd="$script --help"; fi
  fi
}

detect_bash() {
  # The indent the scripts already write: two or four spaces, by majority.
  local LC_ALL=C
  local two=0 four=0 c f
  local -a runners=()
  if [ ${#tracked_files[@]} -gt 0 ]; then
    for f in "${tracked_files[@]}"; do
      case "$f" in
        *.sh | *.bash)
          c=$(grep -cE '^  [^ ]' -- "$path/$f" || true)
          two=$((two + c))
          c=$(grep -cE '^    [^ ]' -- "$path/$f" || true)
          four=$((four + c))
          ;;
      esac
      case "$f" in
        test/*.sh | test/*.bash | test/*.bats | tests/*.sh | tests/*.bash | tests/*.bats)
          if [ ${#runners[@]} -lt 5 ] && [[ $f =~ ^[A-Za-z0-9._/-]+$ ]]; then
            runners+=("$f")
          fi
          ;;
      esac
    done
  fi
  if [ "$two" -gt "$four" ]; then shfmt_indent=2; fi
  # A test runner is named, not guessed; say what was seen.
  if [ ${#runners[@]} -gt 0 ]; then
    shell_test_hint="${runners[*]}"
  fi
}

detect_tofu() {
  local -a dirs=()
  local -a policy_dirs=()
  local seen_dirs="|"
  local seen_policies="|"
  local f dir
  if [ ${#tracked_files[@]} -gt 0 ]; then
    for f in "${tracked_files[@]}"; do
      case "/$f" in
        */.terraform/* | */.tofu/*) continue ;;
      esac
      case "$f" in
        *.tf)
          dir=$(dirname -- "$f")
          is_safe_rel_dir "$dir" || die "unsafe directory path for tofu: $dir"
          if [[ $seen_dirs != *"|$dir|"* ]]; then
            seen_dirs+="$dir|"
            dirs+=("$dir")
          fi
          ;;
        *.tftest.hcl)
          tofu_test_hint=true
          ;;
        *.rego)
          dir=$(dirname -- "$f")
          if is_safe_rel_dir "$dir" && [[ $seen_policies != *"|$dir|"* ]]; then
            seen_policies+="$dir|"
            policy_dirs+=("$dir")
          fi
          ;;
      esac
    done
  fi
  if [ ${#dirs[@]} -gt 0 ]; then
    tofu_dirs="${dirs[*]}"
  else
    tofu_dirs="."
  fi
  if [ ${#policy_dirs[@]} -gt 0 ]; then
    tofu_policy_dirs="${policy_dirs[*]}"
  fi
}

detect_arduino() {
  local -a sketches=()
  local seen="|"
  local ino_files="|"
  local f dir expected expected_path
  if [ ${#tracked_files[@]} -gt 0 ]; then
    for f in "${tracked_files[@]}"; do
      case "$f" in
        *.ino)
          dir=$(dirname -- "$f")
          is_safe_rel_dir "$dir" || die "unsafe directory path for arduino: $dir"
          ino_files+="$f|"
          if [[ $seen != *"|$dir|"* ]]; then
            seen+="$dir|"
            sketches+=("$dir")
          fi
          ;;
      esac
    done
  fi
  if [ ${#sketches[@]} -gt 0 ]; then
    for dir in "${sketches[@]}"; do
      if [ "$dir" = "." ]; then
        expected="$name.ino"
        expected_path="$expected"
      else
        expected="$(basename -- "$dir").ino"
        expected_path="$dir/$expected"
      fi
      if [[ $ino_files != *"|$expected_path|"* ]]; then
        die "Arduino sketch directory '$dir' is missing its main file '$expected' (arduino-cli requires <dir>/<dir>.ino); rename the sketch directory or .ino file"
      fi
    done
    arduino_sketches="${sketches[*]}"
  else
    arduino_sketches="."
  fi
}

detect_pages() {
  # Cloudflare Pages project names: lowercase letters, digits and hyphens,
  # 1 to 58 chars, not starting or ending with a hyphen.
  pages_project=$(
    printf '%s' "$name" |
      tr '[:upper:]' '[:lower:]' |
      sed -E 's/[^a-z0-9]+/-/g; s/^-+//; s/-+$//' |
      cut -c1-58 |
      sed -E 's/-+$//'
  )
  [ -n "$pages_project" ] || pages_project="site"
  pages_output_dir="public"
  if is_safe_file hugo.toml; then
    local parsed
    parsed=$(
      python3 - "$path/hugo.toml" <<'PY'
import sys, tomllib
try:
    with open(sys.argv[1], "rb") as fh:
        data = tomllib.load(fh)
except Exception as err:
    print(f"error: could not parse hugo.toml: {err}", file=sys.stderr)
    sys.exit(1)
if "publishDir" not in data:
    sys.exit(0)
val = data["publishDir"]
if not isinstance(val, str) or not val.strip():
    print("error: invalid publishDir in hugo.toml", file=sys.stderr)
    sys.exit(1)
raw = val.strip()
if raw.startswith("/"):
    print(f"error: unsafe publishDir in hugo.toml: {raw}", file=sys.stderr)
    sys.exit(1)
out = raw
while out.startswith("./"):
    out = out[2:]
out = out.rstrip("/")
if not out or out == ".":
    print(f"error: unsafe publishDir in hugo.toml: {raw}", file=sys.stderr)
    sys.exit(1)
print(out)
PY
    ) || exit 1
    if [ -n "$parsed" ]; then
      if [ "$parsed" = "." ] || ! is_safe_rel_dir "$parsed"; then
        die "unsafe publishDir in hugo.toml: $parsed"
      fi
      pages_output_dir=$parsed
    fi
  fi
}

detect_config_lint() {
  local parts=()
  if is_safe_file .yamllint || is_safe_file .yamllint.yml || is_safe_file .yamllint.yaml; then
    parts+=("yamllint .")
    config_install="pip install yamllint"
  fi
  if [ ! -L "$path/ansible" ] && [ -d "$path/ansible" ]; then
    parts+=("cd ansible && ansible-lint")
    config_install="${config_install:+$config_install }\"ansible-core>=2.16\" ansible-lint"
    config_install="pip install ${config_install#pip install }"
  fi
  if [ ${#parts[@]} -gt 0 ]; then
    config_cmd=$(printf '%s\n' "${parts[@]}")
    case $config_install in pip\ install*) ;; *) config_install="pip install $config_install" ;; esac
  fi
}

detect_old_workflows() {
  [ ! -L "$path/.github" ] && [ ! -L "$path/.github/workflows" ] && [ -d "$path/.github/workflows" ] || return 0
  local f base
  for f in "$path"/.github/workflows/*.yml "$path"/.github/workflows/*.yaml; do
    [ ! -L "$f" ] && [ -f "$f" ] || continue
    base=$(basename "$f")
    case $base in
      ci.yml | security.yml | release.yml | dependabot-auto-merge.yml) old_workflows+=("$base") ;;
      ci.yaml | tests.yml | test.yml | lint.yml | codeql.yml | scorecard.yml | security.yaml | release.yaml | publish.yml | pypi.yml) old_workflows+=("$base") ;;
      *) kept_workflows+=("$base") ;;
    esac
  done
}

# ---- the files -------------------------------------------------------------

indent() {
  # Indent a multi-line value for a YAML block scalar at the given depth.
  local depth=$1
  sed "s/^/$(printf '%*s' "$depth" '')/"
}

uses_line() {
  echo "uses: $SHARED/.github/workflows/$1@$sha # $pin"
}

# The pinned harden-runner of the PyPI publish job below; keep it equal to the
# pin in python-package-release.yml (tests/test_new_repo.py checks they agree).
HARDEN_RUNNER="step-security/harden-runner@2729a7c62761011636927c1fdd6ae297c79cf96c # v2.24.1"
PYPI_HOSTS="api.github.com:443 files.pythonhosted.org:443 fulcio.sigstore.dev:443 ghcr.io:443 github.com:443 pkg-containers.githubusercontent.com:443 productionresultssa12.blob.core.windows.net:443 pypi.org:443 rekor.sigstore.dev:443 release-assets.githubusercontent.com:443 timestamp.sigstore.dev:443 tuf-repo-cdn.sigstore.dev:443 upload.pypi.org:443 uploads.github.com:443"

write_ci() {
  local file="$out/.github/workflows/ci.yml"
  {
    echo "# CI for $name. The jobs live in $SHARED; this file"
    echo "# says only what is specific to this repository."
    echo "name: CI"
    echo
    echo "on:"
    echo "  push:"
    echo "    branches: ['$default_branch']"
    echo "  pull_request:"
    echo "  workflow_dispatch:"
    echo
    echo "permissions:"
    echo "  contents: read"
    echo
    echo "concurrency:"
    echo '  group: ${{ github.workflow }}-${{ github.ref }}'
    echo '  cancel-in-progress: ${{ github.event_name == '"'pull_request'"' }}'
    echo
    echo "jobs:"
    local wrote_job=false
    local has_workflow_lint=false
    if $has_python; then
      wrote_job=true
      has_workflow_lint=true
      echo "  ci:"
      echo "    $(uses_line python-ci.yml)"
      echo "    permissions:"
      echo "      contents: read"
      echo "      pull-requests: read   # the classify job lists the changed files"
      echo "      id-token: write   # Doppler OIDC (see the shared repository's README)"
      echo "    secrets:"
      echo '      DOPPLER_TOKEN: ${{ secrets.DOPPLER_TOKEN }}   # optional Service Token fallback; unset means OIDC only'
      echo "    with:"
      echo "      python-versions: '[$py_versions]'"
      echo "      install-command: |"
      echo "        python -m pip install --upgrade pip"
      indent 8 <<<"$install_cmd"
      echo "      test-command: pytest"
      echo "      lint-install-command: |"
      indent 8 <<<"$lint_install"
      echo "      lint-command: |"
      indent 8 <<<"$lint_cmd"
      if [ -n "$smoke_cmd" ]; then
        echo "      smoke-command: $smoke_cmd"
      fi
      if [ -n "$dockerfile" ]; then
        echo "      dockerfile: $dockerfile"
        echo "      docker-test-command: |"
        echo "        # Replace with a real check of the image; this only proves it is not root."
        echo '        test "$(docker run --rm --entrypoint id "$IMAGE" -u)" != "0"'
      else
        echo "      docker-build: false"
      fi
      echo "      egress-policy: block"
      echo "      doppler-project: ci"
      echo "      doppler-config: ci"
      echo '      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}'
    fi
    if $has_bash; then
      if $wrote_job; then echo; fi
      wrote_job=true
      if $has_python; then
        echo "  shell:"
      else
        echo "  ci:"
      fi
      echo "    $(uses_line bash-ci.yml)"
      echo "    permissions:"
      echo "      contents: read"
      echo "      pull-requests: read   # the classify job lists the changed files"
      echo "    with:"
      echo "      shfmt-args: -i $shfmt_indent -ci"
      if [ -n "$shell_test_hint" ]; then
        echo "      # Shell tests seen: $shell_test_hint. Name the runner:"
        echo "      # test-command: ./tests/run.sh"
      fi
      if [ -n "$config_cmd" ]; then
        echo "      config-lint-install-command: $config_install"
        echo "      config-lint-command: |"
        indent 8 <<<"$config_cmd"
      fi
      if $has_workflow_lint; then
        echo "      workflow-lint: false   # the ci job above already lints the workflow files"
      fi
      has_workflow_lint=true
      echo "      egress-policy: block"
    fi
    if $has_tofu; then
      if $wrote_job; then echo; fi
      wrote_job=true
      echo "  tofu:"
      echo "    $(uses_line tofu-ci.yml)"
      echo "    permissions:"
      echo "      contents: read"
      echo "      pull-requests: read   # the classify job lists the changed files"
      echo "      id-token: write       # Doppler OIDC (plan job, off pull requests only)"
      echo "    secrets:"
      echo '      DOPPLER_TOKEN: ${{ secrets.DOPPLER_TOKEN }}   # optional Service Token fallback; unset means OIDC only'
      echo "    with:"
      echo "      directories: '$tofu_dirs'"
      if $tofu_test_hint; then
        echo "      # OpenTofu tests (*.tftest.hcl) seen; enable when tests use mocked providers:"
        echo "      # test: true"
      fi
      if [ -n "$tofu_policy_dirs" ]; then
        echo "      # Rego policy directories seen: $tofu_policy_dirs"
        echo "      # policy-directories: '$tofu_policy_dirs'"
      fi
      if $has_workflow_lint; then
        echo "      workflow-lint: false   # an earlier job above already lints the workflow files"
      fi
      has_workflow_lint=true
      echo "      egress-policy: block"
      echo "      doppler-project: ci"
      echo "      doppler-config: ci"
      echo '      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}'
    fi
    if $has_arduino; then
      if $wrote_job; then echo; fi
      wrote_job=true
      echo "  firmware:"
      echo "    $(uses_line arduino-ci.yml)"
      echo "    permissions:"
      echo "      contents: read"
      echo "    with:"
      echo "      sketches: '$arduino_sketches'"
      echo "      # Set fqbn and cores for your board (defaults: arduino:avr:uno and arduino:avr@1.8.8)."
      echo "      # For non-Arduino cores, also set additional-urls and extra-allowed-endpoints."
      if $has_workflow_lint; then
        echo "      workflow-lint: false   # an earlier job above already lints the workflow files"
      fi
      has_workflow_lint=true
      echo "      egress-policy: block"
    fi
    if $has_pages; then
      if $wrote_job; then echo; fi
      wrote_job=true
      echo "  site:"
      echo "    $(uses_line pages-deploy.yml)"
      echo "    permissions:"
      echo "      contents: read"
      echo "      id-token: write   # the deploy job only: the Doppler OIDC fetch"
      echo "    secrets:"
      echo '      DOPPLER_TOKEN: ${{ secrets.DOPPLER_TOKEN }}   # optional Service Token fallback; unset means OIDC only'
      echo "    with:"
      echo "      project-name: '$pages_project'"
      echo "      build-command: hugo --minify"
      echo "      output-dir: '$pages_output_dir'"
      echo "      branch: '$default_branch'"
      echo "      egress-policy: block"
      echo "      doppler-project: '$pages_project'"
      echo "      doppler-config: ci"
      echo '      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}'
      if ! $has_workflow_lint; then
        has_workflow_lint=true
        echo
        echo "  workflow-lint:"
        echo "    $(uses_line bash-ci.yml)"
        echo "    permissions:"
        echo "      contents: read"
        echo "      pull-requests: read   # the classify job lists the changed files"
        echo "    with:"
        echo "      shfmt: false"
        echo "      egress-policy: block"
      fi
      echo
      echo "  gate:"
      echo "    if: always()"
      echo "    needs: [site]"
      echo "    $(uses_line ci-gate.yml)"
      echo "    permissions: {}"
      echo "    with:"
      echo '      needs-json: '\''{"site": "${{ needs.site.result }}"}'\'''
      echo "      egress-policy: block"
    fi
  } >"$file"
}

write_security() {
  local file="$out/.github/workflows/security.yml"
  {
    echo "# CodeQL, gitleaks, a dependency audit and dependency review on pull"
    echo "# requests. The jobs live in $SHARED."
    echo "name: Security"
    echo
    echo "on:"
    echo "  push:"
    echo "    branches: ['$default_branch']"
    echo "  pull_request:"
    echo "  schedule:"
    echo "    - cron: '0 6 * * 1'   # weekly, so new advisories surface between commits"
    echo "  workflow_dispatch:"
    echo
    echo "permissions:"
    echo "  contents: read"
    echo
    echo "jobs:"
    echo "  security:"
    echo "    $(uses_line security.yml)"
    echo "    permissions:"
    echo "      contents: read"
    echo "      security-events: write  # SARIF uploads to the Security tab"
    echo "      pull-requests: write    # dependency-review PR summary comment"
    echo "      id-token: write         # Doppler OIDC and Scorecard publishing"
    echo "    secrets:"
    echo '      DOPPLER_TOKEN: ${{ secrets.DOPPLER_TOKEN }}   # optional Service Token fallback; unset means OIDC only'
    echo "    with:"
    if ! $has_python; then
      echo "      codeql-languages: actions   # no Python here; CodeQL fails on a language with no source"
      echo '      pip-audit-requirements: ""'
    elif ! is_safe_file requirements.txt; then
      echo '      pip-audit-requirements: ""   # no requirements.txt; add a hash-pinned lock and name it here'
    fi
    echo "      scorecard: true"
    echo "      egress-policy: block"
    echo "      doppler-project: ci"
    echo "      doppler-config: ci"
    echo '      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}'
  } >"$file"
}

write_release() {
  [ -n "$dockerfile" ] || $package || return 0
  local file="$out/.github/workflows/release.yml"
  {
    echo "# Publishes on a version tag. The jobs live in $SHARED."
    echo "name: Release"
    echo
    echo "on:"
    echo "  push:"
    echo "    tags: ['v*']"
    echo "  pull_request:   # builds and checks; never publishes"
    echo "  workflow_dispatch:"
    echo
    echo "permissions:"
    echo "  contents: read"
    echo
    echo "jobs:"
    if $package; then
      echo "  package:"
      echo "    $(uses_line python-package-release.yml)"
      echo "    permissions:"
      echo "      contents: write      # the GitHub release and its assets"
      echo "      id-token: write      # build provenance"
      echo "      attestations: write  # the provenance record"
      echo "    with:"
      echo "      publish: \${{ startsWith(github.ref, 'refs/tags/v') }}"
      echo "      pypi: false   # PyPI cannot trust a reusable workflow; the publish-pypi job below publishes"
      if [ -n "$smoke_cmd" ]; then
        echo "      smoke-command: $smoke_cmd"
      fi
      if is_safe_file CHANGELOG.md; then
        echo '      verify-command: grep -q "^## \[$VERSION\]" CHANGELOG.md'
      fi
      echo "      egress-policy: block"
      if $pypi; then
        echo
        echo "  # Trusted Publishing needs the job in THIS file: the Trusted Publisher on PyPI names release.yml and the pypi environment."
        echo "  publish-pypi:"
        echo "    needs: package"
        echo "    if: startsWith(github.ref, 'refs/tags/v')"
        echo "    runs-on: ubuntu-latest"
        echo "    environment:"
        echo "      name: pypi"
        echo "      url: https://pypi.org/p/$name"
        echo "    permissions:"
        echo "      contents: read"
        echo "      id-token: write      # PyPI Trusted Publishing"
        echo "    steps:"
        echo "      - uses: $HARDEN_RUNNER"
        echo "        with:"
        echo "          egress-policy: block"
        echo "          allowed-endpoints: $PYPI_HOSTS"
        echo "          disable-sudo: true"
        echo "          disable-telemetry: true"
        echo "      # pypa/gh-action-pypi-publish must stay a direct step: wrapped in a composite action or reusable workflow its image fails to resolve"
        echo "      - uses: actions/download-artifact@9000827ccba6bdab643e8b6fd33ac0654aef8333 # v8.0.2"
        echo "        with:"
        echo "          name: dist"
        echo "          path: dist/"
        echo "      - uses: pypa/gh-action-pypi-publish@7245906fb61fa33a13554f9d5fb856fe61758086 # v1.14.3"
        echo "        with:"
        echo "          attestations: true"
      fi
    fi
    if [ -n "$dockerfile" ]; then
      if $package; then echo; fi
      echo "  container:"
      echo "    $(uses_line python-docker-release.yml)"
      echo "    permissions:"
      echo "      contents: read"
      echo "      packages: write         # push the image to GHCR"
      echo "      id-token: write         # Doppler OIDC, keyless signing and provenance"
      echo "      attestations: write     # SLSA provenance record"
      echo "      security-events: write  # Trivy SARIF upload"
      echo "    secrets:"
      echo '      DOPPLER_TOKEN: ${{ secrets.DOPPLER_TOKEN }}   # optional Service Token fallback; unset means OIDC only'
      echo "    with:"
      echo "      dockerfile: $dockerfile"
      echo "      push: \${{ startsWith(github.ref, 'refs/tags/v') }}"
      echo "      docker-test-command: |"
      echo "        # Replace with a real check of the image; this only proves it is not root."
      echo '        test "$(docker run --rm --entrypoint id "$IMAGE" -u)" != "0"'
      echo "      egress-policy: block"
      echo "      doppler-project: ci"
      echo "      doppler-config: ci"
      echo '      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}'
    fi
  } >"$file"
}

write_auto_merge() {
  local file="$out/.github/workflows/dependabot-auto-merge.yml"
  {
    echo "# Dependabot's own pull requests, merged once the gate is green. The job"
    echo "# lives in $SHARED; a major bump is still left for a person."
    echo "name: Dependabot auto-merge"
    echo
    echo "on: pull_request"
    echo
    echo "permissions:"
    echo "  contents: read"
    echo
    echo "jobs:"
    echo "  auto-merge:"
    echo "    $(uses_line dependabot-auto-merge.yml)"
    echo "    permissions:"
    echo "      contents: write  # enable auto-merge on the pull request"
    echo "      pull-requests: write  # read its Dependabot metadata"
    echo "    with:"
    echo "      egress-policy: block"
  } >"$file"
}

write_dependabot() {
  local file="$out/.github/dependabot.yml"
  # A lock compiled by `uv pip compile --universal` is updated by the uv
  # ecosystem; pip re-resolves it for one interpreter and drops marker-gated lines.
  local dependabot_python=pip
  if is_safe_file requirements.txt && head -n 5 "$path/requirements.txt" | grep -q 'autogenerated by uv' &&
    head -n 5 "$path/requirements.txt" | grep -q -- '--universal'; then
    dependabot_python=uv
  fi
  {
    echo "version: 2"
    echo "updates:"
    if $has_python; then
      echo "  - package-ecosystem: $dependabot_python"
      echo "    directory: /"
      echo "    schedule:"
      echo "      interval: weekly"
      echo "    # A release that turns out to be malicious is usually pulled within days;"
      echo "    # waiting a week before proposing it costs nothing."
      echo "    cooldown:"
      echo "      default-days: 7"
      echo "    open-pull-requests-limit: 5"
      echo "    groups:"
      echo "      python-dependencies:"
      echo "        patterns: ['*']"
      echo
    fi
    echo "  - package-ecosystem: github-actions"
    echo "    directory: /"
    echo "    schedule:"
    echo "      interval: weekly"
    echo "    cooldown:"
    echo "      default-days: 7"
    if [ -n "$dockerfile" ]; then
      echo
      echo "  - package-ecosystem: docker"
      echo "    directory: /$(dirname "$dockerfile" | sed 's|^\.$||')"
      echo "    schedule:"
      echo "      interval: weekly"
      echo "    cooldown:"
      echo "      default-days: 7"
    fi
    if $has_tofu; then
      local -a td_list=()
      local td
      read -r -a td_list <<<"$tofu_dirs"
      for td in "${td_list[@]}"; do
        echo
        echo "  - package-ecosystem: terraform"
        if [ "$td" = "." ]; then
          echo "    directory: /"
        else
          echo "    directory: /$td"
        fi
        echo "    schedule:"
        echo "      interval: weekly"
        echo "    cooldown:"
        echo "      default-days: 7"
      done
    fi
  } >"$file"
}

# The secret-scan hook is one file in this repository, copied byte for byte
# (tests/test_pre_commit_hook.py holds the copy identical). A hook the
# repository already has under that name is left alone and said so.
write_hook() {
  mkdir -p "$out/.githooks"
  if is_safe_file .githooks/pre-commit && ! cmp -s "$HERE/.githooks/pre-commit" "$path/.githooks/pre-commit"; then
    echo "left alone:   .githooks/pre-commit differs from the shared one; compare by hand" >&2
    return 0
  fi
  cp "$HERE/.githooks/pre-commit" "$out/.githooks/pre-commit"
  chmod 0755 "$out/.githooks/pre-commit"
}

# One line in the README's "Developing" section, once, naming the git config
# that turns the hook on. A README with no such section is left alone.
write_readme_hook_line() {
  is_safe_file README.md || return 0
  python3 - "$path/README.md" "$out/README.md" <<'PY'
import re, sys
src, dst = sys.argv[1:3]
text = open(src).read()
if "core.hooksPath" in text:
    sys.exit(0)
line = (
    "Enable the secret-scan hook once per checkout: `git config core.hooksPath .githooks`. "
    "It runs gitleaks on staged changes; push protection and CI are the two that always run."
)
new, n = re.subn(r"(^## Developing[^\n]*\n)", lambda m: m.group(1) + "\n" + line + "\n", text, count=1, flags=re.M)
if n:
    open(dst, "w").write(new)
PY
}

write_files() {
  mkdir -p "$out/.github/workflows"
  write_hook
  write_readme_hook_line
  write_ci
  write_security
  write_release
  write_auto_merge
  write_dependabot
}

required_checks() {
  # The gates the ci.yml just written produces, as the audit derives them.
  python3 - "$out/.github/workflows/ci.yml" <<'PY'
import re, sys
text = open(sys.argv[1]).read()
job = None; gates = []
for line in text.splitlines():
    m = re.match(r"^  ([A-Za-z0-9_-]+):\s*$", line)
    if m: job = m.group(1)
    elif job and re.match(r"^\s+uses:\s*\S+/\.github/workflows/(?:[A-Za-z0-9_-]+-ci|ci-gate)\.ya?ml@", line):
        gates.append(f"{job} / CI green")
print("\n".join(gates))
PY
}

# ---- the settings ----------------------------------------------------------

settings_plan() {
  local checks
  checks=$(required_checks | python3 -c 'import json, sys; print(json.dumps([{"context": c} for c in sys.stdin.read().split("\n") if c]))')
  cat <<EOF
gh api -X PUT repos/$repo/branches/$default_branch/protection --input - <<'JSON'
{"required_status_checks": {"strict": false, "checks": $checks},
 "enforce_admins": false,
 "required_pull_request_reviews": {"required_approving_review_count": 0, "dismiss_stale_reviews": true},
 "restrictions": null, "required_linear_history": false,
 "allow_force_pushes": false, "allow_deletions": false, "required_conversation_resolution": false}
JSON
gh api -X PUT repos/$repo/actions/permissions/workflow -f default_workflow_permissions=read -F can_approve_pull_request_reviews=false
gh api -X PUT repos/$repo/actions/permissions/fork-pr-contributor-approval -f approval_policy=all_external_contributors
gh api -X PUT repos/$repo/actions/permissions -F enabled=true -f allowed_actions=selected
gh api -X PUT repos/$repo/actions/permissions/selected-actions --input $HERE/baseline/selected-actions.json
gh api -X PATCH repos/$repo -f 'security_and_analysis[secret_scanning][status]=enabled' -f 'security_and_analysis[secret_scanning_push_protection][status]=enabled'
gh api -X PUT repos/$repo/private-vulnerability-reporting
gh api -X PUT repos/$repo/automated-security-fixes
gh api -X PATCH repos/$repo -F allow_auto_merge=true
gh api -X POST repos/$repo/rulesets --input - <<'JSON'
{"name": "Version tags are immutable", "target": "tag", "enforcement": "active",
 "conditions": {"ref_name": {"include": ["refs/tags/v*"], "exclude": []}},
 "rules": [{"type": "deletion"}, {"type": "non_fast_forward"}, {"type": "update"}]}
JSON
EOF
  if [ -n "$identity" ]; then
    echo "gh variable set DOPPLER_IDENTITY_ID --repo $repo --body $identity"
  fi
}

apply_settings() {
  echo "applying the baseline to $repo"
  local plan
  plan=$(settings_plan)
  # The tag ruleset is a POST; a second run would add a duplicate.
  if gh api "repos/$repo/rulesets" --jq '.[] | select(.target == "tag") | .id' | grep -q .; then
    plan=$(printf '%s\n' "$plan" | python3 -c '
import sys
text = sys.stdin.read()
start = text.index("gh api -X POST")
end = text.index("JSON\n", start) + 5
print(text[:start] + text[end:], end="")')
    echo "a tag ruleset exists already; not adding another"
  fi
  bash -eo pipefail -c "$plan"
}

# ---- git and the pull request ---------------------------------------------

# The branch is made and the old workflows removed BEFORE the caller files
# are written: a generated name that matches an old one (ci.yml,
# security.yml) would otherwise be an overwritten file that `git rm` refuses.
prepare_branch() {
  local f
  git -C "$path" fetch -q origin
  git -C "$path" checkout -q -B "$BRANCH" "origin/$default_branch"
  for f in "${old_workflows[@]}"; do
    git -C "$path" rm -q -- ".github/workflows/$f"
  done
}

commit_and_pr() {
  git -C "$path" add .github .githooks
  [ -f "$path/README.md" ] && git -C "$path" add README.md
  if git -C "$path" diff --cached --quiet; then
    echo "nothing to commit: the caller files are already in place"
    return 0
  fi
  git -C "$path" commit -q -F - <<EOF
ci: call the shared workflows from $SHARED

Written by scripts/new-repo.sh from what the repository already contains.
The workflows it replaces are listed in the pull request.

Co-Authored-By: Claude Fable 5.1 <noreply@anthropic.com>
EOF
  git -C "$path" push -q -u origin "$BRANCH"
  local body
  body="$(pr_body)"
  gh pr create --repo "$repo" --head "$BRANCH" --base "$default_branch" \
    --title "ci: call the shared workflows from git-your-ship-together" --body "$body"
}

detected_languages_list() {
  local -a out_langs=()
  $has_python && out_langs+=("python")
  $has_bash && out_langs+=("bash")
  $has_tofu && out_langs+=("tofu")
  $has_arduino && out_langs+=("arduino")
  $has_pages && out_langs+=("pages")
  printf '%s' "${out_langs[*]}"
}

detected_languages_display() {
  local -a out_langs=()
  $has_python && out_langs+=("Python")
  $has_bash && out_langs+=("shell")
  $has_tofu && out_langs+=("tofu")
  $has_arduino && out_langs+=("arduino")
  $has_pages && out_langs+=("pages")
  printf '%s' "${out_langs[*]}"
}

pr_body() {
  cat <<EOF
Written by \`scripts/new-repo.sh\` in $SHARED, pinned to $pin.

What it found and wrote:

- Languages: $(detected_languages_display)
- Container release: ${dockerfile:-none}
- Package release: $($package && echo "yes (PyPI: $pypi)" || echo no)
- Required checks: $(required_checks | paste -sd, | sed 's/,/, /g')
$(if [ ${#old_workflows[@]} -gt 0 ]; then echo "- Replaced: ${old_workflows[*]}"; fi)
$(if [ ${#kept_workflows[@]} -gt 0 ]; then echo "- Left alone: ${kept_workflows[*]}"; fi)

Before merging: read the caller files once; every command in them came from what the repository already ran. A \`domain not allowed: <host>\` line in a job log names a host to add to \`extra-allowed-endpoints\`. Branch protection now requires the checks above.

\`.githooks/pre-commit\` is the shared gitleaks hook; it protects a checkout only after \`git config core.hooksPath .githooks\`. Push protection and CI are the two that always run.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
EOF
}

# ---- main ------------------------------------------------------------------

if ! $dry_run; then
  command -v gh >/dev/null || die "gh is needed"
  resolve_pin
  clone_if_needed
  default_branch=$(gh api "repos/$repo" --jq .default_branch)
  if ! LC_ALL=C bash -c '[[ $1 =~ ^[A-Za-z0-9._][A-Za-z0-9._/-]{0,99}$ ]]' _ "$default_branch"; then
    die "unexpected default branch '$default_branch'"
  fi
else
  [ -n "$pin" ] || pin="v0.0.0"
  [ -n "$sha" ] || sha="0000000000000000000000000000000000000000"
  [[ $sha =~ ^[0-9a-f]{40}$ ]] || die "pin $pin resolved to '$sha', not a commit SHA"
  [[ $pin =~ ^v[0-9]+\.[0-9]+(\.[0-9]+)?$ ]] || die "pin '$pin' is not a vX.Y.Z tag"
  [ -d "$path" ] || die "$path does not exist"
fi

detect
echo "repository:   $repo ($default_branch)"
echo "pin:          $pin @ $sha"
echo "languages:    $(detected_languages_list)"
if $has_tofu; then echo "tofu dirs:    $tofu_dirs"; fi
if $has_arduino; then echo "sketches:     $arduino_sketches"; fi
if $has_pages; then echo "pages:        $pages_project"; fi
echo "container:    ${dockerfile:-no}"
echo "package:      $package (pypi: $pypi)"
echo "config lint:  ${config_cmd:-no}"
echo "replaces:     ${old_workflows[*]:-nothing}"
echo "leaves alone: ${kept_workflows[*]:-nothing}"

if $dry_run; then
  write_files
  echo
  echo "wrote:"
  (cd "$out" && find .github .githooks -type f 2>/dev/null | sort)
  echo
  echo "would apply:"
  settings_plan
  exit 0
fi

out=$path
prepare_branch
write_files
commit_and_pr
apply_settings

repos_file="$HERE/baseline/repos.txt"
if ! grep -qx "$repo" "$repos_file"; then
  echo "$repo" >>"$repos_file"
  echo "appended $repo to baseline/repos.txt; commit that here"
fi

repo_id=$(gh api "repos/$repo" --jq .id 2>/dev/null || echo '<repo-id>')
owner_id=$(gh api "users/$owner" --jq .id 2>/dev/null || echo '<owner-id>')
doppler_scope="the ci project's ci environment and nothing else"
if $has_pages; then
  doppler_scope="the ci project's ci environment and the $pages_project project's ci config (holding CLOUDFLARE_API_TOKEN and CLOUDFLARE_ACCOUNT_ID) and nothing else"
fi
cat <<EOF

Done. What is left is Doppler, made in the dashboard (README, Doppler setup):
  1. Workplace → Team → Service Accounts → create gha-$name, Viewer on
     $doppler_scope.
  2. On it, add an OIDC identity: issuer https://token.actions.githubusercontent.com,
     audience https://github.com/$owner, and all four subjects (GitHub sends
     the immutable form from newer repositories, the plain form from older):
       repo:$repo:ref:refs/heads/$default_branch
       repo:$repo:ref:refs/tags/*
       repo:$owner@$owner_id/$name@$repo_id:ref:refs/heads/$default_branch
       repo:$owner@$owner_id/$name@$repo_id:ref:refs/tags/*
     Copy the UUID.
  3. scripts/new-repo.sh $repo --path $path --doppler-identity <UUID>
Then: python scripts/audit_baseline.py $repo
EOF
