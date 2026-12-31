#!/usr/bin/env bash
# Adopt a repository into the shared workflows and the baseline, or start a
# new one. Reads the repository as it is, writes the caller workflows from
# what it finds, commits them on a branch, pushes over SSH, opens the pull
# request, applies every BASELINE.md setting through the API, and prints the
# follow-up command to add the repository to baseline/repos.txt (without
# leaving an uncommitted edit in this checkout).
#
#   scripts/new-repo.sh OWNER/NAME [--path DIR]
#                       [--language|--lang python|bash|tofu|arduino|pages]...
#                       [--container|--no-container] [--package|--no-package]
#                       [--pypi] [--doppler] [--doppler-identity UUID]
#                       [--pin vX.Y.Z] [--dry-run --out DIR [--sha SHA]]
#
# What it reads: pyproject.toml, requirements*.txt, ruff and mypy config,
# the Dockerfile, the shell scripts and their indent, *.tf modules, *.ino
# sketches, hugo.toml, a yamllint config, an ansible/ directory, test files
# (pytest vs stdlib unittest), and the workflows already there (a PyPI publish
# step turns PyPI on; Doppler references turn Doppler on; replaced workflows
# and their run commands are listed in the pull request).
# What it asks a person for: when Doppler is used (--doppler, --doppler-identity,
# Pages deploy, or detected Doppler use), the Doppler service account and
# identity are made in the Doppler dashboard; pass --doppler-identity once you
# have the UUID and the variable is set, or run again with just that flag.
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
HERE=$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/.." && pwd -P)
BRANCH="ci/git-your-ship-together"

usage() {
  awk 'NR > 1 { if (/^#/) { sub(/^# ?/, ""); print } else { exit } }' "${BASH_SOURCE[0]}" >&2
  exit 2
}

die() {
  echo "error: $*" >&2
  exit 1
}

require_gyst_checkout() {
  local d req
  local -a req_dirs=(".githooks" "baseline" ".github" ".github/workflows")
  local -a req_files=(
    ".githooks/pre-commit"
    "baseline/selected-actions.json"
    "baseline/repos.txt"
    ".github/workflows/python-ci.yml"
  )
  for d in "${req_dirs[@]}"; do
    if [ -L "$HERE/$d" ] || [ ! -d "$HERE/$d" ]; then
      die "must run from a $SHARED checkout (missing directory $d under $HERE); do not run a copied script"
    fi
  done
  for req in "${req_files[@]}"; do
    if [ -L "$HERE/$req" ] || [ ! -f "$HERE/$req" ]; then
      die "must run from a $SHARED checkout (missing $req under $HERE); do not run a copied script"
    fi
  done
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
want_doppler=false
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
    --doppler)
      want_doppler=true
      shift
      ;;
    --doppler-identity)
      [ $# -ge 2 ] || die "$1 requires a value"
      identity=$2
      want_doppler=true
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
installable=false
flat_layout_skipped=false
pypi=false
use_doppler=false
py_versions=""
install_cmd=""
test_cmd="pytest"
uses_pytest=true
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
declare -a dropped_checks=()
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

  if [ ! -L "$path/.github" ] && [ ! -L "$path/.github/workflows" ] && [ -d "$path/.github/workflows" ] &&
    grep -rlq 'gh-action-pypi-publish' "$path/.github/workflows" 2>/dev/null; then
    pypi=true
  fi
  if [ "$want_pypi" = true ]; then pypi=true; fi

  detect_old_workflows
  detect_dropped_checks
  detect_doppler

  if $has_python; then detect_python; fi
  if [ "$want_package" = false ]; then
    package=false
    installable=false
  fi
  if [ "$want_package" = true ]; then
    package=true
    installable=true
  fi
  if $has_bash; then detect_bash; fi
  if $has_tofu; then detect_tofu; fi
  if $has_arduino; then detect_arduino; fi
  if $has_pages; then detect_pages; fi
  detect_config_lint
}

detect_doppler() {
  use_doppler=false
  if $want_doppler || $has_pages; then
    use_doppler=true
    return 0
  fi
  if is_safe_file doppler.yaml || is_safe_file .doppler.yaml; then
    use_doppler=true
    return 0
  fi
  local found
  found=$(
    python3 - "$path" <<'PY'
import os
import re
import stat
import sys
from pathlib import Path

root = Path(sys.argv[1]).resolve(strict=True)
MAX_BYTES = 262144
MAX_REGULAR_FILES = 50
MAX_DIR_ENTRIES = 500
PAT = re.compile(r"DOPPLER_IDENTITY_ID|DOPPLER_TOKEN|doppler-project|doppler-config|dopplerhq/")
nofollow = getattr(os, "O_NOFOLLOW", 0)
odir = getattr(os, "O_DIRECTORY", 0)
nonblock = getattr(os, "O_NONBLOCK", 0)

cur_fd = -1
try:
    cur_fd = os.open(root, os.O_RDONLY | odir)
    for seg in (".github", "workflows"):
        nxt = os.open(seg, os.O_RDONLY | nofollow | odir, dir_fd=cur_fd)
        os.close(cur_fd)
        cur_fd = nxt
except OSError:
    if cur_fd >= 0:
        os.close(cur_fd)
    print("false")
    sys.exit(0)

try:
    all_names = sorted(n for n in os.listdir(cur_fd) if n.endswith((".yml", ".yaml")))
    regular_scanned = 0
    capped = False
    for idx, name in enumerate(all_names):
        if idx >= MAX_DIR_ENTRIES or regular_scanned >= MAX_REGULAR_FILES:
            capped = True
            break
        fd = -1
        try:
            fd = os.open(name, os.O_RDONLY | nofollow | nonblock, dir_fd=cur_fd)
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode):
                continue
            regular_scanned += 1
            with os.fdopen(fd, "rb") as fh:
                fd = -1
                raw = fh.read(MAX_BYTES)
        except OSError:
            continue
        finally:
            if fd >= 0:
                os.close(fd)
        text = raw.decode("utf-8", errors="replace")
        for line in text.splitlines():
            stripped = line.lstrip()
            if stripped.startswith("#"):
                continue
            if PAT.search(line):
                print("true")
                sys.exit(0)
    if capped:
        print(
            "warning: workflow Doppler scan hit file cap; pass --doppler or --doppler-identity if needed",
            file=sys.stderr,
        )
finally:
    os.close(cur_fd)

print("false")
PY
  ) || die "failed to inspect workflows for Doppler references"
  if [ "$found" = "true" ]; then
    use_doppler=true
  fi
}

detect_dropped_checks() {
  dropped_checks=()
  [ ${#old_workflows[@]} -gt 0 ] || return 0
  local py_dropped
  py_dropped=$(
    cat <<'PY'
import os
import re
import stat
import sys
import unicodedata
from pathlib import Path

try:
    import yaml
except ImportError:
    yaml = None

root = Path(sys.argv[1]).resolve(strict=True)
names = sys.argv[2:22]  # cap at 20 replaced workflows
tracked = [p.decode("utf-8", "surrogateescape") for p in sys.stdin.buffer.read().split(b"\0") if p]
MAX_BYTES = 262144
MAX_ITEMS = 50
MAX_LEN = 160

SAFE_EXECUTABLES = frozenset({
    "python",
    "python3",
    "pytest",
    "ruff",
    "mypy",
    "flake8",
    "black",
    "isort",
    "pylint",
    "bandit",
    "yamllint",
    "ansible-lint",
    "shellcheck",
    "shfmt",
    "bash",
    "sh",
    "make",
    "tofu",
    "terraform",
    "tflint",
    "opa",
    "hugo",
    "npm",
    "go",
    "cargo",
})
SAFE_SUBCOMMANDS = frozenset({
    "unittest",
    "discover",
    "check",
    "format",
    "test",
    "validate",
    "lint",
    "fmt",
    "build",
    "doctest",
    "compileall",
})
FORBIDDEN_FLAGS = frozenset({
    "-c",
    "-e",
    "-h",
    "-u",
    "-d",
    "-f",
    "--header",
    "--user",
    "--token",
    "--password",
    "--passwd",
    "--secret",
    "--api-key",
    "--key",
    "--auth",
    "--cookie",
    "--data",
})
SAFE_TOKEN = re.compile(r"^[A-Za-z0-9._/-]{1,64}$")
SAFE_FLAG = re.compile(r"^(?:-[A-Za-z]|--[a-z][a-z0-9-]{1,20})$")
SAFE_LABEL = re.compile(r"^[A-Za-z0-9._/ -]{1,60}$")
OPAQUE_TOKEN = re.compile(r"[A-Za-z0-9_-]{24,}")

tracked_paths: set[str] = {"."}
for rel in tracked:
    tracked_paths.add(rel)
    tracked_paths.add("./" + rel)
    parts = rel.split("/")
    for i in range(1, len(parts)):
        d = "/".join(parts[:i])
        tracked_paths.add(d)
        tracked_paths.add("./" + d)


def has_opaque_segment(text: str) -> bool:
    return any(OPAQUE_TOKEN.search(seg) for seg in re.split(r"[/\s]+", text) if seg)


def is_safe_command(line: str) -> bool:
    tokens = line.split()
    if not tokens or len(tokens) > 12:
        return False
    if tokens[0] not in SAFE_EXECUTABLES:
        return False
    for tok in tokens[1:]:
        if not SAFE_TOKEN.fullmatch(tok) or has_opaque_segment(tok):
            return False
        if tok in SAFE_SUBCOMMANDS or tok in tracked_paths:
            continue
        if SAFE_FLAG.fullmatch(tok) and tok.lower() not in FORBIDDEN_FLAGS:
            continue
        return False
    return True


def is_safe_label(text: str) -> bool:
    return bool(SAFE_LABEL.fullmatch(text)) and not has_opaque_segment(text)


def sanitize(text: str) -> str:
    cleaned = []
    for ch in text:
        if ch in ("\r", "\n", "\t", "\u0085", "\u2028", "\u2029"):
            cleaned.append(" ")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp"):
            continue
        else:
            cleaned.append(ch)
    s = re.sub(r"\s+", " ", "".join(cleaned)).strip()
    if len(s) > MAX_LEN:
        s = s[: MAX_LEN - 3] + "..."
    return s


def read_safe(base: Path, rel_parts: list[str]) -> bytes | None:
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    odir = getattr(os, "O_DIRECTORY", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    cur_fd = -1
    try:
        cur_fd = os.open(base, os.O_RDONLY | odir)
        for seg in rel_parts[:-1]:
            if seg in ("", ".", ".."):
                return None
            nxt = os.open(seg, os.O_RDONLY | nofollow | odir, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt
        leaf = rel_parts[-1]
        if leaf in ("", ".", ".."):
            return None
        fd = os.open(leaf, os.O_RDONLY | nofollow | nonblock, dir_fd=cur_fd)
    except OSError:
        return None
    finally:
        if cur_fd >= 0:
            os.close(cur_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return fh.read(MAX_BYTES + 1)
    finally:
        if fd >= 0:
            os.close(fd)


results: list[str] = []
seen: set[str] = set()
truncated = 0

for name in names:
    safe_name = sanitize(name)
    raw = read_safe(root, [".github", "workflows", name])
    if raw is None or len(raw) > MAX_BYTES:
        entry = f"{safe_name}: (skipped: unreadable or oversized; inspect manually)"
        if entry not in seen:
            seen.add(entry)
            results.append(entry)
        continue
    if yaml is None:
        entry = f"{safe_name}: (PyYAML not installed; inspect manually)"
        if entry not in seen:
            seen.add(entry)
            results.append(entry)
        continue
    try:
        doc = yaml.safe_load(raw.decode("utf-8", errors="replace"))
    except Exception:
        entry = f"{safe_name}: (could not parse YAML; inspect manually)"
        if entry not in seen:
            seen.add(entry)
            results.append(entry)
        continue
    if not isinstance(doc, dict):
        continue
    jobs = doc.get("jobs")
    if not isinstance(jobs, dict):
        continue
    for job_id, job in jobs.items():
        if not isinstance(job, dict):
            continue
        steps = job.get("steps")
        if not isinstance(steps, list):
            continue
        for step in steps:
            if not isinstance(step, dict):
                continue
            run_val = step.get("run")
            if not isinstance(run_val, str) or not run_val.strip():
                continue
            safe_job = sanitize(str(job_id))
            if not is_safe_label(safe_job):
                safe_job = "job"
            label = safe_job
            step_name = step.get("name")
            if isinstance(step_name, str) and step_name.strip():
                safe_step = sanitize(step_name)
                if is_safe_label(safe_step):
                    label = f"{safe_job}/{safe_step}"
            for raw_line in run_val.splitlines():
                stripped = raw_line.strip()
                if not stripped or stripped.startswith("#"):
                    continue
                cmd = sanitize(stripped)
                if not cmd:
                    continue
                if not is_safe_command(stripped) or not is_safe_command(cmd):
                    cmd = "(custom run step omitted; inspect replaced workflow manually)"
                entry = f"{safe_name} ({label}): {cmd}"
                if entry in seen:
                    continue
                seen.add(entry)
                if len(results) < MAX_ITEMS:
                    results.append(entry)
                else:
                    truncated += 1

if truncated:
    results.append(f"... ({truncated} more commands truncated; inspect replaced workflows)")

out = sys.stdout.buffer
for item in results:
    out.write(item.encode("utf-8") + b"\0")
PY
  )
  local line py_pid
  exec 3< <(
    if [ ${#tracked_files[@]} -gt 0 ]; then
      printf '%s\0' "${tracked_files[@]}"
    fi | python3 -c "$py_dropped" "$path" "${old_workflows[@]}"
  )
  py_pid=$!
  while IFS= read -r -d '' -u 3 line; do
    dropped_checks+=("$line")
  done
  exec 3<&-
  wait "$py_pid" || die "failed to inspect replaced workflows"
}

detect_python() {
  local has_pp=false
  local has_setup_py=false
  local has_req=false
  local has_req_dev=false
  is_safe_file pyproject.toml && has_pp=true
  is_safe_file setup.py && has_setup_py=true
  is_safe_file requirements.txt && has_req=true
  is_safe_file requirements-dev.txt && has_req_dev=true

  # Single-pass Python metadata, layout, and test-runner inspection (no symlinks).
  local py_inspect
  py_inspect=$(
    cat <<'PY'
import os
import re
import stat
import sys
import tomllib
from pathlib import Path

root = Path(sys.argv[1]).resolve(strict=True)
has_pp = sys.argv[2] == "true"
has_req = sys.argv[3] == "true"
has_req_dev = sys.argv[4] == "true"
tracked = [p.decode("utf-8", "surrogateescape") for p in sys.stdin.buffer.read().split(b"\0") if p]

MAX_MANIFEST_BYTES = 1024 * 1024
MAX_TEST_BYTES = 262144
MAX_TEST_FILES = 200

FLAT_EXCLUDED = frozenset({
    "tests",
    "test",
    "docs",
    "doc",
    "build",
    "dist",
    "scripts",
    "examples",
    "benchmarks",
    "tools",
    "tasks",
    "fabfile",
    "venv",
    "node_modules",
    "__pycache__",
    "htmlcov",
    "vendor",
    "fixtures",
    "fixture",
})


def read_regular(rel: str, limit: int) -> bytes | None:
    parts = rel.split("/")
    if not parts or any(seg in ("", ".", "..") for seg in parts):
        return None
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    odir = getattr(os, "O_DIRECTORY", 0)
    nonblock = getattr(os, "O_NONBLOCK", 0)
    cur_fd = -1
    try:
        cur_fd = os.open(root, os.O_RDONLY | odir)
        for seg in parts[:-1]:
            nxt = os.open(seg, os.O_RDONLY | nofollow | odir, dir_fd=cur_fd)
            os.close(cur_fd)
            cur_fd = nxt
        fd = os.open(parts[-1], os.O_RDONLY | nofollow | nonblock, dir_fd=cur_fd)
    except OSError:
        return None
    finally:
        if cur_fd >= 0:
            os.close(cur_fd)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_size > limit:
            return None
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            data = fh.read(limit + 1)
            return None if len(data) > limit else data
    finally:
        if fd >= 0:
            os.close(fd)


py_versions = ""
declares_pkg = False
flat_layout_ambiguous = False
has_dev_extra = False
dev_extra_has_pytest = False
dev_extra_has_ruff = False
dev_extra_has_mypy = False
has_mypy_pp = False
smoke_script = ""
uses_pytest = False
uses_unittest = False
req_hashed = False
req_dev_hashed = False
req_has_pytest = False
req_dev_has_pytest = False
req_dev_has_ruff = False
req_dev_has_mypy = False

if has_pp:
    raw_pp = read_regular("pyproject.toml", MAX_MANIFEST_BYTES)
    if raw_pp is None:
        print("error: could not read pyproject.toml (missing, symlink, or >1 MiB)", file=sys.stderr)
        sys.exit(1)
    try:
        data = tomllib.loads(raw_pp.decode("utf-8"))
    except Exception as err:
        print(f"error: could not parse pyproject.toml: {err}", file=sys.stderr)
        sys.exit(1)

    project = data.get("project") if isinstance(data.get("project"), dict) else {}
    tool = data.get("tool") if isinstance(data.get("tool"), dict) else {}
    build_sys = data.get("build-system") if isinstance(data.get("build-system"), dict) else {}

    classifiers = project.get("classifiers") if isinstance(project.get("classifiers"), list) else []
    versions = sorted(
        {
            m.group(1)
            for c in classifiers
            if isinstance(c, str)
            for m in [re.search(r"Python :: (3\.\d+)$", c)]
            if m
        },
        key=lambda v: int(v.split(".")[1]),
    )
    if not versions:
        req_py = project.get("requires-python") if isinstance(project.get("requires-python"), str) else ""
        m = re.search(r">=\s*3\.(\d+)", req_py)
        low = int(m.group(1)) if m else 12
        versions = [f"3.{n}" for n in range(max(low, 12), 16)]
    py_versions = ", ".join(f'"{v}"' for v in versions)

    opt_deps = project.get("optional-dependencies") if isinstance(project.get("optional-dependencies"), dict) else {}
    has_dev_extra = "dev" in opt_deps
    dev_deps = opt_deps.get("dev") if isinstance(opt_deps.get("dev"), list) else []
    dev_extra_has_pytest = any(
        isinstance(dep, str) and ";" not in dep and re.match(r"^\s*pytest(?:[^A-Za-z0-9_-]|$)", dep, re.I)
        for dep in dev_deps
    )
    dev_extra_has_ruff = any(
        isinstance(dep, str) and ";" not in dep and re.match(r"^\s*ruff(?:[^A-Za-z0-9_-]|$)", dep, re.I)
        for dep in dev_deps
    )
    dev_extra_has_mypy = any(
        isinstance(dep, str) and ";" not in dep and re.match(r"^\s*mypy(?:[^A-Za-z0-9_-]|$)", dep, re.I)
        for dep in dev_deps
    )
    has_mypy_pp = "mypy" in tool
    if "pytest" in tool:
        uses_pytest = True

    dep_lists: list[object] = []
    if isinstance(project.get("dependencies"), list):
        dep_lists.append(project["dependencies"])
    for vals in opt_deps.values():
        if isinstance(vals, list):
            dep_lists.append(vals)
    for deps in dep_lists:
        for dep in deps:
            if isinstance(dep, str) and re.match(r"^\s*pytest(?:[^A-Za-z0-9_-]|$)", dep, re.I):
                uses_pytest = True

    scripts = project.get("scripts") if isinstance(project.get("scripts"), dict) else {}
    first_script = next(iter(scripts), "")
    if isinstance(first_script, str) and re.fullmatch(r"[A-Za-z0-9._-]+", first_script):
        smoke_script = first_script

    build_backend = build_sys.get("build-backend")
    has_build_sys = isinstance(build_backend, str) and bool(build_backend.strip())
    poetry = tool.get("poetry") if isinstance(tool.get("poetry"), dict) else {}
    setuptools_cfg = tool.get("setuptools") if isinstance(tool.get("setuptools"), dict) else {}
    has_pkg_meta = (
        (isinstance(project.get("name"), str) and bool(project["name"].strip()))
        or (isinstance(poetry.get("name"), str) and bool(poetry["name"].strip()))
        or isinstance(tool.get("flit"), dict)
        or isinstance(tool.get("hatch"), dict)
        or bool(setuptools_cfg)
    )
    declares_pkg = has_build_sys and has_pkg_meta

    if declares_pkg:
        backend = str(build_sys.get("build-backend") or "")
        is_setuptools = (not backend) or ("setuptools" in backend)
        explicit_layout = any(k in setuptools_cfg for k in ("packages", "py-modules", "package-dir"))
        src_dir = root / "src"
        has_src_layout = src_dir.is_dir() and not src_dir.is_symlink()
        if is_setuptools and not explicit_layout and not has_src_layout:
            top_dirs: list[str] = []
            try:
                for entry in os.scandir(root):
                    if entry.is_symlink() or not entry.is_dir(follow_symlinks=False):
                        continue
                    dname = entry.name
                    if dname.startswith(".") or dname.endswith(".egg-info") or dname in FLAT_EXCLUDED:
                        continue
                    top_dirs.append(dname)
            except OSError:
                top_dirs = []
            if len(top_dirs) >= 2:
                flat_layout_ambiguous = True


def parse_req_entries(text: str) -> list[str]:
    entries: list[str] = []
    buf = ""
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            if buf:
                entries.append(buf.strip())
                buf = ""
            continue
        line = re.sub(r"\s+#.*$", "", line).strip()
        if not line:
            continue
        if line.endswith("\\"):
            buf += line[:-1] + " "
        else:
            entries.append((buf + line).strip())
            buf = ""
    if buf.strip():
        entries.append(buf.strip())
    return entries


def scan_req(rel: str) -> tuple[bool, bool, bool, bool]:
    raw = read_regular(rel, MAX_MANIFEST_BYTES)
    if raw is None:
        return False, False, False, False
    text = raw.decode("utf-8", errors="replace")
    entries = parse_req_entries(text)
    active_reqs = [e for e in entries if e and not e.startswith("-")]
    hashed = bool(active_reqs) and all(
        re.search(r"--hash=sha(?:256|384|512):[0-9a-fA-F]+", e) is not None for e in active_reqs
    )
    has_pt = any(";" not in e and re.match(r"^\s*pytest(?:[^A-Za-z0-9_-]|$)", e, re.I) for e in active_reqs)
    has_rf = any(";" not in e and re.match(r"^\s*ruff(?:[^A-Za-z0-9_-]|$)", e, re.I) for e in active_reqs)
    has_mp = any(";" not in e and re.match(r"^\s*mypy(?:[^A-Za-z0-9_-]|$)", e, re.I) for e in active_reqs)
    return hashed, has_pt, has_rf, has_mp


if has_req:
    req_hashed, req_has_pytest, _, _ = scan_req("requirements.txt")
if has_req_dev:
    req_dev_hashed, req_dev_has_pytest, req_dev_has_ruff, req_dev_has_mypy = scan_req("requirements-dev.txt")
if req_has_pytest or req_dev_has_pytest:
    uses_pytest = True

for marker in ("pytest.ini", ".pytest.ini", "conftest.py", "tests/conftest.py", "test/conftest.py"):
    if marker in tracked:
        uses_pytest = True

unittest_dirs: set[str] = set()
scanned = 0
for rel in tracked:
    if not rel.endswith(".py"):
        continue
    parts = rel.split("/")
    base = parts[-1]
    if not (parts[0] in ("tests", "test") or base.startswith("test_") or base.endswith("_test.py") or base == "tests.py"):
        continue
    if scanned >= MAX_TEST_FILES:
        break
    scanned += 1
    raw = read_regular(rel, MAX_TEST_BYTES)
    if raw is None:
        continue
    text = raw.decode("utf-8", errors="replace")
    if re.search(r"^\s*(?:import\s+pytest\b|from\s+pytest\b)", text, re.M):
        uses_pytest = True
    if re.search(r"^\s*(?:import\s+unittest\b|from\s+unittest\b)", text, re.M):
        uses_unittest = True
        unittest_dirs.add(parts[0] if len(parts) > 1 else ".")

test_runner = "pytest"
unittest_dir = ""
if not uses_pytest and uses_unittest:
    test_runner = "unittest"
    if unittest_dirs == {"tests"}:
        unittest_dir = "tests"
    elif unittest_dirs == {"test"}:
        unittest_dir = "test"

for k, v in (
    ("py_versions", py_versions),
    ("declares_pkg", "true" if declares_pkg else "false"),
    ("flat_layout_ambiguous", "true" if flat_layout_ambiguous else "false"),
    ("has_dev_extra", "true" if has_dev_extra else "false"),
    ("dev_extra_has_pytest", "true" if dev_extra_has_pytest else "false"),
    ("dev_extra_has_ruff", "true" if dev_extra_has_ruff else "false"),
    ("dev_extra_has_mypy", "true" if dev_extra_has_mypy else "false"),
    ("has_mypy_pp", "true" if has_mypy_pp else "false"),
    ("smoke_script", smoke_script),
    ("test_runner", test_runner),
    ("unittest_dir", unittest_dir),
    ("req_hashed", "true" if req_hashed else "false"),
    ("req_dev_hashed", "true" if req_dev_hashed else "false"),
    ("req_has_pytest", "true" if req_has_pytest else "false"),
    ("req_dev_has_pytest", "true" if req_dev_has_pytest else "false"),
    ("req_dev_has_ruff", "true" if req_dev_has_ruff else "false"),
    ("req_dev_has_mypy", "true" if req_dev_has_mypy else "false"),
):
    print(f"{k}={v}")
PY
  )
  local info
  info=$(
    if [ ${#tracked_files[@]} -gt 0 ]; then
      printf '%s\0' "${tracked_files[@]}"
    fi | python3 -c "$py_inspect" "$path" "$has_pp" "$has_req" "$has_req_dev"
  ) || exit 1

  local declares_pkg=false flat_layout_ambiguous=false has_dev_extra=false
  local dev_extra_has_pytest=false dev_extra_has_ruff=false dev_extra_has_mypy=false
  local has_mypy_pp=false smoke_script=""
  local test_runner="pytest" unittest_dir=""
  local req_hashed=false req_dev_hashed=false req_has_pytest=false
  local req_dev_has_pytest=false req_dev_has_ruff=false req_dev_has_mypy=false
  local k v
  while IFS='=' read -r k v; do
    case $k in
      py_versions) py_versions=$v ;;
      declares_pkg) declares_pkg=$v ;;
      flat_layout_ambiguous) flat_layout_ambiguous=$v ;;
      has_dev_extra) has_dev_extra=$v ;;
      dev_extra_has_pytest) dev_extra_has_pytest=$v ;;
      dev_extra_has_ruff) dev_extra_has_ruff=$v ;;
      dev_extra_has_mypy) dev_extra_has_mypy=$v ;;
      has_mypy_pp) has_mypy_pp=$v ;;
      smoke_script) smoke_script=$v ;;
      test_runner) test_runner=$v ;;
      unittest_dir) unittest_dir=$v ;;
      req_hashed) req_hashed=$v ;;
      req_dev_hashed) req_dev_hashed=$v ;;
      req_has_pytest) req_has_pytest=$v ;;
      req_dev_has_pytest) req_dev_has_pytest=$v ;;
      req_dev_has_ruff) req_dev_has_ruff=$v ;;
      req_dev_has_mypy) req_dev_has_mypy=$v ;;
    esac
  done <<<"$info"

  [ -n "$py_versions" ] || py_versions='"3.12", "3.13", "3.14", "3.15"'

  # Package & editable install: only when the project declares a package (build
  # backend + package metadata, or setup.py) and does not hit setuptools'
  # ambiguous flat-layout discovery.
  if $declares_pkg && ! $flat_layout_ambiguous; then
    package=true
    installable=true
  elif $flat_layout_ambiguous; then
    package=false
    installable=false
    flat_layout_skipped=true
  elif $has_setup_py; then
    package=true
    installable=true
  else
    package=false
    installable=false
  fi
  if [ "$want_package" = false ]; then
    package=false
    installable=false
  elif [ "$want_package" = true ]; then
    package=true
    installable=true
  fi

  # Test runner: detected unittest vs pytest.
  if [ "$test_runner" = "unittest" ]; then
    uses_pytest=false
    if [ -n "$unittest_dir" ]; then
      test_cmd="python -m unittest discover -s $unittest_dir -v"
    else
      test_cmd="python -m unittest discover -v"
    fi
  else
    uses_pytest=true
    test_cmd="pytest"
  fi

  # Install: a hash-pinned dev lock, a dev extra, requirements.txt, or editable
  # install only when installable; stdlib-only non-package repos install nothing.
  if $has_req_dev; then
    if $req_dev_hashed; then
      install_cmd='pip install --require-hashes -r requirements-dev.txt'
    else
      install_cmd='pip install -r requirements-dev.txt'
    fi
    if $installable; then install_cmd="$install_cmd"$'\n''pip install --no-deps -e .'; fi
    if $uses_pytest && ! $req_dev_has_pytest; then
      install_cmd="$install_cmd"$'\n''pip install pytest'
    fi
  elif $installable && $has_dev_extra; then
    install_cmd='pip install -e ".[dev]"'
    if $uses_pytest && ! $dev_extra_has_pytest; then
      install_cmd="$install_cmd"$'\n''pip install pytest'
    fi
  elif $has_req; then
    if $req_hashed; then
      install_cmd='pip install --require-hashes -r requirements.txt'
    else
      install_cmd='pip install -r requirements.txt'
    fi
    if $uses_pytest && ! $req_has_pytest; then
      install_cmd="$install_cmd"$'\n''pip install pytest'
    fi
  elif $installable; then
    install_cmd='pip install -e .'
    if $uses_pytest; then
      install_cmd="$install_cmd"$'\n''pip install pytest'
    fi
  else
    if $uses_pytest; then
      install_cmd='pip install pytest'
    else
      install_cmd='true'
    fi
  fi

  # Lint: enforce ruff check and ruff format strictly (no advisory fallback);
  # add mypy where configured, ensuring every invoked tool is installed.
  local mypy=false
  if is_safe_file mypy.ini || $has_mypy_pp; then mypy=true; fi
  if $mypy; then
    if $has_req_dev; then
      lint_install="$install_cmd"
      if ! $req_dev_has_ruff; then
        lint_install="$lint_install"$'\n''pip install "ruff==0.17.3"'
      fi
      if ! $req_dev_has_mypy; then
        lint_install="$lint_install"$'\n''pip install mypy'
      fi
    elif $installable && $has_dev_extra; then
      lint_install="$install_cmd"
      if ! $dev_extra_has_ruff; then
        lint_install="$lint_install"$'\n''pip install "ruff==0.17.3"'
      fi
      if ! $dev_extra_has_mypy; then
        lint_install="$lint_install"$'\n''pip install mypy'
      fi
    else
      lint_install='pip install "ruff==0.17.3" mypy'
    fi
    lint_cmd='ruff check .'$'\n''ruff format --check .'$'\n''mypy'
  else
    lint_install='pip install "ruff==0.17.3"'
    lint_cmd='ruff check .'$'\n''ruff format --check .'
  fi

  # Smoke: the first console script, asked for its help (only when installable).
  if $installable && [ -n "$smoke_script" ]; then
    smoke_cmd="$smoke_script --help"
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
      echo "      id-token: write   # OIDC (Codecov upload)"
      echo "    with:"
      echo "      python-versions: '[$py_versions]'"
      if [ "$install_cmd" = "true" ]; then
        echo "      install-command: 'true'"
      else
        echo "      install-command: |"
        echo "        python -m pip install --upgrade pip"
        indent 8 <<<"$install_cmd"
      fi
      if [ ${#dropped_checks[@]} -gt 0 ]; then
        echo "      # Commands from replaced workflows (review and carry over any custom checks):"
        local dc
        for dc in "${dropped_checks[@]}"; do
          echo "      #   $dc"
        done
      fi
      echo "      test-command: $test_cmd"
      if ! $uses_pytest; then
        echo "      xdist: false   # stdlib unittest; pytest-xdist is not used"
      fi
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
      if ! $has_python && [ ${#dropped_checks[@]} -gt 0 ]; then
        echo "      # Commands from replaced workflows (review and carry over any custom checks):"
        local dc
        for dc in "${dropped_checks[@]}"; do
          echo "      #   $dc"
        done
      fi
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
      echo "      id-token: write       # plan job OIDC (off pull requests only)"
      if $use_doppler; then
        echo "    secrets:"
        echo '      DOPPLER_TOKEN: ${{ secrets.DOPPLER_TOKEN }}   # optional Service Token fallback; unset means OIDC only'
      fi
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
      if $use_doppler; then
        echo "      doppler-project: ci"
        echo "      doppler-config: ci"
        echo '      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}'
      fi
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
    if $use_doppler; then
      echo "      id-token: write         # Doppler OIDC and Scorecard publishing"
      echo "    secrets:"
      echo '      DOPPLER_TOKEN: ${{ secrets.DOPPLER_TOKEN }}   # optional Service Token fallback; unset means OIDC only'
    else
      echo "      id-token: write         # Scorecard publishing"
    fi
    echo "    with:"
    if ! $has_python; then
      echo "      codeql-languages: actions   # no Python here; CodeQL fails on a language with no source"
      echo '      pip-audit-requirements: ""'
    elif ! is_safe_file requirements.txt; then
      echo '      pip-audit-requirements: ""   # no requirements.txt; add a hash-pinned lock and name it here'
    fi
    echo "      scorecard: true"
    echo "      egress-policy: block"
    if $use_doppler; then
      echo "      doppler-project: ci"
      echo "      doppler-config: ci"
      echo '      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}'
    fi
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
      if $use_doppler; then
        echo "      id-token: write         # Doppler OIDC, keyless signing and provenance"
      else
        echo "      id-token: write         # keyless signing and provenance"
      fi
      echo "      attestations: write     # SLSA provenance record"
      echo "      security-events: write  # Trivy SARIF upload"
      if $use_doppler; then
        echo "    secrets:"
        echo '      DOPPLER_TOKEN: ${{ secrets.DOPPLER_TOKEN }}   # optional Service Token fallback; unset means OIDC only'
      fi
      echo "    with:"
      echo "      dockerfile: $dockerfile"
      echo "      push: \${{ startsWith(github.ref, 'refs/tags/v') }}"
      echo "      docker-test-command: |"
      echo "        # Replace with a real check of the image; this only proves it is not root."
      echo '        test "$(docker run --rm --entrypoint id "$IMAGE" -u)" != "0"'
      echo "      egress-policy: block"
      if $use_doppler; then
        echo "      doppler-project: ci"
        echo "      doppler-config: ci"
        echo '      doppler-identity-id: ${{ vars.DOPPLER_IDENTITY_ID }}'
      fi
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

# Ensure `.claude/worktrees/` is ignored in `.gitignore` so agent worktrees are
# never committed as mode-160000 gitlinks. Evaluates existing `.gitignore` rules
# with Git itself and fails closed on symlinks, non-regular, oversized, or
# unreadable `.gitignore` files.
write_gitignore() {
  python3 - "$path/.gitignore" "$out/.gitignore" <<'PY'
import os
import stat
import subprocess
import sys
import tempfile

src, dst = sys.argv[1:3]
MAX_BYTES = 1024 * 1024
ENTRY = "# Agent worktrees (prevent accidental gitlinks under .claude/)\n.claude/worktrees/\n"


def fail(msg: str) -> None:
    print(f"error: {msg}", file=sys.stderr)
    sys.exit(1)


def write_regular_nofollow(path_str: str, content: str) -> None:
    wflags = os.O_WRONLY | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
    fd = -1
    try:
        fd = os.open(path_str, wflags, 0o644)
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            fail("destination .gitignore must be a regular file")
        os.ftruncate(fd, 0)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fd = -1
            fh.write(content)
    except OSError:
        fail("destination .gitignore is a symlink, non-regular file, or cannot be written")
    finally:
        if fd >= 0:
            os.close(fd)


def is_effectively_ignored(gitignore_bytes: bytes) -> bool:
    git_env = {
        "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
        "GIT_CONFIG_NOSYSTEM": "1",
        "GIT_CONFIG_GLOBAL": os.devnull,
        "GIT_CONFIG_SYSTEM": os.devnull,
        "GIT_ATTR_NOSYSTEM": "1",
        "GIT_TEMPLATE_DIR": "",
    }
    try:
        with tempfile.TemporaryDirectory(prefix="gyst-gitignore-") as td:
            init = subprocess.run(
                ["git", "init", "-q", td],
                env=git_env,
                capture_output=True,
                text=True,
                timeout=15,
                check=False,
            )
            if init.returncode != 0:
                fail("could not initialize temporary git repository to evaluate .gitignore")
            with open(os.path.join(td, ".gitignore"), "wb") as fh:
                fh.write(gitignore_bytes)
            for probe in (".claude/worktrees/", ".claude/worktrees/probe"):
                chk = subprocess.run(
                    [
                        "git",
                        "-C",
                        td,
                        "-c",
                        "core.excludesFile=",
                        "--no-optional-locks",
                        "check-ignore",
                        "--no-index",
                        "-q",
                        "--",
                        probe,
                    ],
                    env=git_env,
                    capture_output=True,
                    text=True,
                    timeout=15,
                    check=False,
                )
                if chk.returncode == 1:
                    return False
                if chk.returncode != 0:
                    fail("git check-ignore failed while evaluating .gitignore")
            return True
    except (OSError, subprocess.SubprocessError):
        fail("could not run git to evaluate .gitignore")
        return False


if not os.path.lexists(src):
    write_regular_nofollow(dst, ENTRY)
    sys.exit(0)

flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0)
try:
    fd = os.open(src, flags)
except OSError:
    fail(".gitignore is a symlink or not a readable regular file")
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size > MAX_BYTES:
        fail(".gitignore must be a regular file of at most 1 MiB")
    with os.fdopen(fd, "rb") as fh:
        fd = -1
        raw = fh.read(MAX_BYTES + 1)
    if len(raw) > MAX_BYTES:
        fail(".gitignore exceeds 1 MiB")
    text = raw.decode("utf-8")
except (OSError, UnicodeDecodeError):
    fail(".gitignore could not be read as UTF-8")
finally:
    if fd >= 0:
        os.close(fd)

if is_effectively_ignored(raw):
    sys.exit(0)

sep = "" if not text else ("\n" if text.endswith("\n") else "\n\n")
write_regular_nofollow(dst, text + sep + ENTRY)
PY
}

write_files() {
  mkdir -p "$out/.github/workflows"
  write_hook
  write_readme_hook_line
  write_gitignore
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
  if [ -f "$path/.gitignore" ] && [ ! -L "$path/.gitignore" ]; then
    git -C "$path" add -- .gitignore
  fi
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

format_workflow_names() {
  # Sanitize workflow filenames for single-line stdout or inline Markdown.
  local mode=$1
  shift
  [ $# -gt 0 ] || return 0
  python3 - "$mode" "$@" <<'PY'
import re
import sys
import unicodedata

mode = sys.argv[1]
items = []
for raw in sys.argv[2:]:
    cleaned = []
    for ch in raw:
        if ch in ("\r", "\n", "\t", "\u0085", "\u2028", "\u2029"):
            cleaned.append(" ")
        elif ord(ch) < 0x20 or ord(ch) == 0x7F or unicodedata.category(ch) in ("Cc", "Cf", "Zl", "Zp"):
            continue
        else:
            cleaned.append(ch)
    s = re.sub(r"\s+", " ", "".join(cleaned)).strip()
    if mode == "markdown":
        s = s.replace("`", "'")
        items.append(f"`{s}`")
    else:
        items.append(s)
print(", ".join(items) if mode == "markdown" else " ".join(items))
PY
}

pr_body() {
  local dc safe_dc
  cat <<EOF
Written by \`scripts/new-repo.sh\` in $SHARED, pinned to $pin.

What it found and wrote:

- Languages: $(detected_languages_display)
- Container release: ${dockerfile:-none}
- Package release: $($package && echo "yes (PyPI: $pypi)" || echo no)
- Doppler: $($use_doppler && echo "yes" || echo "no")
- Required checks: $(required_checks | paste -sd, | sed 's/,/, /g')
$(if [ ${#old_workflows[@]} -gt 0 ]; then echo "- Replaced: $(format_workflow_names markdown "${old_workflows[@]}")"; fi)
$(if [ ${#kept_workflows[@]} -gt 0 ]; then echo "- Left alone: $(format_workflow_names markdown "${kept_workflows[@]}")"; fi)
EOF
  if [ ${#dropped_checks[@]} -gt 0 ]; then
    echo
    echo "Commands from replaced workflows to verify or carry over:"
    echo
    for dc in "${dropped_checks[@]}"; do
      safe_dc=${dc//\`/\'}
      echo "- \`$safe_dc\`"
    done
  fi
  cat <<EOF

Before merging: read the caller files once; every command in them came from what the repository already ran. A \`domain not allowed: <host>\` line in a job log names a host to add to \`extra-allowed-endpoints\`. Branch protection now requires the checks above.

\`.githooks/pre-commit\` is the shared gitleaks hook; it protects a checkout only after \`git config core.hooksPath .githooks\`. Push protection and CI are the two that always run.

🤖 Generated with [Claude Code](https://claude.com/claude-code)
EOF
}

repos_txt_listed() {
  grep -Fqx -- "$repo" "$HERE/baseline/repos.txt"
}

repos_txt_followup() {
  if repos_txt_listed; then
    return 0
  fi
  local branch_slug
  branch_slug=$(printf '%s' "$name" | tr '[:upper:]' '[:lower:]' | sed -E 's/[^a-z0-9._-]+/-/g; s/^-+//; s/-+$//')
  [ -n "$branch_slug" ] || branch_slug="repo"
  cat <<EOF

To add $repo to $SHARED's baseline/repos.txt (this checkout was not modified):
  git fetch origin
  git checkout -b baseline/add-$branch_slug origin/main
  printf '%s\n' '$repo' >> baseline/repos.txt
  git add baseline/repos.txt
  git commit -m "Add $repo to baseline/repos.txt"
  git push -u origin baseline/add-$branch_slug
  gh pr create --repo $SHARED --head baseline/add-$branch_slug --base main --title "Add $repo to baseline/repos.txt" --body "Track $repo in the baseline repository list."
EOF
}

# ---- main ------------------------------------------------------------------

require_gyst_checkout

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
if $flat_layout_skipped; then echo "editable:     skipped (ambiguous flat layout with multiple top-level dirs)"; fi
echo "doppler:      $use_doppler"
echo "config lint:  ${config_cmd:-no}"
if [ ${#old_workflows[@]} -gt 0 ]; then
  echo "replaces:     $(format_workflow_names plain "${old_workflows[@]}")"
else
  echo "replaces:     nothing"
fi
if [ ${#kept_workflows[@]} -gt 0 ]; then
  echo "leaves alone: $(format_workflow_names plain "${kept_workflows[@]}")"
else
  echo "leaves alone: nothing"
fi
if [ ${#dropped_checks[@]} -gt 0 ]; then
  echo "dropped checks:"
  for dc in "${dropped_checks[@]}"; do
    echo "  - $dc"
  done
fi
if repos_txt_listed; then
  echo "repos.txt:    already listed"
else
  echo "repos.txt:    not listed (not modified; see follow-up command)"
fi

if $dry_run; then
  write_files
  echo
  echo "wrote:"
  (
    cd "$out"
    find .github .githooks -type f 2>/dev/null | sort
    if [ -f .gitignore ] && [ ! -L .gitignore ]; then
      echo ".gitignore"
    fi
  )
  echo
  echo "would apply:"
  settings_plan
  repos_txt_followup
  exit 0
fi

out=$path
prepare_branch
write_files
commit_and_pr
apply_settings
repos_txt_followup

if $use_doppler && [ -z "$identity" ]; then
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
elif $use_doppler; then
  cat <<EOF

Done. DOPPLER_IDENTITY_ID set.
Then: python scripts/audit_baseline.py $repo
EOF
else
  cat <<EOF

Done. Doppler was not wired in (no CI secrets detected; re-run with --doppler-identity <UUID> if needed).
Then: python scripts/audit_baseline.py $repo
EOF
fi
