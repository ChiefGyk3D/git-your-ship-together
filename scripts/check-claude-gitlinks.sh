#!/usr/bin/env bash
# SPDX-License-Identifier: Apache-2.0
# Fail when the index holds a gitlink (mode 160000, an embedded repository or submodule) at or under .claude/.
# An agent worktree under .claude/worktrees/ looks like a nested repository, so `git add -A` records it as a
# gitlink (GYST #217, from SAFO #86). A legitimate submodule outside .claude/ is not flagged.
#
#   scripts/check-claude-gitlinks.sh                  run in a checkout; 0 clean, 1 gitlink found, 2 cannot tell
#   scripts/check-claude-gitlinks.sh --require-ignore also fail when .claude/worktrees/ is not git-ignored
#
# Reads the index of the current directory's repository, which in CI is the pull request's tree. No network.
# Exit 2 (cannot tell) also covers an unreadable index, git failure, and a bad argument; it is never a pass.
set -euo pipefail

usage() {
  cat <<'EOF'
Fail when the index holds a gitlink (mode 160000, an embedded repository or submodule) at or under .claude/.
An agent worktree under .claude/worktrees/ looks like a nested repository, so `git add -A` records it as a
gitlink (GYST #217, from SAFO #86). A legitimate submodule outside .claude/ is not flagged.

  scripts/check-claude-gitlinks.sh                  run in a checkout; 0 clean, 1 gitlink found, 2 cannot tell
  scripts/check-claude-gitlinks.sh --require-ignore also fail when .claude/worktrees/ is not git-ignored

Reads the index of the current directory's repository, which in CI is the pull request's tree. No network.
Exit 2 (cannot tell) also covers an unreadable index, git failure, and a bad argument; it is never a pass.
EOF
}

sanitize_display() {
  # Replace ASCII control characters (including CR, LF, TAB, ESC) so hostile paths stay on one safe line.
  LC_ALL=C printf '%s' "$1" | LC_ALL=C tr '[:cntrl:]' '?'
}

require_ignore=false
case $# in
  0) ;;
  1)
    case $1 in
      --require-ignore) require_ignore=true ;;
      -h | --help)
        usage
        exit 0
        ;;
      *)
        printf 'error: unknown option %s\n' "$(sanitize_display "$1")" >&2
        exit 2
        ;;
    esac
    ;;
  *)
    printf 'error: unexpected extra argument: %s\n' "$(sanitize_display "$2")" >&2
    exit 2
    ;;
esac

root=$(git --no-optional-locks rev-parse --show-toplevel 2>/dev/null) || {
  echo "error: not inside a git checkout" >&2
  exit 2
}
cd -- "$root" || {
  echo "error: cannot enter repository root" >&2
  exit 2
}

tmpbase=${TMPDIR:-/tmp}
tmpbase=${tmpbase%/}
# Read git output into temp files first: a failure inside a process substitution is invisible to set -e.
entries=$(mktemp "${tmpbase}/check-claude-gitlinks.XXXXXX") || {
  echo "error: cannot create temporary file; cannot tell" >&2
  exit 2
}
ignore_out=$(mktemp "${tmpbase}/check-claude-gitlinks.XXXXXX") || {
  rm -f -- "$entries"
  echo "error: cannot create temporary file; cannot tell" >&2
  exit 2
}
trap 'rm -f -- "$entries" "$ignore_out"' EXIT

git --no-optional-locks ls-files -s -z >"$entries" || {
  echo "error: cannot read the git index; cannot tell" >&2
  exit 2
}

valid_header() {
  local LC_ALL=C
  local re='^[0-7]{6} ([0-9a-f]{40}|[0-9a-f]{64}) [0-3]$'
  [[ $1 =~ $re ]]
}

status=0
entry=""
# -z: NUL-separated, so a path with spaces or newlines is named whole. Format: "<mode> <sha> <stage>\t<path>".
while IFS= read -r -d '' entry; do
  case $entry in
    *$'\t'*) ;;
    *)
      echo "error: malformed git ls-files entry; cannot tell" >&2
      exit 2
      ;;
  esac
  header=${entry%%$'\t'*}
  path=${entry#*$'\t'}
  if [ -z "$path" ] || ! valid_header "$header"; then
    echo "error: malformed git ls-files entry; cannot tell" >&2
    exit 2
  fi
  mode=${header%% *}
  if [ "$mode" = "160000" ]; then
    case $path in
      .claude | .claude/* | */.claude | */.claude/*)
        printf "error: gitlink (embedded repository) staged at %s; remove it with 'git rm --cached' and ignore .claude/worktrees/\n" "$(sanitize_display "$path")" >&2
        status=1
        ;;
    esac
  fi
done <"$entries"
if [ -n "$entry" ]; then
  echo "error: malformed git ls-files output (unterminated trailing record); cannot tell" >&2
  exit 2
fi

is_repo_ignored() {
  local target=$1 rc=0 src="" pat=""
  git -c core.excludesFile= --no-optional-locks check-ignore --no-index -q -- "$target" || rc=$?
  case $rc in
    0) ;;
    1) return 1 ;;
    *)
      echo "error: cannot evaluate git ignore rules; cannot tell" >&2
      exit 2
      ;;
  esac
  : >"$ignore_out"
  rc=0
  printf '%s\0' "$target" | git -c core.excludesFile= --no-optional-locks check-ignore -v -z --no-index --stdin >"$ignore_out" || rc=$?
  case $rc in
    0) ;;
    1) return 1 ;;
    *)
      echo "error: cannot evaluate git ignore rules; cannot tell" >&2
      exit 2
      ;;
  esac
  {
    IFS= read -r -d '' src && IFS= read -r -d '' _ && IFS= read -r -d '' pat && IFS= read -r -d '' _
  } <"$ignore_out" || return 1
  case $pat in
    !*) return 1 ;;
  esac
  case $src in
    .gitignore | .claude/.gitignore | .claude/worktrees/.gitignore) return 0 ;;
    *) return 1 ;;
  esac
}

if $require_ignore; then
  if ! is_repo_ignored .claude/worktrees/ || ! is_repo_ignored .claude/worktrees/probe; then
    echo "error: .claude/worktrees/ is not ignored in .gitignore; add '.claude/worktrees/' to .gitignore" >&2
    status=1
  fi
fi

if [ "$status" -eq 0 ]; then
  echo "ok: no gitlink under .claude/"
fi
exit "$status"
