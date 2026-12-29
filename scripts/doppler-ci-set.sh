#!/usr/bin/env bash
# Put one CI credential into the shared `ci` config. The value is typed once
# with echo off; it never appears on a command line, in shell history, or in
# this script's output.
#
#   scripts/doppler-ci-set.sh SNYK_TOKEN
#
# A multi-line value (a PEM private key) cannot be typed at the prompt, which
# reads one line. Give the file instead, and delete it afterwards:
#
#   DOPPLER_CI_CONFIG=prd scripts/doppler-ci-set.sh --from-file ./key.pem PROJECTS_APP_PRIVATE_KEY projects
#
# (the project-sync App key has its own `projects`/`prd` scope, never `ci`).
#
# Extra arguments name other projects to set the same value in (the default
# is the `ci` project alone). Set DOPPLER_CI_CONFIG to target a config other
# than `ci`.
set -euo pipefail

use_file=0
from_file=""
if [ "${1:-}" = "--from-file" ]; then
  if [ $# -lt 3 ]; then
    echo "usage: $0 [--from-file PATH] NAME [PROJECT...]" >&2
    exit 2
  fi
  use_file=1
  from_file=$2
  shift 2
fi
if [ $# -lt 1 ]; then
  echo "usage: $0 [--from-file PATH] NAME [PROJECT...]" >&2
  exit 2
fi
name=$1
shift
if [ $# -eq 0 ]; then
  set -- ci
fi
case $name in
  "" | [0-9]* | *[!ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_]*)
    echo "not a secret name: $name" >&2
    exit 2
    ;;
esac
config=${DOPPLER_CI_CONFIG:-ci}
case $config in
  "" | -* | *[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-]*)
    echo "not a config name: $config" >&2
    exit 2
    ;;
esac
for project in "$@"; do
  case $project in
    "" | -* | *[!abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-]*)
      echo "not a project name: $project" >&2
      exit 2
      ;;
  esac
done

if [ "$use_file" -eq 1 ]; then
  if [ -L "$from_file" ] || [ ! -f "$from_file" ] || [ ! -r "$from_file" ] || [ ! -s "$from_file" ]; then
    echo "not a readable, non-empty file: $from_file" >&2
    exit 1
  fi
  value=$(cat -- "$from_file")
  if [ -z "$value" ]; then
    echo "empty value, nothing set" >&2
    exit 1
  fi
else
  if ! read -rs -p "$name (input hidden): " value; then
    echo >&2
    echo "empty value, nothing set" >&2
    exit 1
  fi
  echo >&2
  if [ -z "$value" ]; then
    echo "empty value, nothing set" >&2
    exit 1
  fi
  if ! read -rs -p "$name again to confirm: " again; then
    echo >&2
    echo "values differ, nothing set" >&2
    exit 1
  fi
  echo >&2
  if [ "$value" != "$again" ]; then
    echo "values differ, nothing set" >&2
    exit 1
  fi
fi

status=0
for project in "$@"; do
  # `doppler secrets set` prints the new value back in a table; drop that.
  if printf '%s' "$value" | doppler secrets set "$name" --project "$project" --config "$config" >/dev/null; then
    echo "set $name in $project/$config"
  else
    echo "FAILED $name in $project/$config" >&2
    status=1
  fi
done
exit "$status"
