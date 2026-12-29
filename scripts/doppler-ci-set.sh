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
  value=$(
    python3 -I - "$from_file" <<'PY'
import os, stat, sys

MAX_BYTES = 1024 * 1024
path = sys.argv[1]
if not path:
    print("not a readable, non-empty file: ", file=sys.stderr)
    sys.exit(1)
try:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
except OSError:
    print(f"not a readable, non-empty file: {path}", file=sys.stderr)
    sys.exit(1)
try:
    st = os.fstat(fd)
    if not stat.S_ISREG(st.st_mode) or st.st_size == 0:
        print(f"not a readable, non-empty file: {path}", file=sys.stderr)
        sys.exit(1)
    if st.st_size > MAX_BYTES:
        print(f"file exceeds size limit ({MAX_BYTES} bytes): {path}", file=sys.stderr)
        sys.exit(1)
    chunks = []
    total = 0
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        total += len(chunk)
        if total > MAX_BYTES:
            print(f"file exceeds size limit ({MAX_BYTES} bytes): {path}", file=sys.stderr)
            sys.exit(1)
        chunks.append(chunk)
finally:
    os.close(fd)
data = b"".join(chunks)
if not data:
    print(f"not a readable, non-empty file: {path}", file=sys.stderr)
    sys.exit(1)
if b"\x00" in data:
    print(f"NUL byte is not allowed in secret file: {path}", file=sys.stderr)
    sys.exit(1)
if not data.strip():
    print("empty value, nothing set", file=sys.stderr)
    sys.exit(1)
sys.stdout.buffer.write(data + b"x")
PY
  )
  value=${value%x}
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
  # `doppler secrets set` prints the new value back in a table on stdout,
  # and errors on stderr can echo the submitted value; drop both streams.
  if printf '%s' "$value" | doppler secrets set "$name" --project "$project" --config "$config" >/dev/null 2>&1; then
    echo "set $name in $project/$config"
  else
    echo "FAILED $name in $project/$config" >&2
    status=1
  fi
done
exit "$status"
