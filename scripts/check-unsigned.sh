#!/usr/bin/env bash
# ADR-0729
set -euo pipefail

path="${1:?usage: check-unsigned.sh <binary> <os> <arch>}"
os="${2:?}" arch="${3:?}"
sums="${PRINTERMS_UNSIGNED_SUMS:-}"

if [ -z "$sums" ]; then
  if [ "${PRINTERMS_REQUIRE_WINDOWS_SIGNING:-0}" = "1" ]; then
    echo "PRINTERMS_UNSIGNED_SUMS is required for a release build" >&2
    exit 1
  fi
  exit 0
fi

name="printerms-agent_${os}_${arch}"
[ "$os" = windows ] && name+=.exe
expected=$(awk -v n="$name" '$2 == n { print $1 }' "$sums")
[ -n "$expected" ] || { echo "$sums has no sum for $name" >&2; exit 1; }
if command -v sha256sum >/dev/null; then actual=$(sha256sum "$path"); else actual=$(shasum -a 256 "$path"); fi
actual=${actual%% *}
if [ "$actual" != "$expected" ]; then
  echo "$name differs from the scripts/build.sh output: $actual, expected $expected" >&2
  exit 1
fi
