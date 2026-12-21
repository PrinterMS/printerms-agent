#!/bin/sh
set -eu

shell="${1:-sh}"
scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

{
  printf '%s\n' "die() { printf '%s\\n' \"\$*\" >&2; exit 1; }"
  sed -n '/^installer_message() {$/,/^PRINTERMS_LANGUAGE=/p' "$scripts/install.sh" | sed '$d'
  sed -n '/^scan_range_invalid() {$/,/^sha256_file() {$/p' "$scripts/install.sh" | sed '$d'
  # shellcheck disable=SC2016 # the generated script expands its own argument
  printf '%s\n' 'scan_ranges_json "$1"'
} >"$tmp/ranges.sh"
grep -q '^scan_ranges_json() {$' "$tmp/ranges.sh" || { echo "FAIL: scan_ranges_json not found in install.sh" >&2; exit 1; }

failures=0
expect_ok() {
  got=$("$shell" "$tmp/ranges.sh" "$1" 2>"$tmp/err") || {
    echo "FAIL: DCA_CIDRS='$1' was rejected: $(cat "$tmp/err")" >&2
    failures=$((failures + 1))
    return 0
  }
  if [ "$got" != "$2" ]; then
    echo "FAIL: DCA_CIDRS='$1' produced [$got], want [$2]" >&2
    failures=$((failures + 1))
  fi
}
expect_reject() {
  if "$shell" "$tmp/ranges.sh" "$1" >/dev/null 2>"$tmp/err"; then
    echo "FAIL: DCA_CIDRS='$1' was accepted" >&2
    failures=$((failures + 1))
    return 0
  fi
  grep -q 'DCA_CIDRS: ' "$tmp/err" || {
    echo "FAIL: DCA_CIDRS='$1' error lacks the installer message: $(cat "$tmp/err")" >&2
    failures=$((failures + 1))
  }
}

expect_ok '10.20.0.0/24,10.20.1.15' '"10.20.0.0/24", "10.20.1.15"'
expect_ok '  10.20.0.5/24 ,	10.20.1.15  ' '"10.20.0.0/24", "10.20.1.15"'
expect_ok '10.1.1.0/24,10.1.1.7/24,10.1.1.9,10.1.1.9' '"10.1.1.0/24", "10.1.1.9"'
expect_ok '172.16.9.9/16' '"172.16.0.0/16"'
expect_ok '10.20.0.5/32' '"10.20.0.5/32"'
expect_ok '1.0.0.0/16' '"1.0.0.0/16"'
expect_ok ' , ,, ' ''
expect_ok '192.168.255.254/31' '"192.168.255.254/31"'

for bad in '10.0.0.0/15' '10.0.0.0/33' '10.0.0.0/' '10.0.0.0/024' '10.0.0.0/+24' '10.0.0.0/24/1' \
  'fd00::1' 'fd00::/64' '::ffff:10.0.0.1' 'printer.local' '10.0.0.01' '10.0.0.256' '10.0.0' '10.0.0.0.1' \
  '10.0.0.1-10.0.0.9' '10.0.0.1 /24' '127.0.0.1' '127.1.0.0/16' '224.0.0.251' '239.255.0.0/16' \
  '0.0.0.0' '0.1.2.3' '0.20.0.0/16' '255.255.255.255' '255.255.255.255/32' '10.0.0.0/24,nope' '"10.0.0.1"'; do
  expect_reject "$bad"
done

many=""
index=0
while [ "$index" -lt 64 ]; do
  many="${many}10.0.$index.1,"
  index=$((index + 1))
done
got=$("$shell" "$tmp/ranges.sh" "${many}10.0.0.1") || { echo "FAIL: 64 distinct items were rejected" >&2; failures=$((failures + 1)); }
[ "$(printf '%s' "$got" | tr -cd ',' | wc -c | tr -d ' ')" = 63 ] || { echo "FAIL: 64 distinct items produced [$got]" >&2; failures=$((failures + 1)); }
expect_reject "${many}10.1.0.1"

if [ "$failures" -ne 0 ]; then
  echo "install.sh DCA_CIDRS validation: $failures failure(s) under $shell" >&2
  exit 1
fi
echo "install.sh DCA_CIDRS validation OK under $shell"
