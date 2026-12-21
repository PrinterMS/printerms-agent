#!/bin/sh
set -eu

shell="${1:-sh}"
scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

{
  printf '%s\n' "die() { printf '%s\\n' \"\$*\" >&2; exit 1; }"
  sed -n '/^installer_message() {$/,/^PRINTERMS_LANGUAGE=/p' "$scripts/install.sh" | sed '$d'
  sed -n '/^normalize_install_token() {$/,/^}$/p' "$scripts/install.sh"
  # shellcheck disable=SC2016 # the generated script expands its own argument
  printf '%s\n' 'normalize_install_token "$1"'
} >"$tmp/token.sh"
grep -q '^normalize_install_token() {$' "$tmp/token.sh" || { echo "FAIL: normalize_install_token not found in install.sh" >&2; exit 1; }

failures=0
expect_ok() {
  got=$(PRINTERMS_LANGUAGE=hu "$shell" "$tmp/token.sh" "$1" 2>"$tmp/err") || {
    echo "FAIL: token '$1' was rejected: $(cat "$tmp/err")" >&2
    failures=$((failures + 1))
    return 0
  }
  if [ "$got" != "$2" ]; then
    echo "FAIL: token '$1' produced [$got], want [$2]" >&2
    failures=$((failures + 1))
  fi
}
expect_reject() {
  if PRINTERMS_LANGUAGE=hu "$shell" "$tmp/token.sh" "$1" >/dev/null 2>"$tmp/err"; then
    echo "FAIL: token '$1' was accepted" >&2
    failures=$((failures + 1))
  elif ! grep -q 'DCA_INSTALL_TOKEN' "$tmp/err"; then
    echo "FAIL: token '$1' rejected without the localized message: $(cat "$tmp/err")" >&2
    failures=$((failures + 1))
  fi
}

expect_ok K7QM4P2XABCDEFGHIJKLMNOPQR K7QM4P2XABCDEFGHIJKLMNOPQR
expect_ok k7qm4p2xabcdefghijklmnopqr K7QM4P2XABCDEFGHIJKLMNOPQR
expect_reject K7QM4P2XABCDEFGHIJKLMNOPQ
expect_reject K7QM4P2XABCDEFGHIJKLMNOPQRS
expect_reject K7QM4P2XABCDEFGHIJKLMNOP01
expect_reject 'K7QM4P2XABCDEFGHIJKLMN;rm '
expect_reject '$(id)AAAAAAAAAAAAAAAAAAAAAAA'

if [ "$failures" -ne 0 ]; then
  echo "$failures install token check(s) failed" >&2
  exit 1
fi
echo "install.sh DCA_INSTALL_TOKEN validation: ok ($shell)"
