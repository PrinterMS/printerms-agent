#!/bin/sh
set -eu

shell="${1:-sh}"
scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

sed -n '/^hand_over_install_token() {$/,/^}$/p' "$scripts/install.sh" >"$tmp/function.sh"
grep -q '^hand_over_install_token() {$' "$tmp/function.sh" || { echo "FAIL: hand_over_install_token not found in install.sh" >&2; exit 1; }

failures=0
fail() {
  echo "FAIL: $1" >&2
  failures=$((failures + 1))
}

run_handover() {
  goos=$1
  data="$tmp/$goos"
  mkdir -p "$data"
  printf 'old\n' >"$data/install-token"
  {
    printf '%s\n' "GOOS=$goos" 'SERVICE_USER=printerms-agent' "RUNTIME_DATA_DIR=$data" 'INSTALL_TOKEN=K7QM4P2XABCDEFGHIJKLMNOPQR'
    printf '%s\n' "chown() { printf '%s\\n' \"\$*\" >>\"$tmp/chown.$goos\"; }"
    cat "$tmp/function.sh"
    printf '%s\n' 'hand_over_install_token'
  } >"$tmp/run.$goos.sh"
  : >"$tmp/chown.$goos"
  "$shell" "$tmp/run.$goos.sh" || fail "$goos: the handover failed"
  if [ "$(cat "$data/install-token")" != K7QM4P2XABCDEFGHIJKLMNOPQR ]; then
    fail "$goos: the token file has the wrong content"
  fi
  mode=$(ls -l "$data/install-token" | cut -c1-10)
  [ "$mode" = "-rw-------" ] || fail "$goos: the token file is $mode, want -rw-------"
  if [ -n "$(ls -A "$data" | grep -v '^install-token$' || true)" ]; then
    fail "$goos: a temporary token file was left behind: $(ls -A "$data")"
  fi
}

run_handover linux
case "$(cat "$tmp/chown.linux")" in
  "printerms-agent:printerms-agent $tmp/linux/.install-token."*) ;;
  *) fail "linux: chown was [$(cat "$tmp/chown.linux")], want the printerms-agent account" ;;
esac

run_handover darwin
case "$(cat "$tmp/chown.darwin")" in
  "_printerms:_printerms $tmp/darwin/.install-token."*) ;;
  *) fail "darwin: chown was [$(cat "$tmp/chown.darwin")], want the _printerms account the macOS collector runs as" ;;
esac

if [ "$failures" -ne 0 ]; then
  echo "$failures install token handover check(s) failed" >&2
  exit 1
fi
echo "install.sh install token handover: ok ($shell)"
