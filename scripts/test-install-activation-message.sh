#!/bin/sh
set -eu

shell="${1:-sh}"
scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

sed -n '/^show_activation_code() {$/,/^}$/p' "$scripts/install.sh" >"$tmp/function.sh"
grep -q '^show_activation_code() {$' "$tmp/function.sh" || { echo "FAIL: show_activation_code not found in install.sh" >&2; exit 1; }

cat >"$tmp/agent" <<'AGENT'
#!/bin/sh
[ "${FAKE_JOIN:-0}" = 1 ] && printf 'token\n' >"$FAKE_DATA/device_token"
exit 0
AGENT
chmod +x "$tmp/agent"

run() {
  mkdir -p "$tmp/data"
  rm -f "$tmp/data/device_token"
  {
    printf '%s\n' "RUNTIME_DATA_DIR=$tmp/data" "BIN_PATH=$tmp/agent" 'CONFIG_PATH=/unused' 'ENROLL_CODE=' \
      "INSTALL_TOKEN=$1" 'PRINTERMS_LANGUAGE=en' "FAKE_DATA=$tmp/data" 'export FAKE_DATA' "FAKE_JOIN=$2" 'export FAKE_JOIN'
    printf '%s\n' 'log() { printf "%s\n" "$*"; }' 'installer_message() { printf "%s" "$1"; }'
    cat "$tmp/function.sh"
    printf '%s\n' 'show_activation_code'
  } >"$tmp/run.sh"
  "$shell" "$tmp/run.sh"
}

failures=0
expect_message() {
  if [ "$1" = yes ] && ! printf '%s' "$2" | grep -q code_background; then
    echo "FAIL: $3: the waiting message is missing" >&2
    failures=$((failures + 1))
  fi
  if [ "$1" = no ] && printf '%s' "$2" | grep -q code_background; then
    echo "FAIL: $3: an agent that joined was told it keeps waiting for a code" >&2
    failures=$((failures + 1))
  fi
}

expect_message no "$(run K7QM4P2XABCDEFGHIJKLMNOPQR 1)" "install link, joined"
expect_message yes "$(run K7QM4P2XABCDEFGHIJKLMNOPQR 0)" "install link, not joined"
expect_message yes "$(run '' 0)" "activation code"

if [ "$failures" -ne 0 ]; then
  echo "$failures activation message check(s) failed" >&2
  exit 1
fi
echo "install.sh closing message after --activation-code: ok ($shell)"
