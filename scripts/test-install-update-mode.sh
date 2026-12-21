#!/bin/sh
# shellcheck disable=SC2016 # the patterns and generated lines are literal shell text
set -eu

shell="${1:-sh}"
scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

{
  printf '%s\n' "die() { printf '%s\\n' \"\$*\" >&2; exit 1; }"
  sed -n '/^installer_message() {$/,/^PRINTERMS_LANGUAGE=/p' "$scripts/install.sh" | sed '$d'
  sed -n '/^install_update_mode() {$/,/^}$/p' "$scripts/install.sh"
  printf '%s\n' 'UPDATE_MODE_CHOICE=$(install_update_mode "$1") || exit 1'
  grep -x 'UPDATE_MODE=${UPDATE_MODE_CHOICE:-automatic}' "$scripts/install.sh" || true
  printf '%s\n' 'printf "%s|%s" "$UPDATE_MODE_CHOICE" "$UPDATE_MODE"'
} >"$tmp/mode.sh"
grep -q '^install_update_mode() {$' "$tmp/mode.sh" || { echo "FAIL: install_update_mode not found in install.sh" >&2; exit 1; }
grep -q '^UPDATE_MODE=\${UPDATE_MODE_CHOICE:-automatic}$' "$tmp/mode.sh" || { echo "FAIL: install.sh does not default the update mode to automatic" >&2; exit 1; }

failures=0
expect_mode() {
  got=$("$shell" "$tmp/mode.sh" "$1" 2>"$tmp/err") || {
    echo "FAIL: DCA_UPDATE_MODE='$1' was rejected: $(cat "$tmp/err")" >&2
    failures=$((failures + 1))
    return 0
  }
  if [ "$got" != "$2" ]; then
    echo "FAIL: DCA_UPDATE_MODE='$1' produced [$got], want [$2]" >&2
    failures=$((failures + 1))
  fi
}
expect_reject() {
  if "$shell" "$tmp/mode.sh" "$1" >/dev/null 2>"$tmp/err"; then
    echo "FAIL: DCA_UPDATE_MODE='$1' was accepted" >&2
    failures=$((failures + 1))
    return 0
  fi
  grep -q 'DCA_UPDATE_MODE: ' "$tmp/err" || {
    echo "FAIL: DCA_UPDATE_MODE='$1' error lacks the installer message: $(cat "$tmp/err")" >&2
    failures=$((failures + 1))
  }
}

expect_mode '' '|automatic'
expect_mode '   ' '|automatic'
expect_mode 'approval' 'approval|approval'
expect_mode 'automatic' 'automatic|automatic'
expect_mode ' Automatic ' 'automatic|automatic'
expect_mode 'APPROVAL' 'approval|approval'
expect_mode 'managed' 'managed|managed'
expect_mode ' Managed ' 'managed|managed'
for bad in 'manage' 'auto' 'approve' 'approval,automatic' 'automatic approval' 'automatic"' '"automatic"' \
  'automatic", "x": "y' 'managed,automatic' 'on' '1'; do
  expect_reject "$bad"
done

{
  printf '%s\n' 'SERVER_URL=https://api.printerms.com ENROLL_CODE= INSTALL_TICKET= DATA_DIR=/var/lib/printerms-agent'
  printf '%s\n' 'UPDATE_MODE=$1 CIDRS_CONFIG_LINE=$2'
  printf '%s\n' 'cat <<EOF'
  sed -n '/^  cat > "\$CONFIG_PATH" <<EOF$/,/^EOF$/p' "$scripts/install.sh" | sed '1d'
} >"$tmp/config.sh"
grep -q '"updates": { "mode": "\$UPDATE_MODE" },' "$tmp/config.sh" || { echo "FAIL: the new agent.json does not write updates.mode" >&2; exit 1; }
ranges_line='
  "cidrs": ["10.20.0.0/24"],'
for mode in automatic approval managed; do
  for cidrs in '' "$ranges_line"; do
    "$shell" "$tmp/config.sh" "$mode" "$cidrs" >"$tmp/agent.json"
    written=$(python3 -I -c 'import json, sys
config = json.load(open(sys.argv[1]))
print(config["updates"]["mode"])' "$tmp/agent.json" 2>"$tmp/err") || {
      echo "FAIL: the new agent.json ($mode, ranges '$cidrs') is not valid JSON: $(cat "$tmp/err")" >&2
      failures=$((failures + 1))
      continue
    }
    if [ "$written" != "$mode" ]; then
      echo "FAIL: the new agent.json wrote updates.mode [$written], want [$mode]" >&2
      failures=$((failures + 1))
    fi
  done
done

if [ "$failures" -ne 0 ]; then
  echo "install.sh DCA_UPDATE_MODE handling: $failures failure(s) under $shell" >&2
  exit 1
fi
echo "install.sh DCA_UPDATE_MODE handling OK under $shell"
