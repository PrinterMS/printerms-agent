#!/bin/sh
set -eu

shell="${1:-sh}"
scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

TOKEN=K7QM4P2XABCDEFGHIJKLMNOPQR
CHECKSUM=$(printf '%064d' 0 | tr 0 c)
mkdir "$tmp/bin" "$tmp/log"
cat > "$tmp/bin/id" <<'EOF'
#!/bin/sh
if [ "${1:-}" = -u ]; then echo "${TEST_UID:-0}"; else /usr/bin/id "$@"; fi
EOF
cat > "$tmp/bin/uname" <<'EOF'
#!/bin/sh
case "${1:-}" in -m) echo x86_64 ;; *) echo Linux ;; esac
EOF
printf '#!/bin/sh\nexit 0\n' > "$tmp/bin/systemctl"
cat > "$tmp/bin/curl" <<EOF
#!/bin/sh
case " \$* " in
  *setup-failure*)
    printf '%s\n' "\$@" > "$tmp/log/argv"
    cat > "$tmp/log/stdin"
    exit 0 ;;
esac
exit 22
EOF
chmod +x "$tmp/bin/id" "$tmp/bin/uname" "$tmp/bin/systemctl" "$tmp/bin/curl"

failures=0
fail() { echo "FAIL: $*" >&2; failures=$((failures + 1)); }

run_install() {
  _language=$1
  shift
  rm -f "$tmp/log/argv" "$tmp/log/stdin"
  status=0
  env PATH="$tmp/bin:$PATH" PRINTERMS_LANGUAGE="$_language" DCA_SERVER_URL=https://api.example.test/ \
    PRINTERMS_CHECKSUMS_SHA256="$CHECKSUM" \
    "$@" "$shell" "$scripts/install.sh" > "$tmp/out" 2> "$tmp/err" || status=$?
}

expect_report() {
  [ "$status" -ne 0 ] || fail "$1: installer exited 0"
  grep -Fq "$2" "$tmp/err" || fail "$1: stderr lacks the localized code line: $(cat "$tmp/err")"
  if [ ! -f "$tmp/log/argv" ]; then fail "$1: no setup-failure report was sent"; return 0; fi
  grep -Fxq "{\"code\":\"$3\"}" "$tmp/log/argv" || fail "$1: report does not carry $3: $(cat "$tmp/log/argv")"
  grep -Fxq 'https://api.example.test/api/v1/public/dca/install-link/setup-failure' "$tmp/log/argv" || fail "$1: report went to the wrong URL"
  grep -Fxq -- '--max-time' "$tmp/log/argv" && grep -Fxq 5 "$tmp/log/argv" || fail "$1: report is not bounded to 5 seconds"
  grep -Fxq -- '-K' "$tmp/log/argv" || fail "$1: token is not read from a curl config on stdin"
  if grep -Fq "$TOKEN" "$tmp/log/argv"; then fail "$1: the token is on curl's command line"; fi
  grep -Fxq "header = \"Authorization: Bearer $TOKEN\"" "$tmp/log/stdin" || fail "$1: stdin lacks the bearer header"
  if grep -Fq "$TOKEN" "$tmp/out" "$tmp/err"; then fail "$1: the token was printed"; fi
}

run_install hu DCA_INSTALL_TOKEN="$TOKEN"
expect_report "download failure" 'A telepítés nem sikerült. Hibakód: PMS-S009. Kérjük, mondja meg ezt a kódot a szolgáltatójának.' PMS-S009

run_install en DCA_INSTALL_TOKEN="$TOKEN"
expect_report "English download failure" 'Installation failed. Error code: PMS-S009. Please tell this code to your service provider.' PMS-S009

run_install hu DCA_INSTALL_TOKEN="$TOKEN" TEST_UID=1000
expect_report "not root" 'Hibakód: PMS-S001.' PMS-S001

run_install hu DCA_INSTALL_TOKEN="$TOKEN" PRINTERMS_DOWNLOAD_BASE=http://example.test
expect_report "insecure download base" 'Hibakód: PMS-S007.' PMS-S007

run_install hu DCA_INSTALL_TOKEN="$TOKEN" DCA_CIDRS=10.0.0.0/8
expect_report "invalid ranges" 'Hibakód: PMS-S008.' PMS-S008

printf '%s\n' "$(printf '%s' "$TOKEN" | tr 'A-Z' 'a-z')" > "$tmp/token"
chmod 600 "$tmp/token"
run_install hu DCA_INSTALL_TOKEN_FILE="$tmp/token"
expect_report "token file" 'Hibakód: PMS-S009.' PMS-S009
[ ! -e "$tmp/token" ] || fail "token file was not deleted"

run_install hu DCA_INSTALL_TOKEN_FILE="$tmp/missing-token"
[ "$status" -ne 0 ] && grep -Fq DCA_INSTALL_TOKEN "$tmp/err" || fail "missing token file was accepted"
[ ! -f "$tmp/log/argv" ] || fail "missing token file sent a report"

run_install hu
[ "$status" -ne 0 ] || fail "no-token run exited 0"
[ ! -f "$tmp/log/argv" ] || fail "an install without a token sent a report"
if grep -Fq 'PMS-' "$tmp/err"; then fail "an install without a token printed a support code"; fi

run_install hu DCA_INSTALL_TOKEN="$TOKEN" DCA_SERVER_URL=http://evil.example
[ "$status" -ne 0 ] && [ ! -f "$tmp/log/argv" ] || fail "an unvalidated server URL received a report"
run_install hu DCA_INSTALL_TOKEN=not-a-token
[ "$status" -ne 0 ] && [ ! -f "$tmp/log/argv" ] || fail "an invalid token was reported"

{
  printf '%s\n' "die() { printf '%s\\n' \"\$*\" >&2; exit 1; }" "log() { printf '[printerms] %s\\n' \"\$*\"; }"
  sed -n '/^installer_message() {$/,/^PRINTERMS_LANGUAGE=/p' "$scripts/install.sh" | sed '$d'
  sed -n '/^report_install_failure() {$/,/^}$/p' "$scripts/install.sh"
  sed -n '/^report_unjoined_install_link() {$/,/^}$/p' "$scripts/install.sh"
  # shellcheck disable=SC2016 # the generated script expands its own arguments
  printf '%s\n' 'INSTALL_TOKEN=$1; RUNTIME_DATA_DIR=$2; ENROLL_CODE=""; REPORT_SERVER_URL=https://api.example.test' \
    'report_unjoined_install_link' 'echo completed'
} > "$tmp/unjoined.sh"
mkdir "$tmp/state"
rm -f "$tmp/log/argv"
PATH="$tmp/bin:$PATH" PRINTERMS_LANGUAGE=hu "$shell" "$tmp/unjoined.sh" "$TOKEN" "$tmp/state" > "$tmp/out" 2> "$tmp/err" ||
  fail "unjoined check changed the exit status"
grep -Fq 'Hibakód: PMS-S019.' "$tmp/err" || fail "unjoined install did not print PMS-S019"
grep -Fxq '{"code":"PMS-S019"}' "$tmp/log/argv" 2>/dev/null || fail "unjoined install did not report PMS-S019"
if grep -Fq "$TOKEN" "$tmp/log/argv" 2>/dev/null; then fail "unjoined report put the token on curl's command line"; fi
grep -Fxq completed "$tmp/out" || fail "unjoined check stopped the installer"
printf 'device-token\n' > "$tmp/state/device_token"
rm -f "$tmp/log/argv"
PATH="$tmp/bin:$PATH" PRINTERMS_LANGUAGE=hu "$shell" "$tmp/unjoined.sh" "$TOKEN" "$tmp/state" > "$tmp/out" 2> "$tmp/err"
[ ! -f "$tmp/log/argv" ] && [ ! -s "$tmp/err" ] || fail "a joined install was reported"

if [ "$failures" -ne 0 ]; then
  echo "$failures install failure report check(s) failed" >&2
  exit 1
fi
echo "install.sh install link failure reporting: ok ($shell)"
