#!/bin/sh
set -eu
scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

sed -n '/^installer_message() {$/,/^PRINTERMS_LANGUAGE=/p' "$scripts/install.sh" | sed '$d' > "$tmp/messages.sh"
printf '%s\n' 'installer_message "$@"' >> "$tmp/messages.sh"
languages=$(sed -n 's/^    \([a-z][a-z]\):.*/\1/p' "$scripts/install.sh" | sort -u)
for language in $languages; do
  keys=$(sed -n "s/^    $language:\([^)]*\)).*/\1/p" "$scripts/install.sh")
  printf '%s\n' "$keys" > "$tmp/$language.keys"
  for key in $keys; do
    PRINTERMS_LANGUAGE=$language sh "$tmp/messages.sh" "$key" 'literal %s $(not-a-command) " & value' > "$tmp/message"
    [ -s "$tmp/message" ] || { echo "Empty $language installer message: $key" >&2; exit 1; }
  done
done
for language in $languages; do cmp "$tmp/hu.keys" "$tmp/$language.keys"; done
if grep -n '[áéíóöőúüűÁÉÍÓÖŐÚÜŰ]' "$scripts/install.sh" | grep -v '^[0-9]*: *#' | grep -v '^[0-9]*:    [a-z][a-z]:' > "$tmp/untranslated"; then
  echo 'Installer text outside the released catalogues:' >&2
  cat "$tmp/untranslated" >&2; exit 1
fi
PRINTERMS_LANGUAGE=en sh "$tmp/messages.sh" range_invalid 'literal %s $(not-a-command)' > "$tmp/message"
grep -Fq 'invalid IPv4 address or range: literal %s $(not-a-command)' "$tmp/message"
PRINTERMS_LANGUAGE=hu sh "$tmp/messages.sh" range_invalid '10.0.0.999' > "$tmp/message"
grep -Fq 'érvénytelen IPv4-cím vagy tartomány: 10.0.0.999' "$tmp/message"

mkdir "$tmp/bin"
printf '#!/bin/sh\necho SHOULD-NOT-RUN >&2\nexit 99\n' > "$tmp/bin/id"
chmod +x "$tmp/bin/id"
for invalid in zz EN 'en; injected'; do
  if PRINTERMS_LANGUAGE=$invalid PATH="$tmp/bin:$PATH" sh "$scripts/install.sh" > "$tmp/out" 2>&1; then
    echo "Unsupported installer language accepted: $invalid" >&2; exit 1
  fi
  grep -Fq 'Unsupported PRINTERMS_LANGUAGE. Use ' "$tmp/out"
  if grep -Fq SHOULD-NOT-RUN "$tmp/out"; then echo 'Language checked after machine probe' >&2; exit 1; fi
done

sed -n '/^show_activation_code() {$/,/^on_exit() {$/p' "$scripts/install.sh" | sed '$d' > "$tmp/activation.sh"
mkdir "$tmp/state"
printf '#!/bin/sh\nprintf "language=%%s\\n" "$PRINTERMS_LANGUAGE"\nprintf "arg=%%s\\n" "$@"\n' > "$tmp/agent with spaces"
chmod +x "$tmp/agent with spaces"
cat >> "$tmp/activation.sh" <<'EOF'
log() { printf '%s\n' "$*"; }
installer_message() { printf '%s' "$1"; }
RUNTIME_DATA_DIR=$1
BIN_PATH=$2
CONFIG_PATH=$3
ENROLL_CODE=''
show_activation_code
EOF
PRINTERMS_LANGUAGE=en sh "$tmp/activation.sh" "$tmp/state" "$tmp/agent with spaces" "$tmp/config with spaces.json" > "$tmp/activation"
grep -Fq 'language=en' "$tmp/activation"
grep -Fxq "arg=$tmp/config with spaces.json" "$tmp/activation"
grep -Fxq 'arg=--activation-code' "$tmp/activation"
echo 'install.sh released messages, early validation and activation language OK'
