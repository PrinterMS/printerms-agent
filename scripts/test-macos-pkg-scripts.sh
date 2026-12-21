#!/bin/sh
# shellcheck disable=SC2016 # the patterns and generated lines are literal shell text
set -eu

scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
installer="$scripts/install.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
package_scripts="$tmp/pkg-scripts"
sh "$scripts/render-macos-pkg-scripts.sh" "$package_scripts" || { echo "FAIL: the macOS package scripts do not render" >&2; exit 1; }
postinstall="$package_scripts/postinstall"

# shellcheck disable=SC1090,SC1091 # sourced for its functions only
PRINTERMS_PKG_FUNCTIONS_ONLY=1 . "$postinstall"

token=K7QM4P2XABCDEFGHIJKLMNOPQR
failures=0
for fn in darwin_free_service_id ensure_darwin_service_account own_darwin_state migrate_darwin_state set_config_data_dir; do
  command -v "$fn" >/dev/null 2>&1 || {
    echo "FAIL: the rendered postinstall does not define install.sh's $fn" >&2
    failures=$((failures + 1))
  }
done
if PRINTERMS_PKG_FUNCTIONS_ONLY=1 sh -c '. "$1"' sh "$scripts/../packaging/macos/scripts/postinstall" >/dev/null 2>&1; then
  echo "FAIL: the unrendered postinstall template runs without install.sh's helpers" >&2
  failures=$((failures + 1))
fi
expect() {
  got=$(package_install_token "$1")
  if [ "$got" != "$2" ]; then
    echo "FAIL: '$1' => [$got], want [$2]" >&2
    failures=$((failures + 1))
  fi
}
expect "/Users/anna/Downloads/PrinterMS-Agent-$token.pkg" "$token"
expect "/Users/anna/Downloads/printerms-agent-k7qm4p2xabcdefghijklmnopqr.PKG" "$token"
expect "/Users/anna/Downloads/PrinterMS-Agent-$token (1).pkg" "$token"
expect "/Users/anna/Downloads/PrinterMS-Agent-$token-2.pkg" "$token"
expect "/Users/anna/My Downloads/out/PrinterMS-Agent-$token (1).pkg" "$token"
expect "/Users/anna/Downloads/PrinterMS-Agent.pkg" ""
expect "/Users/anna/Downloads/PrinterMS-Agent-${token}X.pkg" ""
expect "/Users/anna/Downloads/PrinterMS-Agent-$token.pkg.zip" ""
expect "" ""

{
  printf '%s\n' 'SERVER_URL=https://api.printerms.com DATA_DIR="/Library/Application Support/PrinterMS/Agent/Data"'
  printf '%s\n' 'cat <<EOF'
  sed -n '/^  cat > "\$_config_tmp" <<EOF$/,/^EOF$/p' "$postinstall" | sed '1d'
} >"$tmp/config.sh"
sh "$tmp/config.sh" >"$tmp/agent.json"
written=$(python3 -I -c 'import json, sys
config = json.load(open(sys.argv[1]))
assert config["data_dir"] == "/Library/Application Support/PrinterMS/Agent/Data", config["data_dir"]
print(config["updates"]["mode"])' "$tmp/agent.json" 2>"$tmp/err") || {
  echo "FAIL: the new macOS agent.json is not valid JSON, lacks updates.mode or does not point at Data: $(cat "$tmp/err")" >&2
  failures=$((failures + 1))
  written=''
}
if [ -n "$written" ] && [ "$written" != automatic ]; then
  echo "FAIL: the new macOS agent.json wrote updates.mode [$written], want [automatic]" >&2
  failures=$((failures + 1))
fi

for script in preinstall postinstall; do
  grep -Fxq 'refuse_unsafe_binary_directory' "$package_scripts/$script" || {
    echo "FAIL: $script does not refuse an unsafe binary directory" >&2
    failures=$((failures + 1))
  }
done
expect_unsafe() {
  got=$(unsafe_binary_directory "$1")
  if [ "$got" != "$2" ]; then
    echo "FAIL: unsafe_binary_directory '$1' => [$got], want [$2]" >&2
    failures=$((failures + 1))
  fi
}
mkdir "$tmp/world" "$tmp/own"
chmod 777 "$tmp/world"
chmod 755 "$tmp/own"
ln -s /usr/bin "$tmp/link"
expect_unsafe "$tmp/world" "$tmp/world"
expect_unsafe "$tmp/link" "$tmp/link"
if [ "$(id -u)" -ne 0 ]; then
  expect_unsafe "$tmp/own" "$tmp/own"
fi
expect_unsafe /usr/bin ""
expect_unsafe /usr/bin/printerms-missing/bin ""

for step in \
  'ensure_darwin_service_account' \
  'install -d -o root -g wheel -m 700 "$CONFIG_DIR"' \
  'own_darwin_state "$CONFIG_DIR"' \
  'install -d -o _printerms -g _printerms -m 700 "$DATA_DIR"' \
  'migrate_darwin_state "$CONFIG_DIR" "$DATA_DIR"' \
  'chown _printerms:_printerms "$_token_tmp"' \
  'set_config_data_dir "$CONFIG_PATH" "$DATA_DIR"' \
  'chown root:_printerms "$CONFIG_DIR" "$CONFIG_PATH"' \
  'chmod 750 "$CONFIG_DIR"' \
  'chmod 640 "$CONFIG_PATH"' \
  'chown root:wheel "$DARWIN_UPDATE_ROOT"' \
  'chmod 700 "$DARWIN_UPDATE_ROOT"' \
  'install -d -o _printerms -g _printerms -m 700 "$DARWIN_RUNTIME_DIR"' \
  'chmod 644 "$PLIST_PATH" "$UPDATE_PLIST_PATH" "$DECOMMISSION_PLIST_PATH"' \
  'launchctl bootout system/com.printerms.agent.decommission 2>/dev/null || true' \
  'launchctl bootstrap system "$UPDATE_PLIST_PATH"' \
  'launchctl bootstrap system "$DECOMMISSION_PLIST_PATH"'; do
  for file in "$installer" "$postinstall"; do
    grep -Fq -- "$step" "$file" || {
      echo "FAIL: ${file##*/} lacks the macOS layout step: $step" >&2
      failures=$((failures + 1))
    }
  done
done

sed -n '/^  Darwin)$/,/^    ;;$/p' "$installer" | sed '1d;$d' >"$tmp/install-vars.sh"
[ -s "$tmp/install-vars.sh" ] || { echo "FAIL: the Darwin branch of the OS case was not found in install.sh" >&2; exit 1; }
printf '%s\n' 'CONFIG_PATH="$CONFIG_DIR/agent.json"' 'PRINTERMS_LANGUAGE=hu' >>"$tmp/install-vars.sh"
printf '%s\n' 'PRINTERMS_PKG_FUNCTIONS_ONLY=1 . "$1"' >"$tmp/pkg-vars.sh"
python3 -I -c '
import re
import sys

for name, path in (("install", sys.argv[1]), ("pkg", sys.argv[2])):
    source = open(path, encoding="utf-8").read()
    bodies = [m for m in re.findall(r"<<EOF\n(.*?)\nEOF\n", source, re.S) if "<plist" in m]
    if len(bodies) != 3:
        print(f"FAIL: {name} writes {len(bodies)} launchd plists, want the collector, update and decommission helpers", file=sys.stderr)
        sys.exit(1)
    for index, body in enumerate(bodies):
        open(f"{sys.argv[3]}/{name}-plist-{index}.body", "w", encoding="utf-8").write(body + "\n")
' "$installer" "$postinstall" "$tmp" || failures=$((failures + 1))
names='BIN_PATH CONFIG_DIR DATA_DIR CONFIG_PATH PLIST_PATH UPDATE_PLIST_PATH DECOMMISSION_PLIST_PATH DARWIN_UPDATE_ROOT DARWIN_RUNTIME_DIR DARWIN_SERVICE_USER PRINTERMS_LANGUAGE'
for name in install pkg; do
  {
    cat "$tmp/$name-vars.sh"
    printf '%s\n' 'RUNTIME_DATA_DIR="$DATA_DIR"'
    for var in $names; do
      printf 'printf "%%s=%%s\\n" %s "$%s"\n' "$var" "$var"
    done
    i=0
    while [ -f "$tmp/$name-plist-$i.body" ]; do
      printf 'cat >"$2/%s-plist-%s.xml" <<EOF\n' "$name" "$i"
      cat "$tmp/$name-plist-$i.body"
      printf '%s\n' 'EOF'
      i=$((i + 1))
    done
  } >"$tmp/render-$name.sh"
  sh "$tmp/render-$name.sh" "$postinstall" "$tmp" >"$tmp/$name.vars" 2>"$tmp/err" || {
    echo "FAIL: the $name macOS paths or plists do not render: $(cat "$tmp/err")" >&2
    failures=$((failures + 1))
  }
done
if ! cmp -s "$tmp/install.vars" "$tmp/pkg.vars"; then
  echo "FAIL: postinstall's macOS paths differ from install.sh's:" >&2
  diff "$tmp/install.vars" "$tmp/pkg.vars" >&2 || true
  failures=$((failures + 1))
fi
python3 -I -c '
import glob
import plistlib
import sys

def load(name):
    plists = {}
    for path in sorted(glob.glob(f"{sys.argv[1]}/{name}-plist-*.xml")):
        with open(path, "rb") as handle:
            job = plistlib.load(handle)
        plists[job.get("Label")] = job
    return plists

install, pkg = load("install"), load("pkg")
problems = []
want = {"com.printerms.agent", "com.printerms.agent.update", "com.printerms.agent.decommission"}
if set(install) != want or set(pkg) != want:
    problems.append(f"plist labels: install.sh {sorted(install)}, postinstall {sorted(pkg)}, want {sorted(want)}")
for label in sorted(want & set(install) & set(pkg)):
    if install[label] != pkg[label]:
        problems.append(f"{label} differs: install.sh {install[label]!r}, postinstall {pkg[label]!r}")
collector = pkg.get("com.printerms.agent", {})
user, group = collector.get("UserName"), collector.get("GroupName")
if user != "_printerms" or group != "_printerms":
    problems.append(f"the package collector runs as {user!r}:{group!r}, want _printerms")
for problem in problems:
    print("FAIL: " + problem, file=sys.stderr)
sys.exit(1 if problems else 0)
' "$tmp" || failures=$((failures + 1))

if [ "$failures" -ne 0 ]; then
  echo "$failures macOS package check(s) failed" >&2
  exit 1
fi
echo "macOS package scripts: ok"
