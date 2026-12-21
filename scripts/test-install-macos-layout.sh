#!/bin/sh
# shellcheck disable=SC2016 # the patterns and generated lines are literal shell text
set -eu

shell="${1:-sh}"
scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
installer="$scripts/install.sh"
tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT

failures=0
fail() {
  echo "FAIL: $*" >&2
  failures=$((failures + 1))
}

sed -n '/^  Darwin)$/,/^    ;;$/p' "$installer" | sed '1d;$d' >"$tmp/darwin-vars.sh"
[ -s "$tmp/darwin-vars.sh" ] || { echo "FAIL: the Darwin branch of the OS case was not found in install.sh" >&2; exit 1; }
{
  cat "$tmp/darwin-vars.sh"
  printf '%s\n' 'CONFIG_PATH="$CONFIG_DIR/agent.json"'
  printf '%s\n' 'printf "%s\n%s\n%s\n" "$CONFIG_DIR" "$DATA_DIR" "$CONFIG_PATH"'
} >"$tmp/vars-print.sh"
"$shell" "$tmp/vars-print.sh" >"$tmp/vars.out" 2>"$tmp/err" || { echo "FAIL: the Darwin branch does not run: $(cat "$tmp/err")" >&2; exit 1; }
config_dir=$(sed -n 1p "$tmp/vars.out")
data_dir=$(sed -n 2p "$tmp/vars.out")
config_path=$(sed -n 3p "$tmp/vars.out")

[ "$config_dir" = "/Library/Application Support/PrinterMS/Agent" ] || fail "macOS CONFIG_DIR is [$config_dir]"
[ "$data_dir" = "$config_dir/Data" ] || fail "macOS DATA_DIR is [$data_dir], want [$config_dir/Data]: state must move out of the root-owned config directory"
[ "$config_path" = "$config_dir/agent.json" ] || fail "macOS CONFIG_PATH is [$config_path]"

python3 -I - "$installer" "$tmp" <<'PY'
import re
import sys

source = open(sys.argv[1], encoding="utf-8").read()
out = sys.argv[2]
bodies = [m for m in re.findall(r"<<EOF\n(.*?)\nEOF\n", source, re.S) if "<plist" in m]
for index, body in enumerate(bodies):
    open(f"{out}/plist-{index}.body", "w", encoding="utf-8").write(body + "\n")
PY
plist_count=$(ls "$tmp"/plist-*.body 2>/dev/null | wc -l | tr -d ' ')
[ "$plist_count" -ge 3 ] || fail "install.sh writes $plist_count launchd plists, want the collector, the update helper and the decommission helper"

i=0
while [ "$i" -lt "$plist_count" ]; do
  {
    cat "$tmp/darwin-vars.sh"
    printf '%s\n' 'CONFIG_PATH="$CONFIG_DIR/agent.json"'
    printf '%s\n' 'PRINTERMS_LANGUAGE=hu'
    printf '%s\n' 'RUNTIME_DATA_DIR="$DATA_DIR"'
    printf '%s\n' 'cat <<EOF'
    cat "$tmp/plist-$i.body"
    printf '%s\n' 'EOF'
  } >"$tmp/render-$i.sh"
  "$shell" "$tmp/render-$i.sh" >"$tmp/plist-$i.xml" 2>"$tmp/err" || fail "plist heredoc $i does not render: $(cat "$tmp/err")"
  i=$((i + 1))
done

python3 -I - "$tmp" "$plist_count" "$config_dir" "$data_dir" "$config_path" <<'PY' || failures=$((failures + 1))
import plistlib
import sys

tmp, count, config_dir, data_dir, config_path = sys.argv[1], int(sys.argv[2]), *sys.argv[3:6]
plists = {}
for i in range(count):
    try:
        with open(f"{tmp}/plist-{i}.xml", "rb") as handle:
            parsed = plistlib.load(handle)
    except Exception as error:  # noqa: BLE001 - any parse failure is a test failure
        print(f"FAIL: launchd plist {i} is not a valid property list: {error}", file=sys.stderr)
        sys.exit(1)
    plists[parsed.get("Label")] = parsed

problems = []
collector = plists.get("com.printerms.agent")
update = plists.get("com.printerms.agent.update")
helper = plists.get("com.printerms.agent.decommission")
for label, value in (("com.printerms.agent", collector), ("com.printerms.agent.update", update),
                     ("com.printerms.agent.decommission", helper)):
    if value is None:
        problems.append(f"no launchd plist labelled {label}")

if collector is not None:
    if collector.get("UserName") != "_printerms":
        problems.append(f"collector UserName is {collector.get('UserName')!r}, want '_printerms'")
    if collector.get("ProgramArguments", [None, None, None])[1:3] != ["--config", config_path]:
        problems.append(f"collector ProgramArguments = {collector.get('ProgramArguments')!r}: it must run with --config {config_path}")
    if not collector.get("StandardErrorPath", "").startswith(data_dir + "/"):
        problems.append(f"collector StandardErrorPath {collector.get('StandardErrorPath')!r} is not in the Data directory the collector owns")
    if collector.get("KeepAlive") is not True:
        problems.append("collector lost KeepAlive")

for label, value in (("update helper", update), ("decommission helper", helper)):
    if value is None:
        continue
    if value.get("UserName", "root") != "root":
        problems.append(f"the {label} must stay root, UserName is {value.get('UserName')!r}")
    arguments = value.get("ProgramArguments", [])
    if "--config" not in arguments or config_path not in arguments:
        problems.append(f"the {label} must read the root-owned config {config_path}: {arguments!r}")
    if not value.get("WatchPaths"):
        problems.append(f"the {label} has no WatchPaths, so nothing ever starts it")

if update is not None and "--privileged-update-helper" not in update.get("ProgramArguments", []):
    problems.append("the update helper lost --privileged-update-helper")
if helper is not None:
    if "--privileged-decommission-helper" not in helper.get("ProgramArguments", []):
        problems.append("the decommission helper does not run --privileged-decommission-helper")
    runtime = "/Library/Application Support/PrinterMS/AgentRuntime"
    watched = helper.get("WatchPaths", [])
    if not any(path == runtime or path.startswith(runtime + "/") for path in watched):
        problems.append(f"the decommission helper must watch {runtime}, watches {watched!r}")
    if any(path == data_dir or path.startswith(data_dir + "/") or path.startswith(config_dir + "/") for path in watched):
        problems.append("the decommission helper must not watch the collector's Data or the root-owned config directory")
    if helper.get("RunAtLoad") is True or helper.get("KeepAlive") is True:
        problems.append("the decommission helper must only run when a request arrives")

for problem in problems:
    print("FAIL: " + problem, file=sys.stderr)
sys.exit(1 if problems else 0)
PY

if sed -n '/^migrate_darwin_state() {$/,/^}$/p' "$installer" | grep -q .; then
  sed -n '/^migrate_darwin_state() {$/,/^}$/p' "$installer" >"$tmp/migrate-func.sh"
  root="$tmp/Application Support/PrinterMS/Agent"
  mkdir -p "$root/activation-resume" "$root/agent-update-candidates"
  for f in agent.json device_token outbox.db outbox.db-wal outbox.db-shm known_devices.json command_delivery.json \
    discovery_progress.json agent-update-manifest.json agent-update-status.json agent-update-firstseen.json agent_role \
    anchor_state reset_baselines.json last_authenticated_heartbeat agent.log agent.log.1 agent.stderr.log \
    update-helper.stderr.log .write_probe; do
    printf 'x' >"$root/$f"
  done
  printf 'x' >"$root/activation-resume/state"
  printf 'x' >"$root/agent-update-candidates/candidate-1"
  mkdir -p "$root/Data"
  {
    printf '%s\n' 'die() { printf "%s\n" "$*" >&2; exit 1; }'
    printf '%s\n' 'log() { :; }'
    cat "$tmp/migrate-func.sh"
    printf '%s\n' 'migrate_darwin_state "$1" "$2"'
    printf '%s\n' 'migrate_darwin_state "$1" "$2"'
  } >"$tmp/migrate.sh"
  if ! "$shell" "$tmp/migrate.sh" "$root" "$root/Data" 2>"$tmp/err"; then
    fail "migrate_darwin_state failed (it must also be safe to run twice): $(cat "$tmp/err")"
  fi
  left=$(cd "$root" && find . -mindepth 1 -maxdepth 1 ! -name Data | sort | tr '\n' ' ')
  [ "$left" = "./agent.json " ] || fail "after migration the config directory still holds [$left], want only agent.json (the config the collector must not own)"
  for f in device_token outbox.db outbox.db-wal outbox.db-shm known_devices.json command_delivery.json discovery_progress.json \
    agent-update-manifest.json agent-update-status.json agent-update-firstseen.json agent_role anchor_state reset_baselines.json \
    last_authenticated_heartbeat agent.log agent.log.1 agent.stderr.log update-helper.stderr.log .write_probe \
    activation-resume/state agent-update-candidates/candidate-1; do
    [ -e "$root/Data/$f" ] || fail "migration did not move $f into Data"
  done
  [ ! -e "$root/Data/agent.json" ] || fail "migration moved agent.json into the collector's Data directory"
else
  fail "install.sh has no migrate_darwin_state function: an upgrade would leave the device token in the root-owned config directory"
fi

if sed -n '/^set_config_data_dir() {$/,/^}$/p' "$installer" | grep -q .; then
  sed -n '/^set_config_data_dir() {$/,/^}$/p' "$installer" >"$tmp/setdir-func.sh"
  new_dir="$tmp/Application Support/PrinterMS/Agent/Data"
  mkdir -p "$new_dir"
  write_config() {
    case "$1" in
      spaced) cat >"$2" <<JSON
{
  "server_url": "https://api.printerms.com",
  "enrollment_code": "",
  "data_dir": "/Library/Application Support/PrinterMS/Agent",
  "cidrs": ["10.20.0.0/24"],
  "updates": { "mode": "approval" }
}
JSON
        ;;
      compact) printf '%s' '{"server_url":"https://api.printerms.com","data_dir":"/Library/Application Support/PrinterMS/Agent","updates":{"mode":"automatic"}}' >"$2" ;;
      missing) cat >"$2" <<JSON
{
  "server_url": "https://api.printerms.com",
  "cidrs": ["10.20.0.0/24"],
  "updates": { "mode": "approval" }
}
JSON
        ;;
    esac
  }
  for shape in spaced compact missing; do
    cfg="$tmp/config-$shape.json"
    write_config "$shape" "$cfg"
    {
      printf '%s\n' 'die() { printf "%s\n" "$*" >&2; exit 1; }'
      printf '%s\n' 'log() { :; }'
      cat "$tmp/setdir-func.sh"
      printf '%s\n' 'set_config_data_dir "$1" "$2"'
      printf '%s\n' 'set_config_data_dir "$1" "$2"'
    } >"$tmp/setdir.sh"
    if ! "$shell" "$tmp/setdir.sh" "$cfg" "$new_dir" 2>"$tmp/err"; then
      fail "set_config_data_dir failed on the $shape config: $(cat "$tmp/err")"
      continue
    fi
    python3 -I - "$cfg" "$new_dir" "$shape" <<'PY' || failures=$((failures + 1))
import json
import sys

path, want, shape = sys.argv[1:4]
try:
    config = json.load(open(path))
except Exception as error:  # noqa: BLE001
    print(f"FAIL: the {shape} config is not valid JSON after set_config_data_dir: {error}", file=sys.stderr)
    sys.exit(1)
problems = []
if config.get("data_dir") != want:
    problems.append(f"the {shape} config has data_dir {config.get('data_dir')!r}, want {want!r}")
if config.get("server_url") != "https://api.printerms.com":
    problems.append(f"the {shape} config lost server_url")
if "updates" not in config or "mode" not in config["updates"]:
    problems.append(f"the {shape} config lost updates.mode")
if shape != "compact" and config.get("cidrs") != ["10.20.0.0/24"]:
    problems.append(f"the {shape} config lost cidrs")
for problem in problems:
    print("FAIL: " + problem, file=sys.stderr)
sys.exit(1 if problems else 0)
PY
  done
else
  fail "install.sh has no set_config_data_dir function: an upgraded agent.json would keep pointing the collector at the root-owned directory"
fi

if [ "$failures" -ne 0 ]; then
  echo "install.sh macOS layout: $failures failure(s) under $shell" >&2
  exit 1
fi
echo "install.sh macOS layout OK under $shell"
