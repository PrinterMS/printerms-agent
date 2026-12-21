#!/usr/bin/env bash
# ADR-0133
set -Eeuo pipefail

SERVICE_USER=printerms-agent
SERVICE_GROUP=printerms-agent
BINARY_PATH=/usr/bin/printerms-agent
CONFIG_DIR=/etc/printerms-agent
CONFIG_PATH=$CONFIG_DIR/agent.json
DATA_DIR=/var/lib/printerms-agent
RUNTIME_DIR=/run/printerms-agent
ROLLBACK_DIR=/var/lib/printerms-agent-update
COLLECTOR_UNIT=/etc/systemd/system/printerms-agent.service
DECOMMISSION_UNIT=/etc/systemd/system/printerms-agent-decommission.service
DECOMMISSION_PATH=/etc/systemd/system/printerms-agent-decommission.path
UPDATE_UNIT=/etc/systemd/system/printerms-agent-update.service
UPDATE_PATH=/etc/systemd/system/printerms-agent-update.path
HEARTBEAT_PORT=18766
HEARTBEAT_URL=http://127.0.0.1:$HEARTBEAT_PORT
UPDATE_ORIGIN=https://updates.printerms.invalid

TEST_ROOT=
HEARTBEAT_PID=
INVALID_HEALTH_PID=
SERVICE_ACCOUNT_CREATED=false
PREPARED_ENVELOPE=
PREPARED_DIGEST=

fatal() {
  echo "native Linux update smoke: $*" >&2
  if [ -d /run/systemd/system ]; then
    trap - ERR
    report_systemd_state
  fi
  exit 1
}

report_systemd_state() {
  set +e
  sudo systemctl status printerms-agent.service printerms-agent-update.service printerms-agent-update.path \
    printerms-agent-decommission.service printerms-agent-decommission.path --no-pager >&2
  sudo journalctl -u printerms-agent.service -u printerms-agent-update.service \
    -u printerms-agent-update.path -u printerms-agent-decommission.service \
    -u printerms-agent-decommission.path --no-pager -n 250 >&2
}

report_failure() {
  local line=$1
  local command=$2
  trap - ERR
  echo "native Linux update smoke: command failed at line $line: $command" >&2
  report_systemd_state
}

require_command() {
  command -v "$1" >/dev/null 2>&1 || fatal "required command is unavailable: $1"
}

stop_background_process() {
  local pid=$1
  if [ -n "$pid" ] && kill -0 "$pid" >/dev/null 2>&1; then
    kill "$pid" >/dev/null 2>&1 || true
    wait "$pid" 2>/dev/null || true
  fi
}

cleanup() {
  stop_background_process "$INVALID_HEALTH_PID"
  stop_background_process "$HEARTBEAT_PID"
  sudo systemctl disable --now printerms-agent-decommission.path >/dev/null 2>&1 || true
  sudo systemctl disable --now printerms-agent-update.path >/dev/null 2>&1 || true
  sudo systemctl disable --now printerms-agent.service >/dev/null 2>&1 || true
  sudo rm -f "$COLLECTOR_UNIT" "$DECOMMISSION_UNIT" "$DECOMMISSION_PATH" \
    "$UPDATE_UNIT" "$UPDATE_PATH" "$BINARY_PATH"
  sudo rm -rf "$CONFIG_DIR" "$DATA_DIR" "$ROLLBACK_DIR" "$RUNTIME_DIR"
  sudo systemctl daemon-reload >/dev/null 2>&1 || true
  if [ "$SERVICE_ACCOUNT_CREATED" = true ]; then
    sudo userdel "$SERVICE_USER" >/dev/null 2>&1 || true
    sudo groupdel "$SERVICE_GROUP" >/dev/null 2>&1 || true
  fi
  if [ -n "$TEST_ROOT" ]; then
    rm -rf "$TEST_ROOT"
  fi
}

generate_ci_trust_root() {
  local primary_private=$TEST_ROOT/primary-private.pem
  local primary_public=$TEST_ROOT/primary-public.pem
  local secondary_private=$TEST_ROOT/secondary-private.pem
  local secondary_public=$TEST_ROOT/secondary-public.pem
  umask 077
  openssl genpkey -algorithm ED25519 -out "$primary_private"
  openssl pkey -in "$primary_private" -pubout -out "$primary_public"
  openssl genpkey -algorithm ED25519 -out "$secondary_private"
  openssl pkey -in "$secondary_private" -pubout -out "$secondary_public"
  go run ./cmd/printerms-update-root \
    -threshold 2 \
    -key "ci-update-primary=$primary_public" \
    -key "ci-update-secondary=$secondary_public" \
    -origin "$UPDATE_ORIGIN" \
    -out "$TEST_ROOT/update-root.txt"
}

build_agent_version() {
  local version=$1
  local output_path=$2
  local trust_root
  trust_root=$(tr -d '\r\n' < "$TEST_ROOT/update-root.txt")
  go build -trimpath \
    -ldflags "-X main.version=$version -X main.agentUpdateTrustRoot=$trust_root" \
    -o "$output_path" ./cmd/printerms-agent
  [ "$("$output_path" --version)" = "$version" ] || fatal "built agent version proof failed for $version"
}

prepare_signed_update() {
  local version=$1
  local sequence=$2
  local candidate_path=$3
  local update_root=$TEST_ROOT/update-$sequence
  local artifact_root=$update_root/artifacts
  local issued_at
  local expires_at
  mkdir -p "$artifact_root"
  for platform in darwin_amd64 darwin_arm64 linux_amd64 linux_arm64 windows_amd64; do
    cp "$candidate_path" "$artifact_root/printerms-agent-$platform"
  done
  issued_at=$(date -u +'%Y-%m-%dT%H:%M:%SZ')
  expires_at=$(date -u -d '+1 day' +'%Y-%m-%dT%H:%M:%SZ')
  go run ./cmd/printerms-update-manifest \
    -sequence "$sequence" \
    -version "$version" \
    -minimum-supported-version 1.0.0 \
    -note 'Native update integration test release.' \
    -issued-at "$issued_at" \
    -expires-at "$expires_at" \
    -base-url "$UPDATE_ORIGIN/ci/$sequence" \
    -trust-root "$TEST_ROOT/update-root.txt" \
    -artifact "darwin_amd64=$artifact_root/printerms-agent-darwin_amd64" \
    -artifact "darwin_arm64=$artifact_root/printerms-agent-darwin_arm64" \
    -artifact "linux_amd64=$artifact_root/printerms-agent-linux_amd64" \
    -artifact "linux_arm64=$artifact_root/printerms-agent-linux_arm64" \
    -artifact "windows_amd64=$artifact_root/printerms-agent-windows_amd64" \
    -out "$update_root/manifest.json"
  go run ./cmd/printerms-update-sign \
    -manifest "$update_root/manifest.json" \
    -trust-root "$TEST_ROOT/update-root.txt" \
    -key "ci-update-primary=$TEST_ROOT/primary-private.pem" \
    -key "ci-update-secondary=$TEST_ROOT/secondary-private.pem" \
    -out "$update_root/envelope.json"
  go run ./cmd/printerms-update-verify \
    -envelope "$update_root/envelope.json" \
    -trust-root "$TEST_ROOT/update-root.txt" \
    > "$update_root/verification.json"
  python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); assert r["version"] == sys.argv[2] and r["sequence"] == int(sys.argv[3]) and len(r["artifacts"]) == 5' \
    "$update_root/verification.json" "$version" "$sequence"
  PREPARED_ENVELOPE=$update_root/envelope.json
  PREPARED_DIGEST=$(sha256sum "$candidate_path" | awk '{print $1}')
}

write_agent_config() {
  local local_config=$TEST_ROOT/agent.json
  local local_token=$TEST_ROOT/device_token
  printf '%s\n' "{\"server_url\":\"$HEARTBEAT_URL\",\"data_dir\":\"$DATA_DIR\",\"cidrs\":[\"127.0.0.1\"],\"ipp\":{\"disabled\":true},\"discovery\":{\"scanless\":true}}" > "$local_config"
  printf '%s' 'ci-device-token' > "$local_token"
  sudo install -d -o root -g "$SERVICE_GROUP" -m 750 "$CONFIG_DIR"
  sudo install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 700 "$DATA_DIR"
  sudo install -o root -g "$SERVICE_GROUP" -m 640 "$local_config" "$CONFIG_PATH"
  sudo install -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 600 "$local_token" "$DATA_DIR/device_token"
}

install_systemd_units() {
  systemd-analyze verify \
    packaging/printerms-agent.service \
    packaging/printerms-agent-decommission.service \
    packaging/printerms-agent-decommission.path \
    packaging/printerms-agent-update.service \
    packaging/printerms-agent-update.path
  sudo install -m 644 packaging/printerms-agent.service "$COLLECTOR_UNIT"
  sudo install -m 644 packaging/printerms-agent-decommission.service "$DECOMMISSION_UNIT"
  sudo install -m 644 packaging/printerms-agent-decommission.path "$DECOMMISSION_PATH"
  sudo install -m 644 packaging/printerms-agent-update.service "$UPDATE_UNIT"
  sudo install -m 644 packaging/printerms-agent-update.path "$UPDATE_PATH"
  sudo install -d -o root -g root -m 700 "$ROLLBACK_DIR"
  sudo systemctl daemon-reload
  sudo systemctl enable --now printerms-agent-decommission.path
  sudo systemctl enable --now printerms-agent-update.path
}

start_heartbeat_server() {
  python3 - "$HEARTBEAT_PORT" <<'PY' &
import http.server
import sys

class Handler(http.server.BaseHTTPRequestHandler):
    def respond(self):
        length = int(self.headers.get("Content-Length", "0"))
        if length:
            self.rfile.read(length)
        if self.headers.get("Authorization") != "Bearer ci-device-token":
            self.send_response(401)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        payload = b"{}"
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(payload)))
        self.end_headers()
        self.wfile.write(payload)

    do_GET = respond
    do_POST = respond

    def log_message(self, *_):
        return

http.server.ThreadingHTTPServer(("127.0.0.1", int(sys.argv[1])), Handler).serve_forever()
PY
  HEARTBEAT_PID=$!
  local health_auth_header='Authorization: Bearer ci-device-token'
  for _ in $(seq 1 100); do
    curl --fail --silent -H "$health_auth_header" \
      "$HEARTBEAT_URL/ready" >/dev/null 2>&1 && return
    sleep 0.1
  done
  fatal "local authenticated-heartbeat endpoint did not start"
}

stage_update_files() {
  local candidate_path=$1
  sudo install -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 600 \
    "$PREPARED_ENVELOPE" "$DATA_DIR/agent-update-manifest.json"
	sudo install -d -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 700 "$DATA_DIR/agent-update-candidates"
	sudo install -o "$SERVICE_USER" -g "$SERVICE_GROUP" -m 600 \
		"$candidate_path" "$DATA_DIR/agent-update-candidates/candidate-$PREPARED_DIGEST"
}

request_and_commit_update() {
  sudo -u "$SERVICE_USER" sh -c "umask 077; : > '$RUNTIME_DIR/update.commit.pending'"
  sudo -u "$SERVICE_USER" sh -c "umask 077; : > '$RUNTIME_DIR/update.request'"
  for _ in $(seq 1 200); do
    sudo test -f "$RUNTIME_DIR/update.accepted" && break
    sleep 0.1
  done
  if ! sudo test -f "$RUNTIME_DIR/update.accepted"; then
    sudo systemctl status printerms-agent-update.path printerms-agent-update.service --no-pager || true
    sudo journalctl -u printerms-agent-update.path -u printerms-agent-update.service --no-pager -n 150 || true
    fatal "privileged update helper did not accept the signed candidate"
  fi
  sudo -u "$SERVICE_USER" mv "$RUNTIME_DIR/update.commit.pending" "$RUNTIME_DIR/update.commit"
}

wait_for_successful_update() {
  local expected_version=$1
  for _ in $(seq 1 300); do
    if [ "$(sudo systemctl show --property=Result --value printerms-agent-update.service)" = success ] && \
       [ "$(sudo systemctl show --property=ActiveState --value printerms-agent-update.service)" = inactive ] && \
       [ "$("$BINARY_PATH" --version 2>/dev/null || true)" = "$expected_version" ]; then
      return
    fi
    sleep 0.1
  done
  sudo journalctl -u printerms-agent-update.service -u printerms-agent.service --no-pager -n 150
  fatal "signed update did not complete successfully"
}

wait_for_unit_log() {
  local unit=$1
  local message=$2
  for _ in $(seq 1 100); do
    if sudo journalctl -u "$unit" --no-pager -n 200 | grep -F "$message" >/dev/null; then
      return
    fi
    sleep 0.1
  done
  sudo journalctl -u "$unit" --no-pager -n 200 >&2
  fatal "$unit did not emit expected log: $message"
}

start_invalid_health_writer() {
  sudo -u "$SERVICE_USER" sh -c '
    while [ ! -f "$1" ]; do sleep 0.05; done
    umask 077
    printf "%s" "{\"schema_version\":1,\"nonce\":\"00000000000000000000000000000000\",\"version\":\"invalid\"}" > "$2"
  ' sh "$DATA_DIR/agent-update-probation.json" "$DATA_DIR/agent-update-healthy.json" &
  INVALID_HEALTH_PID=$!
}

wait_for_rollback() {
  local expected_version=$1
  local expected_digest=$2
  local current_digest
  for _ in $(seq 1 300); do
    current_digest=$(sha256sum "$BINARY_PATH" 2>/dev/null | awk '{print $1}' || true)
    if [ "$(sudo systemctl show --property=Result --value printerms-agent-update.service)" = exit-code ] && \
       [ "$current_digest" = "$expected_digest" ]; then
      break
    fi
    sleep 0.1
  done
  [ "$("$BINARY_PATH" --version)" = "$expected_version" ] || fatal "rollback restored the wrong version"
  [ "$(sha256sum "$BINARY_PATH" | awk '{print $1}')" = "$expected_digest" ] || fatal "rollback restored the wrong bytes"
  sudo systemctl is-active --quiet printerms-agent.service || fatal "collector did not restart after rollback"
  wait_for_unit_log printerms-agent-update.service 'update health acknowledgement does not match probation'
  sudo python3 -c 'import json,sys; r=json.load(open(sys.argv[1])); assert r == {"schema_version":1,"target_version":"1.0.2","manifest_sequence":2}' \
    "$DATA_DIR/agent-update-rollback.json"
}

exercise_decommission() {
  sudo -u "$SERVICE_USER" sh -c "umask 077; : > '$RUNTIME_DIR/decommission.commit.pending'"
  sudo -u "$SERVICE_USER" sh -c "umask 077; : > '$RUNTIME_DIR/decommission.request'"
  for _ in $(seq 1 200); do
    sudo test -f "$RUNTIME_DIR/decommission.accepted" && break
    sleep 0.1
  done
  sudo test -f "$RUNTIME_DIR/decommission.accepted" || fatal "decommission helper did not accept the request"
  sudo -u "$SERVICE_USER" mv "$RUNTIME_DIR/decommission.commit.pending" "$RUNTIME_DIR/decommission.commit"
  for _ in $(seq 1 450); do
    if [ ! -e "$BINARY_PATH" ] && [ ! -e "$COLLECTOR_UNIT" ] && [ ! -e "$DATA_DIR" ]; then
      return
    fi
    sleep 0.1
  done
  fatal "committed decommission did not remove the installation"
}

main() {
  for command in awk curl date go openssl python3 sha256sum systemctl systemd-analyze; do
    require_command "$command"
  done
  [ "$(uname -s)" = Linux ] || fatal "this test requires Linux"
  [ ! -e "$BINARY_PATH" ] || fatal "$BINARY_PATH already exists on the runner"
  getent passwd "$SERVICE_USER" >/dev/null 2>&1 && fatal "$SERVICE_USER already exists on the runner"

  TEST_ROOT=$(mktemp -d)
  chmod 700 "$TEST_ROOT"
  trap cleanup EXIT
  trap 'report_failure "$LINENO" "$BASH_COMMAND"' ERR
  generate_ci_trust_root
  build_agent_version 1.0.0 "$TEST_ROOT/agent-1.0.0"
  build_agent_version 1.0.1 "$TEST_ROOT/agent-1.0.1"
  build_agent_version 1.0.2 "$TEST_ROOT/agent-1.0.2"
  prepare_signed_update 1.0.1 1 "$TEST_ROOT/agent-1.0.1"
  local first_envelope=$PREPARED_ENVELOPE
  local first_digest=$PREPARED_DIGEST

  sudo groupadd --system "$SERVICE_GROUP"
  sudo useradd --system --gid "$SERVICE_GROUP" --home-dir "$DATA_DIR" \
    --no-create-home --shell /usr/sbin/nologin "$SERVICE_USER"
  SERVICE_ACCOUNT_CREATED=true
  sudo install -o root -g root -m 755 "$TEST_ROOT/agent-1.0.0" "$BINARY_PATH"
  write_agent_config
  install_systemd_units
  start_heartbeat_server
  sudo systemctl enable --now printerms-agent.service
  for _ in $(seq 1 100); do
    sudo systemctl is-active --quiet printerms-agent.service && break
    sleep 0.1
  done
  sudo systemctl is-active --quiet printerms-agent.service || fatal "collector service did not start"
  [ "$(sudo systemctl show --property=User --value printerms-agent.service)" = "$SERVICE_USER" ] || fatal "collector has the wrong identity"
  [ "$(sudo systemctl show --property=User --value printerms-agent-update.service)" = root ] || fatal "update helper is not root"
  [ "$(sudo systemctl show --property=NoNewPrivileges --value printerms-agent-update.service)" = yes ] || fatal "update helper lacks NoNewPrivileges"

  local old_collector_pid
  local old_restart_count
  local new_collector_pid
  local new_restart_count
  old_collector_pid=$(sudo systemctl show --property=MainPID --value printerms-agent.service)
  old_restart_count=$(sudo systemctl show --property=NRestarts --value printerms-agent.service)
  [ "$old_collector_pid" -gt 0 ] || fatal "collector has no systemd MainPID"
  sudo systemctl kill --kill-who=main --signal=SIGKILL printerms-agent.service
  for _ in $(seq 1 200); do
    new_collector_pid=$(sudo systemctl show --property=MainPID --value printerms-agent.service)
    new_restart_count=$(sudo systemctl show --property=NRestarts --value printerms-agent.service)
    if [ "$new_collector_pid" -gt 0 ] && [ "$new_collector_pid" != "$old_collector_pid" ] && \
       [ "$new_restart_count" -gt "$old_restart_count" ]; then
      break
    fi
    sleep 0.1
  done
  sudo systemctl is-active --quiet printerms-agent.service || fatal "collector did not recover after SIGKILL"
  [ "$new_collector_pid" -gt 0 ] && [ "$new_collector_pid" != "$old_collector_pid" ] || \
    fatal "systemd did not replace the failed collector process"
  [ "$new_restart_count" -gt "$old_restart_count" ] || fatal "systemd did not record collector recovery"

  PREPARED_ENVELOPE=$first_envelope
  PREPARED_DIGEST=$first_digest
  stage_update_files "$TEST_ROOT/agent-1.0.1"
  request_and_commit_update
  wait_for_successful_update 1.0.1
  [ "$(sha256sum "$BINARY_PATH" | awk '{print $1}')" = "$first_digest" ] || fatal "installed update bytes differ from the signed candidate"
  sudo test ! -e "$DATA_DIR/agent-update-rollback.json" || fatal "successful update created a rollback suppression record"
  sudo test ! -e "$DATA_DIR/agent-update-probation.json" || fatal "successful update left probation state behind"
  sudo test ! -e "$DATA_DIR/agent-update-healthy.json" || fatal "successful update left health state behind"
  sudo test ! -e "$DATA_DIR/agent-update-candidates/candidate-$first_digest" || fatal "successful update retained the consumed candidate"
  wait_for_unit_log printerms-agent.service 'updated agent completed authenticated heartbeat probation'

  prepare_signed_update 1.0.2 2 "$TEST_ROOT/agent-1.0.2"
  local rollback_digest
  rollback_digest=$(sha256sum "$BINARY_PATH" | awk '{print $1}')
  stage_update_files "$TEST_ROOT/agent-1.0.2"
  stop_background_process "$HEARTBEAT_PID"
  HEARTBEAT_PID=
  start_invalid_health_writer
  request_and_commit_update
  wait "$INVALID_HEALTH_PID"
  INVALID_HEALTH_PID=
  wait_for_rollback 1.0.1 "$rollback_digest"
  sudo test ! -e "$DATA_DIR/agent-update-candidates/candidate-$PREPARED_DIGEST" || fatal "rollback retained the failed candidate"
  sudo test ! -e "$DATA_DIR/agent-update-probation.json" || fatal "rollback left probation state behind"
  sudo test ! -e "$DATA_DIR/agent-update-healthy.json" || fatal "rollback left health state behind"
  exercise_decommission

  sudo test ! -e "$BINARY_PATH"
  sudo test ! -e "$COLLECTOR_UNIT"
  sudo test ! -e "$DECOMMISSION_UNIT"
  sudo test ! -e "$DECOMMISSION_PATH"
  sudo test ! -e "$UPDATE_UNIT"
  sudo test ! -e "$UPDATE_PATH"
  sudo test ! -e "$CONFIG_DIR"
  sudo test ! -e "$DATA_DIR"
  echo "native Linux signed update, rollback, and decommission smoke passed"
}

main "$@"
