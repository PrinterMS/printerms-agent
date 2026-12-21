#!/bin/sh
# ADR-0129 ADR-0133
set -e

update_dir=/var/lib/printerms-agent-update
restart_marker=$update_dir/restart-after-package-upgrade
legacy_restart_marker=/var/lib/printerms-agent/.restart-after-package-upgrade

case "${1:-}" in
  remove|0)
    rm -f "$restart_marker" "$legacy_restart_marker"
    if [ -x /usr/bin/printerms-agent ] && [ -f /etc/printerms-agent/agent.json ]; then
        /usr/bin/printerms-agent --config /etc/printerms-agent/agent.json --revoke >/dev/null 2>&1 || true
    fi
    if command -v systemctl >/dev/null 2>&1; then
        systemctl disable --now printerms-agent-decommission.path >/dev/null 2>&1 || true
        systemctl disable --now printerms-agent-update.path >/dev/null 2>&1 || true
        systemctl disable --now printerms-agent >/dev/null 2>&1 || true
    fi
    ;;
  upgrade|[1-9]*)
    if command -v systemctl >/dev/null 2>&1; then
        if systemctl is-active --quiet printerms-agent-update.service; then
            echo "A PrinterMS signed update is in progress; retry the package upgrade after it completes." >&2
            exit 1
        fi
        if systemctl is-active --quiet printerms-agent; then
            if [ -L "$update_dir" ] || { [ -e "$update_dir" ] && [ ! -d "$update_dir" ]; }; then
                echo "$update_dir is not a real directory; refusing the package upgrade." >&2
                exit 1
            fi
            mkdir -p "$update_dir"
            chown root:root "$update_dir"
            chmod 700 "$update_dir"
            rm -f "$restart_marker"
            : > "$restart_marker"
            chmod 600 "$restart_marker"
        fi
        systemctl stop printerms-agent >/dev/null 2>&1 || true
    fi
    ;;
esac

exit 0
