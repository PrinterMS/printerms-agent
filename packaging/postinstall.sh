#!/bin/sh
# ADR-0129 ADR-0133
set -e

if ! getent group printerms-agent >/dev/null 2>&1; then
    groupadd --system printerms-agent
fi
if ! id -u printerms-agent >/dev/null 2>&1; then
    nologin=/usr/sbin/nologin
    [ -x "$nologin" ] || nologin=/sbin/nologin
    [ -x "$nologin" ] || nologin=/bin/false
    useradd --system --gid printerms-agent --home-dir /var/lib/printerms-agent \
        --no-create-home --shell "$nologin" printerms-agent
else
    [ "$(id -gn printerms-agent)" = printerms-agent ] || {
        echo "Existing printerms-agent account has an unexpected primary group." >&2
        exit 1
    }
    service_shell=$(getent passwd printerms-agent | awk -F: '{print $7}')
    case "$service_shell" in */nologin|*/false) ;; *)
        echo "Existing printerms-agent account is login-capable; refusing to reuse it." >&2
        exit 1 ;;
    esac
fi

mkdir -p /var/lib/printerms-agent
chmod 700 /var/lib/printerms-agent
chown -R printerms-agent:printerms-agent /var/lib/printerms-agent
mkdir -p /var/lib/printerms-agent-update
chown root:root /var/lib/printerms-agent-update
chmod 700 /var/lib/printerms-agent-update

if [ -d /etc/printerms-agent ]; then
    chown root:printerms-agent /etc/printerms-agent || true
    chmod 750 /etc/printerms-agent || true
    if [ -f /etc/printerms-agent/agent.json ]; then
        chown root:printerms-agent /etc/printerms-agent/agent.json || true
        chmod 640 /etc/printerms-agent/agent.json || true
    fi
fi

if [ ! -f /etc/printerms-agent/agent.json ]; then
    echo "A PrinterMS Agent telepítve."
    echo "Következő lépés: másolja az /etc/printerms-agent/agent.example.json fájlt agent.json néven, majd:"
    echo "  systemctl enable --now printerms-agent"
    echo "  printerms-agent --config /etc/printerms-agent/agent.json --activation-code"
    echo "A megjelenő kódot írja be a PrinterMS-ben: Hálózatok > Új ügynök."
fi

if command -v systemctl >/dev/null 2>&1; then
    systemctl daemon-reload >/dev/null 2>&1 || true
    systemctl enable --now printerms-agent-decommission.path >/dev/null 2>&1 || {
        echo "PrinterMS privileged decommission watcher failed to start." >&2
        exit 1
    }
    systemctl enable --now printerms-agent-update.path >/dev/null 2>&1 || {
        echo "PrinterMS privileged signed-update watcher failed to start." >&2
        exit 1
    }
    restart_marker=/var/lib/printerms-agent-update/restart-after-package-upgrade
    legacy_restart_marker=/var/lib/printerms-agent/.restart-after-package-upgrade
    restart_after_upgrade=
    if [ -f "$restart_marker" ] && [ ! -L "$restart_marker" ]; then
        restart_after_upgrade=1
    fi
    if [ -f "$legacy_restart_marker" ] && [ ! -L "$legacy_restart_marker" ]; then
        restart_after_upgrade=1
    fi
    if [ -n "$restart_after_upgrade" ]; then
        if systemctl start printerms-agent; then
            rm -f "$restart_marker" "$legacy_restart_marker"
        else
            echo "PrinterMS agent upgrade installed, but the previously running service did not restart." >&2
            echo "Inspect: journalctl -u printerms-agent && systemctl start printerms-agent" >&2
            exit 1
        fi
    fi
fi

exit 0
