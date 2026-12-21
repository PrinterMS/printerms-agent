#!/bin/sh
# ADR-0129
set -e

case "${1:-}" in
  purge)
    rm -rf /var/lib/printerms-agent /var/lib/printerms-agent-update /etc/printerms-agent
    userdel printerms-agent >/dev/null 2>&1 || true
    groupdel printerms-agent >/dev/null 2>&1 || true ;;
  0)
    rm -rf /var/lib/printerms-agent /var/lib/printerms-agent-update /etc/printerms-agent
    userdel printerms-agent >/dev/null 2>&1 || true
    groupdel printerms-agent >/dev/null 2>&1 || true ;;
  *)
    : ;;
esac

exit 0
