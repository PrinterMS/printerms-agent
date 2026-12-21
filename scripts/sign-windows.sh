#!/usr/bin/env bash
set -euo pipefail

path="${1:?usage: sign-windows.sh <binary-path>}"
: "${PRINTERMS_REQUIRE_WINDOWS_SIGNING:=0}"

if [ ! -f "$path" ]; then
  if [ "$PRINTERMS_REQUIRE_WINDOWS_SIGNING" = "1" ]; then
    echo "ERROR: Windows signing input does not exist: $path" >&2
    exit 1
  fi
  exit 0
fi

magic=$(head -c 2 "$path" 2>/dev/null || true)
case "$path" in
  *.ps1) ;;
  *) [ "$magic" = "MZ" ] || exit 0 ;;
esac

: "${AZURE_SIGNING_ENDPOINT:=}"
: "${AZURE_SIGNING_ACCOUNT:=}"
: "${AZURE_SIGNING_PROFILE:=}"
: "${AZURE_SIGNING_TOKEN:=}"
: "${AZURE_SIGNING_EXPECTED_IDENTITY_EKU:=}"
: "${JSIGN_JAR:=}"

if [ -z "$AZURE_SIGNING_ENDPOINT" ] || [ -z "$AZURE_SIGNING_ACCOUNT" ] || [ -z "$AZURE_SIGNING_PROFILE" ] || [ -z "$AZURE_SIGNING_TOKEN" ]; then
  if [ "$PRINTERMS_REQUIRE_WINDOWS_SIGNING" = "1" ]; then
    echo "ERROR: Windows signing is required, but Azure signing configuration is incomplete." >&2
    exit 1
  fi
  echo "WARNING: Windows signing skipped for $path (Azure signing configuration not set). The snapshot binary is UNSIGNED." >&2
  exit 0
fi
# ADR-0130
if [ "$PRINTERMS_REQUIRE_WINDOWS_SIGNING" = "1" ] && [ -z "$AZURE_SIGNING_EXPECTED_IDENTITY_EKU" ]; then
  echo "ERROR: the expected Azure Artifact Signing customer identity EKU is required for production releases." >&2
  exit 1
fi
if [[ ! "$AZURE_SIGNING_ENDPOINT" =~ ^https://[A-Za-z0-9.-]+\.codesigning\.azure\.net/?$ ]]; then
  echo "ERROR: the Azure signing endpoint must be an official HTTPS codesigning.azure.net endpoint." >&2
  exit 1
fi
# ADR-0130
if [[ ! "$AZURE_SIGNING_EXPECTED_IDENTITY_EKU" =~ ^1\.3\.6\.1\.4\.1\.311\.97\.[0-9]+(\.[0-9]+)*$ ]]; then
  echo "ERROR: the Azure Artifact Signing customer identity EKU is invalid." >&2
  exit 1
fi

# ADR-0130
run_jsign() {
  if [ -n "$JSIGN_JAR" ]; then
    if [ ! -f "$JSIGN_JAR" ] || ! command -v java >/dev/null 2>&1; then
      echo "ERROR: the configured checksum-pinned Jsign JAR or Java runtime is unavailable." >&2
      return 1
    fi
    java -jar "$JSIGN_JAR" "$@"
    return
  fi
  if command -v jsign >/dev/null 2>&1; then
    jsign "$@"
    return
  fi
  echo "ERROR: jsign is unavailable; refusing to emit an unsigned Windows binary." >&2
  return 1
}

echo "Signing $path with Azure Artifact Signing..." >&2
signed_name="PrinterMS Data Collection Agent"
case "$(basename "$path")" in
  install.ps1|PrinterMS-Agent-Setup.exe) signed_name="PrinterMS Agent Installer" ;;
  printerms-agent-tray.exe) signed_name="PrinterMS Agent Tray" ;;
esac
run_jsign \
  --storetype TRUSTEDSIGNING \
  --keystore "$AZURE_SIGNING_ENDPOINT" \
  --storepass "$AZURE_SIGNING_TOKEN" \
  --alias "$AZURE_SIGNING_ACCOUNT/$AZURE_SIGNING_PROFILE" \
  --tsaurl "http://timestamp.acs.microsoft.com" \
  --tsmode RFC3161 \
  --name "$signed_name" \
  --url "https://printerms.com" \
  "$path"

# ADR-0130
if [ -z "$JSIGN_JAR" ] || [ ! -f "$JSIGN_JAR" ] || ! command -v javac >/dev/null 2>&1; then
  echo "ERROR: the pinned Jsign JAR and a Java compiler are required for Authenticode verification." >&2
  exit 1
fi
scripts=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
verify_tmp=$(mktemp -d)
trap 'rm -rf "$verify_tmp"' EXIT
javac -cp "$JSIGN_JAR" -d "$verify_tmp" "$scripts/VerifyAuthenticode.java"
java -cp "$verify_tmp:$JSIGN_JAR" net.jsign.VerifyAuthenticode "$path" "$AZURE_SIGNING_EXPECTED_IDENTITY_EKU"

echo "Signed and verified $path." >&2
