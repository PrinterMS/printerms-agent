#!/usr/bin/env bash
set -euo pipefail

if [ "$#" -lt 1 ] || [ "$#" -gt 2 ]; then
  echo "usage: $0 MAJOR.MINOR.PATCH[-PRERELEASE] [production|staging]" >&2
  exit 2
fi

version="$1"
channel="${2:-production}"
if [[ ! "$version" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?$ ]]; then
  echo "setup resource version must be semantic MAJOR.MINOR.PATCH with an optional prerelease" >&2
  exit 2
fi
if [[ "$channel" != "production" && "$channel" != "staging" ]]; then
  echo "setup resource channel must be production or staging" >&2
  exit 2
fi

major="${BASH_REMATCH[1]}"
minor="${BASH_REMATCH[2]}"
patch="${BASH_REMATCH[3]}"
script_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
agent_dir=$(cd "$script_dir/.." && pwd)
setup_dir="$agent_dir/cmd/printerms-agent-setup"
resource_path="$setup_dir/resource_windows_amd64.syso"
icon_path="$agent_dir/internal/tray/assets/printerms.ico"
manifest_path="$setup_dir/setup.exe.manifest"
versioninfo_path="$agent_dir/versioninfo-setup.json"
if [ "$channel" = "staging" ]; then
  versioninfo_path="$agent_dir/versioninfo-setup-staging.json"
fi

for required_input in "$icon_path" "$manifest_path" "$versioninfo_path"; do
  if [ ! -f "$required_input" ]; then
    echo "required setup resource input is missing: $required_input" >&2
    exit 1
  fi
done

go run github.com/josephspurrier/goversioninfo/cmd/goversioninfo@v1.4.1 \
  -64 \
  -o "$resource_path" \
  -icon "$icon_path" \
  -manifest "$manifest_path" \
  -ver-major "$major" -ver-minor "$minor" -ver-patch "$patch" \
  -product-ver-major "$major" -product-ver-minor "$minor" -product-ver-patch "$patch" \
  -file-version "$version" -product-version "$version" \
  "$versioninfo_path"

test -s "$resource_path"
grep -aFq 'requireAdministrator' "$resource_path"
