#!/usr/bin/env bash
# ADR-0729
set -euo pipefail

usage() {
  cat >&2 <<'USAGE'
Build the five release binaries of printerms-agent, unsigned, and write their SHA-256 sums.

  scripts/build.sh VERSION [OUT_DIR]

VERSION is the release version without the leading v, for example 2.1.0 or 2.1.0-rc.1.
OUT_DIR defaults to dist/unsigned. The Go toolchain is the one go.mod names, and the build
values come from release.env, so the same commit gives the same bytes on any machine.
Compare OUT_DIR/SHA256SUMS with the unsigned-sha256sums.txt file of the GitHub release.
USAGE
  exit 2
}

[ $# -ge 1 ] && [ $# -le 2 ] || usage
version=$1
out=${2:-dist/unsigned}
[[ "$version" =~ ^([0-9]+)\.([0-9]+)\.([0-9]+)(-[0-9A-Za-z.-]+)?$ ]] || usage
major=${BASH_REMATCH[1]} minor=${BASH_REMATCH[2]} patch=${BASH_REMATCH[3]}

cd "$(dirname -- "${BASH_SOURCE[0]}")/.."

while IFS='=' read -r key value; do
  case "$key" in
    MODEL_DEFINITION_TRUST_ROOT | AGENT_UPDATE_TRUST_ROOT | WINDOWS_ARTIFACT_TRUST_MODE | WINDOWS_SIGNER_IDENTITY_EKU | DARWIN_DEVELOPER_TEAM_ID)
      printf -v "$key" '%s' "$value" ;;
    *) echo "release.env: unknown key $key" >&2; exit 1 ;;
  esac
done < release.env

GOTOOLCHAIN=$(awk '$1 == "toolchain" { print $2 }' go.mod)
[ -n "$GOTOOLCHAIN" ] || { echo "go.mod names no toolchain" >&2; exit 1; }
export GOTOOLCHAIN CGO_ENABLED=0 GOFLAGS='' GOAMD64=v1 GOARM64=v8.0

ldflags="-s -w -X main.version=$version"
ldflags+=" -X main.modelDefinitionTrustRoot=$MODEL_DEFINITION_TRUST_ROOT"
ldflags+=" -X main.agentUpdateTrustRoot=$AGENT_UPDATE_TRUST_ROOT"
ldflags+=" -X main.windowsArtifactTrustMode=$WINDOWS_ARTIFACT_TRUST_MODE"
ldflags+=" -X main.windowsSignerIdentityEKU=$WINDOWS_SIGNER_IDENTITY_EKU"
ldflags+=" -X main.darwinDeveloperTeamID=$DARWIN_DEVELOPER_TEAM_ID"

go run github.com/josephspurrier/goversioninfo/cmd/goversioninfo@v1.4.1 -64 \
  -o cmd/printerms-agent/resource_windows_amd64.syso \
  -ver-major "$major" -ver-minor "$minor" -ver-patch "$patch" \
  -product-ver-major "$major" -product-ver-minor "$minor" -product-ver-patch "$patch" \
  -file-version "$version" -product-version "$version" \
  versioninfo.json

rm -rf "$out"
mkdir -p "$out"
for target in darwin/amd64 darwin/arm64 linux/amd64 linux/arm64 windows/amd64; do
  goos=${target%/*} goarch=${target#*/}
  name="printerms-agent_${goos}_${goarch}"
  [ "$goos" = windows ] && name+=.exe
  GOOS=$goos GOARCH=$goarch go build -trimpath -buildvcs=false -ldflags "$ldflags" \
    -o "$out/$name" ./cmd/printerms-agent
done

if command -v sha256sum >/dev/null; then sum=(sha256sum); else sum=(shasum -a 256); fi
(cd "$out" && "${sum[@]}" printerms-agent_* > SHA256SUMS)
cat "$out/SHA256SUMS"
