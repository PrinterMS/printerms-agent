#!/bin/sh
set -eu

scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
packaging="$scripts/../packaging/macos"
version="" binary="" amd64="" arm64="" out=""
while [ $# -gt 0 ]; do
  case "$1" in
    --version) version=$2; shift 2 ;;
    --binary) binary=$2; shift 2 ;;
    --amd64) amd64=$2; shift 2 ;;
    --arm64) arm64=$2; shift 2 ;;
    --out) out=$2; shift 2 ;;
    *) echo "unknown argument: $1" >&2; exit 2 ;;
  esac
done
version=${version#v}
case "$version" in
  ""|*[!0-9A-Za-z.-]*) echo "--version must be a semantic version" >&2; exit 2 ;;
esac
[ -n "$out" ] || { echo "--out is required" >&2; exit 2; }
command -v pkgbuild >/dev/null 2>&1 || { echo "pkgbuild not found (macOS only)" >&2; exit 1; }

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
mkdir -p "$work/root/usr/local/bin" "$work/component"
if [ -n "$amd64" ] || [ -n "$arm64" ]; then
  [ -f "$amd64" ] && [ -f "$arm64" ] || { echo "--amd64 and --arm64 must both be files" >&2; exit 2; }
  lipo -create -output "$work/root/usr/local/bin/printerms-agent" "$amd64" "$arm64"
else
  [ -f "$binary" ] || { echo "--binary must be a file" >&2; exit 2; }
  cp "$binary" "$work/root/usr/local/bin/printerms-agent"
fi
chmod 755 "$work/root/usr/local/bin/printerms-agent"

keychain_args=""
if [ -n "${MACOS_KEYCHAIN:-}" ]; then
  keychain_args="--keychain $MACOS_KEYCHAIN"
fi
# ADR-0131
if [ -n "${MACOS_APP_SIGNING_IDENTITY:-}" ]; then
  # shellcheck disable=SC2086 # optional keychain argument pair
  codesign --force --options runtime --timestamp $keychain_args \
    --sign "$MACOS_APP_SIGNING_IDENTITY" "$work/root/usr/local/bin/printerms-agent"
  codesign --verify --strict --verbose=2 "$work/root/usr/local/bin/printerms-agent"
fi

sh "$scripts/render-macos-pkg-scripts.sh" "$work/scripts"
# ADR-0131
xattr -cr "$work/root" "$work/scripts" 2>/dev/null || true
export COPYFILE_DISABLE=1
pkgbuild --root "$work/root" --scripts "$work/scripts" --identifier com.printerms.agent \
  --version "$version" --install-location / --ownership recommended \
  "$work/component/printerms-agent-component.pkg"
sed "s/__VERSION__/$version/" "$packaging/distribution.xml" > "$work/distribution.xml"
productbuild --distribution "$work/distribution.xml" --package-path "$work/component" "$work/unsigned.pkg"

# ADR-0131
if [ -n "${MACOS_INSTALLER_SIGNING_IDENTITY:-}" ]; then
  # shellcheck disable=SC2086 # optional keychain argument pair
  productsign --timestamp $keychain_args --sign "$MACOS_INSTALLER_SIGNING_IDENTITY" "$work/unsigned.pkg" "$out"
  pkgutil --check-signature "$out"
else
  cp "$work/unsigned.pkg" "$out"
  echo "WARNING: unsigned package (set MACOS_INSTALLER_SIGNING_IDENTITY for a release)" >&2
fi

# ADR-0131
if [ -n "${MACOS_NOTARY_KEY_PATH:-}" ] && [ -n "${MACOS_NOTARY_KEY_ID:-}" ] && [ -n "${MACOS_NOTARY_ISSUER:-}" ]; then
  if [ -z "${MACOS_INSTALLER_SIGNING_IDENTITY:-}" ] || [ -z "${MACOS_APP_SIGNING_IDENTITY:-}" ]; then
    echo "notarization requires both Developer ID identities" >&2
    exit 1
  fi
  xcrun notarytool submit "$out" --key "$MACOS_NOTARY_KEY_PATH" --key-id "$MACOS_NOTARY_KEY_ID" \
    --issuer "$MACOS_NOTARY_ISSUER" --wait --timeout 30m
  xcrun stapler staple "$out"
  xcrun stapler validate "$out"
  spctl --assess --type install --verbose=2 "$out"
fi
echo "built $out"
