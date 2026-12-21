#!/bin/sh
set -eu

scripts=$(CDPATH='' cd -- "$(dirname -- "$0")" && pwd)
installer="$scripts/install.sh"
templates="$scripts/../packaging/macos/scripts"
marker=__PRINTERMS_DARWIN_HELPERS_FROM_INSTALL_SH__
helpers_from_install_sh='darwin_free_service_id ensure_darwin_service_account own_darwin_state migrate_darwin_state set_config_data_dir'

out=${1:-}
[ -n "$out" ] || { echo "usage: render-macos-pkg-scripts.sh OUTDIR" >&2; exit 2; }
[ "$(grep -cx "$marker" "$templates/postinstall")" = 1 ] || {
  echo "packaging/macos/scripts/postinstall must hold the line $marker exactly once" >&2
  exit 1
}

helpers=$(mktemp)
trap 'rm -f "$helpers"' EXIT
for fn in $helpers_from_install_sh; do
  body=$(sed -n "/^$fn() {\$/,/^}\$/p" "$installer")
  [ -n "$body" ] || { echo "install.sh has no $fn function" >&2; exit 1; }
  printf '%s\n\n' "$body" >>"$helpers"
done

mkdir -p "$out"
awk -v marker="$marker" -v helpers="$helpers" '
  $0 == marker { while ((getline line < helpers) > 0) print line; close(helpers); next }
  { print }
' "$templates/postinstall" >"$out/postinstall"
cp "$templates/preinstall" "$out/preinstall"
chmod 755 "$out/preinstall" "$out/postinstall"
for script in preinstall postinstall; do
  sh -n "$out/$script"
done
