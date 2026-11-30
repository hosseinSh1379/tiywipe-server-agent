#!/bin/sh
# Removes the TidyWipe agent service, timer and binary. Configuration, history and the credential are kept
# unless --purge is given. Usage: sudo ./uninstall.sh [--purge] [--dry-run]
set -eu
root=${TIDYWIPE_ROOT:-/}
args=""
for a in "$@"; do
  case "$a" in
    --purge|--dry-run) args="$args $a" ;;
    -h|--help) sed -n '2,3p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "uninstall.sh: unknown option $a" >&2; exit 4 ;;
  esac
done
bin=$(command -v tidywipe 2>/dev/null || true)
[ -n "$bin" ] || bin="$root/usr/local/bin/tidywipe"
[ -x "$bin" ] || { here=$(cd "$(dirname "$0")" && pwd); case "$(uname -m)" in aarch64|arm64) bin="$here/tidywipe-linux-arm64";; *) bin="$here/tidywipe-linux-amd64";; esac; }
[ -x "$bin" ] || { echo "uninstall.sh: tidywipe binary not found" >&2; exit 3; }
# Copy first: the uninstaller removes /usr/local/bin/tidywipe while running.
tmp=$(mktemp)
trap 'rm -f "$tmp"' EXIT
cp "$bin" "$tmp" && chmod 0700 "$tmp"
# shellcheck disable=SC2086
"$tmp" agent uninstall --root "$root" $args
