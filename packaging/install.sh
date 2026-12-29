#!/bin/sh
# TidyWipe server agent installer. Run from the extracted release archive:
#   sudo ./install.sh [--enable-auto-cleanup] [--enable-remote-cleanup] [--enable-local-api]
#                     [--enable-local-api-in-config] [--dry-run]
#
# 1. verifies the binary against SHA256SUMS
# 2. installs /usr/local/bin/tidywipe, /etc/tidywipe-agent/config.yaml (kept if present) and
#    tidywipe-agent.service (unprivileged user tidywipe-agent), then starts the service.
# The service monitors and scans only. Nothing is deleted unless you run `tidywipe cleanup --safe`
# or opt in to automatic cleanup (cleanup.automatic in the configuration AND --enable-auto-cleanup).
# The agent never connects to TidyWipe or anywhere else. Cleanup requested by your paired desktop needs
# local_api.enabled and remote_cleanup.enabled in the configuration AND --enable-remote-cleanup (installs the
# separate root helper; the monitoring service stays unprivileged).
# TIDYWIPE_ROOT=/some/dir installs below that directory without touching the system (packaging tests).
set -eu

here=$(cd "$(dirname "$0")" && pwd)
root=${TIDYWIPE_ROOT:-/}
args=""
for a in "$@"; do
  case "$a" in
    --enable-auto-cleanup|--enable-remote-cleanup|--enable-local-api|--enable-local-api-in-config|--dry-run) args="$args $a" ;;
    -h|--help) sed -n '2,15p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
    *) echo "install.sh: unknown option $a" >&2; exit 4 ;;
  esac
done

[ "$(uname -s)" = Linux ] || { echo "install.sh: Linux only" >&2; exit 3; }
case "$(uname -m)" in
  x86_64|amd64) arch=amd64 ;;
  aarch64|arm64) arch=arm64 ;;
  *) echo "install.sh: unsupported architecture $(uname -m) (amd64 and arm64 are supported)" >&2; exit 3 ;;
esac
bin="$here/tidywipe-linux-$arch"
[ -f "$bin" ] || { echo "install.sh: $bin not found in the archive" >&2; exit 3; }

if [ -f "$here/SHA256SUMS" ]; then
  expected=$(grep " tidywipe-linux-$arch\$" "$here/SHA256SUMS" | cut -d' ' -f1)
  actual=$(sha256sum "$bin" | cut -d' ' -f1)
  if [ -z "$expected" ] || [ "$expected" != "$actual" ]; then
    echo "install.sh: checksum mismatch for $bin — do not install this file" >&2
    exit 3
  fi
  echo "checksum OK ($actual)"
else
  echo "install.sh: SHA256SUMS missing — refusing to install an unverified binary" >&2
  exit 3
fi

case " $args " in *" --dry-run "*) ;; *)
  if [ "$root" = / ] && [ "$(id -u)" -ne 0 ]; then echo "install.sh: run as root (sudo ./install.sh)" >&2; exit 6; fi ;;
esac

chmod 0755 "$bin"
# shellcheck disable=SC2086
"$bin" agent install --root "$root" $args
case " $args " in *" --dry-run "*) exit 0 ;; esac
echo
echo "Installed. Next steps:"
echo "  tidywipe status                       # health overview"
echo "  tidywipe scan                         # what could be cleaned (read-only)"
echo "  sudo tidywipe api fingerprint         # optional: pair your TidyWipe desktop (see README)"
