#!/bin/sh
# No network, package manager, interpreter lookup, environment modifications
# or profile access. An npm install can only replace its own Unix bin entry.
set -eu
# Workspace installs happen before cross-compilation and must leave dist alone.
if [ "$1" = install ] && [ -f "${0%/*}/../blood/native/build.py" ]; then exit 0; fi
cd -P -- "${0%/*}/../dist" || exit 1
case "$(/usr/bin/uname -s)" in
    Darwin) os=macos ;;
    Linux) os=linux ;;
    *) echo "aimp-bridge: unsupported platform" >&2; exit 1 ;;
esac
case "$(/usr/bin/uname -m)" in
    x86_64|amd64) arch=x64 ;;
    arm64|aarch64) arch=arm64 ;;
    *) echo "aimp-bridge: unsupported architecture" >&2; exit 1 ;;
esac
exe="./native/$os-$arch/aimp-bridge"
case "$1" in
    run) shift; exec "$exe" "$@" ;;
    install)
        [ -f "$exe" ] && [ ! -L "$exe" ] || { echo "aimp-bridge: missing $exe" >&2; exit 1; }
        tmp=$(/usr/bin/mktemp ./aimp-bridge.XXXXXXXX)
        trap '/bin/rm -f "$tmp"' EXIT
        /bin/cp "$exe" "$tmp"
        /bin/chmod 755 "$tmp"
        /bin/mv -f "$tmp" ./aimp-bridge.cmd
        ;;
    *) exit 2 ;;
esac
