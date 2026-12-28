#!/bin/bash
set -euo pipefail

label=com.local.ClpcStatus
applications="${M4_APP_DIR:-/Applications}"
agents="$HOME/Library/LaunchAgents"
installed="$applications/ClpcStatus.app"
agent="$agents/$label.plist"
domain="gui/$(id -u)"

bootout_if_loaded() {
    if /bin/launchctl print "$domain/$label" >/dev/null 2>&1; then
        /bin/launchctl bootout "$domain/$label"
    fi
}

case "${1:-}" in
    --uninstall)
        [[ $# == 1 ]] || { printf 'Usage: %s [--no-launch | --uninstall]\n' "$0" >&2; exit 2; }
        bootout_if_loaded
        rm -f "$agent"
        rm -rf "$installed"
        printf 'Removed %s and its LaunchAgent.\n' "$installed"
        exit 0
        ;;
    --no-launch) launch=false ;;
    "") launch=true ;;
    *) printf 'Usage: %s [--no-launch | --uninstall]\n' "$0" >&2; exit 2 ;;
esac
[[ $# -le 1 ]] || { printf 'Usage: %s [--no-launch | --uninstall]\n' "$0" >&2; exit 2; }

repo="${M4_REPO:-/Users/bob/Downloads/m4-unthrottle}"
repo="$(cd "$repo" && pwd -P)"
bundle="$repo/build/ClpcStatus.app"
executable="$bundle/Contents/MacOS/ClpcStatus"

if [[ ! -x "$executable" || "$repo/app/ClpcStatus.swift" -nt "$executable" ||
      "$repo/scripts/build-statusapp.sh" -nt "$executable" ]] ||
      ! /usr/bin/codesign --verify --strict "$bundle" 2>/dev/null; then
    M4_REPO="$repo" /bin/bash "$repo/scripts/build-statusapp.sh"
fi

mkdir -p "$applications" "$agents"
stage="$(mktemp -d "$applications/.ClpcStatus.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
/usr/bin/ditto "$bundle" "$stage/ClpcStatus.app"
/usr/bin/codesign --verify --strict "$stage/ClpcStatus.app"

plist="$stage/$label.plist"
/usr/bin/plutil -create xml1 "$plist"
/usr/bin/plutil -insert Label -string "$label" "$plist"
/usr/bin/plutil -insert ProgramArguments -array "$plist"
/usr/bin/plutil -insert ProgramArguments.0 -string "$installed/Contents/MacOS/ClpcStatus" "$plist"
/usr/bin/plutil -insert RunAtLoad -bool true "$plist"
/usr/bin/plutil -insert KeepAlive -bool false "$plist"
/usr/bin/plutil -insert LimitLoadToSessionType -string Aqua "$plist"
/usr/bin/plutil -insert EnvironmentVariables -dictionary "$plist"
/usr/bin/plutil -insert EnvironmentVariables.M4_REPO -string "$repo" "$plist"
/usr/bin/plutil -lint "$plist"

bootout_if_loaded
if [[ -e "$installed" || -L "$installed" ]]; then
    mv "$installed" "$stage/previous.app"
fi
if ! mv "$stage/ClpcStatus.app" "$installed"; then
    if [[ -e "$stage/previous.app" || -L "$stage/previous.app" ]]; then
        mv "$stage/previous.app" "$installed"
    fi
    exit 1
fi
mv -f "$plist" "$agent"
if "$launch"; then
    /bin/launchctl bootstrap "$domain" "$agent"
fi
printf 'Installed %s\n' "$installed"
