#!/bin/bash
set -euo pipefail

repo="${M4_REPO:-/Users/bob/Downloads/m4-unthrottle}"
repo="$(cd "$repo" && pwd -P)"
build="$repo/build"
bundle="$build/ClpcStatus.app"

mkdir -p "$build"
stage="$(mktemp -d "$build/.ClpcStatus.XXXXXX")"
trap 'rm -rf "$stage"' EXIT
contents="$stage/ClpcStatus.app/Contents"
mkdir -p "$contents/MacOS"

cat > "$contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>CFBundleIdentifier</key>
    <string>com.local.ClpcStatus</string>
    <key>CFBundleName</key>
    <string>ClpcStatus</string>
    <key>CFBundleExecutable</key>
    <string>ClpcStatus</string>
    <key>CFBundlePackageType</key>
    <string>APPL</string>
    <key>LSUIElement</key>
    <true/>
    <key>NSHighResolutionCapable</key>
    <true/>
    <key>LSMinimumSystemVersion</key>
    <string>15.0</string>
</dict>
</plist>
PLIST

/usr/bin/swiftc -O -framework Cocoa -target "$(uname -m)-apple-macosx15.0" \
    -module-cache-path "$stage/module-cache" \
    "$repo/app/ClpcStatus.swift" -o "$contents/MacOS/ClpcStatus"
/usr/bin/codesign --force --sign - "$stage/ClpcStatus.app"
/usr/bin/plutil -lint "$contents/Info.plist"
/usr/bin/codesign --verify --strict "$stage/ClpcStatus.app"

rm -rf "$bundle"
mv "$stage/ClpcStatus.app" "$bundle"
printf 'Built %s\n' "$bundle"
