#!/bin/bash
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source_dir="$repo/kext/ClpcUnthrottle"
case "${1:-}" in
    '') ;;
    --rederive)
        if [[ $# -eq 1 ]]; then
            python3 "$repo/scripts/rederive-kext-constants.py"
        else
            printf 'Usage: %s [--rederive]\n' "$0" >&2
            exit 2
        fi
        ;;
    *) printf 'Usage: %s [--rederive]\n' "$0" >&2; exit 2 ;;
esac

expected_build="$(grep -E '^[[:space:]]*[^/]*kExpectedBuild[[:space:]]*=' \
    "$source_dir/ClpcConstants.h" | cut -d '"' -f 2)" || expected_build=
if [[ ! "$expected_build" =~ ^[0-9]+[A-Z][0-9]+[a-z]?$ ]]; then
    printf 'Could not read kExpectedBuild from %s/ClpcConstants.h.\n' "$source_dir" >&2
    exit 1
fi
printf 'Expected macOS build: %s\n' "$expected_build"
shopt -s nullglob
kdks=(/Library/Developer/KDKs/KDK_*_"$expected_build".kdk)
if [[ ${#kdks[@]} -ne 1 ]]; then
    printf 'Install one KDK matching macOS build %s under /Library/Developer/KDKs.\n' "$expected_build" >&2
    exit 1
fi
kdk="${kdks[0]}"
kdk_version="${kdk##*/KDK_}"
target="arm64e-apple-macos${kdk_version%%_*}"
sdk="$(/usr/bin/xcrun --show-sdk-path)"
clang="$(/usr/bin/xcrun --find clang++)"
nm="$(/usr/bin/xcrun --find llvm-nm)"
output_dir="$repo/build"
output="$output_dir/ClpcUnthrottle.kext"
framework_path=System/Library/Frameworks/Kernel.framework/Versions/A
kdk_framework="$kdk/$framework_path"
sdk_headers="$sdk/$framework_path/Headers"
kpi_dir="$kdk/System/Library/Extensions/System.kext/PlugIns"
kernel="$kdk/System/Library/Kernels/kernel.release.t8132"

if [[ ! -d "$kdk_framework/Headers" || ! -f "$sdk_headers/IOKit/IOService.h" ||
      ! -f "$sdk/usr/lib/libkmod.a" || ! -f "$sdk/usr/lib/libkmodc++.a" ||
      ! -f "$kpi_dir/IOKit.kext/IOKit" || ! -f "$kpi_dir/Libkern.kext/Libkern" ||
      ! -f "$kernel" ]]; then
    printf 'KDK %s or the selected Command Line Tools are missing required build files.\n' "$kdk" >&2
    exit 1
fi

mkdir -p "$output_dir"
scratch="$(mktemp -d "$output_dir/.ClpcUnthrottle.XXXXXX")"
trap 'rm -rf "$scratch"' EXIT
bundle="$scratch/ClpcUnthrottle.kext"
binary="$bundle/Contents/MacOS/ClpcUnthrottle"
mkdir -p "$bundle/Contents/MacOS"
cp "$source_dir/Info.plist" "$bundle/Contents/Info.plist"
/usr/bin/plutil -insert ClpcUnthrottleExpectedBuild -string "$expected_build" "$bundle/Contents/Info.plist"
/usr/bin/plutil -lint "$bundle/Contents/Info.plist"

# The matching KDK ships platform headers. The SDK supplies the public
# Kernel.framework headers and kmod entry-point libraries.
"$clang" -target "$target" -isysroot "$sdk" \
    -isystem "$kdk_framework/Headers" -isystem "$sdk_headers" \
    -DKERNEL -std=gnu++17 -mkernel -fapple-kext \
    -fno-exceptions -fno-rtti -mgeneral-regs-only -O2 -Wall -Wextra -Werror \
    -c "$source_dir/ClpcUnthrottle.cpp" -o "$scratch/ClpcUnthrottle.o"
"$clang" -target "$target" -isysroot "$sdk" -nostdlib \
    -Wl,-kext,-undefined,dynamic_lookup,-no_adhoc_codesign \
    "$scratch/ClpcUnthrottle.o" \
    -Wl,-u,__start,-u,__stop "$sdk/usr/lib/libkmod.a" "$sdk/usr/lib/libkmodc++.a" \
    -o "$binary"

# KPI pseudo-kexts list kernel re-exports as undefined symbol entries.
"$nm" -uj "$binary" | LC_ALL=C sort -u > "$scratch/imports"
{
    "$nm" -arch arm64e -gj "$kpi_dir/IOKit.kext/IOKit"
    "$nm" -arch arm64e -gj "$kpi_dir/Libkern.kext/Libkern"
} |
    LC_ALL=C sort -u > "$scratch/exports"
"$nm" -gUj "$kernel" | LC_ALL=C sort -u > "$scratch/kernel-symbols"
LC_ALL=C comm -12 "$scratch/exports" "$scratch/kernel-symbols" > "$scratch/available"
missing="$(LC_ALL=C comm -23 "$scratch/imports" "$scratch/available")"
if [[ -n "$missing" ]]; then
    printf 'Missing %s KPI exports:\n%s\n' "$expected_build" "$missing" >&2
    exit 1
fi

/usr/bin/codesign --force --sign - "$bundle"
/usr/bin/codesign --verify --strict "$bundle"
"$nm" "$binary"
if [[ -e "$output" ]]; then
    mv "$output" "$scratch/previous.kext"
fi
if ! mv "$bundle" "$output"; then
    if [[ -d "$scratch/previous.kext" ]]; then
        mv "$scratch/previous.kext" "$output"
    fi
    exit 1
fi
printf '\nBuilt %s\n' "$output"
