#!/bin/bash
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
source_bundle="$repo/build/ClpcUnthrottle.kext"
destination=/Library/Extensions/ClpcUnthrottle.kext
bundle_id=com.local.ClpcUnthrottle

usage() {
    cat <<'EOF'
Usage
  scripts/install-kext.sh --recovery-steps
  sudo scripts/install-kext.sh --install
  scripts/install-kext.sh --create-aux /path/to/stock-boot.kc /path/to/output.kc

In 1TR, open Terminal and run bputil -k for this macOS volume. It enables
third-party kext management and moves Full Security to Reduced Security.
For the ad-hoc bundle, then run csrutil enable --without kext and restart.
That signing exception can put LocalPolicy in Permissive Security.

In macOS, --install copies the bundle to /Library/Extensions and requests
loading with kmutil. Approve it in System Settings > Privacy & Security
and restart when prompted. The approved AuxKC supplies the kext on each boot.

--create-aux builds a developer test collection using a matching stock BootKC.
It writes to the supplied output file and leaves boot policy alone.
EOF
}

bundle_property() {
    /usr/bin/plutil -extract "$2" raw -o - "$1/Contents/Info.plist"
}

verify_bundle() {
    /usr/bin/codesign --verify --strict "$1"
    [[ "$(bundle_property "$1" CFBundleIdentifier)" == "$bundle_id" ]]
}

install_bundle() {
    local scratch backup
    scratch="$(/usr/bin/mktemp -d /Library/Extensions/.ClpcUnthrottle.XXXXXXXX)"
    backup="$scratch/previous"
    # Keep the existing bundle if copying or validating the replacement fails.
    trap '/bin/rm -rf "$scratch"' EXIT
    /usr/bin/ditto "$source_bundle" "$scratch/replacement"
    /usr/sbin/chown -R root:wheel "$scratch/replacement"
    /bin/chmod -R go-w "$scratch/replacement"
    verify_bundle "$scratch/replacement"
    if [[ "$(bundle_property "$scratch/replacement" ClpcUnthrottleExpectedBuild)" != "$live_build" ]]; then
        printf 'Build ClpcUnthrottle for macOS build %s before installing.\n' "$live_build" >&2
        exit 1
    fi

    if [[ -L "$destination" ]]; then
        printf 'Unexpected symbolic link at %s.\n' "$destination" >&2
        exit 1
    elif [[ -e "$destination" ]]; then
        if [[ "$(bundle_property "$destination" CFBundleIdentifier)" != "$bundle_id" ]]; then
            printf 'A different bundle is already installed at %s.\n' "$destination" >&2
            exit 1
        fi
        /bin/mv "$destination" "$backup"
        trap 'if [[ ! -e "$destination" ]]; then /bin/mv "$backup" "$destination" || exit 1; fi
              /bin/rm -rf "$scratch"' EXIT
    fi
    /bin/mv "$scratch/replacement" "$destination"
    /bin/rm -rf "$scratch"
    trap - EXIT
}

case "${1:---help}" in
    --help|--recovery-steps)
        usage
        ;;
    --create-aux)
        if [[ $# -ne 3 || ! -f "$2" || -e "$3" || -L "$3" ]]; then
            usage >&2
            exit 2
        fi
        verify_bundle "$source_bundle"
        build="$(bundle_property "$source_bundle" ClpcUnthrottleExpectedBuild)"
        shopt -s nullglob
        kdks=(/Library/Developer/KDKs/KDK_*_"$build".kdk)
        if [[ ${#kdks[@]} -ne 1 ]]; then
            printf 'Install one KDK matching macOS build %s.\n' "$build" >&2
            exit 1
        fi
        /usr/bin/kmutil create -n aux -L --explicit-only --no-variant-extension \
            --build "$build" --kdk "${kdks[0]}" -B "$2" -A "$3" -p "$source_bundle"
        ;;
    --install)
        if [[ $# -ne 1 || $EUID -ne 0 ]]; then
            usage >&2
            exit 2
        fi
        live_build="$(/usr/bin/sw_vers -buildVersion)"
        [[ -n "$live_build" ]]
        install_bundle
        printf 'If macOS asks for approval, open Privacy & Security, approve ClpcUnthrottle, and restart.\n'
        if load_output="$(/usr/bin/kmutil load -p "$destination" 2>&1)"; then
            printf '%s\n' "$load_output"
        else
            load_status=$?
            printf '%s\n' "$load_output" >&2
            if [[ "$load_output" == *"A system reboot is required for the operation to take effect"* ]]; then
                exit 5
            fi
            # A kext unloaded with kmutil needs approval or a reboot to load again.
            if [[ "$load_output" == *"not approved to load"* ]]; then
                printf 'Restart to load the kext from the AuxKC, or approve ClpcUnthrottle in System Settings > Privacy & Security.\n' >&2
                exit 5
            fi
            exit "$load_status"
        fi
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac
