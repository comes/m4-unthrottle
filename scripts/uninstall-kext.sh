#!/bin/bash
set -euo pipefail

bundle_id=com.local.ClpcUnthrottle
destination=/Library/Extensions/ClpcUnthrottle.kext

usage() {
    cat <<'EOF'
Usage
  sudo scripts/uninstall-kext.sh --uninstall
  scripts/uninstall-kext.sh --recovery-steps

In macOS, --uninstall requests unload, removes the installed bundle, and
requests an AuxKC rebuild. Restart to finish dropping the kext from the AuxKC.

For complete AuxKC removal, enter 1TR and run the following in Terminal
with the startup volume mounted. Replace Macintosh HD if it has another name.
This clears the third-party AuxKC for the entire selected macOS volume.

  kmutil trigger-panic-medic --volume-root "/Volumes/Macintosh HD"

In 1TR, restore SIP and Full Security for the same macOS volume, then restart.

  csrutil enable
  bputil -f
EOF
}

case "${1:---help}" in
    --help|--recovery-steps)
        usage
        ;;
    --uninstall)
        if [[ $# -ne 1 || $EUID -ne 0 ]]; then
            usage >&2
            exit 2
        fi
        if [[ -L "$destination" ]]; then
            printf 'Unexpected symbolic link at %s.\n' "$destination" >&2
            exit 1
        fi
        loaded="$(/usr/bin/kmutil showloaded --list-only)"
        if [[ "$loaded" == *"$bundle_id"* ]]; then
            /usr/bin/kmutil unload -b "$bundle_id"
        fi
        /bin/rm -rf -- "$destination"
        /usr/bin/kmutil rebuild
        printf 'Restart to apply the rebuilt AuxKC, then verify with kmutil showloaded.\n'
        ;;
    *)
        usage >&2
        exit 2
        ;;
esac
