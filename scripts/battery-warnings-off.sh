#!/bin/bash
set -euo pipefail
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
umask 077

label=local.m4-unthrottle.battery-warnings
daemon="/Library/LaunchDaemons/$label.plist"
system_dir='/Library/Application Support/m4-unthrottle'
helper="$system_dir/battery-warning-assertion"
service=system/com.apple.PowerUIAgent
service_marker="$system_dir/restore-PowerUIAgent"
user_dir="$HOME/Library/Application Support/m4-unthrottle"
menu_backup="$user_dir/battery-menu-original"
gui="gui/$(id -u)"

fail() { printf '%s\n' "$*" >&2; exit 1; }

menu_pref() { defaults -currentHost "$1" com.apple.controlcenter Battery "${@:2}"; }

check() {
    local domain job
    sw_vers
    (sysctl -n hw.model 2>/dev/null || ioreg -rd1 -c IOPlatformExpertDevice |
        awk '/"model" =/ { print; exit }')
    pmset -g batt
    ioreg -r -d 1 -c AppleSmartBattery |
        awk '/"(BatteryInstalled|CurrentCapacity|MaxCapacity|CycleCount|ExternalConnected|IsCharging)" =/'
    for domain in com.apple.controlcenter com.apple.PowerUI com.apple.systemuiserver com.apple.ncprefs; do
        printf '\n%s (battery-related keys)\n' "$domain"
        if ! defaults read "$domain" 2>&1 | awk 'tolower($0) ~ /battery|powerui|not found/'; then
            printf 'Domain could not be read.\n'
        fi
    done
    printf '\nControl Center battery preferences for this host\n'
    menu_pref read || true
    defaults -currentHost read com.apple.controlcenter BatteryShowPercentage || true
    printf '\nlaunchd jobs\n'
    for job in system/com.apple.powerd "$service" "system/$label" \
        "$gui/com.apple.controlcenter" "$gui/com.apple.SystemUIServer.agent" \
        "$gui/com.apple.notificationcenterui.agent" "$gui/com.apple.UserNotificationCenterAgent" \
        "$gui/com.apple.menuextra.battery.helper"; do
        printf '%s\n' "$job"
        launchctl print "$job" 2>/dev/null | awk '/^\t(state|pid|runs) =/' || true
    done
    launchctl print-disabled system |
        awk '/com.apple.PowerUIAgent|local.m4-unthrottle.battery-warnings/'
    printf '\nWarning suppression\n'
    ioreg -r -d 1 -n IOPMrootDomain | awk '/"BatteryWarningsDisabled" =/'
    pmset -g assertions | awk '/DisableLowPowerBatteryWarnings|m4-unthrottle battery warning/'
    if [[ -x "$helper" ]]; then "$helper" --status; fi
    return 0
}

change_menu() {
    [[ $EUID -ne 0 ]] || fail 'Run the menu command from your GUI account without sudo.'
    local previous temporary
    if [[ $1 == undo ]]; then
        [[ -f "$menu_backup" ]] || return 0
        previous=$(cat "$menu_backup")
        if [[ $previous == absent ]]; then
            if menu_pref read >/dev/null 2>&1; then menu_pref delete; fi
        else
            [[ $previous =~ ^[0-9]+$ ]] || fail "Invalid menu backup at $menu_backup"
            menu_pref write -int "$previous"
        fi
        rm "$menu_backup"
    else
        if [[ ! -f "$menu_backup" ]]; then
            if previous=$(menu_pref read 2>/dev/null); then
                [[ $(menu_pref read-type) == 'Type is integer' && $previous =~ ^[0-9]+$ ]] ||
                    fail 'Expected an integer Control Center Battery preference.'
            else
                previous=absent
            fi
            mkdir -p "$user_dir"
            temporary=$(mktemp "$user_dir/battery-menu-original.XXXXXXXX")
            printf '%s\n' "$previous" > "$temporary"
            # Preserve the first snapshot even if a second installer starts.
            ln "$temporary" "$menu_backup" 2>/dev/null || [[ -f "$menu_backup" ]]
            rm "$temporary"
        fi
        menu_pref write -int 8
        [[ $(menu_pref read) == 8 ]] || fail 'Control Center preference write could not be verified.'
    fi
    printf 'Menu preference saved. Log out and back in to reload Control Center.\n'
}

disable_service_alerts() {
    local disabled
    # A disabled job stays disabled across cold boots even when bootout is refused.
    disabled=$(launchctl print-disabled system)
    if [[ "$disabled" != *'"com.apple.PowerUIAgent" => disabled'* && ! -f "$service_marker" ]]; then
        : > "$service_marker"
    fi
    launchctl disable "$service"
    disabled=$(launchctl print-disabled system)
    [[ "$disabled" == *'"com.apple.PowerUIAgent" => disabled'* ]] ||
        fail 'PowerUIAgent disable could not be verified.'
    if launchctl print "$service" >/dev/null 2>&1; then
        launchctl bootout "$service" ||
            fail 'Disable was saved, but the live job could not be removed. Reboot and check whether it loaded.'
    fi
}

change_system() {
    [[ $EUID -eq 0 ]] || fail 'Run the system command from your Terminal with sudo.'
    local source_dir temporary disabled
    if [[ $1 == undo ]]; then
        if launchctl print "system/$label" >/dev/null 2>&1; then
            launchctl bootout "system/$label"
        fi
        rm -f "$daemon" "$helper"
        if [[ -f "$service_marker" ]]; then
            disabled=$(launchctl print-disabled system)
            if [[ "$disabled" == *'"com.apple.PowerUIAgent" => disabled'* ]]; then
                launchctl enable "$service"
            fi
            rm "$service_marker"
        fi
        printf 'System suppression removed. Reboot to clear any latched warning property.\n'
        return
    fi

    source_dir=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)
    temporary=$(mktemp -d /private/tmp/m4-battery-warnings.XXXXXXXX)
    trap 'rm -rf "$temporary"' EXIT
    plutil -lint "$source_dir/$label.plist"
    /usr/bin/clang -Wall -Wextra -Werror -O2 -framework CoreFoundation -framework IOKit \
        "$source_dir/battery-warning-assertion.c" -o "$temporary/helper"
    install -d -o root -g wheel -m 0755 "$system_dir"
    install -o root -g wheel -m 0755 "$temporary/helper" "$helper"
    install -o root -g wheel -m 0644 "$source_dir/$label.plist" "$daemon"
    if launchctl print "system/$label" >/dev/null 2>&1; then
        launchctl bootout "system/$label"
    fi
    launchctl enable "system/$label"
    launchctl bootstrap system "$daemon"
    rm -rf "$temporary"
    trap - EXIT
    printf 'Boot daemon installed. Check the assertion and kernel property with --check.\n'
    if [[ ${2:-} == --service-alerts ]]; then disable_service_alerts; fi
    return 0
}

case "$*" in
    ''|--menu) change_menu install ;;
    --undo|'--menu --undo') change_menu undo ;;
    --system|'--system --service-alerts') change_system install "${2:-}" ;;
    '--system --undo') change_system undo ;;
    --check) check ;;
    --logs)
        exec /usr/bin/log show --last 6h --style compact --info --predicate \
            '(process IN {"powerd", "PowerUIAgent", "ControlCenter", "SystemUIServer", "NotificationCenter", "usernoted", "uncd", "bmehelper"} AND (eventMessage CONTAINS[c] "battery" OR eventMessage CONTAINS[c] "notification")) OR eventMessage CONTAINS[c] "Service Recommended" OR eventMessage CONTAINS[c] "Replace Battery"'
        ;;
    --help)
        printf '%s\n' "Usage: $0 [--menu [--undo] | --system [--service-alerts | --undo] | --check | --logs]"
        ;;
    *) fail "Unknown arguments. See $0 --help." ;;
esac
