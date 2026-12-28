#!/bin/bash
# recovery-setup.sh — ONE command to run in recoveryOS Terminal before installing the unthrottle kext.
#
# Run in recoveryOS Terminal (Utilities -> Terminal):
#   bash "/Volumes/Macintosh HD - Data/Users/bob/Downloads/m4-unthrottle/scripts/recovery-setup.sh"
#
# What it does, in order:
#   1. checks it is root in 1TR recoveryOS on Mac16,12
#   2. bputil -k  : Reduced Security + allow 3rd-party kernel extensions (smb2)
#   3. csrutil enable --without kext : keep SIP on but allow the ad-hoc-signed kext
#      (falls back to csrutil disable if --without kext is rejected)
#   4. stages the low-battery-warning suppressor on the Data volume so launchd starts it
#      at every boot: helper -> /Library/Application Support/m4-unthrottle/, plist ->
#      /Library/LaunchDaemons/  (same files scripts/battery-warnings-off.sh --system installs)
#   5. prints the resulting policy and saves a log to the Data volume
# It never reboots. The kext itself is installed in macOS afterwards:
#   cd /Users/bob/Downloads/m4-unthrottle && sudo scripts/install-kext.sh --install
#
# Overrides: VGID, SYSVOL, DATAVOL
set -u

VGID="${VGID:-64CF3C19-5892-4020-8143-21237B017037}"
SYSVOL="${SYSVOL:-/Volumes/Macintosh HD}"
DATAVOL="${DATAVOL:-/Volumes/Macintosh HD - Data}"
MODEL="Mac16,12"
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" 2>/dev/null && pwd)"
REPO_DIR="$(dirname "$SCRIPT_DIR")"
BATT_LABEL="local.m4-unthrottle.battery-warnings"

say() { printf '%s\n' "$*"; }
hr()  { printf '%s\n' "----------------------------------------------------------------------"; }
die() { printf 'ERROR: %s\n' "$*" >&2; exit 2; }

[ "$(id -u)" = "0" ] || die "must be run as root in recoveryOS Terminal (you are uid $(id -u))"
model=$(sysctl -n hw.model 2>/dev/null || true)
[ "$model" = "$MODEL" ] || die "hw.model=$model, expected $MODEL"
[ -d "$SYSVOL" ] || die "system volume not found: $SYSVOL (run 'ls /Volumes' and set SYSVOL=...)"
[ -d "$DATAVOL" ] || die "data volume not found: $DATAVOL (run 'ls /Volumes' and set DATAVOL=...)"

LOG="$DATAVOL/Users/bob/m4-unthrottle-build/recovery-setup-$(date +%Y%m%d-%H%M%S 2>/dev/null || echo rtc).txt"
mkdir -p "$(dirname "$LOG")" 2>/dev/null || LOG=/dev/null

hr
say "recovery-setup: 3rd-party kext policy + battery-warning suppression"
say "  VGID=$VGID  SYSVOL=$SYSVOL  DATAVOL=$DATAVOL"
say "  repo=$REPO_DIR"
hr

say "Current policy:"
bputil -d -v "$VGID" 2>&1 | grep -E 'OS Type|OS Pairing|Security Mode|3rd Party Kexts|Signed System Volume|SIP Status|Kernel CTRR|Boot Args|CustomKC|Cryptex1 Generation' | sed 's/^/  /'
say ""

# ---- 1. bputil -k : Reduced Security + allow 3rd-party kexts (smb2) ----
hr
say "STEP 1: bputil -k -v $VGID"
say "  (it will ask for your admin username/password)"
hr
if ! bputil -k -v "$VGID" 2>&1 | tee -a "$LOG"; then
  die "bputil -k failed. Nothing else was changed. Paste the output above."
fi

MID=$(bputil -d -v "$VGID" 2>&1)
printf '%s\n' "$MID" >> "$LOG"
if ! printf '%s\n' "$MID" | grep -qE '3rd Party Kexts Status:.*Enabled.*\(smb2\): 1'; then
  say ""
  say "WARN: bputil -d does not show '3rd Party Kexts Status: Enabled (smb2): 1'."
  printf '%s\n' "$MID" | grep -E 'Security Mode|3rd Party Kexts|Signed System Volume' | sed 's/^/  /'
  say "      Continuing to the csrutil step, but if smb2 is not enabled the kext will not load."
fi
say ""
say "After bputil -k:"
printf '%s\n' "$MID" | grep -E 'Security Mode|3rd Party Kexts|Signed System Volume|CustomKC' | sed 's/^/  /'
say ""

# ---- 2. csrutil enable --without kext : allow ad-hoc kext signature ----
hr
say "STEP 2: csrutil enable --without kext"
hr
if csrutil enable --without kext 2>&1 | tee -a "$LOG"; then
  say "csrutil: kext signing exception enabled (SIP otherwise on)."
else
  say "csrutil enable --without kext was rejected; falling back to csrutil disable (SIP off)."
  if ! csrutil disable 2>&1 | tee -a "$LOG"; then
    say "WARN: csrutil disable also failed; the kext may still load if kext signing is not enforced."
  fi
fi
say ""
say "csrutil status: $(csrutil status 2>&1 | tr '\n' ' ')"
say ""

# ---- 3. stage the battery-warning LaunchDaemon on the Data volume ----
hr
say "STEP 3: low-battery warning suppression (boot daemon)"
hr
SRC_HELPER="$REPO_DIR/build/battery-warning-assertion"
SRC_SRC="$REPO_DIR/scripts/battery-warning-assertion.c"
SRC_PLIST="$REPO_DIR/scripts/$BATT_LABEL.plist"
DST_DIR="$DATAVOL/Library/Application Support/m4-unthrottle"
DST_HELPER="$DST_DIR/battery-warning-assertion"
DST_PLIST="$DATAVOL/Library/LaunchDaemons/$BATT_LABEL.plist"

BATT_OK=0
if [ ! -x "$SRC_HELPER" ] && [ -f "$SRC_SRC" ] && command -v clang >/dev/null 2>&1; then
  say "  building helper from source..."
  mkdir -p "$REPO_DIR/build" && clang -O2 -framework CoreFoundation -framework IOKit "$SRC_SRC" -o "$SRC_HELPER" 2>&1 | tee -a "$LOG"
fi
if [ -x "$SRC_HELPER" ] && [ -f "$SRC_PLIST" ]; then
  mkdir -p "$DST_DIR" "$DATAVOL/Library/LaunchDaemons" || die "cannot create $DST_DIR or LaunchDaemons dir"
  cp -f "$SRC_HELPER" "$DST_HELPER" && chown root:wheel "$DST_HELPER" && chmod 0755 "$DST_HELPER" || die "cannot install $DST_HELPER"
  cp -f "$SRC_PLIST" "$DST_PLIST" && chown root:wheel "$DST_PLIST" && chmod 0644 "$DST_PLIST" || die "cannot install $DST_PLIST"
  if command -v plutil >/dev/null 2>&1; then plutil -lint "$DST_PLIST" 2>&1 | tee -a "$LOG"; fi
  BATT_OK=1
  say "  helper: $DST_HELPER"
  say "  plist : $DST_PLIST"
  say "  launchd starts it at the next boot; it holds the DisableLowPowerBatteryWarnings assertion"
  say "  (sets IOPMrootDomain BatteryWarningsDisabled=true; Control Center reads it)."
else
  say "  SKIPPED: helper binary or plist missing under $REPO_DIR"
  say "  (fix in macOS: sudo scripts/battery-warnings-off.sh --system)"
fi
say ""

# ---- 4. final state + log ----
hr
say "FINAL POLICY"
hr
FINAL=$(bputil -d -v "$VGID" 2>&1)
printf '%s\n' "$FINAL" >> "$LOG"
printf '%s\n' "$FINAL" | grep -E 'OS Type|OS Pairing|Security Mode|3rd Party Kexts|Signed System Volume|SIP Status|CustomKC' | sed 's/^/  /'
say ""
say "Battery warning daemon staged: $([ "$BATT_OK" = 1 ] && echo yes || echo NO)"
say "Log saved to: $LOG"
hr
say "DONE. Now reboot to macOS, then run in Terminal:"
say ""
say "    cd /Users/bob/Downloads/m4-unthrottle"
say "    sudo scripts/install-kext.sh --install"
say ""
say "If macOS asks to approve ClpcUnthrottle: System Settings > Privacy & Security > Allow, then restart."
say "The battery menu-bar item is hidden per-user (log out/in to reload Control Center)."
hr
exit 0
