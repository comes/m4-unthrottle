#!/bin/bash
# kext-status.sh — read-only check of the ClpcUnthrottle kext: loaded? what does it see?
# No root needed. Exit 0 if loaded and reporting Active, 1 if not loaded, 2 if loaded but not Active.
set -u
BUNDLE_ID=com.local.ClpcUnthrottle

echo "== loaded? =="
if kmutil showloaded --list-only 2>/dev/null | grep -q "$BUNDLE_ID"; then
    echo "LOADED: $BUNDLE_ID"
    loaded=1
else
    echo "NOT LOADED: $BUNDLE_ID"
    loaded=0
fi

echo
echo "== IORegistry properties =="
ioreg -r -c ClpcUnthrottle -l -w0 2>/dev/null | sed -n '1,200p' | grep -E 'ClpcUnthrottle|"ClpcUnthrottle' | head -40
if [ "$loaded" = 1 ] && ! ioreg -r -c ClpcUnthrottle -l -w0 2>/dev/null | grep -q 'ClpcUnthrottleState'; then
    echo "(no ClpcUnthrottle service in the IORegistry yet)"
fi

echo
echo "== decoded telemetry =="
ioreg -r -c ClpcUnthrottle -l -w0 2>/dev/null | python3 -I - <<'PY'
import re, struct, sys
txt = sys.stdin.read()
def prop(name):
    m = re.search(r'"%s" = <([0-9a-fA-F]+)>' % re.escape(name), txt)
    return bytes.fromhex(m.group(1)) if m else None
def propint(name):
    m = re.search(r'"%s" = (\d+)' % re.escape(name), txt)
    return int(m.group(1)) if m else None
def propstr(name):
    m = re.search(r'"%s" = "([^"]*)"' % re.escape(name), txt)
    return m.group(1) if m else None
names = ['0x00 1sSlowThermal','0x04 1sHotInPocket','0x08 1sUPO','0x0c 1sSustainable',
         '0x10 1sDRAMTemp','0x1c 100msLPM','0x20 100msUPO','0x24 100msHeatPipe',
         '0x28 100msVoltageRegulator','0x2c 100msDRAMTemp','0x30 100msContextual',
         '0x38 1sCameraFloor','0x3c InstantaneousDRAMTemp']
ext = prop('ClpcUnthrottleExternalBudgetBits')
if ext:
    for i, n in enumerate(names):
        if 4*i+4 <= len(ext):
            v = struct.unpack_from('<I', ext, 4*i)[0]
            f = struct.unpack_from('<f', ext, 4*i)[0]
            print(f"  ext {n:28s} bits=0x{v:08x} = {f:g} W")
cur = prop('ClpcUnthrottleCurrentBits')
if cur:
    print("  readback (current) bits:", ' '.join('0x%08x' % struct.unpack_from('<I', cur, 4*i)[0] for i in range(len(cur)//4)))
orig = prop('ClpcUnthrottleOriginalBits')
if orig:
    print("  original bits:          ", ' '.join('0x%08x' % struct.unpack_from('<I', orig, 4*i)[0] for i in range(len(orig)//4)))
for k in ['ClpcUnthrottleState','ClpcUnthrottleReadbackMask','ClpcUnthrottleWrites',
          'ClpcUnthrottleReason1s','ClpcUnthrottleReason100ms','ClpcUnthrottleCpuReason',
          'ClpcUnthrottleSustainableMode','ClpcUnthrottleTelemetryRaceMask','ClpcUnthrottlePeriodMs']:
    v = propint(k)
    if v is not None:
        print(f"  {k} = {v} (0x{v:x})")
PY

echo
echo "== recent kernel log lines =="
/usr/bin/log show --last 10m --style compact --predicate 'process == "kernel" AND eventMessage CONTAINS "ClpcUnthrottle"' 2>/dev/null | tail -8

echo
echo "== power sources =="
pmset -g batt 2>/dev/null | head -3

if [ "$loaded" = 0 ]; then exit 1; fi
if ioreg -r -c ClpcUnthrottle -l -w0 2>/dev/null | grep -q '"ClpcUnthrottleState" = "Active"'; then
    echo; echo "RESULT: LOADED + Active"
    exit 0
fi
echo; echo "RESULT: LOADED but not Active (see state above)"
exit 2
