#!/bin/bash
set -euo pipefail

repo="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
exec python3 -I - "$repo" "$@" <<'PY'
import argparse
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import sys
import tempfile
import time

REPO = Path(sys.argv[1])
HEADER = REPO / "kext/ClpcUnthrottle/ClpcConstants.h"
BUNDLE_ID = "com.local.ClpcUnthrottle"
MIN_THROUGHPUT = 12_000_000


def probe(*args, input_text=None):
    try:
        return subprocess.run(args, input=input_text, text=True, capture_output=True,
                              cwd=REPO, timeout=1)
    except (OSError, subprocess.TimeoutExpired) as error:
        return subprocess.CompletedProcess(args, 1, "", str(error))


def output(*args):
    result = probe(*args)
    return result.stdout.strip() if result.returncode == 0 else ""


def property_value(registry, key):
    match = re.search(r'^\s*"' + re.escape(key) + r'"\s*=\s*(.*?)\s*$',
                      registry, re.MULTILINE)
    return match[1] if match else ""


def der_items(data):
    offset = 0
    while offset < len(data):
        tag = data[offset]
        offset += 1
        if tag & 0x1f == 0x1f:
            while offset < len(data) and data[offset] & 0x80:
                offset += 1
            offset += 1
        if offset >= len(data):
            raise ValueError("truncated DER tag")
        length = data[offset]
        offset += 1
        if length & 0x80:
            count = length & 0x7f
            if count == 0 or offset + count > len(data):
                raise ValueError("invalid DER length")
            length = int.from_bytes(data[offset:offset + count], "big")
            offset += count
        end = offset + length
        if end > len(data):
            raise ValueError("truncated DER value")
        yield tag, data[offset:end]
        offset = end


def der_child(data, tag):
    for child_tag, value in der_items(data):
        if child_tag == tag:
            return value
    raise ValueError(f"missing DER tag {tag:#x}")


def manifest_properties(data):
    for tag, value in der_items(data):
        if tag == 0xff:  # Image4 private tag wraps a sequence of name and value.
            (name_tag, name), entry = der_items(der_child(value, 0x30))
            if name_tag != 0x16:
                raise ValueError("invalid Image4 property name")
            yield name, entry


def boot_objects_path():
    boot_path = output("sysctl", "-n", "kern.bootobjectspath")
    if not boot_path:
        chosen = output("ioreg", "-p", "IODeviceTree", "-n", "chosen", "-r", "-d", "1",
                        "-l", "-w0")
        boot_path = property_value(chosen, "boot-objects-path").removeprefix('<"').removesuffix('">')
    match = re.fullmatch(r"/([0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12})/boot/[0-9a-f]+/?",
                         boot_path, re.IGNORECASE)
    if not match:
        raise ValueError("could not read the live boot object path from kern.bootobjectspath")
    return Path(boot_path.lstrip("/"))


def local_policy():
    directory = Path("/System/Volumes/iSCPreboot") / boot_objects_path().parts[0] / "LocalPolicy"
    main_policies = (p for p in directory.glob("*.img4")
                     if not p.name.endswith((".recovery.img4", ".auxk.img4")) and p.is_file())
    path = max(main_policies, key=lambda p: (p.stat().st_mtime_ns, p.name), default=None)
    if path is None:
        raise ValueError(f"no main LocalPolicy IMG4 in {directory}")

    img4 = der_child(path.read_bytes(), 0x30)
    manifest = der_child(der_child(img4, 0xa0), 0x30)
    if der_child(img4, 0x16) != b"IMG4" or der_child(manifest, 0x16) != b"IM4M":
        raise ValueError(f"invalid LocalPolicy IMG4 in {path.name}")
    _, body = dict(manifest_properties(der_child(manifest, 0x31)))[b"MANB"]
    _, properties = dict(manifest_properties(body))[b"MANP"]
    return dict(manifest_properties(properties))


def check(run_bench):
    rows = []

    def record(passed, name, detail):
        rows.append((passed, name, detail))

    build = output("sw_vers", "-buildVersion")
    header_line = output("grep", "-E", r"^[[:space:]]*[^/]*kExpectedBuild[[:space:]]*=", str(HEADER))
    match = re.search(r'\bkExpectedBuild\s*=\s*"([0-9]+[A-Z][0-9]+[a-z]?)"', header_line)
    expected_build = match[1] if match else ""
    record(bool(build and build == expected_build), "macOS build",
           f"running {build or 'unknown'}, expected {expected_build or 'unknown'}")

    listing = probe("kmutil", "showloaded", "--list-only")
    registry = output("ioreg", "-r", "-c", "ClpcUnthrottle", "-l", "-w0")
    loaded = False
    if listing.returncode == 0:
        pattern = r"(^|[[:space:]])com[.]local[.]ClpcUnthrottle([[:space:]]|$)"
        loaded = probe("grep", "-Eq", pattern, input_text=listing.stdout).returncode == 0
        load_detail = f"{BUNDLE_ID} is " + ("loaded" if loaded else "absent from kmutil")
    else:
        # A registered instance identifies the kernel bundle even if kmutil is sandboxed.
        loaded = (bool(re.search(r"<class ClpcUnthrottle,", registry)) and
                  property_value(registry, "CFBundleIdentifierKernel") == f'"{BUNDLE_ID}"')
        load_detail = ("confirmed by IORegistry (kmutil unavailable)" if loaded else
                       "kmutil unavailable and IORegistry could not confirm the loaded kext")
    record(loaded, "Kext loaded", load_detail)

    state = property_value(registry, "ClpcUnthrottleState").strip('"')
    active = state == "Active"
    record(active, "Kext state", state or "unavailable")
    mask_value = property_value(registry, "ClpcUnthrottleReadbackMask")
    readback = int(mask_value, 16 if mask_value.lower().startswith("0x") else 10) if re.fullmatch(
        r"0[xX][0-9a-fA-F]+|[0-9]+", mask_value) else None
    record(readback is not None and readback & 0x7ff == 0x7ff, "Kext readback",
           f"{readback:#x} (required bits 0x7ff)" if readback is not None else "unavailable")

    policy_read = False
    smb2 = auxp = permissive = kext_signing = False
    try:
        policy = local_policy()
        smb0 = policy.get(b"smb0") == (0x01, b"\xff")
        smb1 = policy.get(b"smb1") == (0x01, b"\xff")
        smb2 = policy.get(b"smb2") == (0x01, b"\xff")
        auxp = b"auxp" in policy
        permissive = smb0 and smb1
        sip0 = policy.get(b"sip0")
        sip_value = int.from_bytes(sip0[1], "big") if sip0 else 0
        kext_signing = bool(sip_value & 0x1)  # CSR_ALLOW_UNTRUSTED_KEXTS: ad-hoc kext accepted
        sip_flags = f"{sip_value:#x}" if sip0 else "absent"
        policy_read = True
        # smb2 = 3rd-party kexts allowed; sip0 bit 0 = kext-signing exception (csrutil --without kext).
        # auxp (user-authorized kext list) appears once the kext has been installed/approved.
        record(smb2 and kext_signing, "LocalPolicy",
               f"smb2={'TRUE' if smb2 else 'disabled or absent'}, "
               f"kext-signing-exception={'yes' if kext_signing else 'no'}, "
               f"auxp={'present' if auxp else 'absent'}, "
               f"smb0={str(smb0).upper()}, smb1={str(smb1).upper()} "
               f"({'Permissive' if permissive else 'Reduced'}), sip0={sip_flags}")
    except (OSError, ValueError, KeyError) as error:
        record(False, "LocalPolicy", str(error))

    job = output("launchctl", "print", "system/local.m4-unthrottle.battery-warnings")
    battery_daemon = bool(re.search(r"^\tstate = running\s*$", job, re.MULTILINE))
    power = output("ioreg", "-r", "-d1", "-n", "IOPMrootDomain")
    warnings_disabled = property_value(power, "BatteryWarningsDisabled") == "Yes"
    record(battery_daemon, "Battery daemon", "running" if battery_daemon else "not running")
    record(warnings_disabled, "Battery warnings", "disabled" if warnings_disabled else
           "BatteryWarningsDisabled is missing or not Yes")

    bench_mops = None
    if run_bench:
        try:
            bench_output = subprocess.check_output([REPO / "scripts/bench", "4", "5"],
                                                   text=True, stderr=subprocess.STDOUT, timeout=15)
            match = re.search(r"(\d+(?:\.\d+)?)\s+Mops/s\b", bench_output)
            if match:
                bench_mops = float(match[1]) if "." in match[1] else int(match[1])
            detail = (f"{bench_mops:,} Mops/s (minimum {MIN_THROUGHPUT:,})"
                      if bench_mops is not None else "no Mops/s value in benchmark output")
        except (OSError, subprocess.SubprocessError) as error:
            detail = str(error)
        record(bench_mops is not None and bench_mops >= MIN_THROUGHPUT, "Throughput", detail)
    else:
        record(None, "Throughput", "skipped")

    failed = [f"{name}: {detail}" for passed, name, detail in rows if passed is False]
    status = {
        "ok": not failed,
        "build": build,
        "expectedBuild": expected_build,
        "loaded": loaded,
        "active": active,
        "readbackMask": readback,
        "benchMops": bench_mops,
        "policySmb2": smb2,
        "policyAuxp": auxp,
        "policyPermissive": permissive,
        "policyKextSigning": kext_signing,
        "batteryDaemon": battery_daemon,
        "batteryWarningsDisabled": warnings_disabled,
        "needsRecovery": policy_read and not (smb2 and kext_signing),
        "message": "; ".join(failed) if failed else "ALL GOOD",
    }
    return status, rows, policy_read


def report(status, rows):
    print("ClpcUnthrottle post-update check")
    for passed, name, detail in rows:
        result = "SKIP" if passed is None else "PASS" if passed else "FAIL"
        print(f"  {result}  {name}: {detail}")
    print("ALL GOOD" if status["ok"] else "CHECK FAILED")


def stage_installer():
    # The repo lives under ~/Downloads, which TCC blocks for a root shell started by
    # osascript ("Operation not permitted"). Stage the files root needs in /private/tmp.
    stage = Path(tempfile.mkdtemp(prefix="m4-reinstall-", dir="/private/tmp"))
    scripts = stage / "scripts"
    scripts.mkdir(mode=0o755)
    for name in ("install-kext.sh", "battery-warnings-off.sh", "battery-warning-assertion.c",
                 "local.m4-unthrottle.battery-warnings.plist"):
        shutil.copy2(REPO / "scripts" / name, scripts / name)
    shutil.copytree(REPO / "build/ClpcUnthrottle.kext", stage / "build/ClpcUnthrottle.kext",
                    symlinks=True)
    return stage


def run_admin(install_battery):
    # Return both statuses and output through the same administrator authorization.
    stage = stage_installer()
    try:
        command = f"cd {shlex.quote(str(stage))} || exit 1\n"
        command += "/bin/bash scripts/install-kext.sh --install 2>&1\nkext_status=$?\n"
        command += "battery_status=0\n"
        if install_battery:
            command += "/bin/bash scripts/battery-warnings-off.sh --system 2>&1\nbattery_status=$?\n"
        command += """printf '\npost-update installer result: %d %d\n' "$kext_status" "$battery_status" """
        if os.geteuid() == 0:
            args = ["/bin/bash", "-c", command]
        else:
            applescript = """on run argv
    do shell script (item 1 of argv) with administrator privileges without altering line endings
end run"""
            args = ["/usr/bin/osascript", "-e", applescript, command]
        result = subprocess.run(args, text=True, capture_output=True)
    finally:
        shutil.rmtree(stage, ignore_errors=True)
    if result.returncode:
        print(result.stderr.strip() or "Administrator authorization or install failed.", file=sys.stderr)
        return 1, 1
    log, _, trailer = result.stdout.rstrip().rpartition("\n")
    print(log.rstrip())
    match = re.fullmatch(r"post-update installer result: (\d+) (\d+)", trailer)
    if match is None:
        print("Could not read the installer results.", file=sys.stderr)
        return 1, 1
    return int(match[1]), int(match[2])


def reinstall(run_bench):
    status, rows, policy_read = check(False)
    if status["needsRecovery"]:
        report(status, rows)
        print("""Boot to recoveryOS, open Terminal, and run:
  bash "/Volumes/Macintosh HD - Data/Users/bob/Downloads/m4-unthrottle/scripts/recovery-setup.sh"
Then reboot, then re-run this script.""")
        return 4
    if not policy_read or not status["build"]:
        report(status, rows)
        return 1

    rederive = status["build"] != status["expectedBuild"] or not (status["loaded"] and status["active"])
    if rederive:
        print(f"Deriving CLPC constants for macOS build {status['build']}.", flush=True)
        try:
            boot_dir = Path("/System/Volumes/Preboot") / boot_objects_path()
            kernelcache = boot_dir / "System/Library/Caches/com.apple.kernelcaches/kernelcache"
            rederive_rc = subprocess.call(
                [sys.executable, REPO / "scripts/rederive-kext-constants.py", kernelcache,
                 "--build", status["build"]], cwd=REPO)
        except (OSError, ValueError) as error:
            print(error, file=sys.stderr)
            rederive_rc = 3
        if rederive_rc:
            print("See docs/RUNBOOK-kext.md for the recovery and manual rebuild instructions.",
                  file=sys.stderr)
            return 3

    plist = REPO / "build/ClpcUnthrottle.kext/Contents/Info.plist"
    bundle_build = output("plutil", "-extract", "ClpcUnthrottleExpectedBuild", "raw", "-o", "-", str(plist))
    if rederive or bundle_build != status["build"]:
        if subprocess.call(["/bin/bash", REPO / "scripts/build-kext.sh"], cwd=REPO):
            return 1
        if output("plutil", "-extract", "ClpcUnthrottleExpectedBuild", "raw", "-o", "-", str(plist)) != status["build"]:
            print("The rebuilt bundle still targets a different macOS build.", file=sys.stderr)
            return 1

    repair_battery = not (status["batteryDaemon"] and status["batteryWarningsDisabled"])
    kext_rc, battery_rc = run_admin(repair_battery)
    if repair_battery and battery_rc == 0:
        # Launchd can return from bootstrap before the helper publishes its assertion.
        for _ in range(10):
            power = output("ioreg", "-r", "-d1", "-n", "IOPMrootDomain")
            if property_value(power, "BatteryWarningsDisabled") == "Yes":
                break
            time.sleep(0.2)

    status, rows, _ = check(run_bench)
    report(status, rows)
    if status["loaded"] and status["active"]:
        print("ClpcUnthrottle is loaded and Active.")
    if kext_rc == 5 or (kext_rc == 0 and not (status["loaded"] and status["active"])):
        print("AuxKC install requested. Please restart to finish, then re-run this script.")
        return 5 if battery_rc == 0 else 1
    return 0 if status["ok"] and kext_rc == 0 and battery_rc == 0 else 1


parser = argparse.ArgumentParser(prog="post-update-check.sh")
modes = parser.add_mutually_exclusive_group()
modes.add_argument("--reinstall", action="store_true", help="repair the kext and battery daemon")
modes.add_argument("--status-json", action="store_true", help="print status JSON without benchmarking")
parser.add_argument("--check-only", action="store_true",
                    help="check and report, but do not repair when the check fails")
parser.add_argument("--no-bench", action="store_true", help="skip the five-second benchmark")
args = parser.parse_args(sys.argv[2:])
if args.reinstall:
    sys.exit(reinstall(not args.no_bench))
status, rows, _ = check(not (args.no_bench or args.status_json))
if args.status_json:
    print(json.dumps(status))
else:
    report(status, rows)
    if status["ok"]:
        sys.exit(0)
    if args.check_only:
        sys.exit(1)
    # Default mode is the single after-update script: check, and repair if the check failed.
    print()
    print("Check failed — repairing automatically.")
    print()
    sys.exit(reinstall(not args.no_bench))
PY
