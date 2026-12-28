#!/usr/bin/env python3
"""Regenerate ClpcConstants.h from a stock T8132 IMG4. Never modifies the cache."""

import argparse
import ctypes
import hashlib
import os
from pathlib import Path
import plistlib
import re
import struct
import subprocess
import sys
import tempfile
import uuid

HEADER = Path(__file__).resolve().parents[1] / "kext/ClpcUnthrottle/ClpcConstants.h"
OBJDUMP = "/Library/Developer/CommandLineTools/usr/bin/llvm-objdump"
DRIVER = "com.apple.driver.AppleT8132CLPC"
PACKAGE = "__ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE"
CPU = "__ZN4clpc5power10CPULimiter"
CLPC = "__ZN4clpc4CLPC"
TEXT = ("__TEXT_EXEC", "__text")
GROUPS = {
    "1s": ("SlowThermal", "HotInPocket", "UPOAvoidance", "SustainableMode", "DRAMTemp"),
    "100ms": ("LowPowerMode", "UPOAvoidance", "HeatPipe", "VoltageRegulator",
              "DRAMTemp", "ContextualPowerMode"),
}


def check(condition, message):
    if not condition:
        raise ValueError(message)


def one(items, label):
    values = list(items)
    check(len(values) == 1, f"{label}: expected exactly one match, found {len(values)}")
    return values[0]


def live_path():
    chosen = subprocess.check_output(
        ["/usr/sbin/ioreg", "-p", "IODeviceTree", "-n", "chosen", "-r", "-d", "1", "-w", "0"],
        text=True)
    vgid = one(re.findall(r'"apfs-preboot-uuid" = <"([0-9A-Fa-f-]+)">', chosen),
               "chosen/apfs-preboot-uuid (or pass a kernelcache path)")
    boot = Path("/System/Volumes/Preboot") / str(uuid.UUID(vgid)).upper() / "boot"
    active = (boot / "active").read_text().strip()
    check(re.fullmatch("[0-9A-Fa-f]+", active), f"{boot}/active: invalid boot object")
    return boot / active / "System/Library/Caches/com.apple.kernelcaches/kernelcache"


def decompress(src):
    start = src.find(b"bvx2")
    check(start >= 0, "IMG4: missing LZFSE bvx2 payload")
    decode = ctypes.CDLL("/usr/lib/libcompression.dylib").compression_decode_buffer
    decode.argtypes = [ctypes.c_void_p, ctypes.c_size_t, ctypes.c_char_p,
                       ctypes.c_size_t, ctypes.c_void_p, ctypes.c_int]
    decode.restype = ctypes.c_size_t
    out = ctypes.create_string_buffer(256 << 20)
    n = decode(out, len(out), src[start:], len(src) - start, None, 0x801)  # COMPRESSION_LZFSE
    check(n and n < len(out), "LZFSE: corrupt payload or decoded size >= 256 MiB")
    return out[:n]


def commands(data, base, label, filetype):
    check(0 <= base <= len(data) - 32, f"{label}: truncated Mach-O header")
    magic, cpu, _, kind, count, size = struct.unpack_from("<6I", data, base)
    check((magic, cpu, kind) == (0xfeedfacf, 0x100000c, filetype),
          f"{label}: expected arm64 Mach-O file type {filetype}")
    pos = base + 32
    end = pos + size
    check(end <= len(data), f"{label}: truncated load commands")
    for _ in range(count):
        check(pos + 8 <= end, f"{label}: missing load command")
        cmd, length = struct.unpack_from("<II", data, pos)
        check(8 <= length <= end - pos, f"{label}: invalid LC {cmd:#x} size")
        yield cmd, data[pos:pos + length]
        pos += length
    check(pos == end, f"{label}: inconsistent sizeofcmds")


def cstring(data, start, end, label):
    stop = data.find(b"\0", start, end)
    check(stop >= start, f"{label}: invalid string at {start:#x}")
    return data[start:stop].decode("ascii")


def members(data):
    found = {}
    for cmd, raw in commands(data, 0, "kernelcache", 12):
        if cmd == 0x80000035:  # LC_FILESET_ENTRY
            offset, index = struct.unpack_from("<QI", raw, 16)
            name = cstring(raw, index, len(raw), "fileset entry")
            if name in (DRIVER, "com.apple.kernel"):
                check(name not in found, f"{name}: duplicate fileset entry")
                found[name] = offset
    for name in (DRIVER, "com.apple.kernel"):
        check(name in found, f"{name}: missing fileset entry")
    return found


class Member:
    """Fileset member file offsets are absolute, including LC_SYMTAB and sections."""

    def __init__(self, data, base, name):
        self.data = data
        self.name = name
        self.cmds = list(commands(data, base, name, 11 if name == DRIVER else 2))
        self.sections = [None]  # n_sect is one-based
        self.segments = {}
        for cmd, raw in self.cmds:
            if cmd != 0x19:  # LC_SEGMENT_64
                continue
            seg, va, size, offset, length, _, _, count = struct.unpack_from("<16s4Q3I", raw, 8)
            seg = seg.rstrip(b"\0").decode()
            check(offset + length <= len(data) and 72 + 80 * count == len(raw),
                  f"{name}: invalid segment {seg}")
            self.segments[seg] = (va, offset, length)
            for i in range(count):
                sec, _, addr, n = struct.unpack_from("<16s16sQQ", raw, 72 + i * 80)
                check(va <= addr <= addr + n <= va + size, f"{name}: invalid {seg},{sec!r}")
                self.sections.append(((seg, sec.rstrip(b"\0").decode()), addr, n))
        self.symbols = {}
        sym, count, strings, length = struct.unpack_from("<4I", self.command(2, "LC_SYMTAB"), 8)
        check(sym + count * 16 <= len(data) and strings + length <= len(data),
              f"{name}: truncated nlist/string table")
        for pos in range(sym, sym + count * 16, 16):
            idx, kind, section, _, va = struct.unpack_from("<IBBHQ", data, pos)
            if kind & 0xee == 0x0e:  # defined N_SECT, not a debug symbol
                key = cstring(data, strings + idx, strings + length, name)
                self.symbols.setdefault(key, []).append((va, section))
        if name == DRIVER:
            self.ends = self.function_ends()

    def command(self, tag, label):
        return one((r for c, r in self.cmds if c == tag), f"{self.name} {label}")

    def address(self, name, section=TEXT, width=4):
        va, index = one(self.symbols.get(name, []), f"{self.name} symbol {name}")
        check(0 < index < len(self.sections), f"{name}: invalid n_sect {index}")
        actual, start, size = self.sections[index]
        check(actual == section and start <= va <= start + size - width and va % min(width, 8) == 0,
              f"{name}: invalid VA {va:#x} for {section}")
        if section == TEXT:
            check(va in self.ends, f"{name}: {va:#x} is not a function start")
        return va

    def read(self, seg, va, size):
        check(seg in self.segments, f"{self.name}: missing {seg}")
        start, offset, length = self.segments[seg]
        delta = va - start
        check(0 <= delta <= length - size, f"{self.name}: {va:#x} outside file-backed {seg}")
        return self.data[offset + delta:offset + delta + size]

    def function_ends(self):
        # The next named symbol can be *past* a jump table. Bound each slice
        # using the ULEB128 deltas in LC_FUNCTION_STARTS instead.
        offset, size = struct.unpack_from("<II", self.command(0x26, "LC_FUNCTION_STARTS"), 8)
        check("__TEXT" in self.segments and offset + size <= len(self.data),
              f"{self.name}: invalid function table")
        address = self.segments["__TEXT"][0]
        starts = []
        delta = shift = 0
        for byte in self.data[offset:offset + size]:
            delta |= (byte & 127) << shift
            if byte & 128:
                shift += 7
                check(shift < 64, "LC_FUNCTION_STARTS: bad ULEB128")
            elif delta:
                address += delta
                starts.append(address)
                delta = shift = 0
            else:
                return dict(zip(starts, starts[1:]))
        raise ValueError("LC_FUNCTION_STARTS: missing terminator")


def expected_build(kernel, supplied, live):
    version_va = kernel.address("_version", ("__TEXT", "__const"), 1)
    version = kernel.read("__TEXT", version_va, 256).split(b"\0")[0].decode()
    check("Darwin Kernel Version" in version and "RELEASE_ARM64_T8132" in version,
          f"kExpectedBuild: unexpected _version {version!r}")
    builds = {}
    match = re.search(r"OS Build Version[ :=]+(\d+[A-Z]\d+[a-z]?)\b", version)
    if match:
        builds["kernel _version"] = match[1]
    # Darwin/XNU version numbers alone do not identify a macOS build.
    kernel_uuid = kernel.command(0x1b, "LC_UUID")[8:24]
    check(len(kernel_uuid) == 16, "com.apple.kernel: invalid LC_UUID")
    for kdk in Path("/Library/Developer/KDKs").glob("*.kdk/System/Library"):
        image = kdk / "Kernels/kernel.release.t8132"
        if not image.is_file():
            continue
        with image.open("rb") as stream:
            head = stream.read(65536)
        if any(c == 0x1b and r[8:24] == kernel_uuid for c, r in commands(head, 0, image, 2)):
            with (kdk / "CoreServices/SystemVersion.plist").open("rb") as stream:
                builds[f"UUID-matched {kdk.parents[1].name}"] = plistlib.load(stream)["ProductBuildVersion"]
    if live:
        check(version == os.uname().version, "kExpectedBuild: active _version differs from running kernel")
        builds["sw_vers"] = subprocess.check_output(["/usr/bin/sw_vers", "-buildVersion"], text=True).strip()
    if supplied is not None:
        builds["--build"] = supplied
    check(builds, "kExpectedBuild: no matching KDK or embedded build. Supply --build for this cache")
    check(len(set(builds.values())) == 1, f"kExpectedBuild: conflicting builds {builds}")
    build = next(iter(builds.values()))
    check(re.fullmatch(r"\d+[A-Z]\d+[a-z]?", build), f"kExpectedBuild: invalid build {build!r}")
    print(f"kExpectedBuild = {build} ({', '.join(builds)})", file=sys.stderr)
    return build


def macho_text(pc, code):
    """Expose just one function at its low VA so PC-relative calls remain valid."""
    n = len(code)
    header = struct.pack("<8I", 0xfeedfacf, 0x100000c, 0, 1, 1, 152, 0, 0)
    segment = struct.pack("<II16s4Q4I", 0x19, 152, b"__TEXT", pc, n, 184, n, 5, 5, 1, 0)
    section = struct.pack("<16s16sQQ8I", b"__text", b"__TEXT", pc, n, 184, 2,
                          0, 0, 0x80000400, 0, 0, 0)
    return header + segment + section + code


class Disassembler:
    def __init__(self, driver, folder):
        self.driver = driver
        self.path = Path(folder) / "function.o"

    def __call__(self, symbol):
        va = self.driver.address(symbol)
        size = self.driver.ends[va] - va
        pc = va & 0xffffffff
        code = self.driver.read("__TEXT_EXEC", va, size)
        self.path.write_bytes(macho_text(pc, code))
        result = subprocess.run([OBJDUMP, "--macho", "-d", "--no-show-raw-insn",
                                 "--mcpu=apple-m4", str(self.path)], capture_output=True, text=True)
        check(not result.returncode and not result.stderr,
              f"{symbol}: llvm-objdump: {result.stderr.strip() or result.returncode}")
        lines = []
        for line in result.stdout.splitlines():
            match = re.match(r"\s*([0-9a-f]+):\s+(.+)", line)
            if match:
                check(int(match[1], 16) == pc + 4 * len(lines), f"{symbol}: gap at {line}")
                insn = " ".join(match[2].split())
                # Normalize offsets, including the implicit zero in [x19].
                insn = re.sub(r"#0x[0-9a-f]+", lambda m: "#" + str(int(m[0][1:], 16)), insn)
                lines.append(re.sub(r"\[(x\d+)\]", r"[\1, #0]", insn))
        check(len(lines) * 4 == size, f"{symbol}: incomplete disassembly")
        return lines

    def call_index(self, lines, target):
        branch = f"bl {self.driver.address(target) & 0xffffffff:#x}"
        return one((i for i, line in enumerate(lines) if line == branch), f"{branch} to {target}")


def unique(lines, pattern, label):
    return one(((i, m) for i, line in enumerate(lines) if (m := re.fullmatch(pattern, line))),
               f"{label} /{pattern}/")


def saved_this(lines, label):
    _, mov = unique(lines, r"mov (x(?:19|2[0-8])), x0", f"{label} saved this")
    return mov[1]


def limiter_offset(lines, index, base, label):
    check(0 < index < len(lines), f"{label}: missing argument setup")
    add = lines[index - 1]
    direct = re.fullmatch(rf"add x0, {base}, #(\d+)(, lsl #12)?", add)
    if direct:
        return int(direct[1]) << (12 if direct[2] else 0)
    reg = re.fullmatch(rf"add x0, {base}, x(\d+)", add)
    if reg and index >= 2:
        mov = re.fullmatch(rf"mov [wx]{reg[1]}, #(\d+)", lines[index - 2])
        if mov:
            return int(mov[1])
    raise ValueError(f"{label}: expected add immediate or mov/add before call, got {lines[index-2:index]}")


def ready_offset(dis, init, base, singleton):
    lines = dis("__ZN9AppleCLPC20callPlatformFunctionEPK8OSSymbolbPvS3_S3_S3_")
    offsets = set()
    for i, line in enumerate(lines):
        load = re.fullmatch(r"ldapurb (w\d+), \[x0, #(\d+)\]", line)
        if not load:
            continue
        page = re.fullmatch(r"adrp x0, -?\d+ ; (0x[0-9a-f]+)", lines[i - 2])
        add = re.fullmatch(r"add x0, x0, #(\d+)", lines[i - 1])
        check(page and add and int(page[1], 16) + int(add[1]) == (singleton & 0xffffffff),
              "kClpcReady: acquire base is not _clpc")
        j = i + 1
        if j < len(lines) and re.fullmatch(r"add (w\d+), \1, #1", lines[j]):
            j += 1
        check(j < len(lines) and lines[j].startswith(f"tbz {load[1]}, #0, "),
              "kClpcReady: expected tbz bit 0 after ldapurb")
        offsets.add(int(load[2]))
    ready = one(offsets, "kClpcReady: callPlatformFunction acquire offsets")
    # Other byte releases publish unrelated flags. Require the acquired
    # displacement and check the value and base of the matching release.
    releases = []
    for i, line in enumerate(init):
        store = re.fullmatch(r"(stlu?rb) (w\d+), \[(x\d+), #(\d+)\]", line)
        if not store:
            continue
        op, value, dest, off = store.groups()
        if op == "stlurb":
            matches = int(off) == ready and (dest == base or f"mov {dest}, {base}" in init[:i])
        else:
            matches = f"add {dest}, {base}, #{ready}" in init[max(0, i-2):i]
        if matches and f"mov {value}, #1" in init[:i]:
            releases.append(line)
    one(releases, f"kClpcReady: CLPC::init publish of 1 at {ready:#x}")
    return ready


def sustainable_mode(dis):
    # The named getter converts a u64 enum to bool. Independently require the
    # setter's zero and nonzero stores to address exactly that same member.
    getter = dis(CLPC + "24handleGetSustainableModeERb")
    i, load = unique(getter, r"ldr x(\d+), \[x0, #(\d+)\]", "kSustainableMode getter")
    reg, offset = load.groups()
    check(getter[i+1:i+4] == [f"cmp x{reg}, #0", f"cset w{reg}, ne", f"strb w{reg}, [x1, #0]"],
          "kSustainableMode: expected cmp #0 / cset ne / strb to bool reference")
    symbol = CLPC + "24handleSetSustainableModeERby"
    setter = dis(symbol)
    j, store = unique(setter, r"str x(\d+), \[x19, #(\d+)\]", "kSustainableMode setter")
    pc = (dis.driver.address(symbol) & 0xffffffff) + j * 4
    k, _ = unique(setter, rf"mov w{store[1]}, #1", "kSustainableMode enabled value")
    check(store[2] == offset and "mov x19, x0" in setter[:j]
          and f"str xzr, [x19, #{offset}]" in setter[:j]
          and setter[j - 1] == f"mov w{store[1]}, #2"
          and k + 1 < j and setter[k + 1] == f"b {pc:#x}",
          f"kSustainableMode: expected stores of 0/1/2 at {int(offset):#x}, got {store[0]}")
    return int(offset)


def layout(dis, singleton):
    init = dis(CLPC + "4initER12ApplePMGRNubR9AppleCLPCP10IOWorkLoop")
    i, pair = unique(init, r"stp x1, x2, \[x0, #(\d+)\]", "kPmgrBackReference/kAppleClpcBackReference")
    check(i < 32, "CLPC::init: expected early back-pointer store")
    base = saved_this(init[:i], "CLPC::init")
    pmgr = int(pair[1])
    package = limiter_offset(init, dis.call_index(init, PACKAGE + "4initEv"), base, "kPackageLimiter")
    cpu = limiter_offset(init, dis.call_index(init, CPU + "4initEv"), base, "kCpuLimiter")

    run = CPU + "3runEyRKNS_19SystemThermalSampleE"
    lines = dis(run)
    i, store = unique(lines, r"str w(\d+), \[x19, #(\d+)\]", "kCpuReason")
    reg = store[1]
    check("mov x19, x0" in lines[:i] and lines[i-1] == f"ldr w{reg}, [x{reg}, #0]"
          and re.fullmatch(rf"csel x{reg}, x\d+, x\d+, mi", lines[i-2]),
          "kCpuReason: expected csel mi / ldr / str of selected reason")
    relative = int(store[2])

    sample = dis(CLPC + "22samplePowerAndThermalsEyyRNS_12SamplerFlagsE")
    sample_base = saved_this(sample[:32], "samplePowerAndThermals")
    for label, target, expected in (
        ("kPackageLimiter", PACKAGE + "3runEyRNS_19SystemThermalSampleE", package),
        ("kCpuLimiter", run, cpu),
    ):
        call = dis.call_index(sample, target)
        # Skip only setup of other arguments and spills, never a write to x0.
        arg = call
        while arg and re.fullmatch(r"add x2, sp, #\d+|mov x1, x\d+|str x\d+, \[sp, #\d+\]", sample[arg-1]):
            arg -= 1
        check(limiter_offset(sample, arg, sample_base, label) == expected,
              f"{label}: sampler run argument disagrees with init ({expected:#x})")
    call = dis.call_index(sample, "__ZN4clpc3cpu10DVFManager13setPowerLimitEfNS_6shared6report8LostPerf10ReasonCodeE")
    check(call >= 4 and sample[call-4] == f"ldr w1, [{sample_base}, #{cpu + relative}]",
          f"kCpuReason: sampler did not pass {cpu + relative:#x} to setPowerLimit")
    return {
        "kPmgrBackReference": pmgr, "kAppleClpcBackReference": pmgr + 8,
        "kClpcReady": ready_offset(dis, init, base, singleton), "kPackageLimiter": package,
        "kCpuLimiter": cpu, "kCpuReason": relative, "kSustainableMode": sustainable_mode(dis),
    }


def setter(dis, name):
    suffix = "Ef"
    if name.endswith(("SlowThermalBudget", "DRAMTempBudget")) and name.startswith("setExternal"):
        suffix += "NS_6shared6report8LostPerf10ReasonCodeE"
    lines = dis(f"{PACKAGE}{len(name)}{name}{suffix}")
    i, store = unique(lines, r"str s(\d+), \[(x\d+), #(\d+)\]", name)
    reg, base, offset = store.groups()
    if name == "setInstantaneousDRAMTempBudget":
        check((reg, base) == ("0", "x0") and lines[i+1:] == ["ret"], f"{name}: expected str s0 / ret")
        return int(offset), None
    # Setters taking a ReasonCode save this in x20, the others in x19.
    camera = name == "setExternal1sCameraFloor"
    load = r"ldr w\d+" if camera else "ldr s0"
    check(base in ("x19", "x20") and f"mov {base}, x0" in lines[:i]
          and f"mov.16b v{reg}, v0" in lines[:i]
          and any(re.fullmatch(rf"{load}, \[x0, #{offset}\]", x) for x in lines[:i]),
          f"{name}: {store[0]} does not match this, input float or old value load")
    j, guard = unique(lines, r"(stlu?rb) wzr, \[(x\d+), #(\d+)\]", f"{name} recompute guard")
    if guard[1] == "stlrb":
        # STLRB has no immediate. Require its address to be formed explicitly.
        add = re.fullmatch(rf"add {guard[2]}, {base}, #(\d+)", lines[j-1])
        check(add and j > i + 1 and (camera or j == i + 2), f"{name}: expected str / add / stlrb")
        return int(offset), int(add[1])
    check(guard[2] == base and j > i and (camera or j == i + 1),
          f"{name}: release clear must follow float store on same object")
    return int(offset), int(guard[3])


def budgets(dis, offsets):
    fields = []
    for period, stems in GROUPS.items():
        key = "kRecompute" + period
        for stem in stems:
            name = f"setExternal{period}{stem}Budget"
            offset, guard = setter(dis, name)
            check(offsets.setdefault(key, guard) == guard,
                  f"{name}: {key} {guard:#x} disagrees with {offsets[key]:#x}")
            fields.append((offset, key, name))
    for period in GROUPS:
        name = f"getPackage{period}PowerTargetReason"
        lines = dis(PACKAGE.replace("__ZN", "__ZNK") + f"{len(name)}{name}Ev")
        i, load = unique(lines, r"ldr w0, \[x0, #(\d+)\]", name)
        check(lines[i+1:] == ["ret"], f"{name}: expected ret immediately after reason load")
        offsets["kReason" + period] = int(load[1])
    camera, guard = setter(dis, "setExternal1sCameraFloor")
    check(guard == offsets["kRecompute100ms"], "setExternal1sCameraFloor: unexpected guard")
    dram, _ = setter(dis, "setInstantaneousDRAMTempBudget")
    external = sorted([off for off, _, _ in fields] + [camera, dram])
    return fields, external


def validate_layout(driver, singleton, offsets, fields, external):
    check(len(fields) == 11 and len(set(external)) == 13, "kFields/kExternalOffsets: wrong count or alias")
    # Use the next symbol in __common as an upper bound on the singleton.
    section = driver.symbols["__ZN4clpc5_clpcE"][0][1]
    _, base, length = driver.sections[section]
    limit = min((va for entries in driver.symbols.values() for va, sec in entries
                 if sec == section and va > singleton), default=base + length) - singleton
    occupied = {}

    def member(name, offset, width):
        check(offset >= 8 and offset % width == 0 and offset + width <= limit,
              f"{name}: misaligned or outside singleton at {offset:#x}")
        for byte in range(offset, offset + width):
            other = occupied.setdefault(byte, name)
            check(other == name, f"{name}: overlaps {other} at {byte:#x}")

    for key in ("kPmgrBackReference", "kAppleClpcBackReference", "kSustainableMode"):
        member(key, offsets[key], 8)
    member("kClpcReady", offsets["kClpcReady"], 1)
    cpu = offsets["kCpuLimiter"]
    package = offsets["kPackageLimiter"]
    check(8 <= cpu < limit and cpu % 8 == 0, f"kCpuLimiter: invalid offset {cpu:#x}")
    check(8 <= package < limit and package % 8 == 0, f"kPackageLimiter: invalid offset {package:#x}")
    member("kCpuReason", cpu + offsets["kCpuReason"], 4)
    for period in GROUPS:
        for stem, width in (("kReason", 4), ("kRecompute", 1)):
            key = stem + period
            member(key, package + offsets[key], width)
    for i, offset in enumerate(external):
        member(f"kExternalOffsets[{i}]", package + offset, 4)


def render(path, digest, build, addresses, offsets, fields, external, bits):
    lines = [
        "// Generated by scripts/rederive-kext-constants.py. Do not edit.",
        f"// Kernelcache {path}", f"// SHA-256 {digest}", f"// Build {build}",
        "#pragma once", "", "#include <stdint.h>", "",
        f'constexpr const char *kExpectedBuild = "{build}";', "",
        "// Unslid addresses from AppleT8132CLPC.",
    ]
    lines.extend(f"constexpr uintptr_t {key} = {value:#x};" for key, value in addresses.items())
    lines.extend(["", "// Byte offsets. kCpuReason is relative to the CLPC singleton."])
    for key, value in offsets.items():
        prefix = "kCpuLimiter + " if key == "kCpuReason" else ""
        lines.append(f"constexpr uint32_t {key} = {prefix}{value:#x};")
    lines.extend([
        "", "struct BudgetField {", "    uint32_t offset;", "    uint32_t recompute;", "};",
        "", "constexpr BudgetField kFields[] = {",
    ])
    for offset, key, setter_name in fields:
        lines.append(f"    {{0x{offset:02x}, {key}}}, // {setter_name}")
    lines.extend([
        "};", "", "// Includes camera floor and instantaneous DRAM for readback only.",
        "constexpr uint32_t kExternalOffsets[] = {",
        "    " + ", ".join(f"0x{n:02x}" for n in external) + ",", "};", "",
        "// The consumer also defines local constants with these names.",
        "namespace ClpcConstants {",
        f"constexpr uint32_t kFieldCount = {len(fields)};",
        f"constexpr uint32_t kUnconstrained = {bits:#x}; // 128.0f",
        "} // namespace ClpcConstants", "",
    ])
    return "\n".join(lines)


def derive(path, supplied, live):
    src = path.read_bytes()
    digest = hashlib.sha256(src).hexdigest()
    data = decompress(src)
    entries = members(data)
    kernel = Member(data, entries["com.apple.kernel"], "com.apple.kernel")
    build = expected_build(kernel, supplied, live)
    driver = Member(data, entries[DRIVER], DRIVER)
    common = ("__DATA", "__common")
    singleton = driver.address("__ZN4clpc5_clpcE", common, 8)
    meta = driver.address("__ZN9AppleCLPC10gMetaClassE", common, 8)
    vtable = driver.address("__ZTV9AppleCLPC", ("__DATA_CONST", "__const"), 24)
    prefix, rtti, first = struct.unpack("<3Q", driver.read("__DATA_CONST", vtable, 24))
    check(prefix == rtti == 0 and first, "kAppleClpcVtableAddressPoint: unexpected vtable prefix")
    addresses = {"kAppleClpcMetaClass": meta, "kAppleClpcVtableAddressPoint": vtable + 16,
                 "kClpcSingleton": singleton}
    va = driver.address(PACKAGE + "14kUnconstrainedE", ("__TEXT", "__const"))
    bits, = struct.unpack("<I", driver.read("__TEXT", va, 4))
    check(bits == 0x43000000, f"kUnconstrained: expected 128.0f (0x43000000), got {bits:#x}")
    with tempfile.TemporaryDirectory() as folder:
        dis = Disassembler(driver, folder)
        offsets = layout(dis, singleton)
        fields, external = budgets(dis, offsets)
    validate_layout(driver, singleton, offsets, fields, external)
    return render(path, digest, build, addresses, offsets, fields, external, bits)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernelcache", nargs="?", type=Path, help="stock IMG4 (default: active Preboot cache)")
    parser.add_argument("--build", help="OS build for this cache, e.g. from sw_vers -buildVersion")
    parser.add_argument("--dry-run", action="store_true", help="print validated header without writing it")
    args = parser.parse_args()
    path = (args.kernelcache or live_path()).resolve(strict=True)
    check(not re.search(r"[\r\n]", str(path)) and not str(path).endswith("\\"),
          "kernelcache: path cannot be safely represented in a header comment")
    header = derive(path, args.build, args.kernelcache is None)
    if args.dry_run:
        sys.stdout.write(header)
        return
    # Stage on the destination filesystem. A failed check or write leaves the
    # previous header intact, even if a build reads it concurrently.
    with tempfile.TemporaryDirectory(dir=HEADER.parent) as folder:
        staged = Path(folder) / HEADER.name
        staged.write_text(header, encoding="utf-8")
        staged.replace(HEADER)
    print(f"Wrote {HEADER}")


if __name__ == "__main__":
    try:
        main()
    except (ValueError, OSError, struct.error, subprocess.CalledProcessError,
            plistlib.InvalidFileException, KeyError) as error:
        sys.exit(f"rederive-kext-constants: {error}")
