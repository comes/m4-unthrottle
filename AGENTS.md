# AGENTS.md — m4-unthrottle

Project handoff for any AI agent or harness. Read this first, then [`README.md`](README.md)
and [`docs/RUNBOOK-kext.md`](docs/RUNBOOK-kext.md). Do not re-derive what is already measured
here; verify only what you change.

## What this project is

Removes the no-battery CPU throttle on a **MacBook Air 13" M4 (Mac16,12 / board J713 / chip
T8132)** running **macOS 27.3.1 build 26C91**, and silences the low-battery warnings. There is
**no battery in this machine and there never will be** — never suggest fitting or buying one.

The fix is a data-only IOKit kernel extension, **`ClpcUnthrottle.kext`**, installed into the
AuxKC (loads at every boot, including after power loss) plus a menu bar app, **`ClpcStatus`**.
**Solved and measured** — see Results below.

## Hard constraints (from the user, still in force)

- **No battery means a power spike switches the Mac off instantly.** Commit and save before every
  load test, and tell the user first. Still ramp and watch for shutdown.
- `sudo` needs the user's password. **Never ask for it in chat or store it.** Have the user run
  root commands themselves (the scripts prompt via `osascript` for the one admin step).
- Ask before: installing a daemon, loading a kext, changing SIP or startup security, writing to
  the SMC. Power overrides up to the 60 W adapter envelope are pre-approved (user, 2026-12-27).
- **Never reuse T6020 (M2 Pro) register addresses on T8132.** On the M2 Pro, reading a powered-down
  P cluster caused a kernel panic.
- Record every original value before changing it and restore it afterwards. Log every run in
  `results/`.
- Label every claim **measured / sourced / inferred**. Never present speculation as fact.
- Prefer automated solutions; give CLI and GUI routes. Aurora/Asahi Linux desktop is rejected
  (headless Linux only as a last resort).
- Confirm the machine before acting: `sysctl -n hw.model` → `Mac16,12`.

## Machine

- MacBook Air 13" M4, Mac16,12, T8132, board J713, 16 GB, macOS 26C91 (Darwin 27.3.1).
- 4 P-cores (max 4464 MHz) + 6 E-cores (max 2892 MHz). Apple 61 W USB-C adapter, seen as 60 W.
- Low Power Mode off. macOS shows a placeholder battery: 1 %, 0 cycles, blank serial.

## The fix (measured)

`ClpcUnthrottle.kext` matches `AppleCLPC` (`com.apple.driver.AppleT8132CLPC`,
`IONameMatched = clpc,t8132`) and every 20 ms writes **128.0 W (`0x43000000`, the "unconstrained"
sentinel)** into the **11 external budget inputs** of `clpc::power::PackageLimiter<T8132Config>`,
then clears the matching recompute guard byte. `peakpowermanagerd` re-pushes limits; the 20 ms
timer wins the race, so the throttle never returns.

- Built against the matching KDK, ad-hoc signed, copied to the system Extensions folder, approved in
  System Settings → Privacy & Security, ships in the **AuxKC**.
- `kmutil unload` is temporary — a restart (or power loss) reloads it from the AuxKC. A kext
  unloaded that way cannot be `kmutil load`ed again without approval or reboot.
- Safety guards in `kext/ClpcUnthrottle/ClpcUnthrottle.cpp` (keep them): `isTarget()` checks
  provider/board/model; build check (`kExpectedBuild`) else `WaitingForBuild` with no writes;
  `locateClpc()` slide check (multiple of `0x4000`), vptr match, ready bit, back-refs;
  `readBudgets()` rejects non-finite/negative words; writes only via compare-exchange with
  readback; `stop()` restores the original words.
- Constants live in **generated** `kext/ClpcUnthrottle/ClpcConstants.h` (do not hand-edit; the
  generator is `scripts/rederive-kext-constants.py`). Full RE layout and derivation method:
  [`docs/kext-spec.md`](docs/kext-spec.md); review: [`docs/kext-review.md`](docs/kext-review.md).
- Telemetry (IORegistry on the `ClpcUnthrottle` service): `ClpcUnthrottleState`
  (`Active` / `Contended` / `Waiting` / `WaitingForBuild` / `Unavailable` / `Stopped` /
  `TimerError`), `ClpcUnthrottleReadbackMask` (expect `0x7ff`), `ClpcUnthrottleOriginalBits`,
  `ClpcUnthrottleCurrentBits`, `ClpcUnthrottleWrites`, `ClpcUnthrottleReason1s`,
  `ClpcUnthrottleReason100ms`, `ClpcUnthrottleCpuReason`, `ClpcUnthrottleSustainableMode`,
  `ClpcUnthrottleTelemetryRaceMask`, `ClpcUnthrottleExternalBudgetBits`, `ClpcUnthrottlePeriodMs`.

### What did not work (do not repeat)

| Approach | Why it failed |
|---|---|
| `ApplePassthroughPPM` override properties (root `IORegistryEntrySetCFProperties`) | Writes accepted/refused but no effect: the clamp is downstream in CLPC, not PPM. |
| Privileged PPM user-client calls | Need Apple-private entitlements held by `peakpowermanagerd`. |
| SMC / Pmax direct writes | Limiter is enforced below; no T8132-safe register lever. |
| Kernelcache / boot-object patches (`kmutil configure-boot`, LocalPolicy `coih`) | Reverted by firmware at the next boot (observed repeatedly). Dead end. |
| Platform identity spoof (Mac mini / VirtualMac2,1) | Research only; the kext made it unnecessary. |

## Results (measured)

**Sustained throughput (`scripts/bench 4 15`, 4 threads, Mops/s):**

| State | 15 s | 60 s |
|---|---|---|
| Throttled (no kext) | 8,542,009 | — |
| Kext Active | 15,718,637 (1.84×) | 15,735,021 (flat) |

1 thread 5 s: 2,416,680 → 4,268,324. Files: `results/baseline-before-kext.txt`,
`results/bench-after-kext-1.txt`, `results/bench-after-kext-60s.txt`.

**powermetrics under 4-thread load:** P-cluster **3936 MHz, 100 % residency, CPU 13.6 W** with the
kext vs ~951 mW throttled (P-cores idle). File: `results/powermetrics-load-2026-12-27.txt`.
Thermal pressure was "Nominal" in all 149 throttled samples, so this is not heat; at near-idle
P-cores still burst to 4464 MHz, so there is no fixed clock cap. Throttled evidence:
`evidence/pm-load-summary.txt`, `evidence/power.txt`.

**Cinebench 2026.1.6 (CLI autorun, 10-minute tests, this Mac, 16 GB):**

| Test | Throttled (no kext) | Kext Active | Stock 13" M4 Air references |
|---|---|---|---|
| CPU Multi-Core | **856.3** (23.4 min render) | 3208.6 (pass 1) / 3030.4 (pass 2), avg **3119.5** (3.64×) | ~3106–3420 stock; 3685 pad-modded; ~3908 best-case M4 |
| CPU Single-Core | not run | **630.5** | ~640–653 M4 laptops |

Details and sources: `results/cinebench2026-kext-on.md`. Headless command:
`<CINEBENCH_APP>/Contents/MacOS/benchmark g_acceptDisclaimer=true g_cinebenchCpuXTest=true g_hideGpuWarningDialog=true`
(`<CINEBENCH_APP>` = the installed Cinebench app, e.g. via `brew install --cask cinebench`; `<APP_DIR>` = the system Applications folder by default, override with `M4_APP_DIR`; `<KDK_DIR>` = the system KDK folder; `g_cinebenchCpu1Test=true` for single-core; each test renders ~10 min, CPUX loops 2 passes,
scores print as `Values: {...}`).

**Bench gotcha:** `clang -O2` eliminated the original FP loop; `scripts/bench` is a clock probe
(Mops/s ÷ 1000 ≈ GHz per thread). Don't "fix" it without re-recording baseline and after numbers.

**Battery warnings:** LaunchDaemon `local.m4-unthrottle.battery-warnings` holds IOPMAssertion
`DisableLowPowerBatteryWarnings`; `IOPMrootDomain BatteryWarningsDisabled = Yes`; Control Center
battery item hidden (`com.apple.controlcenter Battery -int 8`). See
[`docs/RUNBOOK-battery-warnings.md`](docs/RUNBOOK-battery-warnings.md).

**Boot policy** after `recovery-setup.sh`: `bputil -k` (Reduced Security, `smb2` true) +
`csrutil enable --without kext` (SIP on with kext-signing exception; LocalPolicy Permissive).

## Commands

```sh
# kext
scripts/rederive-kext-constants.py          # regenerate ClpcConstants.h from live boot kernelcache
scripts/build-kext.sh                       # or --rederive ; output build/ClpcUnthrottle.kext
sudo scripts/install-kext.sh --install      # user runs this; approve in System Settings; restart
scripts/post-update-check.sh                # ALL GOOD = exit 0 (checks, auto-repairs, 5 s bench)
scripts/kext-status.sh                      # decoded telemetry, read-only
scripts/bench 4 15                          # expect ≥ 15M Mops/s (throttled ~8.54M)
sudo scripts/uninstall-kext.sh --uninstall  # remove; restart

# menu bar app
scripts/build-statusapp.sh                  # build/ClpcStatus.app
scripts/install-statusapp.sh                # <APP_DIR>/ClpcStatus.app + LaunchAgent
scripts/install-statusapp.sh --uninstall
```

- `post-update-check.sh` (bash → `python3 -I` heredoc) checks build, `kmutil showloaded`,
  IORegistry state/readback, LocalPolicy, battery daemon, bench ≥ 12,000,000 Mops/s. Auto-repairs:
  rederive → build → `osascript` admin prompt → `install-kext.sh --install` (+ battery daemon).
  Exit codes: **0** all good, **3** re-derivation failed, **4** recoveryOS needed, **5** restart to
  finish. Modes: `--check-only`, `--no-bench`, `--status-json`, `--reinstall`.
- The admin step stages scripts + kext in the system temp folder (outside TCC-protected folders) because TCC blocks a root shell from
  reading `~/Downloads`.
- `recovery-setup.sh` runs in recoveryOS Terminal as root: `bputil -k -v <VGID>`, `csrutil enable
  --without kext`, stages battery daemon on the Data volume, logs to `~/m4-unthrottle-build/`,
  never reboots. Default VGID `64CF3C19-5892-4020-8143-21237B017037`.
- `rederive-kext-constants.py` decompresses the live Preboot kernelcache, disassembles
  `AppleT8132CLPC`, derives every constant with shape assertions, writes the header atomically,
  and fails loudly without writing on any mismatch. It reproduces the 26C91 header byte-identically
  (sha256 `9fdad885aae139a765f1a504cb669a46c2e307fa23132752990b0ca2699c94dc`).

## Menu bar app

`app/ClpcStatus.swift` — AppKit `NSStatusItem`, `LSUIElement`, no Xcode project. Shows `⚡︎`
(active) or `⚠︎` (inactive); menu header says `active` / `inactive`, tooltip has the detail.
Runs `post-update-check.sh --status-json` every 30 s and on menu open. Menu: Check now · Full
check (5 s bench) · Reinstall fix… · Open log folder · Quit. Repo path comes from `M4_REPO`
(LaunchAgent), default: the repo's own path; the recovery command string in the
Swift file is hard-coded to that path. Installed at `<APP_DIR>/ClpcStatus.app`.

## Tools required

- macOS 27.3.1 build 26C91 on Mac16,12.
- Xcode Command Line Tools (`xcode-select --install`): `clang++`, `swiftc`, `llvm-nm`,
  `llvm-objdump`, SDK with `Kernel.framework` headers and `libkmod`.
- KDK **27.3.1_26C91** at `<KDK_DIR>/KDK_27.3.1_26C91.kdk` (Apple Developer →
  Downloads → Kernel Debug Kit). `build-kext.sh` refuses to build without it.
- `python3` (stdlib only), `ioreg`, `kmutil`, `codesign`, `plutil`, `osascript`, `launchctl`,
  `sysctl`. Cinebench 2026 via `brew install --cask cinebench`.

## Repo map

`kext/ClpcUnthrottle/` · `app/ClpcStatus.swift` · `scripts/` (see README table) ·
`docs/` (`RUNBOOK-kext.md`, `kext-spec.md`, `kext-review.md`, `RUNBOOK-battery-warnings.md`) ·
`results/` (measured runs) · `evidence/` (original throttle measurements).

## Pitfalls

- `ClpcConstants.h` is generated; edit the generator, not the header.
- Never run load tests without committing/saving and telling the user.
- Do not run `sudo` by asking for a password; let the user authenticate.
- `build/ClpcUnthrottle.kext` and `build/ClpcStatus.app` are gitignored build outputs; the prebuilt
  `build/battery-warning-assertion` helper is committed.
- Check `sysctl -n hw.model` and `sw_vers -buildVersion` before trusting any address.
- If `rederive-kext-constants.py` fails after a macOS update, redo the RE in `docs/kext-spec.md`;
  never guess offsets.
- `git` has no configured identity on this machine; commit with
  `git -c user.name=... -c user.email=... commit`.
