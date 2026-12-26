# M4 MacBook Air: remove the no-battery CPU throttle

## Goal
Get sustained P-core performance back on this Mac in macOS. Throttling is proven: do not re-prove it, work on the fix.

## Hard constraints (from the user)
- There is no battery and there will not be one. Never suggest fitting or buying one.
- No speculation presented as fact. Label each claim: measured, sourced, or inferred.
- Aurora/Asahi-type Linux as a desktop is rejected: GPU memory pinning on M4 gets apps killed. Headless Linux is only a last resort.
- Prefer automated solutions. Give both CLI and GUI routes where both exist.

## Machine
- MacBook Air 13" M4, Mac16,12, chip T8132, board J713. macOS build 26C91.
- 4 P-cores (max 4464 MHz) + 6 E-cores (max 2892 MHz).
- Apple 61 W USB-C adapter, detected as 60 W. Low Power Mode off.
- macOS shows a placeholder battery: 1 %, 0 cycles, blank serial, "Service Recommended".

Before anything else, confirm you are on this Mac: `sysctl -n hw.model` must print `Mac16,12`.

## Measured (evidence/)
Ten `yes` processes, 1 s samples, 2026-12-26. Load starts at sample 6 of pm-load-summary.txt.

| Time | P-cores | E-cores | CPU power |
|---|---|---|---|
| 11:20:21 | 100 % busy, 3273 MHz | 2865 MHz | 4899 mW |
| 11:20:22 | ~1500 MHz | 2232 MHz | 1747 mW |
| 11:20:23 | nearly off | 1132 MHz | 434 mW |
| 11:20:29 to 11:22:33 | 0 % | ~1907 MHz avg | ~951 mW avg (combined ~1214 mW) |

- Thermal pressure was "Nominal" in all 149 samples, so this is not heat.
- At near-idle, P-cores still reached 4464 MHz in short bursts, so there is no fixed clock cap.

## Sourced
**github.com/BilinSun02/MacBook-unthrottle-wo-battery** (read at bc02830, GPL-2.0). M2 Pro (T6020), faulty battery, macOS 26.6. The README is outdated; read `docs/research.md` and `cli/main.cpp`.
- The low state is visible in the cluster P-state command register, and macOS rewrites it within 100 ms.
- Re-writing it every 10 ms held E-cores at ~2424 MHz. Forcing one P cluster to 2208 MHz made the other fall to 1188 MHz, which suggests a package-level policy.
- `ApplePassthroughPPM` exposes override properties. Root could write them with `IORegistryEntrySetCFProperties`, with no kext.
- `OverrideSystemCapability` = 50000 mW: no improvement on that machine.
- No result is recorded for `UseBaselineSystemCapability`, `UseFreshCellParamsForPmax` or `UseOverrideClientPowerBudgets`.
- Privileged PPM user-client calls need Apple-private entitlements held by `/usr/libexec/peakpowermanagerd`.

**github.com/aurora-silicon/linux, PR 7132** (read at eb6f283, `drivers/soc/apple/clpc.c`)
- Its commit message says that once the battery is low, the SMC applies a harsh hardware brake (pstate=1), and describes load above the adapter rating as the cause of the drain.
- No battery-less test was found.

## Inferred (not proven)
- macOS is choosing to park the P-cores here, probably because of the missing or "1 %" battery. A lower-level SMC limit may sit behind it.
- The M2 Pro findings may not carry over to T8132.

## Status
Neither script has run on a real Mac yet. Both were tested only on Linux with stubs. `m4-unthrottle.sh` was checked against a mock of IOKit, including restoring values.
- `scripts/m4-unthrottle.sh`: tries 4 overrides under load, restores each. Needs Xcode command line tools. Writes `ppm-state.txt` to the current folder.
- `scripts/m4-sweep.sh`: finds the best load pattern if the cap stays. Fallback only.

## Next steps
1. Look first, no root needed: `ioreg -lw0 -r -d 1 -c ApplePassthroughPPM`. If it is empty, search `ioreg -lw0` for PPM, CPMS, CLPC, SystemCapab and Budget to find the M4's names, then adapt the script.
2. Ask the user to run this in their own Terminal, then read results/:
   `sudo bash scripts/m4-unthrottle.sh 2>&1 | tee results/run1.txt; mv ppm-state.txt results/`
3. If a row's CPU power is far above `none` (~950 mW):
   - Confirm with `sudo bash scripts/m4-unthrottle.sh hold NAME` plus a 10 minute load. Watch for shutdowns.
   - Then propose a LaunchDaemon with an uninstall command. Ask before installing.
4. If writes succeed but nothing changes: compare PPM and CLPC state at idle and under load, find which value drops when the P-cores park, and target that. Client power budgets are the next candidate; learn their array layout and units first.
5. If writes are refused or the service is missing: check whether the override moved, then consider a kext. That needs lowered startup security, so explain it and get a yes first.
6. If all fail: report that plainly. The remaining fallback is headless Linux.

## Safety rules
- With no battery, a power spike switches the Mac off instantly. Commit and save before every load test, and tell the user first.
- `sudo` needs the user's password. Never ask for it in chat or store it. Have the user run root commands themselves.
- Ask before: installing a daemon, loading a kext, changing SIP or startup security, writing to the SMC, setting any override above 30000 mW.
- Never reuse T6020 register addresses on T8132. On the M2 Pro, even reading a powered-down P cluster caused a kernel panic.
- Record each original value before changing it, and restore it afterwards. Log every run in results/.
