# Evidence — ClpcUnthrottle kext lifts the no-battery throttle (2026-12-27, measured)

Machine: MacBook Air 13" M4, Mac16,12 (J713, T8132), macOS 27.3.1 (26C91), no battery.
Boot: 17:20:05 (after recoveryOS `bputil -k` + `csrutil enable --without kext` and `install-kext.sh --install`).
Kext loaded automatically from the AuxKC at this boot (no manual load).

## Throughput (scripts/bench, Mops/s)

| Run | Before kext (`results/baseline-before-kext.txt`) | After kext | Ratio |
|---|---|---|---|
| 4 threads, 15 s | 8,542,009 | 15,718,637 | 1.84x |
| 4 threads, 15 s (repeat) | — | 15,720,689 | — |
| 4 threads, 60 s (sustained) | — | 15,735,021 | — |
| 1 thread, 5 s | 2,416,680 | 4,268,324 | 1.77x |

The sustained 4-thread number (15.72–15.74M) is at the previously measured burst level
(~15700 Mops/s) and stays flat for 60 s.

## Kext state (read-only, `scripts/kext-status.sh`)

- `kmutil showloaded`: `com.local.ClpcUnthrottle (1.0.0)` loaded (index 259); listed in the AuxKC.
- `ClpcUnthrottleState = Active`, `ClpcUnthrottleReadbackMask = 2047 (0x7ff)` — all 11 forced inputs read back 128.0 W (`0x43000000`).
- Reasons at every sample (30 samples logged 17:20–17:23, idle and under load): `pkg 1s = 0x3000001d`,
  `pkg 100ms = 0x3000001d`, `cpu = 0x3000001d` — "no eligible external budget wins" (per docs/kext-spec.md).
- `ClpcUnthrottleSustainableMode = 0` (sustainable mode disabled).
- Original values saved at first tick (little-endian floats, W):
  1s SlowThermal **2.0**, 1s HotInPocket 65536, 1s UPO 129, 1s Sustainable 128, 1s DRAMTemp 65,
  100ms LPM 65535, 100ms UPO 1000, 100ms HeatPipe 200, 100ms VoltageRegulator 65536,
  100ms DRAMTemp 65536, 100ms Contextual 65536.
  The 2 W 1s SlowThermal budget was the binding input before the override.
- `ClpcUnthrottleWrites` grows ~30/s: peakpowermanagerd keeps re-pushing 65535 into +0x1c
  (100ms LPM); the kext replaces it with 128 within one 20 ms tick.

## Thermal

`pmset -g therm` after the 60 s run: no thermal warning level, no performance warning level recorded.

## Battery warnings

- `launchctl print system/local.m4-unthrottle.battery-warnings`: running (pid 333, runs 1).
- `ioreg IOPMrootDomain`: `BatteryWarningsDisabled = Yes`.
- `pmset -g assertions`: `DisableLowPowerBatteryWarnings 1` held by `battery-warning-assertion`.
- Control Center battery menu item preference = 8 (hidden) for user bob.

## Security policy (after recovery-setup.sh)

- `bputil -k` → Reduced Security + 3rd Party Kexts enabled (smb2); `csrutil enable --without kext`
  → `csrutil status: unknown (Custom Configuration)` (SIP on, kext signing exception).
- No custom boot object (`coih` absent); policy persisted across the reboot.
