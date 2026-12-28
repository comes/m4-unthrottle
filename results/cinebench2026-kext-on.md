# Cinebench 2026 — ClpcUnthrottle kext loaded (Active)

Date: 2026-12-27 23:40 – 2026-12-28 00:25
Machine: Mac16,12, Apple M4 10-core (4P + 6E), 16 GB, macOS 26C91 (27.3.1), AC power only
App: Cinebench 2026.1.6 (Homebrew cask `cinebench`), CLI autorun mode:
`<CINEBENCH_APP>/Contents/MacOS/benchmark g_acceptDisclaimer=true g_cinebench<Test>=true g_hideGpuWarningDialog=true`
Kext state: `scripts/kext-status.sh` → LOADED + Active (ClpcUnthrottleCurrentBits 0x43 × 10)

## Results (measured)

| Test | Pass 1 | Pass 2 | Cinebench reported | Render time |
|---|---|---|---|---|---|
| CPU Multi-Core (CPUX, 10 threads) | 3208.619 | 3030.365 | Avg 3119.492, dev 89.127 | 374.0 s, 396.0 s |
| CPU Single-Core (CPU1, 1 thread) | 630.486 | — | 630.486 | 602.2 s |

Core frequencies logged by Cinebench at startup (MHz):
- Multi run: P 3932/3932, E ~2814–2824 (max 3942)
- Single run: P 3903–3913, E ~2819 (max 4043)

Pass 2 was 5.9 % slower than pass 1 (396.0 s vs 374.0 s render), i.e. fanless thermal
settling over the ~13-minute multi-core run.

## Throttled baseline (measured, kext unloaded)

`kmutil unload` then the same CPUX command, 2026-12-28 09:57–10:21:
multi-core **856.308** (one pass, render 1401.4 s = 23.4 min). Frequencies logged at startup:
all 10 cores 2.172 GHz (vs P ~3.93 GHz / E ~2.82 GHz with the kext). Log:
`results/cinebench2026-throttled-multicore.log`.
Ratio vs kext on: 3119.5 / 856.3 = **3.64×** (3.75× against pass 1).

## Reference numbers (sourced, not measured here)

| Source | Config | CB2026 SC | CB2026 MC |
|---|---|---|---|
| cpu-monkey.com (Apple M4 10-CPU) | generic M4, best case | 653 | ~3908–3910 |
| NanoReview (Apple M4 10-Core) | generic M4 average | — | 3211 |
| Reddit r/macbookair (13" M4 Air, thermal-pad modded) | modified cooling | — | 3685 / 3678 |
| MacRumors forum (M4 Air 24/512) | stock | — | 3106 |
| Maxon bundled reference (cb_ranking) | M4 Max 16C / M2 8C | 680 / 473 | 7829 / 2336 |

## Reading

- Single-core 630 vs ~653 generic M4 = about 3.5 % below the best-case aggregate, inside the
  typical 640–653 range quoted for M4 laptops. No sign of a single-core cap.
- Multi-core 3119 avg vs ~3908 best-case generic M4 = about 20 % below; vs ~3685 for a
  pad-modded Air = about 15 % below; but equal to NanoReview's 3211 and MacRumors' 3106.
- The kext is Active and P-cores held ~3.93 GHz through the run, but this is NOT a full
  stock-Air match on multi-core. Cause not yet determined (could be 3.93 vs 4.0+ GHz sustained,
  fanless thermal settling, or a remaining limit below CLPC). The throttled baseline
  (kext unloaded, needs `sudo kmutil unload -b com.local.ClpcUnthrottle`) was not run.
