# m4-unthrottle

Removes the no-battery CPU throttle on a **MacBook Air 13" M4 (Mac16,12 / J713 / T8132)** running
**macOS 27.3.1 build 26C91**, and silences the low-battery warnings. There is no battery in this
machine and none will be fitted.

The fix is a small data-only IOKit kernel extension, **`ClpcUnthrottle.kext`**, that loads from the
AuxKC at every boot (including after a power loss) and forces Apple's CLPC power-budget inputs to
the 128 W "unconstrained" sentinel every 20 ms. A menu bar app shows whether the fix is active and
can rebuild/reinstall it after a macOS update.

## Measured results (this machine, 2026-12-27/28)

**Sustained CPU throughput** — `scripts/bench 4 15`, 4 threads:

| State | 15 s | 60 s |
|---|---|---|
| Throttled (no kext) | 8,542,009 Mops/s | — |
| Kext Active | **15,718,637 Mops/s** (1.84×) | 15,735,021 Mops/s (flat) |

`powermetrics` under 4-thread load: P-cores **3936 MHz, 100 % residency, 13.6 W CPU** with the
kext vs ~951 mW throttled (P-cores idle). Thermal pressure was "Nominal" in all 149 throttled
samples. Files: [`results/kext-evidence-2026-12-27.md`](results/kext-evidence-2026-12-27.md),
[`results/powermetrics-load-2026-12-27.txt`](results/powermetrics-load-2026-12-27.txt).

**Cinebench 2026.1.6** — CLI autorun, 10-minute tests, 16 GB, AC only:

| Test | Throttled (no kext) | Kext Active | Stock 13" M4 Air (sourced) |
|---|---|---|---|
| CPU Multi-Core | **856.3** (23.4 min render) | **3119.5** avg (3208.6 pass 1, 3030.4 pass 2) — **3.64×** | ~3106–3420 stock · 3685 pad-modded · ~3908 best-case M4 |
| CPU Single-Core | not run | **630.5** | ~640–653 M4 laptops |

Throttled multi-core ran with P-cores and E-cores logged at 2.172 GHz; with the kext they ran at
~3.93 GHz (P) / ~2.82 GHz (E).

Logs: [`results/cinebench2026-throttled-multicore.log`](results/cinebench2026-throttled-multicore.log),
[`results/cinebench2026-kexton-multicore.log`](results/cinebench2026-kexton-multicore.log),
[`results/cinebench2026-kexton-singlecore.log`](results/cinebench2026-kexton-singlecore.log),
sources and caveats in [`results/cinebench2026-kext-on.md`](results/cinebench2026-kext-on.md).

Headless command (`<CINEBENCH_APP>` = the installed Cinebench app, e.g. via `brew install --cask cinebench`; `<DATA_VOLUME>` = the mounted Data volume in recoveryOS):
`<CINEBENCH_APP>/Contents/MacOS/benchmark g_acceptDisclaimer=true g_cinebenchCpuXTest=true g_hideGpuWarningDialog=true`
(use `g_cinebenchCpu1Test=true` for single-core; each test renders ~10 min, CPUX loops 2 passes).

## ⚠️ Safety

With no battery, a power spike switches the Mac off instantly. Read [`AGENTS.md`](AGENTS.md) for
the hard rules. `sudo` needs your password — run root commands yourself; never paste a password
to an agent. The kext only writes CLPC budget fields, after checking the OS build, object identity
and back-references; on any build it was not compiled for it stays inert.

## Requirements

| Tool | Why | How |
|---|---|---|
| macOS 27.3.1 (26C91) | matches the derived constants | — |
| Xcode Command Line Tools | `clang++`, `llvm-nm`, `llvm-objdump`, `swiftc`, SDK, `libkmod` | `xcode-select --install` |
| Kernel Debug Kit **27.3.1_26C91** | kernel headers / KPI to link the kext | Apple Developer → Downloads → Kernel Debug Kit → install to `<KDK_DIR>/KDK_27.3.1_26C91.kdk` |
| python3 | constant re-derivation and the check script | system Python 3 |
| `kmutil`, `codesign`, `ioreg`, `osascript` | install / sign / inspect | built in |

Building for a different macOS build needs the KDK for *that* build and a re-derived
`ClpcConstants.h` (see [After a macOS update](#after-a-macos-update)).

## Quick start (fresh machine)

### 1. recoveryOS: boot policy + battery warnings (once)

Shut down, hold power until **Options → Terminal**, then run the one-shot script:

```sh
bash "<DATA_VOLUME>/<repo>/scripts/recovery-setup.sh"
```

It runs `bputil -k` (Reduced Security, third-party kexts allowed), `csrutil enable --without kext`
(falls back to `csrutil disable`), stages the battery-warning LaunchDaemon on the Data volume, logs
to `~/m4-unthrottle-build/recovery-setup-*.txt`, and never reboots. Reboot back into macOS.

### 2. Build and install the kext (once)

```sh
scripts/build-kext.sh                       # → build/ClpcUnthrottle.kext
sudo scripts/install-kext.sh --install      # copies to the system Extensions folder, kmutil load -p
```

Approve the kext in **System Settings → Privacy & Security** and restart when prompted. The restart
builds the approved AuxKC that supplies the kext at every boot. (Or `scripts/install-kext.sh --create-aux`
for an offline link check.)

### 3. Verify

```sh
scripts/post-update-check.sh    # ALL GOOD → exit 0
scripts/kext-status.sh          # decoded telemetry: state, readback mask 0x7ff, reason codes
scripts/bench 4 15              # expect ≥ 15,000,000 Mops/s (throttled baseline ~8,540,000)
```

## Status bar app

A small AppKit menu bar app (`⚡︎` = active, `⚠︎` = inactive) built from
[`app/ClpcStatus.swift`](app/ClpcStatus.swift).

```sh
scripts/build-statusapp.sh       # → build/ClpcStatus.app (swiftc -O, ad-hoc signed)
scripts/install-statusapp.sh     # → <APP_DIR>/ClpcStatus.app + LaunchAgent, starts it now
```

- Install location: **`<APP_DIR>/ClpcStatus.app`** (default: the system Applications folder; override with `M4_APP_DIR`), started at
  login by `~/Library/LaunchAgents/com.local.ClpcStatus.plist`.
- The app runs `scripts/post-update-check.sh` from the repo it was installed from
  (`M4_REPO`, default: the repo's own path, passed in the LaunchAgent's environment).
  Run `M4_REPO=<repo> scripts/install-statusapp.sh` if the repo lives elsewhere.
- Menu: status header (`active` / `inactive`) · **Check now** (fast JSON check, refreshed every
  30 s and on open) · **Full check (5 s bench)** · **Reinstall fix…** (runs the repair path; if
  recoveryOS is needed it shows the exact command to paste; if a restart is needed it says so) ·
  **Open log folder** · **Quit**.
- Run manually without the agent: `open <APP_DIR>/ClpcStatus.app`.
- Uninstall: `scripts/install-statusapp.sh --uninstall`.

## After a macOS update

Run **one** command (or the app's **Reinstall fix…**):

```sh
scripts/post-update-check.sh
```

It checks the macOS build, loaded kext, readback mask, LocalPolicy (`smb2` + kext-signing
exception), battery daemon and a 5 s bench.

- **All good** → prints `ALL GOOD`, exit 0, do nothing.
- **Fix needed** → re-derives `kext/ClpcUnthrottle/ClpcConstants.h` from the new boot kernelcache
  (`scripts/rederive-kext-constants.py`), rebuilds against the KDK for the new build, installs with
  one admin prompt, and says `restart to finish` (exit 5) if a restart is needed.
- **Boot policy reset** → prints the recoveryOS command (`scripts/recovery-setup.sh`) and exits 4.
- **KDK missing** → stops with `Install one KDK matching macOS build <build> under <KDK_DIR>`.
- **CLPC layout changed** → re-derivation fails loudly without writing a header; manual RE needed
  (method in [`docs/kext-spec.md`](docs/kext-spec.md)).

Options: `--check-only`, `--no-bench`, `--status-json`, `--reinstall`.

## Battery warnings

- `scripts/battery-warnings-off.sh --system` installs a root LaunchDaemon that holds the
  `DisableLowPowerBatteryWarnings` IOPMAssertion (`IOPMrootDomain BatteryWarningsDisabled = Yes`).
  `recovery-setup.sh` stages the same files.
- `scripts/battery-warnings-off.sh --menu` hides the Control Center battery item.
- `--check`, `--logs`, `--undo` inspect/undo. See [`docs/RUNBOOK-battery-warnings.md`](docs/RUNBOOK-battery-warnings.md).

## Uninstall

```sh
sudo scripts/uninstall-kext.sh --uninstall      # unload + remove + AuxKC rebuild; restart
scripts/install-statusapp.sh --uninstall
scripts/battery-warnings-off.sh --undo
```

Full security rollback (`csrutil enable`, `bputil -f`) is in [`docs/RUNBOOK-kext.md`](docs/RUNBOOK-kext.md).

## Repository layout

| Path | What |
|---|---|
| `kext/ClpcUnthrottle/` | kext source (`ClpcUnthrottle.cpp`), generated `ClpcConstants.h`, `Info.plist` |
| `scripts/rederive-kext-constants.py` | decompresses the live boot kernelcache, derives all CLPC constants, writes the header |
| `scripts/build-kext.sh` | builds + signs `build/ClpcUnthrottle.kext` against the matching KDK (`--rederive` first) |
| `scripts/install-kext.sh`, `uninstall-kext.sh` | install / uninstall the kext |
| `scripts/recovery-setup.sh` | one-shot recoveryOS script (policy + battery daemon staging) |
| `scripts/post-update-check.sh` | check + auto-repair after macOS updates (`--status-json` for the app) |
| `scripts/kext-status.sh` | read-only kext/telemetry inspector |
| `scripts/battery-warnings-off.sh` + `battery-warning-assertion.c` | battery warning suppression |
| `scripts/bench` (`bench.c`) | sustained throughput probe |
| `app/ClpcStatus.swift`, `scripts/build-statusapp.sh`, `scripts/install-statusapp.sh` | menu bar app |
| `docs/` | `RUNBOOK-kext.md` (build/install/update), `kext-spec.md` (RE spec), `kext-review.md`, `RUNBOOK-battery-warnings.md` |
| `results/`, `evidence/` | measured runs and evidence |

## Documentation

- [`AGENTS.md`](AGENTS.md) — project overview, hard rules, results, build commands and pitfalls for any agent.
- [`docs/RUNBOOK-kext.md`](docs/RUNBOOK-kext.md) — operational runbook.
- [`docs/kext-spec.md`](docs/kext-spec.md) — reverse-engineered CLPC layout and the derivation method.
- [`docs/kext-review.md`](docs/kext-review.md) — safety review of the kext.
- [`docs/RUNBOOK-battery-warnings.md`](docs/RUNBOOK-battery-warnings.md) — battery warning suppression.
