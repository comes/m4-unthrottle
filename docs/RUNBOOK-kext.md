# CLPC data-only kext

Target is MacBook Air Mac16,12 (J713, T8132). The build comes from
`kext/ClpcUnthrottle/ClpcConstants.h` and was first verified on macOS 27.3.1 build 26C91.
ClpcUnthrottle schedules a 20 ms timer and sets eleven external budget fields,
including the thermal and voltage-regulator inputs listed below, to the CLPC
128 W unconstrained sentinel. Camera floor and instantaneous DRAM temperature
remain read-only. A load spike can cut power on a Mac with no battery.

## After a macOS update

Run `scripts/post-update-check.sh` from the repository root — it is the single
after-update script. It checks the macOS build, loaded kext, readback mask,
LocalPolicy, battery daemon, and five-second throughput. If everything passes it
prints `ALL GOOD` and exits 0; you do nothing else. If the check fails it
automatically repairs: it re-derives the CLPC constants from the new boot
kernelcache (`scripts/rederive-kext-constants.py`), rebuilds the kext against the
KDK for the running build, and installs it with one administrator prompt (or, if
the boot policy was reset by the update, prints the exact recoveryOS command).
If it prints `restart to finish`, restart and run the script again.

Options: `--check-only` reports without repairing; `--no-bench` skips the
five-second throughput check; `--status-json` prints one JSON object for the menu
bar app (`<APP_DIR>/ClpcStatus.app`, installed by
`scripts/install-statusapp.sh`); `--reinstall` forces the repair path.

The rebuild needs the KDK matching the new macOS build under
`<KDK_DIR>` (Apple Developer downloads, "Kernel Debug Kit"). If it
is missing the script stops with that message; install the KDK and re-run.

If the script asks for recoveryOS, open its Terminal and run
`bash "<DATA_VOLUME>/<repo>/scripts/recovery-setup.sh"` (the repo on the mounted Data volume).
Reboot and re-run the script. If `auxp` is still missing, follow the manual
installation and approval steps in [Install](#2-install) to create the approved
AuxKC, then restart and run the check.

If derivation fails, review the reported error. For a manual rebuild, run
`scripts/rederive-kext-constants.py /path/to/stock/kernelcache --build "$(sw_vers -buildVersion)"`
against the stock kernelcache for the new build, then run `scripts/build-kext.sh`.
The import check requires the matching KDK and Command Line Tools.

## 1. Build and capture a baseline

From the repository root, with the 26C91 KDK and matching Command Line Tools installed:

```sh
scripts/build-kext.sh
scripts/bench 4 15
```

The build produces `build/ClpcUnthrottle.kext` and prints its arm64e symbols. Save the
sustained benchmark result. Use the same adapter and workload for the after measurement.

## 2. Install

1. Shut down. Hold the power button until startup options appear. Select **Options**,
   authenticate, and open **Utilities → Terminal**. Run the following for the target macOS
   volume, then restart.

   ```sh
   bputil -k
   csrutil enable --without kext
   ```

   `bputil -k` enables third-party AuxKC support and moves Full Security to Reduced Security.
   The ad-hoc signature requires the kext-signing exception, which can move the startup
   policy to Permissive Security. [Apple Platform Security](https://support.apple.com/guide/security/sec8e454101b/web)

2. Back in macOS, run this from the repository root as the local administrator.

   ```sh
   sudo scripts/install-kext.sh --install
   ```

   This installs the bundle under the system Extensions folder and runs
   `kmutil load -p <EXT_DIR>/ClpcUnthrottle.kext`. Approve the kext in
   **System Settings → Privacy & Security** and restart from the approval prompt.
   The restart installs the approved AuxKC. At each subsequent boot, including after
   a power loss, the AuxKC supplies the kext and IOKit matches it against AppleCLPC.
   [Apple kext installation guide](https://developer.apple.com/documentation/apple-silicon/installing-a-custom-kernel-extension)

   For an offline link check against a stock decompressed 26C91 BootKC, run the
   following. It uses `kmutil create -n aux` to produce a local developer collection.
   The approval and restart in step 2 install the bootable AuxKC.

   ```sh
   scripts/install-kext.sh --create-aux /path/to/stock-26C91.kc "$PWD/build/Clpc-test.aux"
   ```

## 3. Verify and measure

```sh
kmutil showloaded --list-only | grep -F com.local.ClpcUnthrottle
ioreg -r -c ClpcUnthrottle -l -w0
log show --last 10m --style compact --predicate 'process == "kernel" AND eventMessage CONTAINS "ClpcUnthrottle"'
scripts/bench 4 15
```

Look for state `Active` and readback mask `2047` (`0x7ff`). The original and
current properties contain the eleven override words in table order from
`00` through `30`. Current words are read back immediately after each override
attempt. Each unconstrained word is `0x43000000`, printed as `00000043` in the
IORegistry byte string.
`ClpcUnthrottleWrites` counts replacements of values that differed from 128 W.

`ClpcUnthrottleExternalBudgetBits` contains 13 little-endian 32-bit float words
sampled before the kext's writes for that tick. The `ext` list in the kernel log
uses the same order, in hex.

| Offset | CLPC input |
|---|---|
| `00` | 1s Slow Thermal |
| `04` | 1s Hot in Pocket |
| `08` | 1s UPO Avoidance |
| `0c` | 1s Sustainable Mode |
| `10` | 1s DRAM Temperature |
| `1c` | 100ms Low Power Mode |
| `20` | 100ms UPO Avoidance |
| `24` | 100ms Heat Pipe |
| `28` | 100ms Voltage Regulator |
| `2c` | 100ms DRAM Temperature |
| `30` | 100ms Contextual Power Mode |
| `38` | 1s Camera Floor |
| `3c` | Instantaneous DRAM Temperature |

`pkg` reports the winning reasons for the 1s and 100ms package targets,
`cpu` reports the downstream CPU limiter's selected reason, and `mode` reports
the 64-bit Sustainable Mode word. They also appear in
IORegistry as `ClpcUnthrottleReason1s`, `ClpcUnthrottleReason100ms`,
`ClpcUnthrottleCpuReason`, and `ClpcUnthrottleSustainableMode`. The inputs are
sampled about every 40 ms. The kext publishes the first sample, observed changes,
and a heartbeat about every five seconds. The `race` mask
(`ClpcUnthrottleTelemetryRaceMask`) flags inputs that changed between the two
reads in that sample. Its bits follow the table order.

Compare sustained throughput against the baseline. Use the recorded package and
CPU reasons to identify the limits CLPC selected during the run. A full mask
confirms the individual readbacks. Stock
`update1s` can recompute and consume Sustainable Mode within one call, and the
sampler can restage Low Power Mode before the comparison. The Contextual slot is
traced by stock CLPC and has no verified role in either minimum.

## 4. Uninstall

```sh
sudo scripts/uninstall-kext.sh --uninstall
```

This requests unload, removes the installed bundle, and requests an AuxKC rebuild.
Restart, then confirm the bundle ID is absent from `kmutil showloaded --list-only`.
When IOKit calls `stop()`, the driver attempts to restore each saved word it
previously replaced, provided the limiter still validates and the field reads
128 W. Reboot also clears the in-memory override.

To delete the entire third-party AuxKC or recover from a boot failure, enter
1TR, mount the startup volume, and run the first command below. It affects
every third-party kext on that volume. Adjust the volume name as needed.
If macOS could not run the uninstall script, run it after booting again to
remove the installed bundle. To finish the full security rollback, run the
last two commands in 1TR and restart.

```sh
kmutil trigger-panic-medic --volume-root "<SYSTEM_VOLUME>"
csrutil enable
bputil -f
```
