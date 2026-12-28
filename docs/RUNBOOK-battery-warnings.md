# Suppress battery warnings on the battery-less MacBook Air M4

Target machine is Mac16,12 on macOS 27.3.1 (26C91). The desktop battery item, the low-charge banner, and battery health messages have separate sources.

## What was observed

| Source | Finding on 2026-12-27 |
| --- | --- |
| `pmset -g batt` and AppleSmartBattery | **Measured.** AC is the active source. macOS reports a present internal battery at 1%, AC attached, and charging off. The registry reports `BatteryInstalled=Yes`, `CurrentCapacity=1`, `MaxCapacity=100`, `CycleCount=0`, and `ExternalConnected=Yes`. The user reports that the machine has no battery. |
| `powerd` | **Measured.** Running. The IOKit warning level was `1` (none) on AC and the suppression property was absent. The `pmset -g log` entries around the 10:48, 12:16 and 13:29 reboots repeatedly show `Using AC(Charge: 1)`. The inspected output had no matching low-battery, critical-battery, or service message. |
| Control Center and the menu bar | **Measured.** Control Center was running. The current-host `com.apple.controlcenter` domain had integer `Battery=2` and `BatteryShowPercentage=1` (true). The ordinary domain had no battery keys. The installed binary contains the internal low-battery banner implementation, reads IOKit power-source state, and references `BatteryWarningsDisabled` on IOPMrootDomain. It also contains the menu health label `Service Recommended`, which the user reports seeing. **Inferred.** The current settings indicate a configured battery status item with percentage. Direct inspection of the menu was blocked by the desktop tool. |
| PowerUIAgent | **Measured.** Running as `system/com.apple.PowerUIAgent`. Its Apple plist subscribes to `com.apple.powerlog.batteryServiceNotification` and declares smart-charging and Low Power Mode services. The user's `com.apple.PowerUI` preference domain was absent. **Inferred.** The agent is a candidate for a separate battery-service alert. The launch trigger alone cannot establish that it posted one. |
| Notification Center, SystemUIServer, and legacy battery helper | **Measured.** Notification Center and SystemUIServer were running. The user's `com.apple.systemuiserver` had no battery keys and `com.apple.ncprefs` was absent. The legacy `com.apple.menuextra.battery.helper` job was registered with zero runs, and its executable path in the plist was absent. Both desktop inspection and the notification database read were blocked. No live or retained “Battery is low”, “Service Recommended”, or “Replace battery” alert could be confirmed from Notification Center. |
| Unified log | **Blocked.** `log show --last 6h` returned `Cannot run while sandboxed`. The command below can collect the missing timeline from a regular Terminal. |

Apple's public IOKit header and power management source describe a warning level of none while on external power. The 1% reading and the low-battery warning level can therefore coexist. Snapshot data cannot rule out a warning during a source transition or before the snapshot. [IOKit warning levels](https://developer.apple.com/documentation/iokit/iopslowbatterywarninglevel) · [Apple's battery warning calculation](https://github.com/apple-oss-distributions/PowerManagement/blob/main/pmconfigd/BatteryTimeRemaining.m#L1189-L1227)

## Install from Terminal

Start from the repo. Save the baseline and check Notification Center via the date and time in the menu bar. Record the title and sender of any battery alert, and whether it appears as a Control Center banner or remains in Notification Center.

```sh
cd <repo>
./scripts/battery-warnings-off.sh --check
./scripts/battery-warnings-off.sh --logs
```

Hide the menu item for your account. The script saves the original integer or the fact that the key was absent, then writes `defaults -currentHost write com.apple.controlcenter Battery -int 8`. Log out and back in to reload Control Center. The preference persists across reboots. The equivalent GUI route is **System Settings → Menu Bar → Battery**. If the private integer mapping differs on this build, use that toggle and verify directly after login. [Apple Menu Bar settings for macOS 27](https://support.apple.com/en-euro/guide/mac-help/mchlad96d366/27/mac/27) · [Published observation of the hidden value](https://community.folivora.ai/t/apple-script-to-change-system-preferences/28927)

```sh
./scripts/battery-warnings-off.sh --menu
```

Install the boot-time low-charge warning suppression. This step requires administrator privileges and the Command Line Tools for `clang`.

```sh
sudo ./scripts/battery-warnings-off.sh --system
```

The root-owned helper runs at system startup and holds powerd's `DisableLowPowerBatteryWarnings` assertion. Apple publishes the assertion handler that sets `BatteryWarningsDisabled=true` on IOPMrootDomain. Control Center references this same property. The helper checks whether the property is published and exits for launchd to retry if it is missing or later cleared. Diagnostics go to `/var/log/m4-unthrottle-battery-warnings.log`. This compiles and uses the installed IOKit API with a private assertion type. Assertion acceptance and banner behavior on 26C91 require live verification after installation. [Apple's assertion handler](https://github.com/apple-oss-distributions/PowerManagement/blob/main/pmconfigd/PMAssertions.c#L4928-L4974) · [XNU property handling](https://github.com/apple-oss-distributions/xnu/blob/main/iokit/Kernel/IOPMrootDomain.cpp#L1875-L1883)

If the log or notification sender ties a recurring **battery service alert** to PowerUIAgent, use the additional option below. This writes the persistent system launchd disable override and attempts to unload the running job. Disabling this job also removes its smart-charging and Low Power Mode UI integration. If macOS refuses to unload the live job after confirming the override, reboot and check its actual state. If macOS refuses the override itself, leave PowerUIAgent running and use the sender's notification setting in **System Settings → Notifications** if macOS exposes one. A `Service Recommended` label still shown inside Battery settings or another battery widget is driven by battery health data.

```sh
sudo ./scripts/battery-warnings-off.sh --system --service-alerts
```

## Verify after a normal reboot

```sh
./scripts/battery-warnings-off.sh --check
```

- The menu item should be gone after signing into the account where `--menu` ran. The saved host-specific `Battery` preference should read `8` if installed through the script.
- The system LaunchDaemon should be running. `pmset -g assertions` should show `DisableLowPowerBatteryWarnings` with the helper's assertion, and `BatteryWarningsDisabled` should read `true`. A running job alone is insufficient. If either check fails, read `/var/log/m4-unthrottle-battery-warnings.log`. An IOKit rejection means the targeted assertion has not taken effect.
- If the service override was installed, `launchctl print-disabled system` should list `com.apple.PowerUIAgent` as disabled and `launchctl print system/com.apple.PowerUIAgent` should find no loaded job. Previously delivered notifications can remain visible until dismissed.
- Check Notification Center and any banners after normal boots and logins. Use `--logs` to investigate new occurrences. `pmset -g batt` will still report the placeholder at 1%. Warning suppression and the battery health or power-management decisions driven by that placeholder are independent. There is no verified override here for firmware power limits, emergency sleep, or another OS decision based on charge telemetry.

## Undo

```sh
./scripts/battery-warnings-off.sh --undo
sudo ./scripts/battery-warnings-off.sh --system --undo
```

Log out and back in to restore the saved menu setting. Reboot after the system undo. Apple's published assertion handler sets `BatteryWarningsDisabled=true` on both assertion transitions, so the property can remain set for the rest of the boot even after the helper stops. The system undo removes the launchd job and helper. If this installer disabled PowerUIAgent, undo re-enables it for the next boot. It leaves a pre-existing disabled override alone. [Apple's assertion handler](https://github.com/apple-oss-distributions/PowerManagement/blob/main/pmconfigd/PMAssertions.c#L4928-L4974)

## ClpcUnthrottle handoff

The warning-specific data path to test is `IOPMrootDomain.BatteryWarningsDisabled` (Boolean true), set by the userspace assertion above. Keep battery-state changes out of the CLPC kext for this pass. The measured warning level is already none on AC, and a registry-only edit of `AppleSmartBattery.CurrentCapacity` would leave the underlying zero-capacity payload and SMC state intact. Proving an OS policy problem would first require an observed low-battery action with its emitting process and input. This investigation established no coherent, verified SPTM-safe battery-state override.

## Verification performed in the workspace

Read-only checks confirmed the model, OS build, preferences, launchd jobs, IOKit warning level, and the absence of the suppression property. The LaunchDaemon plist passed `plutil -lint`. The native helper built and ran in read-only `--status` mode. With the menu commands redirected to a temporary defaults domain, install and undo worked for both an integer preference and an absent preference, including repeated install and rejection of an unexpected type. The live Battery preference was still `2` after testing. No live preferences, jobs, or kernel properties were changed. The service override and reboot behavior are pending the user-run installation.
