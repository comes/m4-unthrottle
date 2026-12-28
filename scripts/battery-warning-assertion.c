#include <CoreFoundation/CoreFoundation.h>
#include <IOKit/IOKitLib.h>
#include <IOKit/pwr_mgt/IOPMLib.h>
#include <IOKit/ps/IOPowerSources.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static bool warnings_disabled(void)
{
    io_registry_entry_t root = IORegistryEntryFromPath(
        kIOMainPortDefault, "IOPower:/IOPowerConnection/IOPMrootDomain");
    if (root == IO_OBJECT_NULL)
        root = IOServiceGetMatchingService(kIOMainPortDefault, IOServiceMatching("IOPMrootDomain"));
    if (root == IO_OBJECT_NULL)
        return false;

    CFTypeRef value = IORegistryEntryCreateCFProperty(
        root, CFSTR("BatteryWarningsDisabled"), kCFAllocatorDefault, 0);
    IOObjectRelease(root);
    bool disabled = value && CFEqual(value, kCFBooleanTrue);
    if (value)
        CFRelease(value);
    return disabled;
}

int main(int argc, char **argv)
{
    if (argc == 2 && strcmp(argv[1], "--status") == 0) {
        printf("IOPS warning level: %u (1 none, 2 early, 3 final)\n",
               (unsigned)IOPSGetBatteryWarningLevel());
        printf("IOPMrootDomain BatteryWarningsDisabled: %s\n",
               warnings_disabled() ? "true" : "false or absent");
        return 0;
    }

    if (argc != 1 || geteuid() != 0) {
        fputs("Run the installed helper through its system LaunchDaemon.\n", stderr);
        return 2;
    }

    IOPMAssertionID assertion;
    IOReturn result = IOPMAssertionCreateWithName(
        CFSTR("DisableLowPowerBatteryWarnings"), kIOPMAssertionLevelOn,
        CFSTR("m4-unthrottle battery warning suppression"), &assertion);
    if (result != kIOReturnSuccess) {
        fprintf(stderr, "Battery warning assertion rejected: 0x%08x\n", (unsigned)result);
        return 1;
    }

    // Give powerd time to publish the property after accepting the assertion.
    for (unsigned attempt = 0; attempt < 5 && !warnings_disabled(); ++attempt)
        sleep(1);
    while (warnings_disabled())
        sleep(30);

    fputs("BatteryWarningsDisabled is missing or false. launchd will retry.\n", stderr);
    IOPMAssertionRelease(assertion);
    return 1;
}
