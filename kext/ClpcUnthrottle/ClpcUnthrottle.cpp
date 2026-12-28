#include <IOKit/IOPlatformExpert.h>
#include <IOKit/IOService.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>
#include <libkern/c++/OSData.h>
#include <libkern/c++/OSString.h>
#include <libkern/libkern.h>
#include <mach/kmod.h>
#include <os/log.h>
#include <ptrauth.h>

#include "ClpcConstants.h"

namespace {

constexpr uint32_t kPeriodMs = 20;
constexpr uint32_t kTelemetryTicks = 40 / kPeriodMs;
constexpr uint32_t kHeartbeatTicks = 5000 / kPeriodMs;
constexpr uint32_t kUnconstrained = 0x43000000; // IEEE-754 128.0f watts.

constexpr size_t kFieldCount = sizeof(kFields) / sizeof(kFields[0]);
constexpr uint32_t kAllFields = (1U << kFieldCount) - 1;
constexpr size_t kExternalCount = sizeof(kExternalOffsets) / sizeof(kExternalOffsets[0]);
static_assert(kFieldCount == 11 && kExternalCount == 13, "unexpected CLPC field count");

struct Telemetry {
    uint32_t external[kExternalCount];
    uint32_t readback[kFieldCount];
    uint32_t reason1s;
    uint32_t reason100ms;
    uint32_t cpuReason;
    uint64_t mode;
    uint32_t raceMask;
    uint32_t readbackMask;

    bool matches(const Telemetry &other) const
    {
        return reason1s == other.reason1s && reason100ms == other.reason100ms &&
            cpuReason == other.cpuReason && mode == other.mode && raceMask == other.raceMask &&
            readbackMask == other.readbackMask &&
            memcmp(external, other.external, sizeof(external)) == 0 &&
            memcmp(readback, other.readback, sizeof(readback)) == 0;
    }
};

template <typename T>
T *field(uintptr_t base, size_t offset)
{
    return reinterpret_cast<T *>(base + offset);
}

uintptr_t locateClpc(IOService *provider)
{
    if (!provider || provider->isInactive()) {
        return 0;
    }

    const uintptr_t meta = reinterpret_cast<uintptr_t>(provider->getMetaClass());
    if (meta < kAppleClpcMetaClass || ((meta - kAppleClpcMetaClass) & 0x3fff) != 0) {
        return 0;
    }

    const uintptr_t slide = meta - kAppleClpcMetaClass;
    const uintptr_t address = reinterpret_cast<uintptr_t>(provider);
    const auto rawVptr = __atomic_load_n(field<uintptr_t>(address, 0), __ATOMIC_RELAXED);
    // Compare the stripped address with the independently slid address point.
    const auto vptr = reinterpret_cast<uintptr_t>(
        ptrauth_strip(reinterpret_cast<void *>(rawVptr), ptrauth_key_process_independent_data));
    if (vptr != kAppleClpcVtableAddressPoint + slide) {
        return 0;
    }

    const uintptr_t clpc = kClpcSingleton + slide;
    const auto *parent = provider->getProvider();
    // Match the stock acquire test before reading the published back-pointers.
    if (!parent || !(__atomic_load_n(field<uint8_t>(clpc, kClpcReady), __ATOMIC_ACQUIRE) & 1U) ||
        __atomic_load_n(field<uintptr_t>(clpc, kPmgrBackReference), __ATOMIC_RELAXED) !=
            reinterpret_cast<uintptr_t>(parent) ||
        __atomic_load_n(field<uintptr_t>(clpc, kAppleClpcBackReference), __ATOMIC_RELAXED) !=
            address) {
        return 0;
    }

    return clpc;
}

void sampleInputs(uintptr_t clpc, Telemetry &sample)
{
    const uintptr_t limiter = clpc + kPackageLimiter;
    for (size_t i = 0; i < kExternalCount; ++i) {
        sample.external[i] =
            __atomic_load_n(field<uint32_t>(limiter, kExternalOffsets[i]), __ATOMIC_RELAXED);
    }

    sample.reason1s = __atomic_load_n(field<uint32_t>(limiter, kReason1s), __ATOMIC_RELAXED);
    sample.reason100ms = __atomic_load_n(field<uint32_t>(limiter, kReason100ms), __ATOMIC_RELAXED);
    sample.cpuReason = __atomic_load_n(field<uint32_t>(clpc, kCpuReason), __ATOMIC_RELAXED);
    sample.mode = __atomic_load_n(field<uint64_t>(clpc, kSustainableMode), __ATOMIC_RELAXED);

    // CLPC producers can run concurrently. Flag observed changes across the
    // read and keep the newer value for each input.
    for (size_t i = 0; i < kExternalCount; ++i) {
        const uint32_t latest =
            __atomic_load_n(field<uint32_t>(limiter, kExternalOffsets[i]), __ATOMIC_RELAXED);
        if (latest != sample.external[i]) {
            sample.raceMask |= 1U << i;
            sample.external[i] = latest;
        }
    }
}

bool readBudgets(uintptr_t limiter, uint32_t (&values)[kFieldCount])
{
    for (size_t i = 0; i < kFieldCount; ++i) {
        const uint32_t bits = __atomic_load_n(field<uint32_t>(limiter, kFields[i].offset),
                                              __ATOMIC_RELAXED);
        // The override accepts finite, non-negative budget words.
        if (bits > 0x7f7fffff) {
            return false;
        }
        values[i] = bits;
    }
    return true;
}

bool replaceBudget(uintptr_t limiter, const BudgetField &budget, uint32_t expected,
                   uint32_t replacement)
{
    if (expected == replacement ||
        !__atomic_compare_exchange_n(field<uint32_t>(limiter, budget.offset), &expected,
                                     replacement, false, __ATOMIC_RELAXED, __ATOMIC_RELAXED)) {
        return false;
    }

    // The corresponding stock setter clears this cache-valid byte with a
    // release store after changing its budget. The update path consumes it.
    __atomic_store_n(field<uint8_t>(limiter, budget.recompute), 0, __ATOMIC_RELEASE);
    return true;
}

bool stringPropertyEquals(const IORegistryEntry *entry, const char *key, const char *value)
{
    if (!entry) {
        return false;
    }
    auto *property = entry->copyProperty(key);
    auto *string = OSDynamicCast(OSString, property);
    const bool matches = string && string->isEqualTo(value);
    if (property) {
        property->release();
    }
    return matches;
}

bool dataPropertyEquals(const IORegistryEntry *entry, const char *key, const char *value,
                        unsigned size)
{
    if (!entry) {
        return false;
    }
    auto *property = entry->copyProperty(key);
    auto *data = OSDynamicCast(OSData, property);
    const auto *bytes = data ? static_cast<const char *>(data->getBytesNoCopy()) : nullptr;
    const bool matches = bytes && data->getLength() >= size - 1 &&
        memcmp(bytes, value, size - 1) == 0 &&
        (data->getLength() == size - 1 || bytes[size - 1] == '\0');
    if (property) {
        property->release();
    }
    return matches;
}

bool isTarget(IOService *provider)
{
    const auto *platform = IOService::getPlatform();
    const auto *device = platform ? platform->getProvider() : nullptr;
    const auto *meta = provider && !provider->isInactive() ? provider->getMetaClass() : nullptr;
    return meta && strcmp(meta->getClassName(), "AppleCLPC") == 0 &&
        stringPropertyEquals(provider, "CFBundleIdentifier", "com.apple.driver.AppleT8132CLPC") &&
        stringPropertyEquals(provider, "IONameMatched", "clpc,t8132") &&
        dataPropertyEquals(device, "model", "Mac16,12", sizeof("Mac16,12")) &&
        dataPropertyEquals(device, "target-type", "J713", sizeof("J713"));
}

} // namespace

class ClpcUnthrottle final : public IOService {
    OSDeclareDefaultStructors(ClpcUnthrottle)

public:
    bool start(IOService *provider) override;
    void stop(IOService *provider) override;

private:
    static void timerFired(OSObject *owner, IOTimerEventSource *sender);
    static IOReturn stopTimer(OSObject *owner, void *, void *, void *, void *);
    void update();
    void publishTelemetry(Telemetry &sample);
    void restore();

    IOWorkLoop *workLoop_ = nullptr;
    IOTimerEventSource *timer_ = nullptr;
    IOService *provider_ = nullptr;
    uintptr_t originalClpc_ = 0;
    uint32_t original_[kFieldCount] = {};
    uint32_t changedMask_ = 0;
    uint64_t ticks_ = 0;
    uint64_t writes_ = 0;
    Telemetry lastTelemetry_ = {};
    bool stopping_ = false;
    bool updating_ = false;
    bool unavailable_ = false;
    bool buildVerified_ = false;
};

OSDefineMetaClassAndStructors(ClpcUnthrottle, IOService)

bool ClpcUnthrottle::start(IOService *provider)
{
    if (!isTarget(provider) || !IOService::start(provider)) {
        os_log(OS_LOG_DEFAULT, "ClpcUnthrottle: target checks failed");
        return false;
    }

    workLoop_ = IOWorkLoop::workLoop();
    timer_ = IOTimerEventSource::timerEventSource(this, timerFired);
    if (!workLoop_ || !timer_ || workLoop_->addEventSource(timer_) != kIOReturnSuccess) {
        if (timer_) {
            timer_->release();
            timer_ = nullptr;
        }
        if (workLoop_) {
            workLoop_->release();
            workLoop_ = nullptr;
        }
        IOService::stop(provider);
        return false;
    }

    provider_ = provider;
    provider_->retain();
    stopping_ = false;
    setProperty("ClpcUnthrottlePeriodMs", kPeriodMs, 32);
    setProperty("ClpcUnthrottleState", "Waiting");
    if (timer_->setTimeoutMS(kPeriodMs) != kIOReturnSuccess) {
        stop(provider);
        return false;
    }
    registerService();
    return true;
}

void ClpcUnthrottle::timerFired(OSObject *owner, IOTimerEventSource *sender)
{
    auto *self = static_cast<ClpcUnthrottle *>(owner);
    if (self->stopping_) {
        return;
    }
    self->update();
    if (sender->setTimeoutMS(kPeriodMs) != kIOReturnSuccess) {
        self->restore();
        self->setProperty("ClpcUnthrottleState", "TimerError");
        os_log(OS_LOG_DEFAULT, "ClpcUnthrottle: timer rearm failed");
    }
}

void ClpcUnthrottle::update()
{
    if (!buildVerified_) {
        buildVerified_ = stringPropertyEquals(IORegistryEntry::getRegistryRoot(),
                                              "OS Build Version", kExpectedBuild);
        if (!buildVerified_) {
            if (ticks_++ == 0) {
                setProperty("ClpcUnthrottleState", "WaitingForBuild");
                os_log(OS_LOG_DEFAULT, "ClpcUnthrottle: waiting for OS build %{public}s",
                       kExpectedBuild);
            }
            return;
        }
    }

    const uintptr_t clpc = locateClpc(provider_);
    const uintptr_t limiter = clpc + kPackageLimiter;
    uint32_t values[kFieldCount];
    if (!clpc || (originalClpc_ && clpc != originalClpc_) ||
        !readBudgets(limiter, values)) {
        if (!unavailable_) {
            setProperty("ClpcUnthrottleState", "Unavailable");
            setProperty("ClpcUnthrottleReadbackMask", 0ULL, 32);
            os_log(OS_LOG_DEFAULT, "ClpcUnthrottle: limiter validation failed");
        }
        unavailable_ = true;
        updating_ = false;
        ++ticks_;
        return;
    }
    unavailable_ = false;

    if (!originalClpc_) {
        originalClpc_ = clpc;
        for (size_t i = 0; i < kFieldCount; ++i) {
            original_[i] = values[i];
        }
        setProperty("ClpcUnthrottleOriginalBits", original_, sizeof(original_));
        os_log(OS_LOG_DEFAULT,
               "ClpcUnthrottle: writing 128 W every %u ms "
               "original=%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x",
               kPeriodMs, values[0], values[1], values[2], values[3], values[4], values[5],
               values[6], values[7], values[8], values[9], values[10]);
    }

    const bool sampleDue = !updating_ || ticks_ % kTelemetryTicks == 0;
    Telemetry sample{};
    if (sampleDue) {
        sampleInputs(clpc, sample);
    }

    for (size_t i = 0; i < kFieldCount; ++i) {
        if (replaceBudget(limiter, kFields[i], values[i], kUnconstrained)) {
            changedMask_ |= 1U << i;
            ++writes_;
        }
        if (sampleDue) {
            sample.readback[i] =
                __atomic_load_n(field<uint32_t>(limiter, kFields[i].offset), __ATOMIC_RELAXED);
            if (sample.readback[i] == kUnconstrained) {
                sample.readbackMask |= 1U << i;
            }
        }
    }

    if (sampleDue && (!updating_ || ticks_ % kHeartbeatTicks == 0 ||
                      !sample.matches(lastTelemetry_))) {
        publishTelemetry(sample);
        lastTelemetry_ = sample;
    }
    updating_ = true;
    ++ticks_;
}

void ClpcUnthrottle::publishTelemetry(Telemetry &sample)
{
    setProperty("ClpcUnthrottleState", sample.readbackMask == kAllFields ? "Active" : "Contended");
    setProperty("ClpcUnthrottleReadbackMask", sample.readbackMask, 32);
    setProperty("ClpcUnthrottleCurrentBits", sample.readback, sizeof(sample.readback));
    setProperty("ClpcUnthrottleWrites", writes_, 64);
    setProperty("ClpcUnthrottleReason1s", sample.reason1s, 32);
    setProperty("ClpcUnthrottleReason100ms", sample.reason100ms, 32);
    setProperty("ClpcUnthrottleCpuReason", sample.cpuReason, 32);
    setProperty("ClpcUnthrottleSustainableMode", sample.mode, 64);
    setProperty("ClpcUnthrottleTelemetryRaceMask", sample.raceMask, 32);
    setProperty("ClpcUnthrottleExternalBudgetBits", sample.external, sizeof(sample.external));

    const auto &bits = sample.external;
    // The package and CPU reasons report the stock sampler's selected limits.
    os_log(OS_LOG_DEFAULT,
           "ClpcUnthrottle: pkg=%08x/%08x cpu=%08x mode=%016llx mask=%03x race=%04x "
           "ext=%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x,%08x",
           sample.reason1s, sample.reason100ms, sample.cpuReason, sample.mode,
           sample.readbackMask, sample.raceMask, bits[0], bits[1], bits[2], bits[3], bits[4],
           bits[5], bits[6], bits[7], bits[8], bits[9], bits[10], bits[11], bits[12]);
}

void ClpcUnthrottle::restore()
{
    if (!changedMask_) {
        return;
    }
    const uintptr_t clpc = locateClpc(provider_);
    if (!clpc || clpc != originalClpc_) {
        os_log(OS_LOG_DEFAULT, "ClpcUnthrottle: restore skipped, limiter unavailable");
        return;
    }

    const uintptr_t limiter = clpc + kPackageLimiter;
    uint32_t restored = 0;
    for (size_t i = 0; i < kFieldCount; ++i) {
        if ((changedMask_ & (1U << i)) &&
            replaceBudget(limiter, kFields[i], kUnconstrained, original_[i])) {
            restored |= 1U << i;
        }
    }
    os_log(OS_LOG_DEFAULT, "ClpcUnthrottle: restore mask 0x%x, touched mask 0x%x",
           restored, changedMask_);
    changedMask_ = 0;
}

IOReturn ClpcUnthrottle::stopTimer(OSObject *owner, void *, void *, void *, void *)
{
    auto *self = static_cast<ClpcUnthrottle *>(owner);
    self->stopping_ = true;
    self->timer_->disable();
    self->timer_->cancelTimeout();
    self->restore();
    self->setProperty("ClpcUnthrottleState", "Stopped");
    return kIOReturnSuccess;
}

void ClpcUnthrottle::stop(IOService *provider)
{
    if (timer_) {
        workLoop_->runAction(stopTimer, this);
        workLoop_->removeEventSource(timer_);
        timer_->release();
        timer_ = nullptr;
        workLoop_->release();
        workLoop_ = nullptr;
    }
    if (provider_) {
        provider_->release();
        provider_ = nullptr;
    }
    IOService::stop(provider);
}

extern "C" {
kern_return_t _start(kmod_info_t *, void *);
kern_return_t _stop(kmod_info_t *, void *);
KMOD_EXPLICIT_DECL(com.local.ClpcUnthrottle, "1.0.0", _start, _stop)
__private_extern__ kmod_start_func_t *_realmain = nullptr;
__private_extern__ kmod_stop_func_t *_antimain = nullptr;
__private_extern__ int _kext_apple_cc = __APPLE_CC__;
}
