# ClpcUnthrottle review on Mac16,12 · 26C91

**Recommendation — hold the writer.** The constants check out for this stock image. The implementation crosses the heap-only boundary, cannot reliably restore policy, and can report success when the CPU limit is unchanged. The actual limiting input on this machine is still unknown.

Reviewed [ClpcUnthrottle.cpp](../kext/ClpcUnthrottle/ClpcUnthrottle.cpp) and [Info.plist](../kext/ClpcUnthrottle/Info.plist) against [kext-spec.md](kext-spec.md). The source changed during review. Line references refer to revision B (`locateClpc`, SHA-256 below) unless marked A (`locateLimiter`, the version in the question). The plist was unchanged. Stock addresses use the spec's abbreviated unslid notation. All field offsets and reason codes are hex. Local binary PCs are image-relative. S is the matched AppleCLPC service, C is `clpc::_clpc`, L is C+3000 and CPU is C+3228.

## Bugs and blockers in priority order

### P0 · The first successful validation leads to writes outside the design contract

Lines 83–106 and 303–348 reconstruct C using a metaclass address and a fixed layout. Section 1 shows `AppleCLPC::start` zeroing 0x7080 bytes at a static address (`9fdf6a0–6b0`). Section 3 identifies `__ZN4clpc5_clpcE` in `__DATA,__common`, absent from the kernel KPI sets. The limiter is embedded in that same storage. Matching a heap IOService and calling exported APIs does not make the destination a heap object. Even the back-reference validation reads static storage.

The checks test consistency with one layout. They cannot establish that an arbitrary computed address is readable before the first load, or that the static object belongs to a live initialization. The build string cannot identify the exact collection bytes. Under the requested heap-only contract, exclude this access path, including from a diagnostic build. Section 3's platform function is a producer interface with no demonstrated paired readback and rollback. It does not resolve the ownership problem.

### P0 · The timer can erase newer policy and restore stale values

Lines 320–341 save a single initial sample, then overwrite any later finite value that survives the short read-to-CAS window. Lines 382–404 use `changedMask_` as an “ever changed” mask. A current value of `0x43000000` cannot tell the driver who supplied it.

* Example with an input initially A. CLPC subsequently publishes B. The next tick replaces B, and stop successfully exchanges 128 for A. The fresh B is lost. If CLPC itself published 128, the same test can overwrite that legitimate value.
* If the initial value was 128 and a later B was replaced, `replaceBudget` rejects the identical 128-to-128 restore at line 151. The original snapshot has no record of B. A failed CAS or equal value still loses its tracking bit when line 403 clears the entire mask. No post-restore readback occurs.
* On validation failure, lines 306–317 leave earlier writes in place. On provider inactivity `locateClpc` returns zero, so stop can skip restoration entirely. `Stopped` at line 413 describes the timer. The uninstall language in [RUNBOOK-kext.md §4](RUNBOOK-kext.md) overstates the guarantee.

The private workloop and `runAction` serialize this client's timer and normal stop path (247–249, 406–431). SDK `IOTimerEventSource.h` lines 137 and 198–201 document gate and disable behavior. CLPC samples under C+60 (`a003d3c–44`, `a003dac–dc4`). Section 6 finds no such local acquisition in the batch writer (`9fe156c–15dc`, `9fec2ec–318`). A private gate, higher frequency, or the sampler mutex alone cannot establish exclusive producer ownership. Require a cooperating owner with current state and verified restoration before permitting writes. Do not replay old cache, guard, reason-output or PI state.

### P1 · Machine identity is not a battery or lifecycle check

`isTarget` (195–205) plus the build check (291–301) also pass on an otherwise identical working-battery machine and after battery repair. No code checks the stated operating condition. The 1% placeholder by itself cannot distinguish a real low battery. The client starts writing on the first successful tick with no baseline or positive evidence of a winning UPO limit.

A omitted the acquire check of bit 0 at C+38. B correctly adds it before checking the back-pointers (98–102, binary `4bbc ldaprb` and `5634 ldaprb`). Stock `CLPC::init` writes the back-references at `9fe3cf0` well before the release publication `9fe8d3c stlurb w21,[x22,#0x38]`. `AppleCLPC::callPlatformFunction` uses `9fe1310 ldapurb w8,[x0,#0x38]` and `9fe1314 tbz w8,#0,…`. Normal first matching is less concerning because `start` checks init success at `9fe10f8` and only later calls `registerService(0)` at `9fe11c8–11e0` (slot `8394288 → c4f5b24`). B also retains S at line 263 and releases it after event source removal at lines 420–430.

There is no sleep drain, wake revalidation of the operating condition or reset of the saved policy generation. Same-address reuse passes `originalClpc_`. Readiness alone cannot protect lifetime. The visible `AppleCLPC::stop` body (`9fe124c–12b8`) clears S+98 and shows no direct invalidation of the two C links. The SDK's `IOService.h` lines 1145–1149 say the provider is retained while attached. That supports the ordinary attached pointer lifetime. It says nothing about a particular CLPC policy epoch. Stop and drain observations on transition and begin a fresh baseline only after independently validating the new state.

### P1 · Five immediate readbacks can succeed without affecting either limit

The table checks lines 29–47 against §2. All five float offsets, the 128.0f encoding and both clear destinations are correct. These are stock setter **store / release-clear PCs**.

| L offset | Input | Guard | PCs | Effect at decision time |
|---|---|---|---|---|
| +08 | 1 s UPO | +4b | 9fb5584 / 9fb5588 | Direct candidate at 9fb8c00–8c40, reason `31000002` |
| +0c | 1 s Sustainable | +4b | 9fb55ec / 9fb55f0 | Computed inside the reduction, reason `31200009` |
| +1c | 100 ms Low Power Mode | +4c | 9fb56bc / 9fb56c0 | Restaged before the reduction, then adjusted or excluded, reason `31200003` |
| +20 | 100 ms UPO | +4c | 9fb5734 / 9fb5738 | Direct candidate at 9fb918c–91d0, reason `31000002` |
| +30 | 100 ms Contextual | +4c | 9fb5654 / 9fb5658 | Trace load at 9fb73a8. No candidate found in either reduction. |

**Sustainable is futile as a periodic field override.** At `9fb8c44–64`, `update1s` selects s11 from the mode and properties or synthesizes 128. At `9fb8c68–80` it compares the stored word, possibly stores s11 at +0c and clears +4b. At `9fb8c88–ca0` the comparison consumes **s11** even when the store is skipped. Clearing +4b matches the setter. It invites recomputation when caching is enabled. Leaving the cache valid can reuse an earlier minimum and cannot force 128 into s11.

**LPM has a separate source.** `a000d04–d7c` reads C+2fa4, conditionally substitutes a value, then can store C+301c and clear C+304c immediately before `run` at `a000d8c`. `9fb9110–48` tests the camera floor and uses an adjusted value via `fmadd`. A timer readback of raw +1c cannot establish which value was compared. Section 6 also identifies admission and sleep/wake UPO producers. Of the five writes, only the two UPO words are straightforward direct candidates. Neither has been shown to win here.

**Atomic sequence.** The existing local binary emits `cas` then, on success, `stlrb wzr` (image-relative `4f00/4f14`, `4f7c/4f90`, `4ff8/500c`, `5074/5088`, `50e8/50fc`). This preserves the stock data-before-release ordering for a successful change. Stock tests an absolute float delta against about 1e-5 before a plain store (`9fb5568–88`, `9fb55d0–5f0`). Lines 148–160 compare exact bits, skip equality and abandon a mismatched CAS. The difference matters near the threshold and under contention. Neither sequence makes the five words one transaction. `swpab` exchanges 1 at `9fb8b68` and `9fb90f8`. Old bit 0 set means reuse. The image default for `assume_cpms_budgets_updated` is 1, bypassing both exchanges (`9fb8b50–5c`, `9fb90e0–ec`). Its live value was not measured. These are cache-valid bytes, never writer locks.

### P1 · The reported state mixes two different samples

A read the package reasons after its five writes. B improves coverage but still cannot establish causality. `readBudgets` (307) takes the CAS expectations before `sampleInputs` (331–335). Lines 109–132 collect the external inputs twice around the reasons and mode, retaining only the newer word when different. Lines 337–349 then interleave each write with that word's immediate readback. `publishTelemetry` (360–380) combines **pre-write** inputs and reasons with **post-write** readbacks. Even a full `0x1f` need never have existed simultaneously. A successful CAS proves one replacement. An equal readback can occur with no replacement.

`raceMask` detects some changes across the two input scans. It misses changes before the first scan, changes after the second, intervening changes back to the same value, and updates to reasons alone. It does not record CAS failures. A new CLPC sample need never have run. The state named `Active` means five equal readbacks only. Publishing multiple properties separately also allows a reader to mix records.

## Matching and address checks that passed

### IORegistry and personality

`plutil -lint` passes. Plist lines 9–10 and 19–32 use `com.local.ClpcUnthrottle` for the client and personality, consistent with the class and `KMOD_EXPLICIT_DECL`. `IOProviderClass=AppleCLPC` and a separate `IOMatchCategory=ClpcUnthrottle` are appropriate. SDK `IOService.h` lines 281–287 and 303–318 document subclass matching and per-category selection. `IONameMatched` is an existing **provider property** tested in C++, not the client personality's name match. A used `metaCast` and could admit subclasses. B requires the exact metaclass name at 199–200.

Read-only IOService-plane checks on this boot corroborate §1 and the spec's evidence notes.

| Read | Observation | Check |
|---|---|---|
| `ioreg -r -d1 -l -c AppleCLPC` | Active `AppleCLPC`, `CFBundleIdentifier` string `com.apple.driver.AppleT8132CLPC`, `IONameMatched` string `clpc,t8132` | Both match lines 201–202. The Apple bundle ID belongs to S. |
| `ioreg -p IOService -w0` and `ioreg -i -w0` | `J713AP` (IOPlatformExpertDevice) → `AppleARMPE` (IOPlatformExpert subclass). Further down, `AppleT8132PMGR` → `clpc` (ApplePMGRNub) → `AppleCLPC` | `getPlatform()->getProvider()` and `S->getProvider()` intentionally select different parents. SDK `IOService.h` lines 1145–1149 and 1214–1218. |
| `ioreg -r -d1 -l -x -c IOPlatformExpertDevice` | `model` data `4d616331362c313200`, `target-type` data `4a37313300` | Exact NUL-terminated Mac16,12 and J713. The helper also accepts trailing bytes after a NUL (186–188). Restrict to exact lengths for strict identity. |
| `ioreg -l -w0 -d1` and `sw_vers` | Registry root `OS Build Version` string `26C91`, macOS 27.3.1 | Correct object and value. A wrong build waits indefinitely. Distinguish an absent property from a positively mismatched build. |

These observations support the matching predicates. No start, load, or typed kernel property access was tested.

### `locateLimiter` in A and `locateClpc` in B

* The spec appendix gives `__ZN9AppleCLPC10gMetaClassE` at `cd91a50`. `AppleCLPC::getMetaClass` returns the direct address (`9fdf2b8 adrp x0,0xcd91000`, `9fdf2bc add x0,x0,#0xa50`, `ret`). No PAC operation on that result.
* A's vtable check uses the correct **S** address point. `__ZTV9AppleCLPC` at `8393c98` plus 0x10 gives `8393ca8`. Constructor `9fdf1f4–20c` forms the address, uses discriminator `cda1`, `pacda x16,x17`, then `str x16,[x0]`. A's existing binary uses `xpacd` at `4ae4` for comparison and separately `autda` at `4b14` for typed dispatch. Stripping permits an address comparison and does not authenticate the word. The signed vptr at C in §1 is a different vtable.
* B removes the manual vptr load and independent slide cross-check. Its exact class check narrows matching but does not check image layout. At 89–98 the only numerical tests before dereferencing C+38 are a lower bound and a multiple-of-0x4000 delta. All back-reference checks depend on that first speculative address being valid. A's two-anchor agreement provided extra mismatch detection. Neither revision proves mapping, valid lifetime or a runtime slide from the offline evidence.
* The expected values are correct on this image. Section 1 shows S+88 holding the ApplePMGRNub. `9fe10d4` loads it into x1, `9fe10e8` passes S in x2, and `9fe3cf0 stp x1,x2,[x0,#0x10]` stores both plain pointers. The S vtable slot `8394358 → c4ec774` is `IOService::getProvider`. Thus C+10 should equal the attached nub and C+18 should equal S. No signing or stripping of those fields is indicated. C is `cd8a980` and L is `cd8d980` by addition (`9fe8714–18`, `a000d80–8c`). There is no S→C pointer load.

## Diagnostic improvements in priority order

1. **Establish a baseline before attributing the slowdown.** Under the original heap-only contract, use only permitted observations. Section 5's entitled `getPowerInfo` returns filtered targets, not winner codes. If independent, authorized access to C is available, collect a read-only time series through idle, burst, sustained load and recovery. No writes during attribution. Record monotonic time, missed ticks, sampler progress and the workload's P-core power, residency and throughput. A 20 ms rearm after work is a requested delay. B samples every two ticks and normally publishes changes or a 250-tick heartbeat (13–15, 275–286, 331–355). These are not guaranteed 40 ms / 5 s intervals.
2. **Keep the new fields.** B already includes all 13 real scalar slots in the order below and the three correct u32 reasons. A omitted eight slots and CPU attribution. B's u64 Sustainable mode is the correct width (`9ff5b64/7c str xzr/x8`, `a000cc0 ldr x8` at C+35a8). `PowerPreSplit` is a stub, with no fourteenth word. Section 2 gives the store, getter and decision PCs for every row.

| Race bit, decimal | L offset | Input or role | Winner code if selected |
|---|---|---|---|
| 0 | +00 | 1 s slow thermal | Word at +14 |
| 1 | +04 | 1 s hot in pocket | 32000001 |
| 2 | +08 | 1 s UPO | 31000002 |
| 3 | +0c | 1 s Sustainable | 31200009 |
| 4 | +10 | 1 s DRAM temperature | 3224000a |
| 5 | +1c | 100 ms LPM | 31200003 |
| 6 | +20 | 100 ms UPO | 31000002 |
| 7 | +24 | 100 ms heat pipe | 2100000e |
| 8 | +28 | 100 ms voltage regulator | 3208000b |
| 9 | +2c | 100 ms DRAM temperature | 3224000a |
| 10 | +30 | Contextual | Trace only in the paths checked |
| 11 | +38 | Camera floor | May raise output or exclude LPM |
| 12 | +3c | Instantaneous DRAM temperature | Outside these two reductions |

3. **Connect the three decisions.** `getPackage1sPowerTargetReason` and `getPackage100msPowerTargetReason` load L+100 and L+104 (`9fb5a80/8c`). Log external minima and reasons L+5c/+f8 and +60/+fc, raw reason companions +14/+18/+34, threshold flags +40…+49, guards +4b/+4c, PI input/target +74/+78 and +80/+84, outputs +d8/+dc, CPU shares +e0/+e4 and floor flag +108. Include L+8c/+90, C+2fa4 and C+35e8 for mode interpretation. `31040004` can supersede an external result in the long loop. `3000001d` indicates no eligible external winner there. Both loops run in `run` (`9fb72a4/72b0`). The labels name timescales, not separate guaranteed refresh periods.
4. **Follow CPU selection into DVF.** Section 2 shows CPU+1c/+20 outputs, CPU+24 long reason and CPU+28 = **C+3250** final reason (`9fb31e8–3204`). Short wins only if strictly lower. `9fb30dc–f0` can substitute `31080005` before that decision. Also capture CPU+2c and byte +30. `9fb3080–8c` stores filtered power and a threshold flag, and `CPULimiter::copyAsObject` reads them at `9fb32d4/337c` for `Power` and `Engaged` (`9fb333c–40`, `9fb33ac–b0`, strings `779aea2/779aea8`). An engaged flag alone does not establish a win. Compare `a00100c` and the DVF reason C+61c8 (§6). CPU+38 is updated with x1 on entry to `CPULimiter::run` (`9fb2fd8–dc`) and can distinguish repeated observations of one run. L+110 is a report timestamp.
5. **Publish a coherent diagnostic record.** Use a sequence and timestamp, publish one snapshot after releasing any sampler serialization, distinguish pre-existing policy from readback and subsequent sampler output, and mark observations with inconsistent inputs or sampler time as inconclusive. Keep raw bits. Separate changes observed during reads, CAS failures and equal values. `Writes` is not in `Telemetry::matches`, so its property may lag until another field changes or a heartbeat arrives.

**What would explain no improvement?** The six unforced thermal or regulator slots above remain eligible even with nominal reported thermal pressure. So do the internal long-loop limit, derived modes and downstream CPU selection. Do not infer a missing thermal write from the symptom. Correlate `31000002` with the relevant minimum, CPU selection, DVF request and observed performance before attributing throttling to UPO. If another reason wins, identify its producer. If requests rise while delivered power stays low, the package fields alone cannot explain the plateau. The registry observation in §4 also leaves the 4RC model's presence unconfirmed. There is no evidence here for overriding more protections.

## Review provenance

Stock LZFSE data were decoded in memory and checked against the SHA-256 in [the spec](kext-spec.md). Additional stock snippets above use the same mapping and LLVM disassembler. The two existing local binaries were inspected as corroboration, without rebuilding or establishing byte-for-byte source reproducibility. No sudo, system edits, loading, user-client transactions or stress tests.

| SHA-256 | Artifact |
|---|---|
| `3eed1b75f6b285545c2242b2d17a1efeaf7b5a083a04b2bfbd0a2be44eeb4590` | A source |
| `d87939a5a0d103ee9c2c423505b622c2f97f738f6784f3e1f31d753c0058f338` | A local binary |
| `a13af3e360441905fbb8ea0dc78a112db3c6335a2fd9b98835dc0b9d5b0ec427` | B source |
| `88b7b28a78fbf08477d6c7827dca5cf7d269f2bb536976781029d48ed02ccf23` | B local binary |
| `1850c4fb47464d8f42a778f02f3afe9a5b998d0fc0aa81fb32ccb53ab31bef93` | Info.plist |
