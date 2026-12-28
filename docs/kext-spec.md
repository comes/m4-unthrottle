# T8132 power limits on 26C91

Read-only reverse engineering for Mac16,12 (J713), 2026-12-27. No kext, privileged command, system change, user-client transaction or load test was used.

## Decision

**There is no verified heap-only walk from AppleCLPC to the package budgets.** The 0xb0-byte IOService constructs a separate static object, `clpc::_clpc`, in the driver’s `__DATA,__common`. The embedded package limiter begins at **`&_clpc + 0x3000`** in byte arithmetic. Even a valid address would point into static storage. No CLPC entry is in the kernel KPI sets. An independent kext cannot assume that the names printed by `nm` will bind.

**There is a kernel interface worth distinguishing from direct linkage.** The exported IOService virtual `callPlatformFunction` reaches AppleCLPC's private budget dispatcher via `setBudgetToKernelClientFunction`. It accepts a typed batch, including UPO avoidance. It provides no corresponding readback or rollback in the traced branch. It cannot safely implement a blind periodic override. The 4RC ceiling is in a separate, optional PPM heap object. Live `UseLpemData = 0` strongly suggests the passthrough monitor did not instantiate it.

**The active limit remains unmeasured.** Log the package reasons for both timescales and the downstream CPU reason before attributing the sustained slowdown to any of these inputs. The earlier conclusion that a daemon refreshes thirteen inputs every 100 ms is unsupported. A 128 W comparison sentinel is not a power rating or an approved test value.

### Evidence convention

* Short range endpoints inherit the leading digits of the start address. For example, `9fb8c44–8cc4` ends at `9fb8cc4`. Field and virtual slot offsets such as `C+18` are hexadecimal byte offsets. Reason codes are hexadecimal. Selectors, IDs, counts and sizes are decimal unless prefixed with `0x`.
* **Measured** below means decoded from the stock image unless explicitly marked live. Interpretations and proposed diagnostics are labelled. Hex instruction and data addresses are abbreviated to their low 32 bits. **Prefix every VA with `0xfffffe00` and zero-pad the suffix to eight digits**. Thus `9fb9060` means `0xfffffe0009fb9060`. All are unslid. File offsets, field offsets, values and counts are not VAs. No VA in this document is a runtime pointer.
* Live `sw_vers` gave 27.3.1 / 26C91. `ioreg -rd1 -c IOPlatformExpertDevice` gave `Mac16,12`. `ioreg -r -d1 -l -c AppleCLPC` showed active AppleCLPC, publisher `com.apple.driver.AppleT8132CLPC`, `IOUserClientClass = AppleCLPCUserClient`. The active ApplePassthroughPPM service reports `ApplePPMUserClient`.
* The stock Preboot kernelcache was decoded from its `bvx2` stream using libcompression LZFSE (the same decompression `scripts/rederive-kext-constants.py` uses). 127,811,584 bytes, SHA-256 `e317c7bd4e8493fe712d16776bc6cdcdd1b5508993eabf14977cc9d98309996f`, fileset UUID `E9F19679-C71E-2EA2-F12B-50851198F8E5`. The patched copy masks precisely the instructions needed for some of these conclusions.
* Reproduction used the Command Line Tools' LLVM tools, Mach-O fileset load commands and raw nlist entries. The outer `__TEXT_EXEC` segment starts at VA `8b44000`, file offset 28,573,696. For a PC in that segment use `fileoff + PC - vmaddr`. The outer fileset has no ordinary instruction section covering these PCs. For `llvm-objdump -d --no-show-raw-insn` I exposed the unchanged instruction range `[9c00000,a022000)` in a temporary arm64 Mach-O `__TEXT,__text` section at its low VA. No relocation or substitution in the bytes. For data, use the containing segment's own mapping. For the authenticated chained entries cited below, the on-disk target is `7004000 + (raw64 & 0x3fffffff)`. This is file decoding only. Example `83950f8` contains `8030bcad02fdecc8` → `9fe2cc8`. Imported stubs use `adrp/add/ldr/braa` through such slots.
* KDK `KDK_27.3.1_26C91.kdk` kernel UUID `86F97F89-61F8-32E8-9EBE-440E7224077B` and AppleT8132CLPC arm64e UUID `03530F92-F2DB-3E95-8665-91545CA6D69E` match the embedded fileset members. PPM member UUID `1A37AE04-E988-3925-AEBC-A83FB11B4CD6`. 

## 1. Service and object identity

Let `S` be a retained, matched `AppleCLPC` IOService. `C` denotes the address of the static object and `L` the address of the package member. All field expressions use bytes.

Measured service layout from `AppleCLPC::MetaClass::MetaClass` (`9fdf184`, `9fdf1a4 mov w3,#0xb0`), constructor `9fdf1d8` and `AppleCLPC::start(IOService*)` (`9fdf3dc`, `9fdf40c mov x19,x0`) accounts for the apparent pointer candidates.

| S offset | Contents and evidence |
|---|---|
| +88 | Provider cast to ApplePMGRNub. `9fdf5bc–5d0` loads metaclass via `8396460`, calls safeMetaCast, `str x0,[x19,#0x88]`. |
| +90 | `9fdf610 bl AppleCLPCWorkLoop::workLoopWithOptions` then `9fdf614 str x0,[x19,#0x90]`. |
| +98 | Notification handle from `9fe1148–1168`, callback `9fe261c`, `str x0,[x19,#0x98]`. That callback itself forms C at `9fe265c–2660`. |
| +a0, +a8 | Interned function names from `779c4fe/779c51e`, `setAETSMaxControlEffortFunction` and `setAETSANEMaxControlEffortFunction`. Constructor `9fdf210–234` zeros the previous three slots and stores these two. `9fe143c–1450` compares them to the function symbol. |

Measured construction and reverse link, with intervening instructions omitted.

```asm
9fdf6a0  adrp x21, 0xcd8a000
9fdf6a4  add  x21, x21, #0x980       // C = cd8a980, __ZN4clpc5_clpcE
9fdf6a8  mov  x0, x21
9fdf6ac  mov  w1, #0x7080
9fdf6b0  bl   0xa016f20             // _bzero via 8396208
9fe10b8  adrp x16, 0x8393000
9fe10bc  add  x16, x16, #0xb70      // __ZTVN4clpc9T8132CLPCE
9fe10c0  add  x16, x16, #0x10
9fe10c4  mov  x17, x21
9fe10c8  movk x17, #0x78b9, lsl #48
9fe10cc  pacda x16, x17
9fe10d0  str  x16, [x21]
9fe10d4  ldp  x1, x3, [x19,#0x88]
9fe10e0  ldr  x9, [x8,#0x28]!       // slot 8393b98 resolves to 9fe3cac
9fe10e4  mov  x0, x21
9fe10e8  mov  x2, x19
9fe10f4  blraa x9, x17
9fe3cdc  mov  x20, x0               // clpc::CLPC::init
9fe3cf0  stp  x1, x2, [x0,#0x10]    // C+10 provider, C+18 S
9fe42cc  str  x20, [sp,#0xa8]
9fe8664  ldr  x20, [sp,#0xa8]
9fe8714  add  x0, x20, #3, lsl #12
9fe8718  bl   0x9fb7140             // PackageLimiter<T8132Config>::init
9fe8720  mov  w8, #0x3228
9fe8724  add  x0, x20, x8
9fe8728  bl   0x9fb2f68             // CPULimiter::init
```

Independent confirmation from `CLPC::samplePowerAndThermals` (`a0006ec`, `a00071c mov x20,x0`) at `a000d80–d8c` adds `0x3000` and calls `PackageLimiter::run` at `9fb71bc`. `AppleCLPC::setPowerBudgets` independently forms C at `9fe1610–1614`.

**Pointer handling.** There is no `ldr` from S for C and no `ldr` from C for L. Do not dereference the first word of either as a member pointer. C is `cd8a980` and L is `cd8d980` in this image. C+18 holds the plain back-pointer to S. No stripping, signing or authentication is indicated for that data field or for the addition. Vptr signing above and `autda` at `9fe1324` apply to virtual dispatch. Use normal compiler-generated arm64e virtual calls on typed IOService objects. A stripped vptr is neither an authenticated object nor a permitted source of a runtime address. `C+38` is a readiness check, published by `9fe8c94/8cc4/8d3c` and acquire-tested by `9fe1310–1314`. It does not retain S.

## 2. PackageLimiter layout and decision

### External inputs

All offsets in the next tables are hex relative to L. Scalar power fields are little-endian binary32. The 1 s slow-thermal path `9fec174–184` and UPO path `9fec260–26c` convert unsigned input to float and divide by `0x447a0000` (1000.0). `clientGetPowerInfo` multiplies back by 1000 at `9ff3888–38b4`. This supports mW on those integer interfaces and W internally. `kUnconstrained` at `779eb78` is bytes `00 00 00 43`, 128.0f. It is the comparison threshold. **Constructor defaults differ.** `AppleCLPC::start` at `9fe0098–00d8` splats `0x47800000` (65536.0f) into +00 through +10 and +1c through +30, with `0x3000001d` at +14, +18, +34. `9fe00dc–00e4` copies `779f250` to +38/+3c (0.0f, 65536.0f). These values precede policy updates.

Read each row as `setExternal<stem>` / `getExternal<stem>` unless noted. Setter PC, actual `str sN` PC, release-clear PC and getter entry are listed separately. Every non-stub row has a real store. A store does not guarantee participation in the minimum.

| + | Stem | Set | Store | Guard byte @ PC | Get | Reduction or role |
|---|---|---|---|---|---|---|
| 00 | 1sSlowThermalBudget | 9fb5470 | 9fb54b0 | 4b @ 9fb54b4 | 9fb54d4 | +14 reason, flag +40, 9fb8b7c–8bb4 |
| 04 | 1sHotInPocketBudget | 9fb54e0 | 9fb551c | 4b @ 9fb5520 | 9fb553c | 32000001, +41, 9fb8bb8–8bfc |
| 08 | 1sUPOAvoidanceBudget | 9fb5548 | 9fb5584 | 4b @ 9fb5588 | 9fb55a4 | 31000002, +42, 9fb8c00–8c40 |
| 0c | 1sSustainableModeBudget | 9fb55b0 | 9fb55ec | 4b @ 9fb55f0 | 9fb560c | 31200009, +43, recomputed at 9fb8c44–8cc4 |
| 10 | 1sDRAMTempBudget | 9fb58c8 | 9fb5908 | 4b @ 9fb590c | 9fb592c | 3224000a, +44, 9fb8cc8–8d0c |
| 1c | 100msLowPowerModeBudget | 9fb5680 | 9fb56bc | 4c @ 9fb56c0 | 9fb56dc | 31200003, +45, adjusted at 9fb9110–9188 |
| 20 | 100msUPOAvoidanceBudget | 9fb56f8 | 9fb5734 | 4c @ 9fb5738 | 9fb5754 | 31000002, +46, 9fb918c–91d0 |
| 24 | 100msHeatPipeBudget | 9fb5760 | 9fb579c | 4c @ 9fb57a0 | 9fb57bc | 2100000e, +47, 9fb91d4–9214 |
| 28 | 100msVoltageRegulatorBudget | 9fb57c8 | 9fb5804 | 4c @ 9fb5808 | 9fb5824 | 3208000b, +48, 9fb9218–9258 |
| 2c | 100msDRAMTempBudget | 9fb5830 | 9fb5870 | 4c @ 9fb5874 | 9fb5894 | 3224000a, +49, 9fb925c–929c |
| 30 | 100msContextualPowerModeBudget | 9fb5618 | 9fb5654 | 4c @ 9fb5658 | 9fb5674 | Trace load 9fb73a8. No candidate in either reduction. |
| 38 | 1sCameraFloor | 9fb5950 | 9fb5998 | 4c @ 9fb59e0 | 9fb5a00 | Floor at 9fb8ef0–8f18, suppresses 100 ms LPM at 9fb9110–912c. |
| 3c | InstantaneousDRAMTempBudget (no External) | 9fb5938 | 9fb593c | none | 9fb5944 | `copyAsObject` reads it at 9fb61cc. No candidate in these reductions. |
| — | 100msPowerPreSplitBudget | 9fb58a0 | none | none | 9fb58ac | `mov w0,#0` / `ret`, getter synthesizes 128.0f at 9fb58b0. |

Reason companions are 32-bit words. `9fb54c0 str w19,[x20,#0x14]`, `9fb5918 str w19,[x20,#0x18]` and `9fb5880 str w19,[x20,#0x34]` occur even when the float store is skipped. Only +14 supplies the candidate code in these loops. Both DRAM comparisons synthesize `0x3224000a`. The flags +40…+49 track individual threshold tests, including non-winners. Example `9fb9194–91d0` bypasses UPO on ≥128, selects it only if smaller, and updates +46 independently. `9fe00e8–00f8` clears +40…+4c. No semantic assignment proven for +4a or the gap +4d…+4f.

### Reduction, cached state and downstream reason

`run` calls `updateMetrics` at `9fb7258`, `updateDynamicSplitter` at `9fb7298`, then **both** `update1s` (`9fb72a4 → 9fb89d4`) and `update100ms` (`9fb72b0 → 9fb9060`). The names identify control timescales. They do not prove a call interval.

```asm
9fb8c00  ldr   s0, [x20,#8]         // 1 s UPO
9fb8c04  fcmp  s0, s1               // 128
9fb8c08  b.pl  0x9fb8c34
9fb8c0c  fcmp  s9, s0
9fb8c10  mov   w8, #2
9fb8c14  movk  w8, #0x3100, lsl #16
9fb8c18  csel  w27, w8, w27, gt
9fb8c1c  fcsel s9, s0, s9, gt
9fb8d10  str   s9, [x20,#0x5c]
9fb8d14  str   w27,[x20,#0xf8]
9fb8d18  fcmp  s8, s9
9fb8d24  csel  w8, w8, w27, mi      // internal 31040004 if strictly lower
9fb8d28  fcsel s8, s8, s9, mi
9fb8d2c  str   w8, [x20,#0x100]
9fb92a0  str   s8, [x19,#0x60]       // 100 ms
9fb92a4  str   w8, [x19,#0xfc]
9fb92a8  str   w8, [x19,#0x104]
```

Equal finite candidates retain the earlier reason. No eligible input yields `0x3000001d` (`9fb8ba0–8ba8`, `9fb9168–9174`). The 1 s zone metric and threshold at `9fb8a90–8ac0` and cap at `9fb8b44–8b4c` supply the internal comparison. The camera floor can subsequently increase +d8 and mark +108 without changing +100. Package reasons identify selected inputs, not necessarily the final delivered power.

| Value | 1 s offset / getter | 100 ms offset / getter | Evidence |
|---|---|---|---|
| Cached external minimum and reason | +5c, +f8 | +60, +fc | Stores above, reloads 9fb8b70/74 and 9fb9104/08 |
| `getPackage…PowerLimiterInput` | +74 / 9fb5a34 | +80 / 9fb5a58 | `ldr s0` at entry+4 |
| `getPackage…PowerLimiterTarget` | +78 / 9fb5a40 | +84 / 9fb5a64 | `ldr s0` at entry+4, PI filter calls 9fb8d44, 9fb92c0 |
| `getPackage…PowerTarget` | +d8 / 9fb5a4c | +dc / 9fb5a70 | Scaled outputs stored at 9fb8e00, 9fb9388 |
| **`getPackage…PowerTargetReason`** | **+100 / 9fb5a7c** | **+104 / 9fb5a88** | `9fb5a80 ldr w0,[x0,#0x100]`, `9fb5a8c ldr w0,[x0,#0x104]` |
| `getCPU…PowerTarget` | +e0 / 9fb5a94 | +e4 / 9fb5aa0 | Split stores 9fb8f2c, 9fb9484 |
| `getGPU…PowerTarget` | +e8 / 9fb5b0c | +ec / 9fb5b24 | 9fb8f30, 9fb9488. GPU reason getters 9fb5b18/9fb5b30 alias +100/+104. |
| `getANE…PowerTarget` | +f0 / 9fb5b3c | +f4 / 9fb5b48 | 9fb8f34, 9fb948c |

**Do not use `getExternal100msPowerPreSplitBudgetReason`.** At `9fb58b8` it returns a literal via `mov w0,#0x1d` and `movk w0,#0x3000,lsl #16`. `CLPC::setExternalPowerPreSplitBudget` at `9fecb38–b40` also just returns zero.

**Downstream CPU decision.** `a000da8–dbc` passes `C+3228` to `CPULimiter::run` (`9fb2fa4`). `9fb301c–3030` loads C+30e0 and C+3100, copying the latter to CPU+24. `9fb30dc–30f0` can replace that reason with `0x31080005`. `9fb3144` stores the long-loop output at CPU+1c. `9fb3174` loads C+30e4 and `9fb31b8` stores the short-loop output at CPU+20. At `9fb31e8–3204`, `fcmp s0,s1`, `fcsel …,mi` and `csel …,mi` choose the short-loop reason from C+3104 when its output is lower, otherwise CPU+24. `str w8,[x19,#0x28]` puts the result at **C+3250**. `a00100c ldr w1,[x20,#0x3250]` feeds `a00101c bl cpu::DVFManager::setPowerLimit`. This is the best of these fields for CPU attribution. It still cannot prove the hardware honored that request.

### Remaining observed state and boundaries

* `getPackage1sPowerZoneMetric` (`9fb5a0c–5a30`) uses +50 with stride 8. +54 is its active byte (`9fb8aa0–8ab4`). Do not infer more valid indices from the stride. `updateMetrics` (`9fb74a0`, `9fb81c8–81dc`) updates +64. `getFilteredComponentPower` at `9fb5b54–5b5c` returns +68, with three floats at +68/+6c/+70 (`9fb8140–8158`).
* PI states +7c/+88 start at 1.0 (`9fb7144–714c`). Clamps and stores at `9fb8d98–8dc4` and `9fb931c–9348` give normalized outputs +8c/+90. `updateDynamicSplitter` (`9fb8720`) loads/stores time at +d0 (`9fb873c/8780`) and stores a float at +94 (`9fb888c`). Selector +c8 picks default, +98 or +b0 24-byte split configs (`getCurrentSplitConfig`, `9fb5aac–5b08`, init `9fb7158–7198`).
* +108 is the floor-active byte. +110 is the report timestamp (`reset/resetReports` at `9fb71a4–71b8`, `updateAccumulatorReports` at `9fb7418–746c` accounts for +54 and +108). Start clears +118…+21f and +220 at `9fe01d4–02a4`. `9fb8a4c–8a5c` and `9fb90c8–90d8` form **C+3221** for splitter context. The next known member at C+3228 bounds the span to 0x228 bytes. This is not a proven C++ sizeof. Unassigned gaps, tail storage and padding have no established write semantics. A runtime byte dump cannot establish C++ types or padding. There is no evidence for additional external slots there.

## 3. Binding and the IOService interface

Measured independently at three levels.

| Source | Result |
|---|---|
| Stock fileset `llvm-nm -ngU`, `nm -m` and member nlists | AppleT8132CLPC member header file offset `0x796760`, `LC_SYMTAB` offset 103843504, 2169 symbols. `LC_DYSYMTAB` has 850 locals, 790 external definitions and 529 undefined. 573 definitions start `__ZN4clpc`, 125 start `__ZNK4clpc`. CLPC accounts for 200 + 8, PackageLimiter for 62 including its constant. `__ZN4clpc5_clpcE` is external S in `(__DATA,__common)`, not an undefined common symbol. |
| KDK `System/Library/Extensions/AppleT8132CLPC.kext/Contents/MacOS/AppleT8132CLPC` | The 790 names from `llvm-nm -arch arm64e -gU` match the 790 member definitions as sets. No `LC_DYLD_EXPORTS_TRIE` command in the embedded member. `llvm-objdump --macho --exports-trie` on the standalone kext has no entries. No `OSBundleCompatibleVersion` found in its KDK Info.plist or stock prelink metadata. A global nlist definition alone is insufficient to establish a loadable dependency. |
| `com.apple.kernel` member at file offset `0x8000` and KDK `System/Library/Kernels/kernel.release.t8132` | 6956 external definitions in the embedded kernel, zero CLPC methods. KDK kernel `llvm-nm -gU` also has none. Parsed `__LINKINFO,__symbolsets` (KDK file offset 14155776, size `0x50a14`, binary plist `SymbolsSets`). No `clpc`, `CLPC`, `ApplePPM` or `PPMBatteryModel` in any set, including private and unsupported. |

The nine sets have 878 BSD, 2544 IOKit, 1020 libkern, 75 Mach, 10 DSEP, 266 unsupported, 1913 private, 0 KASAN and 0 KCOV records. Exact driver names are in the appendix. **No direct CLPC imports are established for a KPI-only kext.** This includes all setters, getters and the global. A read-only probe cannot fix a missing import at runtime. Direct driver dependency resolution has not been tested.

The following exact names **are** in the indicated sets. These are possible imports, not a guarantee of matching or runtime availability.

```text
com.apple.kpi.iokit
__ZN9IOService15serviceMatchingEPKcP12OSDictionary
__ZN9IOService22waitForMatchingServiceEP12OSDictionaryy
__ZN9IOService20callPlatformFunctionEPK8OSSymbolbPvS3_S3_S3_
com.apple.kpi.libkern
__ZN8OSSymbol11withCStringEPKc
_lck_mtx_lock
_lck_mtx_unlock
_lck_rw_lock_shared
_lck_rw_lock_exclusive
```

### Kernel budget callback

Measured `AppleCLPC::callPlatformFunction` (`9fe12bc`, vtable slot `8394390`) implements a private protocol behind the public virtual call. `9fe26b4–26c4` interns `779ae82` (`setBudgetToKernelClientFunction`) via `a016e40` and stores it at `cd97b88`. `9fe142c–1438` loads that slot and compares symbol identity. The receiver is S. Use the normal virtual interface, never call a raw address. The observed Apple sender `ApplePPMKernelClient::setBudgetWithValue(void*,unsigned,unsigned)` (`9c82724`) loads its service at +10 and moves its first argument to x5 (`9c82754–75c`). `9c83c1c–3c2c` interns the identical string at `76f1ba7` into `cd55dd8`. `9c82898–28d0` loads that key into x1, sets wait=false, x3=null, x4/x6 to scalar addresses, and calls the service vtable slot +6e8. Slots are relative to the vtable address point, after the two header words.

```asm
9fe156c  cbz x5, 0x9fe1598            // third void* parameter
9fe1570  mov x1, x5
9fe1574  mov w2, #2                   // PowerInterface
9fe1578  bl  0x9fe15dc                // AppleCLPC::setPowerBudgets
9fe1598  cbz x4, 0x9fe15cc            // alternate, no batch
9fe159c  cbz x19, 0x9fe15cc           // x19 saved x6 at 9fe13f8
9fe15a0  ldr w1, [x4]
9fe15b0  mov w2, #0
9fe15b4  bl  0x9fec23c                // CLPC::setUPOAvoidanceBudget
9fe15b8  ldr w1, [x19]
9fe15c0  mov w2, #1
9fe15c4  bl  0x9fec23c
```

The null-batch route updates **two** timescales, including the separate instantaneous path. It is not a single package-field setter. Non-null x5 supplies a kernel-resident `PowerBudgetUpdates` object, not serialized userspace data. The observed receiver borrows the following data synchronously. No capacity checks for an arbitrary caller were established.

| Structure | Fields consumed | Evidence |
|---|---|---|
| Updates | +0 plain pointer to array, +8 u32 count. PPM also writes client byte +c. | `9fe15e0`, `9fe1618`, `9fe17b8`. Sender `9c70978–97c`, `9c70a88–a8c`. |
| Update, stride 0x18 | +0 u8 timescale 0 instantaneous, 1 short, 2 long. +8 plain pointer to records, +10 u32 count. | `9fe161c–164c` multiplies index by 3 then 8 and skips >2. `9c947cc–47f0` builds the same fields. |
| PowerBudget, stride 8 | +0 u32 mW, +4 u32 kind | `9fe1650–1668`, `9fe1750–175c`. Sender `9c94688–46a0`. |

`AppleCLPC::setPowerBudgets` dispatches these decimal kinds. Unsupported combinations may still return success (`9fe17a8–17e4`, `9fe15c8`).

| Kind | Call site → CLPC method | Effect in this build |
|---|---|---|
| 1 | 9fe1748 → 9fec14c setSlowThermalBudget | 1 s, reason 3200000d from 9fe1740–44 |
| 2 | 9fe16d4 → 9fec1c8 setHotInPocketBudget | 1 s |
| 3 | 9fe175c → 9fec23c setUPOAvoidanceBudget | `9fec270–280` selects timescale. 1 → C+3020 at 9fec2ec, 2 → C+3008 at 9fec314. 0 stores outside L at 9fec294. |
| 5, 9 | 9fe1704 → 9fec5c0 setDiscretionaryBudget, 9fe17a4 → 9fec5fc setBackgroundPowerBudget | 1 s only. Stores outside L at 9fec5e8/5f4 and 9fec624/630. |
| 6, 7, 8 | 9fe1784 → 9fec638 setHeatPipeBudget, 9fe1728 → 9fec6ac setCameraFloor, 9fe1770 → 9fec768 setVoltageRegulatorBudget | Short, long floor, short respectively. Timescale checks 9fec63c/6b0/76c, stores 9fec690/700/7c0. |
| 18 | 9fe16a8 → 9fec7dc setDRAMTempBudget | `9fec808–818` splits by timescale. Instantaneous stores C+303c at 9fec830, short stores C+302c at 9fec890, long stores C+3010 at 9fec8cc. |

There is no case in this switch for Sustainable, LPM, Contextual or PowerPreSplit. `9fe16dc–16e8` skips kind 4. In particular **do not equate this kind space with selector 8's enum**. The design consequence is that an exported virtual call could reach UPO setters without a CLPC import or a raw static write by the caller. This does not establish a safe value, a stable API, a query operation or a way to restore the previous policy.

## 4. PPM and the optional 4RC model

**Live observation.** `ioreg -r -d1 -l -c ApplePassthroughPPM` reports `UseLpemData = 0`, `EnableBatteryModelToSafeHarborFallback = 65536` and `PmaxOCV = 0`. The first is significant because the passthrough factory tests its source byte. A registered PPM service or the presence of the 4RC methods does not establish a live model.

### Heap chain

The three relevant PPM driver definitions in the stock fileset are

```text
9c651e4 __ZN8ApplePPM26getSystemCapabilityMonitorEhh
9c61b6c __ZN42ApplePassthroughPPMSystemCapabilityMonitor21createPPMBatteryModelEv
9c9e6dc __ZN23ApplePPMBatteryModel4RC17capToMaxPmaxPowerEv
```

Let P be that service, M a monitor, B the optional model, and R its current parameter block. The following is a read specification, not a sequence of function calls. All three pointer loads are ordinary 64-bit loads. No PAC operation on these fields is visible. Do not mask, strip or re-sign them. Null ends that path.

```text
packs = u8(P+0x3252)      banks = u8(P+0x3253)
M = ptr(P + 0xa8 + 0x18*pack + 8*bank)
B = ptr(M + 0x1b8)        conditional on monitor configuration
R = ptr(B + 0xa5a8)       constructor points into B at +0x34
ceiling = f32(R + 0x4a0)
```

1. `ApplePassthroughPPM::start` (`9c7bcfc`) itself uses (0,0) at `9c7bdd0–bddc`. `ApplePPM::getSystemCapabilityMonitor` (`9c651e4`) adds 0x3000, loads bytes +252/+253, bounds checks both, then `add x8,x0,#0xa8`, `mov w9,#0x18`, `umull`, `add`, `9c65220 ldr x0,[x10,w2,uxtw #3]`. Invalid indices/null go to cold branches. `initLocal` (`9c659d8`, `9c65be8–5c44`) checks supplied counts 1…2 and 1…3. `9c65c5c–5ca0` constructs the matrix through vslot +898 (`82c1fc0 → 9c7be60`) and stores each pointer. `ApplePassthroughPPM::createSystemCapabilityMonitor` calls `ApplePassthroughPPMSystemCapabilityMonitor::withParent` at `9c7be70 → 9c61a10`.
2. `9c61a5c–a74` installs the signed monitor vptr and `9c61aa8–ac8` calls slot +138 (`82be640 → 9c84094`, `ApplePPMCPMSSystemCapabilityMonitor::initWithParent`). `9c840e4–410c` reads `cpms-use-lpem-data` (`76fc880`) and, if present, stores the result of equality with 1 to M+2b1. `9c84110–4138` calls base init via `82c4e80 → 9c952c8`. Base init stores P at M+28 and pack/bank at M+219/+21a (`9c952f0–2f8`). At `9c95324–5344` it authenticates the **vptr**, calls slot +148 (`82be650 → 9c61b6c`) and executes `str x0,[x19,#0x1b8]`.
3. `ApplePassthroughPPMSystemCapabilityMonitor::createPPMBatteryModel` at `9c61b80–b84` executes `ldrb w8,[x0,#0x2b1]`, `tbz w8,#0,9c61c30`. Clear returns null (`mov x19,#0`, `mov x0,x19`). Set takes allocation/zeroing and base construction at `9c61b88–ba8`, then signs and stores the 4RC vptr from `__ZTV23ApplePPMBatteryModel4RC` at `82c5308` plus 0x10 (`9c61bac–bc4`). `9c841bc–4210` publishes bit 0 as 65536 or 0 under `UseLpemData` (`76fc8ca`) on P. `9c848d8–48dc` explicitly skips model parameter setup if M+1b8 is null. **Inference** from the live zero is that B is likely absent. A shared service property is not per-monitor evidence. Check each M separately.
4. `ApplePPMBatteryModel::ApplePPMBatteryModel` (`9c9d030`) forms x20=B+0xa1e0 at `9c9d04c–054`, x21=B+0x34 via `9c9d09c–0a0 mov x21,x19 / str q0,[x21,#0x34]!`, then `9c9d630 str x21,[x20,#0x3c8]`. Thus the initial field aliases **B+0x4d4**. `9c9d058` forms x22=B+0x4a8. `9c9d26c–274` copies 16 bytes from `76f1360` to x22+0x24. The lane at `76f1368` is **15.0f**. This is a constructor default only. Check R rather than assuming the alias persists.
5. The DT lookup at `9c8491c–930` uses `76fcb39` (`model-param-max-pmax-power`) and `ApplePPM::getDTProperty` (`9c692b0`). On success, `9c84938–954` does `ucvtf d0,w8,#16`, `fcvt s0,d0`, loads B at M+1b8, forms B+a5a8, loads R and stores `s0` at R+4a0. Thus the DT source is unsigned 16.16 and the in-memory ceiling is binary32. Do not assume it uses CLPC's sentinel.

Measured `ApplePPMBatteryModel4RC::capToMaxPmaxPower` (`9c9e6dc`) sets x9=B+a638 and x10=*(B+a5a8), then runs four iterations (`9c9e6e0–718`).

```asm
9c9e6fc  ldr   s0, [x9,x8,lsl #2]
9c9e700  ldr   s1, [x10,#0x4a0]
9c9e704  fcmp  s0, s1
9c9e708  fcsel s0, s0, s1, mi
9c9e70c  str   s0, [x9,x8,lsl #2]
```

`stepBatteryModel` (`9c8be20`, `9c8c280–c290`) passes B to `ApplePPMBatteryModel::runBatteryModelMain` (`9c9e274`). `9c9e298–29c` sets x19=B, x22=B+a000. `9c9e4d4–4e0` skips this path if bit 0 at B+a653 is set or B+a652 is clear. `9c9e540–554` calls `savePmaxStates` via +110, then `9c9e578–58c` calls +118 (`82c5430 → 9c9e6dc`). `calculatePmaxCurrentLimit` is a separate slot +b8 (`82c53d0 → 9c9e7e4`). A clipped output does not by itself identify an SMC limit.

## 5. Userspace routes

### AppleCLPCUserClient

`AppleCLPC::newUserClient` (`9fe1bc8–1bf8`) rejects a null task and delegates. `AppleCLPCUserClient::start` safe-casts the provider and stores S at user client +d8 (`9fe2990–29a8`). This is not a pointer to C.

Measured `initWithTask` at `9fe2a08` uses `IOTaskHasEntitlement` (`a016a70 → 8395fb0 → c5c4b18`) and `IOUserClient::clientHasPrivilege` (`a016cd0 → 83960e0 → c5852a8`).

| Byte | Test, exact string | String VA | Call → byte store |
|---|---|---|---|
| e0 | `com.apple.private.clpc.analysis` | 779c8e1 | 9fe2a44 → 2a50 |
| e1 | `com.apple.private.clpc.policy` | 779c901 | 9fe2a60 → 2a6c |
| e2 | `com.apple.private.clpc.reporting` | 779c91f | 9fe2a7c → 2a88 |
| e4 | privilege `root`, return equal to zero | 779c848 | 9fe2a98 → 2aa4 |
| e5 | `com.apple.private.clpc.seeding` | 779c940 | 9fe2ab4 → 2ac0 |

+e3 is read by `hasInternalAccess` at `9fe2ca4`. No selector in the measured table uses access code 5, which would test it. `externalMethod` (`9fe2b5c`) bounds-checks selectors against 10 and loads a byte at `779f268` (`9fe2b60–74`). Required codes in order are `02 01 03 00 03 04 06 03 03 07 03`. Code 1 passes at `9fe2bac–bb0`, 2 tests e4 and e0 (`9fe2c0c–18`), 3 tests e4 then e1 (`9fe2bc4–cc`, `9fe2be0–e8`), 4 tests e2 (`9fe2bec–f4`), 6 tests e4 and e5 (`9fe2bf8–c08`), 7 tests only e1 (`9fe2bd8–e8`). Code 0 falls through to denial `0xe00002c1` at `9fe2c64–6c`. `9fe2c1c–44` computes `83950f8 + 24*selector` and passes S as target. Counts below are scalar input → output. V means variable structure instead, with no scalars.

| Selector | Gate in this dispatch | I/O | Thunk | Observed operation |
|---|---|---|---|---|
| 0 | root + analysis | V → V | 9fe2cc8 | dictionary RPC, calls 9fe1bfc at 9fe2d84/2eb4 |
| 1 | no extra check | 0 → 1 | 9fe2efc | writes 3 at 9fe2f04–08 |
| 2 | root + policy | 3 → 0 | 9fe2f14 | set power budget, restricted kinds |
| 3 | denied | 3 → 1 | 9fe2f7c | unreachable success stub |
| 4 | root + policy | 6 → 1 | 9fe2f88 | system policy, 9fe2fe0 → 9fe22e0 |
| 5 | reporting | 0 → 4 | 9fe3014 | 32 constant bytes from 779f273, 9fe3018–3028 |
| 6 | root + seeding | 0 → V | 9fe3034 | 9fe307c → 9fe2534 get seeding info |
| 7 | root + policy | 0 → V | 9fe30a4 | 9fe30ec → 9fe257c get LPGM info |
| 8 | root + policy | 3 → 0 | 9fe3114 | set budget with reason, restricted kinds |
| 9 | policy | 6 → 1 | 9fe31a4 | 9fe31fc → 9fe24f4 user policy, camera handlers unsupported at 9ff5cd8/5ce8 |
| 10 | root + policy | 1 → 0 | 9fe3230 | 9fe3270 → 9fe25c4 set trial ID |

**Selector 2** reads three u64 scalars in order `(mW, kind, timescale)`. `9fe2f28–38` loads the second and uses `cmp #9`, `ccmp #5,#4,ne`, `b.ne` to reject everything except 9 and 5. `9fe2f50–64` passes them to `handleSetPowerBudgetMethod` at `9fe20ec`. `9fe2120 stp w1,w2,[x29,#-8]` and `9fe2124 strb w3,[sp,#0x10]` truncate the fields and build one record, interface 1. Only timescale 2 actually reaches the stores for discretionary (5) or background (9). `9fe2134` returns success unconditionally after dispatch. No UPO or package LPM write.

**Selector 8** reads `(mW, kind, reason)`. `9fe312c–314c` requires kind ≤12 and a set bit in `0x1030`, allowing only **4, 5, 12**. `9fe3188 → 9fe2144` enters `handleSetPowerBudgetWithReasonCodeMethod`. `9fe216c–2174` rejects high bits in the other two arguments. Kind 4 → discretionary at `9fe2270`, 5 → background at `9fe21e0`, both 1 s. Kind 12 → `9fe2208` calls the PowerPreSplit stub and returns `0xe00002c7` via `9fe220c–221c`. The inner cases for 3 and 9–11 cannot be reached through this thunk.

**Selector 4** changes modes indirectly. `9fe2fb8–2fe0` loads the policy ID, flags and four auxiliary u64s. Flags bit 0 selects get when set, bit 1 supplies the boolean, and `9fe2fe8–2ff4` returns the resulting bit. `9fe22e4–230c` indexes the signed jump table at `9fe24c8` by ID−1 relative to `9fe2304`. IDs 1, 3, 4, 7, 8 select LPM, Sustainable, HotInPocket, Contextual and IntelligentBatteryLife respectively. For ID 3, `9fe2358–236c` and `9fe243c–244c` call get/set. `9ff5b38–5b7c` stores 0, 1 or 2 at C+35a8 according to the boolean and auxiliary word 0 bit 0. ID 4's setter writes C+3004 and clears C+304b (`9ff5a18–5a40`). Contextual and IntelligentBatteryLife are unsupported (`9ff5c98–5cd4`). Mode access is not arbitrary watt control.

### Selector 0 input and output

The descriptor path loads input/output descriptors at argument offsets +40/+68 (`9fe2d14–2d70`). The inline path uses input +30 and size +38 (`9fe2e24–38`), output +58 and size +60 (`9fe2e48–58`, `9fe2ebc–ef4`). `AppleCLPC::handleUserClientMethod` obtains bytes and length (`9fe1d5c–1db8`), then `9fe1dbc bl a016ac0` resolves via `8395fd8` to `OSUnserializeXML(char const*,unsigned long,OSString**)` at `c4a5904`. `9fe1dc4–dd4` checks OSDictionary via `8396470` and safeMetaCast. `9fe1de8` calls `CLPC::handleUserClientMethod(OSDictionary*,int&)` at `9fecc54`.

The request is an IOKit-serialized dictionary with `method` (`779d49d`) and method-specific `params` (`779d4a4`). The method can be an OSNumber (`9feccbc–cd04`, metaclass via `8396490`) or OSString (`9fecd88–cd9c`, `8396498`). Numeric IDs 1…25 use the signed table `9fed7b0` relative to `9fecd54` (`9fecd30–5c`). Examples include 1 version, 2 status, 4 getProperties, 5 setProperties, 6 getPerfMap, 19 threadGroupPowerLimit, 25 getPowerInfo. Branches at `9fece24`, `9feceb0`, `9fecfe4`, `9fed06c`, `9fecd84`, `9fed64c`, `9fed7a8`. The latter two are thread-group control and a read respectively. No direct package-budget push was identified here. Do not equate method 5 with selector 2 or infer that private property setters accept arbitrary budget names.

A useful read-only example in the OSUnserializeXML grammar is `<dict><key>method</key><string>getPowerInfo</string></dict>`. The key string at `779e210` is used by `9fed73c–778`. `9fed780–7a8` passes the numeric-vs-string flag to `clientGetPowerInfo`. `9ff3880–38bc` locks C+60, reads C+3078 and C+3084, scales by 1000, rounds via `a017220 → 8396388 → _roundf`, converts to u32 and unlocks. The string branch (`9ff396c–39f4`) uses `package_target_1s` and `package_target_100ms` (`779d9c8/9da`). These are **filtered PI targets**, not raw minima, reason codes or the post-split outputs.

Numeric 25 takes the binary branch (`9ff3870–387c`, `9ff38c0–3960`). It appends a 0x28-byte header starting `clpcbin1` (`779f320`), then 0x18 bytes with the two u32 results at output +38/+3c. `write_response_header` writes length at +8 (`9ff5f44–48`). The outer handler checks OSData, minimum length 0x28 and magic `0x316e696263706c63` (`9fe1df8–1e80`), copies up to caller capacity (`9fe1eb4–1eec`), or uses OSSerialize (`9fe1ef4–1fb4`). The binary header is a **response** format. Neither example was submitted.

### ApplePPMUserClient can reach a separate producer

Measured `externalMethod` at `9c7e228–e284` uses `sMethods` at `82c2f00`, 56 entries of 24 bytes. `start` at `9c7e3f0` resolves `IOUserClient::copyClientEntitlement` via `9cb34d8 → 82c6ee0`. `9c7e458–48c` checks `com.apple.private.ppm.superclient` (`76f7056`) and sets +f8 on a non-null result. The fallback `com.apple.private.ppm.client` (`76fbcc6`, `9c7e490–4cc`) leaves +f8 clear. The following two setters test that byte. Merely opening the connection is insufficient.

* **6** is `sWatchPPMSetBudget` (`9c7c9d0–9d8`), a return-zero stub. **28** is `sSetPowerBudget` (`9c7d0d8`, `9c7d138–14c` via `82c2d30 → 9c7fde8`). Structure input exactly 17 bytes, no scalar or output. `9c7fe3c–e88` checks +f8, ID ≤26 at byte 0, count ≤3 at byte 1 and timescale <3 in each five-byte entry. `9c7fe9c–eb8` calls `isClientRegistered` via `82c2108 → 9c7c508` and rejects count zero. `9c7fed0–ff0c` calls `ApplePPMCPMS::setPowerBudget` via `82c2080 → 9c71e9c`. This is a conditional route to UPO.
* **35** is `sSetDetailedThermalBudgets` (`9c7d564`, `9c7d5c4–5d8` via `82c2d70 → 9c8068c`), structure input 648 bytes. `9c806e0–80748` checks +f8, count at +280 and records of stride 16. `9c80760–79c` dispatches via `82c2088 → 9c7204c`. `9c72078–c0` checks CPMS support and selects the gated function `9c72114`, which calls thermal policy at `9c72130` and budget resolution at `9c72168`. No general package override is established.

**Why selector 28 matters.** A non-null registered client at `P+3c80+0x48*id+8` takes `9c71f40–f68 → updateKernelClientLegacyPPMAdapter` at `9c708c4`. IDs selected by mask `0x01b00084` (`9c7092c–948`), including 2, enter the reason-based path. `9c70998` calls `assembleReasonBasedKernelBudgetStruct` (`9c945e4`). `9c9461c–628` uses packed entries beginning +2 and the timescale table `76f1218 = 00 01 02`. `9c94660–6a0` matches a timescale, reads an unaligned u32 at record +1, skips `0xffffffff` and emits `stp w16,w14,[x15]` with w14=3. This is precisely kind 3 in the kernel callback. `9c947bc–7f0` stores each update. `9c70a88–ac0` sends the batch through vslot +190 (`82c35f0 → 9c82724`). Section 3 follows it to CLPC. Thus an entitled helper has an indirect UPO path **if** registration and routing match. It has no demonstrated blanket control of the limiter.

**Verify the ID at runtime.** `edtNameToClientID` at `9c5b6e8–75c` maps `package` to 2 through table record `82bdc80`. CLPC's match callback `a0045bc` is registered for `ApplePPM` at `9fe880c–8850`. `a0045e4–634` copies 32 bytes from `8395748` with a pointer to `AppleCLPC` at +8 and count 1 at +10. It passes S through x6 (saved from refcon x1, `a0045dc`). `a004650–65c` stores the returned kernel client at C+20 and calls `sendPPMAdmissionCheck`. The name lookup is dynamic. Do not assume the initial 2 in this record proves the registered ID.

For a heap-only diagnostic, `getClientPropertiesArrayIndex` (`9c67568–6763c`) walks `P+104+i*0x1a4`, compares the 16-byte name at +1 and index at +18. Bound the count by `ApplePPM::clientCount` (`9c64f58 ldr w0,[x0,#0x323c]`) and the table extent before +323c. `processClientRegistration` (`9c747a8–7e4`, `9c7486c`, `9c748a0`) uses the matched record's byte 0 as ID. Confirm bit 0 at `P+3c80+id*0x48`, ID ≤26, and the +8 client pointer (`9c7c50c–530`, `9c72748–768`). `ApplePPMKernelClient::withParentAndClient` saves its IOService at client+10 (`9c8249c`, `9c82524`). Compare to S by identity. This verifies the actual recipient without invoking any setter. Do not follow an unverified or stale client.

**Scope.** AMFI is reported on. These are driver checks, not a way to obtain private entitlements. No ad-hoc entitlement acceptance, task sandbox clearance, successful connection or AMFI-off behavior is assumed. The earlier helper experiment in the project notes concerned PPM properties.

## 6. Serialization, ownership and diagnostics

### What the instructions guarantee

* **Sampler mutex.** Timer and soft-interrupt callbacks (`a0046d4–6f8`) materialize C and branch to `CLPC::timerInterruptHandler` (`a003d20`). `a003d3c–44` saves this, adds 0x60 and calls `a0170a0` (slot `83962c8`, `_lck_mtx_lock`). The sample branch calls `sampleMain` at `a003dac → 9ffe060`, which calls `samplePowerAndThermals` at `9ffe158`. `a003db0–dc4` unlocks C+60 via `a0170b0` (slot `83962d0`, `_lck_mtx_unlock`). `clientGetPowerInfo` takes the same mutex. A workloop or timer owned by another kext does not imply ownership of this lock.
* **Cache protocol.** `setExternal1sUPOAvoidanceBudget` (`9fb5568–5588`) subtracts floats, calls `_fabsf` via `a016f80/8396238`, compares to `779ea40` (binary32 `0x3727c5ac`, about 1e-5), skips small deltas, otherwise `str s8,[x19,#8]` then `stlurb wzr,[x19,#0x4b]`. Short UPO similarly clears +4c at `9fb5738`. The clears are release stores. `update1s` (`9fb8b60–78`) and `update100ms` (`9fb90f0–910c`) use acquire byte exchanges, `swpab` of 1, **reusing** the cached pair when old bit 0 was set. They do not spin, block or grant ownership. `__ZN4clpc27assume_cpms_budgets_updatedE` at `cd8914e` has image byte 1. Its bit 0 bypasses the exchange and forces recomputation (`9fb8b50–5c`, `9fb90e0–ec`). `9fdf504–518` passes the byte to `PE_parse_boot_argn` with key `clpc-assume-new-budgets` at `779c5de`. The image initial value is not a live read.
* **No universal writer lock proven.** `9fe156c–15dc` and the batch switch above show no local acquisition of C+60. `9fec258–25c` forms C+304b. `9fec2ec–2f0` stores short UPO then clears the following byte, `9fec314–318` stores long UPO then clears the first. The timer lock serializes the sampler, but does not establish exclusion against all producers. Even a reason word can be stored after a release clear. No direct branch to the standalone external package setters was found in the CLPC text scan. The inline stores are enough to invalidate an assumption that intercepting those functions controls every update.
* **Additional writers.** `sendPPMAdmissionCheck` (`9ffa88c`) consumes a successful admission result at `9ffa940–954`, calls timescale 0 UPO and independently stages short UPO at `9ffa958–994`. `sleepWakeRequestPPMBudgetHandler` (`a003f08`, `a003f20–50`) does this under C+60. `handleSetLowPowerMode` (`9ff58cc–5974`) writes C+35da and C+2fa4. `setLowPowerModeBudget` (`9fec59c–5bc`) also stages C+2fa4. `a000d04–d7c` conditionally substitutes a value and updates L+1c immediately **before** `run`. `a0009c0/a000a60` establish x26=C+304c for the release clear. `9fb56e0–6f0` returns raw L+1c plus the product of two `CLPC::properties` floats (+9c, +a0 relative to `cd89150`). `9fb9110–9148` uses the same adjustment only if +38 is below the epsilon.
* **Sustainable is derived.** `a000cc0–d00` converts C+35a8 values 0/1/2 to false/true/`is1sLoopConstrained` (compares L+8c to `779eb64`, about 0.999, at `9fba1f4–20c`). It writes sp+1f2, i.e. sample+1c2 since `a000d84` passes sp+30. On recompute `9fb8c44–8c80` selects 128.0f if disabled, otherwise properties+74 if C+35e8 equals 1, else properties+6c. It may store the result at L+0c and clear +4b, then compares the newly calculated register s11 at `9fb8c88–ca0`. Overwriting +0c between samples cannot force this comparison.
* **Model lock.** `9c9d820–828` allocates an IORWLock via `9cb32a8/82c6dc8` and stores it at B+8. `lockRCRWLockForWrite`, `lockRCRWLockForRead` and `unlockRCRWLock` at `9c9cf70/9c9cf9c/9c9cfc8` load this pointer and reach `9cb32e8/32c8/32d8` (slots `82c6de8/dd8/de0`, exclusive/shared/done). `updateRCParamsInMemoryWRdcOnly` takes exclusive at `9c9da90` and drops it at `9c9db84`. `runBatteryModelMain` obtains shared at `9c9e4e4–4e8`, calls the cap and drops it at `9c9e594`. A shared lock protects parameter reads against that writer, but other shared holders can still update outputs. It does not guard the lifetime of B. The IOKit set contains `_IORWLockRead`, `_IORWLockWrite` and `_IORWLockUnlock`. Do not mix lock families or use the raw unsupported `_lck_rw_done` import.

### Proposed diagnostic acceptance criteria

1. Require matching build, driver identities and a retained live service. On termination, detach or sleep, stop and drain callbacks before releasing references. Revalidate on wake. Use a thread-context timer on a private workloop for observation only. Record monotonic timestamps, skipped samples and raw bit patterns, not addresses. Never log or allocate while holding a driver lock. Do not acquire both driver locks together or invoke platform functions under either.
2. **Within the heap-only boundary**, verify the PPM recipient by the registration checks in §5 and count each pack/bank. Validate M+28 against P, M+219/+21a against the indices and log M+2b1 bit 0 and whether M+1b8 is null. A clear flag and null pointer are a complete negative result for that monitor. Abort dereferencing on inconsistency or uncertain lifetime. If present and lifetime is secured, check B+8, then under shared protection confirm R equals B+34 before reading R+4a0. Record B+a652/+a653 bit 0 and the four f32 words B+a638…a644 as potentially changing observations. The live ceiling cannot be inferred from registry defaults or a throughput plateau.
3. **Conditional CLPC readout.** The current kext rules do not supply C. If an authorized diagnostic context independently provides typed read access to C and its lifetime, validate the ready bit and C+18 == S. Under sampler serialization snapshot both sets of raw inputs, companion reasons and flags, cache pairs, PI inputs/targets, +8c/+90, +d8…+f4, +100/+104, +108 and +110. Include C+2fa4, C+35a8, C+35e8, CPU+1c/+20/+24/+28 and the cache-policy byte. The downstream cross-check is `C+6198+30`. `a001010–101c` passes C+6198 to `DVFManager::setPowerLimit` (`9fc1e70`), which saves w1 at `9fc1e8c` and compares/stores the reason at `9fc1ef8–1f10`. Repeat input reads around each snapshot and mark changes as races. Matching reads do not exclude an intervening change. Without such access, report the reason as unavailable. Selector 0 method 25 is only a target proxy.
4. Compare idle, initial burst, sustained and recovery samples from an independently authorized workload. A 20–50 ms **observation** interval would sample more often than 100 ms. Measure distinct sampler timestamps rather than assuming periodic pushes. Attribute UPO only if `31000002` wins the relevant loop and propagates toward the CPU. Correlate with the CPU output and throughput. No CPU test, policy change or override was performed here.

### Restoration contract and stop condition

No original live budget words were obtained. No values were changed. For any future authorized experiment, save the exact raw 32-bit value of every affected input from §2 and the paired +14/+18/+34 reason where applicable, plus the original producer value, mode and timescale. For UPO the two package originals are L+08 and L+20. Keep their timescales separate. A null-batch call also affects instantaneous policy outside L, so the two words alone cannot undo it. Preserve raw L+1c separately from the adjusted getter. A mode boolean cannot reconstruct the full C+35a8 mode. For the optional model preserve the specific monitor identity, B/R identity and exact R+4a0 word, never an assumed 15.0 or 128.0.

**Do not replay cached minima, reason outputs, timestamps, PI history or guard bytes.** Replaying stale policy after a newer producer update is not restoration. A reversible design would need ownership or cooperation from the producer, a current original value for each input, the same serialized update path, and verified readback after stopping and draining the timer. If the owner changed, defer to it. A faster timer supplies none of those guarantees. There is no verified safe periodic writer under the stated constraints.

## Appendix — exact Mach-O names

These are stock **driver external definitions**, with the leading Mach-O underscore preserved. They are not a list of approved imports. Search by address or stem. The first group includes the global, all 62 PackageLimiter definitions and all direct `clpc::CLPC` definitions. The second covers the remaining namespace definitions and both CLPC vtables. The final group covers the remaining driver externals including the IOService and user-client thunks' named targets. Each address uses the same prefix convention as above.

<details>
<summary>CLPC, _clpc and PackageLimiter (271)</summary>

```text
779eb78 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE14kUnconstrainedE
9fb5470 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE30setExternal1sSlowThermalBudgetEfNS_6shared6report8LostPerf10ReasonCodeE
9fb54d4 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE30getExternal1sSlowThermalBudgetEv
9fb54e0 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE30setExternal1sHotInPocketBudgetEf
9fb553c __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE30getExternal1sHotInPocketBudgetEv
9fb5548 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE31setExternal1sUPOAvoidanceBudgetEf
9fb55a4 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE31getExternal1sUPOAvoidanceBudgetEv
9fb55b0 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE34setExternal1sSustainableModeBudgetEf
9fb560c __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE34getExternal1sSustainableModeBudgetEv
9fb5618 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE41setExternal100msContextualPowerModeBudgetEf
9fb5674 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE41getExternal100msContextualPowerModeBudgetEv
9fb5680 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE34setExternal100msLowPowerModeBudgetEf
9fb56dc __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE34getExternal100msLowPowerModeBudgetEv
9fb56f8 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE34setExternal100msUPOAvoidanceBudgetEf
9fb5754 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE34getExternal100msUPOAvoidanceBudgetEv
9fb5760 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE30setExternal100msHeatPipeBudgetEf
9fb57bc __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE30getExternal100msHeatPipeBudgetEv
9fb57c8 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE38setExternal100msVoltageRegulatorBudgetEf
9fb5824 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE38getExternal100msVoltageRegulatorBudgetEv
9fb5830 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE30setExternal100msDRAMTempBudgetEfNS_6shared6report8LostPerf10ReasonCodeE
9fb5894 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE30getExternal100msDRAMTempBudgetEv
9fb58a0 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE35setExternal100msPowerPreSplitBudgetEfNS_6shared6report8LostPerf10ReasonCodeE
9fb58ac __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE35getExternal100msPowerPreSplitBudgetEv
9fb58b8 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE41getExternal100msPowerPreSplitBudgetReasonEv
9fb58c8 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE27setExternal1sDRAMTempBudgetEfNS_6shared6report8LostPerf10ReasonCodeE
9fb592c __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE27getExternal1sDRAMTempBudgetEv
9fb5938 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE30setInstantaneousDRAMTempBudgetEf
9fb5944 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE30getInstantaneousDRAMTempBudgetEv
9fb5950 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE24setExternal1sCameraFloorEf
9fb5a00 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE24getExternal1sCameraFloorEv
9fb5a0c __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE27getPackage1sPowerZoneMetricEj
9fb5a34 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE29getPackage1sPowerLimiterInputEv
9fb5a40 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE30getPackage1sPowerLimiterTargetEv
9fb5a4c __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE23getPackage1sPowerTargetEv
9fb5a58 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE32getPackage100msPowerLimiterInputEv
9fb5a64 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE33getPackage100msPowerLimiterTargetEv
9fb5a70 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE26getPackage100msPowerTargetEv
9fb5a7c __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE29getPackage1sPowerTargetReasonEv
9fb5a88 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE32getPackage100msPowerTargetReasonEv
9fb5a94 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE19getCPU1sPowerTargetEv
9fb5aa0 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE22getCPU100msPowerTargetEv
9fb5aac __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE21getCurrentSplitConfigEv
9fb5b0c __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE19getGPU1sPowerTargetEv
9fb5b18 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE25getGPU1sPowerTargetReasonEv
9fb5b24 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE22getGPU100msPowerTargetEv
9fb5b30 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE28getGPU100msPowerTargetReasonEv
9fb5b3c __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE19getANE1sPowerTargetEv
9fb5b48 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE22getANE100msPowerTargetEv
9fb5b54 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE25getFilteredComponentPowerEv
9fb5b60 __ZNK4clpc5power14PackageLimiterINS0_11T8132ConfigEE12copyAsObjectEb
9fb7140 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE4initEv
9fb71a4 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE5resetEy
9fb71b0 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE12resetReportsEy
9fb71bc __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE3runEyRNS_19SystemThermalSampleE
9fb7418 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE24updateAccumulatorReportsEy
9fb7470 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE13updateMetricsEyRNS_19SystemThermalSampleE
9fb8720 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE21updateDynamicSplitterEyRNS_19SystemThermalSampleE
9fb89d4 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE8update1sEyRNS_19SystemThermalSampleE
9fb9060 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE11update100msEyRNS_19SystemThermalSampleE
9fba158 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE24seedDynamicPowerSplitterEv
9fba1f4 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE19is1sLoopConstrainedEv
9fba210 __ZN4clpc5power14PackageLimiterINS0_11T8132ConfigEE22updateHistogramReportsEff
9fe3c74 __ZN4clpc4CLPC25requestClusterPowerStatesEyyyb
9fe3c7c __ZN4clpc4CLPC25requestClusterPowerStatesEy
9fe3c84 __ZN4clpc4CLPC32requestClusterPowerStatesForPerfEyy
9fe3c8c __ZN4clpc4CLPC34requestClusterPowerStatesForLimitsEyy
9fe3c94 __ZN4clpc4CLPC15cpuEventHandlerE9cpu_eventj
9fe3c9c __ZN4clpc4CLPC14disableClusterEj
9fe3ca4 __ZN4clpc4CLPC13enableClusterEj
9fe3cac __ZN4clpc4CLPC4initER12ApplePMGRNubR9AppleCLPCP10IOWorkLoop
9fe90d0 __ZN4clpc4CLPC13initReportingEv
9fe9c04 __ZN4clpc4CLPC14initPropertiesEv
9fe9cb4 __ZN4clpc4CLPC18findPropertyByNameEPK8OSSymbolb
9fea470 __ZN4clpc4CLPC5resetEv
9fea9f8 __ZN4clpc4CLPC6enableEb
9feb178 __ZN4clpc4CLPC24handleDashboardInterruptEj
9feb4f0 __ZN4clpc4CLPC23getFunctionForSignatureEj
9feb4fc __ZN4clpc4CLPC10systemWakeEv
9feb55c __ZN4clpc4CLPC13systemPowerOnEv
9feb610 __ZN4clpc4CLPC11systemSleepEv
9feb674 __ZN4clpc4CLPC13systemQuiesceEv
9feb698 __ZN4clpc4CLPC19getReportDimensionsER19IOReportChannelListRi
9feb794 __ZN4clpc4CLPC10findReportEyRPNS_10ReportNameERPNS_16LegacyReportNameERPKNS_13ReportActionsE
9feb864 __ZN4clpc4CLPC12updateReportER19IOReportChannelListRiR24IOBufferMemoryDescriptor
9febd44 __ZN4clpc4CLPC13setPropertiesEP12OSDictionaryb
9febe3c __ZN4clpc4CLPC13setPropertiesEP12OSDictionaryPNS_12PropertyNameEPKNS_14PropertySetterEmRNS_13PropertyFlagsE
9fec14c __ZN4clpc4CLPC20setSlowThermalBudgetEjNS_6shared9TimescaleENS_14PowerInterfaceENS1_6report8LostPerf10ReasonCodeE
9fec1c8 __ZN4clpc4CLPC20setHotInPocketBudgetEjNS_6shared9TimescaleE
9fec23c __ZN4clpc4CLPC21setUPOAvoidanceBudgetEjNS_6shared9TimescaleE
9fec59c __ZN4clpc4CLPC21setLowPowerModeBudgetEjNS_6shared9TimescaleE
9fec5c0 __ZN4clpc4CLPC22setDiscretionaryBudgetEjNS_6shared9TimescaleENS_14PowerInterfaceENS1_6report8LostPerf10ReasonCodeE
9fec5fc __ZN4clpc4CLPC24setBackgroundPowerBudgetEjNS_6shared9TimescaleENS_14PowerInterfaceENS1_6report8LostPerf10ReasonCodeE
9fec638 __ZN4clpc4CLPC17setHeatPipeBudgetEjNS_6shared9TimescaleE
9fec6ac __ZN4clpc4CLPC14setCameraFloorEjNS_6shared9TimescaleE
9fec768 __ZN4clpc4CLPC25setVoltageRegulatorBudgetEjNS_6shared9TimescaleE
9fec7dc __ZN4clpc4CLPC17setDRAMTempBudgetEjNS_6shared9TimescaleENS_14PowerInterfaceENS1_6report8LostPerf10ReasonCodeE
9fecb38 __ZN4clpc4CLPC30setExternalPowerPreSplitBudgetEjNS_6shared9TimescaleENS_14PowerInterfaceENS1_6report8LostPerf10ReasonCodeE
9fecb44 __ZN4clpc4CLPC18handlePMUInterruptEi
9fecc54 __ZN4clpc4CLPC22handleUserClientMethodEP12OSDictionaryRi
9fed814 __ZN4clpc4CLPC20clientGetVersionInfoEP8OSObjectbRi
9fedc04 __ZN4clpc4CLPC15clientGetStatusEP8OSObjectbRi
9fedfac __ZN4clpc4CLPC21clientGetCurrentStateEP8OSObjectbRi
9fedfc4 __ZN4clpc4CLPC19clientGetPropertiesEP8OSObjectbRi
9fee6cc __ZN4clpc4CLPC19clientSetPropertiesEP8OSObjectbRi
9fef040 __ZN4clpc4CLPC16clientGetPerfMapEP8OSObjectbRi
9ff0ac0 __ZN4clpc4CLPC17clientGetPowerMapEP8OSObjectbRi
9ff0ffc __ZN4clpc4CLPC23clientGetPerfDomainInfoEP8OSObjectbRi
9ff1360 __ZN4clpc4CLPC18clientGetDVFMTableEP8OSObjectbRi
9ff15d8 __ZN4clpc4CLPC17clientGetTopologyEP8OSObjectbRi
9ff1778 __ZN4clpc4CLPC19clientGetEdgeMatrixEbRi
9ff1bac __ZN4clpc4CLPC19clientSetEdgeMatrixEP8OSObjectRi
9ff1f20 __ZN4clpc4CLPC18clientGetDashboardEP8OSObjectbRi
9ff27cc __ZN4clpc4CLPC25clientWriteDashboardEntryEP8OSObjectbRi
9ff2a4c __ZN4clpc4CLPC22clientClampThreadGroupEP8OSObjectbRi
9ff2a64 __ZN4clpc4CLPC20clientGetThreadGroupEP8OSObjectbRi
9ff2a7c __ZN4clpc4CLPC22clientListThreadGroupsEP8OSObjectbRi
9ff3118 __ZN4clpc4CLPC24clientPreferThreadGroupsEP8OSObjectbRi
9ff3130 __ZN4clpc4CLPC27clientGetCurrentStateKTraceEP8OSObjectbRi
9ff3148 __ZN4clpc4CLPC12clientGetDPEEP8OSObjectbRi
9ff3160 __ZN4clpc4CLPC27clientThreadGroupPowerLimitEP8OSObjectRi
9ff359c __ZN4clpc4CLPC20clientGetCPUCoreMaskERi
9ff35b4 __ZN4clpc4CLPC20clientSetCPUCoreMaskEP8OSObjectRi
9ff35cc __ZN4clpc4CLPC22clientGetPerfBandTableEP8OSObjectbRi
9ff3840 __ZN4clpc4CLPC18clientGetPowerInfoEbRi
9ff3b10 __ZN4clpc4CLPC14initPropertiesEPNS_12PropertyNameEPKNS_14PropertySetterEm
9ff3dd8 __ZN4clpc4CLPC12copyPropertyEPK8OSSymbol
9ff3e7c __ZN4clpc4CLPC10startTraceEv
9ff49f0 __ZN4clpc4CLPC15dumpThreadGroupEj
9ff4aa4 __ZN4clpc4CLPC22setThreadGroupCPUFloorEyRf
9ff4ab0 __ZN4clpc4CLPC22getThreadGroupCPUFloorEy
9ff4abc __ZN4clpc4CLPC24setThreadGroupCPUCeilingEyRf
9ff4ac8 __ZN4clpc4CLPC24getThreadGroupCPUCeilingEy
9ff4ad4 __ZN4clpc4CLPC22setThreadGroupANEFloorEyRf
9ff4ae0 __ZN4clpc4CLPC22getThreadGroupANEFloorEy
9ff4aec __ZN4clpc4CLPC24setThreadGroupANECeilingEyRf
9ff4af8 __ZN4clpc4CLPC24getThreadGroupANECeilingEy
9ff4b04 __ZN4clpc4CLPC22clearThreadGroupClampsEv
9ff4b0c __ZN4clpc4CLPC24setThreadGroupPowerLimitEyb
9ff4c94 __ZNK4clpc4CLPC28cpuLimiterEffortForFrequencyEjRjNS_7fixed_tILi24EjNS_26NormalFixedPointCoversionsEEE
9ff4d1c __ZNK4clpc4CLPC35cpuClusterLimiterEffortForFrequencyEjRj
9ff4e34 __ZNK4clpc4CLPC36cpuWorkloadLimiterEffortForFrequencyENS_3cpu16ClusterPerfLevelERj
9ff4ee8 __ZNK4clpc4CLPC32cpuWorkloadLimiterEffortForStateENS_3cpu16ClusterPerfLevelEj
9ff4f00 __ZNK4clpc4CLPC25cpuPerfEffortForFrequencyENS_3cpu16ClusterPerfLevelERj
9ff4fdc __ZNK4clpc4CLPC29cpuOperatingStateForFrequencyEjRj
9ff5038 __ZNK4clpc4CLPC26getSharedANEHeadroomMetricEv
9ff5270 __ZN4clpc4CLPC41setCPUDynamicThreadGroupPreferenceControlEbb
9ff57a4 __ZNK4clpc4CLPC35getThreadGroupFixedPreferredClusterEv
9ff57e8 __ZN4clpc4CLPC29setCPUDynamicClusterPowerDownEb
9ff57f0 __ZN4clpc4CLPC25setCPUDynamicCoreRotationEb
9ff58ac __ZN4clpc4CLPC22disableClusterRotationEv
9ff58bc __ZN4clpc4CLPC29refreshMemoryThroughputConfigEv
9ff58c4 __ZN4clpc4CLPC29refreshFabricThroughputConfigEv
9ff58cc __ZN4clpc4CLPC21handleSetLowPowerModeERb
9ff5990 __ZN4clpc4CLPC21handleGetLowPowerModeERb
9ff59b0 __ZN4clpc4CLPC24handleSetHotInPocketModeERb
9ff5a5c __ZN4clpc4CLPC24handleGetHotInPocketModeERb
9ff5a7c __ZN4clpc4CLPC17handleSetGameModeERby
9ff5b00 __ZN4clpc4CLPC17handleGetGameModeERb
9ff5b20 __ZN4clpc4CLPC24handleSetSustainableModeERby
9ff5b90 __ZN4clpc4CLPC24handleGetSustainableModeERb
9ff5bac __ZN4clpc4CLPC17handleSetDockModeERb
9ff5bbc __ZN4clpc4CLPC17handleGetDockModeERb
9ff5bcc __ZN4clpc4CLPC20handleSetTaskingModeERb
9ff5c78 __ZN4clpc4CLPC20handleGetTaskingModeERb
9ff5c98 __ZN4clpc4CLPC28handleSetContextualPowerModeERby
9ff5ca8 __ZN4clpc4CLPC28handleGetContextualPowerModeERb
9ff5cb8 __ZN4clpc4CLPC35handleSetIntelligentBatteryLifeModeERby
9ff5cc8 __ZN4clpc4CLPC35handleGetIntelligentBatteryLifeModeERb
9ff5cd8 __ZN4clpc4CLPC19handleSetCameraModeERby
9ff5ce8 __ZN4clpc4CLPC19handleGetCameraModeERb
9ff5d08 __ZN4clpc4CLPC30handleSetDeviceOrientationModeEy
9ff5d58 __ZN4clpc4CLPC30handleGetDeviceOrientationModeERb
9ff5d74 __ZN4clpc4CLPC26handleSetDeviceThermalModeEy
9ff5d84 __ZN4clpc4CLPC26handleGetDeviceThermalModeERb
9ff5da0 __ZN4clpc4CLPC22handleSetAssistantModeERby
9ff5e9c __ZN4clpc4CLPC22handleGetAssistantModeERb
9ff5ebc __ZN4clpc4CLPC16handleSetTrialIDEy
9ff905c __ZN4clpc4CLPC20handleGetSeedingInfoERi
9ff94a4 __ZN4clpc4CLPC17handleGetLPGMInfoERi
9ff95f4 __ZN4clpc4CLPC11insertChainERNS_4tgrp20ThreadGroupContainerER11queue_entrybb
9ff9740 __ZN4clpc4CLPC17insertActiveChainERNS_4tgrp20ThreadGroupContainerE
9ff979c __ZN4clpc4CLPC15insertIdleChainERNS_4tgrp20ThreadGroupContainerE
9ff97b4 __ZN4clpc4CLPC11removeChainERNS_4tgrp20ThreadGroupContainerE
9ff9860 __ZN4clpc4CLPC14insertAllChainERNS_4tgrp20ThreadGroupContainerE
9ff9890 __ZN4clpc4CLPC14removeAllChainERNS_4tgrp20ThreadGroupContainerE
9ff98cc __ZN4clpc4CLPC20setPresentationGroupERNS_4tgrp20ThreadGroupContainerEy
9ff98f4 __ZN4clpc4CLPC15setStorageGroupERNS_4tgrp20ThreadGroupContainerE
9ff9900 __ZN4clpc4CLPC12setCLPCGroupERNS_4tgrp20ThreadGroupContainerE
9ff990c __ZN4clpc4CLPC20invalidateReferencesERNS_4tgrp20ThreadGroupContainerE
9ff994c __ZN4clpc4CLPC22addToPreferenceManagerERNS_4tgrp20ThreadGroupContainerE
9ff99b0 __ZN4clpc4CLPC27removeFromPreferenceManagerERNS_4tgrp20ThreadGroupContainerE
9ff9a38 __ZN4clpc4CLPC15getLowClusterIDEv
9ff9a48 __ZN4clpc4CLPC30updateLowClusterRecommendationERNS_4tgrp20ThreadGroupContainerE
9ff9a58 __ZN4clpc4CLPC17deinitThreadGroupERNS_4tgrp20ThreadGroupContainerE
9ff9a68 __ZN4clpc4CLPC16migrateCLPCGroupEj
9ff9a8c __ZN4clpc4CLPC37getStorageGroupQuantizedControlEffortEv
9ff9ab0 __ZN4clpc4CLPC33resetDynamicSplitterWorkloadStateEy
9ff9ad4 __ZN4clpc4CLPC39updateDynamicPowerSplitterWorkloadStateEyff
9ff9b5c __ZN4clpc4CLPC31getDynamicSplitterWorkloadStateEb
9ff9c14 __ZN4clpc4CLPC23getSlowControllerInputsEv
9ff9c28 __ZN4clpc4CLPC11submitEventERKNS_5EventEb
9ff9d34 __ZN4clpc4CLPC16invalidateEventsERKNS_4tgrp20ThreadGroupContainerE
9ff9d9c __ZN4clpc4CLPC15invalidateEventERNS_5EventERKNS_4tgrp20ThreadGroupContainerE
9ff9dd4 __ZN4clpc4CLPC13processEventsEv
9ff9e4c __ZN4clpc4CLPC12processEventERKNS_5EventE
9ff9e78 __ZN4clpc4CLPC30processWorkIntervalNotifyEventERKNS_5EventE
9ffa094 __ZN4clpc4CLPC37processWorkIntervalInstanceBoostEventERKNS_5EventE
9ffa84c __ZN4clpc4CLPC14lookupPTDEntryENS_13PTDIdentifierEjjRNS_4pmgr12PTDEntryInfoE
9ffa85c __ZN4clpc4CLPC12readPTDEntryERKNS_4pmgr12PTDEntryInfoERNS1_8PTDEntryEh
9ffa86c __ZN4clpc4CLPC12peekPTDEntryERKNS_4pmgr12PTDEntryInfoERNS1_8PTDEntryEh
9ffa87c __ZN4clpc4CLPC13writePTDEntryERKNS_4pmgr12PTDEntryInfoEyh
9ffa88c __ZN4clpc4CLPC21sendPPMAdmissionCheckEv
9ffa9b0 __ZN4clpc4CLPC14getGPUMaxPowerEv
9ffaa9c __ZN4clpc4CLPC22setGPUTargetsAndLimitsEv
9ffaf50 __ZN4clpc4CLPC18registerPerfDeviceEP9IOServiceS2_PN19IOPerfControlClient23PerfControllerInterface11DriverStateE
9ffb568 __ZN4clpc4CLPC20unregisterPerfDeviceEP9IOServiceS2_PN19IOPerfControlClient23PerfControllerInterface11DriverStateE
9ffb7c4 __ZN4clpc4CLPC23perfDeviceWorkCanSubmitEP9IOServicePN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS3_14WorkSubmitArgsE
9ffb8c8 __ZN4clpc4CLPC16aneWorkCanSubmitERNS_4tgrp18ThreadGroupVariantEPN19IOPerfControlClient14WorkSubmitArgsEj
9ffb98c __ZN4clpc4CLPC20perfDeviceWorkSubmitEP9IOServiceyPN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS3_14WorkSubmitArgsE
9ffbad4 __ZN4clpc4CLPC13aneWorkSubmitERNS_4tgrp18ThreadGroupVariantEyRN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS4_14WorkSubmitArgsE
9ffbec0 __ZN4clpc4CLPC13gpuWorkSubmitERNS_4tgrp18ThreadGroupVariantEyRN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS4_14WorkSubmitArgsE
9ffc030 __ZN4clpc4CLPC13msrWorkSubmitERNS_4tgrp18ThreadGroupVariantEyRN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS4_14WorkSubmitArgsE
9ffc148 __ZN4clpc4CLPC17storageWorkSubmitERNS_4tgrp18ThreadGroupVariantEyRN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS4_14WorkSubmitArgsE
9ffc230 __ZN4clpc4CLPC18keystoreWorkSubmitERNS_4tgrp18ThreadGroupVariantEyRN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS4_14WorkSubmitArgsE
9ffc2ac __ZN4clpc4CLPC19perfDeviceWorkBeginEP9IOServiceyPN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS3_13WorkBeginArgsE
9ffc430 __ZN4clpc4CLPC12aneWorkBeginERNS_4tgrp20ThreadGroupContainerEyRN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS4_13WorkBeginArgsEj
9ffca34 __ZN4clpc4CLPC12gpuWorkBeginERNS_4tgrp18ThreadGroupVariantEyRN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS4_13WorkBeginArgsE
9ffcd6c __ZN4clpc4CLPC12msrWorkBeginERNS_4tgrp18ThreadGroupVariantEyRN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS4_13WorkBeginArgsE
9ffcf0c __ZN4clpc4CLPC17keystoreWorkBeginERNS_4tgrp18ThreadGroupVariantEyRN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS4_13WorkBeginArgsE
9ffcfdc __ZN4clpc4CLPC17perfDeviceWorkEndEP9IOServiceyPN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS3_11WorkEndArgsEPNS4_18ResourceAccountingEb
9ffd160 __ZN4clpc4CLPC10aneWorkEndERNS_4tgrp20ThreadGroupContainerEyRN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS4_11WorkEndArgsEbjPNS5_18ResourceAccountingE
9ffd980 __ZN4clpc4CLPC10gpuWorkEndERNS_4tgrp18ThreadGroupVariantEyRN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS4_11WorkEndArgsEb
9ffdbac __ZN4clpc4CLPC10msrWorkEndERNS_4tgrp18ThreadGroupVariantEyRN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS4_11WorkEndArgsEb
9ffdcd8 __ZN4clpc4CLPC14storageWorkEndERNS_4tgrp18ThreadGroupVariantEyRN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS4_11WorkEndArgsEb
9ffdeb0 __ZN4clpc4CLPC15keystoreWorkEndERNS_4tgrp18ThreadGroupVariantEyRN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS4_11WorkEndArgsEb
9ffdf84 __ZN4clpc4CLPC20perfDeviceWorkUpdateEP9IOServiceyPN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS3_14WorkUpdateArgsE
9ffe038 __ZN4clpc4CLPC13aneWorkUpdateERNS_4tgrp18ThreadGroupVariantEyRN19IOPerfControlClient23PerfControllerInterface9WorkStateEPNS4_14WorkUpdateArgsEj
9ffe060 __ZN4clpc4CLPC10sampleMainEyj
9ffe44c __ZN4clpc4CLPC18sampleThreadGroupsEyyRNS_12SamplerFlagsEj
9fffb28 __ZN4clpc4CLPC12sampleSystemEyyRNS_12SamplerFlagsE
a0006ec __ZN4clpc4CLPC22samplePowerAndThermalsEyyRNS_12SamplerFlagsE
a0010f0 __ZN4clpc4CLPC22sampleCPUWorkloadPowerEyyRNS_12SamplerFlagsE
a00132c __ZN4clpc4CLPC24dropEssentialTracepointsEy
a001480 __ZN4clpc4CLPC35samplePresentationGroupBlockerStateEv
a001530 __ZN4clpc4CLPC17sampleANEUsageDPEERNS_19SystemThermalSampleE
a00172c __ZN4clpc4CLPC15sampleSystemANEERNS_16SystemPerfSampleEyRNS_12SamplerFlagsE
a001734 __ZN4clpc4CLPC15sampleSystemLLCERNS_16SystemPerfSampleEyRNS_12SamplerFlagsE
a00173c __ZN4clpc4CLPC15sampleSystemAMXERNS_16SystemPerfSampleEyRNS_12SamplerFlagsE
a00189c __ZN4clpc4CLPC18sampleSystemUncoreERNS_16SystemPerfSampleEyRNS_12SamplerFlagsE
a001ea0 __ZN4clpc4CLPC19sampleSystemLatencyEy
a002028 __ZN4clpc4CLPC27sampleClusterPowerDownWidthEyy
a002030 __ZN4clpc4CLPC17sampleSystemWidthERNS_16SystemPerfSampleEyRNS_12SamplerFlagsE
a002268 __ZN4clpc4CLPC14sampleSystemUTERNS_16SystemPerfSampleEyRNS_12SamplerFlagsE
a002270 __ZN4clpc4CLPC15sampleSystemBIUERNS_16SystemPerfSampleEyRNS_12SamplerFlagsE
a002cec __ZN4clpc4CLPC27sampleCPUDiscretionaryPowerEyyRNS_23SystemCPUWorkloadSampleERNS_12SamplerFlagsE
a00325c __ZN4clpc4CLPC24sampleCPUBackgroundPowerEyyRNS_23SystemCPUWorkloadSampleERNS_12SamplerFlagsE
a003618 __ZN4clpc4CLPC29sampleCPUEfficientGroupsPowerEyyRNS_23SystemCPUWorkloadSampleERNS_12SamplerFlagsE
a0039a0 __ZN4clpc4CLPC33sampleClusterPerfLevelUtilizationENS_3cpu16ClusterPerfLevelEyRy
a003a90 __ZN4clpc4CLPC24sampleLPLClusterActivityEyyRNS_12SamplerFlagsE
a003d20 __ZN4clpc4CLPC21timerInterruptHandlerEb
a003dc8 __ZN4clpc4CLPC21eventInterruptHandlerEP22IOInterruptEventSourcei
a003e1c __ZN4clpc4CLPC28checkOnlineHPLCoresSaturatedEv
a003e24 __ZN4clpc4CLPC22checkPowerUpHPLClusterEv
a003e2c __ZN4clpc4CLPC21getOnlineHPLCoreCountEv
a003e38 __ZN4clpc4CLPC24adjustOnlineHPLCoreCountEib
a003e58 __ZN4clpc4CLPC24performanceChangeHandlerEP22IOInterruptEventSourcei
a003f08 __ZN4clpc4CLPC32sleepWakeRequestPPMBudgetHandlerEP22IOInterruptEventSourcei
cd89150 __ZN4clpc4CLPC10propertiesE
cd8a980 __ZN4clpc5_clpcE
cd91ac8 __ZN4clpc4CLPC7reportsE
cd97960 __ZN4clpc4CLPC13devel_reportsE
```

</details>

<details>
<summary>Other clpc definitions and vtables (429)</summary>

```text
8393b70 __ZTVN4clpc9T8132CLPCE
8395620 __ZTVN4clpc4CLPCE
9fb2d90 __ZN4clpc5power20ANEForcedIdleLimiter4initEv
9fb2d9c __ZN4clpc5power20ANEForcedIdleLimiter5resetEy
9fb2da8 __ZN4clpc5power20ANEForcedIdleLimiter3runEyRNS_19SystemThermalSampleE
9fb2f68 __ZN4clpc5power10CPULimiter4initEv
9fb2f80 __ZN4clpc5power10CPULimiter5resetEy
9fb2fa4 __ZN4clpc5power10CPULimiter3runEyRKNS_19SystemThermalSampleE
9fb322c __ZN4clpc5power10CPULimiter13updateMetricsERKNS_19SystemThermalSampleERNS0_17CPULimiterMetricsE
9fb3234 __ZNK4clpc5power10CPULimiter12copyAsObjectEb
9fb3bb4 __ZN4clpc5power13EnergySampler4initEv
9fb3d34 __ZN4clpc5power13EnergySampler8aneIndexEj
9fb3d40 __ZN4clpc5power13EnergySampler6enableEb
9fb3d4c __ZN4clpc5power13EnergySampler7syncACCERNS_5arrayIyLm24EEE
9fb3ec4 __ZN4clpc5power13EnergySampler9sampleACCERNS_5arrayIyLm24EEES4_
9fb406c __ZN4clpc5power13EnergySampler14syncACCClusterEjRNS_5arrayIyLm24EEE
9fb4204 __ZN4clpc5power13EnergySampler8syncPMGRERNS_5arrayIyLm11EEES4_RyS5_y
9fb42b4 __ZNK4clpc5power13EnergySampler12updateEnergyEymbhRyS2_
9fb4340 __ZN4clpc5power13EnergySampler10samplePMGRERNS_5arrayIyLm11EEES4_S4_RyS5_y
9fb4414 __ZNK4clpc5power13EnergySampler14readPMGRHandleEmRyS2_
9fb44cc __ZNK4clpc5power13EnergySampler14syncPMGRHandleEmRy
9fb4528 __ZN4clpc5power13EnergySampler25pmgrPopulateNodeInfoSetupERNS_5arrayIbLm11EEERNS2_IfLm11EEE
9fb4574 __ZN4clpc5power13EnergySampler20pmgrPopulateNodeInfoEjNS_10EnergyNodeERKNS_5arrayIbLm11EEERKNS3_IfLm11EEERNS_6shared3rpc11DPENodePMGRE
9fb46e8 __ZN4clpc5power13FabricLimiter4initEv
9fb46fc __ZN4clpc5power13FabricLimiter5resetEy
9fb4714 __ZN4clpc5power13FabricLimiter12resetReportsEy
9fb4720 __ZN4clpc5power13FabricLimiter3runEyRKNS_19SystemThermalSampleE
9fb4930 __ZN4clpc5power13FabricLimiter13updateReportsEy
9fb497c __ZNK4clpc5power13FabricLimiter12copyAsObjectEb
9fb4dac __ZN4clpc5power13MemoryLimiter4initEv
9fb4dc0 __ZN4clpc5power13MemoryLimiter5resetEy
9fb4dd8 __ZN4clpc5power13MemoryLimiter12resetReportsEy
9fb4de4 __ZN4clpc5power13MemoryLimiter3runEyRKNS_19SystemThermalSampleE
9fb4ff4 __ZN4clpc5power13MemoryLimiter13updateReportsEy
9fb5040 __ZNK4clpc5power13MemoryLimiter12copyAsObjectEb
9fba6ec __ZNK4clpc5power19SimplePowerEquation9calcPowerEjjddj
9fba780 __ZNK4clpc5power19SimplePowerEquation13copyConstantsEv
9fbab94 __ZNK4clpc5power21AdvancedPowerEquation9calcPowerEjjddj
9fbacc0 __ZNK4clpc5power21AdvancedPowerEquation13copyConstantsEv
9fbb094 __ZN4clpc5power15CPUCorePowerMap4initEjRKNS_3cpu8TopologyERKNS2_9DVFMTableEPKc
9fbb638 __ZNK4clpc5power15CPUCorePowerMap8printMapEjRKNS_3cpu9DVFMTableEPKc
9fbb640 __ZNK4clpc5power14CPUANEPowerMap8printMapERKNS_5arrayINS_3cpu9DVFMTableELm2EEE
9fbb648 __ZNK4clpc5power14CPUANEPowerMap14lookupByEffortENS_7fixed_tILi24EjNS_26NormalFixedPointCoversionsEEES4_
9fbb6c4 __ZNK4clpc5power14CPUANEPowerMap12effortForRowEjNS_7fixed_tILi24EjNS_26NormalFixedPointCoversionsEEE
9fbb718 __ZNK4clpc5power14CPUANEPowerMap17lookupByPeakPowerENS_7fixed_tILi20EjNS_26NormalFixedPointCoversionsEEENS2_ILi24EjS3_EE
9fbb7cc __ZNK4clpc5power14CPUANEPowerMap13inverseLookupERKNS_5arrayIfLm2EEENS_7fixed_tILi24EjNS_26NormalFixedPointCoversionsEEE
9fbb8fc __ZNK4clpc5power14CPUANEPowerMap23effortForOperatingStateEjtNS_7fixed_tILi24EjNS_26NormalFixedPointCoversionsEEE
9fbb9f8 __ZNK4clpc5power14CPUANEPowerMap11getMaxPowerEv
9fbba28 __ZNK4clpc5power14CPUANEPowerMap12copyAsObjectEv
9fbc398 __ZN4clpc5power14CPUANEPowerMap33getANEVirusPowerForOperatingStateEt
9fbc3a8 __ZN4clpc5power24ANESharedClusterPowerMap4initEjRKNS_3ane8TopologyERKNS_3cpu9DVFMTableEPKc
9fbc9c4 __ZNK4clpc5power24ANESharedClusterPowerMap8printMapEjRKNS_3ane8TopologyERKNS_3cpu9DVFMTableEPKc
9fbc9cc __ZN4clpc5power18ANEClusterPowerMap4initEjRKNS_3ane8TopologyERKNS2_9DVFMTableEPKc
9fbcea4 __ZNK4clpc5power18ANEClusterPowerMap8printMapEjRKNS_3ane8TopologyERKNS2_9DVFMTableEPKc
9fbceac __ZNK4clpc5power11ANEPowerMap13inverseLookupERKNS_5arrayIfLm1EEE
9fbcee8 __ZNK4clpc5power11ANEPowerMap14lookupByEffortENS_7fixed_tILi24EjNS_26NormalFixedPointCoversionsEEE
9fbcf3c __ZN4clpc5power19CPUWorkloadPowerMap4initERKNS_10CPUPerfMapILm256ELNS_25PerfMapConstructionMethodE0ENS_19CPUPerfMapPolicyLUTILm20ELm256EEEEERKNS_5arrayINS0_15CPUCorePowerMapELm2EEE
9fbd300 __ZNK4clpc5power19CPUWorkloadPowerMap8printMapEv
9fbd308 __ZNK4clpc5power19CPUWorkloadPowerMap14lookupByEffortENS_7fixed_tILi24EjNS_26NormalFixedPointCoversionsEEE
9fbd35c __ZNK4clpc5power19CPUWorkloadPowerMap23effortForOperatingStateENS_3cpu16ClusterPerfLevelEt
9fbd3e0 __ZNK4clpc5power19CPUWorkloadPowerMap12copyAsObjectEv
9fbd9dc __ZN4clpc5power14FabricPowerMap4initEv
9fbdc2c __ZNK4clpc5power14FabricPowerMap8printMapEv
9fbdc34 __ZN4clpc5power14MemoryPowerMap4initEj
9fbdee8 __ZNK4clpc5power14MemoryPowerMap8printMapEv
9fbdef0 __ZN4clpc5power16DCSQoSLimiterMap4initEv
9fbe110 __ZNK4clpc5power16DCSQoSLimiterMap8printMapEv
9fbe520 __ZN4clpc4tgrp26nextWorkIntervalInstanceIDEv
9fbe544 __ZN4clpc4tgrp27setLastLayer0SystemSwapTimeEy
9fbe554 __ZN4clpc4tgrp24lastLayer0SystemSwapTimeEv
9fbe564 __ZN4clpc4tgrp22setLastDisplaySwapTimeEy
9fbe574 __ZN4clpc4tgrp19lastDisplaySwapTimeEv
9fbe5c4 __ZN4clpc3cpu9DVFMTable9initClassEv
9fbe694 __ZN4clpc3cpu9DVFMTable9freeClassEv
9fbe744 __ZNK4clpc3cpu9DVFMTable17lookupByFrequencyEjb
9fbe838 __ZNK4clpc3cpu9DVFMTable22lookupByfANE0FrequencyEjb
9fbe9d4 __ZNK4clpc3cpu9DVFMTable17lookupByMaxWeightEj
9fbea20 __ZNK4clpc3cpu9DVFMTable14getMaxCPUCountEj
9fbea58 __ZNK4clpc3cpu9DVFMTable34getSharedANEFrequencyAtMaxCPUPowerEj
9fbebbc __ZNK4clpc3cpu9DVFMTable21getSharedANEFrequencyEjh
9fbecc4 __ZNK4clpc3cpu9DVFMTable24countReducedWeightStatesEjNS0_16ClusterPerfLevelE
9fbedac __ZNK4clpc3cpu9DVFMTable12copyAsObjectEv
9fbf360 __ZN4clpc3cpu10DVFManager4initEP9IOService
9fbf3f4 __ZN4clpc3cpu10DVFManager5resetEy
9fbf448 __ZN4clpc3cpu10DVFManager6enableEb
9fbf9ac __ZN4clpc3cpu10DVFManager23raiseClusterPerformanceEjyh
9fbfa14 __ZN4clpc3cpu10DVFManager25raiseSharedANEPerformanceEjyRh
9fbfa20 __ZN4clpc3cpu10DVFManager23lowerClusterPerformanceEjyhx
9fbfad0 __ZNK4clpc3cpu10DVFManager21getPerformanceRequestEj
9fbfb00 __ZNK4clpc3cpu10DVFManager29getCriticalPerformanceRequestEj
9fbfb34 __ZNK4clpc3cpu10DVFManager26getClusterNonCriticalLimitEj
9fbfb64 __ZNK4clpc3cpu10DVFManager30getSharedANEPerformanceRequestEj
9fbfc90 __ZNK4clpc3cpu10DVFManager22getSharedANELimitStateEj
9fbfd74 __ZNK4clpc3cpu10DVFManager24getCurrentOperatingStateEj
9fbfda4 __ZNK4clpc3cpu10DVFManager24getCurrentEffectiveLimitEj
9fbfdd4 __ZNK4clpc3cpu10DVFManager37getCurrentUnconstrainedOperatingStateEj
9fbfe04 __ZN4clpc3cpu10DVFManager32hasElevatedOperatingStateRequestEv
9fbfe70 __ZN4clpc3cpu10DVFManager27isAnyOperatingStateElevatedEv
9fbfee0 __ZN4clpc3cpu10DVFManager31getEffortForPowerLimiterSeedingEy
9fbffc4 __ZN4clpc3cpu10DVFManager22setPerformanceRequestsEyRKNS_5arrayIhLm2EEES5_bxb
9fc00dc __ZN4clpc3cpu10DVFManager19setSharedANERequestEyjhx
9fc01b8 __ZN4clpc3cpu10DVFManager32setSharedANEEfficiencyLimitStateEjh
9fc0294 __ZN4clpc3cpu10DVFManager37setSharedANEEfficiencyPowerLimitStateEjh
9fc0370 __ZN4clpc3cpu10DVFManager33setSharedANEDPEThrottleLimitStateEjh
9fc0474 __ZN4clpc3cpu10DVFManager37setSharedANEThermalThrottleLimitStateEjf
9fc0620 __ZN4clpc3cpu10DVFManager32getSharedANEEfficiencyLimitStateEj
9fc06e0 __ZN4clpc3cpu10DVFManager33getSharedANEDPEThrottleLimitStateEj
9fc077c __ZN4clpc3cpu10DVFManager20setMinimumDVMRWeightEjj
9fc0818 __ZN4clpc3cpu10DVFManager24requestPerformanceChangeEv
9fc169c __ZN4clpc3cpu10DVFManager28updateScaledResidencyCounterEjy
9fc1754 __ZN4clpc3cpu10DVFManager22setFastDieClusterLimitEjNS_7fixed_tILi24EjNS_26NormalFixedPointCoversionsEEENS_6shared6report8LostPerf10ReasonCodeE
9fc1980 __ZN4clpc3cpu10DVFManager10setLTSVCapEjtNS_6shared6report8LostPerf10ReasonCodeE
9fc1aa4 __ZN4clpc3cpu10DVFManager18setPMUClusterLimitEjNS_7fixed_tILi24EjNS_26NormalFixedPointCoversionsEEENS_8PMUAgentENS_6shared6report8LostPerf10ReasonCodeE
9fc1d24 __ZN4clpc3cpu10DVFManager21setAbsolutePowerLimitENS_7fixed_tILi20EjNS_26NormalFixedPointCoversionsEEENS_6shared6report8LostPerf10ReasonCodeE
9fc1e64 __ZN4clpc3cpu10DVFManager16setExtPowerLimitENS_7fixed_tILi20EjNS_26NormalFixedPointCoversionsEEE
9fc1e70 __ZN4clpc3cpu10DVFManager13setPowerLimitEfNS_6shared6report8LostPerf10ReasonCodeE
9fc1f64 __ZN4clpc3cpu10DVFManager11setANEUsageEf
9fc205c __ZN4clpc3cpu10DVFManager27checkCoreMaskHoldoffExpiredEy
9fc2094 __ZN4clpc3cpu10DVFManager25restoreClusterPowerStatesEv
9fc209c __ZN4clpc3cpu10DVFManager29checkAndResetHighDVFMResidentEj
9fc20a8 __ZN4clpc3cpu10DVFManager34setClusterPendingPerformanceChangeEj
9fc20b0 __ZN4clpc3cpu10DVFManager10startTraceEv
9fc2294 __ZN4clpc3cpu10DVFManager24dropEssentialTracepointsEv
9fc23c0 __ZN4clpc3cpu10DVFManager18populateKTraceDataERNS_6shared3rpc16KTraceDataGlobalE
9fc23f4 __ZN4clpc3cpu10DVFManager18populateKTraceDataEjRNS_6shared3rpc20KTraceDataCPUClusterE
9fc24dc __ZN4clpc3cpu10DVFManager14setCPUCoreMaskEy
9fc2560 __ZN4clpc3cpu10DVFManager14getCPUCoreMaskEv
9fc2570 __ZN4clpc3cpu10DVFManager17setFixedFrequencyEjRj
9fc2618 __ZN4clpc3cpu10DVFManager21requestFixedFrequencyEjb
9fc265c __ZN4clpc3cpu10DVFManager21get_limit_frequenciesEjRKNS1_10LimitTupleINS_14OperatingLimitEEE
9fc27c4 __ZN4clpc3cpu10DVFManager23update_fast_die_reportsEjyj
9fc2874 __ZN4clpc3cpu10DVFManager25getNonCriticalLimitReasonEj
9fc28e4 __ZN4clpc3cpu26PerformanceIslandWithChain25clusterAssignmentsChangedEv
9fc28ec __ZN4clpc3cpu17PreferenceManager4initEhj
9fc2920 __ZN4clpc3cpu17PreferenceManager5resetEy
9fc2928 __ZN4clpc3cpu17PreferenceManager6enableEb
9fc2934 __ZNK4clpc3cpu17PreferenceManager22checkPerformanceIslandEhRKNS_4tgrp17CPUOperatingPointEb
9fc29a0 __ZN4clpc3cpu17PreferenceManager10startTraceEv
9fc29a8 __ZN4clpc3cpu17PreferenceManager37setPerformanceIslandMaxOperatingStateEh
9fc29b0 __ZN4clpc3cpu17PreferenceManager18setFixedPreferenceERNS_4tgrp20ThreadGroupContainerEjNS0_22ClusterMigrationPolicyE
9fc2a88 __ZN4clpc3cpu17PreferenceManager12moveToIslandERNS_4tgrp20ThreadGroupContainerEhbNS0_22ClusterMigrationPolicyENS_13ClusterIDHintE
9fc2c44 __ZN4clpc3cpu17PreferenceManager25sendPreferenceToSchedulerERNS_4tgrp20ThreadGroupContainerERKNS2_18CPUSchedPreferenceE
9fc2c6c __ZN4clpc3cpu17PreferenceManager20setDynamicPreferenceERNS_4tgrp20ThreadGroupContainerE
9fc2c80 __ZN4clpc3cpu17PreferenceManager22removeIslandMembershipERNS0_29PerformanceIslandWithoutChainERNS_4tgrp20ThreadGroupContainerEjb
9fc2c94 __ZN4clpc3cpu17PreferenceManager10setLPLOnlyERNS_4tgrp20ThreadGroupContainerENS0_22ClusterMigrationPolicyE
9fc2d58 __ZN4clpc3cpu17PreferenceManager24initiateIslandMembershipERNS0_29PerformanceIslandWithoutChainERNS_4tgrp20ThreadGroupContainerE
9fc2d60 __ZNK4clpc3cpu17PreferenceManager19chooseIslandClusterERKNS0_29PerformanceIslandWithoutChainE
9fc2d78 __ZN4clpc3cpu17PreferenceManager22acceptIslandMembershipERNS0_29PerformanceIslandWithoutChainERNS_4tgrp20ThreadGroupContainerEjNS0_22ClusterMigrationPolicyEb
9fc2d9c __ZN4clpc3cpu17PreferenceManager28updateStorageGroupPreferenceERNS_4tgrp20ThreadGroupContainerEhb
9fc2dd8 __ZN4clpc3cpu17PreferenceManager30updateLowClusterRecommendationERNS_4tgrp20ThreadGroupContainerE
9fc2e88 __ZN4clpc3cpu17PreferenceManager17deinitThreadGroupERNS_4tgrp20ThreadGroupContainerE
9fc2f24 __ZN4clpc3cpu17PreferenceManager25updateSchedulerPreferenceEhRNS_4tgrp20ThreadGroupContainerEjNS0_22ClusterMigrationPolicyE
9fc2fec __ZN4clpc3cpu17PreferenceManager13sampleIslandsEybNS_5arrayINSt3__117reference_wrapperINS_4tgrp14ControlOutputsEEELm2EEE
9fc2ff4 __ZN4clpc3cpu17PreferenceManager27updateCoreCyclesForRotationEv
9fc2ffc __ZN4clpc3cpu17PreferenceManager16isRotationNeededEb
9fc3140 __ZN4clpc3cpu17PreferenceManager20rotateIslandClustersEyb
9fc31cc __ZN4clpc3cpu17PreferenceManager17rotateLowClustersEybNS_5arrayINSt3__117reference_wrapperINS_4tgrp14ControlOutputsEEELm2EEE
9fc31d8 __ZN4clpc3cpu17PreferenceManager21doLowClustersRotationEb
9fc32e0 __ZN4clpc3cpu17PreferenceManager15getLowClusterIDEv
9fc32ec __ZN4clpc3cpu17PreferenceManager27sendIslandMemberPreferencesERNS0_29PerformanceIslandWithoutChainE
9fc32f4 __ZN4clpc3cpu17PreferenceManager28processIncomingIslandMembersERNS0_29PerformanceIslandWithoutChainE
9fc32fc __ZN4clpc3cpu17PreferenceManager12moveClustersERNS0_29PerformanceIslandWithoutChainES3_y
9fc3304 __ZN4clpc3cpu17PreferenceManager22disableClusterRotationEv
9fc330c __ZNK4clpc3cpu17PreferenceManager29chooseClusterFromLowestIslandEv
9fc3330 __ZNK4clpc3cpu17PreferenceManager30chooseClusterFromHighestIslandEv
9fc3388 __ZNK4clpc3cpu17PreferenceManager12copyAsObjectEb
9fc3b5c __ZN4clpc3cpu18SchedulerInterface4initEv
9fc3de0 __ZN4clpc3cpu18SchedulerInterface5resetEv
9fc3f3c __ZN4clpc3cpu18SchedulerInterface6enableEb
9fc3f60 __ZN4clpc3cpu18SchedulerInterface20sendEdgesToSchedulerEb
9fc41a4 __ZN4clpc3cpu18SchedulerInterface13swapPSetEdgesEjjbb
9fc46a0 __ZN4clpc3cpu18SchedulerInterface21enableUtilityOverrideEb
9fc47b8 __ZN4clpc3cpu18SchedulerInterface18workIntervalNotifyEP17perfcontrol_stateP25perfcontrol_work_interval
9fc4a7c __ZN4clpc3cpu18SchedulerInterface25workIntervalInstanceEventEP17perfcontrol_stateP34perfcontrol_work_interval_instance
9fc56bc __ZN4clpc3cpu18SchedulerInterface15threadGroupInitEP17thread_group_data
9fc66b8 __ZN4clpc3cpu18SchedulerInterface17threadGroupDeinitEP17thread_group_data
9fc6888 __ZN4clpc3cpu18SchedulerInterface22threadGroupFlagsUpdateEP17thread_group_data
9fc6a8c __ZN4clpc3cpu18SchedulerInterface27verifyAperiodicDVFMStepDownEjy
9fc6bf0 __ZN4clpc3cpu18SchedulerInterface18updateSamplerStateERNS_5arrayIhLm2EEES4_yjb
9fc7058 __ZN4clpc3cpu18SchedulerInterface28resetThermalRotationBitmasksEjb
9fc7184 __ZN4clpc3cpu18SchedulerInterface22updateRotationBitmasksEyb
9fc7658 __ZN4clpc3cpu18SchedulerInterface23sampleRealtimeCoreCountEy
9fc7664 __ZN4clpc3cpu18SchedulerInterface27sampleMaxAntiAffinityCountsEv
9fc7670 __ZN4clpc3cpu18SchedulerInterface13contextSwitchENS_14SchedulerEventEjyjR23perfcontrol_thread_dataS4_R24perfcontrol_cpu_countersRNS0_15CorePerfSamplerERNS0_19CoreMemStallSamplerERy
9fc8fec __ZN4clpc3cpu18SchedulerInterface24realTimeSchedulingUpdateEybb
9fc9140 __ZN4clpc3cpu18SchedulerInterface16updateTurboStateEyjRKNS_20UpdateTurboStateArgsE
9fc9410 __ZN4clpc3cpu18SchedulerInterface19updateThreadMetricsER23perfcontrol_thread_datajyRNS1_9CoreStateE
9fc94ec __ZN4clpc3cpu18SchedulerInterface22setInternalThreadFlagsER23perfcontrol_thread_dataRNS1_9CoreStateEybb
9fc95fc __ZN4clpc3cpu18SchedulerInterface23setSchedulerThreadFlagsER23perfcontrol_thread_datajyRNS1_9CoreStateEbb
9fc972c __ZN4clpc3cpu18SchedulerInterface16setClusterCountsEyRNS1_9CoreStateE
9fc974c __ZN4clpc3cpu18SchedulerInterface23updateDVFMRequestCountsEhNS0_16ClusterPerfLevelEjjhyhb
9fc9920 __ZN4clpc3cpu18SchedulerInterface25pendAperiodicDVFMStepDownEjy
9fc9990 __ZN4clpc3cpu18SchedulerInterface21cancelCoreStepUpTimerEyjjRy
9fc9a08 __ZN4clpc3cpu18SchedulerInterface31raiseClusterPerformanceIfNeededEjjyR23perfcontrol_thread_datajhjRyNS_4tgrp18CPUSchedPreferenceEbb
9fc9ac8 __ZN4clpc3cpu18SchedulerInterface17threadStateUpdateENS_14SchedulerEventEjyjR23perfcontrol_thread_dataRNS0_15CorePerfSamplerERNS0_19CoreMemStallSamplerERy
9fcb160 __ZN4clpc3cpu18SchedulerInterface18recordPerfBandTimeERNS1_9CoreStateEjjNS0_16ClusterPerfLevelEyb
9fcb2c0 __ZN4clpc3cpu18SchedulerInterface13threadBlockedEP17perfcontrol_stateP17thread_group_dataS5_j
9fcb4e0 __ZN4clpc3cpu18SchedulerInterface15threadUnblockedEP17perfcontrol_stateP17thread_group_dataS5_j
9fcb644 __ZN4clpc3cpu18SchedulerInterface20corePowerStateChangeEbjRNS0_15CorePerfSamplerERNS0_19CoreMemStallSamplerE
9fcb714 __ZN4clpc3cpu18SchedulerInterface18enableCoreCountersEjRNS0_15CorePerfSamplerERNS0_19CoreMemStallSamplerE
9fcb81c __ZN4clpc3cpu18SchedulerInterface22setCounterAvailabilityEbRNS0_15CorePerfSamplerERNS0_19CoreMemStallSamplerE
9fcbac8 __ZN4clpc3cpu18SchedulerInterface11sampleCoresERNS0_15CorePerfSamplerERNS0_19CoreMemStallSamplerEbPv
9fcc7c0 __ZN4clpc3cpu18SchedulerInterface27getThreadGroupOnCurrentCoreEb
9fcc84c __ZN4clpc3cpu18SchedulerInterface26getActiveCoresForPerfLevelENS0_16ClusterPerfLevelE
9fcc868 __ZN4clpc3cpu18SchedulerInterface31realtimeBringUpHPLClusterThreshEv
9fcc8d0 __ZN4clpc3cpu18SchedulerInterface18wasLPLFullRecentlyEy
9fcc96c __ZN4clpc3cpu18SchedulerInterface28shouldHPLClusterBeUpRealtimeEy
9fcc9d0 __ZN4clpc3cpu18SchedulerInterface17realTimeCPDUpdateEyb
9fcc9dc __ZN4clpc3cpu18SchedulerInterface35realTimeSchedulingUpdateFromSamplerEyy
9fccae8 __ZN4clpc3cpu18SchedulerInterface21getHighestDVFMRequestEjy
9fccd60 __ZN4clpc3cpu18SchedulerInterface22accumulatePerfBandTimeERNS1_9CoreStateEhhy
9fccd68 __ZN4clpc3cpu18SchedulerInterface18setPerformanceBandERNS1_9CoreStateEjNS0_16ClusterPerfLevelEyhNS_4tgrp18CPUSchedPreferenceEb
9fccd70 __ZN4clpc3cpu18SchedulerInterface13updateReportsEy
9fccfe4 __ZN4clpc3cpu18SchedulerInterface24refillStepUpTimerCreditsEx
9fccfec __ZN4clpc3cpu18SchedulerInterface28updateSocMemoryRequestCountsENS0_16ClusterPerfLevelEjRhS3_
9fccff8 __ZN4clpc3cpu18SchedulerInterface24updateStepUpTimerCreditsEyjj
9fcd0ac __ZN4clpc3cpu18SchedulerInterface16coreTimerExpiredEyjjRy
9fce5b4 __ZN4clpc3cpu8CPUTimer4initEPFvP8OSObjectP18IOTimerEventSourceEPFvS3_P22IOInterruptEventSourceiERNS_9UniquePtrI10IOWorkLoopNS_13ObjectDeleterISD_EEEEP9AppleCLPC
9fce73c __ZN4clpc3cpu8CPUTimer6enableEy
9fce79c __ZN4clpc3cpu8CPUTimer15setSamplerTimerENS0_16SamplerTimerTypeEy
9fce880 __ZN4clpc3cpu8CPUTimer7disableEv
9fce904 __ZN4clpc3cpu8CPUTimer19reevaluateDeadlinesEv
9fce9e4 __ZN4clpc3cpu8CPUTimer20serviceSoftInterruptEy
9fcea54 __ZN4clpc3cpu8CPUTimer16setStepDownTimerEyyj
9fceb54 __ZN4clpc3cpu8CPUTimer19cancelStepDownTimerEyj
9fcecb0 __ZN4clpc3cpu8CPUTimer22getSoftInterruptVectorEyb
9fceedc __ZN4clpc3cpu8CPUTimer14updateDeadlineEy
9fcef50 __ZN4clpc6fabric9DVFMTable4initEv
9fcef90 __ZN4clpc6fabric9DVFMTable4initEP12OSDictionary
9fcf278 __ZNK4clpc6fabric9DVFMTable17lookupByFrequencyEjb
9fcf368 __ZNK4clpc6fabric9DVFMTable12getFrequencyEj
9fcf39c __ZNK4clpc6fabric9DVFMTable12copyAsObjectEv
9fcf6c0 __ZN4clpc3cpu8Topology4initEv
9fcf704 __ZN4clpc3cpu8Topology22initDynamicCPUTopologyEv
9fcfc40 __ZN4clpc3cpu8Topology21initStaticCPUTopologyEv
9fcff2c __ZN4clpc3cpu8Topology17initSharedANEInfoERKNS_3ane8TopologyE
9fcffc8 __ZNK4clpc3cpu8Topology12copyAsObjectEb
9fd1060 __ZN4clpc3cpu18ClusterPerfSampler13enableClusterEbj
9fd117c __ZN4clpc3cpu18ClusterPerfSampler6enableEb
9fd1258 __ZN4clpc3cpu15CorePerfSampler20readLocalCPMUCounterEj
9fd1334 __ZN4clpc3cpu15CorePerfSampler20readRemoteAONCounterEyji
9fd13c8 __ZN4clpc3cpu15CorePerfSampler20readAONCounterEnableEv
9fd13d4 __ZN4clpc3cpu15CorePerfSampler21writeAONCounterEnableEy
9fd13e0 __ZN4clpc3cpu15CorePerfSampler4wakeEv
9fd13e8 __ZN4clpc3cpu15CorePerfSampler10enableCoreEbjRNS_5arrayIyLm5EEE
9fd14e8 __ZN4clpc3cpu15CorePerfSampler11offlineCoreEj
9fd14f0 __ZN4clpc3cpu15CorePerfSampler18enableCPMUCountersEv
9fd1540 __ZN4clpc3cpu15CorePerfSampler17enableKPCCountersEb
9fd15a4 __ZN4clpc3cpu15CorePerfSampler6enableEbb
9fd1920 __ZN4clpc3cpu19CoreMemStallSampler4initENS0_25CoreMemStallSamplerConfigEb
9fd19f0 __ZN4clpc3cpu19CoreMemStallSampler10enableCoreEbjRNS_5arrayIyLm5EEE
9fd1a90 __ZN4clpc3cpu19CoreMemStallSampler6enableEb
9fd1ae8 __ZN4clpc3cpu19CoreMemStallSampler33requiresRemoteIPIMemStallSamplingEv
9fd1af8 __ZN4clpc3cpu19CoreMemStallSampler4syncERNS_5arrayIyLm5EEE
9fd1b24 __ZN4clpc3cpu19CoreMemStallSampler6sampleERNS_5arrayIyLm5EEES4_
9fd1c14 __ZN4clpc3cpu19CoreMemStallSampler12sampleRemoteEiRNS_5arrayIyLm5EEES4_
9fd1f80 __ZN4clpc3cpu17UncorePerfSampler4initENS0_23UncorePerfSamplerConfigE
9fd204c __ZN4clpc3cpu17UncorePerfSampler13enableClusterEjRNS_5arrayINS2_IyLm2EEELm2EEE
9fd2124 __ZN4clpc3cpu17UncorePerfSampler13sampleClusterEjRNS_5arrayINS2_IyLm2EEELm2EEES5_
9fd21d4 __ZN4clpc3cpu17UncorePerfSampler14disableClusterEj
9fd21fc __ZN4clpc3cpu17UncorePerfSampler6enableEbRNS_5arrayINS2_IyLm2EEELm2EEE
9fd22dc __ZN4clpc3cpu17UncorePerfSampler6sampleERNS_5arrayINS2_IyLm2EEELm2EEES5_
9fd23a8 __ZN4clpc3cpu18TemperatureSampler4initENS0_24TemperatureSamplerConfigE
9fd2600 __ZN4clpc3cpu18TemperatureSampler6enableEb
9fd260c __ZN4clpc3cpu18TemperatureSampler9sampleSoCERNS_7fixed_tILi0EsNS_26NormalFixedPointCoversionsEEE
9fd2638 __ZN4clpc3cpu18TemperatureSampler15sampleSharedANEERNS_7fixed_tILi0EsNS_26NormalFixedPointCoversionsEEE
9fd26b0 __ZN4clpc3ane11JobTracking14queue_is_validEi
9fd26c0 __ZN4clpc3ane11JobTracking14computeLatencyEPNS_4tgrp20ThreadGroupContainerEjyyh
9fd2820 __ZN4clpc3ane11JobTracking24add_energy_and_residencyEjjjyj
9fd2990 __ZN4clpc3ane11JobTracking4initEv
9fd29a4 __ZN4clpc3ane11JobTracking32updateBandwidthCorrectionFactorsEv
9fd29ac __ZN4clpc3ane11JobTracking5resetEv
9fd2a50 __ZN4clpc3ane11JobTracking6enableEy
9fd2adc __ZN4clpc3ane11JobTracking35getActiveJobRequestedOperatingStateEjy
9fd2dd0 __ZN4clpc3ane11JobTracking29updateInheritedOperatingStateEjRNS_4tgrp20ThreadGroupContainerE
9fd3080 __ZN4clpc3ane11JobTracking32isEligibleToDonateInheritedStateENS0_3QoSE
9fd30a4 __ZN4clpc3ane11JobTracking39getPreemptedJobsRequestedOperatingStateEj
9fd3350 __ZNK4clpc3ane11JobTracking25allClustersRunningISPWorkEv
9fd33b0 __ZNK4clpc3ane11JobTracking17blockedFloorStateEv
9fd33e8 __ZN4clpc3ane11JobTracking28clearInheritedOperatingStateEjRNS_4tgrp20ThreadGroupContainerE
9fd347c __ZN4clpc3ane11JobTracking19publishBlockedFloorEy
9fd358c __ZN4clpc3ane11JobTracking15trackBlockedJobERNS_4tgrp18ThreadGroupVariantENS0_3QoSEbyRhS6_
9fd37b4 __ZN4clpc3ane11JobTracking16retireBlockedJobEhy
9fd3814 __ZN4clpc3ane11JobTracking14sampleCountersEyjbb
9fd38b0 __ZN4clpc3ane11JobTracking33isJobEligibleForEfficiencyControlERNS1_7JobInfoE
9fd38bc __ZN4clpc3ane11JobTracking11samplePowerEy
9fd38c4 __ZN4clpc3ane11JobTracking19sampleJobActiveTimeEjy
9fd3944 __ZN4clpc3ane11JobTracking19sampleThrottleRatioEy
9fd3950 __ZN4clpc3ane11JobTracking16sampleActiveJobsEyy
9fd3a34 __ZN4clpc3ane11JobTracking18updateSamplerStateEy
9fd3a80 __ZN4clpc3ane11JobTracking17readEnergyCounterEjRy
9fd3b0c __ZN4clpc3ane11JobTracking12sampleEnergyEj
9fd3bc0 __ZN4clpc3ane11JobTracking15updateActiveJobEj
9fd3c50 __ZN4clpc3ane11JobTracking8trackJobEPNS_4tgrp20ThreadGroupContainerEyyyNS1_8JobStateEjRKNS0_8WorkDataERjRhRbSB_
9fd4614 __ZN4clpc3ane11JobTracking32addOutstandingResidencyAndEnergyEv
9fd4758 __ZN4clpc3ane8Topology4initERKNS_3cpu8TopologyE
9fd481c __ZN4clpc3ane8Topology17updateClusterMaskEy
9fd4854 __ZNK4clpc3ane8Topology12copyAsObjectEb
9fd4e4c __ZN4clpc3gpu7PerfMap4initEP9IOService
9fd4e58 __ZNK4clpc3gpu7PerfMap23effortForOperatingStateEt
9fd4e64 __ZNK4clpc3gpu7PerfMap31transferOutputForOperatingStateEt
9fd4e70 __ZNK4clpc3gpu7PerfMap23transferOutputForEffortEfb
9fd4e7c __ZNK4clpc3gpu7PerfMap10getPIRangeEjj
9fd4e8c __ZNK4clpc3gpu7PerfMap12copyAsObjectEv
9fd4ed8 __ZN4clpc3gpu9DVFMTable4initEP9IOService
9fd5114 __ZNK4clpc3gpu9DVFMTable17lookupByFrequencyEjb
9fd5204 __ZNK4clpc3gpu9DVFMTable12getFrequencyEj
9fd5238 __ZNK4clpc3gpu9DVFMTable12copyAsObjectEv
9fd5548 __ZN4clpc6memory10DVFManager4initERKNS_5arrayINS0_23KeepAliveRegisterConfigELm2EEERKNS2_IyLm1EEE
9fd5754 __ZN4clpc6memory10DVFManager23setDCSQOSThrottleEffortENS_7fixed_tILi24EjNS_26NormalFixedPointCoversionsEEE
9fd575c __ZN4clpc6memory10DVFManager17setDCSQOSThrottleEh
9fd5828 __ZN4clpc6memory10DVFManager16setCPGRegPerfBitEjb
9fd58e4 __ZN4clpc6memory10DVFManager6enableEb
9fd5cfc __ZN4clpc6memory10DVFManager13enableClusterEj
9fd5d80 __ZN4clpc6memory10DVFManager23raisePerformanceFromACCEyNS_17typed_index_arrayIhNS_3cpu16ClusterPerfLevelELm2EEE
9fd5ed8 __ZN4clpc6memory10DVFManager29raisePerformanceFromPerfLevelEyhNS_3cpu16ClusterPerfLevelE
9fd5f7c __ZN4clpc6memory10DVFManager23raisePerformanceFromANEEyh
9fd6008 __ZN4clpc6memory10DVFManager29lowerPerformanceFromPerfLevelEyhNS_3cpu16ClusterPerfLevelE
9fd607c __ZNK4clpc6memory10DVFManager34getPerformanceRequestFromPerfLevelENS_3cpu16ClusterPerfLevelE
9fd6094 __ZN4clpc6memory10DVFManager28setPerformanceRequestFromACCEyNS_17typed_index_arrayIhNS_3cpu16ClusterPerfLevelELm2EEExb
9fd6254 __ZN4clpc6memory10DVFManager28setPerformanceRequestFromANEEyhxb
9fd6318 __ZN4clpc6memory10DVFManager31setPerformanceRequestFromSystemEyhxb
9fd63dc __ZN4clpc6memory10DVFManager24requestPerformanceChangeEb
9fd6d84 __ZN4clpc6memory10DVFManager21setInternalPowerLimitEf
9fd6e90 __ZN4clpc6memory10DVFManager19updateInternalLimitEv
9fd7030 __ZN4clpc6memory10DVFManager21setInstantaneousLimitEf
9fd703c __ZN4clpc6memory10DVFManager10set1sLimitEf
9fd7048 __ZN4clpc6memory10DVFManager10startTraceEv
9fd7164 __ZN4clpc6memory10DVFManager18populateKTraceDataERNS_6shared3rpc16KTraceDataGlobalE
9fd71d0 __ZN4clpc6memory10DVFManager22setFixedPerfStateFloorERj
9fd7250 __ZN4clpc6memory10DVFManager21setFixedDataRateFloorERj
9fd7328 __ZN4clpc6memory10DVFManager17requestFixedFloorEb
9fd7334 __ZN4clpc6memory10DVFManager15requestFixedCPGEb
9fd7454 __ZN4clpc6memory10DVFManager16setFixedCPGStateEjb
9fd74c8 __ZN4clpc3soc10DVFManager4initEv
9fd758c __ZN4clpc3soc10DVFManager6enableEb
9fd7838 __ZN4clpc3soc10DVFManager29raiseFabricPerformanceFromACCEyNS_17typed_index_arrayIhNS_3cpu16ClusterPerfLevelELm2EEE
9fd797c __ZN4clpc3soc10DVFManager29raisePerformanceFromPerfLevelEyhNS_3cpu16ClusterPerfLevelE
9fd7a20 __ZN4clpc3soc10DVFManager29raiseFabricPerformanceFromANEEyh
9fd7aac __ZN4clpc3soc10DVFManager29lowerPerformanceFromPerfLevelEyhNS_3cpu16ClusterPerfLevelE
9fd7b20 __ZNK4clpc3soc10DVFManager34getPerformanceRequestFromPerfLevelENS_3cpu16ClusterPerfLevelE
9fd7b38 __ZN4clpc3soc10DVFManager34setFabricPerformanceRequestFromACCEyNS_17typed_index_arrayIhNS_3cpu16ClusterPerfLevelELm2EEExb
9fd7cf4 __ZN4clpc3soc10DVFManager34setFabricPerformanceRequestFromANEEyhxb
9fd7db8 __ZN4clpc3soc10DVFManager37setFabricPerformanceRequestFromSystemEyhxb
9fd7e7c __ZN4clpc3soc10DVFManager24requestPerformanceChangeEb
9fd84ac __ZN4clpc3soc10DVFManager21setInternalPowerLimitEf
9fd85b8 __ZN4clpc3soc10DVFManager10startTraceEv
9fd86d0 __ZN4clpc3soc10DVFManager18populateKTraceDataERNS_6shared3rpc16KTraceDataGlobalE
9fd873c __ZN4clpc3soc10DVFManager28setFixedFabricPerfStateFloorERj
9fd8768 __ZN4clpc3soc10DVFManager28setFixedFabricFrequencyFloorERj
9fd87b8 __ZN4clpc3soc10DVFManager23requestFixedFabricFloorEb
9fd8804 __ZN4clpc9T8132CLPC25initReportNamesAndActionsEv
9fd884c __ZN4clpc9T8132CLPC27initPropertyNamesAndSettersEv
9fd8890 __ZN4clpc9T8132CLPC24clusterPerfSamplerConfigEv
9fd88c4 __ZN4clpc9T8132CLPC21corePerfSamplerConfigEv
9fd890c __ZN4clpc9T8132CLPC25coreMemStallSamplerConfigEv
9fd892c __ZN4clpc9T8132CLPC23uncorePerfSamplerConfigEv
9fd8954 __ZN4clpc9T8132CLPC28cpuTemperatureSamplerConfigsEv
9fd899c __ZN4clpc9T8132CLPC18keepAliveRegistersEv
9fd89b4 __ZN4clpc9T8132CLPC29pmcCLPCPerfStateFloorRegisterEv
9fd89c8 __ZN4clpc9T8132CLPC18isRunningOnSiliconEv
9fdefa8 __ZN4clpc4pmgr14SoCPerfSampler4initEv
9fdefc8 __ZN4clpc4pmgr14SoCPerfSampler20updateCounterIndexesEv
9fdf008 __ZN4clpc4pmgr14SoCPerfSampler21initForDirectSamplingERKNS_5arrayINS2_INS_12MemoryRegionELm0EEELm1EEERKNS2_INS0_20SoCPerfCounterConfigELm16EEE
9fdf014 __ZN4clpc4pmgr6detail18read_split_counterEys
9fdf040 __ZN4clpc4pmgr14SoCPerfSampler21syncCountersOnClusterEjRNS_5arrayINS2_IyLm0EEELm1EEE
9fdf0ac __ZN4clpc4pmgr14SoCPerfSampler6sampleERNS_5arrayINS2_IyLm0EEELm1EEES5_
9fe37b4 __ZN4clpc4pmgr16DashboardManagerILb0EE16initWithProviderEP9IOService
9fe37bc __ZN4clpc4pmgr16DashboardManagerILb1EE16initWithProviderEP9IOService
9fe3bcc __ZNK4clpc5power20CPUBackgroundLimiter9getTargetEv
9fe3be8 __ZNK4clpc5power20CPUBackgroundLimiter8getRangeEv
9fe3bf8 __ZNK4clpc5power20CPUBackgroundLimiter24getWorkloadLimiterConfigEv
9fe3c08 __ZNK4clpc5power23CPUDiscretionaryLimiter9getTargetEv
9fe3c24 __ZNK4clpc5power23CPUDiscretionaryLimiter8getRangeEv
9fe3c34 __ZNK4clpc5power23CPUDiscretionaryLimiter24getWorkloadLimiterConfigEv
9fe3c44 __ZNK4clpc5power25CPUEfficientGroupsLimiter9getTargetEv
9fe3c54 __ZNK4clpc5power25CPUEfficientGroupsLimiter8getRangeEv
9fe3c64 __ZNK4clpc5power25CPUEfficientGroupsLimiter24getWorkloadLimiterConfigEv
a012aec __ZN4clpc20AonPtdPowerInterfaceINS_33DefaultAonPtdPowerInterfaceTraitsEE16initWithProviderEP9IOService
a012af4 __ZN4clpc20AonPtdPowerInterfaceINS_33DefaultAonPtdPowerInterfaceTraitsEE6updateEv
a012afc __ZN4clpc20AonPtdPowerInterfaceINS_33DefaultAonPtdPowerInterfaceTraitsEE11pollEntriesEv
a012b04 __ZN4clpc20AonPtdPowerInterfaceINS_33DefaultAonPtdPowerInterfaceTraitsEE6enableEb
a012b0c __ZN4clpc20AonPtdPowerInterfaceINS_33DefaultAonPtdPowerInterfaceTraitsEE17disable_for_debugEb
a012b14 __ZNK4clpc20AonPtdPowerInterfaceINS_33DefaultAonPtdPowerInterfaceTraitsEE21is_disabled_for_debugEv
a012b20 __ZNK4clpc20AonPtdPowerInterfaceINS_33DefaultAonPtdPowerInterfaceTraitsEE14num_interruptsEv
a012b2c __ZNK4clpc20AonPtdPowerInterfaceINS_33DefaultAonPtdPowerInterfaceTraitsEE15first_interruptEv
a012b38 __ZNK4clpc20AonPtdPowerInterfaceINS_33DefaultAonPtdPowerInterfaceTraitsEE14supports_entryENS_6shared15PowerBudgetTypeE
a012b44 __ZNK4clpc20AonPtdPowerInterfaceINS_33DefaultAonPtdPowerInterfaceTraitsEE9is_activeENS_6shared15PowerBudgetTypeE
a012b90 __ZN4clpc4pmgr17PMCVoterInterface4initEy
a012cbc __ZN4clpc4pmgr17PMCVoterInterface20setSocPerfStateFloorERKNS_17typed_index_arrayIhNS_3cpu16ClusterPerfLevelELm2EEEhhb
a012d4c __ZN4clpc4pmgr17PMCVoterInterface22writePerfStateFloorRegEb
a012edc __ZN4clpc4pmgr17PMCVoterInterface23setMemoryPerfStateFloorERKNS_17typed_index_arrayIhNS_3cpu16ClusterPerfLevelELm2EEEhhb
a012f6c __ZN4clpc4pmgr17PMCVoterInterface20setANEPerfStateFloorEhb
a012fe0 __ZN4clpc4pmgr17PMCVoterInterface27updateClusterPerfLevelStateENS_3cpu16ClusterPerfLevelE
a0130ac __ZN4clpc4pmgr17PMCVoterInterface25resetIdleTransitionCountsEv
a013144 __ZN4clpc4pmgr17PMCVoterInterface9onQuiesceEv
a013344 __ZN4clpc5power14CPUANEPowerMap4initERKNS_5arrayINS_3cpu9DVFMTableELm2EEE
a014564 __ZN4clpc3ane11JobTracking23updateDVFMRequestCountsEjy
cd7e548 __ZN4clpc9build_tagE
cd7e550 __ZN4clpc10build_dateE
cd89148 __ZN4clpc18clpc_assert_energyE
cd8914c __ZN4clpc28enable_thread_block_calloutsE
cd8914d __ZN4clpc26enable_ppm_budget_functionE
cd8914e __ZN4clpc27assume_cpms_budgets_updatedE
cd8a910 __ZN4clpc3cpu9DVFMTable9fane0_keyE
cd8a918 __ZN4clpc3cpu9DVFMTable9fane1_keyE
cd8a920 __ZN4clpc3cpu9DVFMTable9fane2_keyE
cd8a928 __ZN4clpc3cpu8Topology12xnu_topologyE
cd8a930 __ZN4clpc3ane11JobTracking14no_limit_stateE
cd91a00 __ZN4clpc11debug_levelE
cd91a04 __ZN4clpc22panic_on_intrs_timeoutE
cd91a08 __ZN4clpc19validation_disablesE
cd91a0c __ZN4clpc3wdtE
cd91a10 __ZN4clpc14analysis_levelE
cd91a14 __ZN4clpc13profile_levelE
cd91a18 __ZN4clpc13ticks_per_secE
cd91a20 __ZN4clpc14ticks_per_msecE
cd91a28 __ZN4clpc10lock_groupE
cd91a30 __ZN4clpc15lock_attributesE
cd91a38 __ZN4clpc21lock_group_attributesE
cd91a40 __ZN4clpc35override_minimum_perf_configurationE
cd91a44 __ZN4clpc32cpu_critical_group_create_enableE
cd91a45 __ZN4clpc27disable_pmc_voter_interfaceE
cd91a46 __ZN4clpc21disable_perf_map_warpE
cd91a47 __ZN4clpc17disable_cpu_turboE
cd91a48 __ZN4clpc18running_on_siliconE
cd91a49 __ZN4clpc41enable_direct_access_energy_node_samplingE
cd91a4a __ZN4clpc25pmgr_energy_node_validateE
cd91a4b __ZN4clpc19wake_from_hibernateE
```

</details>

<details>
<summary>Other AppleT8132CLPC member definitions (90)</summary>

```text
8393c88 __ZN9AppleCLPC9metaClassE
8393c90 __ZN9AppleCLPC10superClassE
8393c98 __ZTV9AppleCLPC
8394530 __ZTVN9AppleCLPC9MetaClassE
8394638 __ZN19AppleCLPCUserClient9metaClassE
8394640 __ZN19AppleCLPCUserClient10superClassE
8394648 __ZTV19AppleCLPCUserClient
8394ff0 __ZTVN19AppleCLPCUserClient9MetaClassE
8395200 __ZN17AppleCLPCWorkLoop9metaClassE
8395208 __ZN17AppleCLPCWorkLoop10superClassE
8395210 __ZTV17AppleCLPCWorkLoop
8395440 __ZTVN17AppleCLPCWorkLoop9MetaClassE
9fdf184 __ZN9AppleCLPC9MetaClassC1Ev
9fdf1d8 __ZN9AppleCLPCC2EPK11OSMetaClass
9fdf248 __ZN9AppleCLPCC1EPK11OSMetaClass
9fdf250 __ZN9AppleCLPCD2Ev
9fdf258 __ZN9AppleCLPCD1Ev
9fdf260 __ZN9AppleCLPCD0Ev
9fdf29c __ZN9AppleCLPCdlEPvm
9fdf2b4 __ZNK9AppleCLPC12getMetaClassEv
9fdf2c4 __ZN9AppleCLPC9MetaClassC2Ev
9fdf310 __ZNK9AppleCLPC9MetaClass5allocEv
9fdf33c __ZN9AppleCLPCnwEm
9fdf350 __ZN9AppleCLPCC1Ev
9fdf358 __ZN9AppleCLPCC2Ev
9fdf3dc __ZN9AppleCLPC5startEP9IOService
9fe124c __ZN9AppleCLPC4stopEP9IOService
9fe12bc __ZN9AppleCLPC20callPlatformFunctionEPK8OSSymbolbPvS3_S3_S3_
9fe15dc __ZN9AppleCLPC15setPowerBudgetsERKN20ApplePPMKernelClient18PowerBudgetUpdatesEN4clpc14PowerInterfaceE
9fe1894 __ZNK9AppleCLPC12copyPropertyEPKc
9fe191c __ZNK9AppleCLPC12copyPropertyEPK8OSSymbol
9fe199c __ZNK9AppleCLPC12copyPropertyEPK8OSString
9fe1a24 __ZN9AppleCLPC13setPropertiesEP8OSObject
9fe1aa8 __ZN9AppleCLPC7messageEjP9IOServicePv
9fe1aec __ZN9AppleCLPC15configureReportEP19IOReportChannelListjPvS2_
9fe1b3c __ZN9AppleCLPC12updateReportEP19IOReportChannelListjPvS2_
9fe1bc8 __ZN9AppleCLPC13newUserClientEP4taskPvjP12OSDictionaryPP12IOUserClient
9fe1bfc __ZN9AppleCLPC22handleUserClientMethodERKN4clpc9UniquePtrI18IOMemoryDescriptorNS0_13ObjectDeleterIS2_EEEES7_Rj
9fe20ec __ZN9AppleCLPC26handleSetPowerBudgetMethodEyyy
9fe2144 __ZN9AppleCLPC40handleSetPowerBudgetWithReasonCodeMethodEyyy
9fe228c __ZN9AppleCLPC33handleGetSetBudgetFunctionEnabledEN4clpc6shared15BudgetInterfaceEbRb
9fe22e0 __ZN9AppleCLPC24handleGetSetSystemPolicyEbyRbN4clpc5arrayIyLm4EEE
9fe24f4 __ZN9AppleCLPC22handleGetSetUserPolicyEbyRbN4clpc5arrayIyLm4EEE
9fe2534 __ZN9AppleCLPC20handleGetSeedingInfoEPP8OSObject
9fe257c __ZN9AppleCLPC17handleGetLPGMInfoEPP8OSObject
9fe25c4 __ZN9AppleCLPC16handleSetTrialIDEy
9fe2728 __ZN19AppleCLPCUserClient9MetaClassC1Ev
9fe277c __ZN19AppleCLPCUserClientC2EPK11OSMetaClass
9fe27c0 __ZN19AppleCLPCUserClientC1EPK11OSMetaClass
9fe2804 __ZN19AppleCLPCUserClientD2Ev
9fe280c __ZN19AppleCLPCUserClientD1Ev
9fe2814 __ZN19AppleCLPCUserClientD0Ev
9fe2850 __ZN19AppleCLPCUserClientdlEPvm
9fe2868 __ZNK19AppleCLPCUserClient12getMetaClassEv
9fe2878 __ZN19AppleCLPCUserClient9MetaClassC2Ev
9fe28c4 __ZNK19AppleCLPCUserClient9MetaClass5allocEv
9fe28f0 __ZN19AppleCLPCUserClientnwEm
9fe2904 __ZN19AppleCLPCUserClientC1Ev
9fe290c __ZN19AppleCLPCUserClientC2Ev
9fe2974 __ZN19AppleCLPCUserClient5startEP9IOService
9fe29e8 __ZN19AppleCLPCUserClient4stopEP9IOService
9fe2a08 __ZN19AppleCLPCUserClient12initWithTaskEP4taskPvjP12OSDictionary
9fe2b08 __ZN19AppleCLPCUserClient11clientCloseEv
9fe2b5c __ZN19AppleCLPCUserClient14externalMethodEjP25IOExternalMethodArgumentsP24IOExternalMethodDispatchP8OSObjectPv
9fe2c70 __ZNK19AppleCLPCUserClient17hasAnalysisAccessEv
9fe2c80 __ZNK19AppleCLPCUserClient15hasPolicyAccessEv
9fe2c90 __ZNK19AppleCLPCUserClient18hasReportingAccessEv
9fe2ca0 __ZNK19AppleCLPCUserClient17hasInternalAccessEv
9fe2cb0 __ZNK19AppleCLPCUserClient16hasSeedingAccessEv
9fe3314 __ZN17AppleCLPCWorkLoop9MetaClassC1Ev
9fe3368 __ZN17AppleCLPCWorkLoopC2EPK11OSMetaClass
9fe33a4 __ZN17AppleCLPCWorkLoopC1EPK11OSMetaClass
9fe33e0 __ZN17AppleCLPCWorkLoopD2Ev
9fe33e8 __ZN17AppleCLPCWorkLoopD1Ev
9fe33f0 __ZN17AppleCLPCWorkLoopD0Ev
9fe342c __ZN17AppleCLPCWorkLoopdlEPvm
9fe3444 __ZNK17AppleCLPCWorkLoop12getMetaClassEv
9fe3454 __ZN17AppleCLPCWorkLoop9MetaClassC2Ev
9fe34a0 __ZNK17AppleCLPCWorkLoop9MetaClass5allocEv
9fe3510 __ZN17AppleCLPCWorkLoopnwEm
9fe3524 __ZN17AppleCLPCWorkLoopC1Ev
9fe3584 __ZN17AppleCLPCWorkLoopC2Ev
9fe35e4 __ZN17AppleCLPCWorkLoop19workLoopWithOptionsEj
9fe3690 __ZN17AppleCLPCWorkLoop4initEv
9fe36ac __ZN17AppleCLPCWorkLoop4freeEv
9fe36c8 __ZN17AppleCLPCWorkLoop10threadMainEv
cd7e480 _kmod_info
cd91a50 __ZN9AppleCLPC10gMetaClassE
cd91a78 __ZN19AppleCLPCUserClient10gMetaClassE
cd91aa0 __ZN17AppleCLPCWorkLoop10gMetaClassE
```

</details>
