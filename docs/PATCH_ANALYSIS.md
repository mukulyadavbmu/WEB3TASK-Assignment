# Source-Level V8 Patch Analysis (`CVE-2026-85046` & `CVE-2026-87491`)

This document provides a source-level analysis of both upstream V8 security patches relevant to the BlueMoon chain, based on direct inspection of the official Git commits and surrounding V8 compiler/Wasm source files. It omits large verbatim code dumps and explicitly separates verified patch invariants from unconfirmed wild exploit internals.

---

## 1. CVE-2026-85046 — Mixed Elements Kinds in `Array.prototype.sort` Inlining

### 1.1 Commit and file inventory

- **Upstream commit:** `e0562d87ad9c17042b581582c99237d798572e67` (*"[compiler] Don't inline Array.prototype.sort on mixed elements kinds"*, Jakob Linke, reviewed by Darius Mercadier, authored `2026-08-07T06:52:18Z`, committed `2026-08-07T08:23:45Z`, `Cr-Commit-Position: refs/heads/main@{#109116}`, `Fixed: 542403045`).
- **Introduction context (public researcher writeup):** Inline `Array.prototype.sort` optimization was introduced in `66a3f1e94d4b681bff6476a876067a3c79a853f0`; `Array.prototype.fill()` elements-kind narrowing (`PACKED_ELEMENTS` → `PACKED_SMI_ELEMENTS`) was introduced separately (Chromium CL `6285929`).
- **Chrome release boundary:** Fixed in Chrome `152.0.7977.82` (Linux) and `152.0.7977.82/.83` (Windows/macOS) on 3 September 2026 (~27 days after the V8 commit).
- **Modified source paths & symbols:**
  - `src/compiler/js-call-reducer.cc`: `IteratingArrayBuiltinHelper`, `JSCallReducer::ReduceArraySort`, `IteratingArrayBuiltinReducerAssembler::ReduceArrayPrototypeSort`
  - `src/maglev/maglev-graph-builder.cc`: `MaglevGraphBuilder::TryReduceArrayPrototypeSort`
  - `test/mjsunit/regress/regress-crbug-542403045.js`

### 1.2 Vulnerable compiler behavior

Both TurboFan and Maglev inline small `Array.prototype.sort(comparefn)` calls (up to `kMaxInlineSortSize = JSArray::kMaxInlineSortLength`, `16` elements in Maglev) to eliminate builtin-to-JS transition overhead inside TimSort/PowerSort on every comparator call. To preserve ECMA-262 23.1.3.30 `SortIndexedProperties` semantics against comparator side effects on the live receiver, both compilers:

1. Validate polymorphic receiver feedback using `CanInlineArrayIteratingBuiltin(broker, receiver_maps, &elements_kind)`. That helper walks all maps in the polymorphic set and computes an upper-bound **union elements kind** via `UnionElementsKindUptoSize`. For `{PACKED_SMI_ELEMENTS, PACKED_ELEMENTS}`, the computed union is `PACKED_ELEMENTS`.
2. Snapshot the receiver's elements into a temporary young-space `FixedArray` (`temp_array`), verify no `undefined` elements (for `PACKED_ELEMENTS`), and execute an inlined insertion sort exclusively on `temp_array` while calling `comparefn`.
3. Run a **post-callback guard** before copying `temp_array` back into the receiver's backing store:
   - In Maglev (`TryReduceArrayPrototypeSort`), `receiver_maps_before_loop` holds the full polymorphic `PossibleMaps` set (`{PACKED_SMI, PACKED}`), and Maglev emits `CheckMaps` or `CheckMapsWithMigration` against `receiver_maps_before_loop`, followed by a length equality check (`DeoptimizeReason::kArrayLengthChanged`), a reload of `receiver.elements`, and `EnsureWritableFastElements`.
   - In TurboFan (`ReduceArrayPrototypeSort`), `MaybeInsertMapChecks(inference, has_stability_dependency)` checks that the receiver's map still belongs to the inferred polymorphic set, verifies `current_length == original_length`, ensures writable elements, and writes back via `StoreFixedArrayBaseElement(writable_elements, k, val, kind)` specialized on the union `kind` (`PACKED_ELEMENTS`).

**Where the invariant breaks:**
`UnionElementsKindUptoSize` is sound for **read-only** iterating builtins (`forEach`, `map`, `filter`, `reduce`, `find`) because reading a `PACKED_SMI` element under a `PACKED_ELEMENTS` upper bound only widens the type. Writing (`StoreFixedArrayBaseElement` / `BuildStoreFixedArrayElement`) is **contravariant**: storing through the union `PACKED_ELEMENTS` does not perform Smi-only validation or map transition when the live receiver has been **narrowed** inside `comparefn`. When `comparefn` executes `a.fill(0)` on an array that originally had `PACKED_ELEMENTS`, `Array.prototype.fill` transitions `a`'s map back to `PACKED_SMI_ELEMENTS` while keeping length unchanged. Because the `PACKED_SMI_ELEMENTS` map is still a member of the polymorphic `receiver_maps_before_loop` / `inference` map set, the post-callback `CheckMaps` **passes without deoptimizing**. The copy-back loop then writes `HeapObject` pointers from `temp_array` directly into a `PACKED_SMI_ELEMENTS` backing store without Smi checks or write barriers.

### 1.3 Security implications

Subsequent JavaScript or JIT code reading the corrupted array observes a `PACKED_SMI_ELEMENTS` map and treats tagged `HeapObject` pointers as raw 31-bit Smis (enabling address disclosure / `addrof`, moving objects without GC write barriers, and forging fake JS objects / `Float64Array` headers inside the V8 heap cage). In BlueMoon, Proofpoint and Volexity report this stage established arbitrary read/write confined to the V8 heap sandbox.

### 1.4 Upstream fix and regression test

Commit `e0562d87` enforces strict elements-kind agreement across all polymorphic receiver maps before allowing `sort` inlining:

- **TurboFan (`src/compiler/js-call-reducer.cc`):** `IteratingArrayBuiltinHelper` computes `all_elements_kinds_equal_` via `std::all_of` verifying every `MapRef` in `receiver_maps` equals the computed `elements_kind_`. `JSCallReducer::ReduceArraySort` returns `h.inference()->NoChange()` if `!h.all_elements_kinds_equal()`, leaving read-only iterating builtins (`ReduceArrayForEach`, `ReduceArrayMap`, etc.) unaffected.
- **Maglev (`src/maglev/maglev-graph-builder.cc`):** `TryReduceArrayPrototypeSort` calls `FAIL` via `std::any_of` if any map in `possible_maps` disagrees with `elements_kind`.
- **Fallback behavior:** Monomorphic sites and polymorphic sites whose maps differ in properties/prototype while sharing one `elements_kind` stay on the fast inline path; mixed-kind polymorphic sites fall back to the generic `Array.prototype.sort` builtin.
- **Regression test (`test/mjsunit/regress/regress-crbug-542403045.js`):** Runs with `--allow-natives-syntax --maglev`. Trains `sort(a)` with `[1, 2]` and `[{}, {}]` (polymorphic `{PACKED_SMI, PACKED}`), optimizes with `%OptimizeMaglevOnNextCall`, calls `sort([object, {}])` where `compare` invokes `a.fill(0)`, and asserts `assertFalse(%HasSmiElements(bad) && bad[0] === object)`. It also checks functional correctness on mixed-kind sorts, Smi/double mixtures (already excluded by the `PACKED_DOUBLE` bailout), and continued inlining (`assertOptimized`) for polymorphic same-kind maps.

### 1.5 What cannot be concluded from this patch alone

The patch and test demonstrate the compiler invariant defect and its resolution inside V8. They do **not** show how an attacker crosses the V8 heap sandbox boundary into native renderer memory, nor do they reveal the Stage 2 or Stage 3 mechanics of BlueMoon.

---

## 2. CVE-2026-87491 — `WasmGetOwnProperty` Side-Effect Mismodeling

### 2.1 Commit and file inventory

- **Upstream commit:** `36079c36283aaf3d0cee0797e46ddc278988f7f2` (*"[wasm][sandbox] Fix side effects of WasmGetOwnProperty builtin"*, Jakob Kummerow, reviewed by Thibaud Michaud, authored `2026-08-11T18:27:41Z`, committed `2026-08-11T19:43:17Z`, `Cr-Commit-Position: refs/heads/main@{#109190}`, `Fixed: 543557673`).
- **Chrome release boundary:** Fixed in Chrome `153.0.8010.36` (Linux) and `153.0.8010.36/.37` (Windows/macOS) on 8 September 2026 (reported 6 August 2026 by Jihyeon Jeong, Compsec Lab, Seoul National University).
- **Modified source paths & symbols:**
  - `src/builtins/builtins-definitions.h`: `WasmGetOwnProperty` changed from Torque builtin to context-free `TFS` builtin (`NeedsContext{false}, kObject, kSymbol`)
  - `src/builtins/wasm.tq`: deleted Torque `WasmGetOwnProperty` calling `GetPropertyWithReceiver`
  - `src/builtins/builtins-wasm-gen.cc`: new `TF_BUILTIN(WasmGetOwnProperty, WasmBuiltinsAssembler)`
  - `src/compiler/turboshaft/builtin-call-descriptors.h`: `BuiltinCallDescriptor::WasmGetOwnProperty`
  - `src/wasm/baseline/liftoff-compiler.cc` and `src/wasm/turboshaft-graph-interface.cc`: removed unnecessary `NativeContext` parameter at Wasm exception-handling call sites

### 2.2 Vulnerable compiler & builtin contract

During WebAssembly exception handling (`try_table` / legacy `catch`), `TurboshaftGraphBuildingInterface` in `src/wasm/turboshaft-graph-interface.cc` checks caught exception objects for internal private symbols (`kwasm_exception_tag_symbol` and `kwasm_exception_values_symbol`) by invoking `BuiltinCallDescriptor::WasmGetOwnProperty` through the jumptable.

**The contract mismatch:**

1. In `src/compiler/turboshaft/builtin-call-descriptors.h`, `BuiltinCallDescriptor::WasmGetOwnProperty` declared:
   - `kProperties = Operator::kNoThrow`
   - `kEffects = base_effects.CanReadHeapMemory().CanAllocate()`
   Crucially, `kEffects` **omitted** heap-write and arbitrary-side-effect flags, telling Turboshaft optimization passes (such as Late Load Elimination and `instance_cache_` / table-dispatch caching) that calling `WasmGetOwnProperty` cannot mutate JS/Wasm heap state or invoke user JavaScript.
2. Meanwhile, the Torque implementation in `src/builtins/wasm.tq` checked `TryHasOwnProperty(receiver, receiver.map, receiver.instanceType, uniqueName)` and, if found, called the transitioning builtin `GetPropertyWithReceiver(receiver, uniqueName, receiver, SmiConstant(kReturnUndefined))`.
3. Under normal JavaScript execution, private internal symbols (`wasm_exception_tag_symbol`) are not exposed to scripts, so an arbitrary JS getter cannot be defined under that symbol. However, under the **V8 Sandbox attacker model** (where an attacker already holds in-sandbox R/W inside the V8 cage—precisely what BlueMoon Stage 1 provides), the attacker can:
   - Define an ordinary `JSObject` with an accessor getter property `'x'` (`Object.defineProperty`).
   - Overwrite the descriptor array key `'x'` in sandboxed V8 memory with the private `wasm_exception_tag_symbol` recovered from a genuine `WebAssembly.Exception`, turning it into an own **accessor** property stamped with the private Wasm symbol without touching protected/trusted objects.
   - Insert that forged `JSReceiver` into the `entries` `FixedArray` of an exported Wasm `exnref` table, throw it (`throw_ref`), and catch it via `WebAssembly.JSTag` inside a tiered-up Wasm function.
   - When `WasmGetOwnProperty` executes `GetPropertyWithReceiver`, it invokes the attacker's JS getter, which mutates a shared `WebAssembly.Table` mid-execution while Turboshaft relies on pre-catch loaded/cached table or instance metadata (`call_indirect`), triggering dispatch type confusion / out-of-bounds write outside the V8 sandbox.

### 2.3 Upstream fix and sandbox regression test

- **Pure CSA data-only lookup (`src/builtins/builtins-wasm-gen.cc`):** The new `TF_BUILTIN(WasmGetOwnProperty, WasmBuiltinsAssembler)` validates `!TaggedIsSmi`, `IsJSReceiverInstanceType`, and `!IsSpecialReceiverInstanceType`, uses `TryLookupPropertyInSimpleObject` (`LoadPropertyFromFastObject` / `LoadPropertyFromDictionary`), checks `PropertyDetails::KindField == PropertyKind::kData`, guards against lazy accessor closures via `GotoIfLazyClosure`, and returns `UndefinedConstant()` for anything that is not a plain own data property. Because it never executes accessors and takes no `Context`, `Operator::kNoThrow` and `CanReadHeapMemory().CanAllocate()` now hold true even against arbitrary V8-sandbox heap corruption.
- **Sandbox regression test (`test/mjsunit/sandbox/regress/regress-543557673.js`):** Runs with `--sandbox-testing --allow-natives-syntax`, uses the `Sandbox` API (`Sandbox.MemoryView`, `Sandbox.getAddressOf`) to simulate in-sandbox memory corruption forging the `wasm_exception_tag_symbol` accessor descriptor inside an `exnref` table, tiers up the driver Wasm function (`%WasmTierUpFunction`), and verifies `getterCount === 0` and the imported `WebAssembly.Table` entry remains unmodified (`assertFalse(tableChanged)`).

### 2.4 Relationship to BlueMoon Stage 2 & explicit boundary of knowledge

- **What is verified:** Google's CVE-2026-87491 advisory and Chrome 153 release notes (`153.0.8010.36/.37`) identify Chromium issue `543557673`, and V8 commit `36079c36` directly fixes `543557673` as a `WasmGetOwnProperty` V8 sandbox bypass (classified as `CWE-787` out-of-bounds write).
- **What is reported at campaign level:** Proofpoint and Volexity describe BlueMoon chaining `CVE-2026-85046` (V8 heap cage R/W) with `CVE-2026-87491` by corrupting WebAssembly metadata to overwrite compiled WebAssembly function bodies with reflective DLL `p1`.
- **What cannot be verified from public evidence:** Neither Proofpoint nor Volexity published the full raw Stage 2 JavaScript exploit source from the captured BlueMoon landing pages (`Files1.html` / `index.js`). Therefore, whether BlueMoon's wild Stage 2 payload triggered the exact `WasmGetOwnProperty` `exnref` gadget shown in `regress-543557673.js` or a closely related Wasm-tiering/metadata path reaching the same underlying `543557673` defect is **inferred** and must not be represented as independently inspected kit source.

---

## 3. Primary-source references for this patch analysis

- V8 Commit `e0562d87ad9c17042b581582c99237d798572e67`: https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67
- V8 Commit `36079c36283aaf3d0cee0797e46ddc278988f7f2`: https://github.com/v8/v8/commit/36079c36283aaf3d0cee0797e46ddc278988f7f2
- CVE AWG Records (`CVE-2026-85046`, `CVE-2026-87491`): https://www.cve.org/CVERecord?id=CVE-2026-85046 and https://www.cve.org/CVERecord?id=CVE-2026-87491
- Chrome Releases (3 September & 8 September 2026): https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_01882797386.html and https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_0808145027.html
- Salvatore Gulizia (Serotav), *When Sorting Leads To Confusion*: https://serotav.github.io/Writeups/v8/when-sorting-leads-to-confusion/
- Proofpoint (*Once in a BlueMoon*) & Volexity (*Mind the (Patch) Gap*): cited in `docs/REFERENCES.md` [1][2].
