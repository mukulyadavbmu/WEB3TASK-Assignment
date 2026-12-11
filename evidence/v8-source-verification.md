# V8 source verification record

**Result:** Both upstream V8 fixing commits were **source verified** by direct inspection of the official Git patches from `https://github.com/v8/v8` and verified with `python tools/v8_patch.py --repo <checkout> --cve all` against a temporary `--filter=blob:none --depth=2` fetch of `https://github.com/v8/v8.git` (cleaned up after verification).

---

## 1. CVE-2026-85046 (Chromium Issue `542403045`)

- **Repository:** https://github.com/v8/v8
- **Commit:** `e0562d87ad9c17042b581582c99237d798572e67`
- **Commit subject:** `[compiler] Don't inline Array.prototype.sort on mixed elements kinds`
- **Author:** Jakob Linke (`jgruber@chromium.org`), authored `2026-08-07T08:52:18+02:00` (`06:52:18Z`), committed `2026-08-07T01:23:45-07:00` (`08:23:45Z`), `Cr-Commit-Position: refs/heads/main@{#109116}`
- **Files changed (3):**
  - `src/compiler/js-call-reducer.cc`
  - `src/maglev/maglev-graph-builder.cc`
  - `test/mjsunit/regress/regress-crbug-542403045.js`
- **Verified patch logic:** `CanInlineArrayIteratingBuiltin` / `TryReduceArrayPrototypeSort` unioned polymorphic receiver elements kinds (`{PACKED_SMI, PACKED}` -> `PACKED_ELEMENTS`). Because `Array.prototype.sort` snapshots elements, executes user `comparefn`, and copies the snapshot back, `a.fill(0)` inside `comparefn` narrows the live array to `PACKED_SMI_ELEMENTS` while still matching the original map set—causing HeapObject pointers to be stored into a Smi array. The fix requires all receiver maps to share the same `elements_kind` in both TurboFan (`all_elements_kinds_equal()`) and Maglev, falling back to the generic builtin for mixed kinds.

---

## 2. CVE-2026-87491 (Chromium Issue `543557673`)

- **Repository:** https://github.com/v8/v8
- **Commit:** `36079c36283aaf3d0cee0797e46ddc278988f7f2`
- **Commit subject:** `[wasm][sandbox] Fix side effects of WasmGetOwnProperty builtin`
- **Author:** Jakob Kummerow (`jkummerow@chromium.org`), authored `2026-08-11T20:27:41+02:00` (`18:27:41Z`), committed `2026-08-11T12:43:17-07:00` (`19:43:17Z`), `Cr-Commit-Position: refs/heads/main@{#109190}`
- **Files changed (7):**
  - `src/builtins/builtins-definitions.h`
  - `src/builtins/builtins-wasm-gen.cc`
  - `src/builtins/wasm.tq`
  - `src/compiler/turboshaft/builtin-call-descriptors.h`
  - `src/wasm/baseline/liftoff-compiler.cc`
  - `src/wasm/turboshaft-graph-interface.cc`
  - `test/mjsunit/sandbox/regress/regress-543557673.js`
- **Verified patch logic:** `BuiltinCallDescriptor::WasmGetOwnProperty` in `src/compiler/turboshaft/builtin-call-descriptors.h` was declared with `Operator::kNoThrow` and `base_effects.CanReadHeapMemory().CanAllocate()` (no memory writes / no arbitrary JS side effects), yet the Torque implementation in `src/builtins/wasm.tq` called `GetPropertyWithReceiver`. With an in-sandbox memory primitive forging an object in an `exnref` table whose descriptor key is overwritten with `wasm_exception_tag_symbol` pointing to an accessor property, `GetPropertyWithReceiver` invoked the JS getter—mutating an imported `WebAssembly.Table` across an optimized `call_indirect` without invalidating Turboshaft state. Commit `36079c36` removes the Torque builtin and replaces it with a context-free CSA `TF_BUILTIN(WasmGetOwnProperty, WasmBuiltinsAssembler)` in `src/builtins/builtins-wasm-gen.cc` that only reads plain `JSObject` own `PropertyKind::kData` properties and never invokes getters.

---

## Scope & boundaries

- **What this proves:** Authoritative upstream source fixes exist for both Chromium V8 CVEs (`CVE-2026-85046` and `CVE-2026-87491`), both diffs match the reported vulnerability classes (`CWE-843` and `CWE-787` / V8 sandbox bypass), and `tools/v8_patch.py --cve all` verified both commit objects and exact changed file sets against `https://github.com/v8/v8.git` (`expected_files_present: true`).
- **What this does not prove:** That `d8` was compiled or executed in this environment, that any local browser was vulnerable, or that the wild BlueMoon Stage 2 JavaScript payload uses the exact `regress-543557673.js` trigger path (since the wild kit JS payload was not published in full). Official regression tests are linked rather than copied into this repository.
