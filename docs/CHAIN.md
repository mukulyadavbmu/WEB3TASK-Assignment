# BlueMoon chain analysis

## Publicly reported and source-verified sequence

```mermaid
flowchart TD
  A["Untrusted web content<br/>(Publicly documented delivery)"] -->|"[Prerequisite] Chrome &lt; 152.0.7977.82"| B["Stage 1: CVE-2026-85046 (CWE-843)<br/>[Source verified: e0562d87]"]
  B -->|"[Documented] V8 heap cage R/W"| C["Boundary: V8 Heap Sandbox"]
  C -->|"[Prerequisite] Chrome &lt; 153.0.8010.36; Stage 2 JS bridge inferred"| D["Stage 2: CVE-2026-87491 (CWE-787)<br/>[Source verified: 36079c36] / Wasm -&gt; p1"]
  D --> E["Native renderer execution: p1 host fingerprint"]
  E -->|"[Prerequisite] Target build in kit gate &amp; missing MSRC KB"| F["Stage 3: CVE-2026-85880 (CWE-122 + CWE-908)<br/>[Documented, closed kernel diff] p2 / RtlpCreateServerAcl"]
  F -->|"[Documented] SeDebugPrivilege in renderer token"| G["Stage 4: pp browser-process injection (CreateRemoteThread)<br/>-&gt; chrome.exe spawns cmd.exe / curl"]
  G -->|"[Not reproduced in lab]"| H["Defensive validation, detection &amp; patching"]
```

The sequence above combines primary incident-response reporting (Proofpoint and Volexity) with direct inspection of the two upstream V8 fix commits (`e0562d87` and `36079c36`). It intentionally omits weaponizable exploit code, shellcode, and kernel trigger payloads. See [chain.png](../diagrams/chain.png) for the fully annotated visual diagram.

## Stage notes

### Stage 1: CVE-2026-85046 (V8 type confusion, CWE-843)

- **Source-verified upstream patch:** V8 commit `e0562d87ad9c17042b581582c99237d798572e67` (*"[compiler] Don't inline Array.prototype.sort on mixed elements kinds"*, 7 August 2026, Chromium issue `542403045`).
- **Mechanism:** `CanInlineArrayIteratingBuiltin` / Maglev `TryReduceArrayPrototypeSort` unioned polymorphic receiver elements kinds (`{PACKED_SMI, PACKED}` -> `PACKED_ELEMENTS`). Because inlined `sort` snapshots elements, invokes user `comparefn`, and copies the snapshot back specialized on the union kind, a callback calling `a.fill(0)` narrowed the live array back to `PACKED_SMI_ELEMENTS`. The post-callback map check accepted the narrowed map because it belonged to the original polymorphic set, causing HeapObject pointers to be stored back into a Smi-elements array.
- **Fix:** Both TurboFan (`src/compiler/js-call-reducer.cc`) and Maglev (`src/maglev/maglev-graph-builder.cc`) now require all receiver maps to share the same elements kind before inlining `Array.prototype.sort`, falling back to the generic builtin otherwise.
- **Role in BlueMoon:** Proofpoint and Volexity report Stage 1 yielded `addrof`/`fakeobj` primitives and corrupted a `Float64Array` for arbitrary R/W inside the V8 heap cage. Because `e0562d87` landed on 7 August 2026 and Chrome `152.0.7977.82/.83` shipped on 3 September 2026, actors abused a ~27-day open-source patch gap.

### Stage 2: CVE-2026-87491 (V8 out-of-bounds write / sandbox bypass, CWE-787)

- **Source-verified upstream patch:** Google's CVE-2026-87491 record and Chrome 153 advisory (`153.0.8010.36/.37`, 8 September 2026) link Chromium issue `543557673` (reported 6 August 2026 by Jihyeon Jeong). Upstream V8 commit `36079c36283aaf3d0cee0797e46ddc278988f7f2` (*"[wasm][sandbox] Fix side effects of WasmGetOwnProperty builtin"*, 11 August 2026) directly addresses this issue.
- **Verified root cause in commit `36079c36`:** `BuiltinCallDescriptor::WasmGetOwnProperty` in `src/compiler/turboshaft/builtin-call-descriptors.h` was modeled with `Operator::kNoThrow` and read/allocate-only `OpEffects`, promising Turboshaft that no heap writes or JS callbacks could occur. However, the Torque builtin in `src/builtins/wasm.tq` called `GetPropertyWithReceiver`, which could invoke an arbitrary JS getter if an attacker with V8-sandbox R/W forged an object in an `exnref` table with a private `wasm_exception_tag_symbol` descriptor key pointing to an accessor. That getter could mutate an imported `WebAssembly.Table` across an optimized `call_indirect` without invalidating cached state, leading to an out-of-bounds write / sandbox bypass (`test/mjsunit/sandbox/regress/regress-543557673.js`).
- **Fix:** Commit `36079c36` removes the Torque `GetPropertyWithReceiver` path and implements `TF_BUILTIN(WasmGetOwnProperty, WasmBuiltinsAssembler)` (`NeedsContext{false}`) in `src/builtins/builtins-wasm-gen.cc`, restricting lookups strictly to own data properties (`PropertyKind::kData`) on plain `JSObject`s so getters can never execute.
- **Role in BlueMoon & boundary nuance:** Proofpoint reports that BlueMoon's Stage 2 overwrote compiled WebAssembly function bodies with shellcode (`p1`) by corrupting Wasm metadata (CVE-2026-87491). Because Proofpoint/Volexity did not publish the full raw Stage 2 JS code used in the kit, the exact kit payload bridge to `543557673` is labelled **inferred**, while the upstream CVE-2026-87491 V8 fix (`36079c36`) is **source verified**.
- **Post-Stage 2 (`p1`):** Native execution inside the renderer reflectively loads DLL `p1` to collect passive host telemetry (Windows version/build, current token integrity/privileges/AppContainer status, `kernelbase.dll` build, CPUID/hypervisor/debugger indicators) and returns it to JS to gate Stage 3.

### Stage 3: CVE-2026-85880 (Windows ALPC LPE, CWE-122 + CWE-908)

- **Public vendor classification:** Microsoft MSRC CVRF (`2026-Sep`) and CVE/NVD/CISA KEV classify CVE-2026-85880 as `CWE-122` (Heap-based Buffer Overflow) and `CWE-908` (Use of Uninitialized Resource) in Windows ALPC (CVSS v3.1 `7.8 High`, `AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`). MSRC's FAQ states explicitly that an attacker executing code in a low-privilege AppContainer can escape the sandbox and gain `SYSTEM` privileges.
- **Campaign mechanics (closed kernel internals):** Proofpoint reports `p2` uses an ALPC/WNF exploit (DLL timestamp from 2025) to obtain kernel R/W and enable `SeDebugPrivilege` in the renderer token; Volexity identifies `RtlpCreateServerAcl`. Because Windows kernel source/binary diffs are closed and not reconstructed here, low-level kernel exploit internals are **publicly documented at high level / unverified locally**.

### Stage 4: `pp` browser-process injection and post-exploitation

- Proofpoint and Volexity document that once `p2` succeeds, `pp` locates the parent Chrome browser (broker) process, opens it using the elevated token (`SeDebugPrivilege`), allocates executable memory, writes a command stub, and launches a remote thread (`CreateRemoteThread`) that invokes `CreateProcessA` (`cmd.exe /c curl ...`) outside the renderer OS sandbox.
- Downstream actor payloads diverged across TA412/JungleBamboo (`SUPERSTOMP` -> `LONGTALE` / `GemStone` extensions), UTA0560 (`GRIMWEDGE`), `UNK_LateNight` (`ShadowPad`), and `UNK_DoubleCheck` / `UNK_QuietRacket` / `UTA0565`.

## Observed BlueMoon kit build targeting vs. vendor affected products

| OS build | Kit targeting (Proofpoint / Volexity) | MSRC CVRF 2026-Sep CVE-2026-85880 status |
|---|---|---|
| `17763` | Win 10 1809 / Server 2019 | Affected (`< 10.0.17763.9245`, `KB5122876`) |
| `19041–19043` | Win 10 2004 / 20H2 / 21H1 | Not in MSRC table (EOL / out-of-support builds) |
| `19044–19045` | Win 10 21H2 / 22H2 | Affected (`< 10.0.19044.7725` / `< 10.0.19045.7725`, `KB5122878`) |
| `20348` | Windows Server 2022 | Affected (`< 10.0.20348.5622`, `KB5122882`) |
| `22000` | Windows 11 21H2 (kit rejects `> 22000`) | Not listed in MSRC `2026-Sep` CVE-2026-85880 affected-product table |
| `14393`, `9200`, `9600` | Not in kit build list | Affected in MSRC (`KB5123099`, `KB5123065`, `KB5123066`) |

**Build numbers alone never prove whether a host was patched.** Verify exact product, edition, UBR, and installed KB against MSRC.

## Evidence classification

- **Three-CVE chain order and `p1`/`p2`/`pp` flow:** High confidence, publicly documented by Proofpoint and Volexity.
- **CVE-2026-85046 optimizer root cause and fix (`e0562d87`):** High confidence, source verified directly in V8 Git commit diff.
- **CVE-2026-87491 `WasmGetOwnProperty` effect-modeling fix (`36079c36`):** High confidence, source verified directly in V8 Git commit diff; exact Stage 2 JS bridge in the captured wild kit remains **inferred** (kit source not published in full).
- **CVE-2026-85880 ALPC/WNF/`RtlpCreateServerAcl` kernel mechanics:** High confidence for CVE class (`CWE-122`, `CWE-908`) and chain role; low/medium confidence for exact kernel heap layout (closed source, not reproduced).
- **Live exploit, sandbox escape, kernel LPE, or injection:** **Not reproduced / prohibited by scope.**
