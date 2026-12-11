---
title: "BlueMoon Chrome-to-Windows Exploit-Chain Research"
subtitle: "Vulnerability analysis, safe evidence methodology, security boundaries, detection and mitigation"
author: "Mukul Yadav"
date: "6 December 2026 (research cut-off); revised 8 December 2026"
---

# Executive summary

This report analyzes the publicly documented BlueMoon Chrome-to-Windows exploit chain involving **CVE-2026-85046** in V8, **CVE-2026-87491** in V8, and **CVE-2026-85880** in Windows ALPC. Proofpoint and Volexity reported adoption of the chain across multiple espionage-motivated threat actor clusters in late August and September 2026 (including TA412/JungleBamboo, UTA0560, UTA0565, `UNK_LateNight`, `UNK_DoubleCheck`, and `UNK_QuietRacket`). The reported sequence crosses distinct trust boundaries: a V8 memory-safety flaw inside V8 isolation, a separate V8 sandbox escape, a Windows kernel local privilege-escalation flaw, and post-LPE browser-process injection (`pp`). The chain is not one vulnerability, and the security boundaries must not be conflated. [1][2][3]

Among the three CVEs, both browser flaws now have **source-verified** upstream V8 fixing commits inspected directly in this audit:

- **CVE-2026-85046 (Chromium issue `542403045`):** Upstream V8 commit `e0562d87ad9c17042b581582c99237d798572e67` (7 August 2026) documents an unsafe compiler assumption when inlining `Array.prototype.sort` on mixed receiver elements kinds where a comparator calling `a.fill(0)` narrows the live array back to `PACKED_SMI_ELEMENTS`. Both Maglev and TurboFan were patched to reject mixed-kind `sort` inlining, and the commit adds `test/mjsunit/regress/regress-crbug-542403045.js`. [1][19][28]
- **CVE-2026-87491 (Chromium issue `543557673`):** Upstream V8 commit `36079c36283aaf3d0cee0797e46ddc278988f7f2` (11 August 2026) addresses side-effect mismodeling of `WasmGetOwnProperty`: Turboshaft modeled the builtin as `Operator::kNoThrow` and non-writing (`CanReadHeapMemory().CanAllocate()`), while the Torque builtin invoked `GetPropertyWithReceiver`, allowing a forged `wasm_exception_tag_symbol` getter in an `exnref` table to mutate a `WebAssembly.Table` mid-execution and trigger an out-of-bounds write / V8 sandbox bypass (`test/mjsunit/sandbox/regress/regress-543557673.js`). Proofpoint describes the wild BlueMoon Stage 2 payload overwriting WebAssembly compiled function bodies with reflective DLL `p1`; because the raw Stage 2 JavaScript exploit body was not published in full, the exact kit-to-`543557673` bridge is labelled **inferred**, while the upstream V8 patch (`36079c36`) is **source verified**. [1][7][9][27]
- **CVE-2026-85880 (Windows ALPC):** Microsoft MSRC CVRF (`2026-Sep`), CVE/NVD, and CISA KEV classify CVE-2026-85880 under **CWE-122** (Heap-based Buffer Overflow) and **CWE-908** (Use of Uninitialized Resource). MSRC's FAQ confirms an attacker executing code inside a low-privilege AppContainer can escape the sandbox and gain `SYSTEM` privileges. Proofpoint describes an ALPC/WNF `p2` DLL enabling `SeDebugPrivilege` in the renderer token, while Volexity identifies `RtlpCreateServerAcl`. Because Windows kernel patches are closed-source, internal kernel memory layout is not reconstructed here. [1][2][12][13][14]

On the defensive engineering side, this repository includes a Python offline Sysmon Event ID 1 and Event ID 8 (`CreateRemoteThread`) correlator (`tools/hunt_chain.py`), Sigma rules (`detection/`), synthetic fixtures (`fixtures/`, including a controlled 20-scenario benchmark in `fixtures/extended-detection-scenarios.ndjson`), **41 passing unit tests** (`tests/`), a read-only V8 patch-provenance verifier (`tools/v8_patch.py`) verified directly against both upstream commits (`e0562d87` and `36079c36`), deep source-level V8 patch and compiler analyses (`docs/PATCH_ANALYSIS.md`, `docs/RESEARCH_WALKTHROUGH.md`), a normalized CVE intelligence dataset (`evidence/VULNERABILITY_INTELLIGENCE.csv`), consolidated lab logs (`evidence/LAB-VALIDATION.md`), a critical self-review (`evidence/RESEARCH_REVIEW.md`), PowerShell inventory and Sysmon collection scripts (`collect/`), an MSRC KB/build-threshold checker (`tools/windows_patch_check.py`), and read-only C++ token/process observer source (`src/win_chain_audit.cpp`). No live exploit, sandbox escape, kernel LPE, or full-chain reproduction was attempted.

# 1. Scope, safety and method

## 1.1 Scope

The assignment specifies four technical tasks: (1) vulnerability research; (2) safe reproduction and debugging; (3) exploit-chain and security-boundary analysis; and (4) detection and mitigation. Required deliverables include a README with safety scope and setup, research report with primary-source citations, safe fixtures/regression tests, redacted logs/reproduction steps, detection/mitigation guidance, and explicit limitations and unverified hypotheses.

All work in this submission remains bounded to public vendor/CVE/incident-response records, upstream open-source V8 commits, offline analysis utilities, synthetic event fixtures, and safe read-only host script validation. No public website or third-party system was targeted, and no malware, credential theft, persistence, live sandbox escape, or kernel privilege escalation was developed or executed.

## 1.2 Evidence classification rules

The report separates every claim into explicit epistemic categories:

- **Publicly documented:** stated in vendor advisories, CVE/NVD records, MSRC CVRF, CISA KEV, original incident-response reports (Proofpoint, Volexity), or official architecture docs.
- **Source verified:** upstream V8 commits (`e0562d87` and `36079c36`) and their diffs were inspected directly and verified against `https://github.com/v8/v8.git` via `tools/v8_patch.py --cve all`.
- **Locally observed:** executed and observed directly in the current environment (`unittest` suite, synthetic fixtures, PowerShell syntax & redacted `build-inventory.ps1` execution to `$env:TEMP`, `v8_patch.py` on shallow Git fetch).
- **Synthetic:** artificial Sysmon-style events used solely to validate detection rules and parser behavior.
- **Inferred:** analytical relationship or threat-model assumption derived from documented behavior (e.g., exact wild Stage 2 JS bridge to `543557673`, cross-fork applicability, unpatched host preconditions).
- **Not reproduced / Pending lab:** `d8` binary compilation and mjsunit execution, MSVC compilation of `win_chain_audit.cpp`, real Sysmon telemetry capture, and all prohibited exploit/LPE stages.

## 1.3 Research cut-off and primary sources

Research cut-off is **6 December 2026**. Primary sources verified directly in this audit include Proofpoint [1], Volexity [2][3], CVE AWG (`cveawg.mitre.org`) and NVD API v2.0 [4][5][7][8][12][13], Google Chrome Releases [6][10], Microsoft MSRC CVRF API `2026-Sep` (`CurrentReleaseDate: 2026-12-06T01:44:52Z`) [14], CISA KEV JSON feed [16][17][18], Red Hat Product Security [9], V8 upstream commits [19][27], and original researcher writeup [28].

# 2. Technical context and exploit-chain overview

## 2.1 High-level sequence

Primary incident reporting and verified V8 patch history establish the following multi-stage progression:

1. **Delivery:** Spearphishing links, reflected XSS redirects on legitimate sites, or spoofed domains deliver an HTML/JavaScript loader gated by Windows Chrome User-Agent. [1][2][3]
2. **Stage 1 — `CVE-2026-85046` (V8 Type Confusion):** Abuses mixed-kind `Array.prototype.sort` inlining (`e0562d87`, ~27-day patch gap between 7 August commit and 3 September Chrome 152 release) to build `addrof`/`fakeobj` and corrupt a `Float64Array` for arbitrary R/W **inside the V8 heap cage**. [1][6][19][28]
3. **Stage 2 — `CVE-2026-87491` (V8 OOB Write / Sandbox Bypass):** Crosses the V8 sandbox boundary to achieve native execution in the renderer process and run reflective host-fingerprinting DLL `p1` (checking OS build, token integrity/AppContainer status, `kernelbase.dll` build, and passive VM/debugger indicators). Upstream fix `36079c36` (11 August 2026 -> Chrome 153 on 8 September 2026) fixes `WasmGetOwnProperty` Turboshaft side-effect mismodeling; Proofpoint reports BlueMoon overwrote Wasm compiled function bodies via Wasm metadata corruption. [1][2][10][27]
4. **Stage 3 — `CVE-2026-85880` (Windows ALPC Kernel LPE):** If `p1` reports an un-elevated process on a gated Windows build (`17763`, `19041–19045`, `20348`, `22000`; skipping `>22000`), `p2` reflectively loads an ALPC/WNF LPE DLL targeting `RtlpCreateServerAcl` (`CWE-122` + `CWE-908`) to gain kernel R/W and enable `SeDebugPrivilege` in the renderer token. [1][2][12][14]
5. **Stage 4 — `pp` Browser-Process Injection & Post-Exploitation:** With `SeDebugPrivilege`, `pp` opens the parent Chrome browser broker process (`OpenProcess`), allocates RWX memory, writes a command stub, and runs `CreateRemoteThread` -> `CreateProcessA` outside the renderer OS sandbox (`cmd.exe /c curl -f -sS -o "%TEMP%\msgbox.exe" ...`), deploying actor-specific tools (`SUPERSTOMP`/`LONGTALE`, `GemStone`, `GRIMWEDGE`, `ShadowPad`). [1][2]

Figure 1 shows the annotated chain separating source-verified patches, documented stages, and inferred prerequisites.

![Annotated BlueMoon exploit chain distinguishing source-verified, documented, and inferred stages.](../diagrams/chain.png)

Figure 2 summarizes the nested security boundaries crossed at each stage.

![Nested V8 heap, Chromium renderer OS, browser broker, and Windows kernel boundaries.](../diagrams/boundaries.png)

## 2.2 Why the boundaries are separate

- **V8 Heap Sandbox:** In-process pointer-compressed memory isolation confining V8 objects; Stage 1 alone remains trapped inside this cage. [23]
- **Chromium Renderer OS Sandbox:** Restricted Windows token (AppContainer / Low IL), Job Object, and process mitigations; Stage 2 native execution (`p1`) still runs inside this OS sandbox. [22]
- **Site Isolation & Browser Broker:** Site Isolation isolates origins across renderer processes; the Medium-IL browser broker owns privileged OS interactions and mediates Mojo IPC. [21][22][24]
- **Windows Kernel Boundary:** Enforces token integrity, AppContainer boundaries, and handle access; Stage 3 defeats this boundary so `pp` can inject directly into the parent broker. [1][14]

# 3. Task 1 — Vulnerability research

## 3.1 CVE summary

| Stage | Identifier | Component / CWE | CVSS v3.1 & KEV | Publicly reported role | Evidence confidence |
|---|---|---|---|---|---|
| 1 | CVE-2026-85046 | Chrome V8; Type Confusion (`CWE-843`) | `8.8 High` (CISA-ADP); KEV `2026-09-04` (due `2026-09-18`) | Mixed-kind `Array.prototype.sort` JIT confusion; R/W inside V8 heap cage | **High** (CVE, Chrome Releases, commit `e0562d87` source verified) |
| 2 | CVE-2026-87491 | Chrome V8; Out-of-Bounds Write (`CWE-787`) | `8.8 High` (CISA-ADP; Chrome Medium); KEV `2026-09-09` (due `2026-09-23`) | V8 sandbox bypass (`WasmGetOwnProperty` CrBug `543557673` / Wasm metadata -> `p1`) | **High** for CVE, Chrome 153 fix & commit `36079c36`; **Inferred** for wild kit JS exact bridge |
| 3 | CVE-2026-85880 | Windows ALPC; `CWE-122` + `CWE-908` | `7.8 High` (`AV:L/AC:L/PR:L/UI:N`); KEV `2026-09-08` (due `2026-09-22`) | ALPC/WNF kernel LPE (`RtlpCreateServerAcl`) enabling `SeDebugPrivilege` | **High** for CVE/CWE/MSRC KBs & chain role; **Low/Medium** for closed kernel internals |

## 3.2 CVE-2026-85046 — V8 type confusion

**Affected versions & disclosure:** Google Chrome prior to `152.0.7977.82` (Windows/macOS fixed in `152.0.7977.82/.83`, Linux `152.0.7977.82`, released 3 September 2026; Chromium issue `542403045`, reported 4 August 2026 by Salvatore Gulizia / Serotav). [4][6][18][28]

**Root cause (source verified):** Introduced in V8 commit `66a3f1e94d4b681bff6476a876067a3c79a853f0` alongside `Array.fill()` elements-kind narrowing (`CL 6285929`), `CanInlineArrayIteratingBuiltin` and Maglev's `TryReduceArrayPrototypeSort` unioned polymorphic receiver elements kinds (`{PACKED_SMI, PACKED}` -> `PACKED_ELEMENTS`). Because inlined `Array.prototype.sort` snapshots elements into a temporary `FixedArray`, executes a user-supplied `comparefn`, and copies the snapshot back specialized on the union kind, a `comparefn` calling `a.fill(0)` narrows the live array back to `PACKED_SMI_ELEMENTS`. The post-callback map guard accepted the narrowed map because it belonged to the original polymorphic map set, storing `HeapObject` pointers directly into a Smi-elements array without write barriers—creating `addrof`/`fakeobj` and `Float64Array` R/W inside the V8 heap cage. [1][19][28]

**Upstream fix:** Commit `e0562d87ad9c17042b581582c99237d798572e67` (7 August 2026, Jakob Linke, `refs/heads/main@{#109116}`) requires all receiver maps to share identical elements kinds in both TurboFan (`src/compiler/js-call-reducer.cc`, `all_elements_kinds_equal()`) and Maglev (`src/maglev/maglev-graph-builder.cc`), falling back to the generic builtin for mixed kinds, and adds `test/mjsunit/regress/regress-crbug-542403045.js`. The 27-day interval between 7 August 2026 and 3 September 2026 enabled patch-gap weaponization. [1][2][19]

**Mitigations & confidence:** Patch Chrome/Chromium (`>= 152.0.7977.82/.83`) and downstream forks; verify V8 commit provenance via `tools/v8_patch.py`; run `regress-crbug-542403045` in an offline `d8` build. **Confidence:** High (source verified).

## 3.3 CVE-2026-87491 — V8 out-of-bounds write / sandbox bypass

**Affected versions & disclosure:** Google Chrome prior to `153.0.8010.36` (Linux `153.0.8010.36`, Windows/macOS `153.0.8010.36/.37`, released 8 September 2026; Chromium issue `543557673`, reported 6 August 2026 by Jihyeon Jeong, Compsec Lab, Seoul National University; CERT-In `CIVN-2026-0450`; Red Hat CVE record; CISA KEV 9 September 2026). [7][8][9][10][11][17]

**Root cause (source verified in V8 commit `36079c36`):** Upstream V8 commit `36079c36283aaf3d0cee0797e46ddc278988f7f2` (*"[wasm][sandbox] Fix side effects of WasmGetOwnProperty builtin"*, 11 August 2026, Jakob Kummerow, `refs/heads/main@{#109190}`, `Fixed: 543557673`) reveals an effect-modeling flaw in Turboshaft and WebAssembly exception handling. `BuiltinCallDescriptor::WasmGetOwnProperty` in `src/compiler/turboshaft/builtin-call-descriptors.h` declared `Operator::kNoThrow` and `OpEffects` of `base_effects.CanReadHeapMemory().CanAllocate()`—asserting to Turboshaft passes such as Late Load Elimination that it could not write heap memory or execute arbitrary JS. However, the Torque builtin (`src/builtins/wasm.tq`) called `GetPropertyWithReceiver`. Using an in-sandbox memory-corruption primitive (such as Stage 1) to place an ordinary `JSObject` into an exported Wasm `exnref` table and overwrite its descriptor key with the private `wasm_exception_tag_symbol` pointing to an accessor getter allowed `WasmGetOwnProperty` to invoke arbitrary JavaScript. That getter could mutate an imported `WebAssembly.Table` across an optimized `call_indirect` while cached instance/dispatch state remained un-invalidated, enabling an out-of-bounds write / V8 sandbox escape (`test/mjsunit/sandbox/regress/regress-543557673.js`). [27]

**Upstream fix:** Commit `36079c36` deletes the Torque `WasmGetOwnProperty` builtin and implements a context-free CSA `TF_BUILTIN(WasmGetOwnProperty, WasmBuiltinsAssembler)` (`NeedsContext{false}`) in `src/builtins/builtins-wasm-gen.cc` (updating `builtins-definitions.h`, `builtin-call-descriptors.h`, `liftoff-compiler.cc`, and `turboshaft-graph-interface.cc`). The new builtin checks `!IsSpecialReceiverInstanceType` and `PropertyKind::kData` and returns `undefined` for getters/accessors without invoking JavaScript. [27]

**Nuance vs. incident-response summary:** Proofpoint summarizes BlueMoon's Stage 2 as overwriting compiled WebAssembly function bodies with reflective DLL `p1` via Wasm metadata corruption (`CVE-2026-87491`). Because Proofpoint and Volexity did not publish the full raw Stage 2 JavaScript exploit payload, this report labels the exact wild JS trigger bridge as **inferred**, while the official V8 fix commit (`36079c36`) for `CVE-2026-87491` is **source verified**. [1][2][27]

## 3.4 CVE-2026-85880 — Windows ALPC local privilege escalation

**Affected classification & advisory metadata:** Microsoft MSRC CVRF (`2026-Sep`, Rev 1.0 `2026-09-08`, Rev 1.1 `2026-09-16`, `CurrentReleaseDate: 2026-12-06`), CVE/NVD, and CISA KEV identify **CWE-122** (Heap-based Buffer Overflow) and **CWE-908** (Use of Uninitialized Resource) in Windows ALPC, with CVSS v3.1 base score `7.8 High` (`CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H`, temporal `7.2`, `E:F/RL:O/RC:C`). MSRC explicitly acknowledges Mark Kelly, David Galazin, and Jeremy Hedges (Proofpoint Inc.) and Volexity, and states in its FAQ: *"An attacker who can execute code in a low-privilege AppContainer could exploit this vulnerability locally to escape the sandbox and elevate privileges on the affected system"* to **SYSTEM**. [12][13][14][16]

**Authoritative MSRC affected products, fixed builds, and KBs (from MSRC CVRF `2026-Sep`):**

| Windows product | Vulnerable before | Fixed build threshold | MSRC KB |
|---|---:|---:|---|
| Windows 10 Version 1607 (32/x64) | `10.0.14393.0` | `10.0.14393.9512` | KB5123099 |
| Windows Server 2016 (+ Server Core) | `10.0.14393.0` | `10.0.14393.9512` | KB5123099 |
| Windows 10 Version 1809 (32/x64) | `10.0.17763.0` | `10.0.17763.9245` | KB5122876 |
| Windows Server 2019 (+ Server Core) | `10.0.17763.0` | `10.0.17763.9245` | KB5122876 |
| Windows 10 Version 21H2 (32/x64/ARM64) | `10.0.19044.0` | `10.0.19044.7725` | KB5122878 |
| Windows 10 Version 22H2 (32/x64/ARM64) | `10.0.19045.0` | `10.0.19045.7725` | KB5122878 |
| Windows Server 2012 (+ Server Core) | `6.2.9200.0` | `6.2.9200.26349` | KB5123065 |
| Windows Server 2012 R2 (+ Server Core) | `6.3.9600.0` | `6.3.9600.23398` | KB5123066 |
| Windows Server 2022 (+ Server Core) | `10.0.20348.0` | `10.0.20348.5622` | KB5122882 |

**Root cause & kit build checks:** Proofpoint reports `p2` exploits ALPC/WNF (DLL compiled in 2025) to obtain kernel R/W and enable `SeDebugPrivilege` in the renderer token; Volexity identifies `RtlpCreateServerAcl`. Proofpoint and Volexity also report that `p1`/`p2` gated LPE execution to Windows builds `17763`, `19041–19045`, `20348`, and `22000` (skipping all builds `> 22000`). Those kit checks must **not** be conflated with Microsoft's affected-products list: builds `19041–19043` are end-of-service, and Windows 11 `22000` does not appear in MSRC CVRF `2026-Sep` for CVE-2026-85880. `tools/windows_patch_check.py` explicitly labels both `19041–19043` and `22000` (as well as newer builds such as `26300`) as `undetermined`. [1][2][14]

## 3.5 Exploit prerequisites and analytical assumptions

| Item | Classification | Explanation |
|---|---|---|
| Victim renders attacker-controlled HTML/JS/Wasm in Windows Chrome | Publicly documented | Observed via phishing, XSS redirects, and spoofed sites [1][2][3]. |
| Browser version precedes `< 152.0.7977.82` / `< 153.0.8010.36` | Publicly documented | Fixed release boundaries confirmed in Chrome Releases and CVE records [4][6][7][10]. |
| Stage 1 achieves V8 heap R/W via `Array.prototype.sort` mixed-kind bug | Publicly documented + Source verified | Fix `e0562d87` directly verified; Proofpoint details `addrof`/`fakeobj` -> `Float64Array` [1][19]. |
| Stage 2 crosses V8 sandbox to native renderer execution (`p1`) | Source verified (patch) + Inferred (kit JS) | `36079c36` directly verified; exact Stage 2 JS code in captured kit unpublished [1][27]. |
| Windows host runs unpatched build accepted by `p1`/`p2` gate | Prerequisite / Unverified per host | Must compare exact OS product, UBR, and KB against MSRC [14]. |
| `p2` enables `SeDebugPrivilege` -> `pp` injects into parent `chrome.exe` | Publicly documented | Reported by Proofpoint and Volexity; kernel/injection triggers not reproduced [1][2]. |

## 3.6 Chrome and Windows mitigations

| Layer | Control | Role | Limitation |
|---|---|---|---|
| V8 | Chrome `>= 152.0.7977.82/.83` & `>= 153.0.8010.36/.37` | Removes `CVE-2026-85046` & `CVE-2026-87491` | Does not fix downstream forks until merged or patch Windows ALPC |
| V8 | V8 Heap Sandbox | Confines Stage 1 object corruption to V8 cage | Bypassed by separate Stage 2 flaw (`CVE-2026-87491`) |
| Chromium | Renderer OS Sandbox (AppContainer / Low IL / Job) | Traps Stage 2 native code (`p1`) in restricted token | Defeated if local kernel LPE (`CVE-2026-85880`) succeeds |
| Chromium | Site Isolation & Mojo IPC policy | Restricts cross-site data exposure & IPC surface | Bypassed via direct OS process injection (`pp`) once LPE grants `SeDebugPrivilege` |
| Windows | MSRC cumulative updates (`KB5123099`..`KB5122882`) | Patches ALPC `CWE-122` / `CWE-908` defect | Requires reboot & exact UBR/servicing channel check |
| Windows | Standard-user / least privilege + EDR | Limits pre-LPE privilege and monitors ID 1 / ID 8 / ID 10 | Does not patch kernel defect; telemetry is not CVE proof |

# 4. Task 2 — Safe reproduction and debugging

## 4.1 Safe evidence boundary

Consistent with assignment rules, this work selects non-weaponized source provenance, official upstream regression verification methodology, offline Python/PowerShell tooling, and synthetic event fixtures. No vulnerable Chrome build, sandbox-escape PoC, ALPC kernel trigger, or process injector was compiled or executed.

## 4.2 Environment and verification results observed

The following safe checks were executed directly in the workspace Windows environment (`Windows`, build `26300.9974`, Python `3.13.0`, Git `2.54.0`, Windows PowerShell `5.1.26100.9818`):

1. **Automated Python unit tests (`python -B -m unittest discover -s tests -v`):** All **41 tests** passed (`evidence/test-results.txt`), covering JSON/NDJSON loading, 7-digit Windows `SystemTime` normalization, `ProcessGuid` lineage isolation against PID reuse and inconsistent metadata, long-lived browser `ProcessGuid` correlation vs. intermediate 180s windows, Event ID 8 suppression restricted to canonical `System32` paths / valid browser targets / clean `StartModule` / Event ID 1 context (`evaluate_system_injector`), `find_telemetry_gaps`, audited scenario/observable experiment metrics, V8 patch verifier logic (rejecting `--depth=1` rootless grafts), and MSRC KB/build-threshold classification.
2. **Real upstream V8 commit provenance verification (`tools/v8_patch.py --cve all`):** Verified at `2026-12-06T17:12:45Z` against a temporary `--filter=blob:none --depth=2` checkout of V8 (cleaned up afterward), returning `"expected_files_present": true` and exit code `0` for both `e0562d87` (3 files) and `36079c36` (7 files). Diff-level analysis is recorded in `docs/PATCH_ANALYSIS.md`.
3. **Synthetic telemetry correlation (`tools/hunt_chain.py`) & audited experiment:**
   - `fixtures/synthetic-events.ndjson` (5 events) -> 2 alerts, `0` telemetry gaps (`medium` PowerShell + `high` curl; saved in `evidence/synthetic-hunt-output.json`).
   - `fixtures/synthetic-bluemoon-telemetry.ndjson` (6 events modeling Event ID 8 renderer->broker injection + `cmd.exe /c curl` + `curl.exe` + benign `curl.exe --version`) -> 3 `high` alerts, `0` telemetry gaps (`BLUEMOON-LIKE-BROWSER-REMOTE-THREAD` and `BLUEMOON-LIKE-BROWSER-DESCENDANT-EXECUTION`), ignoring the benign control (`evidence/synthetic-bluemoon-hunt-output.json`).
   - `fixtures/extended-detection-scenarios.ndjson` (20 scenarios `N1`–`N10` and `P1`–`P10`; 24 NDJSON records): audited telemetry-observable evaluation (`N=18`, separating missing-parent `P8` and empty-CLI `P9` as `UNOBSERVABLE` via `find_telemetry_gaps`) yielded `TP=7, FP=2, FN=1, TN=8` (**Precision `0.7778`**, **Recall `0.8750`**, **F1 `0.8235`**; `positive_telemetry_observability_rate=0.8000`), while preserving the strict `N=20` historical baseline (`FN=3`, **Recall `0.7000`**, **F1 `0.7368`**; saved in `evidence/detection-experiment-results.json` and analyzed in `evidence/DETECTION-EXPERIMENT.md`). Note that `find_telemetry_gaps` also flags `N8`'s missing boot-time Event ID 1 record (`missing_source_process_event_for_system_injector`) so Event ID 8 path-only limitations stay explicit.
4. **PowerShell script audit & safe host validation:**
   - Fixed `Set-StrictMode -Version Latest` crashes in `collect/build-inventory.ps1` (missing `DisplayVersion`/`UBR` on older Windows 10/Server builds) and `collect/sysmon-process.ps1` (empty `<Data/>` XML nodes lacking `#text`), and added `-Redact` support plus per-user Chromium path discovery.
   - Syntax parser verified `0` errors on both scripts. `build-inventory.ps1 -Redact` executed safely to `$env:TEMP` (`host_name = "<REDACTED_HOST>"`, `build = 26300.9974`, `browsers = 3`) and `windows_patch_check.py` returned `"status": "undetermined"`; personal host output was deleted and not stored in the repository. `sysmon-process.ps1` passed StrictMode XML parsing checks on synthetic Event ID 1 XML and exited cleanly when Sysmon was absent on the host.
5. **Final review fixes (8 December 2026):** The example Sysmon configuration (`collect/sysmon-config-example.xml`) was not well-formed XML and has been corrected and extended with Event ID 10. `tools/hunt_chain.py` was discarding Event ID 8 process-ID fields during normalisation, which disabled the source-PID consistency check; this is fixed and covered by a new unit test. Fixture outputs and experiment metrics are unchanged (`evidence/LAB-VALIDATION.md` section 2.7).
6. **Toolchain probes & items pending dedicated isolated lab execution (`evidence/LAB-VALIDATION.md`):**
   - **C++ observer (`src/win_chain_audit.cpp`):** Visual Studio MSVC (`cl.exe`) is absent here (CMake `3.25.0` exited `1` lacking MSVC; legacy MinGW `g++ 6.3.0` exited `1` lacking `WC_ERR_INVALID_CHARS`, `TokenIsAppContainer`, and const `PLUID`). Must be compiled with MSVC + CMake in a Windows VM (`cmake -S . -B build -A x64`).
   - **V8 `d8` execution:** `depot_tools`, `gn`, `ninja`, and `d8` are not installed; building `d8` on fixed revisions and running `mjsunit/regress/regress-crbug-542403045` and `mjsunit/sandbox/regress/regress-543557673` remains pending in an offline V8 lab.
   - **Live Sysmon export:** `Microsoft-Windows-Sysmon/Operational` is absent/unauthorized locally; pending an authorized VM with Sysmon installed.

## 4.3 What the evidence does and does not prove

| Evidence | It can prove | It cannot prove |
|---|---|---|
| V8 commit provenance (`e0562d87` & `36079c36`) | Both upstream patches exist and modify exact compiler/Wasm/test files | Local browser vulnerability or exploitability |
| Fixed V8 `d8` regression (pending offline lab) | Compiled revision satisfies the patched invariants | Sandbox escape or Windows ALPC LPE |
| Redacted Windows inventory + `windows_patch_check.py` | Local OS build/UBR, KBs, browser versions, hashes & signatures | Vulnerability without checking MSRC servicing channel/supersedence |
| Synthetic Sysmon ID 1 / ID 8 outputs | Detection script & Sigma logic behave correctly on controlled inputs | Real endpoint compromise or CVE attribution |

# 5. Task 3 — Exploit-chain and security-boundary analysis

## 5.1 Boundary-by-boundary transition requirements

1. **Untrusted content -> V8 Heap Cage (`CVE-2026-85046`):** Requires unpatched V8 (`< 152.0.7977.82`), JIT optimization of polymorphic `Array.prototype.sort` feedback (`<= 16` elements in Maglev), and `a.fill(0)` callback narrowing. Outcome stays confined inside V8's pointer-compressed heap sandbox (`addrof`/`fakeobj`).
2. **V8 Heap Cage -> Native Renderer (`CVE-2026-87491`):** Requires V8 `< 153.0.8010.36` and a separate sandbox-escape primitive (`WasmGetOwnProperty` effect flaw in `543557673` / Wasm metadata corruption) to gain native code execution (`p1`).
3. **Native Renderer -> Windows Kernel (`CVE-2026-85880`):** Native code inside the renderer still holds an AppContainer / Low-IL restricted token. `p1` must verify an eligible unpatched Windows build (`17763`, `19041–19045`, `20348`, `22000`) before `p2` triggers ALPC/WNF (`RtlpCreateServerAcl`) to elevate and enable `SeDebugPrivilege`.
4. **Compromised Renderer -> Parent Browser Broker (`pp`):** Instead of exploiting a Mojo IPC validation bug in the browser process, BlueMoon uses kernel-granted `SeDebugPrivilege` to call `OpenProcess`, `VirtualAllocEx`, `WriteProcessMemory`, and `CreateRemoteThread` on the parent `chrome.exe` broker—executing `cmd.exe /c curl ...` outside the renderer OS sandbox.

## 5.2 Impact of Site Isolation, renderer sandboxing, and OS mitigations

- **Site Isolation:** Prevents a compromised renderer from reading cross-site cookies/DOM via normal IPC, reducing blast radius prior to LPE; cannot block Stage 1/2 V8 bugs or post-LPE broker injection.
- **Renderer Sandbox:** Crucial barrier forcing attackers to chain a third zero-day (`CVE-2026-85880`) in Windows kernel; renders browser-only exploits incapable of full host takeover on patched Windows systems.
- **OS Mitigations & Patching:** Patching Chrome breaks Stages 1–2; patching Windows ALPC breaks Stage 3 even if a browser flaw exists; standard-user tokens still restrict post-LPE damage if kernel privilege escalation is avoided or blocked.

# 6. Task 4 — Detection and mitigation

## 6.1 Telemetry opportunities

| Source | Fields / Events | Defensive Use | Limitations / Noise |
|---|---|---|---|
| **Sysmon Event ID 1 / Sec 4688** | `Image`, `ParentImage`, `CommandLine`, `ProcessGuid`, `IntegrityLevel`, `User` | Detect `chrome.exe`/`msedge.exe`/`brave.exe`/`vivaldi.exe`/`opera.exe` spawning `cmd.exe`, `powershell.exe`, `curl.exe`, script hosts | Extensions, updaters, developer workflows; ProcessGuid prevents PID reuse errors |
| **Sysmon Event ID 8 (`CreateRemoteThread`)** | `SourceImage`, `TargetImage`, `SourceProcessGuid`, `TargetProcessGuid`, `StartModule` | Detect renderer-to-broker (`chrome.exe -> chrome.exe`) or external thread injection (`pp`) | EDR/DLP hooks, accessibility tools, Crashpad/GPU helpers |
| **Sysmon Event ID 10 (`ProcessAccess`)** | `SourceImage`, `TargetImage`, `GrantedAccess` | Detect `OpenProcess` with `PROCESS_VM_WRITE \| PROCESS_CREATE_THREAD` against browsers | High volume if untuned; AV/EDR frequently opens browser handles |
| **Sysmon ID 7 / ID 22 & Token Audit** | Image loads, DNS queries, renderer `SeDebugPrivilege` | Spot post-exploitation staging (`curl` DNS, `Secure Preferences` edits, token anomalies) | No generic user-mode event log proves `CVE-2026-85880` ALPC exploit |
| **Browser & OS Inventories** | Chrome file/product version, OS build/UBR, KBs | Patch verification and pre-patch exposure windows | Build numbers alone require MSRC channel/KB cross-check |

## 6.2 Implemented detection logic & false-positive tuning

- `tools/hunt_chain.py` correlates both Event ID 1 browser-descendant execution (`browser_ancestor`: requiring valid chronological timestamps and `ParentImage`/PID consistency across `ProcessGuid` links, enforcing `window_seconds = 180` strictly on ephemeral intermediate ancestors while exempting `ProcessGuid`-authenticated long-lived root `BROWSERS` processes) and Event ID 8 `CreateRemoteThread` into Chromium-family browsers (suppressing `csrss.exe`/`wininit.exe`/`services.exe` only when canonical `System32`/`\SystemRoot\System32\` paths, standard Chromium target paths, clean `StartModule`, and Event ID 1 parent/user metadata agree; matching `detection/chrome-browser-process-injection.yml`), explicitly outputting `cve_exploitation_proven: false` and surfacing incomplete inputs via `find_telemetry_gaps`.
- `detection/chrome-descendant-execution.yml` and `detection/chrome-browser-process-injection.yml` provide Sigma-style rules for SIEM deployment.
- **Audited detection experiment (`evidence/DETECTION-EXPERIMENT.md`):** Evaluated `hunt_chain.py` across 20 balanced synthetic scenarios (`fixtures/extended-detection-scenarios.ndjson`). Separating missing-ancestry (`P8`) and empty-CLI (`P9`) scenarios into `UNOBSERVABLE` via `find_telemetry_gaps` yields `TP=7, FP=2, FN=1, TN=8` on `18` observable scenarios (**Precision `0.7778`**, **Recall `0.8750`**, **F1 `0.8235`**; `evidence/detection-experiment-results.json`), while preserving the strict `N=20` historical baseline (`FN=3`, **Recall `0.7000`**, **F1 `0.7368`**). Two FPs remain (`N9` benign SSO `cmd.exe`, `N10` accessibility `screenreader.exe` Event ID 8) alongside one observable FN (`P10` delayed intermediate `+600s > 180s`). These synthetic measurements do not establish production SOC detection rates.
- **False-positive tuning & remaining limits:** Filter narrow, signed allowlists combining parent command line, Authenticode signature, binary path, and host role for SSO/accessibility hosts (`N9`, `N10`), noting that Event ID 8 telemetry exported by `sysmon-process.ps1` lacks digital signature and host-role fields unless joined to boot-time Event ID 1 or EDR process telemetry. Never whitelist signed dual-use utilities (`cmd.exe`, `curl.exe`) or basename-only system names globally.

## 6.3 Patch validation, IR priorities, and non-exploit verification

1. **Containment & IR:** Isolate affected host via EDR -> preserve Sysmon/EDR logs (IDs 1, 8, 10, 22), Chrome `Preferences`/`Secure Preferences`/extensions (`LONGTALE`/`GemStone`), and scheduled tasks (`GRIMWEDGE`) -> revoke browser cookies/session tokens -> patch Chrome (`>= 153.0.8010.36/.37`) and Windows (`KB5123099`..`KB5122882`) -> rebuild if kernel integrity is uncertain.
2. **Non-exploit verification:** Confirm browser versions/Authenticode hashes and Windows UBR/KB via `build-inventory.ps1 -Redact` + `windows_patch_check.py`; verify upstream V8 commits (`v8_patch.py --cve all`) and run fixed mjsunit tests (`regress-crbug-542403045`, `regress-543557673`) on an offline `d8` build; validate detection rules against synthetic fixtures.

# 7. Assignment compliance matrix & submission status

| Assignment requirement | Status | Supporting evidence in repository |
|---|---|---|
| **Task 1:** CVEs, components, affected versions, CVSS/KEV verified against primary advisories | **Completed** | Sections 3.1–3.4; `docs/REFERENCES.md`; `evidence/VULNERABILITY_INTELLIGENCE.csv` (CVE AWG, NVD, Chrome Releases, MSRC CVRF `2026-Sep`, CISA KEV) |
| **Task 1:** Root cause & deep upstream V8 compiler/patch analysis | **Completed** | `docs/PATCH_ANALYSIS.md`, `docs/RESEARCH_WALKTHROUGH.md` (`e0562d87` Maglev/TurboFan & `36079c36` Turboshaft `WasmGetOwnProperty`); MSRC/Proofpoint/Volexity `CVE-2026-85880` (`CWE-122`+`CWE-908`, `RtlpCreateServerAcl`) |
| **Task 1 & 3:** Exploit-chain & security-boundary diagrams distinguishing documented vs inferred/unverified | **Completed** | `diagrams/chain.svg`, `diagrams/chain.png`, `diagrams/boundaries.svg`, `diagrams/boundaries.png`, `docs/CHAIN.md`, `docs/BOUNDARIES.md` |
| **Task 2:** V8 patch-provenance verification against real upstream commits | **Completed** | `tools/v8_patch.py --cve all` verified on `--depth=2` fetch (`2026-12-06T17:12:45Z`, `e0562d87` & `36079c36`); `evidence/v8-source-verification.md`; `evidence/LAB-VALIDATION.md` |
| **Task 2:** Safe offline regression tests, synthetic telemetry & audited experiment | **Completed** | **41** passing unit tests (`evidence/test-results.txt`); `fixtures/synthetic-events.ndjson`, `synthetic-bluemoon-telemetry.ndjson`, & `extended-detection-scenarios.ndjson` (`evidence/DETECTION-EXPERIMENT.md`, `evidence/detection-experiment-results.json`) |
| **Task 2:** Windows PowerShell scripts validated safely on Windows host | **Partially completed** | Syntax parsed cleanly (`0` errors); `build-inventory.ps1 -Redact` tested to `$env:TEMP`; `sysmon-process.ps1` tested on synthetic XML & missing-log guard (Sysmon not installed locally; see `evidence/LAB-VALIDATION.md`) |
| **Task 2:** Native C++ observer (`win_chain_audit.cpp`), V8 `d8` mjsunit execution & genuine Sysmon capture | **Not completed (pending lab)** | MSVC `cl.exe` absent (CMake exit `1`, MinGW exit `1`); `depot_tools`/`d8` absent; Sysmon absent; exact blockers & lab commands in `evidence/LAB-VALIDATION.md` & `reproduction/README.md` |
| **Task 3:** Boundary analysis (`V8 sandbox`, `Renderer OS sandbox`, `Site Isolation`, `Broker`, `Kernel`) & telemetry map | **Completed** | Section 5, `docs/BOUNDARIES.md`, `diagrams/boundaries.png` |
| **Task 4:** Detection rules, false-positive analysis, IR playbook & non-exploit remediation verification | **Completed** | Section 6, `tools/hunt_chain.py`, `detection/*.yml`, `collect/sysmon-config-example.xml`, `mitigation/DETECTION_AND_RESPONSE.md`, `evidence/DETECTION-EXPERIMENT.md` |
| **Safety and evidence classification:** No live exploit or fabricated evidence; claim ledger & critical self-review | **Completed** | `SECURITY.md`, `evidence/claim-ledger.csv`, `evidence/RESEARCH_REVIEW.md`, `evidence/README.md`, `SUBMISSION_STATUS.md` |

# 8. Limitations and conclusion

This submission completes the primary-source vulnerability research (`evidence/VULNERABILITY_INTELLIGENCE.csv`), deep source-level V8 patch and compiler walkthroughs (`docs/PATCH_ANALYSIS.md`, `docs/RESEARCH_WALKTHROUGH.md`), V8 patch-provenance verification (`e0562d87` and `36079c36`), annotated chain and boundary diagrams, hardened offline Python detection/patch tooling with an audited 20-scenario experiment (`evidence/DETECTION-EXPERIMENT.md`), 41 passing unit tests, PowerShell StrictMode validation, defensive IR playbook, consolidated lab log (`evidence/LAB-VALIDATION.md`), and critical self-review (`evidence/RESEARCH_REVIEW.md`). It does **not** claim independent reproduction of the Windows kernel exploit, live V8 `d8` runtime test execution, MSVC binary compilation, genuine host Sysmon capture, or any prohibited live exploit stage. Those boundaries are documented explicitly in `evidence/claim-ledger.csv`, `evidence/LAB-VALIDATION.md`, and `SUBMISSION_STATUS.md`.

# Appendix A — Reproducible commands

```bash
# Python tests, synthetic telemetry runs & controlled 20-scenario fixture (from bluemoon_submission/)
python -m unittest discover -s tests -v
python tools/hunt_chain.py fixtures/synthetic-events.ndjson --output evidence/synthetic-hunt-output.json
python tools/hunt_chain.py fixtures/synthetic-bluemoon-telemetry.ndjson --output evidence/synthetic-bluemoon-hunt-output.json
python tools/hunt_chain.py fixtures/extended-detection-scenarios.ndjson

# Verify both upstream V8 commits on a depth-2 shallow clone
git init v8-check
git -C v8-check fetch --filter=blob:none --depth=2 https://github.com/v8/v8.git e0562d87ad9c17042b581582c99237d798572e67 36079c36283aaf3d0cee0797e46ddc278988f7f2
python tools/v8_patch.py --repo v8-check --cve all
```

```powershell
# Authorized Windows lab VM commands
.\collect\build-inventory.ps1 -OutputPath .\evidence\windows-inventory.json -Redact
python tools\windows_patch_check.py --inventory .\evidence\windows-inventory.json
.\collect\sysmon-process.ps1 -Hours 24 -EventIds 1,8 -OutputPath .\evidence\sysmon-process.ndjson -Redact
cmake -S . -B build -A x64
cmake --build build --config Release
.\build\Release\win_chain_audit.exe | Out-File -Encoding utf8 .\evidence\win-chain-audit.ndjson
```

# References

1. Proofpoint, **“Once in a BlueMoon: Multiple State-Aligned Threat Actors Rapidly Adopt Novel Exploit Chain Using Chrome and Windows Zero-Days,”** 9 September 2026. https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit
2. Volexity, **“Mind the (Patch) Gap: Multiple Chinese Threat Actors Chain 0-day Exploits in Chrome & Windows,”** 9 September 2026. https://www.volexity.com/blog/2026/09/09/mind-the-patch-gap-multiple-chinese-threat-actors-chain-0-day-exploits-in-chrome-windows/
3. Volexity, **“Mind the (Patch) Gap, Part 2: Fake Websites Used to Deploy Chrome & Windows 0-Day Exploits,”** 21 September 2026. https://www.volexity.com/blog/2026/09/21/mind-the-patch-gap-part-2-fake-websites-used-to-deploy-chrome-windows-0-day-exploits/
4. CVE Program, **CVE-2026-85046.** https://www.cve.org/CVERecord?id=CVE-2026-85046
5. NVD, **CVE-2026-85046.** https://nvd.nist.gov/vuln/detail/CVE-2026-85046
6. Google Chrome Releases, **Stable Channel Update for Desktop** (Chrome `152.0.7977.82/.83`), 3 September 2026. https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_01882797386.html
7. CVE Program, **CVE-2026-87491.** https://www.cve.org/CVERecord?id=CVE-2026-87491
8. NVD, **CVE-2026-87491.** https://nvd.nist.gov/vuln/detail/CVE-2026-87491
9. Red Hat Product Security, **CVE-2026-87491.** https://access.redhat.com/security/cve/cve-2026-87491
10. Google Chrome Releases, **Stable Channel Update for Desktop** (Chrome `153.0.8010.36/.37`), 8 September 2026. https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_0808145027.html
11. CERT-In, **CIVN-2026-0450**, 9 September 2026. https://www.cert-in.org.in/s2cMainServlet?VLCODE=CIVN-2026-0450&pageid=PUBVLNOTES01
12. CVE Program, **CVE-2026-85880.** https://www.cve.org/CVERecord?id=CVE-2026-85880
13. NVD, **CVE-2026-85880.** https://nvd.nist.gov/vuln/detail/CVE-2026-85880
14. Microsoft Security Response Center, **CVE-2026-85880** (MSRC CVRF `2026-Sep`, `CurrentReleaseDate: 2026-12-06`). https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-85880
15. OpenAdvisories, **CVE-2026-85880.** https://www.openadvisories.org/vuln/CVE-2026-85880
16. CISA KEV addition, **CVE-2026-85880**, 8 September 2026. https://www.cisa.gov/news-events/alerts/2026/09/08/cisa-adds-four-known-exploited-vulnerabilities-catalog
17. CISA KEV addition, **CVE-2026-87491**, 9 September 2026. https://www.cisa.gov/news-events/alerts/2026/09/09/cisa-adds-four-known-exploited-vulnerabilities-catalog
18. CISA KEV addition, **CVE-2026-85046**, 4 September 2026. https://www.cisa.gov/news-events/alerts/2026/09/04/cisa-adds-one-known-exploited-vulnerability-catalog
19. V8 commit `e0562d87ad9c17042b581582c99237d798572e67`, 7 August 2026 (`Fixed: 542403045`). https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67
20. Chromium, **Multi-process Architecture.** https://www.chromium.org/developers/design-documents/multi-process-architecture/
21. Chromium, **Site Isolation Design Document.** https://www.chromium.org/developers/design-documents/site-isolation/
22. Chromium, **Windows Sandbox Design Documentation.** https://chromium.googlesource.com/chromium/src/+/main/docs/design/sandbox.md
23. V8, **V8 Sandbox Architecture.** https://github.com/v8/v8/blob/main/docs/sandbox/architecture.md
24. Chromium, **Threat Model and Defenses Against Compromised Renderers.** https://chromium.googlesource.com/chromium/src/+/master/docs/security/compromised-renderers.md
25. V8, **Building with GN.** https://v8.dev/docs/build-gn
26. BleepingComputer, **“New 'BlueMoon' kit exploited Windows and Chrome zero-day flaws,”** 10 September 2026. https://www.bleepingcomputer.com/news/security/new-bluemoon-kit-exploited-windows-and-chrome-zero-day-flaws/
27. V8 commit `36079c36283aaf3d0cee0797e46ddc278988f7f2`, 11 August 2026 (`Fixed: 543557673`). https://github.com/v8/v8/commit/36079c36283aaf3d0cee0797e46ddc278988f7f2
28. Salvatore Gulizia (Serotav), **“When Sorting Leads To Confusion,”** August/September 2026. https://serotav.github.io/Writeups/v8/when-sorting-leads-to-confusion/
