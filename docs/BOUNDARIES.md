# Security-boundary analysis

## 1. Boundary hierarchy (conceptual and implementation)

Chromium and Windows enforce four nested, independent security boundaries between untrusted web content and full OS control. See [boundaries.png](../diagrams/boundaries.png) for the visual map.

1. **V8 Heap Sandbox (in-process memory isolation):**
   - *Conceptual role:* Confines V8-managed JavaScript and WebAssembly objects inside a bounded virtual-address reservation (using pointer compression / trusted tables) so memory corruption inside V8 objects does not directly provide arbitrary process-wide memory write.
   - *BlueMoon interaction:* **Stage 1 (`CVE-2026-85046`)** creates type confusion (`PACKED_ELEMENTS` treated as `PACKED_SMI_ELEMENTS` after `Array.prototype.sort` callback narrowing), yielding `addrof`/`fakeobj` and `Float64Array` arbitrary R/W **inside the V8 heap cage only**. It cannot directly call Win32 APIs or overwrite native code pages outside the cage.
   - *Stage 2 crossing:* **Stage 2 (`CVE-2026-87491`)** crosses the V8 sandbox boundary. The upstream V8 fix (`36079c36`) shows how Turboshaft's mis-modeled `WasmGetOwnProperty` effect contract allowed a forged getter in an `exnref` table to mutate a `WebAssembly.Table` across `call_indirect`, enabling an out-of-bounds write / sandbox bypass; Proofpoint documents the wild kit corrupting Wasm metadata to place reflective DLL `p1` into executable native renderer context.

2. **Chromium Renderer Process Boundary (OS sandbox):**
   - *Conceptual & Windows implementation:* Chromium separates the renderer process from the privileged browser process. On Windows, the renderer runs as a restricted target process with an **AppContainer / Low-Integrity restricted token**, stripped privileges (no `SeDebugPrivilege`), a restrictive **Job Object**, and process mitigations (e.g., Win32k lockdown, ACG/CIG where configured).
   - *BlueMoon interaction:* Even after Stage 2 achieves arbitrary native code execution (`p1` DLL), the code remains trapped inside the restricted renderer process. `p1` must first query OS build, integrity level, and AppContainer state to determine whether Stage 3 (`p2`) can proceed.

3. **Site Isolation & Browser Broker Boundary (Mojo IPC):**
   - *Conceptual & implementation role:* Site Isolation locks each renderer process to a single site/origin (`ChildProcessSecurityPolicy`), while the **Browser / Broker process** runs at Medium Integrity outside the renderer sandbox, mediates Mojo IPC requests, spawns target processes, and enforces origin/permission checks.
   - *Threat-model impact:* Site Isolation limits cross-site data exposure (cookies, DOM, tokens of other origins) from a compromised renderer, and broker validation rejects unauthorized IPC requests. However, Site Isolation does **not** prevent memory corruption in the active renderer, and—critically—if the attacker breaks the **OS sandbox via a Windows kernel LPE**, the compromised renderer no longer needs to abuse Mojo IPC: it can attack the broker process directly via OS process handles.

4. **Windows Kernel Privilege Boundary (ALPC / WNF):**
   - *Conceptual & implementation role:* The Windows kernel enforces token integrity, AppContainer isolation, handle access masks (`OpenProcess`), and privilege checks (`SeDebugPrivilege`) across user-mode processes.
   - *BlueMoon interaction:* **Stage 3 (`CVE-2026-85880`)** attacks the ALPC subsystem (`CWE-122` Heap-based Buffer Overflow and `CWE-908` Use of Uninitialized Resource; Volexity cites `RtlpCreateServerAcl`). As Microsoft's MSRC FAQ confirms, an attacker executing inside a low-privilege AppContainer can exploit this locally to escape the sandbox toward `SYSTEM`. Proofpoint reports that `p2` obtains kernel R/W and **enables `SeDebugPrivilege` in the renderer's token**, allowing `pp` to open the parent browser broker process (`OpenProcess`), allocate memory (`VirtualAllocEx`), write a command stub (`WriteProcessMemory`), and spawn a remote thread (`CreateRemoteThread` -> `CreateProcessA` -> `cmd.exe /c curl ...`) outside the renderer sandbox.

## 2. Explicit assumptions and unverified relationships

| Relationship / Precondition | Classification | Notes |
|---|---|---|
| Victim renders attacker-controlled HTML/JS/Wasm in Chrome on Windows | Publicly documented | Observed via phishing, XSS redirects, and spoofed websites (Proofpoint, Volexity). |
| Chrome version `< 152.0.7977.82` (Stage 1) and `< 153.0.8010.36` (Stage 2) | Publicly documented | Authoritative fixed release boundaries from Google Chrome Releases & CVE records. |
| Exact Stage 2 JS payload bridge in captured BlueMoon kit matches `543557673` | **Inferred** | Google links `CVE-2026-87491` to `543557673` (`36079c36`), whereas Proofpoint/Volexity did not publish full Stage 2 JS exploit source. |
| Renderer enters native execution constrained by AppContainer / Low IL before LPE | Publicly documented + Architectural | `p1` explicitly checks integrity level and AppContainer status; MSRC FAQ confirms AppContainer reachability. |
| Target host runs an unpatched build matching kit gate (`17763`, `19041–19045`, `20348`, `22000`) | **Prerequisite / Unverified per host** | Kit build checks are not equivalent to Microsoft's official affected-product matrix (`22000` is absent from MSRC CVRF `2026-Sep`; `19041–19043` are EOL). |
| Same chain succeeds on non-Chrome Chromium browsers (Edge, Brave, Vivaldi, Opera) | **Inferred / Conditional** | Shared V8 versions are affected unless patched independently; downstream release timing and sandbox config vary by vendor. |
| Live sandbox escape, kernel R/W, or broker injection reproduced locally | **Not reproduced** | Prohibited by assignment safety rules; never attempted. |

## 3. Telemetry mapping across boundaries

| Boundary transition | Potential telemetry signal | Tooling in this repository | Limitation |
|---|---|---|---|
| Web delivery -> Renderer | Proxy/DNS/EDR network logs, referrer URLs | Out of scope (offline endpoint focus) | Does not reveal in-memory V8 bugs |
| V8 Sandbox -> Native Renderer (`p1`/`p2`) | Unexpected unsigned/unbacked memory execution, ETW Threat-Intelligence (EDR-internal) | Not directly observable via Sysmon Event ID 1 | Sysmon ID 1 does not see reflective in-memory DLLs |
| Renderer -> Browser Broker (`pp` injection) | **Sysmon Event ID 8 (`CreateRemoteThread`)** or **Event ID 10 (`ProcessAccess`)** targeting `chrome.exe`; renderer token gaining `SeDebugPrivilege` | `detection/chrome-browser-process-injection.yml`, `tools/hunt_chain.py`, `src/win_chain_audit.cpp` (self-token baseline) | Legitimate EDR/accessibility/crashpad tools also access or inject into browsers |
| Browser Broker -> Host Execution | **Sysmon Event ID 1 / Security 4688** (`chrome.exe` -> `cmd.exe` / `powershell.exe` / `curl.exe`) | `detection/chrome-descendant-execution.yml`, `tools/hunt_chain.py`, `collect/sysmon-process.ps1` | Process ancestry is a triage lead, **not** CVE attribution |

## 4. Mitigation interpretation

- **Browser updates (`>= 152.0.7977.82/.83`, `>= 153.0.8010.36/.37`):** Eliminate the two known V8 vulnerabilities (`e0562d87` and `36079c36`) and stop the documented entry vector; validate downstream Chromium forks independently.
- **OS updates (`KB5123099`, `KB5122876`, `KB5122878`, `KB5122882`, `KB5123065`, `KB5123066`):** Patch `CVE-2026-85880` in ALPC so a compromised renderer cannot elevate privileges or inject into the browser broker via `SeDebugPrivilege`.
- **Defense-in-depth:** Site Isolation, AppContainer sandboxing, standard-user operation, and EDR/Sysmon monitoring (IDs 1, 8, 10) slow exploitation and create detection opportunities, but do not replace vendor patches.
