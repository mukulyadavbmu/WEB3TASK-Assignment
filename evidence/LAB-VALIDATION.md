# Consolidated Lab Validation Report

**Last updated:** 8 December 2026 (UTC)  
**Scope boundary:** Safe, non-weaponized validation only. No vulnerable V8 build, sandbox escape, ALPC kernel LPE, or process injection was compiled or executed.

---

## 1. Environment and available dependencies

Observed directly on the workstation during validation:

| Component | Observed state | Notes |
|---|---|---|
| Operating System | Windows (reported build `26300.9974`, PowerShell `5.1.26100.9818`) | Local candidate workstation; not an isolated Sysmon/V8 build VM |
| Python | `Python 3.13.0` | Standard library available (`unittest`, `json`, `subprocess`, etc.) |
| Git | `git version 2.54.0.windows.1` | Available on `PATH` |
| CMake | `cmake version 3.25.0` (`C:\Program Files\MATLAB\R2026a\bin\win64\cmake\bin\cmake.exe`) | Not on default `PATH`; defaults to `NMake Makefiles` without VS installed |
| Visual Studio / MSVC | **Not installed** (`cl.exe`, `msbuild.exe`, `clang-cl.exe` absent) | `C:\Program Files (x86)\Windows Kits\10\Include\{10.0.22000.0,10.0.22621.0}` present; legacy MinGW `g++.exe 6.3.0` (`2016`) lacks modern SDK definitions (`TokenIsAppContainer`, `WC_ERR_INVALID_CHARS`) |
| V8 Build Toolchain (`depot_tools`) | **Not installed** (`gclient`, `gn`, `ninja`, `d8` absent; `DEPOT_TOOLS` unset) | No local Chromium/V8 source tree or `d8` binary exists |
| Sysmon | **Not available** (`Get-WinEvent -ListLog Microsoft-Windows-Sysmon/Operational` failed: unauthorized/missing) | Neither `sysmon.exe`/`sysmon64.exe` nor Operational log available |

---

## 2. Validation results by workstream

### 2.1 Python automated unit tests (**Locally observed**)

- **Command:** `python -B -m unittest discover -s tests -v` (working directory: `bluemoon_submission/`)
- **Exit code:** `0`
- **Actual result:** `Ran 41 tests — OK` (saved output in `evidence/test-results.txt`, covering parser/lineage checks, canonical `System32` system-injector rules, unexpected source/target/context checks, long-lived browser `ProcessGuid` correlation vs intermediate window/PID reuse/missing-timestamp checks, scenario-level & observable metrics, `v8_patch.py`, and MSRC build-threshold checks).
- **What this proves:** All parsing, Windows/POSIX path normalization, 7-digit Windows `SystemTime` handling, `ProcessGuid` lineage correlation, Event ID 8 `CreateRemoteThread` detection, V8 patch verifier checks (including parentless `--depth=1` rejection), and MSRC KB/build-threshold logic pass under controlled unit tests.
- **What this does not prove:** Real-world endpoint compromise, V8 JIT runtime behavior, or Windows kernel vulnerability status.

### 2.2 V8 upstream commit provenance verification (**Source verified** + **Locally observed**)

- **Primary source patches inspected directly:**
  - `CVE-2026-85046`: `e0562d87ad9c17042b581582c99237d798572e67` (`[compiler] Don't inline Array.prototype.sort on mixed elements kinds`, authored 7 August 2026, `Cr-Commit-Position: refs/heads/main@{#109116}`, 3 files changed).
  - `CVE-2026-87491`: `36079c36283aaf3d0cee0797e46ddc278988f7f2` (`[wasm][sandbox] Fix side effects of WasmGetOwnProperty builtin`, authored 11 August 2026, `Cr-Commit-Position: refs/heads/main@{#109190}`, 7 files changed).
- **Command run (observed at `2026-12-06T17:12:45Z`):**
  ```powershell
  git init -q $env:TEMP\v8-depth2-check
  git -C $env:TEMP\v8-depth2-check fetch --filter=blob:none --depth=2 https://github.com/v8/v8.git `
      e0562d87ad9c17042b581582c99237d798572e67 36079c36283aaf3d0cee0797e46ddc278988f7f2
  python tools/v8_patch.py --repo $env:TEMP\v8-depth2-check --cve all
  ```
- **Exit code:** `0` (`all_expected_files_present: true` for both `e0562d87` [3 files] and `36079c36` [7 files]; temporary checkout removed afterward).
- **Note:** A later re-fetch at `2026-12-06T18:39:24Z` was blocked by the workstation's network (HTTP `403` on `info/refs`). The earlier verified result stands; `tests/test_v8_patch.py` covers the verifier logic offline.
- **What this proves:** Both upstream fix commits exist in V8 history and touch the exact compiler, Wasm, and regression-test paths documented in this report.
- **What this does not prove:** Runtime behavior of `d8` binaries, browser exploitability, or wild BlueMoon JavaScript payload internals.

### 2.3 V8 `d8` runtime regression execution (**Pending isolated lab — Blocked here**)

- **Targets:** `mjsunit/regress/regress-crbug-542403045` and `mjsunit/sandbox/regress/regress-543557673` (`--sandbox-testing`).
- **Feasibility & exact blocker:** Infeasible in the current environment because `depot_tools`, `gclient`, `gn`, `ninja`, `clang-cl` / MSVC, and a full V8 checkout are not installed, and installing multi-gigabyte Chromium build toolchains is outside authorized scope.
- **Status:** **Not claimed / Pending.** Reproducible offline lab instructions are preserved in `reproduction/README.md`.

### 2.4 Native C++ observer `src/win_chain_audit.cpp` (**Pending MSVC lab — Blocked here**)

- **Command tested:**
  ```powershell
  & 'C:\Program Files\MATLAB\R2026a\bin\win64\cmake\bin\cmake.exe' -S bluemoon_submission -B $env:TEMP\cmake-probe -A x64
  ```
- **Exit code:** `1`
- **Observed error:** `Generator NMake Makefiles does not support platform specification, but platform x64 was specified.` / `CMake Error: CMAKE_CXX_COMPILER not set, after EnableLanguage`.
- **Additional compiler check:** Legacy MinGW `g++.exe 6.3.0` (`2016`) exited with `1` because its dated Windows headers omit `WC_ERR_INVALID_CHARS` and `TokenIsAppContainer` and declare non-const `PLUID` on `LookupPrivilegeNameW`. No compiler workarounds were applied.
- **Status:** **Not compiled / Pending MSVC lab.** Portability fixes (`L"SeDebugPrivilege"` independent of `-DUNICODE`, local non-const `LUID`, `ERROR_INSUFFICIENT_BUFFER` check) were reviewed manually; binary execution awaits an authorized Windows VM with Visual Studio Build Tools + CMake.

### 2.5 PowerShell collectors & Windows patch checker (**Locally observed — Partial**)

- **Syntax check:** `[System.Management.Automation.Language.Parser]::ParseFile` reported `0` syntax errors on both `collect/build-inventory.ps1` and `collect/sysmon-process.ps1`.
- **Safe inventory check (`build-inventory.ps1 -Redact`):**
  ```powershell
  .\collect\build-inventory.ps1 -OutputPath $env:TEMP\test-inv-redacted.json -Redact
  python tools\windows_patch_check.py --inventory $env:TEMP\test-inv-redacted.json
  ```
  - **Exit code:** `0` (`host_name = "<REDACTED_HOST>"`, `redacted = True`, `build = 26300.9974`, `browsers = 3`; `windows_patch_check.py` returned `"status": "undetermined"` because build `26300` is outside the MSRC CVE-2026-85880 affected-product matrix). Temp output was deleted immediately to keep personal host metadata out of the archive.
- **Sysmon collector check (`sysmon-process.ps1`):**
  - Parsed synthetic Event ID 1 XML containing empty `<Data Name="UtcTime"/>` and `<Data Name="CommandLine"/>` tags under `Set-StrictMode -Version Latest` with `0` errors (`PARSED_TS=2026-09-01T12:00:08.1234567Z CMD_LEN=0`).
  - Live execution cleanly errored when Sysmon was absent (`Sysmon Operational log is not available. Configure Sysmon separately with lab-owner approval.`).
- **Live Sysmon collection status:** **Pending authorized lab VM with Sysmon configured.**

### 2.6 Synthetic detection correlation & experiment (**Synthetic**)

- **Baseline fixture (`fixtures/synthetic-events.ndjson`):** `5` events -> `2` alerts (`1` medium PowerShell, `1` high curl) saved to `evidence/synthetic-hunt-output.json` (`exit 0`).
- **BlueMoon-pattern fixture (`fixtures/synthetic-bluemoon-telemetry.ndjson`):** `6` events -> `3` high alerts (`BLUEMOON-LIKE-BROWSER-REMOTE-THREAD` on Event ID 8, `cmd.exe /c curl`, and `curl.exe`), ignoring benign `curl.exe --version` (`evidence/synthetic-bluemoon-hunt-output.json`, `exit 0`).
- **Controlled detection evaluation experiment (`fixtures/extended-detection-scenarios.ndjson`):** Executed via `tools/hunt_chain.py` across 20 synthetic scenarios (`N1`–`N10`, `P1`–`P10`; 24 NDJSON records), yielding audited observable metrics on `18` observable scenarios of `TP=7`, `FP=2`, `FN=1`, `TN=8` (`Precision=0.7778`, `Recall=0.8750`, `F1=0.8235`; `2` incomplete-telemetry positives `P8`/`P9` surfaced as `UNOBSERVABLE` via `telemetry_gaps`) while preserving strict end-to-end baseline (`N=20`, `FN=3`, `Recall=0.7000`, `F1=0.7368`); see `evidence/DETECTION-EXPERIMENT.md` and `evidence/detection-experiment-results.json`.
- **What this proves:** Deterministic correctness, precision/recall tradeoffs, and edge-case failure modes of `tools/hunt_chain.py` on controlled synthetic inputs.
- **What this does not prove:** Real-world detection efficacy, enterprise false-positive rate, or CVE attribution.

### 2.7 Final review fixes (8 December 2026, **Locally observed**)

- **`collect/sysmon-config-example.xml`:** The previous file was not well-formed XML (`<TargetImage>` elements closed with `</Image>`), so Sysmon would have rejected it. Tags were corrected, rules were grouped per event type, and an Event ID 10 (`ProcessAccess`) include for browser targets was added to match the telemetry recommendations. Verified with Python `xml.dom.minidom` (parses without error). Not loaded into Sysmon, which is not installed here.
- **`tools/hunt_chain.py`:** `normalize()` dropped the Event ID 8 `source_process_id` / `target_process_id` fields, so the `system_injector_source_pid_mismatch` check in `evaluate_system_injector` could never trigger. Both fields are now preserved, and `test_system_injector_source_pid_mismatch_not_suppressed` covers the case.
- **Re-run:** `python -B -m unittest discover -s tests -v` -> `Ran 41 tests ... OK` (`evidence/test-results.txt`). Re-running `hunt_chain.py` on all three fixtures produced byte-identical `evidence/synthetic-*.json` outputs and the same `9` alerts / `3` telemetry gaps on the extended fixture, so the experiment metrics are unchanged.
