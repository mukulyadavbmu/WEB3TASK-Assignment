# Controlled Synthetic Detection Experiment (`tools/hunt_chain.py`)

**Dataset:** `fixtures/extended-detection-scenarios.ndjson` (20 scenarios; 24 NDJSON records including `CTX-EXPLORER` and scenario context rows)  
**Results artifact:** `evidence/detection-experiment-results.json` (`bluemoon-detection-experiment-v2`)  
**Important disclaimer:** *Every event in this experiment is synthetic (`example.invalid`, `LAB\Analyst`). These measurements evaluate `tools/hunt_chain.py` logic against controlled synthetic edge cases and do **not** establish real-world detection effectiveness, enterprise false-positive rates, or CVE attribution.*

---

## 1. Explicit class definitions & audit rules

- **Positive class (`P1`–`P10`, 10 scenarios):** Synthetic post-exploitation activity modeled on BlueMoon-like browser descendants (`cmd.exe`, `powershell.exe`, `mshta.exe`, `bitsadmin.exe`, `curl.exe` with network/obfuscation markers) or unauthorized `CreateRemoteThread` (Sysmon Event ID 8) targeting a Chromium-family browser process.
- **Negative class (`N1`–`N10`, 10 scenarios):** Synthetic benign baseline activity including normal browser child spawns (`--type=renderer`, `--type=gpu-process`), legitimate browser helpers (`elevation_service.exe`), benign non-browser administration (`services.exe` -> `powershell.exe`, `explorer.exe` -> `curl.exe`), benign browser `curl.exe --version`, `GoogleUpdate.exe` maintenance, canonical `C:\Windows\System32\csrss.exe` Event ID 8 operations, plus two realistic noisy benign edge cases (a browser extension/SSO wrapper running `cmd.exe`, and an accessibility screen-reader hook injecting via Event ID 8).
- **Methodology audit safeguards:**
  1. All metrics are calculated strictly at the **scenario level (`N=20`)**, never inflated by multiple NDJSON records inside a scenario (`N1` has `2` rows, `P3` has `2`, `P10` has `2`). Context setup rows (`CTX-EXPLORER`, `P3` broker setup) are verified to trigger `0` alerts.
  2. **Unobservable / incomplete telemetry (`P8`, `P9`) is separated cleanly** rather than silently treated as a negative classification: `find_telemetry_gaps` in `tools/hunt_chain.py` explicitly surfaces `missing_parent_process_guid_record` (`P8`) and `missing_command_line_for_transfer_tool` (`P9`). Both the audited **observable confusion matrix (`N_observable = 18`)** and the preserved **strict end-to-end baseline (`N = 20`)** are reported below.
  3. **Independence caveat:** `P4` (`curl.exe`) is a child process of `P3` (`cmd.exe /c curl`, `{SCEN-P3-BMCMD}`), testing depth-1 vs depth-2 lineage across one chain, and multiple scenarios reuse `N1`'s shared browser session context (`{SCEN-N1-BROK}` / `{SCEN-N1-REND}`). `N8` models boot-started `csrss.exe` where Event ID 8 is present while boot-time Event ID 1 is absent (surfaced by `find_telemetry_gaps` as `missing_source_process_event_for_system_injector`).

---

## 2. Scenario-by-scenario evaluation

| Scenario | Description | Expected | Audited Prediction | Audited Outcome | Baseline Strict Outcome | Severity | Classification reason / Telemetry dependency |
|---|---|---|---|---|---|---|---|
| `N1` | Chrome broker + `--type=renderer` spawn | Negative | Negative | **TN** | TN | `none` | `chrome.exe` is not in `INTERESTING`; requires Event ID 1 `Image` |
| `N2` | Chrome `--type=gpu-process` spawn | Negative | Negative | **TN** | TN | `none` | `chrome.exe` is not in `INTERESTING`; requires Event ID 1 `Image` |
| `N3` | Chrome -> `elevation_service.exe` | Negative | Negative | **TN** | TN | `none` | Legitimate helper not in `INTERESTING`; requires Event ID 1 `Image` |
| `N4` | `services.exe` -> admin `powershell.exe` | Negative | Negative | **TN** | TN | `none` | Non-browser parent; requires `ParentImage` / `ParentProcessGuid` |
| `N5` | `explorer.exe` -> `curl.exe https://...` | Negative | Negative | **TN** | TN | `none` | Non-browser parent; requires `ParentImage` / `ParentProcessGuid` |
| `N6` | Chrome -> `curl.exe --version` | Negative | Negative | **TN** | TN | `none` | `TRANSFER_TOOLS` requires network marker in `CommandLine` |
| `N7` | `GoogleUpdate.exe` -> `cmd.exe /c echo` | Negative | Negative | **TN** | TN | `none` | Updater parent not in `BROWSERS`; requires `ParentImage` |
| `N8` | Sysmon ID 8 `System32\csrss.exe` -> `Program Files\...\chrome.exe` | Negative | Negative | **TN** | TN | `none` | Canonical `System32` path + valid browser path + `ntdll.dll`; Event ID 1 absence logged as `missing_source_process_event_for_system_injector` |
| `N9` | Chrome -> benign SSO extension `cmd.exe` | Negative | **Positive** | **FP** | FP | `medium` | `cmd.exe` spawned by `chrome.exe` without signed-path/command allowlist |
| `N10` | Sysmon ID 8 `screenreader.exe` -> `chrome.exe` | Negative | **Positive** | **FP** | FP | `high` | External non-system `SourceImage` Event ID 8 without publisher/path allowlist |
| `P1` | Renderer -> `powershell.exe Get-Date` | Positive | Positive | **TP** | TP | `medium` | Direct `ParentImage` in `BROWSERS` + `SHELLS` |
| `P2` | Renderer -> `powershell.exe -EncodedCommand` | Positive | Positive | **TP** | TP | `high` | Direct `ParentImage` + `encoded_or_hidden_execution_indicator` |
| `P3` | Chrome broker -> `cmd.exe /c curl -f -sS ...` | Positive | Positive | **TP** | TP | `high` | Direct `ParentImage` + `network_or_download_indicator` (BlueMoon `pp` pattern) |
| `P4` | `cmd.exe` (`P3`) -> `curl.exe -f -sS ...` | Positive | Positive | **TP** | TP | `high` | Depth-2 `ProcessGuid` lineage (`cmd.exe` -> `chrome.exe`) with intermediate delta `2s <= 180s` |
| `P5` | `msedge.exe` -> `mshta.exe https://...` | Positive | Positive | **TP** | TP | `high` | Direct `ParentImage` in `BROWSERS` + `SCRIPT_HOSTS` |
| `P6` | Sysmon ID 8 `--type=renderer` -> broker | Positive | Positive | **TP** | TP | `high` | Event ID 8 + `source_process_guid` has `--type=renderer` in ID 1 `CommandLine` |
| `P7` | `brave.exe` -> `bitsadmin.exe /transfer ...` | Positive | Positive | **TP** | TP | `high` | Direct `ParentImage` in `BROWSERS` + `TRANSFER_TOOLS` + `/transfer` marker |
| `P8` | Incomplete ancestry (`{MISSING-CMD-GUID}` -> `curl.exe`) | Positive | **Unobservable** | **UNOBSERVABLE** | FN | `none` | Dropped intermediate `cmd.exe` ID 1 record; surfaced by `find_telemetry_gaps` (`missing_parent_process_guid_record`) |
| `P9` | Chrome -> `curl.exe` with empty `CommandLine` | Positive | **Unobservable** | **UNOBSERVABLE** | FN | `none` | Missing `CommandLine` telemetry (`""`); surfaced by `find_telemetry_gaps` (`missing_command_line_for_transfer_tool`) |
| `P10` | Chrome -> `chrome_pwa_launcher.exe` -> delayed `powershell.exe` (+600s) | Positive | **Negative** | **FN** | FN | `none` | Complete telemetry; `within_window` rejects 600s intermediate gap (`> 180s`) |

---

## 3. Fixture-level metrics (audited observable vs. strict historical baseline)

| Evaluation view | Scenarios counted | `TP` | `FP` | `FN` | `TN` | Unobservable | Precision | Recall | F1 Score |
|---|---|---|---|---|---|---|---|---|---|
| **Audited Telemetry-Observable** (`P8`, `P9` separated into `UNOBSERVABLE`) | `18` (`8` Pos, `10` Neg) | `7` | `2` | `1` | `8` | `2` (`P8`, `P9`) | **0.7778 (77.8%)** | **0.8750 (87.5%)** | **0.8235 (82.4%)** |
| **Strict End-to-End Baseline** (original history preserved) | `20` (`10` Pos, `10` Neg) | `7` | `2` | `3` | `8` | merged into `FN` | **0.7778 (77.8%)** | **0.7000 (70.0%)** | **0.7368 (73.7%)** |

- **Positive Telemetry Observability Rate:** `8 / 10 = 0.8000` (`80.0%`). Separating unobservable inputs clarifies that heuristic detection logic caught `7 / 8` observable attacks (`87.5%` observable recall), while `2 / 10` attacks failed due to missing telemetry fields (`P8`, `P9`) now explicitly surfaced via `telemetry_gaps`.

---

## 4. Hardening fixes, design trade-offs & error analysis

1. **Tightened `BENIGN_SYSTEM_INJECTORS` & Event ID 8 hardening (`evaluate_system_injector`):**
   - Replaced vulnerable basename-only suppression with canonical `System32` / `\SystemRoot\System32\` source paths, standard Chromium install target paths, non-user/non-temp `StartModule` checks, and `ProcessGuid`-joined Event ID 1 parent (`smss.exe`/`wininit.exe`), `NT AUTHORITY\SYSTEM` user, and `System` integrity checks.
   - **Trade-off & remaining risk:** Sysmon Event ID 8 exports lack Authenticode digital signatures and host roles. Unless boot-time Event ID 1 records exist inside the log window (`N8`), `hunt_chain.py` cannot distinguish genuine `C:\Windows\System32\csrss.exe` from hollowed system binaries and explicitly emits `missing_source_process_event_for_system_injector` in `telemetry_gaps`.
2. **Fixed long-lived browser `ProcessGuid` correlation (`browser_ancestor`):**
   - Previously, `within_window` compared intermediate child startup times (`cmd.exe`) against the root browser startup time (`chrome.exe`), causing false negatives whenever a user browsed longer than `window_seconds = 180` before exploitation.
   - The updated `browser_ancestor` preserves `window_seconds = 180` strictly on all ephemeral intermediate ancestors (`cmd.exe`, `chrome_pwa_launcher.exe`), requires valid non-inverted timestamps (`valid_chronology`) and consistent `ParentImage`/PID metadata (`_process_join_consistent`) on every hop, and exempts only the `ProcessGuid`-authenticated root `BROWSERS` edge from the 180s age limit.
   - **Trade-off:** Delayed intermediate descendants (`P10`, `+600s`) still fail cleanly (`FN`) without weakening `window_seconds` globally, while long-lived browsers (`6h`+) still correlate tight descendant chains (`2s`). Depth-1 `ParentImage` fallback continues to cover captures missing the browser's earlier startup record when no contradictory `ProcessGuid` entry exists.
3. **False positives (`N9`, `N10`) & additional telemetry:**
   - `N9` and `N10` require Authenticode publisher/path allowlists for approved SSO helpers and assistive tools. High-confidence triage also benefits from Sysmon Event ID 10 (`ProcessAccess`), token/integrity auditing for renderer `SeDebugPrivilege`, and Sysmon Event IDs 7/22.
