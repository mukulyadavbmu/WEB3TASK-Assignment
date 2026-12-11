# Local test status and validation checklist

## Automated Python tests

Run from `bluemoon_submission/`:

```bash
python -m unittest discover -s tests -v
```

The test suite (41 unit tests) covers:
- JSON and NDJSON loading, malformed/non-object rejection, and 20 MiB file size limits
- Windows/POSIX path normalization and 7-digit Windows `SystemTime` timestamp parsing
- Direct and `ProcessGuid`-based browser ancestry (`chrome.exe`, `msedge.exe`, `brave.exe`, `vivaldi.exe`, `opera.exe`), long-lived root browser `ProcessGuid` joins across hours-apart spans, PID reuse isolation, `ParentImage`/PID consistency validation, and missing-timestamp rejection
- Intermediate time-window boundaries (`window_seconds = 180`), transfer-tool indicator gating, and shell-invoked `curl.exe` detection
- Sysmon Event ID 8 (`CreateRemoteThread`) renderer-to-broker correlation, canonical `System32` system-injector suppression (`EXPECTED_SYSTEM_INJECTOR_PATHS`), unexpected source/target/StartModule/parent/user rejection, Event ID 8 `SourceProcessId` vs. joined Event ID 1 PID mismatch rejection, and `find_telemetry_gaps` observability checks
- Scenario-level & observable confusion matrix verification on `fixtures/extended-detection-scenarios.ndjson` (`N=18` observable `F1 = 0.8235`; `N=20` strict baseline `F1 = 0.7368`)
- V8 provenance verification (both `CVE-2026-85046` commit `e0562d87` and `CVE-2026-87491` commit `36079c36`, missing-file failure reporting, and rejection of parentless `--depth=1` shallow clones alongside real multi-commit Git verification)
- Windows MSRC build/UBR/KB threshold checks (including EOL `19041–19043` and unlisted `22000`/`26300` returning `undetermined`)

## Synthetic fixtures

```bash
python tools/hunt_chain.py fixtures/synthetic-events.ndjson --output evidence/synthetic-hunt-output.json
python tools/hunt_chain.py fixtures/synthetic-bluemoon-telemetry.ndjson --output evidence/synthetic-bluemoon-hunt-output.json
python tools/hunt_chain.py fixtures/extended-detection-scenarios.ndjson
```

- `fixtures/synthetic-events.ndjson`: 5 synthetic events producing 2 alerts (`medium` PowerShell + `high` curl; `0` telemetry gaps).
- `fixtures/synthetic-bluemoon-telemetry.ndjson`: 6 synthetic events modeling browser/renderer -> `CreateRemoteThread` (Event ID 8) -> `cmd.exe /c curl` -> `curl.exe` plus a benign `curl.exe --version` control; produces 3 `high` alerts and ignores the benign control (`0` telemetry gaps).
- `fixtures/extended-detection-scenarios.ndjson`: 24 synthetic records across 20 scenarios (`N1`–`N10`, `P1`–`P10`); produces 9 raw alerts and surfaces 3 `telemetry_gaps` (`P8` missing ancestry, `P9` blank `CommandLine`, `N8` missing boot-time Event ID 1 record). See `evidence/DETECTION-EXPERIMENT.md`.

## Upstream V8 commit provenance verification (verified against GitHub `v8/v8`)

Verified directly against a temporary `--filter=blob:none --depth=2` checkout of `https://github.com/v8/v8.git`:

```powershell
python tools/v8_patch.py --repo <V8-checkout> --cve all
```

Both commits (`e0562d87ad9c17042b581582c99237d798572e67` with 3 files and `36079c36283aaf3d0cee0797e46ddc278988f7f2` with 7 files) returned `"all_expected_files_present": true` and exit code `0`.

## Windows scripts & patch checker validation

```powershell
.\collect\build-inventory.ps1 -OutputPath $env:TEMP\inventory-redacted.json -Redact
python tools\windows_patch_check.py --inventory $env:TEMP\inventory-redacted.json
```

- PowerShell syntax parser checked both `collect/build-inventory.ps1` and `collect/sysmon-process.ps1` with `0` parse errors.
- `build-inventory.ps1 -Redact` executed safely to `$env:TEMP` on the local Windows host (`host_name = "<REDACTED_HOST>"`, `redacted = true`, `full_build = 26300.9974`, `browsers = 3`) and `windows_patch_check.py` returned `"status": "undetermined"`. Host inventory was **not** saved into the submission archive to avoid storing host-specific data.
- `sysmon-process.ps1` was tested against synthetic Sysmon XML containing empty `<Data/>` elements under `Set-StrictMode -Version Latest` (`0` errors), and cleanly raised `"Sysmon Operational log is not available..."` when Sysmon is absent on the host.

## Still pending in a dedicated isolated lab

1. **Native C++ observer (`src/win_chain_audit.cpp`):** Visual Studio MSVC (`cl.exe`) is not installed in this environment (legacy MinGW GCC 6.3.0 from 2016 lacks modern Windows 8/10 SDK definitions such as `TokenIsAppContainer` and `WC_ERR_INVALID_CHARS`). Compile and run on an authorized Windows VM with Visual Studio C++ tools and CMake (`cmake -S . -B build -A x64`).
2. **V8 `d8` regression execution:** Build `d8` on an offline V8 checkout and run `mjsunit/regress/regress-crbug-542403045` and `mjsunit/sandbox/regress/regress-543557673`.
3. **Real Sysmon capture:** Run `collect/sysmon-process.ps1` on a lab VM with Sysmon installed and approved Event ID 1 / ID 8 configuration.
