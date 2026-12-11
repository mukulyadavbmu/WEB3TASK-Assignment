# Safe reproduction and debugging plan

## Objective

Produce bounded, reviewable evidence for the relevant vulnerability behavior and defensive telemetry without attempting a live browser exploit, V8 sandbox escape, Windows kernel privilege escalation, payload execution, or full-chain reproduction.

## Lab safety

- Use a disposable VM with snapshots; disconnect it from production networks during binary/V8 builds.
- Use only official vendor source, upstream fixed regression tests, synthetic event fixtures, and hosts you are authorized to inspect.
- Do not load exploit pages, shellcode, kernel exploit triggers, or weaponized artifacts.
- Keep outputs synthetic or redacted (`-Redact` on PowerShell collectors).
- Record exact OS build/UBR, installed KB, Chrome version, architecture, V8 commit, GN build args, compiler versions, and UTC timestamps in `evidence/windows-lab-capture-template.md`.

## Workstream A: V8 patch provenance and regression (CVE-2026-85046 & CVE-2026-87491)

1. Obtain a local V8 checkout (for provenance verification only, a `--filter=blob:none --depth=2` fetch of the two commits suffices; for building `d8`, follow <https://v8.dev/docs/build-gn>):
   ```powershell
   git init v8-check
   git -C v8-check fetch --filter=blob:none --depth=2 https://github.com/v8/v8.git `
       e0562d87ad9c17042b581582c99237d798572e67 `
       36079c36283aaf3d0cee0797e46ddc278988f7f2
   python tools/v8_patch.py --repo v8-check --cve all
   ```
   *(Already verified in this audit against `https://github.com/v8/v8.git`: both commits return `expected_files_present: true`.)*
2. Inspect the diffs directly:
   ```bash
   git -C v8-check show --stat e0562d87ad9c17042b581582c99237d798572e67
   git -C v8-check show --stat 36079c36283aaf3d0cee0797e46ddc278988f7f2
   ```
3. In an offline V8 `d8` lab build containing the fixes (with `--sandbox-testing` / `v8_enable_sandbox = true` for Stage 2), run the official fixed regression tests:
   ```powershell
   python <V8-root>\tools\run-tests.py --outdir=<build-output> mjsunit/regress/regress-crbug-542403045
   python <V8-root>\tools\run-tests.py --outdir=<build-output> mjsunit/sandbox/regress/regress-543557673
   ```
4. Save stdout/stderr, V8 HEAD SHA, `args.gn`, `d8` SHA-256, and UTC timestamps.

**Evidence interpretation:** Passing fixed regression tests demonstrates that the exact compiled revision enforces the `Array.prototype.sort` mixed-kind bailout invariant (`CVE-2026-85046`) and blocks `WasmGetOwnProperty` getter invocation (`CVE-2026-87491`). It does **not** demonstrate renderer escape, Windows ALPC LPE, or full-chain exploitation.

## Workstream B: Windows build and process-context inventory

On an isolated, authorized Windows VM (with Visual Studio C++ Build Tools and CMake installed):

```powershell
.\collect\build-inventory.ps1 -OutputPath .\evidence\windows-inventory.json -Redact
python tools\windows_patch_check.py --inventory .\evidence\windows-inventory.json --output .\evidence\windows-patch-check.json
cmake -S . -B build -A x64
cmake --build build --config Release
.\build\Release\win_chain_audit.exe
```

`build-inventory.ps1` reports OS caption/build/UBR, recent hotfixes, and Chromium-family executable versions, SHA-256 hashes, and Authenticode status. `win_chain_audit.exe` queries only its own process token (`Integrity`, `Elevated`, `AppContainer`, `SeDebugPrivilege`) and enumerates Chromium-family PIDs/PPIDs.

**Evidence interpretation:** Inventory records local host state at collection time. Base build numbers never determine patch status alone; compare product, UBR, and installed KB against MSRC CVRF `2026-Sep`.

## Workstream C: Existing Sysmon Event ID 1 & ID 8 telemetry

If Sysmon is already installed and approved on the lab VM:

```powershell
.\collect\sysmon-process.ps1 -Hours 24 -EventIds 1,8 -OutputPath .\evidence\sysmon-process.ndjson -Redact
python tools/hunt_chain.py .\evidence\sysmon-process.ndjson --output .\evidence\hunt-results.json
```

If Sysmon is not configured, do not silently modify audit policy on a managed system; validate the pipeline offline with the synthetic fixtures in `fixtures/`.

## Workstream D: Evidence logging

Record all lab observations in `evidence/windows-lab-capture-template.md` and `evidence/claim-ledger.csv`. Do not include unredacted usernames, hostnames, cookies, tokens, or internal URLs in any shared archive.
