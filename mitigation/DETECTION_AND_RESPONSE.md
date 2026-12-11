# Detection, mitigation and incident response playbook

## Priority order

1. **Patch Chrome/Chromium** to `>= 152.0.7977.82/.83` (fixes `CVE-2026-85046`) and `>= 153.0.8010.36/.37` (fixes `CVE-2026-87491`), and verify downstream Chromium forks (Edge, Brave, Vivaldi, Opera) independently.
2. **Patch Windows** for `CVE-2026-85880` using the applicable MSRC cumulative update (`KB5123099`, `KB5122876`, `KB5122878`, `KB5122882`, `KB5123065`, `KB5123066`) and verify OS build/UBR after reboot.
3. **Enable or review endpoint telemetry** covering process creation (Sysmon Event ID 1 / Security 4688), remote thread creation (Sysmon Event ID 8), and process access (Sysmon Event ID 10).
4. **Hunt BlueMoon post-LPE indicators:** browser-to-browser or unexpected cross-process `CreateRemoteThread` targeting Chromium executables (`detection/chrome-browser-process-injection.yml`), and browser descendants launching `cmd.exe`, `powershell.exe`, script hosts, or downloaders such as `curl.exe` (`detection/chrome-descendant-execution.yml`, `tools/hunt_chain.py`). Treat every alert as a triage lead, not CVE attribution.
5. **Correlate surrounding signals:** suspicious renderer token privilege changes (e.g., `SeDebugPrivilege` enabled in a renderer context), unsigned/unusual image loads, `Secure Preferences` / extension tampering (`SUPERSTOMP`/`LONGTALE`/`GemStone`), and outbound C2 connections (`curl` -> `%TEMP%\msgbox.exe`, `ChromeUpdate.exe`, Cloudflare Workers/Tunnels).

## Useful telemetry

| Source | Priority | Collection notes |
|---|---|---|
| Sysmon Event ID 1 / Security 4688 | High | Capture `Image`, `ParentImage`, `ProcessGuid`, `CommandLine`, `IntegrityLevel`, `User`, and `UtcTime`. |
| Sysmon Event ID 8 (`CreateRemoteThread`) | High | Directly targets Stage 4 (`pp`) injection from a compromised renderer into parent `chrome.exe` broker. |
| Sysmon Event ID 10 (`ProcessAccess`) | Medium-High | Detects `OpenProcess` with `PROCESS_VM_WRITE \| PROCESS_VM_OPERATION \| PROCESS_CREATE_THREAD` into browser processes; tune carefully against AV/EDR. |
| Sysmon Event ID 7 | Medium | Selective image-load telemetry; exclude noisy OS directories when scoping. |
| Sysmon Event ID 22 | Medium | DNS queries from browser/child utilities; combine with proxy/EDR logs. |
| EDR process tree & token telemetry | High | Correlate ancestry, binary signatures, hashes, integrity level, and `SeDebugPrivilege` anomalies. |
| Browser & Windows inventory | High | Establish Chrome/fork versions, OS build/UBR, and installed KBs at event time. |

There is no generic, reliable user-mode Windows event log entry that directly proves an ALPC kernel heap overflow (`CVE-2026-85880`) succeeded. Do not fabricate an ALPC event ID.

## Detection analytics and false positives

- **`detection/chrome-descendant-execution.yml` & `tools/hunt_chain.py` (Event ID 1):** Flags `chrome.exe`, `msedge.exe`, `brave.exe`, `vivaldi.exe`, or `opera.exe` (or short `ProcessGuid` descendants) spawning shells, script hosts, execution helpers, or download utilities with transfer/obfuscation flags.
- **`detection/chrome-browser-process-injection.yml` & `tools/hunt_chain.py` (Event ID 8):** Flags `CreateRemoteThread` into Chromium-family browser processes (`--type=renderer` -> broker is flagged `high`; benign system injectors like `csrss.exe`/`wininit.exe`/`services.exe` excluded in Sigma).
- **False-positive considerations:** Browser extensions/native messaging hosts, corporate SSO/smartcard plugins, assistive technologies (screen readers), EDR/DLP user-mode hooks, GPU/driver helpers, Crashpad/updaters, and developer debugging workflows can all spawn helper processes or inspect/inject into browsers. Apply narrow, auditable allowlists combining signed path, publisher, parent command line, and host role. Never suppress purely on a Microsoft/browser binary signature (`cmd.exe`/`curl.exe` are dual-use signed binaries).

## Containment checklist

- [ ] Isolate the suspected endpoint using approved EDR/network controls without wiping volatile state.
- [ ] Preserve process trees, Sysmon/EDR records (IDs 1, 8, 10, 22), Chrome `Preferences`/`Secure Preferences`/installed extensions, and Windows update inventory.
- [ ] Hash recovered artifacts and preserve chain of custody; redact personal/enterprise data before external sharing.
- [ ] Review pre-patch telemetry for browser-descendant shells/downloads, remote threads into browser processes, `Secure Preferences` edits, or scheduled tasks (`GRIMWEDGE`).
- [ ] Rotate/revoke potentially exposed browser cookies, OAuth/session tokens, and credentials if `LONGTALE`/`GemStone`-style extension theft or host execution is suspected.
- [ ] Patch Chrome/Chromium and Windows (`KB5123099`, `KB5122876`, `KB5122878`, `KB5122882`, `KB5123065`, `KB5123066`) and verify after reboot.
- [ ] Rebuild from trusted media if endpoint integrity cannot be established.

## Patch verification without exploitation

- Run `.\collect\build-inventory.ps1 -OutputPath .\evidence\windows-inventory.json -Redact` and confirm Chrome/Chromium versions meet `>= 152.0.7977.82/.83` and `>= 153.0.8010.36/.37` with valid Authenticode signatures.
- Run `python tools/windows_patch_check.py --inventory .\evidence\windows-inventory.json` and cross-check the reported `msrc_kb` and UBR against the live MSRC advisory.
- Run `python tools/v8_patch.py --repo <V8-checkout> --cve all` and execute the fixed upstream V8 tests (`regress-crbug-542403045` and `regress-543557673`) on an offline `d8` build.
- Validate detection rules and Python correlation against `fixtures/synthetic-events.ndjson` and `fixtures/synthetic-bluemoon-telemetry.ndjson`. Never run a live exploit against production or unpatched test hosts to "verify" patching.
