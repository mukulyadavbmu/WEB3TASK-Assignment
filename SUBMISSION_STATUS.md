# Submission status, limitations and unverified hypotheses

Status as of 8 December 2026. Evidence labels follow the convention in `README.md`.

## Completed

| Area | Result | Files |
|---|---|---|
| Vulnerability research (Task 1) | All three CVEs checked against CVE/NVD, Chrome Releases, MSRC CVRF `2026-Sep`, CISA KEV, Proofpoint and Volexity. Vendor fixed ranges are kept separate from the exploit kit's OS build checks. | `docs/TECHNICAL_REPORT.md`, `docs/REFERENCES.md`, `evidence/VULNERABILITY_INTELLIGENCE.csv` |
| V8 patch analysis (Task 1/2) | Maglev and TurboFan changes in `e0562d87` (CVE-2026-85046) and Turboshaft/CSA changes in `36079c36` (CVE-2026-87491) analysed at source level. Both commits verified with `tools/v8_patch.py --cve all` on 2026-12-06T17:12:45Z. | `docs/PATCH_ANALYSIS.md`, `docs/RESEARCH_WALKTHROUGH.md`, `evidence/v8-source-verification.md` |
| Chain and boundary diagrams (Task 1/3) | Mermaid sources with SVG/PNG renders. Each edge is labelled source verified, documented, inferred, prerequisite or not reproduced. | `diagrams/`, `docs/CHAIN.md`, `docs/BOUNDARIES.md` |
| Detection tooling and experiment (Task 2/4) | `hunt_chain.py` correlates Sysmon Event ID 1 and 8 and reports telemetry gaps. On the 20-scenario synthetic fixture: observable `N=18`, `TP=7 FP=2 FN=1 TN=8`, precision `0.7778`, recall `0.8750`, F1 `0.8235`; strict `N=20` recall `0.7000`, F1 `0.7368`. 41 unit tests pass. | `tools/`, `tests/`, `fixtures/`, `evidence/DETECTION-EXPERIMENT.md`, `evidence/test-results.txt` |
| Windows collectors | StrictMode fixes; syntax parses with 0 errors; `build-inventory.ps1 -Redact` run on the workstation (output deleted, not committed). | `collect/`, `evidence/LAB-VALIDATION.md` |
| Detection and response (Task 4) | Two Sigma rules, example Sysmon configuration (Event IDs 1, 8, 10), false-positive analysis, IR priorities, patch verification without exploitation. | `detection/`, `mitigation/DETECTION_AND_RESPONSE.md` |
| Evidence classification | Claim ledger with confidence per claim, lab log with commands and exit codes, critical self-review. | `evidence/claim-ledger.csv`, `evidence/LAB-VALIDATION.md`, `evidence/RESEARCH_REVIEW.md` |

Fixes made during the final review (8 December 2026): the example Sysmon configuration was not well-formed XML and has been corrected; `hunt_chain.py` was dropping the Event ID 8 process-ID fields, which disabled one consistency check. Both are recorded in `evidence/LAB-VALIDATION.md` section 2.7.

## Pending (requires an isolated lab)

1. **Build `src/win_chain_audit.cpp`.** MSVC is not installed on the workstation; MinGW GCC 6.3.0 lacks the required SDK definitions. Build on a Windows VM with Visual Studio Build Tools and CMake (`cmake -S . -B build -A x64`).
2. **Collect real Sysmon telemetry.** Sysmon is not installed on the workstation. Run `collect/sysmon-process.ps1 -EventIds 1,8 -Redact` on a lab VM using `collect/sysmon-config-example.xml`, then `tools/hunt_chain.py` on the export.
3. **Run the V8 regression tests.** Build `d8` from a fixed revision and run `mjsunit/regress/regress-crbug-542403045` and `mjsunit/sandbox/regress/regress-543557673`. Record results in `evidence/windows-lab-capture-template.md`.

## Limitations

- No item in the package is evidence of exploitability on any host. Version and patch checks show exposure, not compromise.
- The detection experiment uses author-written synthetic scenarios (`N=20`). Metrics describe tool behaviour on those inputs, not field performance.
- `windows_patch_check.py` compares build/UBR against the September 2026 MSRC thresholds only. Later supersedence, servicing-stack state and file versions are not checked; unlisted builds return `undetermined`.
- Event ID 8 does not cover injection through APCs or section mapping, and Sysmon exports carry no signer field. Both limit the remote-thread rule.
- Windows ALPC internals for CVE-2026-85880 are closed source and were not analysed beyond vendor and incident-response descriptions.

## Unverified hypotheses

| Hypothesis | Why it is unverified |
|---|---|
| The BlueMoon Stage 2 JavaScript triggers the same `WasmGetOwnProperty` path as `regress-543557673.js`. | The kit's Stage 2 source has not been published. The link rests on the CVE-to-issue mapping and timeline. |
| The kit's skip of builds above `22000` reflects hard-coded kernel offsets rather than the absence of the bug. | Inferred from kit behaviour; Microsoft does not list `22000` for this CVE, and no binary diff was performed. |
| Chromium-based browsers other than Chrome (Edge, Brave, Vivaldi, Opera) were exposed on equivalent V8 versions. | Depends on each vendor's merge schedule; not checked per vendor. |
| The Sysmon rules would detect the `pp` injection stage on a real host with acceptable noise. | Tested only on synthetic events. |

## Not done, by design

- No vulnerable browser build or exploit page was executed.
- No V8 sandbox escape was attempted.
- No Windows kernel privilege-escalation trigger or payload was executed.
- No part of the Chrome-to-Windows chain was reproduced.
