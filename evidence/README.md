# Evidence directory status

This package combines primary-source research, direct inspection of both V8 fixing commits, offline Python/PowerShell validation, and synthetic telemetry runs. The status below is intentionally exact and must not be overstated:

| Evidence item | Current status | Meaning |
|---|---|---|
| Public advisories (CVE/NVD, MSRC CVRF, Chrome Releases, CISA KEV, Proofpoint, Volexity) | Verified | Primary sources retrieved and cross-checked on 6 December 2026. |
| Upstream V8 commits (`e0562d87` & `36079c36`) | Source verified | Patches inspected directly and verified with `v8_patch.py --cve all` on a temporary `--depth=2` fetch of `v8/v8`. |
| Python unit tests (41 tests) | Executed locally | Confirms parser, chronology/ProcessGuid-isolated lineage (`browser_ancestor`), canonical `System32` injector/target/context rules, `find_telemetry_gaps`, scenario-level/observable metrics, V8 verifier, and MSRC threshold/KB logic (`evidence/test-results.txt`). |
| Synthetic Sysmon fixtures (`ID 1` & `ID 8`) | Executed locally | Artificial process/thread events only (`evidence/synthetic-hunt-output.json`, `evidence/synthetic-bluemoon-hunt-output.json`). |
| Controlled 20-scenario detection experiment | Executed locally (synthetic) | Balanced `N1`–`N10` / `P1`–`P10` fixture benchmark: audited observable `N=18` (`TP=7, FP=2, FN=1, TN=8, Precision=0.7778, Recall=0.8750, F1=0.8235`, `2` incomplete-telemetry positives `P8`/`P9` surfaced as `UNOBSERVABLE`); strict `N=20` historical baseline preserved (`FN=3, Recall=0.7000, F1=0.7368`); see `evidence/DETECTION-EXPERIMENT.md` & `evidence/detection-experiment-results.json`. |
| Structured CVE intelligence table | Source verified & audited | Normalized 14-column dataset across `CVE-2026-85046`, `CVE-2026-87491`, and `CVE-2026-85880` (`evidence/VULNERABILITY_INTELLIGENCE.csv`). |
| Lab validation ledger & dependency probes | Executed / blocked locally | Exact commands, exit codes, and missing-toolchain blockers recorded in `evidence/LAB-VALIDATION.md`. |
| Critical self-review | Written | Ten-question review of originality, inferences, methodological limits, and reproducibility (`evidence/RESEARCH_REVIEW.md`). |
| PowerShell inventory & Sysmon scripts | Partially verified on host | Syntax parsed cleanly; `build-inventory.ps1 -Redact` tested to `$env:TEMP` (not saved here); `sysmon-process.ps1` tested on synthetic XML & missing-log guard. |
| Native C++ observer (`win_chain_audit.cpp`) | Not compiled locally | Visual Studio MSVC is not installed in this environment (legacy MinGW GCC 6.3.0 lacks modern SDK defs). |
| V8 `d8` regression execution | Not collected | Requires compiling `d8` in an offline V8 lab and running official mjsunit tests. |
| Real Sysmon Event ID 1 / ID 8 capture | Not collected | Sysmon is not installed on this host; requires an authorized Windows lab VM with Sysmon configured. |
| Full exploit chain | Not performed | Prohibited by assignment safety rules. |

Never rename synthetic output as real telemetry. Do not insert fictional screenshots, debugger output, system builds, hashes, or test results.
