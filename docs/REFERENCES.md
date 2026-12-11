# References

Research cut-off: **6 December 2026**. Primary vendor advisories, upstream source commits, and original incident-response publications are prioritized over secondary summaries.

1. Proofpoint, **“Once in a BlueMoon: Multiple State-Aligned Threat Actors Rapidly Adopt Novel Exploit Chain Using Chrome and Windows Zero-Days,”** 9 September 2026. Original reporting on the observed BlueMoon chain, the V8 sort issue, WebAssembly metadata overwrite into `p1`, ALPC/WNF `p2` LPE enabling `SeDebugPrivilege`, `pp` browser-process injection (`CreateProcessA` -> `curl`), and kit Windows build checks (`17763`, `19041–19045`, `20348`, `22000`). https://www.proofpoint.com/us/blog/threat-insight/once-bluemoon-multiple-state-aligned-threat-actors-rapidly-adopt-novel-exploit
2. Volexity, **“Mind the (Patch) Gap: Multiple Chinese Threat Actors Chain 0-day Exploits in Chrome & Windows,”** 9 September 2026. Original incident-response reporting on UTA0560 (`GRIMWEDGE`) and JungleBamboo (`SUPERSTOMP`/`LONGTALE`), the Chromium open-source patch gap, `p1`/`p2`/`pp` orchestration, and `RtlpCreateServerAcl` identification. https://www.volexity.com/blog/2026/09/09/mind-the-patch-gap-multiple-chinese-threat-actors-chain-0-day-exploits-in-chrome-windows/
3. Volexity, **“Mind the (Patch) Gap, Part 2: Fake Websites Used to Deploy Chrome & Windows 0-Day Exploits,”** 21 September 2026. Follow-up reporting on UTA0565 campaigns using the same chain on 3–4 September 2026 via spoofed sites. https://www.volexity.com/blog/2026/09/21/mind-the-patch-gap-part-2-fake-websites-used-to-deploy-chrome-windows-0-day-exploits/
4. CVE Program, **CVE-2026-85046** (CNA/CISA-ADP JSON verified via `cveawg.mitre.org`: CWE-843, Chrome `< 152.0.7977.82`, CVSS v3.1 `8.8 High`, Chromium issue `542403045`). https://www.cve.org/CVERecord?id=CVE-2026-85046
5. NVD, **CVE-2026-85046** (NVD API 2.0 record verified). https://nvd.nist.gov/vuln/detail/CVE-2026-85046
6. Google Chrome Releases, **Stable Channel Update for Desktop**, 3 September 2026 (Chrome `152.0.7977.82/.83` Windows/Mac and `152.0.7977.82` Linux; credits Salvatore Gulizia / Serotav on `2026-08-04`, Chromium issue `542403045`). https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_01882797386.html
7. CVE Program, **CVE-2026-87491** (CNA/CISA-ADP JSON verified via `cveawg.mitre.org`: CWE-787, Chrome `< 153.0.8010.36`, CVSS v3.1 `8.8 High`, Chromium issue `543557673`). https://www.cve.org/CVERecord?id=CVE-2026-87491
8. NVD, **CVE-2026-87491** (NVD API 2.0 record verified). https://nvd.nist.gov/vuln/detail/CVE-2026-87491
9. Red Hat Product Security, **CVE-2026-87491** (CWE-787 out-of-bounds write; references Chromium issue `543557673` and Chrome release). https://access.redhat.com/security/cve/cve-2026-87491
10. Google Chrome Releases, **Stable Channel Update for Desktop**, 8 September 2026 (Chrome `153.0.8010.36` Linux and `153.0.8010.36/.37` Windows/Mac; credits Jihyeon Jeong, Compsec Lab, Seoul National University / Research Intern on `2026-08-06`, Chromium issue `543557673`). https://chromereleases.googleblog.com/2026/09/stable-channel-update-for-desktop_0808145027.html
11. CERT-In, **CIVN-2026-0450: Multiple Vulnerabilities in Google Chrome for Desktop**, 9 September 2026. https://www.cert-in.org.in/s2cMainServlet?VLCODE=CIVN-2026-0450&pageid=PUBVLNOTES01
12. CVE Program, **CVE-2026-85880** (CNA/CISA-ADP JSON verified via `cveawg.mitre.org`: `CWE-122` Heap-based Buffer Overflow and `CWE-908` Use of Uninitialized Resource; CVSS v3.1 `7.8 High`, `CVSS:3.1/AV:L/AC:L/PR:L/UI:N/S:U/C:H/I:H/A:H/E:F/RL:O/RC:C`). https://www.cve.org/CVERecord?id=CVE-2026-85880
13. NVD, **CVE-2026-85880** (NVD API 2.0 record verified). https://nvd.nist.gov/vuln/detail/CVE-2026-85880
14. Microsoft Security Response Center, **CVE-2026-85880: Windows Advanced Local Procedure Call (ALPC) Elevation of Privilege Vulnerability** (MSRC CVRF `2026-Sep`, `CurrentReleaseDate: 2026-12-06`, Rev 1.0 `2026-09-08`, Rev 1.1 `2026-09-16`; KB5123099, KB5122876, KB5122878, KB5122882, KB5123065, KB5123066; AppContainer FAQ; acknowledgments to Proofpoint Inc. and Volexity). https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-85880
15. OpenAdvisories, **CVE-2026-85880** (secondary normalized view of Microsoft's affected-product table; cross-checked directly against MSRC CVRF API `2026-Sep`). https://www.openadvisories.org/vuln/CVE-2026-85880
16. CISA, **Known Exploited Vulnerabilities catalog addition: CVE-2026-85880**, 8 September 2026 (due date `2026-09-22`, CWEs `CWE-122`, `CWE-908`). https://www.cisa.gov/news-events/alerts/2026/09/08/cisa-adds-four-known-exploited-vulnerabilities-catalog
17. CISA, **Known Exploited Vulnerabilities catalog addition: CVE-2026-87491**, 9 September 2026 (due date `2026-09-23`, CWE `CWE-787`). https://www.cisa.gov/news-events/alerts/2026/09/09/cisa-adds-four-known-exploited-vulnerabilities-catalog
18. CISA, **Known Exploited Vulnerabilities catalog addition: CVE-2026-85046**, 4 September 2026 (due date `2026-09-18`, CWE `CWE-843`). https://www.cisa.gov/news-events/alerts/2026/09/04/cisa-adds-one-known-exploited-vulnerability-catalog
19. V8 project, **Fix commit `e0562d87ad9c17042b581582c99237d798572e67`: “[compiler] Don't inline Array.prototype.sort on mixed elements kinds,”** authored 7 August 2026 by Jakob Linke (`Cr-Commit-Position: refs/heads/main@{#109116}`, `Fixed: 542403045`). Includes Maglev/TurboFan changes and `test/mjsunit/regress/regress-crbug-542403045.js`. https://github.com/v8/v8/commit/e0562d87ad9c17042b581582c99237d798572e67
20. Chromium, **Multi-process Architecture.** https://www.chromium.org/developers/design-documents/multi-process-architecture/
21. Chromium, **Site Isolation Design Document.** https://www.chromium.org/developers/design-documents/site-isolation/
22. Chromium, **Windows Sandbox design documentation.** https://chromium.googlesource.com/chromium/src/+/main/docs/design/sandbox.md
23. V8, **V8 Sandbox Architecture.** https://github.com/v8/v8/blob/main/docs/sandbox/architecture.md
24. Chromium, **Threat Model and Defenses Against Compromised Renderers.** https://chromium.googlesource.com/chromium/src/+/master/docs/security/compromised-renderers.md
25. V8, **Building with GN.** https://v8.dev/docs/build-gn
26. BleepingComputer, **“New 'BlueMoon' kit exploited Windows and Chrome zero-day flaws,”** 10 September 2026 (assignment-suggested secondary overview). https://www.bleepingcomputer.com/news/security/new-bluemoon-kit-exploited-windows-and-chrome-zero-day-flaws/
27. V8 project, **Fix commit `36079c36283aaf3d0cee0797e46ddc278988f7f2`: “[wasm][sandbox] Fix side effects of WasmGetOwnProperty builtin,”** authored 11 August 2026 by Jakob Kummerow (`Cr-Commit-Position: refs/heads/main@{#109190}`, `Fixed: 543557673`). Replaces Torque `GetPropertyWithReceiver` path with side-effect-free `WasmGetOwnProperty` CSA builtin and adds `test/mjsunit/sandbox/regress/regress-543557673.js`. https://github.com/v8/v8/commit/36079c36283aaf3d0cee0797e46ddc278988f7f2
28. Salvatore Gulizia (Serotav), **“When Sorting Leads To Confusion,”** August/September 2026. Original finder writeup for CVE-2026-85046 documenting introduction commit `66a3f1e94d4b681bff6476a876067a3c79a853f0`, Maglev `TryReduceArrayPrototypeSort`, and fixed commit `e0562d87ad9c17042b581582c99237d798572e67`. https://serotav.github.io/Writeups/v8/when-sorting-leads-to-confusion/

## Claim-to-source mapping

| Claim | Primary / strongest references |
|---|---|
| Chain order, `p1`/`p2`/`pp` orchestration, and campaign activity | [1], [2], [3], [26] |
| CVE-2026-85046 root cause, introduction, and TurboFan/Maglev fix | [1], [4], [6], [19], [28] |
| CVE-2026-85046 Chrome release boundaries & CISA KEV status | [4], [5], [6], [18] |
| CVE-2026-87491 flaw class (`CWE-787`), Chrome 153 fix, and `WasmGetOwnProperty` upstream patch (`543557673`) | [7], [8], [9], [10], [11], [17], [27] |
| BlueMoon Stage 2 Wasm metadata corruption into `p1` DLL | [1], [2] |
| CVE-2026-85880 (`CWE-122`, `CWE-908`), KBs, fixed builds, AppContainer FAQ, and `RtlpCreateServerAcl` | [1], [2], [12], [13], [14], [15], [16] |
| Browser/renderer/broker model, Site Isolation, and V8 sandbox | [20], [21], [22], [23], [24] |
