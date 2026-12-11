# Windows / V8 lab evidence capture template

Fill this only with observations collected on an authorized, isolated lab VM. Do not invent output. Redact hostnames, usernames, private paths, internal URLs and sensitive command lines before sharing.

## Lab metadata

- Lab / VM identifier:
- Snapshot identifier:
- Operator:
- Collection date/time (UTC):
- Network isolation / authorization note:

## Windows and browser inventory

- Windows product name / edition:
- Display version:
- OS build and UBR:
- Architecture:
- Installed cumulative update / KB:
- Chrome / Chromium version:
- Browser executable SHA-256:
- Authenticode status / signer:
- `windows_patch_check.py` result:
- MSRC advisory independently checked (date/time):

## Process and token observer

- CMake version:
- Compiler version:
- Build command and exit code:
- `win_chain_audit.exe` SHA-256:
- Redacted output file:
- Integrity / elevation / AppContainer observation:
- Browser process PID / parent PID observations:

## Sysmon Event ID 1

- Sysmon version:
- Configuration hash / approved config:
- Collection window:
- Number of process-creation events exported:
- Export file SHA-256:
- Sensitive fields redacted:
- Hunt output / alert count:
- Analyst assessment and false-positive review:

## V8 fixed regression test

- V8 checkout commit:
- Patch verifier output:
- Build platform / architecture:
- Compiler and GN arguments:
- `d8` executable SHA-256:
- Exact test command:
- Exit code:
- Relevant stdout / stderr path:
- Test result (pass / fail / inconclusive):

## Evidence interpretation

For each artifact, write what it proves and what it does not prove. A successful fixed regression test is not proof of a sandbox escape or kernel LPE. A browser-descendant process alert is not CVE attribution. Do not run the prohibited live exploit stages.
