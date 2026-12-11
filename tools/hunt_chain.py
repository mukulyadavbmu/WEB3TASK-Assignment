"""Offline, heuristic correlation for Sysmon process-creation (ID 1) and thread-injection (ID 8) data.

This tool detects browser-descendant command or transfer utilities and cross-process
thread creation targeting Chromium-family browsers for analyst review. It does not
detect memory corruption, attribute a CVE, or prove an exploit. Only local JSON/NDJSON
files are read; no network activity is performed.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path
import re
from typing import Any

MAX_BYTES = 20 * 1024 * 1024
DEFAULT_WINDOW_SECONDS = 180
DEFAULT_MAX_ANCESTOR_DEPTH = 4
BROWSERS = {"chrome.exe", "msedge.exe", "brave.exe", "vivaldi.exe", "opera.exe"}
SHELLS = {"cmd.exe", "powershell.exe", "pwsh.exe"}
SCRIPT_HOSTS = {"wscript.exe", "cscript.exe", "mshta.exe"}
EXEC_HELPERS = {"rundll32.exe", "regsvr32.exe"}
TRANSFER_TOOLS = {"curl.exe", "wget.exe", "bitsadmin.exe", "certutil.exe"}
INTERESTING = SHELLS | SCRIPT_HOSTS | EXEC_HELPERS | TRANSFER_TOOLS
NETWORK_MARKERS = (
    "http://", "https://", "ftp://", "invoke-webrequest", "invoke-restmethod",
    "downloadstring", "downloadfile", "start-bitstransfer", "-urlcache",
    "/transfer", "curl ", "wget ",
)
SHELL_TRANSFER_MARKERS = ("curl.exe", "wget.exe", "bitsadmin.exe", "certutil.exe")
OBFUSCATION_MARKERS = ("-enc ", "-encodedcommand", "frombase64string", "-nop ", "-windowstyle hidden")
# Canonical System32 paths only; basename-only matching would let user-writable binaries
# (e.g. C:\Users\Public\csrss.exe) bypass Event ID 8 detection. Sysmon Event ID 8 schemas
# without ProcessGuid-joined Event ID 1 cannot verify signatures or host roles, so path
# suppression remains a heuristic control with explicit spoofing/hollowing limitations.
EXPECTED_SYSTEM_INJECTOR_PATHS = {
    "csrss.exe": {
        r"c:\windows\system32\csrss.exe",
        r"\systemroot\system32\csrss.exe",
    },
    "wininit.exe": {
        r"c:\windows\system32\wininit.exe",
        r"\systemroot\system32\wininit.exe",
    },
    "services.exe": {
        r"c:\windows\system32\services.exe",
        r"\systemroot\system32\services.exe",
    },
}
EXPECTED_SYSTEM_INJECTOR_PARENTS = {
    "csrss.exe": {r"c:\windows\system32\smss.exe", r"\systemroot\system32\smss.exe", "smss.exe"},
    "wininit.exe": {r"c:\windows\system32\smss.exe", r"\systemroot\system32\smss.exe", "smss.exe"},
    "services.exe": {r"c:\windows\system32\wininit.exe", r"\systemroot\system32\wininit.exe", "wininit.exe"},
}
BENIGN_SYSTEM_INJECTORS = set(EXPECTED_SYSTEM_INJECTOR_PATHS)
_FRACTIONAL_RE = re.compile(r"(\.\d{6})\d+")


def norm_win_path(path: str) -> str:
    """Normalize Windows slashes and case for path comparisons."""
    return str(path or "").strip().replace("/", "\\").lower()


def basename(path: str) -> str:
    """Return a Windows executable basename from either slash convention."""
    return str(path).replace("/", "\\").rstrip("\\").split("\\")[-1].lower()


def normalize(row: dict[str, Any]) -> dict[str, str]:
    if not isinstance(row, dict):
        raise ValueError("Each event must be a JSON object")
    fields = (
        "event_id", "timestamp_utc", "image", "parent_image", "command_line",
        "process_guid", "parent_process_guid", "user", "process_id",
        "parent_process_id", "hashes", "integrity_level",
        "source_image", "target_image", "source_process_guid", "target_process_guid",
        "source_process_id", "target_process_id", "start_function", "start_module",
    )
    return {key: str(row.get(key, "") or "") for key in fields}


def load_events(path: str | Path) -> list[dict[str, str]]:
    file_path = Path(path)
    size = file_path.stat().st_size
    if size > MAX_BYTES:
        raise ValueError(f"Evidence exceeds {MAX_BYTES // (1024 * 1024)} MiB; split the log first")
    raw = file_path.read_text(encoding="utf-8-sig").strip()
    if not raw:
        return []
    if raw.startswith("["):
        data = json.loads(raw)
        if not isinstance(data, list):
            raise ValueError("Top-level JSON value must be an array")
    else:
        data = [json.loads(line) for line in raw.splitlines() if line.strip()]
    if not all(isinstance(row, dict) for row in data):
        raise ValueError("Every event must be a JSON object")
    return [normalize(row) for row in data]


def utc_timestamp(record: dict[str, str]) -> datetime | None:
    raw = record.get("timestamp_utc", "").strip()
    if not raw:
        return None
    # Truncate >6 fractional second digits (e.g. Windows SystemTime 7-digit ticks) for Python 3.10+.
    normalized = _FRACTIONAL_RE.sub(r"\1", raw.replace("Z", "+00:00"))
    try:
        parsed = datetime.fromisoformat(normalized)
        if parsed.tzinfo is None:
            return parsed.replace(tzinfo=timezone.utc)
        return parsed.astimezone(timezone.utc)
    except ValueError:
        return None


def within_window(parent: dict[str, str], child: dict[str, str], seconds: int) -> bool:
    parent_time, child_time = utc_timestamp(parent), utc_timestamp(child)
    if parent_time is None or child_time is None:
        # Missing timestamps are not sufficient to establish a relationship.
        return False
    delta = (child_time - parent_time).total_seconds()
    return 0 <= delta <= seconds


def command_markers(command_line: str, image_name: str = "") -> list[str]:
    lower = command_line.lower()
    found: list[str] = []
    has_network = any(marker in lower for marker in NETWORK_MARKERS)
    if not has_network and image_name in SHELLS:
        has_network = any(marker in lower for marker in SHELL_TRANSFER_MARKERS)
    if has_network:
        found.append("network_or_download_indicator")
    if any(marker in lower for marker in OBFUSCATION_MARKERS):
        found.append("encoded_or_hidden_execution_indicator")
    return found


def valid_chronology(parent: dict[str, str], child: dict[str, str]) -> bool:
    """Require valid non-inverted timestamps when joining parent -> child across records."""
    parent_time, child_time = utc_timestamp(parent), utc_timestamp(child)
    if parent_time is None or child_time is None:
        return False
    return child_time >= parent_time


def _process_join_consistent(parent: dict[str, str], child: dict[str, str]) -> bool:
    """Reject ProcessGuid links contradicted by ParentImage or PID metadata."""
    expected_parent_name = basename(child.get("parent_image", ""))
    parent_image_name = basename(parent.get("image", ""))
    if expected_parent_name and parent_image_name and expected_parent_name != parent_image_name:
        return False
    child_ppid = child.get("parent_process_id", "").strip()
    parent_pid = parent.get("process_id", "").strip()
    if child_ppid and parent_pid and child_ppid != parent_pid:
        return False
    return True


def browser_ancestor(
    event: dict[str, str],
    by_guid: dict[str, dict[str, str]],
    max_depth: int,
    window_seconds: int,
) -> tuple[bool, list[str]]:
    """Walk recorded parent ProcessGuids towards a browser, with direct-name fallback."""
    lineage: list[str] = []
    parent_name = basename(event.get("parent_image", ""))
    direct_parent_guid = event.get("parent_process_guid", "").lower()
    if parent_name in BROWSERS:
        recorded_parent = by_guid.get(direct_parent_guid) if direct_parent_guid else None
        if recorded_parent is not None:
            if not _process_join_consistent(recorded_parent, event):
                return False, lineage
            if not valid_chronology(recorded_parent, event):
                return False, lineage
        lineage.append(parent_name)
        return True, lineage

    parent_guid = direct_parent_guid
    current_child = event
    seen: set[str] = set()
    for _ in range(max_depth):
        if not parent_guid or parent_guid in seen:
            break
        seen.add(parent_guid)
        parent = by_guid.get(parent_guid)
        if parent is None:
            break
        if not _process_join_consistent(parent, current_child):
            break
        if not valid_chronology(parent, current_child):
            break
        image_name = basename(parent.get("image", ""))
        # Enforce window_seconds on all ephemeral intermediate ancestors (shells, loaders,
        # helpers). Long-lived BROWSERS roots may run for hours prior to spawning an
        # attack chain while remaining uniquely pinned by Sysmon ProcessGuid + chronology.
        if image_name not in BROWSERS and not within_window(parent, current_child, window_seconds):
            break
        lineage.append(image_name or "unknown-parent")
        if image_name in BROWSERS:
            return True, lineage
        current_child = parent
        parent_guid = parent.get("parent_process_guid", "").lower()
    return False, lineage


def classify(event: dict[str, str]) -> tuple[bool, str, list[str]]:
    image_name = basename(event.get("image", ""))
    if image_name not in INTERESTING:
        return False, "none", []

    markers = command_markers(event.get("command_line", ""), image_name=image_name)
    if image_name in TRANSFER_TOOLS and not markers:
        return False, "none", []
    reasons: list[str] = ["browser_descendant_started_command_or_transfer_utility"]
    reasons.extend(markers)

    if image_name in SCRIPT_HOSTS | EXEC_HELPERS:
        severity = "high"
    elif image_name in TRANSFER_TOOLS and markers:
        severity = "high"
    elif image_name in SHELLS and markers:
        severity = "high"
    else:
        severity = "medium"
    return True, severity, reasons


def is_expected_browser_install_path(path: str) -> bool:
    """Allow suppression only for standard Windows browser installation directories."""
    norm = norm_win_path(path)
    if norm.startswith(("c:\\program files\\", "c:\\program files (x86)\\")):
        return True
    return (
        norm.startswith("c:\\users\\")
        and "\\appdata\\local\\" in norm
        and "\\temp\\" not in norm
    )


def evaluate_system_injector(
    event: dict[str, str],
    by_guid: dict[str, dict[str, str]],
) -> tuple[bool, str | None]:
    """Return (True, None) only if a system-named injector satisfies observable checks.

    Returns (False, reason) when the source binary name matches a known Windows system
    injector but path, start module, target path, or ProcessGuid-joined Event ID 1
    context indicates potentially anomalous activity that must NOT be suppressed.
    """
    src_path = norm_win_path(event.get("source_image", ""))
    src_name = basename(src_path)
    if src_name not in EXPECTED_SYSTEM_INJECTOR_PATHS:
        return False, None
    if src_path not in EXPECTED_SYSTEM_INJECTOR_PATHS[src_name]:
        return False, "system_injector_unexpected_source_path"

    start_mod = norm_win_path(event.get("start_module", ""))
    if start_mod and not start_mod.startswith(("c:\\windows\\system32\\", "\\systemroot\\system32\\")):
        return False, "system_injector_unexpected_start_module"

    dst_path = norm_win_path(event.get("target_image", ""))
    if not is_expected_browser_install_path(dst_path):
        return False, "system_injector_unexpected_target_path"

    src_guid = event.get("source_process_guid", "").lower()
    source_proc = by_guid.get(src_guid) if src_guid else None
    if source_proc is not None:
        proc_img = norm_win_path(source_proc.get("image", ""))
        if proc_img and proc_img != src_path:
            return False, "system_injector_source_identity_mismatch"
        src_pid = event.get("source_process_id", "").strip()
        proc_pid = source_proc.get("process_id", "").strip()
        if src_pid and proc_pid and src_pid != proc_pid:
            return False, "system_injector_source_pid_mismatch"
        parent_raw = norm_win_path(source_proc.get("parent_image", ""))
        if parent_raw:
            parent_allowed = EXPECTED_SYSTEM_INJECTOR_PARENTS[src_name]
            parent_key = parent_raw if "\\" in parent_raw else basename(parent_raw)
            if parent_key not in parent_allowed:
                return False, "system_injector_unexpected_parent"
        user_val = source_proc.get("user", "").strip()
        if user_val and user_val.upper() != "<REDACTED_USER>" and user_val.upper() != "NT AUTHORITY\\SYSTEM":
            return False, "system_injector_non_system_user"
        integrity_val = source_proc.get("integrity_level", "").strip().lower()
        if integrity_val and integrity_val != "system":
            return False, "system_injector_non_system_integrity"

    dst_guid = event.get("target_process_guid", "").lower()
    target_proc = by_guid.get(dst_guid) if dst_guid else None
    if target_proc is not None:
        target_img = norm_win_path(target_proc.get("image", ""))
        if target_img and target_img != dst_path:
            return False, "system_injector_target_identity_mismatch"

    return True, None


def classify_remote_thread(event: dict[str, str], by_guid: dict[str, dict[str, str]]) -> dict[str, Any] | None:
    """Detect Sysmon Event ID 8 CreateRemoteThread targeting a Chromium-family browser."""
    target_name = basename(event.get("target_image", ""))
    source_name = basename(event.get("source_image", ""))
    if target_name not in BROWSERS or not source_name:
        return None
    suppressed, anomaly_reason = evaluate_system_injector(event, by_guid)
    if suppressed:
        return None
    src_guid = event.get("source_process_guid", "").lower()
    dst_guid = event.get("target_process_guid", "").lower()
    if src_guid and dst_guid and src_guid == dst_guid:
        return None

    reasons = ["cross_process_remote_thread_into_browser"]
    if anomaly_reason:
        reasons.append(anomaly_reason)
    severity = "medium"
    source_proc = by_guid.get(src_guid) if src_guid else None
    if source_name in BROWSERS:
        if source_proc and "--type=renderer" in source_proc.get("command_line", "").lower():
            reasons.append("renderer_process_injected_browser_process")
            severity = "high"
        else:
            reasons.append("browser_to_browser_remote_thread")
    else:
        reasons.append("non_browser_process_injected_browser")
        severity = "high"

    return {
        "rule": "BLUEMOON-LIKE-BROWSER-REMOTE-THREAD",
        "severity": severity,
        "classification": "heuristic_requires_analyst_review",
        "cve_exploitation_proven": False,
        "timestamp_utc": event.get("timestamp_utc", ""),
        "source_image": event.get("source_image", ""),
        "target_image": event.get("target_image", ""),
        "source_process_guid": event.get("source_process_guid", ""),
        "target_process_guid": event.get("target_process_guid", ""),
        "start_module": event.get("start_module", ""),
        "start_function": event.get("start_function", ""),
        "reasons": sorted(set(reasons)),
    }


def find_telemetry_gaps(events: list[dict[str, str]]) -> list[dict[str, Any]]:
    """Surface events that cannot be reliably classified due to missing telemetry fields."""
    by_guid = {
        row["process_guid"].lower(): row
        for row in events
        if row.get("process_guid") and row.get("event_id", "1") in ("", "1")
    }
    gaps: list[dict[str, Any]] = []
    for row in events:
        event_id = row.get("event_id", "").strip()
        if event_id == "8" or (not row.get("image") and row.get("target_image")):
            target_name = basename(row.get("target_image", ""))
            if target_name in BROWSERS and utc_timestamp(row) is None:
                gaps.append({
                    "gap_type": "missing_or_invalid_timestamp",
                    "event_id": "8",
                    "source_image": row.get("source_image", ""),
                    "target_image": row.get("target_image", ""),
                    "source_process_guid": row.get("source_process_guid", ""),
                    "target_process_guid": row.get("target_process_guid", ""),
                })
            suppressed, _ = evaluate_system_injector(row, by_guid)
            src_guid = row.get("source_process_guid", "").lower()
            if suppressed and (not src_guid or src_guid not in by_guid):
                gaps.append({
                    "gap_type": "missing_source_process_event_for_system_injector",
                    "event_id": "8",
                    "source_image": row.get("source_image", ""),
                    "target_image": row.get("target_image", ""),
                    "source_process_guid": row.get("source_process_guid", ""),
                    "target_process_guid": row.get("target_process_guid", ""),
                })
            continue
        if event_id not in ("", "1"):
            continue
        image_name = basename(row.get("image", ""))
        if image_name not in INTERESTING:
            continue
        if utc_timestamp(row) is None:
            gaps.append({
                "gap_type": "missing_or_invalid_timestamp",
                "event_id": "1",
                "image": row.get("image", ""),
                "process_guid": row.get("process_guid", ""),
            })
        parent_name = basename(row.get("parent_image", ""))
        parent_guid = row.get("parent_process_guid", "").lower()
        if (not parent_name or parent_name in INTERESTING) and (not parent_guid or parent_guid not in by_guid):
            gaps.append({
                "gap_type": "missing_parent_process_guid_record",
                "event_id": "1",
                "image": row.get("image", ""),
                "parent_image": row.get("parent_image", ""),
                "process_guid": row.get("process_guid", ""),
                "parent_process_guid": row.get("parent_process_guid", ""),
            })
        elif parent_name in BROWSERS and parent_guid and parent_guid in by_guid and utc_timestamp(by_guid[parent_guid]) is None:
            gaps.append({
                "gap_type": "missing_or_invalid_timestamp",
                "event_id": "1",
                "image": row.get("image", ""),
                "parent_image": row.get("parent_image", ""),
                "process_guid": row.get("process_guid", ""),
                "parent_process_guid": row.get("parent_process_guid", ""),
            })
        if image_name in TRANSFER_TOOLS and not row.get("command_line", "").strip():
            is_browser_child = parent_name in BROWSERS or (parent_guid in by_guid)
            if is_browser_child:
                gaps.append({
                    "gap_type": "missing_command_line_for_transfer_tool",
                    "event_id": "1",
                    "image": row.get("image", ""),
                    "parent_image": row.get("parent_image", ""),
                    "process_guid": row.get("process_guid", ""),
                })
    return gaps


def hunt(
    events: list[dict[str, str]],
    window_seconds: int = DEFAULT_WINDOW_SECONDS,
    max_ancestor_depth: int = DEFAULT_MAX_ANCESTOR_DEPTH,
) -> list[dict[str, Any]]:
    """Return analyst-reviewable alerts for suspicious browser descendants and injections."""
    by_guid = {
        row["process_guid"].lower(): row
        for row in events
        if row.get("process_guid") and row.get("event_id", "1") in ("", "1")
    }
    alerts: list[dict[str, Any]] = []

    for row in events:
        event_id = row.get("event_id", "").strip()
        if event_id == "8" or (not row.get("image") and row.get("target_image")):
            thread_alert = classify_remote_thread(row, by_guid)
            if thread_alert is not None:
                alerts.append(thread_alert)
            continue
        if event_id not in ("", "1"):
            continue

        interesting, severity, reasons = classify(row)
        if not interesting:
            continue
        is_browser_descendant, lineage = browser_ancestor(
            row, by_guid, max_ancestor_depth, window_seconds
        )
        if not is_browser_descendant:
            continue
        if lineage:
            reasons.append("browser_ancestor_in_process_guid_lineage")
        alerts.append({
            "rule": "BLUEMOON-LIKE-BROWSER-DESCENDANT-EXECUTION",
            "severity": severity,
            "classification": "heuristic_requires_analyst_review",
            "cve_exploitation_proven": False,
            "timestamp_utc": row.get("timestamp_utc", ""),
            "image": row.get("image", ""),
            "parent_image": row.get("parent_image", ""),
            "command_line": row.get("command_line", ""),
            "process_guid": row.get("process_guid", ""),
            "parent_process_guid": row.get("parent_process_guid", ""),
            "lineage_toward_browser": lineage,
            "reasons": sorted(set(reasons)),
        })
    return alerts


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("evidence", help="Local Sysmon Event ID 1 / ID 8 JSON or NDJSON file")
    parser.add_argument("--output", help="Optional output JSON path")
    parser.add_argument("--window-seconds", type=int, default=DEFAULT_WINDOW_SECONDS)
    parser.add_argument("--max-ancestor-depth", type=int, default=DEFAULT_MAX_ANCESTOR_DEPTH)
    args = parser.parse_args(argv)
    if args.window_seconds < 1 or args.max_ancestor_depth < 1:
        parser.error("window and ancestor depth must be positive")
    try:
        events = load_events(args.evidence)
    except (OSError, ValueError, json.JSONDecodeError) as exc:
        parser.error(str(exc))
    alerts = hunt(events, args.window_seconds, args.max_ancestor_depth)
    telemetry_gaps = find_telemetry_gaps(events)
    report = {
        "schema": "bluemoon-defensive-hunt-v1",
        "analysis_kind": "offline_heuristic_process_correlation",
        "events_analyzed": len(events),
        "alerts_count": len(alerts),
        "alerts": alerts,
        "telemetry_gaps_count": len(telemetry_gaps),
        "telemetry_gaps": telemetry_gaps,
        "interpretation": (
            "Browser-descendant execution and remote-thread heuristic only. This output does not "
            "prove CVE exploitation, sandbox escape, Windows privilege escalation, or compromise. "
            "Events listed in telemetry_gaps lacked sufficient parent, command-line, or timestamp "
            "context and must not be interpreted as confirmed benign."
        ),
    }
    output = json.dumps(report, indent=2, ensure_ascii=False) + "\n"
    print(output, end="")
    if args.output:
        try:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(output, encoding="utf-8")
        except OSError as exc:
            parser.error(str(exc))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
