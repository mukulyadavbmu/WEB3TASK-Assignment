"""Offline first-pass CVE-2026-85880 Windows build-threshold checker.

The thresholds below match Microsoft MSRC CVRF 2026-Sep for CVE-2026-85880
(verified 2026-12-06). This tool is not a vulnerability scanner and must not
replace current MSRC review. Unknown or unlisted products/builds are explicitly
reported as undetermined.
"""
from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

# Key: (base build, family label) -> (minimum fixed UBR, MSRC KB identifier).
FIXED_RELEASES = {
    (14393, "windows-10-1607"): (9512, "KB5123099"),
    (14393, "windows-server-2016"): (9512, "KB5123099"),
    (17763, "windows-10-1809"): (9245, "KB5122876"),
    (17763, "windows-server-2019"): (9245, "KB5122876"),
    (19044, "windows-10-21h2"): (7725, "KB5122878"),
    (19045, "windows-10-22h2"): (7725, "KB5122878"),
    (9200, "windows-server-2012"): (26349, "KB5123065"),
    (9600, "windows-server-2012-r2"): (23398, "KB5123066"),
    (20348, "windows-server-2022"): (5622, "KB5122882"),
}

FIXED_UBR = {key: value[0] for key, value in FIXED_RELEASES.items()}
EOL_KIT_BUILDS = {19041, 19042, 19043}


def identify_product(windows: dict[str, Any]) -> tuple[int | None, str | None]:
    try:
        build = int(windows.get("build_number"))
    except (TypeError, ValueError):
        return None, None
    product = str(windows.get("product_name") or windows.get("caption") or "").lower()

    if build == 14393:
        return build, "windows-server-2016" if "server" in product else "windows-10-1607"
    if build == 17763:
        return build, "windows-server-2019" if "server" in product else "windows-10-1809"
    if build == 19044:
        return build, "windows-10-21h2"
    if build == 19045:
        return build, "windows-10-22h2"
    if build == 9200:
        return build, "windows-server-2012"
    if build == 9600:
        return build, "windows-server-2012-r2"
    if build == 20348:
        return build, "windows-server-2022"
    # Do not convert Proofpoint's reported kit build 22000 or EOL 19041-19043 checks
    # into a vendor-confirmed affected-product classification.
    return build, None


def assess_inventory(document: dict[str, Any]) -> dict[str, Any]:
    windows = document.get("windows")
    if not isinstance(windows, dict):
        raise ValueError("Inventory must contain a 'windows' object")
    build, product_key = identify_product(windows)
    if build is None or product_key is None:
        if build in EOL_KIT_BUILDS:
            reason = (
                f"Build {build} appears in BlueMoon kit build checks but is end-of-service "
                "and absent from the MSRC affected-product table; verify lifecycle status."
            )
        else:
            reason = "Product/build is not in the reviewed MSRC affected-product threshold matrix."
        return {
            "cve": "CVE-2026-85880",
            "base_build": build,
            "status": "undetermined",
            "reason": reason,
            "vendor_verification_required": True,
        }
    try:
        ubr = int(windows.get("ubr"))
    except (TypeError, ValueError):
        return {
            "cve": "CVE-2026-85880",
            "product_key": product_key,
            "base_build": build,
            "status": "undetermined",
            "reason": "Windows UBR is missing; the base build alone is insufficient.",
            "vendor_verification_required": True,
        }
    threshold, kb_id = FIXED_RELEASES[(build, product_key)]
    status = "at_or_above_published_fixed_threshold" if ubr >= threshold else "below_published_fixed_threshold"
    return {
        "cve": "CVE-2026-85880",
        "product_key": product_key,
        "base_build": build,
        "installed_ubr": ubr,
        "fixed_ubr_threshold": threshold,
        "msrc_kb": kb_id,
        "status": status,
        "reason": "First-pass comparison only; verify the current MSRC advisory, servicing channel, installed KB and support status.",
        "vendor_verification_required": True,
        "exploit_test_performed": False,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--inventory", required=True, help="JSON produced by collect/build-inventory.ps1")
    parser.add_argument("--output", help="Optional output JSON")
    args = parser.parse_args(argv)
    try:
        document = json.loads(Path(args.inventory).read_text(encoding="utf-8-sig"))
        if not isinstance(document, dict):
            raise ValueError("Inventory root must be a JSON object")
        result = assess_inventory(document)
    except (OSError, json.JSONDecodeError, ValueError) as exc:
        parser.error(str(exc))
    output = json.dumps(result, indent=2) + "\n"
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
