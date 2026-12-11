"""Read-only provenance verifier for the public V8 fixing commits."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import subprocess
from typing import Sequence

FIX_COMMIT = "e0562d87ad9c17042b581582c99237d798572e67"
EXPECTED_FILES = {
    "src/compiler/js-call-reducer.cc",
    "src/maglev/maglev-graph-builder.cc",
    "test/mjsunit/regress/regress-crbug-542403045.js",
}
SOURCE_URL = f"https://github.com/v8/v8/commit/{FIX_COMMIT}"

FIX_COMMITS = {
    "CVE-2026-85046": {
        "commit": FIX_COMMIT,
        "expected_files": EXPECTED_FILES,
        "source": SOURCE_URL,
        "chromium_issue": "542403045",
    },
    "CVE-2026-87491": {
        "commit": "36079c36283aaf3d0cee0797e46ddc278988f7f2",
        "expected_files": {
            "src/builtins/builtins-definitions.h",
            "src/builtins/builtins-wasm-gen.cc",
            "src/builtins/wasm.tq",
            "src/compiler/turboshaft/builtin-call-descriptors.h",
            "src/wasm/baseline/liftoff-compiler.cc",
            "src/wasm/turboshaft-graph-interface.cc",
            "test/mjsunit/sandbox/regress/regress-543557673.js",
        },
        "source": "https://github.com/v8/v8/commit/36079c36283aaf3d0cee0797e46ddc278988f7f2",
        "chromium_issue": "543557673",
    },
}


def git_output(repo: Path, *args: str) -> str:
    completed = subprocess.run(
        ["git", "-C", str(repo), *args],
        capture_output=True,
        text=True,
        timeout=30,
        check=False,
    )
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip() or "Git command failed"
        raise RuntimeError(detail)
    return completed.stdout.strip()


def inspect_patch(repo: str | Path, cve: str = "CVE-2026-85046") -> dict:
    if cve not in FIX_COMMITS:
        raise ValueError(f"Unsupported CVE target: {cve}")
    spec = FIX_COMMITS[cve]
    commit_sha = spec["commit"]
    expected_files = spec["expected_files"]
    source_url = spec["source"]
    if cve == "CVE-2026-85046":
        # Preserve module-level overrides when tests patch FIX_COMMIT / EXPECTED_FILES / SOURCE_URL.
        commit_sha = FIX_COMMIT
        expected_files = EXPECTED_FILES
        source_url = SOURCE_URL

    checkout = Path(repo).expanduser().resolve()
    if not checkout.is_dir():
        raise ValueError(f"V8 checkout directory does not exist: {checkout}")

    observed_commit = git_output(checkout, "rev-parse", "--verify", commit_sha + "^{commit}")
    parents = git_output(checkout, "rev-list", "--parents", "-n", "1", commit_sha).split()
    if len(parents) < 2:
        raise RuntimeError(
            f"Commit {commit_sha} has no parent in this checkout (e.g. --depth=1 shallow clone); "
            "fetch with --depth=2 or deeper to verify changed files accurately."
        )
    names = git_output(
        checkout, "diff-tree", "--no-commit-id", "--name-only", "-r", commit_sha
    )
    files = sorted(line for line in names.splitlines() if line.strip())
    metadata = git_output(checkout, "show", "-s", "--format=%H%n%s%n%aI%n%cI", commit_sha).splitlines()
    if len(metadata) < 4:
        raise RuntimeError("Unexpected commit metadata format")

    missing_files = sorted(expected_files.difference(files))
    return {
        "cve": cve,
        "chromium_issue": spec["chromium_issue"],
        "repository": str(checkout),
        "upstream_commit": observed_commit,
        "subject": metadata[1],
        "authored_at": metadata[2],
        "committed_at": metadata[3],
        "files_changed": files,
        "expected_files_present": not missing_files,
        "missing_expected_files": missing_files,
        "source": source_url,
        "read_only": True,
        "build_performed": False,
        "vulnerability_executed": False,
        "full_chain_reproduced": False,
    }


def inspect_all_patches(repo: str | Path) -> dict:
    results = [inspect_patch(repo, cve=cve) for cve in FIX_COMMITS]
    return {
        "repository": str(Path(repo).expanduser().resolve()),
        "commits_verified": results,
        "all_expected_files_present": all(item["expected_files_present"] for item in results),
        "read_only": True,
        "build_performed": False,
        "vulnerability_executed": False,
        "full_chain_reproduced": False,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo", required=True, help="Path to a local V8 source checkout")
    parser.add_argument(
        "--cve",
        choices=[*FIX_COMMITS.keys(), "all"],
        default="CVE-2026-85046",
        help="Which V8 fix commit to verify (default: CVE-2026-85046)",
    )
    parser.add_argument("--output", help="Optional JSON output file")
    args = parser.parse_args(argv)
    try:
        if args.cve == "all":
            result = inspect_all_patches(args.repo)
            ok = result["all_expected_files_present"]
        else:
            result = inspect_patch(args.repo, cve=args.cve)
            ok = result["expected_files_present"]
    except (OSError, ValueError, RuntimeError, subprocess.TimeoutExpired) as exc:
        parser.exit(2, f"Patch provenance verification failed: {exc}\n")
    body = json.dumps(result, indent=2) + "\n"
    print(body, end="")
    if args.output:
        try:
            out_path = Path(args.output)
            out_path.parent.mkdir(parents=True, exist_ok=True)
            out_path.write_text(body, encoding="utf-8")
        except OSError as exc:
            parser.exit(2, f"Unable to write output file: {exc}\n")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
