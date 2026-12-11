import subprocess
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from tools import v8_patch


class V8PatchTests(unittest.TestCase):
    def test_missing_checkout_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            missing = Path(directory) / "does-not-exist"
            with self.assertRaises(ValueError):
                v8_patch.inspect_patch(missing)

    def test_inspect_patch_reports_missing_expected_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            fake_repo = Path(directory)
            def fake_git_output(repo, *args):
                if args[0] == "rev-parse":
                    return "a" * 40
                if args[0] == "rev-list":
                    return ("a" * 40) + " " + ("b" * 40)
                if args[0] == "diff-tree":
                    return "src/compiler/js-call-reducer.cc"
                if args[0] == "show":
                    return "a" * 40 + "\nsubject\n2026-08-07T00:00:00Z\n2026-08-07T00:00:00Z"
                raise AssertionError(args)
            with patch.object(v8_patch, "git_output", side_effect=fake_git_output):
                result = v8_patch.inspect_patch(fake_repo)
            self.assertFalse(result["expected_files_present"])
            self.assertIn("src/maglev/maglev-graph-builder.cc", result["missing_expected_files"])
            self.assertFalse(result["vulnerability_executed"])

    def test_shallow_root_commit_rejected_and_two_commit_repo_verified(self):
        with tempfile.TemporaryDirectory() as directory:
            repo = Path(directory)
            subprocess.run(["git", "-C", str(repo), "init", "-q"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.email", "test@example.invalid"], check=True)
            subprocess.run(["git", "-C", str(repo), "config", "user.name", "Tester"], check=True)
            base_file = repo / "README.md"
            base_file.write_text("base\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "README.md"], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "base"], check=True)
            root_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            with patch.object(v8_patch, "FIX_COMMIT", root_sha):
                with self.assertRaises(RuntimeError):
                    v8_patch.inspect_patch(repo)

            for rel in v8_patch.EXPECTED_FILES:
                target = repo / rel
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text("// synthetic test fixture\n", encoding="utf-8")
            subprocess.run(["git", "-C", str(repo), "add", "."], check=True)
            subprocess.run(["git", "-C", str(repo), "commit", "-q", "-m", "synthetic fix"], check=True)
            head_sha = subprocess.check_output(["git", "-C", str(repo), "rev-parse", "HEAD"], text=True).strip()
            with patch.object(v8_patch, "FIX_COMMIT", head_sha):
                result = v8_patch.inspect_patch(repo)
            self.assertTrue(result["expected_files_present"])
            self.assertEqual(result["missing_expected_files"], [])
            self.assertEqual(len(result["files_changed"]), 3)

    def test_cve_2026_87491_spec_and_all_mode(self):
        self.assertIn("36079c36283aaf3d0cee0797e46ddc278988f7f2", v8_patch.FIX_COMMITS["CVE-2026-87491"]["source"])
        with tempfile.TemporaryDirectory() as directory:
            fake_repo = Path(directory)
            def fake_git_output(repo, *args):
                if args[0] == "rev-parse":
                    return args[2].split("^")[0]
                if args[0] == "rev-list":
                    sha = args[-1]
                    return f"{sha} {'0' * 40}"
                if args[0] == "diff-tree":
                    sha = args[-1]
                    if sha == v8_patch.FIX_COMMIT:
                        return "\n".join(sorted(v8_patch.EXPECTED_FILES))
                    return "\n".join(sorted(v8_patch.FIX_COMMITS["CVE-2026-87491"]["expected_files"]))
                if args[0] == "show":
                    return args[-1] + "\nsubject\n2026-08-11T00:00:00Z\n2026-08-11T00:00:00Z"
                raise AssertionError(args)
            with patch.object(v8_patch, "git_output", side_effect=fake_git_output):
                result = v8_patch.inspect_all_patches(fake_repo)
            self.assertTrue(result["all_expected_files_present"])
            self.assertEqual(len(result["commits_verified"]), 2)

    def test_source_url_points_to_fixed_commit(self):
        self.assertIn(v8_patch.FIX_COMMIT, v8_patch.SOURCE_URL)


if __name__ == "__main__":
    unittest.main()
