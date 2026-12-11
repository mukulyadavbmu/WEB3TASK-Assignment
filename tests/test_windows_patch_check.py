from contextlib import redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tools.windows_patch_check import assess_inventory, main


class WindowsPatchCheckTests(unittest.TestCase):
    def test_windows_10_22h2_below_threshold(self):
        result = assess_inventory({"windows": {"product_name": "Windows 10 Pro", "build_number": "19045", "ubr": 7600}})
        self.assertEqual(result["status"], "below_published_fixed_threshold")
        self.assertEqual(result["fixed_ubr_threshold"], 7725)
        self.assertEqual(result["msrc_kb"], "KB5122878")

    def test_server_2022_at_threshold(self):
        result = assess_inventory({"windows": {"product_name": "Windows Server 2022", "build_number": "20348", "ubr": 5622}})
        self.assertEqual(result["status"], "at_or_above_published_fixed_threshold")
        self.assertEqual(result["msrc_kb"], "KB5122882")

    def test_server_2016_vs_win10_1607_differentiated(self):
        srv = assess_inventory({"windows": {"product_name": "Windows Server 2016", "build_number": "14393", "ubr": 9512}})
        win10 = assess_inventory({"windows": {"product_name": "Windows 10 Enterprise", "build_number": "14393", "ubr": 9500}})
        self.assertEqual(srv["product_key"], "windows-server-2016")
        self.assertEqual(srv["status"], "at_or_above_published_fixed_threshold")
        self.assertEqual(srv["msrc_kb"], "KB5123099")
        self.assertEqual(win10["product_key"], "windows-10-1607")
        self.assertEqual(win10["status"], "below_published_fixed_threshold")

    def test_build_22000_is_undetermined(self):
        result = assess_inventory({"windows": {"product_name": "Windows 11 Pro", "build_number": "22000", "ubr": 4000}})
        self.assertEqual(result["status"], "undetermined")

    def test_eol_kit_build_19042_is_undetermined_with_lifecycle_note(self):
        result = assess_inventory({"windows": {"product_name": "Windows 10 Pro", "build_number": "19042", "ubr": 1000}})
        self.assertEqual(result["status"], "undetermined")
        self.assertIn("end-of-service", result["reason"])

    def test_missing_ubr_is_undetermined(self):
        result = assess_inventory({"windows": {"product_name": "Windows Server 2019", "build_number": "17763"}})
        self.assertEqual(result["status"], "undetermined")

    def test_missing_windows_object_rejected(self):
        with self.assertRaises(ValueError):
            assess_inventory({})

    def test_cli_creates_nested_output_directory(self):
        with TemporaryDirectory() as directory:
            inv = Path(directory) / "inv.json"
            out = Path(directory) / "nested" / "patch.json"
            inv.write_text(json.dumps({"windows": {"product_name": "Windows 10 Pro", "build_number": "19045", "ubr": 7725}}), encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                rc = main(["--inventory", str(inv), "--output", str(out)])
            self.assertEqual(rc, 0)
            data = json.loads(out.read_text(encoding="utf-8"))
            self.assertEqual(data["status"], "at_or_above_published_fixed_threshold")


if __name__ == "__main__":
    unittest.main()
