from contextlib import redirect_stdout
import io
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import unittest

from tools.hunt_chain import basename, find_telemetry_gaps, hunt, load_events, main, normalize, utc_timestamp


class ChainHuntTests(unittest.TestCase):
    def event(self, image=r"C:\Windows\System32\cmd.exe",
              parent=r"C:\Program Files\Google\Chrome\Application\chrome.exe",
              guid="{child}", parent_guid="{browser}", cmd="cmd /c echo benign",
              time="2026-09-01T12:00:00Z"):
        return normalize({
            "timestamp_utc": time,
            "image": image,
            "parent_image": parent,
            "command_line": cmd,
            "process_guid": guid,
            "parent_process_guid": parent_guid,
            "user": "LAB\\Student",
        })

    def test_windows_basename_both_separators(self):
        self.assertEqual(basename(r"C:\Windows\System32\cmd.exe"), "cmd.exe")
        self.assertEqual(basename("C:/Windows/System32/CMD.EXE"), "cmd.exe")

    def test_direct_browser_child_shell_is_medium_heuristic(self):
        alerts = hunt([self.event()])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "medium")
        self.assertFalse(alerts[0]["cve_exploitation_proven"])

    def test_encoded_or_download_command_is_high(self):
        alerts = hunt([self.event(cmd="powershell.exe -EncodedCommand AAAA")])
        self.assertEqual(alerts[0]["severity"], "high")
        self.assertIn("encoded_or_hidden_execution_indicator", alerts[0]["reasons"])

    def test_shell_invoking_curl_exe_without_url_is_high(self):
        alerts = hunt([self.event(cmd=r'cmd.exe /c curl.exe -sS -o "%TEMP%\out.bin"')])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["severity"], "high")
        self.assertIn("network_or_download_indicator", alerts[0]["reasons"])

    def test_seven_digit_windows_systemtime_parsed(self):
        parsed = utc_timestamp({"timestamp_utc": "2026-09-01T12:00:08.1234567Z"})
        self.assertIsNotNone(parsed)
        self.assertEqual(parsed.microsecond, 123456)

    def test_browser_ancestor_through_renderer_process_guid(self):
        browser = normalize({
            "timestamp_utc": "2026-09-01T12:00:00Z",
            "image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "parent_image": r"C:\Windows\explorer.exe",
            "process_guid": "{browser}",
            "parent_process_guid": "{explorer}",
        })
        renderer = normalize({
            "timestamp_utc": "2026-09-01T12:00:02Z",
            "image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "parent_image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "process_guid": "{renderer}",
            "parent_process_guid": "{browser}",
        })
        shell = self.event(
            image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            parent=r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            guid="{shell}", parent_guid="{renderer}",
            cmd="powershell.exe -NoProfile -Command Get-Date",
            time="2026-09-01T12:00:05Z",
        )
        alerts = hunt([browser, renderer, shell])
        self.assertEqual(len(alerts), 1)
        self.assertIn("chrome.exe", alerts[0]["lineage_toward_browser"])

    def test_renderer_remote_thread_into_browser_broker_alerts_high(self):
        broker = normalize({
            "event_id": "1",
            "timestamp_utc": "2026-09-01T12:00:00Z",
            "image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "command_line": "chrome.exe --profile-directory=Default",
            "process_guid": "{broker}",
        })
        renderer = normalize({
            "event_id": "1",
            "timestamp_utc": "2026-09-01T12:00:02Z",
            "image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "command_line": "chrome.exe --type=renderer",
            "process_guid": "{renderer}",
        })
        injection = normalize({
            "event_id": "8",
            "timestamp_utc": "2026-09-01T12:00:05Z",
            "source_image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "target_image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "source_process_guid": "{renderer}",
            "target_process_guid": "{broker}",
        })
        alerts = hunt([broker, renderer, injection])
        self.assertEqual(len(alerts), 1)
        self.assertEqual(alerts[0]["rule"], "BLUEMOON-LIKE-BROWSER-REMOTE-THREAD")
        self.assertEqual(alerts[0]["severity"], "high")
        self.assertFalse(alerts[0]["cve_exploitation_proven"])
        self.assertIn("renderer_process_injected_browser_process", alerts[0]["reasons"])

    def test_vivaldi_and_opera_parents_supported(self):
        for browser in (r"C:\Program Files\Vivaldi\Application\vivaldi.exe", r"C:\Program Files\Opera\opera.exe"):
            alerts = hunt([self.event(parent=browser)])
            self.assertEqual(len(alerts), 1)

    def test_transfer_tool_needs_download_indicator(self):
        no_indicator = self.event(image="C:\\Windows\\System32\\curl.exe", cmd="curl.exe --version")
        self.assertEqual(hunt([no_indicator]), [])
        with_indicator = self.event(image="C:\\Windows\\System32\\curl.exe", cmd="curl.exe https://example.invalid/a")
        self.assertEqual(hunt([with_indicator])[0]["severity"], "high")

    def test_benign_non_browser_parent_does_not_alert(self):
        row = self.event(parent=r"C:\Windows\explorer.exe")
        self.assertEqual(hunt([row]), [])

    def test_browser_renderer_alone_does_not_alert(self):
        row = self.event(image=r"C:\Program Files\Google\Chrome\Application\chrome.exe")
        self.assertEqual(hunt([row]), [])

    def test_stale_parent_event_not_joined(self):
        browser = normalize({
            "timestamp_utc": "2026-09-01T12:00:00Z", "image": "chrome.exe",
            "process_guid": "{browser}", "parent_process_guid": "{explorer}",
        })
        child = self.event(parent="powershell.exe", parent_guid="{browser}",
                           time="2026-09-01T12:10:00Z")
        self.assertEqual(hunt([browser, child], window_seconds=180), [])

    def test_loader_accepts_ndjson_and_json_array(self):
        sample = {"timestamp_utc": "2026-09-01T12:00:00Z", "image": "notepad.exe"}
        with TemporaryDirectory() as directory:
            path = Path(directory) / "events.json"
            path.write_text(json.dumps([sample]), encoding="utf-8")
            self.assertEqual(len(load_events(path)), 1)
            path.write_text(json.dumps(sample) + "\n", encoding="utf-8")
            self.assertEqual(len(load_events(path)), 1)

    def test_loader_rejects_non_object_entries(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "events.json"
            path.write_text(json.dumps(["not an event"]), encoding="utf-8")
            with self.assertRaises(ValueError):
                load_events(path)

    def test_loader_rejects_malformed_json(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "broken.json"
            path.write_text("{broken", encoding="utf-8")
            with self.assertRaises(json.JSONDecodeError):
                load_events(path)

    def test_loader_size_limit(self):
        with TemporaryDirectory() as directory:
            path = Path(directory) / "large.jsonl"
            with path.open("wb") as handle:
                handle.truncate(20 * 1024 * 1024 + 1)
            with self.assertRaises(ValueError):
                load_events(path)

    def test_expected_benign_system_injector_with_corroborating_event1_suppressed(self):
        smss = normalize({
            "event_id": "1",
            "timestamp_utc": "2026-09-01T08:00:00Z",
            "image": r"C:\Windows\System32\csrss.exe",
            "parent_image": r"C:\Windows\System32\smss.exe",
            "process_guid": "{csrss-boot}",
            "process_id": "512",
            "user": r"NT AUTHORITY\SYSTEM",
            "integrity_level": "System",
        })
        ev8 = normalize({
            "event_id": "8",
            "timestamp_utc": "2026-09-01T12:00:05Z",
            "source_image": r"C:\Windows\System32\csrss.exe",
            "target_image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "source_process_guid": "{csrss-boot}",
            "target_process_guid": "{broker}",
            "source_process_id": "512",
            "start_module": r"C:\Windows\System32\ntdll.dll",
            "start_function": "RtlUserThreadStart",
        })
        self.assertEqual(hunt([smss, ev8]), [])
        self.assertEqual(find_telemetry_gaps([smss, ev8]), [])
        # Even without boot-time Event ID 1, canonical System32 + valid target + ntdll
        # suppresses alerts while recording the unverified boot-time Event ID 1 gap.
        self.assertEqual(hunt([ev8]), [])
        ev8_gaps = find_telemetry_gaps([ev8])
        self.assertEqual([g["gap_type"] for g in ev8_gaps], ["missing_source_process_event_for_system_injector"])

    def test_system_injector_source_pid_mismatch_not_suppressed(self):
        # The Event ID 8 SourceProcessId must survive normalize() so a ProcessGuid join
        # contradicted by PID metadata is rejected instead of silently suppressed.
        csrss = normalize({
            "event_id": "1",
            "timestamp_utc": "2026-09-01T08:00:00Z",
            "image": r"C:\Windows\System32\csrss.exe",
            "parent_image": r"C:\Windows\System32\smss.exe",
            "process_guid": "{csrss-boot}",
            "process_id": "512",
            "user": r"NT AUTHORITY\SYSTEM",
            "integrity_level": "System",
        })
        ev8 = normalize({
            "event_id": "8",
            "timestamp_utc": "2026-09-01T12:00:05Z",
            "source_image": r"C:\Windows\System32\csrss.exe",
            "target_image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "source_process_guid": "{csrss-boot}",
            "target_process_guid": "{broker}",
            "source_process_id": "4242",
            "start_module": r"C:\Windows\System32\ntdll.dll",
        })
        self.assertEqual(ev8["source_process_id"], "4242")
        alerts = hunt([csrss, ev8])
        self.assertEqual(len(alerts), 1)
        self.assertIn("system_injector_source_pid_mismatch", alerts[0]["reasons"])

    def test_system_injector_unexpected_source_path_alerts(self):
        for bad_source in (
            r"C:\Users\Public\csrss.exe",
            r"C:\Windows\SysWOW64\services.exe",
            "csrss.exe",
        ):
            ev8 = normalize({
                "event_id": "8",
                "timestamp_utc": "2026-09-01T12:00:05Z",
                "source_image": bad_source,
                "target_image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
                "source_process_guid": "{bad-src}",
                "target_process_guid": "{broker}",
            })
            alerts = hunt([ev8])
            self.assertEqual(len(alerts), 1, msg=f"Expected alert for {bad_source}")
            self.assertIn("system_injector_unexpected_source_path", alerts[0]["reasons"])

    def test_system_injector_unexpected_target_process(self):
        # Non-browser target is outside browser-injection scope
        non_browser = normalize({
            "event_id": "8",
            "timestamp_utc": "2026-09-01T12:00:05Z",
            "source_image": r"C:\Windows\System32\csrss.exe",
            "target_image": r"C:\Windows\System32\svchost.exe",
            "source_process_guid": "{csrss}",
            "target_process_guid": "{svc}",
        })
        self.assertEqual(hunt([non_browser]), [])

        # Chrome-named target in an unexpected user/temp path must NOT be suppressed
        unexpected_target_path = normalize({
            "event_id": "8",
            "timestamp_utc": "2026-09-01T12:00:05Z",
            "source_image": r"C:\Windows\System32\csrss.exe",
            "target_image": r"C:\Temp\chrome.exe",
            "source_process_guid": "{csrss}",
            "target_process_guid": "{temp-chrome}",
        })
        alerts = hunt([unexpected_target_path])
        self.assertEqual(len(alerts), 1)
        self.assertIn("system_injector_unexpected_target_path", alerts[0]["reasons"])

        # Target GUID pointing to a mismatched image must NOT be suppressed
        real_notepad = normalize({
            "event_id": "1",
            "timestamp_utc": "2026-09-01T12:00:00Z",
            "image": r"C:\Windows\System32\notepad.exe",
            "process_guid": "{target-mismatch}",
        })
        spoofed_target = normalize({
            "event_id": "8",
            "timestamp_utc": "2026-09-01T12:00:05Z",
            "source_image": r"C:\Windows\System32\csrss.exe",
            "target_image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "source_process_guid": "{csrss}",
            "target_process_guid": "{target-mismatch}",
        })
        alerts = hunt([real_notepad, spoofed_target])
        self.assertEqual(len(alerts), 1)
        self.assertIn("system_injector_target_identity_mismatch", alerts[0]["reasons"])

    def test_system_injector_familiar_name_suspicious_context_not_suppressed(self):
        # 1. Familiar System32 path with non-system parent cmd.exe + non-SYSTEM user
        suspicious_proc = normalize({
            "event_id": "1",
            "timestamp_utc": "2026-09-01T12:00:00Z",
            "image": r"C:\Windows\System32\services.exe",
            "parent_image": r"C:\Windows\System32\cmd.exe",
            "process_guid": "{evil-svc}",
            "user": r"LAB\Analyst",
            "integrity_level": "Medium",
        })
        ev8_parent = normalize({
            "event_id": "8",
            "timestamp_utc": "2026-09-01T12:00:05Z",
            "source_image": r"C:\Windows\System32\services.exe",
            "target_image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "source_process_guid": "{evil-svc}",
            "target_process_guid": "{broker}",
        })
        alerts_parent = hunt([suspicious_proc, ev8_parent])
        self.assertEqual(len(alerts_parent), 1)
        self.assertIn("system_injector_unexpected_parent", alerts_parent[0]["reasons"])

        # 2. Familiar System32 path with suspicious non-system StartModule DLL
        ev8_mod = normalize({
            "event_id": "8",
            "timestamp_utc": "2026-09-01T12:00:06Z",
            "source_image": r"C:\Windows\System32\csrss.exe",
            "target_image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "source_process_guid": "{csrss-boot}",
            "target_process_guid": "{broker}",
            "start_module": r"C:\Users\Public\payload.dll",
        })
        alerts_mod = hunt([ev8_mod])
        self.assertEqual(len(alerts_mod), 1)
        self.assertIn("system_injector_unexpected_start_module", alerts_mod[0]["reasons"])

    def test_long_lived_browser_hours_old_still_joins_tight_descendant_chain(self):
        broker = normalize({
            "event_id": "1",
            "timestamp_utc": "2026-09-01T08:00:00Z",
            "image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "parent_image": r"C:\Windows\explorer.exe",
            "process_guid": "{long-broker}",
            "parent_process_guid": "{explorer}",
            "process_id": "4000",
        })
        renderer = normalize({
            "event_id": "1",
            "timestamp_utc": "2026-09-01T08:05:00Z",
            "image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "parent_image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "command_line": "chrome.exe --type=renderer",
            "process_guid": "{long-renderer}",
            "parent_process_guid": "{long-broker}",
            "process_id": "4012",
            "parent_process_id": "4000",
        })
        cmd = normalize({
            "event_id": "1",
            "timestamp_utc": "2026-09-01T14:00:00Z",
            "image": r"C:\Windows\System32\cmd.exe",
            "parent_image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "command_line": "cmd.exe /c curl https://example.invalid/p1.bin",
            "process_guid": "{cmd-late}",
            "parent_process_guid": "{long-renderer}",
            "process_id": "8100",
            "parent_process_id": "4012",
        })
        curl = normalize({
            "event_id": "1",
            "timestamp_utc": "2026-09-01T14:00:02Z",
            "image": r"C:\Windows\System32\curl.exe",
            "parent_image": r"C:\Windows\System32\cmd.exe",
            "command_line": "curl.exe https://example.invalid/p1.bin",
            "process_guid": "{curl-late}",
            "parent_process_guid": "{cmd-late}",
            "process_id": "8104",
            "parent_process_id": "8100",
        })
        alerts = hunt([broker, renderer, cmd, curl], window_seconds=180)
        self.assertEqual(len(alerts), 2)
        self.assertEqual({a["process_guid"] for a in alerts}, {"{cmd-late}", "{curl-late}"})

    def test_legitimate_long_lived_browser_descendants_not_alerted(self):
        broker = normalize({
            "event_id": "1",
            "timestamp_utc": "2026-09-01T08:00:00Z",
            "image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "process_guid": "{long-broker}",
        })
        elev = self.event(
            image=r"C:\Program Files\Google\Chrome\Application\153.0.8010.37\elevation_service.exe",
            parent=r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            guid="{elev}",
            parent_guid="{long-broker}",
            cmd="elevation_service.exe",
            time="2026-09-01T14:00:00Z",
        )
        curl_ver = self.event(
            image=r"C:\Windows\System32\curl.exe",
            parent=r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            guid="{curl-ver}",
            parent_guid="{long-broker}",
            cmd="curl.exe --version",
            time="2026-09-01T14:00:02Z",
        )
        self.assertEqual(hunt([broker, elev, curl_ver]), [])

    def test_intermediate_descendant_within_and_outside_window(self):
        broker = normalize({
            "event_id": "1",
            "timestamp_utc": "2026-09-01T08:00:00Z",
            "image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "process_guid": "{broker}",
        })
        helper = normalize({
            "event_id": "1",
            "timestamp_utc": "2026-09-01T14:00:00Z",
            "image": r"C:\Program Files\Google\Chrome\Application\chrome_pwa_launcher.exe",
            "parent_image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "process_guid": "{helper}",
            "parent_process_guid": "{broker}",
        })
        in_window = self.event(
            image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            parent=r"C:\Program Files\Google\Chrome\Application\chrome_pwa_launcher.exe",
            guid="{ps-in}",
            parent_guid="{helper}",
            cmd="powershell.exe -Command Invoke-WebRequest https://example.invalid/in.ps1",
            time="2026-09-01T14:01:00Z",
        )
        out_of_window = self.event(
            image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            parent=r"C:\Program Files\Google\Chrome\Application\chrome_pwa_launcher.exe",
            guid="{ps-out}",
            parent_guid="{helper}",
            cmd="powershell.exe -Command Invoke-WebRequest https://example.invalid/out.ps1",
            time="2026-09-01T14:10:00Z",
        )
        alerts = hunt([broker, helper, in_window, out_of_window], window_seconds=180)
        self.assertEqual([a["process_guid"] for a in alerts], ["{ps-in}"])

    def test_missing_timestamps_prevent_cross_event_join_and_surface_gap(self):
        broker_no_ts = normalize({
            "event_id": "1",
            "timestamp_utc": "",
            "image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "process_guid": "{no-ts-broker}",
        })
        cmd = self.event(
            image=r"C:\Windows\System32\cmd.exe",
            parent=r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            guid="{cmd-child}",
            parent_guid="{no-ts-broker}",
            cmd="cmd.exe /c echo ok",
            time="2026-09-01T14:00:00Z",
        )
        curl_no_ts = self.event(
            image=r"C:\Windows\System32\curl.exe",
            parent=r"C:\Windows\System32\cmd.exe",
            guid="{no-ts-curl}",
            parent_guid="{cmd-child}",
            cmd="curl.exe https://example.invalid/x",
            time="",
        )
        self.assertEqual(hunt([broker_no_ts, cmd, curl_no_ts]), [])
        gaps = find_telemetry_gaps([broker_no_ts, cmd, curl_no_ts])
        self.assertEqual(len([g for g in gaps if g["gap_type"] == "missing_or_invalid_timestamp"]), 2)

    def test_pid_reuse_isolated_and_process_guid_inconsistency_rejected(self):
        old_chrome = normalize({
            "event_id": "1",
            "timestamp_utc": "2026-09-01T08:00:00Z",
            "image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "process_guid": "{old-chrome}",
            "process_id": "4120",
        })
        reused_pid_svc = normalize({
            "event_id": "1",
            "timestamp_utc": "2026-09-01T12:00:00Z",
            "image": r"C:\Windows\System32\services.exe",
            "process_guid": "{reused-svc}",
            "process_id": "4120",
        })
        benign_svc_child = self.event(
            image=r"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",
            parent=r"C:\Windows\System32\services.exe",
            guid="{svc-ps}",
            parent_guid="{reused-svc}",
            cmd="powershell.exe -Command Get-Service",
            time="2026-09-01T12:00:02Z",
        )
        inconsistent_guid_child = normalize({
            "event_id": "1",
            "timestamp_utc": "2026-09-01T12:00:05Z",
            "image": r"C:\Windows\System32\cmd.exe",
            "parent_image": r"C:\Program Files\Google\Chrome\Application\chrome.exe",
            "command_line": "cmd.exe /c whoami",
            "process_guid": "{spoof-guid}",
            "parent_process_guid": "{reused-svc}",
            "parent_process_id": "9999",
        })
        self.assertEqual(hunt([old_chrome, reused_pid_svc, benign_svc_child, inconsistent_guid_child]), [])

    def test_extended_detection_experiment_metrics(self):
        fixture = Path(__file__).resolve().parent.parent / "fixtures" / "extended-detection-scenarios.ndjson"
        raw_rows = [json.loads(line) for line in fixture.read_text(encoding="utf-8").splitlines() if line.strip()]
        events = load_events(fixture)
        alerts = hunt(events)
        gaps = find_telemetry_gaps(events)
        by_key = {}
        guid_to_scenario = {}
        context_keys = set()
        for r in raw_rows:
            self.assertIn(r.get("ground_truth"), {"positive", "negative", "context"})
            if r.get("event_id") == "8":
                key = ("8", r["source_process_guid"], r["target_process_guid"], r["timestamp_utc"])
                by_key[key] = r["scenario_id"]
            else:
                key = ("1", r["process_guid"], r["timestamp_utc"])
                by_key[key] = r["scenario_id"]
                guid_to_scenario[r["process_guid"].lower()] = r["scenario_id"]
            if r.get("ground_truth") == "context" or r["scenario_id"].startswith("CTX-"):
                context_keys.add(key)

        alerted = set()
        for a in alerts:
            if a["rule"] == "BLUEMOON-LIKE-BROWSER-REMOTE-THREAD":
                key = ("8", a["source_process_guid"], a["target_process_guid"], a["timestamp_utc"])
            else:
                key = ("1", a["process_guid"], a["timestamp_utc"])
            self.assertNotIn(key, context_keys)
            self.assertIn(key, by_key)
            alerted.add(by_key[key])

        unobservable = {
            guid_to_scenario[g["process_guid"].lower()]
            for g in gaps
            if g.get("process_guid")
            and g["gap_type"] in {"missing_parent_process_guid_record", "missing_command_line_for_transfer_tool", "missing_or_invalid_timestamp"}
        }
        self.assertEqual(unobservable, {"P8", "P9"})

        positives = {f"P{i}" for i in range(1, 11)}
        negatives = {f"N{i}" for i in range(1, 11)}
        # Strict end-to-end (N=20 baseline preserved)
        tp_all = len(alerted & positives)
        fp_all = len(alerted & negatives)
        fn_all = len(positives - alerted)
        tn_all = len(negatives - alerted)
        self.assertEqual((tp_all, fp_all, fn_all, tn_all), (7, 2, 3, 8))

        # Audited telemetry-observable evaluation (N_observable=18; unobservable=2 excluded from negative predictions)
        obs_pos = positives - unobservable
        obs_neg = negatives - unobservable
        tp_obs = len(alerted & obs_pos)
        fp_obs = len(alerted & obs_neg)
        fn_obs = len(obs_pos - alerted)
        tn_obs = len(obs_neg - alerted)
        self.assertEqual((tp_obs, fp_obs, fn_obs, tn_obs), (7, 2, 1, 8))

    def test_cli_creates_nested_output_directory(self):
        with TemporaryDirectory() as directory:
            inp = Path(directory) / "events.ndjson"
            out = Path(directory) / "nested" / "dir" / "out.json"
            inp.write_text(json.dumps(self.event()) + "\n", encoding="utf-8")
            with redirect_stdout(io.StringIO()):
                rc = main([str(inp), "--output", str(out)])
            self.assertEqual(rc, 0)
            self.assertTrue(out.is_file())


if __name__ == "__main__":
    unittest.main()
