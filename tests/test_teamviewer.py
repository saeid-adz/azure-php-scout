"""TeamViewer guest inspection tests never execute Azure commands or contact customer VMs."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from azure_php_scout import guest
from azure_php_scout.advisories import assess_teamviewer, catalog, enrich, parse_teamviewer_version
from azure_php_scout.jobs import JobManager, summarize
from azure_php_scout.service import ScanRequest
from test_guest import LINUX, SUBSCRIPTION, WINDOWS, azure_reader, encoded, fleet_reader


def output(installs=(("15.84.7", "TeamViewer", "C:\\Program Files\\TeamViewer", "registry"),), service="running", process="yes",
           limited="no", errors=0):
    lines = ["SCOUT_TEAMVIEWER_BEGIN_V1", "OS|Windows"]
    for version, name, path, source in installs:
        lines.append("INSTALL|{}|{}|{}|{}".format(version, encoded(name), encoded(path), source))
    lines.extend(["SERVICE|" + service, "PROCESS|" + process, "BINARY_ERRORS|" + str(errors), "LIMIT|" + limited,
                  "SCOUT_TEAMVIEWER_END_V1"])
    return dict(value=[dict(code="ProvisioningState/succeeded", level="Info",
                            message="Enable succeeded:\n[stdout]\n" + "\n".join(lines) + "\n[stderr]\n")])


def verdict(version):
    return assess_teamviewer(dict(teamviewer="yes", teamviewerVersion=version))


class TeamViewerAdvisoryTests(unittest.TestCase):
    def test_fixed_release_boundaries_per_branch(self):
        for vulnerable, fixed in [("15.84.6", "15.84.7"), ("15.83.1", "15.84.7"), ("15.64.11", "15.64.12"),
                                  ("14.7.48882", "14.7.48883"), ("13.2.36232", "13.2.36233")]:
            with self.subTest(version=vulnerable):
                result = verdict(vulnerable)
                self.assertEqual((result["teamviewerAssessment"], result["teamviewerRiskLevel"]), ("potentially_affected", "critical"))
                self.assertIn("CVE-2026-125690", result["teamviewerCves"])
                self.assertIn(fixed, result["teamviewerRemediation"])
            with self.subTest(version=fixed):
                self.assertEqual(verdict(fixed)["teamviewerAssessment"], "no_catalog_match")

    def test_newer_than_fixed_and_build_counter(self):
        self.assertEqual(verdict("15.85.1")["teamviewerAssessment"], "no_catalog_match")
        self.assertEqual(verdict("15.84.7.0")["teamviewerAssessment"], "no_catalog_match")
        self.assertEqual(parse_teamviewer_version("15.84.7.0"), (15, 84, 7))
        self.assertIsNone(parse_teamviewer_version("15.84"))

    def test_numeric_comparison_not_lexical(self):
        self.assertEqual(verdict("15.9.1")["teamviewerAssessment"], "potentially_affected")
        self.assertEqual(verdict("14.7.9999")["teamviewerAssessment"], "potentially_affected")

    def test_per_cve_introduction_version(self):
        self.assertNotIn("CVE-2026-125686", verdict("15.79.4")["teamviewerCves"])
        self.assertIn("CVE-2026-125686", verdict("15.80.1")["teamviewerCves"])
        self.assertIn("CVE-2026-125686", verdict("15.83.1")["teamviewerCves"])

    def test_older_bulletins_are_listed_for_older_versions(self):
        old = {item["id"] for item in verdict("15.70.1")["matches"]}
        self.assertTrue({"TV-2026-1017", "TV-2026-1015", "TV-2026-1012", "TV-2026-1008"} <= old)
        only_latest = {item["id"] for item in verdict("15.83.9")["matches"]}
        self.assertEqual(only_latest, {"TV-2026-1017", "TV-2026-1015"})

    def test_unsupported_unknown_and_missing_versions(self):
        self.assertEqual(verdict("12.0.1")["teamviewerAssessment"], "end_of_life")
        self.assertEqual(verdict("16.1.1")["teamviewerAssessment"], "verify_version")
        self.assertEqual(assess_teamviewer(dict(teamviewer="yes", teamviewerVersion=""))["teamviewerAssessment"], "verify_version")
        self.assertEqual(assess_teamviewer(dict(teamviewer="probable"))["teamviewerAssessment"], "verify_version")
        self.assertEqual(assess_teamviewer(dict(teamviewer="unknown", teamviewerVersion="15.1.1"))["teamviewerAssessment"], "undetermined")

    def test_enrich_keeps_other_assessments_independent(self):
        row = enrich(dict(teamviewer="yes", teamviewerVersion="15.84.6"))
        self.assertEqual(row["teamviewerAssessment"], "potentially_affected")
        self.assertEqual((row["assessment"], row["nginxAssessment"]), ("undetermined", "undetermined"))

    def test_catalog_is_consistent(self):
        rules = catalog()["teamviewer"]
        for advisory in rules["advisories"]:
            self.assertEqual(set(advisory["fixed"]), set(rules["branches"]))
            self.assertTrue(advisory["cves"] and advisory["url"].startswith("https://www.teamviewer.com/"))


class TeamViewerGuestTests(unittest.TestCase):
    def test_script_is_packaged_and_matches_the_parser_frame(self):
        info = guest.script_info("Windows", "teamviewer")
        self.assertEqual(info["commandId"], "RunPowerShellScript")
        self.assertIn("SCOUT_TEAMVIEWER_BEGIN_V1", info["script"])
        self.assertNotIn("Start-Process", info["script"])
        self.assertNotIn("Invoke-Expression", info["script"])
        with self.assertRaises(KeyError):
            guest.script_info("Linux", "teamviewer")
        with self.assertRaises(ValueError):
            guest.commands_for("outlook")

    def test_parse_requires_a_complete_valid_frame(self):
        parsed = guest.parse_teamviewer_output(output())
        self.assertEqual(parsed["installs"][0]["version"], "15.84.7")
        self.assertEqual(parsed["installs"][0]["path"], "C:\\Program Files\\TeamViewer")
        truncated = output()
        truncated["value"][0]["message"] = truncated["value"][0]["message"].replace("SCOUT_TEAMVIEWER_END_V1", "")
        bad_source = output(installs=(("15.84.7", "TeamViewer", "C:\\TV", "shell"),))
        bad_version = output(installs=(("not-a-version", "TeamViewer", "C:\\TV", "registry"),))
        wrong_service = output(service="starting")
        for value in (truncated, bad_source, bad_version, wrong_service, dict(value=[])):
            with self.subTest(value=str(value)[:60]), self.assertRaises(ValueError):
                guest.parse_teamviewer_output(value)

    def test_rows_report_each_version_once_and_merge_sources(self):
        rows = guest.teamviewer_rows(WINDOWS, {"name": "windows-private"}, guest.parse_teamviewer_output(output(installs=(
            ("15.83.1", "TeamViewer", "C:\\Program Files\\TeamViewer", "registry"),
            ("15.83.1", "TeamViewer.exe", "C:\\Program Files\\TeamViewer\\TeamViewer.exe", "file_metadata")))))
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["teamviewer"], rows[0]["teamviewerVersion"], rows[0]["guestSource"]), ("yes", "15.83.1", "registry+file_metadata"))
        self.assertEqual((rows[0]["teamviewerAssessment"], rows[0]["stack"], rows[0]["guestStatus"]), ("potentially_affected", "teamviewer", "checked"))

    def test_not_installed_is_not_reported_as_absent_proof(self):
        rows = guest.teamviewer_rows(WINDOWS, {}, guest.parse_teamviewer_output(output(installs=(), service="absent", process="no")))
        self.assertEqual((rows[0]["teamviewer"], rows[0]["teamviewerAssessment"]), ("unknown", "undetermined"))
        self.assertIn("not proof", rows[0]["evidence"])
        running = guest.teamviewer_rows(WINDOWS, {}, guest.parse_teamviewer_output(output(installs=(), service="running")))
        self.assertEqual(running[0]["teamviewer"], "probable")

    def test_partial_inventory_is_marked_incomplete(self):
        rows = guest.teamviewer_rows(WINDOWS, {}, guest.parse_teamviewer_output(output(errors=2)))
        self.assertEqual(rows[0]["guestStatus"], "incomplete")

    def test_linux_vm_is_skipped_without_submitting_a_command(self):
        rows, remote = guest.inspect_vm(LINUX, timeout=60, stop=Mock(is_set=lambda: False), runner=azure_reader,
                                        invoker=Mock(side_effect=AssertionError("guest execution")), inspection="teamviewer")
        self.assertEqual(rows[0]["guestStatus"], "skipped")
        self.assertIn("Windows VMs only", rows[0]["note"])
        self.assertFalse(remote)

    def test_windows_vm_runs_the_teamviewer_script(self):
        calls = []
        def invoke(identifier, os, timeout, stop, inspection="php"):
            calls.append(inspection)
            return output(installs=(("15.84.7", "TeamViewer", "C:\\Program Files\\TeamViewer", "registry"),))
        with tempfile.TemporaryDirectory() as folder:
            destination = Path(folder) / "results.csv"
            self.assertEqual(guest.run_guest([WINDOWS, LINUX], destination, runner=azure_reader, invoker=invoke, inspection="teamviewer"), 0)
            self.assertEqual(calls, ["teamviewer"])
            scope = json.loads(destination.with_suffix(".coverage.json").read_text())
            self.assertEqual((scope["guest"]["inspection"], scope["guest"]["checked"], scope["guest"]["skipped"]), ("teamviewer", 1, 1))
            html = destination.with_suffix(".html").read_text(encoding="utf-8")
            self.assertIn("TeamViewer", html)
            self.assertIn("no catalog match", html)

    def test_vulnerable_version_appears_in_report_and_summary(self):
        invoke = lambda identifier, os, timeout, stop, inspection="php": output(installs=(("15.80.2", "TeamViewer", "C:\\TV", "registry"),))
        with tempfile.TemporaryDirectory() as folder:
            destination = Path(folder) / "results.csv"
            guest.run_guest([WINDOWS], destination, runner=azure_reader, invoker=invoke, inspection="teamviewer")
            html = destination.with_suffix(".html").read_text(encoding="utf-8")
            self.assertIn("CVE-2026-125690", html)
            self.assertIn("TV-2026-1017", html)
            manager = JobManager(Path(folder) / "manager")
            try:
                import csv
                with destination.open(newline="", encoding="utf-8") as source:
                    rows = [enrich(row) for row in csv.DictReader(source)]
                summary = summarize(rows)
                self.assertEqual((summary["teamviewer"], summary["teamviewerPotentiallyAffected"]), (1, 1))
            finally:
                manager.close()

    def test_subscription_scan_skips_known_linux_vms_without_errors_or_azure_calls(self):
        calls = []
        def runner(args):
            calls.append(args)
            return fleet_reader(args)
        def invoke(identifier, os, timeout, stop, inspection="php"):
            return output(installs=())
        with tempfile.TemporaryDirectory() as folder:
            destination = Path(folder) / "results.csv"
            code = guest.run_guest([], destination, subscription=SUBSCRIPTION, runner=runner, invoker=invoke, inspection="teamviewer")
            scope = json.loads(destination.with_suffix(".coverage.json").read_text())
        self.assertEqual(code, 0)
        self.assertEqual(scope["errors"], [])
        self.assertEqual((scope["guest"]["checked"], scope["guest"]["skipped"]), (1, 2))
        self.assertFalse([args for args in calls if args[:2] == ["vm", "show"] and LINUX in args])

    def test_default_php_inspection_is_unchanged(self):
        calls = []
        def invoke(identifier, os, timeout, stop):
            calls.append(os)
            raise guest.GuestCommandError("php path")
        with tempfile.TemporaryDirectory() as folder:
            guest.run_guest([LINUX], Path(folder) / "results.csv", runner=azure_reader, invoker=invoke)
        self.assertEqual(calls, ["Linux"])


class TeamViewerServiceTests(unittest.TestCase):
    def test_guest_inspect_is_validated_and_forwarded(self):
        self.assertEqual(ScanRequest(mode="guest", guest_all_subscriptions=True).guest_inspect, "php")
        request = ScanRequest(mode="guest", guest_all_subscriptions=True, guest_inspect="teamviewer")
        self.assertEqual(request.stack, "php")
        with self.assertRaises(ValueError):
            ScanRequest(mode="guest", guest_all_subscriptions=True, guest_inspect="outlook")
        with self.assertRaises(ValueError):
            ScanRequest(mode="targets", targets=["192.0.2.1"], guest_inspect="teamviewer")
        with tempfile.TemporaryDirectory() as folder:
            manager = JobManager(Path(folder))
            try:
                command = manager.command(request.model_dump(), Path(folder))
                self.assertEqual(command[command.index("--inspect") + 1], "teamviewer")
                default = manager.command(ScanRequest(mode="guest", guest_all_subscriptions=True).model_dump(), Path(folder))
                self.assertEqual(default[default.index("--inspect") + 1], "php")
            finally:
                manager.close()


if __name__ == "__main__":
    unittest.main()
