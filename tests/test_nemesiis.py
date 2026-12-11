"""NemesIIS (CVE-2026-142748) guest inspection tests never execute Azure commands or contact customer VMs."""
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import Mock

from azure_php_scout import guest
from azure_php_scout.advisories import assess_nemesiis, catalog, enrich
from azure_php_scout.jobs import JobManager, summarize
from azure_php_scout.service import ScanRequest
from test_guest import LINUX, SUBSCRIPTION, WINDOWS, azure_reader, encoded, fleet_reader

PATH = "C:\\Windows\\Microsoft.NET\\Framework64\\v4.0.30319\\System.Web.dll"
PATH2 = "C:\\Windows\\Microsoft.NET\\Framework64\\v2.0.50727\\System.Web.dll"


def output(files=(("v4", "4.8.4813.0", PATH), ("v2", "2.0.50727.9192", PATH2)), iis="running", build="10.0.20348", release="528372",
           version="4.8.04084", errors=0, extra=()):
    lines = ["SCOUT_NEMESIIS_BEGIN_V1", "OS|Windows", "OSBUILD|" + build, "IIS|" + iis, "NET4|{}|{}".format(release, version)]
    for track, found, path in files:
        lines.append("SYSWEB|{}|{}|{}".format(track, found, encoded(path)))
    lines.extend(list(extra) + ["BINARY_ERRORS|" + str(errors), "LIMIT|no", "SCOUT_NEMESIIS_END_V1"])
    return dict(value=[dict(code="ProvisioningState/succeeded", level="Info",
                            message="Enable succeeded:\n[stdout]\n" + "\n".join(lines) + "\n[stderr]\n")])


def verdict(v4="", v2="", **extra):
    return assess_nemesiis(dict(nemesiis="yes", systemWebVersion=v4, systemWeb2Version=v2, **extra))


class NemesiisAssessmentTests(unittest.TestCase):
    def test_fixed_build_boundaries_per_framework_branch(self):
        for vulnerable, fixed in [("4.8.4812.0", "4.8.4813.0"), ("4.8.9365.0", "4.8.9366.0"), ("4.7.4151.0", "4.7.4152.0")]:
            with self.subTest(version=vulnerable):
                result = verdict(vulnerable, iisState="running")
                self.assertEqual((result["nemesiisAssessment"], result["nemesiisRiskLevel"], result["nemesiisCves"]),
                                 ("potentially_affected", "critical", "CVE-2026-142748"))
                self.assertEqual(result["matches"][0]["fixedVersion"], fixed)
            with self.subTest(version=fixed):
                self.assertEqual(verdict(fixed)["nemesiisAssessment"], "no_catalog_match")

    def test_framework_48_and_481_use_their_own_builds(self):
        self.assertEqual(verdict("4.8.9300.0")["nemesiisAssessment"], "potentially_affected")
        self.assertEqual(verdict("4.8.9366.0")["nemesiisAssessment"], "no_catalog_match")
        self.assertEqual(verdict("4.8.5000.0")["nemesiisAssessment"], "no_catalog_match")

    def test_framework_35_fixed_build_depends_on_the_4x_release(self):
        for v4, fixed in [("4.8.4813.0", "2.0.50727.9077"), ("4.8.9366.0", "2.0.50727.9192"), ("4.7.4152.0", "2.0.50727.8990"), ("", "2.0.50727.9192")]:
            below = ".".join(map(str, (2, 0, 50727, int(fixed.rsplit(".", 1)[1]) - 1)))
            with self.subTest(v4=v4):
                self.assertEqual(verdict(v4, below)["nemesiisAssessment"], "potentially_affected")
                self.assertEqual(verdict(v4, fixed)["nemesiisAssessment"], "no_catalog_match")

    def test_any_unpatched_track_is_reported_even_if_the_other_is_fixed(self):
        result = verdict("4.8.4813.0", "2.0.50727.9076", iisState="running")
        self.assertEqual(result["nemesiisAssessment"], "potentially_affected")
        self.assertIn(".NET Framework 3.5", result["nemesiisBasis"])
        self.assertNotIn(".NET Framework 4.x", result["nemesiisBasis"])

    def test_iis_state_sets_risk_level(self):
        levels = {state: verdict("4.8.4741.0", iisState=state)["nemesiisRiskLevel"] for state in ("running", "stopped", "unknown", "absent")}
        self.assertEqual(levels, {"running": "critical", "stopped": "high", "unknown": "high", "absent": "medium"})

    def test_server_2012_has_no_listed_fix(self):
        result = verdict("4.7.4000.0", iisState="running", osBuild="6.3.9600")
        self.assertIn("2012", result["nemesiisRemediation"])
        self.assertNotIn("2012", verdict("4.7.4000.0", iisState="running", osBuild="10.0.20348")["nemesiisRemediation"])

    def test_unrecognized_or_missing_versions_need_verification(self):
        self.assertEqual(verdict("4.6.1.0")["nemesiisAssessment"], "verify_version")
        self.assertEqual(verdict("")["nemesiisAssessment"], "verify_version")
        self.assertEqual(assess_nemesiis(dict(nemesiis="unknown", systemWebVersion="4.8.4000.0"))["nemesiisAssessment"], "undetermined")

    def test_catalog_has_the_source_references(self):
        rules = catalog()["nemesiis"]
        self.assertEqual(rules["advisory"]["id"], "CVE-2026-142748")
        self.assertEqual(set(rules["fixed"]), {"v4", "v2", "v2_by_os_build"})

    def test_enrich_keeps_other_assessments_independent(self):
        row = enrich(dict(nemesiis="yes", systemWebVersion="4.8.4000.0", iisState="running"))
        self.assertEqual((row["nemesiisAssessment"], row["teamviewerAssessment"], row["assessment"]), ("potentially_affected", "undetermined", "undetermined"))


class NemesiisGuestTests(unittest.TestCase):
    def test_script_is_packaged_and_read_only(self):
        info = guest.script_info("Windows", "nemesiis")
        self.assertIn("SCOUT_NEMESIIS_BEGIN_V1", info["script"])
        for forbidden in ("Start-Process", "Invoke-Expression", "LoadFrom", "Set-ItemProperty", "Remove-Item"):
            self.assertNotIn(forbidden, info["script"])
        with self.assertRaises(KeyError):
            guest.script_info("Linux", "nemesiis")

    def test_parse_requires_a_complete_valid_frame(self):
        parsed = guest.parse_nemesiis_output(output())
        self.assertEqual((parsed["iis"], parsed["osBuild"], parsed["net4Release"]), ("running", "10.0.20348", "528372"))
        self.assertEqual({item["track"]: item["version"] for item in parsed["files"]}, {"v4": "4.8.4813.0", "v2": "2.0.50727.9192"})
        truncated = output()
        truncated["value"][0]["message"] = truncated["value"][0]["message"].replace("SCOUT_NEMESIIS_END_V1", "")
        for value in (truncated, output(files=(("v4", "4.8", PATH),)), output(files=(("v9", "4.8.1.0", PATH),)), output(iis="starting"),
                      output(build="windows"), output(release="abc"), dict(value=[])):
            with self.subTest(value=str(value)[:60]), self.assertRaises(ValueError):
                guest.parse_nemesiis_output(value)

    def test_row_summarizes_the_lowest_build_per_track(self):
        rows = guest.nemesiis_rows(WINDOWS, {"name": "windows-private"}, guest.parse_nemesiis_output(output(files=(
            ("v4", "4.8.4813.0", PATH), ("v4", "4.8.4741.0", PATH.replace("Framework64", "Framework")), ("v2", "2.0.50727.9077", PATH2)))))
        self.assertEqual(len(rows), 1)
        self.assertEqual((rows[0]["systemWebVersion"], rows[0]["nemesiisAssessment"], rows[0]["stack"], rows[0]["iisState"]),
                         ("4.8.4741.0", "potentially_affected", "nemesiis", "running"))

    def test_patched_host_and_missing_framework(self):
        patched = guest.nemesiis_rows(WINDOWS, {}, guest.parse_nemesiis_output(output()))
        self.assertEqual((patched[0]["nemesiisAssessment"], patched[0]["guestStatus"]), ("no_catalog_match", "checked"))
        absent = guest.nemesiis_rows(WINDOWS, {}, guest.parse_nemesiis_output(output(files=())))
        self.assertEqual((absent[0]["nemesiis"], absent[0]["nemesiisAssessment"]), ("unknown", "undetermined"))
        incomplete = guest.nemesiis_rows(WINDOWS, {}, guest.parse_nemesiis_output(output(errors=1)))
        self.assertEqual(incomplete[0]["guestStatus"], "incomplete")

    def test_linux_vm_is_skipped_without_submitting_a_command(self):
        rows, remote = guest.inspect_vm(LINUX, timeout=60, stop=Mock(is_set=lambda: False), runner=azure_reader,
                                        invoker=Mock(side_effect=AssertionError("guest execution")), inspection="nemesiis")
        self.assertEqual(rows[0]["guestStatus"], "skipped")
        self.assertIn("NemesIIS", rows[0]["note"])
        self.assertIn("Windows VMs only", rows[0]["note"])

    def test_windows_scan_reports_the_cve_and_summary(self):
        calls = []
        def invoke(identifier, os, timeout, stop, inspection="php"):
            calls.append(inspection)
            return output(files=(("v4", "4.8.4741.0", PATH),))
        with tempfile.TemporaryDirectory() as folder:
            destination = Path(folder) / "results.csv"
            self.assertEqual(guest.run_guest([WINDOWS, LINUX], destination, runner=azure_reader, invoker=invoke, inspection="nemesiis"), 0)
            self.assertEqual(calls, ["nemesiis"])
            scope = json.loads(destination.with_suffix(".coverage.json").read_text())
            self.assertEqual((scope["guest"]["inspection"], scope["guest"]["checked"], scope["guest"]["skipped"]), ("nemesiis", 1, 1))
            html = destination.with_suffix(".html").read_text(encoding="utf-8")
            self.assertIn("CVE-2026-142748", html)
            self.assertIn("NemesIIS", html)
            self.assertNotIn("PHP runtime executing HTTP requests", html)
            import csv
            with destination.open(newline="", encoding="utf-8") as source:
                rows = [enrich(row) for row in csv.DictReader(source)]
        summary = summarize(rows)
        self.assertEqual((summary["nemesiis"], summary["nemesiisPotentiallyAffected"]), (1, 1))

    def test_subscription_scan_skips_known_linux_vms_without_errors(self):
        calls = []
        def runner(args):
            calls.append(args)
            return fleet_reader(args)
        with tempfile.TemporaryDirectory() as folder:
            destination = Path(folder) / "results.csv"
            code = guest.run_guest([], destination, subscription=SUBSCRIPTION, runner=runner,
                                   invoker=lambda *args, **kwargs: output(), inspection="nemesiis")
            scope = json.loads(destination.with_suffix(".coverage.json").read_text())
        self.assertEqual((code, scope["errors"]), (0, []))
        self.assertFalse([args for args in calls if args[:2] == ["vm", "show"] and LINUX in args])


class NemesiisServiceTests(unittest.TestCase):
    def test_guest_inspect_accepts_nemesiis_and_forwards_it(self):
        request = ScanRequest(mode="guest", guest_all_subscriptions=True, guest_inspect="nemesiis")
        with tempfile.TemporaryDirectory() as folder:
            manager = JobManager(Path(folder))
            try:
                command = manager.command(request.model_dump(), Path(folder))
                self.assertEqual(command[command.index("--inspect") + 1], "nemesiis")
            finally:
                manager.close()
        with self.assertRaises(ValueError):
            ScanRequest(mode="targets", targets=["192.0.2.1"], guest_inspect="nemesiis")


if __name__ == "__main__":
    unittest.main()


class NemesiisReliabilityTests(unittest.TestCase):
    def test_framework_35_fixed_build_follows_the_windows_version(self):
        for build, fixed in [("10.0.14393", "2.0.50727.8990"), ("10.0.17763", "2.0.50727.9077"), ("10.0.20348", "2.0.50727.9192"), ("10.0.26100", "2.0.50727.9192")]:
            with self.subTest(build=build):
                just_below = "2.0.50727." + str(int(fixed.rsplit(".", 1)[1]) - 1)
                self.assertEqual(verdict("", just_below, osBuild=build)["matches"][0]["fixedVersion"], fixed)
                self.assertEqual(verdict("", fixed, osBuild=build)["nemesiisAssessment"], "no_catalog_match")

    def test_server_2022_with_48_needs_the_9192_35_build(self):
        self.assertEqual(verdict("4.8.4813.0", "2.0.50727.9077", osBuild="10.0.20348")["nemesiisAssessment"], "potentially_affected")

    def test_aspnet_not_registered_lowers_risk_but_keeps_the_finding(self):
        result = verdict("4.8.4741.0", iisState="running", aspnetEnabled="no")
        self.assertEqual((result["nemesiisAssessment"], result["nemesiisRiskLevel"]), ("potentially_affected", "medium"))
        self.assertIn("no ASP.NET module", result["nemesiisBasis"])
        self.assertEqual(verdict("4.8.4741.0", iisState="running", aspnetEnabled="yes")["nemesiisRiskLevel"], "critical")

    def test_internet_exposure_and_pending_reboot_are_reported(self):
        result = verdict("4.8.4741.0", iisState="running", aspnetEnabled="yes", exposure="internet_exposed", exposureBasis="Public IP 203.0.113.9 with inbound TCP 80, 443 allowed from any source.",
                         pendingReboot="yes", fixKbsInstalled="KB5137287", iisBindings="http:80:all")
        self.assertIn("INTERNET-EXPOSED", result["nemesiisBasis"])
        self.assertIn("KB5137287", result["nemesiisBasis"])
        self.assertIn("restart is pending", result["nemesiisRemediation"])
        self.assertEqual(result["nemesiisRiskLevel"], "critical")

    def test_new_guest_lines_are_parsed_and_old_frames_still_work(self):
        parsed = guest.parse_nemesiis_output(output(extra=("ASPNET|yes", "POOLS|2|3", "BIND|http|80|all", "BIND|https|443|local", "PENDING_REBOOT|yes", "HOTFIX|KB5137287,KB5137282")))
        self.assertEqual((parsed["aspnet"], parsed["managedPools"], parsed["totalPools"], parsed["pendingReboot"], parsed["hotfixes"]), ("yes", 2, 3, "yes", "KB5137287,KB5137282"))
        self.assertEqual(parsed["bindings"], [dict(protocol="http", port=80, listening="all"), dict(protocol="https", port=443, listening="local")])
        row = guest.nemesiis_rows(WINDOWS, {}, parsed)[0]
        self.assertEqual((row["aspnetEnabled"], row["iisBindings"], row["appPools"]), ("yes", "http:80:all,https:443:local", "2/3"))
        self.assertEqual(guest.parse_nemesiis_output(output())["aspnet"], "unknown")
        for bad in ("BIND|ftp|80|all", "BIND|http|99999|all", "ASPNET|maybe", "HOTFIX|rm -rf", "POOLS|a|b"):
            with self.subTest(line=bad), self.assertRaises(ValueError):
                guest.parse_nemesiis_output(output(extra=(bad,)))


class NemesiisExposureRunTests(unittest.TestCase):
    def test_run_adds_internet_exposure_to_the_row(self):
        from test_exposure import NIC, NSG, PIP, DEFAULTS, rule
        nic = dict(id=NIC.replace("web1", "win"), vm=WINDOWS, nsg=NSG, configs=[dict(properties=dict(publicIPAddress=dict(id=PIP), subnet=dict(id="/s")))])
        graph = {"networkinterfaces": [nic], "publicipaddresses": [dict(id=PIP, address="203.0.113.9")],
                 "networksecuritygroups": [dict(id=NSG, rules=[rule(100, port="80")], defaults=DEFAULTS, subnets=[], nics=[])]}
        def reader(args):
            if args[0] == "account":
                return [dict(id=SUBSCRIPTION, name="Synthetic", tenantId="t", state="Enabled")]
            if args[0] == "graph":
                query = args[args.index("-q") + 1].casefold()
                return dict(data=next(value for key, value in graph.items() if "microsoft.network/" + key in query), total_records=1)
            return azure_reader(args)
        def invoke(identifier, os, timeout, stop, inspection="php"):
            return output(extra=("ASPNET|yes", "BIND|http|80|all"), files=(("v4", "4.8.4741.0", PATH), ("v2", "2.0.50727.9192", PATH2)))
        with tempfile.TemporaryDirectory() as folder:
            destination = Path(folder) / "results.csv"
            guest.run_guest([WINDOWS], destination, runner=reader, invoker=invoke, inspection="nemesiis", exposure=True)
            scope = json.loads(destination.with_suffix(".coverage.json").read_text())
            row = next(item for item in csv_rows(destination))
        self.assertEqual(scope["exposure"]["status"], "complete")
        self.assertEqual((row["exposure"], row["exposedPorts"], row["publicIps"]), ("internet_exposed", "80", "203.0.113.9"))
        self.assertIn("INTERNET-EXPOSED", row["nemesiisBasis"])


def csv_rows(path):
    import csv
    with Path(path).open(newline="", encoding="utf-8-sig") as stream:
        return list(csv.DictReader(stream))
