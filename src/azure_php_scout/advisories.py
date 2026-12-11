"""Conservative upstream version assessment; no exploitation or remediation execution."""
from datetime import date
from functools import lru_cache
from importlib.resources import files
import json
import re

ASSESSMENT_FIELDS = ["assessment", "riskLevel", "cves", "assessmentBasis", "remediation", "phpSupport", "advisoryReviewedAt"]
TEAMVIEWER_FIELDS = ["teamviewerAssessment", "teamviewerRiskLevel", "teamviewerCves", "teamviewerBasis", "teamviewerRemediation"]
NEMESIIS_FIELDS = ["nemesiisAssessment", "nemesiisRiskLevel", "nemesiisCves", "nemesiisBasis", "nemesiisRemediation"]
NGINX_FIELDS = ["nginxAssessment", "nginxRiskLevel", "nginxCves", "nginxBasis", "nginxRemediation"]


@lru_cache(maxsize=1)
def catalog():
    return json.loads(files("azure_php_scout").joinpath("data/advisories.json").read_text(encoding="utf-8"))


def parse_version(value):
    """Require a patch number; retain prerelease and vendor-build uncertainty."""
    match = re.fullmatch(r"(?:PHP[/ ]+)?(\d+)\.(\d+)\.(\d+)(.*)", str(value or "").strip(), re.I)
    if not match:
        return None
    suffix = match.group(4)
    prerelease = bool(re.fullmatch(r"[-_.]?(?:alpha|beta|rc|dev)\d*(?:[-+][a-zA-Z0-9.+:~_-]+)?", suffix, re.I))
    if suffix and re.match(r"[-_.]?(?:alpha|beta|rc|dev)", suffix, re.I) and not prerelease:
        return None
    if suffix and not prerelease and not re.fullmatch(r"[-+][a-zA-Z0-9.+:~_-]+", suffix):
        return None
    return tuple(map(int, match.group(1, 2, 3))), prerelease, bool(suffix and not prerelease)


def _assess(row, *, as_of=None, rules=None):
    rules = rules or catalog()
    as_of = as_of or date.today()
    result = dict(assessment="undetermined", riskLevel="info", cves="", phpSupport="unknown",
                  advisoryReviewedAt=rules["reviewed_at"],
                  assessmentBasis="No observed PHP runtime version is available.",
                  remediation="Confirm the executing runtime and its package security status with the service owner.",
                  matches=[], catalogScope=rules["scope"])
    if as_of < date.fromisoformat(rules["reviewed_at"]):
        result.update(assessment="verify_version", riskLevel="medium",
                      assessmentBasis="The requested assessment date precedes this catalog's review date. Historical advisory and lifecycle coverage is unavailable.")
        return result
    raw = str(row.get("phpVersion") or "").strip()
    variants = {part.strip() for part in str(row.get("phpVersions") or raw).split(",") if part.strip()}
    php_signal = row.get("php") in ("yes", "probable") or row.get("wordpress") in ("yes", "probable")
    if not raw:
        if row.get("configuredPhpVersion"):
            result.update(assessment="configuration_only", riskLevel="medium",
                          assessmentBasis="Azure reports a PHP configuration value; the executing web runtime was not identified.")
        elif php_signal:
            result.update(assessment="verify_version", riskLevel="medium",
                          assessmentBasis="PHP or WordPress signatures were observed without a complete PHP version.")
        return result
    parsed = parse_version(raw)
    if len(variants) > 1 or (variants and raw not in variants) or parsed is None:
        result.update(assessment="verify_version", riskLevel="medium",
                      assessmentBasis="The reported PHP version is incomplete, ambiguous, or conflicting.")
        return result
    version, prerelease, vendor = parsed
    branch = "{}.{}".format(*version[:2])
    lifecycle = rules["lifecycle"].get(branch)
    if lifecycle:
        result["phpSupport"] = ("end_of_life" if as_of > date.fromisoformat(lifecycle["security_until"]) else
                                "security_fixes" if as_of > date.fromisoformat(lifecycle["active_until"]) else "active")
    elif version < tuple(map(int, rules["legacy_eol_before"].split("."))):
        result["phpSupport"] = "end_of_life"
    for advisory in rules["advisories"]:
        fixed = advisory["fixed"].get(branch)
        if fixed:
            fixed_tuple = tuple(map(int, fixed.split(".")))
            if version < fixed_tuple or (version == fixed_tuple and prerelease):
                result["matches"].append(dict(id=advisory["id"], title=advisory["title"], severity=advisory["severity"],
                                              fixedVersion=fixed, url=advisory["url"]))
    if result["matches"]:
        result.update(assessment="potentially_affected", riskLevel="critical",
                      cves=", ".join(match["id"] for match in result["matches"]),
                      assessmentBasis="The reported upstream version falls within tracked advisory ranges. Exploitability and vendor backports require verification.",
                      remediation="Update the executing PHP runtime to {} or a later supported release, or apply a vendor-confirmed security backport. Restart/redeploy workers and verify the runtime serving traffic.".format(result["matches"][0]["fixedVersion"]))
    elif result["phpSupport"] == "end_of_life":
        result.update(assessment="end_of_life", riskLevel="high",
                      assessmentBasis="This PHP branch is outside upstream security support. CVE fixes on older branches require vendor/build verification.",
                      remediation="Plan an upgrade to a supported PHP branch. Ask your vendor to confirm fixes for the tracked CVEs, including any backports, and verify the deployed runtime.")
    elif lifecycle and not prerelease:
        result.update(assessment="no_catalog_match", riskLevel="info",
                      assessmentBasis="The reported version is outside the ranges in this catalog. This does not establish that the service is free of vulnerabilities.",
                      remediation="Verify the serving package/build and continue checking current vendor security advisories.")
    else:
        result.update(assessment="verify_version", riskLevel="medium",
                      assessmentBasis="This branch or prerelease is outside the reviewed advisory coverage.")
    if vendor:
        result["assessmentBasis"] += " A vendor build suffix was reported; upstream numbers cannot establish backport status."
    if result["matches"] and result["phpSupport"] == "end_of_life":
        result["assessmentBasis"] += " This branch is also outside upstream security support."
        result["remediation"] = "Upgrade to a supported PHP branch with current security fixes, or obtain a supported vendor-confirmed security backport. Restart/redeploy workers and verify the serving runtime and package build."
    return result


def assess(row, *, as_of=None, rules=None):
    result = _assess(row, as_of=as_of, rules=rules)
    if row.get("evidenceSource") == "guest":
        result["assessmentBasis"] = "Guest package/disk inventory; this does not confirm the PHP runtime executing HTTP requests. " + result["assessmentBasis"]
        if row.get("guestSource") == "package":
            result["remediation"] += " Verify the distribution/vendor security status of the complete package version."
    return result


def parse_nginx_version(value):
    """NGINX versions are MAJOR.MINOR.PATCH; vendor suffixes such as '(Ubuntu)' are handled by the caller."""
    match = re.fullmatch(r"(?:nginx/)?(\d+)\.(\d+)\.(\d+)", str(value or "").strip(), re.I)
    return tuple(map(int, match.groups())) if match else None


def assess_nginx(row, *, rules=None):
    """Conservative NGINX HTTP/2 assessment from the observed Server version and negotiated protocol."""
    rules = rules or catalog()["nginx"]
    result = dict(nginxAssessment="undetermined", nginxRiskLevel="info", nginxCves="", matches=[],
                  nginxBasis="No NGINX signal was observed.", nginxRemediation="")
    state = row.get("nginx")
    if state not in ("yes", "probable"):
        return result
    result.update(nginxAssessment="verify_version", nginxRiskLevel="medium",
                  nginxBasis="NGINX was detected without a version. Version hiding (server_tokens off) is common.",
                  nginxRemediation="Confirm the running NGINX binary version on the host and that it includes the HTTP/2 fixes. Restart the service after upgrading; a reload does not replace the binary.")
    version = parse_nginx_version(row.get("nginxVersion"))
    if row.get("nginxVersion") and version is None:
        result["nginxBasis"] = "The reported NGINX version is incomplete or not a plain MAJOR.MINOR.PATCH value."
        return result
    if version is None:
        return result
    for advisory in rules["advisories"]:
        if any(tuple(map(int, low.split("."))) <= version <= tuple(map(int, high.split(".")))
               for low, high in advisory["ranges"]):
            result["matches"].append(dict(id=advisory["id"], title=advisory["title"], severity=advisory["severity"],
                                          fixedVersion=advisory["fixed"].get("{}.{}".format(*version[:2])) or min(advisory["fixed"].values()),
                                          url=advisory["url"]))
    http2 = row.get("http2")
    if not result["matches"]:
        result.update(nginxAssessment="no_catalog_match", nginxRiskLevel="info",
                      nginxBasis="The reported NGINX version is outside the ranges in this catalog. This does not establish that the service is free of vulnerabilities.",
                      nginxRemediation="Continue checking current F5/NGINX security advisories.")
        return result
    fixed = result["matches"][0]["fixedVersion"]
    result["nginxCves"] = ", ".join(match["id"] for match in result["matches"])
    if http2 == "yes":
        result.update(nginxAssessment="potentially_affected", nginxRiskLevel="critical",
                      nginxBasis="The reported NGINX version is within tracked advisory ranges and the endpoint negotiated HTTP/2. Exploitability and vendor backports require verification.")
    else:
        result.update(nginxAssessment="verify_http2", nginxRiskLevel="high",
                      nginxBasis="The reported NGINX version is within tracked advisory ranges. HTTP/2 was {} on this endpoint; other listeners or ports on the same server may accept HTTP/2.".format(
                          "not negotiated" if http2 == "no" else "not confirmed"))
    if "(" in str(row.get("server", "")) or re.search(r"[-+~]", str(row.get("nginxVersion", ""))):
        result["nginxBasis"] += " A distribution build was reported; upstream numbers cannot establish backport status."
    result["nginxRemediation"] = ("Upgrade NGINX to {} or later (or a vendor-confirmed backport), then restart the service or redeploy containers; a reload does not replace the running binary. "
                                  "Until patched, disabling client-facing HTTP/2 on affected listeners reduces exposure.").format(fixed)
    return result


def parse_teamviewer_version(value):
    """TeamViewer versions are MAJOR.MINOR.PATCH (15.84.7, 14.7.48883); a fourth build counter is ignored."""
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)(?:\.\d+)?", str(value or "").strip())
    return tuple(map(int, match.groups())) if match else None


def teamviewer_branch(version):
    """Map a version to the branch whose fixed releases apply; None when there is no reviewed branch."""
    major, minor = version[:2]
    if major == 15:
        return "15.64" if minor == 64 else "15"
    return {14: "14.7", 13: "13.2"}.get(major)


def _tuple(value):
    return tuple(map(int, value.split(".")))


def assess_teamviewer(row, *, rules=None):
    """Compare an observed Windows TeamViewer version with the fixed release of each tracked bulletin."""
    rules = rules or catalog()["teamviewer"]
    result = dict(teamviewerAssessment="undetermined", teamviewerRiskLevel="info", teamviewerCves="", matches=[],
                  teamviewerBasis="No TeamViewer installation was observed.", teamviewerRemediation="")
    if row.get("teamviewer") not in ("yes", "probable"):
        return result
    result.update(teamviewerAssessment="verify_version", teamviewerRiskLevel="medium",
                  teamviewerBasis="TeamViewer was detected without a usable version.",
                  teamviewerRemediation="Open TeamViewer on the VM (Help > About) or read the installed file version, then update to the latest release.")
    version = parse_teamviewer_version(row.get("teamviewerVersion"))
    if version is None:
        return result
    if version[0] < rules["minimum_supported_major"]:
        result.update(teamviewerAssessment="end_of_life", teamviewerRiskLevel="high",
                      teamviewerBasis="TeamViewer {} is older than the oldest branch covered by the tracked bulletins (TeamViewer {}); fixes for it are not published here.".format(
                          row["teamviewerVersion"], rules["minimum_supported_major"]),
                      teamviewerRemediation="Uninstall it if unused, or upgrade to the current TeamViewer release immediately.")
        return result
    branch = teamviewer_branch(version)
    if branch is None:
        result.update(teamviewerBasis="TeamViewer {} is outside the branches covered by the tracked bulletins.".format(row["teamviewerVersion"]),
                      teamviewerRemediation="Confirm the installed release against the TeamViewer security bulletins.")
        return result
    cves = []
    for advisory in rules["advisories"]:
        fixed = advisory["fixed"].get(branch)
        if not fixed or version >= _tuple(fixed):
            continue
        for cve in advisory["cves"]:
            introduced = cve.get("introduced")
            if branch == "15" and introduced and version < _tuple(introduced):
                continue
            if cve["id"] not in cves:
                cves.append(cve["id"])
        result["matches"].append(dict(id=advisory["id"], title=advisory["title"], severity=advisory["severity"],
                                      fixedVersion=fixed, url=advisory["url"]))
    latest = max((_tuple(item["fixed"][branch]) for item in rules["advisories"] if branch in item["fixed"]))
    latest_text = ".".join(map(str, latest))
    if result["matches"]:
        critical = any(match["severity"] == "critical" for match in result["matches"])
        result.update(teamviewerAssessment="potentially_affected", teamviewerRiskLevel="critical" if critical else "high",
                      teamviewerCves=", ".join(cves),
                      teamviewerBasis=("TeamViewer {} is older than the fixed release for {} tracked bulletin{} on this branch. {}".format(
                          row["teamviewerVersion"], len(result["matches"]), "" if len(result["matches"]) == 1 else "s",
                          "The newest bulletin (TV-2026-1017, CVSS 10.0, remote code execution) publishes no affected range, so the whole branch below the fix is treated as affected."
                          if critical else "Verify exploitability and whether the vendor has issued a newer fixed build.")),
                      teamviewerRemediation=("Update TeamViewer to {} or later (in-product update or download from TeamViewer), then confirm the TeamViewer service restarted on the new version. "
                                             "Remove TeamViewer from VMs that do not need remote support.").format(latest_text))
        if branch == "15.64":
            result["teamviewerRemediation"] += " The 15.64 line is for Windows 7/8; supported Windows releases should run 15.84.7 or later."
    else:
        result.update(teamviewerAssessment="no_catalog_match", teamviewerRiskLevel="info",
                      teamviewerBasis="TeamViewer {} is at or above the fixed release of every tracked bulletin for its branch ({}). This does not establish that the installation is free of vulnerabilities.".format(
                          row["teamviewerVersion"], latest_text),
                      teamviewerRemediation="Keep automatic updates enabled and monitor the TeamViewer security bulletins.")
    return result


def parse_file_version(value):
    match = re.fullmatch(r"(\d+)\.(\d+)\.(\d+)\.(\d+)", str(value or "").strip())
    return tuple(map(int, match.groups())) if match else None


def _dotnet4_branch(version):
    """Map a .NET Framework 4.x System.Web.dll file version to a fixed-build branch (4.8.1 builds are 4.8.9xxx)."""
    major, minor, build = version[:3]
    if major != 4:
        return None
    if minor == 8:
        return "4.8.1" if build >= 9000 else "4.8"
    return "4.7" if minor == 7 else None


def _os_build_number(value):
    match = re.fullmatch(r"\d+\.\d+\.(\d+)", str(value or ""))
    return match.group(1) if match else ""


EXPOSURE_TEXT = {"internet_exposed": "INTERNET-EXPOSED: {}", "public_restricted": "Public IP with restricted sources: {}",
                 "behind_load_balancer": "Possibly exposed through a load balancer: {}", "public_no_inbound": "{}", "private": "{}"}


def assess_nemesiis(row, *, rules=None):
    """Compare System.Web.dll builds with the fixed builds for CVE-2026-142748 and weigh IIS exposure."""
    rules = rules or catalog()["nemesiis"]
    result = dict(nemesiisAssessment="undetermined", nemesiisRiskLevel="info", nemesiisCves="", matches=[],
                  nemesiisBasis="No .NET Framework inspection result is available.", nemesiisRemediation="")
    if row.get("nemesiis") not in ("yes", "probable"):
        return result
    v4 = parse_file_version(row.get("systemWebVersion"))
    v2 = parse_file_version(row.get("systemWeb2Version"))
    result.update(nemesiisAssessment="verify_version", nemesiisRiskLevel="medium",
                  nemesiisBasis="No usable System.Web.dll version was observed.",
                  nemesiisRemediation="Confirm the installed .NET Framework servicing level and that the December 2026 .NET Framework update is installed.")
    if v4 is None and v2 is None:
        return result
    branch = _dotnet4_branch(v4) if v4 else None
    if v4 is not None and branch is None:
        result["nemesiisBasis"] = "System.Web.dll {} is outside the .NET Framework branches (4.7, 4.8, 4.8.1) covered by the tracked fixed builds.".format(row["systemWebVersion"])
        return result
    below = []
    if v4 is not None:
        fixed = rules["fixed"]["v4"][branch]
        if v4 < parse_file_version(fixed):
            below.append(("System.Web.dll {} (.NET Framework 4.x)".format(row["systemWebVersion"]), fixed))
    if v2 is not None:
        fixed = rules["fixed"].get("v2_by_os_build", {}).get(_os_build_number(row.get("osBuild"))) or rules["fixed"]["v2"][branch or "none"]
        if v2 < parse_file_version(fixed):
            below.append(("System.Web.dll {} (.NET Framework 3.5)".format(row["systemWeb2Version"]), fixed))
    advisory = rules["advisory"]
    if not below:
        result.update(nemesiisAssessment="no_catalog_match", nemesiisRiskLevel="info",
                      nemesiisBasis="System.Web.dll is at or above the fixed build for its .NET Framework branch. This does not establish that the server is free of vulnerabilities.",
                      nemesiisRemediation="Keep Windows and .NET Framework updates current.")
        return result
    state = row.get("iisState") or "unknown"
    level = {"running": "critical", "stopped": "high", "unknown": "high"}.get(state, "medium")
    notes = []
    if state == "running" and row.get("aspnetEnabled") == "no":
        level = "medium"
        notes.append("IIS is running but no ASP.NET module is registered in its configuration, so the vulnerable handler is probably not reachable over HTTP; confirm before dismissing.")
    elif state == "running" and row.get("aspnetEnabled") == "yes":
        notes.append("ASP.NET is registered in IIS{}.".format(" ({} of {} application pools run managed code)".format(*row["appPools"].split("/")) if re.fullmatch(r"\d+/\d+", row.get("appPools") or "") else ""))
    if row.get("iisBindings"):
        notes.append("IIS bindings: {}.".format(", ".join(item.replace(":", " port ", 1).replace(":", " / listening ", 1) for item in row["iisBindings"].split(","))))
    exposure = row.get("exposure")
    if exposure == "internet_exposed":
        notes.append(EXPOSURE_TEXT[exposure].format(row.get("exposureBasis", "")))
        if level in ("medium", "high"):
            level = "high" if level == "medium" else level
    elif exposure in ("public_restricted", "behind_load_balancer"):
        notes.append(EXPOSURE_TEXT[exposure].format(row.get("exposureBasis", "")))
    elif exposure in ("private", "public_no_inbound"):
        notes.append("No inbound Internet path was found in Azure network configuration; the server is still reachable from inside the network.")
    exposure = {"running": "IIS is running, so ASP.NET applications may be reachable without authentication.",
                "stopped": "IIS is installed but stopped.",
                "absent": "IIS (W3SVC) was not observed; the vulnerable framework is present but no IIS-hosted ASP.NET application was seen.",
                "unknown": "IIS state could not be determined."}.get(state, "IIS state could not be determined.")
    result["matches"].append(dict(id=advisory["id"], title=advisory["title"], severity=advisory["severity"],
                                  fixedVersion=below[0][1], url=advisory["url"]))
    result.update(nemesiisAssessment="potentially_affected", nemesiisRiskLevel=level, nemesiisCves=advisory["id"],
                  nemesiisBasis="{} is older than the fixed build {}. {} {} Exploitability and the exact fixed build need verification against Microsoft's advisory.".format(
                      "; ".join(item[0] for item in below), "; ".join(item[1] for item in below), exposure, " ".join(notes)),
                  nemesiisRemediation=("Install the December 2026 .NET Framework security update for this Windows version, then reboot (a restart is required). "
                                       "Where an immediate update is impossible, restrict public access to IIS or apply the Azure WAF CVE2026142748 rules; these cover known exploit patterns only."))
    if row.get("pendingReboot") == "yes":
        result["nemesiisRemediation"] = "A restart is pending on this VM: if the December .NET Framework update is already installed, restarting it may complete the fix. " + result["nemesiisRemediation"]
    if row.get("fixKbsInstalled"):
        result["nemesiisBasis"] += " Fix update(s) reported installed: {}; the older file version suggests a restart is still needed or a different servicing branch applies.".format(row["fixKbsInstalled"])
    build = str(row.get("osBuild") or "")
    if re.match(r"6\.[23]\.", build):
        result["nemesiisRemediation"] += " " + rules["no_fix_listed"] + " Plan an upgrade to a supported Windows Server release."
    return result


def enrich(row, **kwargs):
    assessment = assess(row, **kwargs)
    nginx = assess_nginx(row)
    teamviewer = assess_teamviewer(row)
    nemesiis = assess_nemesiis(row)
    return dict(row, **{key: assessment[key] for key in ASSESSMENT_FIELDS}, **{key: nginx[key] for key in NGINX_FIELDS},
                **{key: teamviewer[key] for key in TEAMVIEWER_FIELDS}, **{key: nemesiis[key] for key in NEMESIIS_FIELDS})
