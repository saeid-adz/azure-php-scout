"""Opt-in guest PHP inventory using fixed Azure Action Run Command scripts."""
import argparse
import base64
import binascii
from collections import defaultdict
import csv
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import hashlib
from importlib.resources import files
import json
from pathlib import Path
import re
import signal
import subprocess
import sys
import tempfile
import threading
from uuid import UUID

from .advisories import enrich, parse_file_version, parse_teamviewer_version, parse_version
from .exposure import ExposureMap
from .inventory import az_json, graph_resources, resource_records
from .report import csv_cell, write_html_report
from .snapshots import replace_snapshot
from .processes import capture, CommandCancelled

GUEST_FIELDS = ["evidenceSource", "guestStatus", "guestSource", "guestPath", "guestPackage",
                "guestPackageVersion", "guestProcessObserved", "guestCoverage", "guestScriptSha256"]
VM_QUERY = """Resources
| where type =~ 'microsoft.compute/virtualmachines'
| project id, name, resourceGroup, subscriptionId,
    os=properties.storageProfile.osDisk.osType,
    powerState=properties.extended.instanceView.powerState.code
| order by id asc"""
COMMANDS = {"Linux": ("RunShellScript", "inspect-linux.sh"),
            "Windows": ("RunPowerShellScript", "inspect-windows.ps1")}
TEAMVIEWER_COMMANDS = {"Windows": ("RunPowerShellScript", "inspect-teamviewer-windows.ps1")}
NEMESIIS_COMMANDS = {"Windows": ("RunPowerShellScript", "inspect-nemesiis-windows.ps1")}
INSPECTIONS = ("php", "teamviewer", "nemesiis")
INSPECTION_NAMES = {"teamviewer": "TeamViewer", "nemesiis": "NemesIIS (IIS / .NET Framework)"}


def scope_note(inspection):
    return "{} inspection supports Windows VMs only; no command submitted.".format(INSPECTION_NAMES.get(inspection, inspection))
RETRY_STATUSES = {"failed", "timeout", "cancelled", "not_submitted"}


def retry_candidates(rows):
    """Select failed VMs once, preserving any already inspected or skipped VM."""
    candidates, completed = {}, set()
    for row in rows:
        if row.get("evidenceSource") != "guest" or not row.get("resourceId"):
            continue
        identifier = row["resourceId"].casefold()
        if row.get("guestStatus") in RETRY_STATUSES:
            candidates[identifier] = row["resourceId"]
        else:
            completed.add(identifier)
    return [value for key, value in candidates.items() if key not in completed]


def retry_input(source):
    with Path(source).open(newline="", encoding="utf-8-sig") as stream:
        reader = csv.DictReader(stream)
        if not {"evidenceSource", "resourceId", "guestStatus"}.issubset(reader.fieldnames or []):
            raise ValueError("Retry source must be a VM guest results CSV")
        rows = list(reader)
    if any(row.get("evidenceSource") != "guest" for row in rows):
        raise ValueError("Retry source contains non-guest results")
    identifiers = [vm_id(value) for value in retry_candidates(rows)]
    if not identifiers:
        raise ValueError("No failed, timed-out, cancelled, or unsubmitted VMs remain in this report")
    metadata = {vm_id(row["resourceId"]).casefold(): row for row in rows}
    return identifiers, metadata


def authentication_required(message):
    message = str(message).casefold()
    return any(marker in message for marker in ("aadsts", "az login", "interactive authentication", "expiredauthenticationtoken"))


def vm_id(value):
    match = re.fullmatch(r"/subscriptions/([^/]+)/resourceGroups/([\w.()-]+)/providers/Microsoft\.Compute/virtualMachines/([\w.-]+)",
                         str(value).strip().rstrip("/"), re.I)
    if not match:
        raise ValueError("Use a complete Azure virtual machine resource ID")
    subscription = str(UUID(match[1]))
    return "/subscriptions/{}/resourceGroups/{}/providers/Microsoft.Compute/virtualMachines/{}".format(
        subscription, match[2], match[3])


def selected_vm_ids(values):
    result = {vm_id(value).casefold(): vm_id(value) for value in values}
    if not 1 <= len(result) <= 50:
        raise ValueError("Select between 1 and 50 VM resource IDs")
    return list(result.values())


def list_vms(subscriptions=None, runner=az_json):
    records, accounts, errors = resource_records(VM_QUERY, subscriptions, runner)
    names = {item["id"].lower(): item.get("name", item["id"]) for item in accounts}
    return dict(vms=[dict(resourceId=row["id"], vm=row["name"], os=row.get("os") or "Unknown",
                         resourceGroup=row.get("resourceGroup", ""), subscriptionId=row.get("subscriptionId", ""),
                         subscription=names.get(row.get("subscriptionId", "").lower(), ""),
                         powerState=row.get("powerState") or "unknown") for row in records], errors=errors)


def subscription_vms(subscription, runner=az_json):
    """Resolve one explicit subscription completely before submitting any commands."""
    subscription = str(UUID(subscription))
    inventory = list_vms([subscription], runner=runner)
    if inventory["errors"]:
        raise RuntimeError("Subscription VM discovery incomplete; no guest commands submitted. " +
                           "; ".join(inventory["errors"]))
    machines = {}
    for machine in inventory["vms"]:
        identifier = vm_id(machine["resourceId"])
        if identifier.split("/")[2] != subscription:
            raise ValueError("VM discovery returned a resource outside the selected subscription; no commands submitted")
        machines[identifier.casefold()] = dict(machine, resourceId=identifier)
    return list(machines.values())


def all_subscription_vms(*, runner=az_json, stop=None, progress=None, updated=None):
    """Refresh account scope, batch by tenant, and isolate failed subscription reads."""
    stop = stop or threading.Event()
    accounts = runner(["account", "list", "--all", "--refresh"])
    if not isinstance(accounts, list) or not accounts:
        raise RuntimeError("No Azure subscriptions visible. Run az login on the service host.")
    subscriptions = {}
    for account in accounts:
        if not isinstance(account, dict) or not account.get("id"):
            raise ValueError("Azure CLI returned an invalid subscription record; no commands submitted")
        identifier = str(UUID(account["id"]))
        subscriptions.setdefault(identifier, dict(id=identifier, name=account.get("name") or identifier,
            tenantId=account.get("tenantId") or "", state=account.get("state") or "Unknown",
            discoveryStatus="pending", requested=0, checked=0, failed=0, skipped=0, completed=0, notSubmitted=0))
    result = dict(vms=[], subscriptions=list(subscriptions.values()), errors=[], discoveryStatus="running")
    groups = defaultdict(list)
    for info in subscriptions.values():
        if info["state"].lower() == "enabled":
            groups[info["tenantId"]].append(info["id"])
        else:
            info.update(discoveryStatus="skipped", error="Subscription state is {}; no guest commands submitted.".format(info["state"]))
            result["errors"].append("{} ({}): {}".format(info["name"], info["id"], info["error"]))

    def snapshot():
        if updated:
            updated(result)

    def discover(ids):
        if stop.is_set():
            return
        if progress:
            progress("Discovering VMs in {} subscription(s), tenant {}.".format(len(ids), subscriptions[ids[0]]["tenantId"]))
        try:
            records = graph_resources(ids, runner, query=VM_QUERY)
            machines = {}
            for record in records:
                identifier = vm_id(record["id"])
                subscription = identifier.split("/")[2]
                if subscription not in ids:
                    raise ValueError("VM discovery returned a resource outside the requested subscriptions")
                machines[identifier.casefold()] = dict(resourceId=identifier, vm=record.get("name") or identifier.split("/")[-1],
                    os=record.get("os") or "Unknown", resourceGroup=record.get("resourceGroup") or identifier.split("/")[4],
                    subscriptionId=subscription, subscription=subscriptions[subscription]["name"],
                    powerState=record.get("powerState") or "unknown")
        except (RuntimeError, ValueError, OSError, KeyError, TypeError) as exc:
            if len(ids) > 1:
                # Retry inventory reads individually; never retry guest execution.
                for identifier in ids:
                    discover([identifier])
                return
            info = subscriptions[ids[0]]
            info.update(discoveryStatus="failed", error=str(exc)[:1000])
            result["errors"].append("{} ({}): VM discovery failed; no commands submitted in this subscription. {}".format(
                info["name"], info["id"], info["error"]))
        else:
            result["vms"].extend(machines.values())
            for identifier in ids:
                subscriptions[identifier].update(discoveryStatus="complete",
                    requested=sum(item["subscriptionId"] == identifier for item in machines.values()))
        snapshot()

    snapshot()
    for ids in groups.values():
        for offset in range(0, len(ids), 100):
            discover(ids[offset:offset + 100])
    if stop.is_set():
        for info in subscriptions.values():
            if info["discoveryStatus"] == "pending":
                info.update(discoveryStatus="not_submitted", error="Scan stopped before subscription discovery.")
        result["errors"].append("Scan stopped before guest command submission; subscription discovery may be incomplete.")
        result["discoveryStatus"] = "interrupted"
    else:
        result["discoveryStatus"] = "partial" if result["errors"] else "complete"
    snapshot()
    return result


def commands_for(inspection):
    if inspection not in INSPECTIONS:
        raise ValueError("Inspection must be one of: " + ", ".join(INSPECTIONS))
    return {"teamviewer": TEAMVIEWER_COMMANDS, "nemesiis": NEMESIIS_COMMANDS}.get(inspection, COMMANDS)


def script_info(os_name, inspection="php"):
    command, filename = commands_for(inspection)[os_name]
    resource = files("azure_php_scout").joinpath("scripts/" + filename)
    content = resource.read_bytes()
    return dict(commandId=command, filename=filename, sha256=hashlib.sha256(content).hexdigest(),
                script=content.decode("utf-8"))


def _decode(value, limit):
    try:
        raw = base64.b64decode(value, validate=True)
        text = raw.decode("utf-8")
    except (ValueError, binascii.Error, UnicodeError) as exc:
        raise ValueError("Invalid encoded guest inventory field") from exc
    if len(raw) > limit or any(ord(char) < 32 for char in text):
        raise ValueError("Invalid or oversized guest inventory field")
    return text


def parse_output(result, expected_os):
    """Require a complete frame; Azure only returns the last 4,096 output bytes."""
    components = result.get("value") if isinstance(result, dict) else None
    if not isinstance(components, list) or not components:
        raise ValueError("Run Command returned no status/output")
    messages = []
    for component in components:
        if not isinstance(component, dict):
            raise ValueError("Invalid Run Command status component")
        code = str(component.get("code", "")).lower()
        if code.endswith("/failed") or str(component.get("level", "")).lower() == "error":
            raise ValueError("Azure reported a failed guest command; inspect VM agent status and permissions")
        if "stderr" not in code:
            messages.append(str(component.get("message", "")))
    output = "\n".join(messages)
    begin, end = "SCOUT_GUEST_BEGIN_V1", "SCOUT_GUEST_END_V1"
    if output.count(begin) != 1 or output.count(end) != 1:
        raise ValueError("Guest output is missing its complete frame; it may be truncated or the script failed")
    body = output.split(begin, 1)[1].split(end, 1)[0]
    if len(body.encode("utf-8")) > 4096:
        raise ValueError("Guest output exceeds the supported output budget")
    runtime, packages, metadata = [], [], {}
    for line in body.strip().splitlines():
        parts = line.strip().split("|")
        kind = parts[0]
        if kind == "RUNTIME" and len(parts) == 4:
            if not parse_version(parts[1]) or parts[3] not in ("binary", "file_metadata"):
                raise ValueError("Unrecognized PHP version/source in guest output")
            runtime.append(dict(version=parts[1], path=_decode(parts[2], 160), source=parts[3]))
        elif kind == "PACKAGE" and len(parts) == 3:
            packages.append(dict(name=_decode(parts[1], 64), version=_decode(parts[2], 96)))
        elif kind in ("OS", "PROCESS", "PACKAGES", "BINARY_ERRORS", "LIMIT") and len(parts) == 2:
            if kind in metadata:
                raise ValueError("Duplicate guest inventory metadata")
            metadata[kind] = parts[1]
        else:
            raise ValueError("Unrecognized guest inventory output")
    if (set(metadata) != {"OS", "PROCESS", "PACKAGES", "BINARY_ERRORS", "LIMIT"}
            or metadata["OS"] != expected_os or metadata["PROCESS"] not in ("yes", "no", "unknown")
            or metadata["PACKAGES"] not in ("dpkg", "rpm", "unavailable", "not_checked")
            or metadata["LIMIT"] not in ("yes", "no") or not metadata["BINARY_ERRORS"].isdigit()
            or len(runtime) > 8 or len(packages) > 16):
        raise ValueError("Guest inventory is incomplete or does not match the VM operating system")
    return dict(runtimes=runtime, packages=packages, process=metadata["PROCESS"],
                limited=metadata["LIMIT"] == "yes", binaryErrors=int(metadata["BINARY_ERRORS"]),
                packageTool=metadata["PACKAGES"], scriptSha256=result.get("_scoutScriptSha256"))


def parse_teamviewer_output(result):
    """Require a complete frame; Azure only returns the last 4,096 output bytes."""
    components = result.get("value") if isinstance(result, dict) else None
    if not isinstance(components, list) or not components:
        raise ValueError("Run Command returned no status/output")
    messages = []
    for component in components:
        if not isinstance(component, dict):
            raise ValueError("Invalid Run Command status component")
        code = str(component.get("code", "")).lower()
        if code.endswith("/failed") or str(component.get("level", "")).lower() == "error":
            raise ValueError("Azure reported a failed guest command; inspect VM agent status and permissions")
        if "stderr" not in code:
            messages.append(str(component.get("message", "")))
    output = "\n".join(messages)
    begin, end = "SCOUT_TEAMVIEWER_BEGIN_V1", "SCOUT_TEAMVIEWER_END_V1"
    if output.count(begin) != 1 or output.count(end) != 1:
        raise ValueError("Guest output is missing its complete frame; it may be truncated or the script failed")
    body = output.split(begin, 1)[1].split(end, 1)[0]
    if len(body.encode("utf-8")) > 4096:
        raise ValueError("Guest output exceeds the supported output budget")
    installs, metadata = [], {}
    for line in body.strip().splitlines():
        parts = line.strip().split("|")
        kind = parts[0]
        if kind == "INSTALL" and len(parts) == 5:
            if not parse_teamviewer_version(parts[1]) or parts[4] not in ("registry", "file_metadata"):
                raise ValueError("Unrecognized TeamViewer version/source in guest output")
            installs.append(dict(version=parts[1], name=_decode(parts[2], 96), path=_decode(parts[3], 160), source=parts[4]))
        elif kind in ("OS", "SERVICE", "PROCESS", "BINARY_ERRORS", "LIMIT") and len(parts) == 2:
            if kind in metadata:
                raise ValueError("Duplicate guest inventory metadata")
            metadata[kind] = parts[1]
        else:
            raise ValueError("Unrecognized guest inventory output")
    if (set(metadata) != {"OS", "SERVICE", "PROCESS", "BINARY_ERRORS", "LIMIT"} or metadata["OS"] != "Windows"
            or metadata["SERVICE"] not in ("running", "stopped", "absent", "unknown")
            or metadata["PROCESS"] not in ("yes", "no", "unknown") or metadata["LIMIT"] not in ("yes", "no")
            or not metadata["BINARY_ERRORS"].isdigit() or len(installs) > 8):
        raise ValueError("Guest inventory is incomplete or does not match the VM operating system")
    return dict(installs=installs, service=metadata["SERVICE"], process=metadata["PROCESS"],
                limited=metadata["LIMIT"] == "yes", binaryErrors=int(metadata["BINARY_ERRORS"]),
                scriptSha256=result.get("_scoutScriptSha256"))


def parse_nemesiis_output(result):
    """Require a complete frame; Azure only returns the last 4,096 output bytes."""
    components = result.get("value") if isinstance(result, dict) else None
    if not isinstance(components, list) or not components:
        raise ValueError("Run Command returned no status/output")
    messages = []
    for component in components:
        if not isinstance(component, dict):
            raise ValueError("Invalid Run Command status component")
        code = str(component.get("code", "")).lower()
        if code.endswith("/failed") or str(component.get("level", "")).lower() == "error":
            raise ValueError("Azure reported a failed guest command; inspect VM agent status and permissions")
        if "stderr" not in code:
            messages.append(str(component.get("message", "")))
    output = "\n".join(messages)
    begin, end = "SCOUT_NEMESIIS_BEGIN_V1", "SCOUT_NEMESIIS_END_V1"
    if output.count(begin) != 1 or output.count(end) != 1:
        raise ValueError("Guest output is missing its complete frame; it may be truncated or the script failed")
    body = output.split(begin, 1)[1].split(end, 1)[0]
    if len(body.encode("utf-8")) > 4096:
        raise ValueError("Guest output exceeds the supported output budget")
    files_found, metadata, bindings = [], {}, []
    for line in body.strip().splitlines():
        parts = line.strip().split("|")
        kind = parts[0]
        if kind == "BIND" and len(parts) == 4:
            if parts[1] not in ("http", "https") or not parts[2].isdigit() or not 1 <= int(parts[2]) <= 65535 or parts[3] not in ("all", "local", "none") or len(bindings) >= 8:
                raise ValueError("Invalid IIS binding in guest output")
            bindings.append(dict(protocol=parts[1], port=int(parts[2]), listening=parts[3]))
        elif kind == "POOLS" and len(parts) == 3:
            if kind in metadata or not (parts[1].isdigit() and parts[2].isdigit()):
                raise ValueError("Invalid application pool counts in guest output")
            metadata[kind] = (int(parts[1]), int(parts[2]))
        elif kind == "ASPNET" and len(parts) == 2 or kind == "PENDING_REBOOT" and len(parts) == 2:
            if kind in metadata or parts[1] not in (("yes", "no", "unknown") if kind == "ASPNET" else ("yes", "no")):
                raise ValueError("Invalid ASP.NET or reboot marker in guest output")
            metadata[kind] = parts[1]
        elif kind == "HOTFIX" and len(parts) == 2:
            if kind in metadata or not re.fullmatch(r"(KB\d{6,8}(,KB\d{6,8}){0,15})?", parts[1]):
                raise ValueError("Invalid hotfix list in guest output")
            metadata[kind] = parts[1]
        elif kind == "SYSWEB" and len(parts) == 4:
            if parts[1] not in ("v4", "v2") or not parse_file_version(parts[2]):
                raise ValueError("Unrecognized System.Web.dll version in guest output")
            files_found.append(dict(track=parts[1], version=parts[2], path=_decode(parts[3], 160)))
        elif kind == "NET4" and len(parts) == 3:
            if kind in metadata or not parts[1].isdigit() or not re.fullmatch(r"[\d.]{1,24}|none", parts[2]):
                raise ValueError("Invalid .NET Framework registry values in guest output")
            metadata[kind] = (parts[1], parts[2])
        elif kind in ("OS", "OSBUILD", "IIS", "BINARY_ERRORS", "LIMIT") and len(parts) == 2:
            if kind in metadata:
                raise ValueError("Duplicate guest inventory metadata")
            metadata[kind] = parts[1]
        else:
            raise ValueError("Unrecognized guest inventory output")
    optional = {"ASPNET", "POOLS", "PENDING_REBOOT", "HOTFIX"}
    if (not {"OS", "OSBUILD", "IIS", "NET4", "BINARY_ERRORS", "LIMIT"} <= set(metadata) or set(metadata) - optional != {"OS", "OSBUILD", "IIS", "NET4", "BINARY_ERRORS", "LIMIT"} or metadata["OS"] != "Windows"
            or not re.fullmatch(r"\d+\.\d+\.\d+", metadata["OSBUILD"]) or metadata["IIS"] not in ("running", "stopped", "absent", "unknown")
            or metadata["LIMIT"] not in ("yes", "no") or not metadata["BINARY_ERRORS"].isdigit() or len(files_found) > 4):
        raise ValueError("Guest inventory is incomplete or does not match the VM operating system")
    return dict(files=files_found, iis=metadata["IIS"], osBuild=metadata["OSBUILD"], net4Release=metadata["NET4"][0],
                net4Version=metadata["NET4"][1], aspnet=metadata.get("ASPNET", "unknown"), bindings=bindings,
                managedPools=(metadata.get("POOLS") or (None, None))[0], totalPools=(metadata.get("POOLS") or (None, None))[1],
                pendingReboot=metadata.get("PENDING_REBOOT", "unknown"), hotfixes=metadata.get("HOTFIX", ""), limited=metadata["LIMIT"] == "yes", binaryErrors=int(metadata["BINARY_ERRORS"]),
                scriptSha256=result.get("_scoutScriptSha256"))


class GuestCommandError(RuntimeError):
    def __init__(self, message, *, remote_may_continue=False, status="failed"):
        super().__init__(message)
        self.remote_may_continue = remote_may_continue
        self.status = status
        self.script_sha256 = None


def invoke(resource_id, os_name, timeout, stop, inspection="php"):
    """No shell, caller-supplied scripts, credential arguments, or automatic retries."""
    if stop.is_set():
        raise GuestCommandError("Cancelled before Run Command was submitted", status="cancelled")
    command, filename = commands_for(inspection)[os_name]
    resource = files("azure_php_scout").joinpath("scripts/" + filename)
    snapshot = resource.read_bytes()
    script_hash = hashlib.sha256(snapshot).hexdigest()
    with tempfile.TemporaryDirectory(prefix="scout-guest-script-") as folder:
        script = Path(folder) / filename
        script.write_bytes(snapshot)
        args = ["az", "vm", "run-command", "invoke", "--ids", resource_id,
                "--subscription", resource_id.split("/")[2], "--command-id", command,
                "--scripts", "@" + str(script), "--only-show-errors", "-o", "json"]
        try:
            try:
                response = capture(args, timeout=timeout, stop=stop)
            except (subprocess.TimeoutExpired, CommandCancelled) as exc:
                raise GuestCommandError(
                    "Stopped waiting for Azure Run Command. The submitted VM script may still be running; check Azure before retrying.",
                    remote_may_continue=True, status="cancelled" if isinstance(exc, CommandCancelled) else "timeout") from exc
            except OSError as exc:
                raise GuestCommandError("Unable to start Azure CLI for guest inspection") from exc
            if response.returncode:
                message = (response.stderr.strip().splitlines() or ["Azure CLI Run Command request failed"])[0][:500]
                # CLI failure can occur while polling an already accepted action.
                raise GuestCommandError(message, remote_may_continue=True)
            try:
                result = json.loads(response.stdout)
                if not isinstance(result, dict):
                    raise ValueError("Invalid Run Command result")
                result["_scoutScriptSha256"] = script_hash
                return result
            except ValueError as exc:
                raise GuestCommandError("Azure CLI returned invalid Run Command JSON; Azure execution state is unknown", remote_may_continue=True) from exc
        except GuestCommandError as exc:
            exc.script_sha256 = script_hash
            raise


def base_row(resource_id, vm=None):
    vm = vm or {}
    os_name = ((vm.get("storageProfile") or {}).get("osDisk") or {}).get("osType") or vm.get("os") or ""
    return dict(resourceType="vm", resourceId=resource_id, vmId=resource_id,
                subscriptionId=resource_id.split("/")[2], subscription=vm.get("subscription") or resource_id.split("/")[2],
                resourceGroup=vm.get("resourceGroup") or resource_id.split("/")[4],
                vm=vm.get("name") or resource_id.split("/")[-1], os=os_name,
                target=resource_id, hostname=vm.get("name") or resource_id.split("/")[-1], port="",
                evidenceSource="guest", guestStatus="checked", php="unknown", wordpress="unknown",
                phpVersion="", reachable="no", service="azure-run-command", guestProcessObserved="unknown")


def result_rows(resource_id, vm, output):
    base = base_row(resource_id, vm)
    partial = output["limited"] or output["binaryErrors"] > 0 or output["process"] == "unknown"
    limitations = "Bounded host inventory; custom locations, containers, PHP extensions in Apache, and WordPress files are not exhaustively inspected. Installed disk/package versions do not prove the version executing web requests."
    if output["limited"]:
        limitations += " Output/candidate limit reached."
    if output["binaryErrors"]:
        limitations += " {} binary version checks could not complete.".format(output["binaryErrors"])
    if output["packageTool"] == "unavailable":
        limitations += " No supported package manager was available."
    base.update(guestStatus="incomplete" if partial else "checked", guestProcessObserved=output["process"],
                guestCoverage=limitations, note=limitations, guestScriptSha256=output.get("scriptSha256") or script_info(base["os"])["sha256"])
    rows = []
    seen = set()
    for item in output["runtimes"]:
        key = (item["path"].casefold(), item["version"])
        if key in seen:
            continue
        seen.add(key)
        rows.append(enrich(dict(base, php="yes", phpVersion=item["version"], guestSource=item["source"],
                                guestPath=item["path"], evidence="Guest {}: {} reports PHP {}".format(item["source"], item["path"], item["version"]))))
    for item in output["packages"]:
        # Epochs are packaging metadata; retain the complete vendor version separately.
        version = re.sub(r"^\d+:", "", item["version"])
        if not parse_version(version):
            continue
        rows.append(enrich(dict(base, php="yes", phpVersion=version, guestSource="package",
                                guestPackage=item["name"], guestPackageVersion=item["version"],
                                evidence="Installed {} package {}: {}".format(output["packageTool"], item["name"], item["version"]))))
    if not rows:
        rows.append(enrich(dict(base, php="probable" if output["process"] == "yes" else "unknown",
                                evidence="PHP process observed without a usable version." if output["process"] == "yes" else
                                "No PHP version found in the inspected locations. This is not proof that PHP is absent.")))
    return rows


def teamviewer_rows(resource_id, vm, output):
    base = base_row(resource_id, vm)
    partial = output["limited"] or output["binaryErrors"] > 0 or output["process"] == "unknown" or output["service"] == "unknown"
    limitations = ("Bounded Windows inventory of installer records, the TeamViewer service/processes and default install folders; "
                   "portable or Quick Support copies in user folders and per-user installs are not searched. Installed file versions do not prove the version currently running.")
    if output["limited"]:
        limitations += " Output/candidate limit reached."
    if output["binaryErrors"]:
        limitations += " {} version checks could not complete.".format(output["binaryErrors"])
    base.update(stack="teamviewer", guestStatus="incomplete" if partial else "checked", guestProcessObserved=output["process"],
                guestCoverage=limitations, note=limitations,
                guestScriptSha256=output.get("scriptSha256") or script_info("Windows", "teamviewer")["sha256"])
    versions = {}
    for item in output["installs"]:
        versions.setdefault(item["version"], []).append(item)
    rows = []
    for version, items in versions.items():
        sources = "+".join(dict.fromkeys(item["source"] for item in items))
        path = next((item["path"] for item in items if item["path"]), "")
        name = items[0]["name"]
        rows.append(enrich(dict(base, teamviewer="yes", teamviewerVersion=version, guestSource=sources, guestPath=path, guestPackage=name,
                                evidence="Guest {}: {} reports TeamViewer {}; service {}".format(sources, name, version, output["service"]))))
    if not rows:
        rows.append(enrich(dict(base, teamviewer="probable" if output["process"] == "yes" or output["service"] in ("running", "stopped") else "unknown",
                                evidence=("TeamViewer service or process observed without a usable version." if output["process"] == "yes" or output["service"] in ("running", "stopped")
                                          else "No TeamViewer installation found in the inspected locations. This is not proof that TeamViewer is absent."))))
    return rows


def nemesiis_rows(resource_id, vm, output):
    base = base_row(resource_id, vm)
    partial = output["limited"] or output["binaryErrors"] > 0 or output["iis"] == "unknown"
    limitations = ("Reads System.Web.dll file versions from the default .NET Framework folders, the .NET 4.x registry release, the IIS service state, "
                   "ASP.NET module registration, IIS site bindings and listening ports, a pending-reboot flag and the CVE-2026-142748 fix KBs. "
                   "It does not inspect individual application code or web.config files.")
    if output["binaryErrors"]:
        limitations += " {} version checks could not complete.".format(output["binaryErrors"])
    base.update(stack="nemesiis", guestStatus="incomplete" if partial else "checked", guestCoverage=limitations, note=limitations,
                guestScriptSha256=output.get("scriptSha256") or script_info("Windows", "nemesiis")["sha256"],
                iisState=output["iis"], osBuild=output["osBuild"], netFrameworkRelease=output["net4Release"],
                aspnetEnabled=output["aspnet"], iisBindings=",".join("{}:{}:{}".format(item["protocol"], item["port"], item["listening"]) for item in output["bindings"]),
                appPools="" if output["managedPools"] is None else "{}/{}".format(output["managedPools"], output["totalPools"]),
                pendingReboot=output["pendingReboot"], fixKbsInstalled=output["hotfixes"])
    best = {}
    for item in output["files"]:
        # Keep the lowest build of a track (64-bit and 32-bit copies) so a stale copy is not hidden.
        current = best.get(item["track"])
        if current is None or parse_file_version(item["version"]) < parse_file_version(current["version"]):
            best[item["track"]] = item
    if not best:
        return [enrich(dict(base, nemesiis="unknown", evidence="No System.Web.dll was found in the default .NET Framework folders. This is not proof that the framework is absent."))]
    fields = dict(nemesiis="yes", systemWebVersion=best.get("v4", {}).get("version", ""), systemWeb2Version=best.get("v2", {}).get("version", ""),
                  guestSource="file_metadata", guestPath=(best.get("v4") or best["v2"])["path"])
    fields["evidence"] = "Guest file_metadata: System.Web.dll {}; IIS {}; Windows build {}".format(
        ", ".join("{} {}".format(item["track"], item["version"]) for item in best.values()), output["iis"], output["osBuild"])
    return [enrich(dict(base, **fields))]


def inspect_vm(resource_id, *, timeout, stop, runner=az_json, invoker=invoke, progress=None, inspection="php"):
    def stage(name):
        if progress:
            progress(name)
    def read(arguments):
        return runner(arguments, stop=stop) if runner is az_json else runner(arguments)
    args = ["--ids", resource_id, "--subscription", resource_id.split("/")[2]]
    stage("vm_metadata")
    vm = read(["vm", "show", *args])
    row = base_row(resource_id, vm)
    if row["os"] not in commands_for(inspection):
        note = (scope_note(inspection) if inspection != "php" and row["os"] in COMMANDS
                else "Unsupported or unknown VM OS; no command submitted.")
        return [enrich(dict(row, guestStatus="skipped", note=note))], False
    stage("agent_readiness")
    view = read(["vm", "get-instance-view", *args])
    view = view.get("instanceView") or view
    power = next((item.get("code", "") for item in (view.get("statuses") or []) if item.get("code", "").lower().startswith("powerstate/")), "unknown")
    ready = any(item.get("code", "").lower() == "provisioningstate/succeeded" for item in ((view.get("vmAgent") or {}).get("statuses") or []))
    if power.lower() != "powerstate/running" or not ready:
        return [enrich(dict(row, powerState=power, guestStatus="skipped", note="VM must be running with a ready Azure VM Agent. No guest command submitted."))], False
    if stop.is_set():
        return [enrich(dict(row, guestStatus="cancelled", note="Cancelled before guest command submission."))], False
    try:
        stage("run_command")
        if inspection != "php":
            response = invoker(resource_id, row["os"], timeout, stop, inspection=inspection)
            if inspection == "nemesiis":
                return nemesiis_rows(resource_id, vm, parse_nemesiis_output(response)), False
            return teamviewer_rows(resource_id, vm, parse_teamviewer_output(response)), False
        response = invoker(resource_id, row["os"], timeout, stop)
        return result_rows(resource_id, vm, parse_output(response, row["os"])), False
    except GuestCommandError as exc:
        return [enrich(dict(row, guestStatus=exc.status, note=str(exc), guestScriptSha256=exc.script_sha256 or ""))], exc.remote_may_continue
    except ValueError as exc:
        return [enrich(dict(row, guestStatus="failed", note=str(exc)))], False


def classify_reason(note):
    """Short, groupable reason for a VM that was not (fully) inspected."""
    text_ = str(note or "").strip()
    lowered = text_.casefold()
    if "aadsts53003" in lowered or "conditional access" in lowered:
        return "Blocked by Conditional Access (AADSTS53003): sign in from a compliant device with az login --tenant <id>"
    match = re.search(r"subscription state is (\w+)", lowered)
    if match:
        return "Subscription is {}".format(match.group(1))
    if authentication_required(text_):
        return "Azure sign-in required or token expired for this tenant"
    if "discovery failed" in lowered:
        return "VM discovery failed for this subscription"
    if "ready azure vm agent" in lowered:
        return "VM stopped or deallocated, or the Azure VM Agent is not ready"
    if "authorizationfailed" in lowered or "does not have authorization" in lowered or "not authorized" in lowered:
        return "No permission to run commands on the VM (needs Run Command rights, for example Virtual Machine Contributor)"
    if "timed out" in lowered or "timeout" in lowered:
        return "Run Command timed out"
    if "stopped before" in lowered or "cancelled" in lowered:
        return "Scan was stopped before this VM was inspected"
    if "output" in lowered and ("frame" in lowered or "budget" in lowered or "truncated" in lowered):
        return "VM output could not be parsed (truncated or script failed)"
    if "unsupported or unknown vm os" in lowered:
        return "VM operating system unknown or unsupported"
    return text_[:140] or "Unknown"


def annotate_customers(rows, scope):
    """Per-subscription ('customer') status and grouped reasons, plus overall counts."""
    guest_scope = scope.get("guest") or {}
    results = guest_scope.get("subscriptionResults")
    if not results:
        return
    inspection = guest_scope.get("inspection", "php")
    by_subscription = defaultdict(list)
    for row in rows:
        if row.get("evidenceSource") == "guest" and row.get("subscriptionId"):
            by_subscription[row["subscriptionId"]].append(row)
    totals = defaultdict(int)
    for info in results:
        items = by_subscription.get(info["id"], [])
        checked = sum(item.get("guestStatus") in ("checked", "incomplete") for item in items)
        not_applicable = sum(item.get("guestStatus") == "skipped" and item.get("note") == scope_note(inspection) for item in items)
        reasons = defaultdict(int)
        for item in items:
            if item.get("guestStatus") in ("checked", "incomplete") or (item.get("guestStatus") == "skipped" and item.get("note") == scope_note(inspection)):
                continue
            reasons[classify_reason(item.get("note") or item.get("guestStatus"))] += 1
        problems = sum(reasons.values())
        discovery = info.get("discoveryStatus")
        if str(info.get("state", "")).lower() != "enabled":
            status, reasons = "not_scanned", {classify_reason("Subscription state is {}".format(info.get("state"))): 1}
        elif discovery == "failed":
            status, reasons = "not_scanned", {classify_reason(info.get("error") or "VM discovery failed"): 1}
        elif discovery in ("pending", "running"):
            status = "pending"
        elif not info.get("requested"):
            status = "no_vms"
        elif len(items) < info["requested"]:
            status = "in_progress" if items else "pending"
        elif checked == 0:
            status = "not_applicable" if not_applicable == len(items) else "not_scanned"
        else:
            status = "partial" if problems else "scanned"
        info.update(status=status, notApplicable=not_applicable,
                    reasons=[dict(reason=key, count=value) for key, value in sorted(reasons.items(), key=lambda pair: -pair[1])][:6])
        totals[status] += 1
    guest_scope["customerSummary"] = dict(totals, total=len(results))


def save_results(destination, rows, scope):
    from .scanner import FIELDS
    annotate_customers(rows, scope)
    destination = Path(destination)
    fields = list(dict.fromkeys(FIELDS + GUEST_FIELDS))
    temporary = destination.with_name("." + destination.name + ".tmp")
    try:
        with temporary.open("w", newline="", encoding="utf-8") as output:
            writer = csv.DictWriter(output, fieldnames=fields)
            writer.writeheader()
            writer.writerows({key: csv_cell(value) for key, value in row.items()} for row in rows)
        replace_snapshot(temporary, destination)
    finally:
        temporary.unlink(missing_ok=True)
    coverage = destination.with_suffix(".coverage.json")
    temporary = coverage.with_name("." + coverage.name + ".tmp")
    try:
        temporary.write_text(json.dumps(scope, indent=2), encoding="utf-8")
        replace_snapshot(temporary, coverage)
    finally:
        temporary.unlink(missing_ok=True)
    write_html_report(destination.with_suffix(".html"), rows, status=scope["scanStatus"], scope=scope)


def run_guest(vm_ids, destination, *, subscription=None, all_subscriptions=False, retry_from=None, timeout=180, stop=None, runner=az_json, invoker=invoke, progress=None, inspection="php", workers=1, exposure=False):
    commands_for(inspection)
    retry_metadata = {}
    if retry_from is not None:
        if subscription is not None or all_subscriptions or vm_ids:
            raise ValueError("Choose a retry source or a new inspection scope, not both")
        if Path(retry_from).resolve() == Path(destination).resolve():
            raise ValueError("Retry output must differ from the original report")
        vm_ids, retry_metadata = retry_input(retry_from)
    if all_subscriptions and (subscription is not None or vm_ids):
        raise ValueError("Choose all subscriptions, one subscription, or specific VM IDs")
    if subscription is not None:
        subscription = str(UUID(subscription))
        if vm_ids:
            raise ValueError("Choose one subscription or specific VM IDs, not both")
        vm_ids = []
    elif not all_subscriptions and retry_from is None:
        vm_ids = selected_vm_ids(vm_ids)
    elif retry_from is None:
        vm_ids = []
    stop = stop or threading.Event()
    rows = []
    scope = dict(scanType="guest", source="Azure VM Run Command", resources=dict(vm=len(vm_ids)),
                 subscriptions=1 if subscription else len({item.split('/')[2] for item in vm_ids}), errors=[], skipped=[],
                 scanStatus="running", remoteMayContinue=False,
                 guest=dict(inspection=inspection, scope="retry" if retry_from is not None else "all_subscriptions" if all_subscriptions else "subscription" if subscription else "vms", subscriptionId=subscription,
                            discoveryStatus="pending" if subscription or all_subscriptions else "not_required",
                            requested=len(vm_ids), checked=0, failed=0, skipped=0, completed=0, notSubmitted=0))
    if retry_from is not None:
        try:
            retry_source_name = str(UUID(Path(retry_from).parent.name))
        except ValueError:
            retry_source_name = Path(retry_from).name
        scope["guest"].update(retrySource=retry_source_name, retrySourceVms=len(retry_metadata),
                              retryExcluded=len(retry_metadata) - len(vm_ids))
    save_results(destination, rows, scope)
    machines = retry_metadata
    subscription_results = {}
    if all_subscriptions:
        if progress:
            progress("Refreshing all subscriptions available to the signed-in Azure CLI account.")
        def snapshot(inventory):
            scope["subscriptions"] = len(inventory["subscriptions"])
            scope["guest"].update(subscriptionResults=inventory["subscriptions"], discoveryStatus=inventory["discoveryStatus"],
                                  requested=len(inventory["vms"]))
            scope["resources"]["vm"] = len(inventory["vms"])
            scope["errors"] = list(inventory["errors"])
            save_results(destination, rows, scope)
        try:
            inventory = all_subscription_vms(runner=runner, stop=stop, progress=progress, updated=snapshot)
            machines = {item["resourceId"].casefold(): item for item in inventory["vms"]}
            vm_ids = [item["resourceId"] for item in inventory["vms"]]
            subscription_results = {item["id"]: item for item in inventory["subscriptions"]}
        except (RuntimeError, ValueError, OSError, KeyError, TypeError) as exc:
            scope["guest"]["discoveryStatus"] = "failed"
            scope["errors"].append(str(exc)[:2000])
            scope["scanStatus"] = "interrupted" if stop.is_set() else "failed"
            save_results(destination, rows, scope)
            return 130 if stop.is_set() else 1
    elif subscription:
        if progress:
            progress("Discovering all VMs in subscription {} (public and private).".format(subscription))
        try:
            if not stop.is_set():
                inventory = subscription_vms(subscription, runner=runner)
                machines = {item["resourceId"].casefold(): item for item in inventory}
                vm_ids = [item["resourceId"] for item in inventory]
                scope["guest"].update(discoveryStatus="complete", requested=len(vm_ids))
                scope["resources"]["vm"] = len(vm_ids)
                if inventory:
                    scope["guest"]["subscriptionName"] = inventory[0].get("subscription") or subscription
                if progress:
                    progress("Discovered {} VMs; stopped or unready VMs will be recorded as skipped.".format(len(vm_ids)))
        except (RuntimeError, ValueError, OSError) as exc:
            scope["guest"]["discoveryStatus"] = "failed"
            scope["errors"].append(str(exc)[:2000])
            scope["scanStatus"] = "interrupted" if stop.is_set() else "failed"
            save_results(destination, rows, scope)
            return 130 if stop.is_set() else 1
        save_results(destination, rows, scope)
    network = None
    if exposure and vm_ids and not stop.is_set():
        if progress:
            progress("Reading public IPs and network security group rules for exposure checks")
        network = ExposureMap.load(sorted({vm_id(item).split("/")[2] for item in vm_ids}), runner)
        scope["exposure"] = dict(status="partial" if network.errors else "complete", errors=[item[:300] for item in network.errors[:5]])
        if network.errors and progress:
            progress("Exposure analysis incomplete: " + network.errors[0][:200])
    lock = threading.RLock()
    flight = {}

    def handle(resource_id):
        with lock:
            scope["guest"].setdefault("inspectionStartedAt", datetime.now(timezone.utc).isoformat())
            if stop.is_set() or scope["guest"].get("authenticationRequired"):
                rows.append(enrich(dict(base_row(resource_id, machines.get(resource_id.casefold())), stack=inspection,
                                        guestStatus="not_submitted", note="Azure CLI sign-in required; no command submitted." if scope["guest"].get("authenticationRequired") else "Inspection stopped before this VM was submitted.")))
                scope["guest"]["notSubmitted"] += 1
                if resource_id.split("/")[2] in subscription_results:
                    subscription_results[resource_id.split("/")[2]]["notSubmitted"] += 1
                return
            scope["guest"]["currentVm"] = resource_id
            scope["guest"]["currentVmStartedAt"] = datetime.now(timezone.utc).isoformat()
            flight[resource_id] = dict(vm=resource_id.split("/")[-1], subscription=(machines.get(resource_id.casefold()) or {}).get("subscription") or resource_id.split("/")[2],
                                       stage="starting", startedAt=scope["guest"]["currentVmStartedAt"])
            scope["guest"]["inFlight"] = list(flight.values())
            if progress:
                progress("Guest inspection: started {} ({} of {} done)".format(resource_id, scope["guest"]["completed"], len(vm_ids)))
            save_results(destination, rows, scope)

        def stage_progress(stage):
            with lock:
                scope["guest"].update(currentStage=stage, stageStartedAt=datetime.now(timezone.utc).isoformat())
                if resource_id in flight:
                    flight[resource_id]["stage"] = stage
                    scope["guest"]["inFlight"] = list(flight.values())
                save_results(destination, rows, scope)
                if progress:
                    progress("VM stage: {}".format(stage))
        machine_os = machines.get(resource_id.casefold(), {}).get("os")
        try:
            if inspection != "php" and machine_os and machine_os != "Windows":
                # The inventory already shows this is not a Windows VM: skip without Azure calls.
                findings, remote = [enrich(dict(base_row(resource_id, machines.get(resource_id.casefold())), guestStatus="skipped", note=scope_note(inspection)))], False
            else:
                findings, remote = inspect_vm(resource_id, timeout=timeout, stop=stop, runner=runner, invoker=invoker, progress=stage_progress,
                                              **({"inspection": inspection} if inspection != "php" else {}))
        except (RuntimeError, ValueError) as exc:
            findings, remote = [enrich(dict(base_row(resource_id, machines.get(resource_id.casefold())), guestStatus="cancelled" if stop.is_set() else "failed", note=str(exc)[:1000]))], False
        if network is not None:
            for index, finding in enumerate(findings):
                ports = [item.split(":")[1] for item in str(finding.get("iisBindings") or "").split(",") if item]
                findings[index] = enrich(dict(finding, **network.describe(resource_id, ports)))
        with lock:
            flight.pop(resource_id, None)
            scope["guest"]["inFlight"] = list(flight.values())
            for finding in findings:
                finding.setdefault("stack", inspection)
                machine = machines.get(resource_id.casefold(), {})
                if machine.get("subscription"):
                    finding["subscription"] = machine["subscription"]
            rows.extend(findings)
            state = findings[0]["guestStatus"]
            scope["guest"]["completed"] += 1
            scope["guest"]["checked"] += state in ("checked", "incomplete")
            scope["guest"]["skipped"] += state == "skipped"
            scope["guest"]["failed"] += state not in ("checked", "incomplete", "skipped")
            info = subscription_results.get(resource_id.split("/")[2])
            if info is not None:
                info["completed"] += 1
                info["checked"] += state in ("checked", "incomplete")
                info["skipped"] += state == "skipped"
                info["failed"] += state not in ("checked", "incomplete", "skipped")
            scope["remoteMayContinue"] |= remote
            expected_skip = state == "skipped" and findings[0].get("note") == scope_note(inspection)
            if state != "checked" and not expected_skip:
                scope["errors"].append("{}: {}".format(resource_id, findings[0].get("note") or findings[0].get("guestCoverage") or state))
            if state == "skipped" and not expected_skip:
                scope["skipped"].append(dict(vm=findings[0]["vm"], resourceId=resource_id, reason=findings[0]["note"]))
            if state == "failed" and authentication_required(findings[0].get("note", "")):
                scope["guest"]["authenticationRequired"] = True
                message = "Azure CLI sign-in is required. Run az login on the service host, then retry the remaining VMs. Further commands were not submitted."
                scope["errors"].append(message)
                if progress:
                    progress(message)
            save_results(destination, rows, scope)

    # VMs are independent Run Commands, so they run concurrently; workers=1 keeps the old sequential order.
    with ThreadPoolExecutor(max_workers=max(1, min(int(workers), 20)), thread_name_prefix="scout-guest") as pool:
        for future in [pool.submit(handle, resource_id) for resource_id in vm_ids]:
            future.result()
    scope["guest"].pop("inFlight", None)
    scope["guest"].pop("currentVm", None)
    scope["guest"].pop("currentVmStartedAt", None)
    scope["guest"].pop("currentStage", None)
    scope["guest"].pop("stageStartedAt", None)
    if stop.is_set():
        scope["errors"].append("Inspection stopped; {} remaining VM commands were not submitted.".format(scope["guest"]["notSubmitted"]))
    scope["scanStatus"] = "interrupted" if stop.is_set() else "failed" if scope["errors"] else "complete"
    save_results(destination, rows, scope)
    return 130 if stop.is_set() else 1 if scope["errors"] else 0


def main(argv=None):
    parser = argparse.ArgumentParser(prog="azure-php-scout guest", description="Inspect PHP (or Windows TeamViewer) on VMs, including private VMs. Executes fixed scripts as root/SYSTEM through Azure Run Command.")
    selection = parser.add_mutually_exclusive_group(required=True)
    selection.add_argument("--vm-id", action="append", help="complete VM resource ID; repeat for up to 50 selected VMs")
    selection.add_argument("--subscription", help="inspect every VM in this one subscription UUID, with or without a public IP")
    selection.add_argument("--all-subscriptions", action="store_true", help="automatically discover all subscriptions available to Azure CLI and inspect their Windows/Linux VMs")
    selection.add_argument("--retry-from", help="retry only failed/timed-out/cancelled/unsubmitted VMs from a guest results CSV, without the 50-VM limit; preserves the original report")
    parser.add_argument("--inspect", choices=INSPECTIONS, default="php", help="software to inspect: php (Windows/Linux, default); teamviewer (Windows only; versions compared with TeamViewer bulletins); nemesiis (Windows only; IIS/.NET Framework build checked for CVE-2026-142748)")
    parser.add_argument("--no-exposure", action="store_true", help="skip the public IP / network security group exposure analysis")
    parser.add_argument("--guest-workers", type=int, default=5, help="VMs to inspect at the same time (1–20)")
    parser.add_argument("--guest-timeout", type=int, default=180, help="seconds to wait per VM (60–1800); remote scripts cannot be cancelled")
    parser.add_argument("--dry-run", action="store_true", help="read selected VM metadata and print the plan without executing guest commands")
    parser.add_argument("-o", "--output", default="guest-results.csv")
    args = parser.parse_args(argv)
    try:
        subscription = str(UUID(args.subscription)) if args.subscription else None
        ids = selected_vm_ids(args.vm_id) if args.vm_id else []
        if not 1 <= args.guest_workers <= 20:
            raise ValueError("Guest workers must be between 1 and 20")
        if not 60 <= args.guest_timeout <= 1800:
            raise ValueError("Guest timeout must be between 60 and 1800 seconds")
        destination = Path(args.output)
        if destination.suffix.lower() != ".csv":
            raise ValueError("Guest output must use a .csv filename")
        if args.dry_run:
            plan = []
            if args.retry_from:
                identifiers, metadata = retry_input(args.retry_from)
                print(json.dumps([dict(resourceId=value, previousStatus=metadata[value.casefold()]["guestStatus"],
                                       os=metadata[value.casefold()].get("os", "unknown")) for value in identifiers], indent=2))
                return 0
            if args.all_subscriptions:
                inventory = all_subscription_vms(runner=az_json)
                for vm in inventory["vms"]:
                    plan.append(dict(resourceId=vm["resourceId"], os=vm["os"], commandId=commands_for(args.inspect).get(vm["os"], ("unsupported",))[0]))
                print(json.dumps(dict(subscriptions=inventory["subscriptions"], errors=inventory["errors"], vms=plan), indent=2))
                return 1 if inventory["errors"] else 0
            if subscription:
                ids = [item["resourceId"] for item in subscription_vms(subscription, runner=az_json)]
            for resource_id in ids:
                vm = az_json(["vm", "show", "--ids", resource_id, "--subscription", resource_id.split('/')[2]])
                row = base_row(resource_id, vm)
                plan.append(dict(resourceId=resource_id, os=row["os"], commandId=commands_for(args.inspect).get(row["os"], ("unsupported",))[0]))
            print(json.dumps(plan, indent=2))
            return 0
        stop = threading.Event()
        previous = {}
        for sig in (signal.SIGINT, signal.SIGTERM):
            previous[sig] = signal.signal(sig, lambda *_args: stop.set())
        try:
            return run_guest(ids, destination, subscription=subscription, all_subscriptions=args.all_subscriptions, retry_from=args.retry_from, timeout=args.guest_timeout, stop=stop, inspection=args.inspect, workers=args.guest_workers, exposure=not args.no_exposure,
                             progress=lambda message: print(message, file=sys.stderr, flush=True))
        finally:
            for sig, handler in previous.items():
                signal.signal(sig, handler)
    except (RuntimeError, ValueError, OSError) as exc:
        parser.error(str(exc))
