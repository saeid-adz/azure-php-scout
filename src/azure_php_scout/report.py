"""Render scan results as a standalone, offline HTML report (standard library only)."""
from collections import Counter
from datetime import datetime, timezone
from html import escape
from pathlib import Path
from string import Template
import tempfile
from urllib.parse import urlsplit
from .advisories import assess_nemesiis, assess_nginx, assess_teamviewer, assess, enrich, catalog
from .snapshots import replace_snapshot

CONTROL_ESCAPES = {code: "\\x{:02x}".format(code) for code in range(32) if code not in (9, 10, 13)}
RESOURCE_LABELS = {"vm": "Virtual machine", "appservice": "App Service", "staticwebapp": "Static Web App", "target": "Manual target"}


def clean_text(value):
    """Keep binary protocol errors readable and compatible with CSV/HTML parsers."""
    return str(value if value is not None else "").translate(CONTROL_ESCAPES)


def csv_cell(value):
    if isinstance(value, str):
        value = clean_text(value)
        if value.lstrip(" \t\r\n").startswith(("=", "+", "-", "@")):
            return "'" + value
    return value


def text(value):
    return escape(clean_text(value), quote=True)


def endpoint_key(row):
    if row.get("evidenceSource") == "guest":
        return ("guest", str(row.get("resourceId", "")).casefold(), str(row.get("guestSource", "")),
                str(row.get("guestPath") or row.get("guestPackage") or ""), str(row.get("phpVersion", "")))
    return tuple(str(row.get(key, "")) for key in ("target", "hostname", "port"))


def safe_link(url, label=None):
    """CSV imports and scanned content must never become executable HTML or URLs."""
    url = str(url or "")
    try:
        parts = urlsplit(url)
        valid = (parts.scheme in ("http", "https") and parts.hostname
                 and parts.username is None and parts.password is None
                 and not any(ord(char) < 32 for char in url))
    except ValueError:
        valid = False
    label = text(label or url or "—")
    return ('<a href="{}" target="_blank" rel="noopener noreferrer">{}</a>'.format(text(url), label)
            if valid else label)


def badge(state, version=""):
    state = state if state in ("yes", "probable") else "unknown"
    label = {"yes": "Detected", "probable": "Probable", "unknown": "Unknown"}[state]
    return '<span class="badge {}">{}</span>{}'.format(
        state, label, '<span class="version">{}</span>'.format(text(version)) if version else "")


def result_row(row):
    assessment = assess(row)
    customer = row.get("subscription") or "Unassigned"
    asset = row.get("vm") or row.get("app") or row.get("hostname") or row.get("target") or "—"
    resource_type = row.get("resourceType") or ("vm" if row.get("vm") else "appservice" if row.get("app") else "target")
    php = row.get("php") if row.get("php") in ("yes", "probable") else "unknown"
    wp = row.get("wordpress") if row.get("wordpress") in ("yes", "probable") else "unknown"
    nginx = row.get("nginx") if row.get("nginx") in ("yes", "probable") else "unknown"
    nginx_assessment = assess_nginx(row)
    teamviewer = row.get("teamviewer") if row.get("teamviewer") in ("yes", "probable") else "unknown"
    teamviewer_assessment = assess_teamviewer(row)
    teamviewer_only = row.get("stack") in ("teamviewer", "nemesiis")
    nemesiis = row.get("nemesiis") if row.get("nemesiis") in ("yes", "probable") else "unknown"
    nemesiis_assessment = assess_nemesiis(row)
    reachable = "yes" if row.get("reachable") == "yes" else "no"
    rank = 0 if "yes" in (php, wp, nginx, teamviewer, nemesiis) else 1 if "probable" in (php, wp, nginx, teamviewer, nemesiis) else 2 if reachable == "yes" else 3
    details = []
    for label, key in (("Page title", "title"), ("Server", "server"), ("Resource group", "resourceGroup"),
                       ("OS", "os"), ("Inventory state", "powerState"), ("App state", "state"),
                       ("Configured runtime", "configuredRuntime"), ("Configured PHP", "configuredPhpVersion"),
                       ("Inventory note", "inventoryNote"), ("Requests", "requests"), ("Resource ID", "resourceId"),
                       ("Public network access", "publicNetworkAccess"), ("TCP open", "tcpOpen"), ("Protocol", "service"), ("HTTP/2 negotiated", "http2"), ("VM resource ID", "vmId")):
        if row.get(key) not in (None, ""):
            details.append('<dt>{}</dt><dd>{}</dd>'.format(label, text(row[key])))
    for label, key in (("Network exposure", "exposure"), ("Public IP", "publicIps"), ("Ports allowed from Internet", "exposedPorts"), ("Ports allowed from specific sources", "restrictedPorts"),
                       ("Exposure basis", "exposureBasis"), ("ASP.NET registered", "aspnetEnabled"), ("IIS bindings", "iisBindings"), ("App pools (managed/total)", "appPools"),
                       ("Pending reboot", "pendingReboot"), ("Fix KBs installed", "fixKbsInstalled")):
        if row.get(key):
            details.append('<dt>{}</dt><dd>{}</dd>'.format(label, text(row[key])))
    for label, key in (("Evidence source", "evidenceSource"), ("Guest status", "guestStatus"),
                       ("Installation path", "guestPath"), ("Package", "guestPackage"),
                       ("Vendor package version", "guestPackageVersion"), ({"teamviewer": "TeamViewer process observed", "nemesiis": "IIS state"}.get(row.get("stack"), "PHP process observed"), "iisState" if row.get("stack") == "nemesiis" else "guestProcessObserved"),
                       ("Guest coverage", "guestCoverage"), ("Inspection script SHA-256", "guestScriptSha256")):
        if row.get(key):
            details.append('<dt>{}</dt><dd>{}</dd>'.format(label, text(row[key])))
    details.append('<dt>Initial URL</dt><dd>{}</dd>'.format(safe_link(row.get("url"))))
    if row.get("finalUrl"):
        details.append('<dt>Final URL</dt><dd>{}</dd>'.format(safe_link(row["finalUrl"])))
    evidence = row.get("evidence") or "No PHP or WordPress signature found."
    note = '<h4>Notes</h4><p>{}</p>'.format(text(row["note"])) if row.get("note") else ""
    http = '<span class="http-code">{}</span><small>Responded</small>'.format(text(row.get("httpStatus") or "—"))
    if reachable == "no":
        http = '<span class="offline">{}</span>'.format("Open TCP / no HTTP" if row.get("tcpOpen") == "yes" else "No response")
    guest = row.get("evidenceSource") == "guest"
    if guest:
        http = '<span class="http-code">Guest inspection</span><small>{}</small>'.format(text(row.get("guestStatus")))
    endpoint = row.get("finalUrl") or row.get("url")
    label = row.get("hostname") or row.get("target") or "—"
    return '''<tr class="result" data-customer="{customer}" data-php="{php}" data-wp="{wp}" data-nginx="{nginx}" data-teamviewer="{teamviewer}" data-nemesiis="{nemesiis}"
 data-reachable="{reachable}" data-rank="{rank}" data-target="{target}" data-port="{port}" data-resource="{resource_type}" data-guest-status="{guest_status}">
 <td><strong>{customer}</strong><small>{asset}</small><small>{resource_label}</small></td>
 <td class="endpoint">{link}<small>{endpoint_detail}</small></td>
 <td>{http}</td><td>{php_badge}</td><td>{wp_badge}</td><td>{nginx_badge}</td><td>{teamviewer_badge}</td><td>{nemesiis_badge}</td><td>{risk}{nginx_risk}{teamviewer_risk}{nemesiis_risk}</td>
 <td><details><summary>View details</summary><div class="detail-content"><dl>{details}</dl>
 <h4>Detection evidence</h4><p>{evidence}</p>{php_section}{advisories}{nginx_section}{teamviewer_section}{nemesiis_section}{note}</div></details></td></tr>'''.format(
        customer=text(customer), asset=text(asset), php=php, wp=wp, nginx=nginx, nginx_badge=badge(nginx, row.get("nginxVersion")),
        nemesiis=nemesiis, nemesiis_badge=badge(nemesiis, row.get("systemWebVersion") or row.get("systemWeb2Version")),
        nemesiis_risk=('<span class="risk {}">NemesIIS {}</span>'.format(text(nemesiis_assessment["nemesiisRiskLevel"]), text(nemesiis_assessment["nemesiisAssessment"].replace("_", " ")))
                       if nemesiis != "unknown" else ""),
        nemesiis_section=('<h4>NemesIIS assessment (CVE-2026-142748)</h4><p>{}</p><p>{}</p>{}'.format(
            text(nemesiis_assessment["nemesiisBasis"]), text(nemesiis_assessment["nemesiisRemediation"]),
            "".join('<p>{} · fixed build {}</p>'.format(safe_link(item["url"], item["id"]), text(item["fixedVersion"])) for item in nemesiis_assessment["matches"])) if nemesiis != "unknown" else ""),
        teamviewer=teamviewer, teamviewer_badge=badge(teamviewer, row.get("teamviewerVersion")),
        teamviewer_risk=('<span class="risk {}">TeamViewer {}</span>'.format(text(teamviewer_assessment["teamviewerRiskLevel"]), text(teamviewer_assessment["teamviewerAssessment"].replace("_", " ")))
                         if teamviewer != "unknown" else ""),
        teamviewer_section=('<h4>TeamViewer assessment</h4><p>{}</p><p>{}</p>{}{}'.format(
            text(teamviewer_assessment["teamviewerBasis"]), text(teamviewer_assessment["teamviewerRemediation"]),
            '<p>CVEs: {}</p>'.format(text(teamviewer_assessment["teamviewerCves"])) if teamviewer_assessment["teamviewerCves"] else "",
            "".join('<p>{} · fixed in {}</p>'.format(safe_link(item["url"], item["id"]), text(item["fixedVersion"])) for item in teamviewer_assessment["matches"])) if teamviewer != "unknown" else ""),
        nginx_risk=('<span class="risk {}">nginx {}</span>'.format(text(nginx_assessment["nginxRiskLevel"]), text(nginx_assessment["nginxAssessment"].replace("_", " ")))
                    if nginx != "unknown" else ""),
        nginx_section=('<h4>NGINX assessment</h4><p>{}</p><p>{}</p>{}'.format(
            text(nginx_assessment["nginxBasis"]), text(nginx_assessment["nginxRemediation"]),
            "".join('<p>{}</p>'.format(safe_link(item["url"], item["id"])) for item in nginx_assessment["matches"])) if nginx != "unknown" else ""), reachable=reachable,
        rank=rank, target=text(row.get("target")), port=text(row.get("port")), guest_status=text(row.get("guestStatus", "")),
        link=safe_link(endpoint, label), http=http, php_badge=badge(php, row.get("phpVersion")),
        endpoint_detail=text((row.get("guestPath") or row.get("guestPackage") or "Azure VM Agent; no HTTP check") if guest else
                             "{} · port {}".format(row.get("target", ""), row.get("port", ""))),
        wp_badge=badge(wp, row.get("wordpressVersion")), details="".join(details),
        evidence=text(evidence), note=note, resource_type=text(resource_type),
        resource_label=text(RESOURCE_LABELS.get(resource_type, resource_type)),
        risk=('' if teamviewer_only else '<span class="risk {}">{}</span>'.format(text(assessment["riskLevel"]), text(assessment["assessment"].replace("_", " ")))),
        php_section=("" if teamviewer_only else '<h4>Version assessment</h4><p>{}</p><h4>Recommended action</h4><p>{}</p>'.format(
            text(assessment["assessmentBasis"]), text(assessment["remediation"]))),
        advisories="".join('<p>{}</p>'.format(safe_link(item["url"], item["id"])) for item in assessment["matches"]))


def coverage_html(scope):
    if not scope:
        return ""
    items = []
    counts = scope.get("resources", {})
    items.append('<p><strong>Inventory:</strong> {} · {} subscriptions · {} VMs · {} App Services/slots · {} Static Web Apps</p>'.format(
        text(scope.get("source", "Saved inventory")), text(scope.get("subscriptions", "—")),
        text(counts.get("vm", "—")), text(counts.get("appservice", "—")), text(counts.get("staticwebapp", "—"))))
    guest = scope.get("scanType") == "guest"
    if guest:
        info = scope.get("guest", {})
        if info.get("scope") == "retry":
            items.append('<p><strong>Retry inspection:</strong> {} failed, timed-out, cancelled, or unsubmitted VMs from {}. {} other VMs are excluded. This report contains only the retry results; the original report is preserved.</p>'.format(
                text(info.get("requested", 0)), text(info.get("retrySource")), text(info.get("retryExcluded", 0))))
        if info.get("scope") == "all_subscriptions":
            items.append('<p><strong>Subscription scope:</strong> All accessible subscriptions discovered automatically from the host Azure CLI account · discovery {}</p>'.format(text(info.get("discoveryStatus"))))
            subscriptions = info.get("subscriptionResults", [])
            if subscriptions:
                records = []
                for subscription in subscriptions:
                    records.append('<tr><td><strong>{}</strong><small>{}</small><small>Tenant {}</small></td><td>{}<small>{}</small></td><td>{}</td><td>{}</td><td>{}</td><td>{}</td><td>{}</td></tr>'.format(
                        text(subscription.get("name")), text(subscription.get("id")), text(subscription.get("tenantId")),
                        text(subscription.get("discoveryStatus")), text(subscription.get("error", "")),
                        *(text(subscription.get(key, 0)) for key in ("requested", "checked", "failed", "skipped", "notSubmitted"))))
                items.append('<details class="coverage-details" open><summary>Coverage by subscription ({} subscriptions)</summary><div class="table-wrap"><table aria-label="Subscription coverage"><thead><tr><th>Subscription</th><th>Discovery</th><th>VMs</th><th>Checked</th><th>Failed</th><th>Skipped</th><th>Not submitted</th></tr></thead><tbody>{}</tbody></table></div></details>'.format(len(subscriptions), "".join(records)))
        if info.get("scope") == "subscription":
            items.append('<p><strong>Subscription scope:</strong> {} ({}) · all VMs, public and private · discovery {}</p>'.format(
                text(info.get("subscriptionName") or info.get("subscriptionId")), text(info.get("subscriptionId")),
                text(info.get("discoveryStatus", "unknown"))))
            if info.get("discoveryStatus") == "complete" and not info.get("requested"):
                items.append('<p>No VMs were returned for the selected subscription by Azure Resource Graph.</p>')
        items.append('<p><strong>Guest inspection:</strong> {} / {} VMs checked · {} failed · {} skipped. Includes private VMs; no public endpoint is required.</p>'.format(
            info.get("checked", 0), info.get("requested", 0), info.get("failed", 0), info.get("skipped", 0)))
        if info.get("notSubmitted"):
            items.append('<p>{} VMs were not submitted because the scan stopped; their rows remain in this report.</p>'.format(info["notSubmitted"]))
        items.append('<p>Fixed scripts run through Azure Run Command as root/SYSTEM. Installed disk/package versions are separate from HTTP runtime evidence. No software is installed or reconfigured by these scripts.</p>')
        if scope.get("remoteMayContinue"):
            items.append('<div class="coverage-warning">A submitted guest script may still be running in Azure. Stopping this scan cannot cancel Azure Action Run Command; check Azure before retrying.</div>')
    else:
        items.append('<p><strong>Scan scope:</strong> {} · {} VM IPs · managed web ports {}{}</p>'.format(
        text(scope.get("vmPortScope", "—")), text(scope.get("vmAddresses", "—")),
        text(", ".join(map(str, scope.get("appPorts", [])))), " · running resources only" if scope.get("runningOnly") else ""))
    tcp = scope.get("tcp") or {}
    if tcp:
        items.append('<p><strong>TCP discovery:</strong> {:,} / {:,} completed · {:,} open · {:,} refused · {:,} filtered/timed out · {:,} errors</p>'.format(
            tcp.get("checked", 0), tcp.get("total", 0), tcp.get("open", 0), tcp.get("closed", 0), tcp.get("timedOut", 0), tcp.get("errors", 0)))
    elif not guest:
        items.append('<p>TCP discovery has not completed any checks in this report snapshot.</p>')
    errors = scope.get("errors") or []
    if errors:
        items.append('<div class="coverage-warning"><strong>Incomplete coverage — {} issue(s)</strong><ul>{}</ul></div>'.format(
            len(errors), "".join('<li>{}</li>'.format(text(error)) for error in errors)))
    skipped = scope.get("skipped") or []
    if skipped:
        items.append('<details class="coverage-details"><summary>{} {}</summary><ul>{}</ul></details>'.format(
            len(skipped), "VMs skipped during guest inspection" if guest else "resources without a scannable public endpoint", "".join('<li><strong>{} / {}</strong> — {}</li>'.format(text(item.get("subscription", "")),
                text(item.get("vm") or item.get("app") or item.get("resourceId", "")), text(item.get("reason", ""))) for item in skipped)))
    if not guest:
        items.append('<p class="count">Only TCP connections that open are tested for HTTP/HTTPS during VM discovery. A timeout does not prove a port is closed. Private/NAT-only VMs need a reachable address or an internal scan location.</p>')
    return '<section class="coverage" aria-label="Inventory and port coverage"><h2>Inventory &amp; scan coverage</h2>{}</section>'.format("".join(items))


def write_html_report(path, rows, *, status="complete", expected=None, scope=None):
    """Atomically replace the report, preserving the previous snapshot on write failure."""
    rows = [enrich(row) for row in rows]
    unique = {endpoint_key(row): row for row in rows}
    total = len(unique)
    expected = total if expected is None else expected
    responded = sum(row.get("reachable") == "yes" for row in unique.values())
    php = Counter(row.get("php") for row in unique.values())
    wp = Counter(row.get("wordpress") for row in unique.values())
    nginx = Counter(row.get("nginx") for row in unique.values())
    teamviewer = Counter(row.get("teamviewer") for row in unique.values())
    nemesiis = Counter(row.get("nemesiis") for row in unique.values())
    customers = sorted({row.get("subscription") or "Unassigned" for row in rows}, key=str.casefold)
    labels = {"complete": "Scan complete", "imported": "Imported CSV results",
              "running": "Scan in progress", "interrupted": "Scan interrupted", "failed": "Scan incomplete"}
    if status not in labels:
        raise ValueError("invalid report status")
    timestamp = datetime.now(timezone.utc).isoformat(timespec="seconds")
    values = dict(
        status=status, status_label=labels[status], timestamp=text(timestamp),
        total=total, expected=expected, responded=responded, unavailable=total - responded,
        php_count=php["yes"] + php["probable"], php_yes=php["yes"], php_probable=php["probable"],
        wp_count=wp["yes"] + wp["probable"], wp_yes=wp["yes"], wp_probable=wp["probable"],
        nginx_count=nginx["yes"] + nginx["probable"], nginx_yes=nginx["yes"], nginx_probable=nginx["probable"],
        nginx_potential=sum(row.get("nginxAssessment") == "potentially_affected" for row in unique.values()),
        teamviewer_count=teamviewer["yes"] + teamviewer["probable"], teamviewer_yes=teamviewer["yes"], teamviewer_probable=teamviewer["probable"],
        teamviewer_potential=sum(row.get("teamviewerAssessment") == "potentially_affected" for row in unique.values()),
        nemesiis_count=nemesiis["yes"] + nemesiis["probable"],
        nemesiis_potential=sum(row.get("nemesiisAssessment") == "potentially_affected" for row in unique.values()),
        nemesiis_advisory_date=text(catalog()["nemesiis"]["reviewed_at"]),
        teamviewer_advisory_date=text(catalog()["teamviewer"]["reviewed_at"]),
        nginx_advisory_date=text(catalog()["nginx"]["reviewed_at"]),
        row_count=len(rows),
        progress=round(100 * total / expected) if expected else 0,
        customer_options="".join('<option value="{0}">{0}</option>'.format(text(customer)) for customer in customers),
        rows="\n".join(result_row(row) for row in sorted(rows, key=lambda row: (
            0 if "yes" in (row.get("wordpress"), row.get("php"), row.get("nginx"), row.get("teamviewer"), row.get("nemesiis")) else
            1 if "probable" in (row.get("wordpress"), row.get("php"), row.get("nginx"), row.get("teamviewer"), row.get("nemesiis")) else
            2 if row.get("reachable") == "yes" else 3,
            str(row.get("subscription", "")).casefold(), endpoint_key(row)))),
        empty_hidden=" hidden" if rows else "",
        coverage=coverage_html(scope),
        potential_count=sum(row.get("assessment") == "potentially_affected" for row in unique.values()),
        advisory_date=text(catalog()["reviewed_at"]),
        result_unit="guest records" if scope and scope.get("scanType") == "guest" else "endpoints",
        result_label="Guest evidence" if scope and scope.get("scanType") == "guest" else "Endpoints scanned",
        connection_label="VMs inspected" if scope and scope.get("scanType") == "guest" else "HTTP responses",
        connection_count=scope.get("guest", {}).get("checked", 0) if scope and scope.get("scanType") == "guest" else responded,
        connection_detail=("{} selected VMs".format(scope.get("guest", {}).get("requested", 0)) if scope and scope.get("scanType") == "guest"
                           else "{} without a response".format(total - responded)),
        connection_header="Check" if scope and scope.get("scanType") == "guest" else "HTTP",
        connection_filter_label="Guest status" if scope and scope.get("scanType") == "guest" else "Connection",
        connection_options=('<option value="">All guest checks</option><option value="inspected">Inspected</option><option value="uninspected">Not inspected</option>'
                            if scope and scope.get("scanType") == "guest" else
                            '<option value="">All endpoints</option><option value="yes">Responded</option><option value="no">No response</option>'),
    )
    template = Template(Path(__file__).with_name("report-template.html").read_text(encoding="utf-8"))
    html = template.substitute(values)
    path = Path(path)
    temporary_path = None
    try:
        with tempfile.NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent,
                                         prefix="." + path.name, suffix=".tmp", delete=False) as output:
            temporary_path = Path(output.name)
            output.write(html)
        replace_snapshot(temporary_path, path)
    finally:
        if temporary_path is not None:
            temporary_path.unlink(missing_ok=True)
