# Azure PHP Scout

Find Azure services that may need a PHP, NGINX, TeamViewer or Windows/.NET security update. Azure PHP Scout
combines read-only Azure inventory, TCP/HTTP discovery, and source-linked PHP and
NGINX version assessment in a self-hosted dashboard and CLI.

[![CI](https://github.com/saeid-adz/azure-php-scout/actions/workflows/ci.yml/badge.svg)](https://github.com/saeid-adz/azure-php-scout/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

![Azure PHP Scout with synthetic findings](docs/dashboard.png)

## What it does

- Discovers VMs, App Services, deployment slots, and Static Web Apps across the
  enabled subscriptions visible to Azure CLI, including delegated subscriptions
  where access is available.
- Finds open VM ports and checks them for HTTP/HTTPS, including nonstandard ports.
  Managed applications are checked on their default/custom hostnames on 80/443.
- Identifies PHP/WordPress signatures and keeps runtime evidence separate from
  Azure configuration settings.
- Identifies NGINX and whether it negotiates HTTP/2, and checks it against the
  tracked NGINX HTTP/2 advisories. Choose PHP, NGINX, or both per scan.
- Prioritizes potentially affected PHP and NGINX versions, upstream end-of-life branches,
  and services whose runtime version needs verification.
- Runs scans in a persistent, cancellable queue with live coverage, history,
  isolated artifacts, and offline HTML/CSV/JSON exports.
- Optionally inspects TeamViewer versions on Windows VMs against TeamViewer's security bulletins, and
  checks Windows VMs for the NemesIIS (CVE-2026-142748) IIS/.NET Framework fix.
- Optionally inspects PHP inside Windows/Linux VMs across all accessible
  subscriptions, one selected subscription, or specific VMs, including
  private VMs, using fixed Azure Run Command scripts.

The bundled catalog tracks **CVE-2026-109618** and **CVE-2026-109619** (PHP core,
reviewed 21 October 2026) and **CVE-2026-123633** and **CVE-2026-123007** (NGINX
HTTP/2, reviewed 19 November 2026), and six TeamViewer Windows client bulletins from
TV-2026-1008 to TV-2026-1017, and **CVE-2026-142748** (NemesIIS, IIS/.NET Framework), all reviewed
9 December 2026. It is deliberately scoped to those advisories;
it is not a complete vulnerability database. A version match
is a triage finding. Verify the serving runtime, deployment conditions, package
build, and vendor backports before deciding a service's actual patch status.

## Quick start

Requirements: Python 3.11+; Azure CLI and its Resource Graph extension for live
Azure inventory. CSV/manual scans and the synthetic demo work without Azure CLI.

```sh
git clone https://github.com/saeid-adz/azure-php-scout.git
cd azure-php-scout
python3 -m venv .venv
. .venv/bin/activate
pip install .
azure-php-scout serve
```

On Windows, activate with `.venv\Scripts\Activate.ps1`.

Open **http://127.0.0.1:8000**, then obtain the service token in another terminal:

```sh
azure-php-scout token
```

Paste it into the sign-in form. The browser keeps it for the lifetime of its tab.
Use **Explore demo** to see synthetic findings without making network requests,
or **New scan** to choose Azure, individual targets, or an inventory CSV.

The service defaults to a local listener and stores its token, SQLite history,
and run artifacts in `.scout/`. `--data-dir` or `SCOUT_DATA_DIR` changes that folder.
Use the same directory for `serve` and `token`. Keep it private and backed up.

## Connect Azure

On the service host:

```sh
az login
az extension add --name resource-graph
```

The identity needs permission to read the selected resources, typically the
Reader role on the subscriptions being scanned. Resource Graph queries are
explicitly scoped, grouped by tenant, and paginated. The UI can list available
subscription IDs; leaving that selection empty includes all enabled subscriptions
visible to the CLI session.

Azure CLI credentials stay on the operator's host. The application does not ask
for Azure passwords in the browser. For a self-hosted worker in Azure with an
assigned managed identity, authenticate its CLI session with `az login --identity`
before scanning. See [deployment guidance](docs/DEPLOYMENT.md).

## CLI workflows

Discover Azure resources and scan common web ports:

```sh
azure-php-scout scan --azure -o results.csv
```

Scan the complete VM TCP range, then fingerprint open services:

```sh
azure-php-scout scan --azure --vm-ports all -o full-scan.csv
```

Full range means **1–65535 TCP ports per public VM address** and can take hours.
The default common profile contains 127 candidate ports. Both the terminal and
report show the selected scope; the common profile never claims full coverage.
App Service and Static Web App addresses are not subjected to fleet port sweeps.

```sh
# Restrict Azure scope; repeat --subscription for more IDs.
azure-php-scout scan --azure --subscription SUBSCRIPTION-ID --running-only

# A custom VM discovery range.
azure-php-scout scan --azure --vm-ports 80,443,3000-3010,8000-9000

# Choose the technology to check: php, nginx, or both (default).
azure-php-scout scan --azure --stack nginx

# A named website pinned to an IP, with explicit port checks.
azure-php-scout scan --ip 203.0.113.10 --host www.example.com --ports 80,443,8080,8443

# Import inventory; no Azure API access is required.
azure-php-scout scan -i inventory.csv --vm-ports web

# Validate scope without making endpoint connections.
azure-php-scout scan --azure --dry-run

# Re-assess existing scanner results offline.
azure-php-scout assess results.csv -o reviewed.csv

# Convert saved scanner results and adjacent coverage JSON to HTML.
azure-php-scout scan --report-from results.csv
```

`--dry-run --azure` still performs read-only Azure inventory, while omitting output
files and endpoint connections. CLI scans save their inventory beside the run's
working directory; each service run uses its own directory. No local inventory is
implicitly loaded into a new scan.

CSV inventories need `publicIp`, `ip`, or `hostname`. Optional fields such as
`subscription`, `vm`, `app`, `resourceGroup`, and `resourceType` preserve ownership.
A row containing both IP and hostname uses that IP with the hostname for HTTP Host
and TLS SNI. See [examples/inventory.csv](examples/inventory.csv). Explicit targets
and `-i` inputs can be repeated.

Control work with `--workers`, `--timeout`, `--port-workers`, `--port-rate`, and
`--port-timeout`. Pending HTTP work and TCP sockets are bounded. Redirects stay on
the original connect address; new DNS hostnames change Host/SNI. Redirects to a
different literal IP or an unselected port are recorded instead of followed.

## Inspect PHP inside Windows and Linux VMs

To continue after an interrupted scan or expired Azure sign-in, run `az login`
on the service host, select the previous run in the dashboard, and click
**Retry remaining VMs**. The new run targets only failed, timed-out, cancelled, and
unsubmitted VMs, without a 50-VM limit. Successful, incomplete-but-inspected, and
skipped VMs are excluded; the original report stays unchanged. The retry has its
own report. Review Azure before retrying timeouts because an accepted command
may still be running. Expired/interactive-sign-in errors now stop further guest
submissions and preserve the rest as unsubmitted, ready for another retry.

The dashboard shows the current VM, inspection phase, and seconds spent in that
phase. Local Azure CLI timeout/cancellation cleanup also stops launcher children
and has bounded waits, so an inherited output pipe cannot freeze the next VM.
The Run Command wait and metadata requests have separate time limits; stopping
the local CLI does not cancel a script already accepted by Azure.

```sh
az login
azure-php-scout guest --retry-from previous-results.csv --dry-run
azure-php-scout guest --retry-from previous-results.csv -o retried-results.csv
```

In **New scan**, select **VM guest inspection (Windows / Linux)**, then **All
accessible subscriptions (automatic)**. Start the inspection without entering
subscription or VM IDs. The service refreshes the host Azure CLI account's
subscriptions, discovers VMs across tenants, and runs the fixed inspection scripts.
Windows and Linux VMs with or without public IPs are included, with no 50-VM limit.
One HTML report combines findings and coverage by subscription, including empty,
disabled, inaccessible, and partially inspected subscriptions. A failure in one
subscription or VM does not stop the rest.

You can also choose **All VMs in one subscription** and select or paste one
subscription ID. Previewing the VM inventory and reviewing both bundled scripts
is optional; neither step is required to start an automated scan.

For a smaller scope, choose **Selected VM resource IDs** and browse or paste up to
50 IDs. Normal external scans never submit guest commands automatically.

```sh
# Automatically discover and inspect all accessible subscriptions; create one report.
azure-php-scout guest --all-subscriptions -o account-php.csv

# Preview subscription coverage and the command plan without executing guest scripts.
azure-php-scout guest --all-subscriptions --dry-run

# Discover all VMs in one subscription and preview the command plan.
azure-php-scout guest --subscription SUBSCRIPTION-ID --dry-run

# Inspect the subscription and create subscription-php.html, .csv and .coverage.json.
azure-php-scout guest --subscription SUBSCRIPTION-ID -o subscription-php.csv

# Preview a selected VM without submitting a guest command.
azure-php-scout guest --vm-id /subscriptions/SUBSCRIPTION-ID/resourceGroups/MY-RG/providers/Microsoft.Compute/virtualMachines/MY-VM --dry-run

# Inspect a selected VM; repeat --vm-id to include Windows and Linux VMs together.
azure-php-scout guest --vm-id /subscriptions/SUBSCRIPTION-ID/resourceGroups/MY-RG/providers/Microsoft.Compute/virtualMachines/MY-VM -o guest-results.csv
```

This is a separate, opt-in execution mode. Azure Run Command executes the fixed
inspection scripts as **root on Linux / SYSTEM on Windows**. The scripts do not
install packages or change application configuration; Azure still creates Run
Command agent/extension artifacts and logs. The identity needs Run Command
permission in addition to read access; **Reader alone is insufficient**.

Linux inspection checks common PHP/FPM/CGI binary paths, Debian/RPM core packages,
and PHP process presence. Windows checks common PHP locations, running PHP process
paths, and IIS FastCGI mappings, reading executable version metadata without
executing `php.exe`. Guest evidence is labeled separately from HTTP evidence.
Installed package/file versions do not prove which runtime is executing web
requests, and vendor backports require verification.

Private VMs need a running, ready Azure VM Agent and its outbound connectivity;
they do not need a public IP, SSH, or RDP. VMs are inspected sequentially. Stopping
a run prevents further submissions and stops waiting, but **cannot cancel a guest
script already submitted to Azure**. Timeouts and incomplete output remain visible.
See [guest inspection and permissions](docs/GUEST-INSPECTION.md) for limits,
supported locations, and the exact authorization required.

## Check TeamViewer on Windows VMs

`--inspect teamviewer` (or **Software to inspect → TeamViewer** in the dashboard's VM guest
inspection) finds TeamViewer on Windows VMs and compares each version with the fixed release
in TeamViewer's security bulletins, including the critical TV-2026-1017 (CVE-2026-125690,
CVSS 10.0). The fixed Windows versions are 15.84.7, 15.64.12 (Windows 7/8), 14.7.48883 and
13.2.36233.

```sh
# Every accessible subscription; Linux VMs are skipped without any Azure calls.
azure-php-scout guest --all-subscriptions --inspect teamviewer -o teamviewer.csv

# Preview the plan, or inspect one selected VM.
azure-php-scout guest --all-subscriptions --inspect teamviewer --dry-run
azure-php-scout guest --vm-id /subscriptions/SUB/resourceGroups/RG/providers/Microsoft.Compute/virtualMachines/VM --inspect teamviewer
```

The fixed script reads installer records, the TeamViewer service/process paths and file version
metadata; it never starts or changes TeamViewer. Like PHP guest inspection it runs through Azure
Run Command as SYSTEM and needs Run Command permission. Portable/Quick Support copies in user
folders, per-user installs and Remote Management add-on components are not inventoried, and an
installed file version does not prove the version currently running, so "not found" is not proof
of absence. A version below the fixed release is reported as *potentially affected*: TV-2026-1017
publishes no affected range, so the whole branch below its fix is treated as affected. Update
TeamViewer, or remove it from VMs that do not need remote support. See
[docs/ADVISORIES.md](docs/ADVISORIES.md). Choose one software item (PHP, TeamViewer or NemesIIS) per guest scan.

## Check NemesIIS (CVE-2026-142748) on Windows VMs

`--inspect nemesiis` (or **Software to inspect → NemesIIS** in the dashboard) checks whether a
Windows VM has the December 2026 fix for CVE-2026-142748, the pre-authentication remote code
execution flaw in ASP.NET on .NET Framework 3.5 and 4.6.2–4.8.1 that IIS-hosted applications
(including Exchange, SharePoint and RD Web Access) inherit. It needs no IIS knowledge of your
applications: the fixed script reads the `System.Web.dll` build in the default .NET Framework
folders, the .NET 4.x registry release and whether IIS (W3SVC) is running, then compares the build
with the fixed builds (4.7.4152.0, 4.8.4813.0, 4.8.9366.0 and the matching 2.0.50727.x builds).

```sh
azure-php-scout guest --all-subscriptions --inspect nemesiis -o nemesiis.csv
```

A build below the fixed build is *potentially affected*: critical when IIS is running with ASP.NET
registered, medium when IIS runs without an ASP.NET module, high when it is stopped or unknown,
medium when IIS was not observed. The scan also records IIS bindings and listening ports, a pending
reboot and the installed fix KBs, and every guest scan marks VMs with a public IP and inbound NSG
rules as **Internet-exposed** (configuration analysis; `--no-exposure` skips it). Install the December 2026 .NET Framework
update and reboot. Windows Server 2012/2012 R2 are reported as exploitable by the researchers but
had no update in the sources reviewed, so they are flagged for upgrade. The script never loads or
changes ASP.NET assemblies; it does not inspect individual application code. **Verify the fixed builds against Microsoft's
advisory**: they come from vendor write-ups (Aikido, Rapid7, Tenable), and the mapping to the
`System.Web.dll` file version is inferred. Azure
App Service on Windows is patched by the platform and is not scanned this way; custom Windows
containers and VMs are your responsibility. Choose one software item per guest scan.

## Docker

The image includes Azure CLI and Resource Graph, runs as a non-root user, and uses
`/data` for persistent state. Generate an API token and start the local Compose
service:

```sh
python3 -c "import secrets; print('SCOUT_API_TOKEN=' + secrets.token_urlsafe(32))" > .env
docker compose up --build -d
```

Open http://127.0.0.1:8000 and sign in with the token from `.env`. To authenticate
Azure CLI inside the container:

```sh
docker compose exec scout az login --use-device-code
```

Use `az login --identity` in an Azure environment configured for managed identity.
The named volume persists CLI state and scan history. `docker compose down` stops
the service; deleting the volume also deletes its saved data.

For remote hosting, set a random `SCOUT_API_TOKEN`, set `SCOUT_ALLOWED_HOSTS` to the
service hostname, and place the service behind TLS and a restricted ingress. The
built-in token is a single-operator credential. This release is not a multi-tenant
SaaS platform. Run **one service worker per data directory**.

## Understanding findings

| Assessment | Meaning | Action |
| --- | --- | --- |
| Potentially affected | Observed upstream version matches a tracked CVE range. | Verify package/backports and update the serving runtime. |
| Upstream end of life | Branch is outside recorded upstream security support. | Upgrade or verify an appropriate vendor support arrangement. |
| Verify runtime version | PHP/WordPress evidence lacks a complete, unambiguous runtime version, or branch coverage is unavailable. | Confirm the runtime serving traffic and its build. |
| Configuration only | Azure exposes PHP configuration without runtime version evidence. | Check whether the setting is used by the deployed app. |
| Outside tracked ranges | Observed version does not match this catalog's ranges. | Continue checking vendor advisories; this is not a clean bill of health. |
| Undetermined | Evidence is insufficient to assess a PHP runtime. | Investigate as needed; absence of a signature does not prove absence of PHP. |

The reviewed upstream fixed releases for both bundled CVEs are **8.2.35**,
**8.3.36**, **8.4.27**, and **8.5.12**. Version comparisons are branch-specific;
prereleases do not count as the stable fixed release. Distribution and LTS vendors
may ship backported fixes under older upstream version numbers. Older branches
are flagged for support/vendor verification rather than asserting identical
exploitability for every historical PHP release.

Updating an application or WordPress does not establish that its underlying PHP
runtime is patched. Apply the appropriate PHP package/image/platform update,
restart or redeploy serving workers, and verify the runtime handling web requests.
The app provides guidance and official links; it does not run remediation commands.

Sources: [PHP security announcement](https://www.php.net/archive/2026.php#2026-10-21-5),
[OOM corruption advisory](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w),
[stale global state advisory](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp),
[PHP support lifecycle](https://www.php.net/supported-versions.php).

## NGINX HTTP/2 checks

`--stack` (or the dashboard's **Technology to check** menu, or `"stack"` in the API) selects
`php`, `nginx`, or `both` (default). NGINX is identified from the `Server` header or the
default error page; OpenResty is reported as a probable NGINX without a version. For TLS
endpoints one extra ALPN handshake records whether HTTP/2 is negotiated; no HTTP/2 frames
or exploit traffic are sent. Findings compare the version with CVE-2026-123633 and
CVE-2026-123007 (see [docs/ADVISORIES.md](docs/ADVISORIES.md)). Hidden versions
(`server_tokens off`), distribution backports, plain-HTTP/h2c listeners and HTTP/2 on other
ports cannot be confirmed from the outside and are reported as verification tasks. VM guest
inspection remains PHP-only.

## Coverage and limits

- This is an external scan of directly attached VM public IPs and managed app
  hostnames. Private/NAT-only VMs appear as skipped. Supply a reachable target and
  run from an appropriate network to assess internal services.
- Azure access failures, expired tenant sessions, skipped resources, TCP timeouts,
  and selected ranges remain visible. A timeout is not proof a port is closed.
- Name-based virtual hosts and hidden runtime headers limit fingerprinting. Known
  hostnames improve coverage. Static exports/CDNs can retain WordPress markers.
- WordPress implies possible PHP use, while configured PHP values remain separate.
  The scanner does not derive PHP versions from WordPress or plugin asset versions.
- Static Web App default/custom production hostnames and App Service slots are
  included when returned by Resource Graph. Static preview environments are not
  separately enumerated. DNS/ingress can route outside the Azure resource itself.
- The probe uses HTTP GETs for `/` and limited WordPress discovery paths. It does
  not send exploit payloads, crawl arbitrary pages, or request PHP diagnostics.
- TLS certificate checks default off for bare IP/self-signed endpoints; use
  `--verify-tls` when trusted certificate matching is required. The scan does not
  assess TLS security. Response and decompression limits are 300 KB.
- Assessment reflects the bundled reviewed catalog, not a continuously updated
  vulnerability feed. See [advisory maintenance](docs/ADVISORIES.md).

## Development and community

```sh
pip install -e '.[dev]'
python -m pytest -q
python -m build
```

Tests use synthetic Azure records and local TCP/HTTP/HTTPS fixtures. CI also builds
the container. Neither automatically scans a developer's Azure estate. Review
[CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md),
[API documentation](docs/API.md), and [architecture](docs/ARCHITECTURE.md).

Please keep real inventories, report files, credentials, and tenant identifiers
out of issues and pull requests. The repository contains only synthetic examples.
Licensed under [MIT](LICENSE).
