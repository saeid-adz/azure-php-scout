# Reviewed PHP advisory rules

The bundled catalog is `src/azure_php_scout/data/advisories.json`, reviewed on
2026-10-21. It currently covers two PHP core advisories:

- [CVE-2026-109618](https://github.com/php/php-src/security/advisories/GHSA-w8hw-w9fx-j79w)
- [CVE-2026-109619](https://github.com/php/php-src/security/advisories/GHSA-6wmf-4rv5-p3rp)

Both have upstream fixes in 8.2.35, 8.3.36, 8.4.27, and 8.5.12. The catalog maps
**each branch to its fixed release**. A version on 8.2 is compared only to the 8.2
threshold. A release candidate at the threshold remains earlier than the stable
fix. Partial version strings and conflicting header versions require verification.

Older branches are flagged for upstream support/vendor verification. Upstream
provided source backports for some older branches; those do not restore upstream
support. Distribution and LTS packages can carry security fixes under an older
version number. An HTTP header cannot establish that package/build status.

The reviewed lifecycle table stores active/security end dates. The service compares
them to assessment time and reports the catalog review date. Future/unlisted
branches have unknown advisory coverage and are not labeled safe. The catalog is
a source-controlled snapshot and is not automatically synchronized with every CVE.
Historical assessment dates before the catalog review date require verification;
the snapshot cannot reconstruct the advisory or support knowledge available then.

To add or revise a rule, submit a PR with:

1. Primary maintainer/vendor advisory URLs and a review date.
2. A separate fixed threshold for each supported affected branch.
3. Documented uncertainty for older branches, vendor packages, and configuration.
4. Tests just below/at/above each fix, plus prereleases, incomplete versions,
   conflicting versions, and backport suffixes.
5. Updated scope wording, docs, and UI catalog count if the tracked set changes.

The service never sends an exploit to confirm a CVE. Use the official
[PHP announcement](https://www.php.net/archive/2026.php#2026-10-21-5) and the advisory
links for operational remediation and configuration guidance.

## NGINX HTTP/2 advisories

The `nginx` section of the catalog (reviewed 2026-11-19) covers two critical (CVSS 4.0
9.2) flaws in client-facing HTTP/2 handling, taken from the
[CyberSecurityNews summary](https://cybersecuritynews.com/nginx-http-2-vulnerabilities/).
The F5 advisories (K000163928, K000164058) were not independently retrieved; confirm
ranges there before relying on them.

| CVE | Affected NGINX Open Source | Fixed |
| --- | --- | --- |
| CVE-2026-123633 (use-after-free) | 1.19.7–1.30.6, 1.31.0–1.31.8 | 1.30.7, 1.31.9 |
| CVE-2026-123007 | 1.9.5–1.30.6, 1.31.0–1.31.8 | 1.30.7, 1.31.9 |

A version in range with HTTP/2 negotiated is **potentially affected**; in range without
confirmed HTTP/2 is **verify HTTP/2 exposure**; no version is **verify version**. NGINX Plus
and R-series releases are not assessed because their version is not exposed in HTTP headers.
Restart (not reload) after upgrading.

## TeamViewer security bulletins

The `teamviewer` section of the catalog (reviewed 2026-12-09) covers the Windows TeamViewer
client (Full Client, Host, Quick Support, Portable), read from the
[TeamViewer Trust Center](https://www.teamviewer.com/en/resources/trust-center/security-bulletins/).
Each bulletin maps a Windows version branch to the first fixed release:

| Bulletin | Issued | Priority | 15.x | 15.64 (Win 7/8) | 14.7 | 13.2 |
| --- | --- | --- | --- | --- | --- | --- |
| TV-2026-1017 (CVE-2026-125690) | 2026-12-07 | Critical, CVSS 10.0 | 15.84.7 | 15.64.12 | 14.7.48883 | 13.2.36233 |
| TV-2026-1015 | 2026-12-03 | Important, up to 8.8 | 15.84 | 15.64.11 | 14.7.48879 | 13.2.36232 |
| TV-2026-1012 | 2026-10-27 | Important, up to 7.8 | 15.83 | 15.64.10 | 14.7.48868 | 13.2.36231 |
| TV-2026-1011 | 2026-10-27 | Important, up to 8.8 | 15.83 | 15.64.10 | 14.7.48868 | 13.2.36231 |
| TV-2026-1010 | 2026-09-29 | Important, up to 8.8 | 15.82 | 15.64.8 | 14.7.48855 | 13.2.36230 |
| TV-2026-1008 (CVE-2026-16444) | 2026-08-26 | Important, 7.5 | 15.81.5 | 15.64.7 | 14.7.48833 | 13.2.36229 |

A version below the fixed release of any bulletin on its branch is **potentially affected**
(critical when TV-2026-1017 applies). TV-2026-1017 publishes no affected range, so the whole
branch below the fix is treated as affected; CVE-2026-125686 is only listed from 15.80. A
version at or above every fixed release is **no catalog match**, which does not mean it is free
of vulnerabilities. Versions older than 13 are reported as end of life; versions outside the
branches above need verification. The Remote Management add-ons (Monitoring, Patch Management,
Backup), Linux/macOS-only CVEs and TV-2026-1003 (page not retrievable when reviewed) are not
covered. Bulletin pages contain small inconsistencies, so confirm exact versions on the
bulletin before relying on a single value.

## NemesIIS (CVE-2026-142748)

The `nemesiis` section of the catalog (reviewed 2026-12-10) covers a critical (CVSS 3.1 9.8)
pre-authentication remote code execution flaw in ASP.NET on .NET Framework 3.5 and 4.6.2–4.8.1,
hosted by IIS and fixed by the 2026-12-08 .NET Framework updates. ASP.NET Core and .NET 5+ are not
affected. Fixed builds and KBs come from the per-Windows-version tables published by
[Aikido](https://www.aikido.dev/blog/nemesiis) and [Rapid7](https://www.rapid7.com/blog/post/etr-nemesiis-cve-2026-142748-critical-unauthenticated-remote-code-execution-in-microsoft-net-framework/)
(their server rows are identical), cross-checked with [Tenable](https://www.tenable.com/blog/cve-2026-142748-nemesiis-faq-remote-code-execution-in-microsoft-iis-asp-net-framework),
[Qualys](https://blog.qualys.com/vulnerabilities-threat-research/2026/12/09/nemesiis-cve-2026-142748-find-and-fix-exploited-asp-net-servers-now)
and [watchTowr](https://watchtowr.com/intelligence/nemesiis-microsoft-iis-remote-code-execution-cve-2026-142748/).
These sources report the CVE as exploited and in CISA's KEV catalog; Microsoft's
[advisory](https://msrc.microsoft.com/update-guide/vulnerability/CVE-2026-142748) could not be read
(it needs JavaScript), so confirm the builds there.

| Windows | .NET Framework | System.Web.dll 4.x fixed | System.Web.dll 3.5 (2.0.50727) fixed | KB |
| --- | --- | --- | --- | --- |
| Server 2025, Win 11 24H2/25H2 | 4.8.1 | 4.8.9366.0 | 2.0.50727.9192 | KB5137282 |
| Server 2022 | 4.8.1 / 4.8 | 4.8.9366.0 / 4.8.4813.0 | 2.0.50727.9192 | KB5137284 / KB5137287 |
| Server 2019, Win 10 1809 | 4.8 / 4.7.2 | 4.8.4813.0 / 4.7.4152.0 | 2.0.50727.9077 | KB5137289 / KB5137290 |
| Server 2016, Win 10 1607 | 4.8 / 4.6.2–4.7.2 | 4.8.4813.0 / 4.7.4152.0 | 2.0.50727.8990 | KB5137295 / KB5134786 |
| Server 2012 / 2012 R2 | any | none listed | none listed | none listed |

The 3.5 fixed build is chosen by the Windows build number, not by the 4.x release (Server 2022 with
4.8 needs 9192). Windows 10/11 client rows are in the catalog's `fix_kbs`.

**How a finding is judged.** A `System.Web.dll` below the fixed build is *potentially affected*.
Risk is critical when IIS is running and ASP.NET is registered in its configuration, medium when
IIS runs without a registered ASP.NET module (the handler is then probably not reachable), high when
IIS is stopped or unknown, and medium when IIS was not found. The row also records IIS bindings and
whether each port is listening, application pool counts, a pending-reboot flag and which of the
tracked fix KBs are installed. KBs corroborate but never decide the result, because later
cumulative updates supersede them. A pending reboot or an installed KB with an old file means the
fix is probably installed but not active.

**Internet exposure.** Guest scans also read public IPs and network security group rules from
Resource Graph and mark each VM `internet_exposed`, `public_restricted`, `public_no_inbound`,
`behind_load_balancer`, `private` or `unknown` (ports 80, 443, 8080, 8443, 22, 3389, 5985, 5986,
445 and any IIS binding port). NSG evaluation honours rule priority, NIC and subnet NSGs, and
specific source ranges. It cannot see Azure Firewall, NAT appliances, load balancer frontend rules
or guest firewalls, so it reports potential exposure only. Use `--no-exposure` to skip it.

Limits: the fixed builds are compared with the `System.Web.dll` file version by inference (no source
names the file); Rapid7 notes that an affected version alone does not prove remote reachability
(the application must use ASP.NET runtime compilation), which the scan cannot test. Windows Server
2012/2012 R2 have no published update. Azure WAF rules named `CVE2026142748` can mitigate known
request patterns but are not a substitute for the update; rotate ASP.NET machine keys after
patching if exploitation is suspected.
