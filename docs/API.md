# API

All `/api/` endpoints require `Authorization: Bearer <service-token>`. The health
probe and static sign-in interface contain no private scan data. Interactive API
documentation is disabled; authenticated OpenAPI is at `/api/openapi.json`.
Mutating requests use JSON and require Content-Length, with a 2 MB body limit.
The service does not enable cross-origin browser access.

| Method | Path | Result |
| --- | --- | --- |
| GET | `/healthz` | Liveness/version, no authentication. |
| GET | `/api/status` | Version, Azure CLI availability, reviewed advisory scope. |
| GET | `/api/advisories` | Bundled catalog and primary source links. |
| GET | `/api/azure/subscriptions` | Enabled subscriptions visible to the host CLI. |
| GET | `/api/azure/vms?subscription=UUID` | VM inventory including private Windows/Linux VMs; repeat subscription to scope browsing. Returns `{vms, errors}`. |
| GET | `/api/guest/scripts/{os}` | Fixed `Linux`/`Windows` script, command ID, filename, and SHA-256 for operator review. Add `?inspection=teamviewer` or `?inspection=nemesiis` for the Windows scripts (404 for Linux). |
| GET | `/api/scans` | Latest 200 runs, with configuration and state. |
| POST | `/api/scans` | Queue a run, returning HTTP 202 and its UUID. |
| GET | `/api/scans/{id}` | Current summary and coverage snapshot. |
| GET | `/api/scans/{id}/results` | Filtered/paginated findings. |
| POST | `/api/scans/{id}/cancel` | Cancel a queued run or interrupt its worker. |
| GET | `/api/scans/{id}/logs` | Last 32 KB of the scan log. |
| GET | `/api/scans/{id}/export/{format}` | Download `html`, `csv`, or coverage `json`. |

Example scan request:

```json
{
  "mode": "azure",
  "name": "Web exposure review",
  "stack": "both",
  "subscriptions": [],
  "vm_ports": "web",
  "workers": 10,
  "timeout": 5,
  "port_workers": 256,
  "port_rate": 500,
  "port_timeout": 1,
  "running_only": false,
  "no_probes": false,
  "verify_tls": false
}
```

Modes: `azure` for live metadata discovery, `targets` with an array of IPs/hostnames,
`inventory` with UTF-8 text in `inventory_csv`, `demo` for synthetic results, or
`guest` for subscription-wide or individually selected VM guest inspections.
Subscription IDs must be UUIDs. At most 256 direct targets, 1.5 MB inventory text,
64 HTTP workers, 1,024 TCP sockets, and 5,000 new TCP connections/second are allowed.
The queue admits up to eight pending/running runs. One run executes at a time.

Guest mode requires exactly one execution scope: `guest_all_subscriptions=true`
to automatically refresh and inspect all subscriptions visible to the host CLI,
`guest_subscription` with one UUID, or `vm_ids` with 1–50 full VM resource IDs.
Alternatively, supply `guest_retry_scan` with a finished guest scan's UUID. The
API resolves its saved CSV inside the service data directory; caller-supplied
file paths are not accepted. Mixed scopes, active/non-guest sources, missing scans,
and reports with no remaining candidates are rejected. Retry rechecks only saved
failed/timed-out/cancelled/unsubmitted VMs and preserves the original scan.
Subscription scopes have no 50-VM limit. Empty/mixed scopes are rejected.
`subscriptions` is only a browsing filter in the individual-ID workflow and must
be empty with either subscription execution scope. Guest fields are rejected in
other modes. The worker resolves inventory before executing commands. Failed or
incomplete discovery prevents submission in the affected subscriptions; account-wide
mode continues with successful subscriptions. Non-enabled subscriptions are recorded
as skipped. `guest_timeout` is 60–1800 seconds (default 180). `guest_workers` (1–20, default 5) is how many VMs are inspected at the same time. Guest results include `exposure`, `publicIps` and `exposedPorts` (Azure configuration analysis), and the coverage `guest.subscriptionResults` entries carry a `status` and grouped `reasons` per customer. `guest_inspect` is `php` (default), `teamviewer` or `nemesiis` (both Windows VMs only; other VMs are skipped); a retry inherits the source scan's value. No caller-supplied
script or command is accepted. The guest
worker checks that the VM is running with a ready agent before submission and
selects the fixed OS-specific script. Guest commands run sequentially.

```json
{
  "mode": "guest",
  "name": "Subscription PHP inventory",
  "guest_subscription": "00000000-0000-0000-0000-000000000001",
  "guest_timeout": 180
}
```

Or discover all accessible subscriptions automatically, without providing IDs:

```json
{
  "mode": "guest",
  "name": "Account PHP inventory",
  "guest_all_subscriptions": true,
  "guest_timeout": 180
}
```

Or select specific VMs:

```json
{
  "mode": "guest",
  "name": "Selected VM PHP inventory",
  "vm_ids": ["/subscriptions/00000000-0000-0000-0000-000000000001/resourceGroups/example-rg/providers/Microsoft.Compute/virtualMachines/example-vm"],
  "guest_timeout": 180
}
```

Or retry a finished guest scan:

```json
{
  "mode": "guest",
  "name": "Retry remaining VMs",
  "guest_retry_scan": "00000000-0000-0000-0000-000000000001"
}
```

Summary fields `guestRetryable` and `guestTimeouts` support the retry button.
`guest.scope=retry` includes the source filename/scan UUID, `retrySourceVms`, and
`retryExcluded`. Retry reports contain only the new attempt. Sign-in expiry sets
`guest.authenticationRequired=true` and leaves later VMs as `not_submitted`.

Guest rows include `evidenceSource=guest`, `guestStatus`, `guestSource`,
`guestPath`, `guestPackage`, `guestPackageVersion`, `guestProcessObserved`,
`guestCoverage`, and `guestScriptSha256`. Guest records have no HTTP URL/port.
Summary fields `guestVms` and `guestChecked` count unique VMs separately from
software records and HTTP response counts. Coverage has `scanType=guest`,
`guest` progress counters, and `remoteMayContinue` for uncertain remote execution.
While inspecting a VM, `guest.currentVm` and `guest.currentVmStartedAt` identify
the current resource and its start time. `guest.currentStage` is `vm_metadata`,
`agent_readiness`, or `run_command`; `guest.stageStartedAt` is an ISO 8601 UTC
timestamp for that phase. These transient fields are removed on completion.
`guest.scope` is `all_subscriptions`, `subscription`, `vms`, or `retry`; single-subscription scope adds `subscriptionId`,
`subscriptionName` (when VMs were found), and `discoveryStatus`. `guest.notSubmitted`
counts VMs left after cancellation; their rows use `guestStatus=not_submitted`.
Stopped/unready VMs have `guestStatus=skipped` and remain in the same report.
Account-wide coverage adds `guest.subscriptionResults`: each record includes
`id`, `name`, `tenantId`, `state`, `discoveryStatus`, optional `error`, and the
`requested`, `checked`, `completed`, `failed`, `skipped`, `notSubmitted` VM counters.
Discovery statuses include `pending`, `complete`, `failed`, `skipped`, and
`not_submitted`; the overall discovery status can also be `running`, `partial`, or
`interrupted`. Empty and inaccessible subscriptions remain in this list.

Results accept `offset` (default 0), `limit` (1–500, default 100), `q`,
`resource_type`, and `assessment`. They are sorted by risk priority, then target.
Response shape: `{total, offset, limit, rows}`. Row fields include evidence and
source/configuration metadata, `assessment`, `riskLevel`, `cves`, `remediation`,
`phpSupport`, and `advisoryReviewedAt`. Exported CSV text is protected against
spreadsheet formula interpretation.

States: `queued`, `running`, `cancelling`, `cancelled`, `complete`, `partial`,
`failed`, and `interrupted`. A partial run has findings and a nonzero scanner exit;
its coverage/log explains the gap. On service restart, unfinished history becomes
interrupted and is not automatically restarted. Cancellation is best effort;
completed artifacts are retained. An unresponsive process is killed after 15 seconds.
For guest mode, this stops the local client, not a script already accepted by
Azure Action Run Command. Check Azure before retrying a timed-out/cancelled VM.

The token can start scans and read results, so protect it as an operator credential.
There is no arbitrary command, local path, or public unauthenticated scanner API.
The token also permits bundled guest checks using the host's Run Command permissions.
