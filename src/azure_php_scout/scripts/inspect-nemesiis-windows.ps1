# Fixed, bounded IIS / .NET Framework inventory for CVE-2026-142748. Reads registry values and file version
# metadata; never loads, executes or modifies ASP.NET assemblies. Run Command executes this as SYSTEM.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$script:ReadErrors = 0
function Encode([string] $Value) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Value)) }
function Full-Version([string] $Value) {
    # File versions look like 4.8.4741.0 or 2.0.50727.9077; ignore any build suffix text.
    if ($Value -match '^(\d+\.\d+\.\d+\.\d+)') { return $matches[1] }
    return ''
}
Write-Output 'SCOUT_NEMESIIS_BEGIN_V1'
Write-Output 'OS|Windows'
$osVersion = [Environment]::OSVersion.Version
Write-Output ('OSBUILD|' + $osVersion.Major + '.' + $osVersion.Minor + '.' + $osVersion.Build)
# The World Wide Web Publishing Service hosts IIS and therefore ASP.NET applications.
$service = Get-CimInstance Win32_Service -Filter "Name='W3SVC'" -Property State -ErrorVariable serviceError
$iis = 'unknown'
if (-not $serviceError) {
    $iis = 'absent'
    if ($service) {
        $iis = 'stopped'
        if ($service.State -eq 'Running') { $iis = 'running' }
    }
}
Write-Output ('IIS|' + $iis)
# .NET Framework 4.x release marker (informational; the System.Web.dll version below is what is compared).
$release = ''
$version = ''
$ndp = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\NET Framework Setup\NDP\v4\Full' -ErrorVariable ndpError
if ($ndp) {
    $release = [string]$ndp.Release
    $version = [string]$ndp.Version
}
if ($ndpError -and -not $ndp) { $script:ReadErrors++ }
if ($release -notmatch '^\d{1,8}$') { $release = '0' }
if ($version -notmatch '^[\d.]{1,24}$') { $version = 'none' }
Write-Output ('NET4|' + $release + '|' + $version)
$roots = @()
foreach ($base in @($env:windir)) {
    if ($base -match '^[A-Za-z]:[\\/]') {
        $roots += @(
            @('v4', (Join-Path $base 'Microsoft.NET\Framework64\v4.0.30319\System.Web.dll')),
            @('v4', (Join-Path $base 'Microsoft.NET\Framework\v4.0.30319\System.Web.dll')),
            @('v2', (Join-Path $base 'Microsoft.NET\Framework64\v2.0.50727\System.Web.dll')),
            @('v2', (Join-Path $base 'Microsoft.NET\Framework\v2.0.50727\System.Web.dll')))
    } else { $script:ReadErrors++ }
}
$emitted = 0
foreach ($entry in $roots) {
    $path = $entry[1]
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { continue }
    try {
        $info = [Diagnostics.FileVersionInfo]::GetVersionInfo($path)
        $found = Full-Version ([string]$info.FileVersion)
        if (-not $found) { $found = Full-Version ([string]$info.ProductVersion) }
        if ($found -and [Text.Encoding]::UTF8.GetByteCount($path) -le 160) {
            Write-Output ('SYSWEB|' + $entry[0] + '|' + $found + '|' + (Encode $path))
            $emitted++
        } else { $script:ReadErrors++ }
    } catch { $script:ReadErrors++ }
}
# ASP.NET registration, application pools and site bindings come from the IIS configuration file (read only).
$aspnet = 'unknown'
$managedPools = 0
$totalPools = 0
$bindings = @{}
if ($iis -ne 'absent') {
    $configPath = Join-Path $env:windir 'System32\inetsrv\config\applicationHost.config'
    if (Test-Path -LiteralPath $configPath -PathType Leaf) {
        try {
            if ((Get-Item -LiteralPath $configPath).Length -le 4MB) {
                $xml = [xml](Get-Content -LiteralPath $configPath -Raw)
                $aspnet = 'no'
                foreach ($module in @($xml.configuration.'system.webServer'.globalModules.add)) {
                    if ($module.name -match '^(ManagedEngine|ManagedEngine64|ManagedEngineV4\.0_32bit|ManagedEngineV4\.0_64bit|ManagedEngineV2\.0_32bit)$' -or $module.image -match 'webengine4?\.dll$') { $aspnet = 'yes' }
                }
                foreach ($pool in @($xml.configuration.'system.applicationHost'.applicationPools.add)) {
                    $totalPools++
                    if ($pool.managedRuntimeVersion -ne '') { $managedPools++ }
                }
                foreach ($site in @($xml.configuration.'system.applicationHost'.sites.site)) {
                    foreach ($binding in @($site.bindings.binding)) {
                        if ($binding.protocol -match '^https?$' -and $binding.bindingInformation -match ':(\d{1,5}):') { $bindings[$binding.protocol + '|' + $matches[1]] = 1 }
                    }
                }
            } else { $script:ReadErrors++ }
        } catch { $script:ReadErrors++ }
    } elseif ($iis -eq 'running') { $script:ReadErrors++ }
}
Write-Output ('ASPNET|' + $aspnet)
Write-Output ('POOLS|' + $managedPools + '|' + $totalPools)
$listeners = @{}
foreach ($connection in @(Get-NetTCPConnection -State Listen -ErrorAction SilentlyContinue)) {
    $scope = 'all'
    if ($connection.LocalAddress -match '^(127\.|::1$)') { $scope = 'local' }
    if (-not $listeners.ContainsKey([string]$connection.LocalPort) -or $scope -eq 'all') { $listeners[[string]$connection.LocalPort] = $scope }
}
$boundCount = 0
foreach ($key in @($bindings.Keys | Sort-Object)) {
    if ($boundCount -ge 8) { break }
    $parts = $key.Split('|')
    $state = 'none'
    if ($listeners.ContainsKey($parts[1])) { $state = $listeners[$parts[1]] }
    Write-Output ('BIND|' + $parts[0] + '|' + $parts[1] + '|' + $state)
    $boundCount++
}
$pending = 'no'
if ((Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Component Based Servicing\RebootPending') -or
    (Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired')) { $pending = 'yes' }
Write-Output ('PENDING_REBOOT|' + $pending)
$known = @('KB5137282','KB5137284','KB5137285','KB5137286','KB5137287','KB5137288','KB5137289','KB5137290','KB5137295','KB5137297','KB5137299','KB5138063','KB5134786')
$installed = @()
foreach ($fix in @(Get-HotFix -ErrorAction SilentlyContinue)) {
    if ($known -contains $fix.HotFixID -and $installed -notcontains $fix.HotFixID) { $installed += $fix.HotFixID }
}
Write-Output ('HOTFIX|' + (($installed | Sort-Object) -join ','))
Write-Output ('BINARY_ERRORS|' + $script:ReadErrors)
Write-Output 'LIMIT|no'
Write-Output 'SCOUT_NEMESIIS_END_V1'
