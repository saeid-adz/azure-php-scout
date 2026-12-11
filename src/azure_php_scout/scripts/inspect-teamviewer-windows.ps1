# Fixed, bounded TeamViewer inventory. Reads registry and file version metadata; never executes TeamViewer.
# Run Command executes this as SYSTEM and records its own agent logs.
$ErrorActionPreference = 'SilentlyContinue'
$ProgressPreference = 'SilentlyContinue'
$script:Budget = 0
$script:Limited = $false
$script:ReadErrors = 0
$candidates = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::OrdinalIgnoreCase)
$installs = New-Object 'System.Collections.Generic.List[string]'
function Encode([string] $Value) { [Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($Value)) }
function Emit([string] $Line) {
    if (($script:Budget + $Line.Length + 1) -le 3200) {
        Write-Output $Line
        $script:Budget += $Line.Length + 1
    } else { $script:Limited = $true }
}
function Add-Candidate([string] $Path) {
    # Never follow UNC/network paths while running as SYSTEM.
    if ($Path -match '^[A-Za-z]:[\\/]') { [void] $candidates.Add($Path) }
    elseif ($Path) { $script:ReadErrors++ }
}
function Normalize-Version([string] $Value) {
    # TeamViewer versions are MAJOR.MINOR.PATCH (for example 15.84.7); drop a trailing build counter.
    if ($Value -match '^(\d+)\.(\d+)\.(\d+)') { return $matches[1] + '.' + $matches[2] + '.' + $matches[3] }
    return ''
}
Write-Output 'SCOUT_TEAMVIEWER_BEGIN_V1'
Write-Output 'OS|Windows'
# Installed-program records written by the TeamViewer installer (64-bit and 32-bit views).
foreach ($root in @('HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
                    'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*')) {
    foreach ($entry in @(Get-ItemProperty -Path $root -ErrorVariable registryError)) {
        $name = [string]$entry.DisplayName
        if ($name -notmatch '^TeamViewer') { continue }
        $version = Normalize-Version ([string]$entry.DisplayVersion)
        $location = [string]$entry.InstallLocation
        if ($location -and $location -notmatch '^[A-Za-z]:[\\/]') { $location = '' }
        if ($version -and $name.Length -le 80 -and [Text.Encoding]::UTF8.GetByteCount($location) -le 160) {
            $installs.Add('INSTALL|' + $version + '|' + (Encode $name) + '|' + (Encode $location) + '|registry')
        } else { $script:ReadErrors++ }
        if ($location) { Add-Candidate (Join-Path $location 'TeamViewer.exe') }
    }
}
if ($registryError) { $script:ReadErrors++ }
# Service and process paths show what is installed or running outside the default folders.
$service = Get-CimInstance Win32_Service -Filter "Name='TeamViewer'" -Property State, PathName -ErrorVariable serviceError
$serviceState = 'unknown'
if (-not $serviceError) {
    $serviceState = 'absent'
    if ($service) {
        $serviceState = 'stopped'
        if ($service.State -eq 'Running') { $serviceState = 'running' }
        if ([string]$service.PathName -match '^\s*"?([A-Za-z]:[^"]+?\.exe)') { Add-Candidate $matches[1] }
    }
}
$processes = @(Get-CimInstance Win32_Process -Filter "Name='TeamViewer.exe' OR Name='TeamViewer_Service.exe'" -Property ExecutablePath -ErrorVariable processError)
$processState = 'unknown'
if (-not $processError) {
    $processState = 'no'
    if ($processes.Count -gt 0) { $processState = 'yes' }
}
foreach ($item in $processes) { if ($item.ExecutablePath) { Add-Candidate $item.ExecutablePath } }
foreach ($base in @($env:ProgramFiles, ${env:ProgramFiles(x86)})) {
    if (-not $base) { continue }
    Add-Candidate (Join-Path $base 'TeamViewer\TeamViewer.exe')
    Add-Candidate (Join-Path $base 'TeamViewer\TeamViewer_Service.exe')
}
$count = 0
foreach ($candidate in $candidates) {
    if ($count -ge 8) { $script:Limited = $true; break }
    if (-not (Test-Path -LiteralPath $candidate -PathType Leaf)) { continue }
    $count++
    try {
        $versionInfo = [Diagnostics.FileVersionInfo]::GetVersionInfo($candidate)
        $version = Normalize-Version ([string]$versionInfo.ProductVersion)
        if (-not $version) { $version = Normalize-Version ([string]$versionInfo.FileVersion) }
        if ($version -and [Text.Encoding]::UTF8.GetByteCount($candidate) -le 160) {
            $installs.Add('INSTALL|' + $version + '|' + (Encode ([IO.Path]::GetFileName($candidate))) + '|' + (Encode $candidate) + '|file_metadata')
        } else { $script:ReadErrors++ }
    } catch { $script:ReadErrors++ }
}
$emitted = 0
foreach ($line in $installs) {
    if ($emitted -ge 8) { $script:Limited = $true; break }
    Emit $line
    $emitted++
}
Write-Output ('SERVICE|' + $serviceState)
Write-Output ('PROCESS|' + $processState)
Write-Output ('BINARY_ERRORS|' + $script:ReadErrors)
$limit = 'no'
if ($script:Limited) { $limit = 'yes' }
Write-Output ('LIMIT|' + $limit)
Write-Output 'SCOUT_TEAMVIEWER_END_V1'
