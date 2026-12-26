[CmdletBinding(DefaultParameterSetName='Inventory')]
param(
    [Parameter(ParameterSetName='Licensed', Mandatory=$true)]
    [switch]$ConfirmLicensedHost,
    [Parameter(ParameterSetName='Licensed')]
    [string]$TSharkPath = (Join-Path $env:ProgramFiles 'Wireshark\tshark.exe'),
    [Parameter(ParameterSetName='Inventory')]
    [switch]$HostedInventoryOnly
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:OS -ne 'Windows_NT') { throw 'Npcap host verification requires Windows.' }
$driver = Get-Service -Name npcap -ErrorAction SilentlyContinue
$driverPath = Join-Path $env:SystemRoot 'System32\drivers\npcap.sys'
$wpcap = Join-Path $env:SystemRoot 'System32\Npcap\wpcap.dll'
$packet = Join-Path $env:SystemRoot 'System32\Npcap\Packet.dll'
$driverFile = Test-Path -LiteralPath $driverPath -PathType Leaf
$wpcapFile = Test-Path -LiteralPath $wpcap -PathType Leaf
$packetFile = Test-Path -LiteralPath $packet -PathType Leaf
$driverStatus = if ($null -ne $driver) { $driver.Status.ToString() } else { 'NotRegistered' }
Write-Host "Npcap inventory: service=$driverStatus, driver=$driverFile, wpcap=$wpcapFile, Packet=$packetFile"

# Hosted CI (or default invocation) never installs or invokes Npcap. Presence
# is an inventory hint, not proof of licensing or functional capture capability.
if (-not $ConfirmLicensedHost) {
    Write-Host 'NPCAP LIVE-HOST GATE NOT RUN: read-only inventory only. A licensed Windows host must run the explicit functional check separately.'
    return
}
if ($HostedInventoryOnly -or $env:GITHUB_ACTIONS -eq 'true') {
    throw 'Licensed-host functional check must be run on an explicitly approved local Windows host, not a GitHub-hosted disposable runner.'
}
if ($driverStatus -ne 'Running' -or -not $driverFile -or -not $wpcapFile -or -not $packetFile) {
    throw 'Npcap service or expected driver/API files not ready. Follow the vendor installation/diagnostics guide; do not automatically modify the service.'
}
$TSharkPath = (Resolve-Path -LiteralPath $TSharkPath).Path
if (-not (Test-Path -LiteralPath $TSharkPath -PathType Leaf)) { throw 'TShark decoder missing.' }
if ([IO.Path]::GetFileName($TSharkPath) -ine 'tshark.exe') { throw 'Select the actual trusted TShark executable.' }
# Enumerate capture interfaces without starting a capture or reading packet data.
# Do not print adapter/device identities. Capture output in a disposable folder.
$root = Join-Path ([IO.Path]::GetTempPath()) ('netfusion-npcap-host-' + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $root | Out-Null
try {
    $stdout = Join-Path $root 'interfaces.txt'
    $stderr = Join-Path $root 'error.txt'
    $p = Start-Process -FilePath $TSharkPath -ArgumentList '-D' -RedirectStandardOutput $stdout -RedirectStandardError $stderr -NoNewWindow -PassThru
    try {
        if (-not $p.WaitForExit(30000)) { $p.Kill(); $p.WaitForExit(); throw 'TShark interface enumeration timed out.' }
        if ($p.ExitCode -ne 0) { throw "TShark interface enumeration failed: exit $($p.ExitCode)" }
    } finally { $p.Dispose() }
    $interfaces = @(Get-Content -LiteralPath $stdout | Where-Object { $_ -match '^\d+\.\s+' })
    $hasLoopback = @($interfaces | Where-Object { $_ -match '(?i)NPF_Loopback|Adapter for loopback capture' }).Count -gt 0
    if ($interfaces.Count -eq 0 -or -not $hasLoopback) { throw 'TShark did not enumerate the expected Npcap loopback interface.' }
    $driverVersion = (Get-Item -LiteralPath $driverPath).VersionInfo.FileVersion
    Write-Host "PASS: licensed-host Npcap service running; driver/API files present, version=$driverVersion, TShark enumerated $($interfaces.Count) interfaces including loopback. No packet capture performed."
} finally {
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
