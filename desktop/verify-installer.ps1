[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$InstallerPath)
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if ($env:GITHUB_ACTIONS -ne 'true' -or -not $env:RUNNER_TEMP) {
    throw 'This disposable installation/uninstallation test is only for a clean GitHub-hosted Windows runner.'
}
$existing = 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Uninstall\{CE5FEF89-D5AA-4052-ADA8-5FA787F04A37}_is1'
if (Test-Path -LiteralPath $existing) { throw 'A NetFusion desktop installation already exists; refusing to test on it.' }

function Run-CheckedProcess([string]$FilePath, [string]$Arguments, [int]$TimeoutSeconds = 120) {
    $p = Start-Process -FilePath $FilePath -ArgumentList $Arguments -PassThru
    try {
        if (-not $p.WaitForExit($TimeoutSeconds * 1000)) { throw "Timed out: $FilePath" }
        if ($p.ExitCode -ne 0) { throw "Unexpected exit code $($p.ExitCode): $FilePath" }
    } finally {
        if (-not $p.HasExited) { $p.Kill(); $p.WaitForExit() }
        $p.Dispose()
    }
}

$InstallerPath = (Resolve-Path -LiteralPath $InstallerPath).Path
$root = Join-Path $env:RUNNER_TEMP ('netfusion-installer-ci-' + [guid]::NewGuid().ToString('N'))
$installDir = Join-Path $root 'application'
$workspaceDir = Join-Path $root 'workspace'
New-Item -ItemType Directory -Path $workspaceDir -Force | Out-Null
$workspaceMarker = Join-Path $workspaceDir 'test-private-configuration.txt'
$markerText = 'Fictional workspace configuration - do not delete'
[IO.File]::WriteAllText($workspaceMarker, $markerText)
$uninstaller = $null
try {
    Run-CheckedProcess $InstallerPath ('/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP- /NOICONS /DIR="' + $installDir + '"')
    $uninstallers = @(Get-ChildItem -LiteralPath $installDir -Filter 'unins*.exe' -File)
    if ($uninstallers.Count -ne 1) { throw 'Expected a single test uninstaller' }
    $uninstaller = $uninstallers[0].FullName
    $exe = Join-Path $installDir 'NetFusion.Desktop.exe'
    if (-not (Test-Path -LiteralPath $exe -PathType Leaf)) { throw 'Installed executable missing' }
    $resourceDir = Join-Path $installDir 'resources'
    $archive = Join-Path $resourceDir 'NetFusion-2.0-Workspace.zip'
    $expectedHash = ((Get-Content -LiteralPath (Join-Path $resourceDir 'Workspace-SHA256.txt') -Raw).Trim() -split '\s+')[0]
    $actualHash = (Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant()
    if ($expectedHash -ne $actualHash) { throw 'Installed workspace archive hash mismatch' }
    Run-CheckedProcess $exe '--self-test' 30
    # Only tracked installation files may be deleted; untracked files and external
    # workspace evidence/configuration must survive a desktop app uninstall.
    $untracked = Join-Path $installDir 'not-installed-user-file.txt'
    [IO.File]::WriteAllText($untracked, $markerText)
    Run-CheckedProcess $uninstaller '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-'
    $uninstaller = $null
    if (Test-Path -LiteralPath $exe) { throw 'Uninstall left application executable behind' }
    if ((Get-Content -LiteralPath $workspaceMarker -Raw) -ne $markerText) { throw 'Uninstall changed the external workspace' }
    if ((Get-Content -LiteralPath $untracked -Raw) -ne $markerText) { throw 'Uninstall changed an untracked file' }
    Write-Host 'PASS: Windows x64 silent install, exact source archive, installed self-test, uninstall and preservation of unrelated data.'
} finally {
    if ($uninstaller -and (Test-Path -LiteralPath $uninstaller)) {
        try { Run-CheckedProcess $uninstaller '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /SP-' } catch { Write-Warning $_ }
    }
    # Only a randomized test-created disposable directory, not actual user data.
    Remove-Item -LiteralPath $root -Recurse -Force -ErrorAction SilentlyContinue
}
