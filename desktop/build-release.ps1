[CmdletBinding()]
param(
    [string]$OutputFolder = (Join-Path $PSScriptRoot 'dist'),
    [switch]$NoInstaller
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest

function Invoke-Checked {
    param([string]$Command, [string[]]$Arguments)
    & $Command @Arguments
    if ($LASTEXITCODE -ne 0) { throw "$Command exited $LASTEXITCODE" }
}

$repo = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
$project = Join-Path $repo 'desktop\NetFusion.Desktop\NetFusion.Desktop.csproj'
$OutputFolder = [IO.Path]::GetFullPath($OutputFolder)
if (Test-Path -LiteralPath $OutputFolder) {
    if (-not (Test-Path -LiteralPath $OutputFolder -PathType Container) -or
        @(Get-ChildItem -LiteralPath $OutputFolder -Force).Count -ne 0) {
        throw 'Choose a fresh empty output folder. The build never deletes existing files.'
    }
}
# No compiled binaries should be paired with a different archived source revision.
Invoke-Checked 'git' @('-C', $repo, 'diff', '--quiet')
Invoke-Checked 'git' @('-C', $repo, 'diff', '--cached', '--quiet')
$unexpected = @(& git -C $repo ls-files --others --exclude-standard -- desktop)
if ($LASTEXITCODE -ne 0 -or $unexpected.Count -ne 0) {
    throw 'Commit all desktop source changes before building a release.'
}
$revision = (& git -C $repo rev-parse HEAD).Trim()
if ($LASTEXITCODE -ne 0 -or $revision -notmatch '^[0-9a-f]{40}$') { throw 'Invalid Git revision.' }

New-Item -ItemType Directory -Path $OutputFolder -Force | Out-Null
$publish = Join-Path $OutputFolder 'publish'
Invoke-Checked 'dotnet' @('publish', $project, '-c', 'Release', '-r', 'win-x64',
    '--self-contained', 'true', '-p:DesktopSmoke=false', '-p:PublishSingleFile=false',
    '-p:DebugType=None', '-p:DebugSymbols=false', '-p:NuGetAudit=true',
    '-warnaserror:NU1901,NU1902,NU1903,NU1904', '-o', $publish)
$desktopExe = Join-Path $publish 'NetFusion.Desktop.exe'
if (-not (Test-Path -LiteralPath $desktopExe -PathType Leaf)) { throw 'Published desktop executable missing.' }

$resources = Join-Path $publish 'resources'
New-Item -ItemType Directory -Path $resources | Out-Null
$workspaceZip = Join-Path $resources 'NetFusion-2.0-Workspace.zip'
# git archive only reads tracked bytes at this revision; rejects dirty build above.
# Existing runtime state, secrets, caches and database files are not read from disk.
$archivable = @(& git -C $repo ls-tree -r --name-only $revision)
if ($LASTEXITCODE -ne 0 -or $archivable.Count -eq 0) { throw 'Cannot enumerate source archive.' }
$private = @($archivable | Where-Object {
    ($_ -match '(?i)^(runtime|captures|logs)(/|$)|(^|/)(node_modules|\.next|\.venv)(/|$)|\.(?:sqlite\d*|db|pcapng?|pem|key)$|(^|/)\.env($|\.)') -and
    ($_ -notmatch '(^|/)\.env(?:\.native)?\.example$')
})
if ($private.Count -ne 0) { throw 'Source archive contains prohibited state, data, or private configuration file names.' }
Invoke-Checked 'git' @('-C', $repo, 'archive', '--format=zip', '--prefix=NetFusion-2.0/', "--output=$workspaceZip", $revision)
$workspaceSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $workspaceZip).Hash.ToLowerInvariant()
[IO.File]::WriteAllText((Join-Path $resources 'Workspace-SHA256.txt'), "$workspaceSha  NetFusion-2.0-Workspace.zip`n", [Text.Encoding]::ASCII)
[IO.File]::WriteAllText((Join-Path $resources 'Source-Revision.txt'), "$revision`n", [Text.Encoding]::ASCII)
Copy-Item -LiteralPath (Join-Path $repo 'docs\DESKTOP.md') -Destination (Join-Path $resources 'DESKTOP.md')

# Preserve license/notice text from the exact runtime and WebView2 NuGet
# packages resolved into this publish. Do not include arbitrary global packages.
$deps = Get-Content -LiteralPath (Join-Path $publish 'NetFusion.Desktop.deps.json') -Raw | ConvertFrom-Json -AsHashtable
$packagesLine = @(& dotnet nuget locals global-packages --list | Where-Object { $_ -match '^global-packages:\s+' })
if ($LASTEXITCODE -ne 0 -or $packagesLine.Count -ne 1) { throw 'Could not resolve exact NuGet package location.' }
$packagesRoot = ($packagesLine[0] -replace '^global-packages:\s+', '').Trim()
$notices = Join-Path $resources 'notices'
New-Item -ItemType Directory -Path $notices | Out-Null
$selected = @($deps.libraries.Keys | Where-Object { $_ -match '^(runtimepack\.)?Microsoft\.(NETCore\.App\.Runtime|WindowsDesktop\.App\.Runtime|Web\.WebView2)[./]' })
if ($selected.Count -eq 0) { throw 'No exact runtime/WebView2 references found in publish manifest.' }
foreach ($key in $selected) {
    $id, $version = $key -split '/', 2
    $id = ($id -replace '^runtimepack\.', '').ToLowerInvariant()
    $packageDir = Join-Path (Join-Path $packagesRoot $id) $version
    if (-not (Test-Path -LiteralPath $packageDir -PathType Container)) {
        throw "Exact package not in NuGet cache: $id/$version"
    }
    $target = Join-Path $notices "$id-$version"
    New-Item -ItemType Directory -Path $target | Out-Null
    $metadata = @(Get-ChildItem -LiteralPath $packageDir -File | Where-Object {
        $_.Name -match '(?i)license|licence|notice|\.nuspec$'
    })
    if ($metadata.Count -eq 0) { throw "No distribution notice or metadata for $id/$version." }
    $metadata | Copy-Item -Destination $target
}

$portable = Join-Path $OutputFolder 'NetFusion-2.0-Desktop-Portable-x64.zip'
Compress-Archive -Path (Join-Path $publish '*') -DestinationPath $portable -CompressionLevel Optimal
$outputs = @($portable)
if (-not $NoInstaller) {
    # GitHub's Windows Server 2022 image provides Inno Setup 6.
    $iscc = Get-Command ISCC.exe -ErrorAction SilentlyContinue
    if ($iscc) {
        $compiler = $iscc.Source
    } else {
        $compiler = Join-Path ${env:ProgramFiles(x86)} 'Inno Setup 6\ISCC.exe'
        if (-not (Test-Path -LiteralPath $compiler -PathType Leaf)) {
            throw 'Install Inno Setup 6 from https://jrsoftware.org/isinfo.php or use -NoInstaller for a portable ZIP.'
        }
    }
    Invoke-Checked $compiler @("/DPublishDir=$publish", "/DOutputPath=$OutputFolder",
        (Join-Path $PSScriptRoot 'installer\NetFusion.iss'))
    $installer = Join-Path $OutputFolder 'NetFusion-2.0-Desktop-Setup-x64.exe'
    if (-not (Test-Path -LiteralPath $installer -PathType Leaf)) { throw 'Expected installer missing.' }
    $outputs += $installer
}
$lines = foreach ($path in $outputs) {
    $hash = (Get-FileHash -Algorithm SHA256 -LiteralPath $path).Hash.ToLowerInvariant()
    "$hash  $([IO.Path]::GetFileName($path))"
}
[IO.File]::WriteAllText((Join-Path $OutputFolder 'SHA256SUMS.txt'), (($lines -join "`n") + "`n"), [Text.Encoding]::ASCII)
Write-Host "Built release from $revision"
$lines | Write-Host
