[CmdletBinding()]
param(
    [string]$OutputFolder = (Join-Path $PSScriptRoot 'dist'),
    [switch]$NoInstaller,
    [switch]$PrebuiltFrontend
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
Push-Location $PSScriptRoot
try {
    $sdkVersion = (& dotnet --version).Trim()
    if ($LASTEXITCODE -ne 0 -or $sdkVersion -ne '10.0.405') { throw 'The pinned .NET SDK 10.0.405 is required.' }
    Invoke-Checked 'dotnet' @('publish', $project, '-c', 'Release', '-r', 'win-x64',
        '--self-contained', 'true', '-p:DesktopSmoke=false', '-p:PublishSingleFile=false',
        '-p:DebugType=None', '-p:DebugSymbols=false', '-p:NuGetAudit=true',
        '-warnaserror:NU1901,NU1902,NU1903,NU1904', '-o', $publish)
} finally {
    Pop-Location
}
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

# Never redistribute Npcap binaries/driver or the vendor installer. The
# dependency is installed interactively by the licensed user, outside Setup.
$npcapBinary = '(?i)^(?:npcap[^/\\]*\.(?:exe|msi|dll|sys|zip|cab)|wpcap\.dll|packet\.dll|npfinstall\.exe)$'
if (@($archivable | Where-Object { [IO.Path]::GetFileName($_) -match $npcapBinary }).Count -ne 0) {
    throw 'Source archive contains a restricted Npcap binary or installer.'
}
if (@(Get-ChildItem -Path $publish -Recurse -File | Where-Object { $_.Name -match $npcapBinary }).Count -ne 0) {
    throw 'Desktop publish contains a restricted Npcap binary or installer.'
}

Invoke-Checked 'git' @('-C', $repo, 'archive', '--format=zip', '--prefix=NetFusion-2.0/', "--output=$workspaceZip", $revision)
$workspaceSha = (Get-FileHash -Algorithm SHA256 -LiteralPath $workspaceZip).Hash.ToLowerInvariant()
[IO.File]::WriteAllText((Join-Path $resources 'Workspace-SHA256.txt'), "$workspaceSha  NetFusion-2.0-Workspace.zip`n", [Text.Encoding]::ASCII)
[IO.File]::WriteAllText((Join-Path $resources 'Source-Revision.txt'), "$revision`n", [Text.Encoding]::ASCII)
Copy-Item -LiteralPath (Join-Path $repo 'docs\DESKTOP.md') -Destination (Join-Path $resources 'DESKTOP.md')
if ($PrebuiltFrontend) {
    # Use a clean tracked source archive, synthetic build credentials and exact
    # pinned Node. This artifact is separate from the source/workspace archive.
    Invoke-Checked 'python' @((Join-Path $repo 'desktop/build-frontend-payload.py'),
        '--source-archive', $workspaceZip, '--workspace-sha', $workspaceSha,
        '--revision', $revision, '--resources', $resources)
}


# Preserve notice and license metadata of actual restored packages. The publish
# .deps.json may contain synthetic entries (e.g. Microsoft.Web.WebView2.Core,
# .WinForms), which are assemblies from the real WebView2 package, not packages.
$assetsPath = Join-Path (Split-Path -Parent $project) 'obj\project.assets.json'
$assets = Get-Content -LiteralPath $assetsPath -Raw | ConvertFrom-Json -AsHashtable
$packageFolders = @($assets.packageFolders.Keys)
if ($packageFolders.Count -lt 1) { throw 'Restored assets did not identify a NuGet package folder.' }

$notices = Join-Path $resources 'notices'
New-Item -ItemType Directory -Path $notices | Out-Null
$realPackages = @{}
foreach ($key in $assets.libraries.Keys) {
    $library = $assets.libraries[$key]
    if ($library.type -ne 'package') { continue }
    $id, $version = $key -split '/', 2
    if ($id -notmatch '^(Microsoft\.Web\.WebView2|Microsoft\.NETCore\.App\.Runtime\.win-x64|Microsoft\.WindowsDesktop\.App\.Runtime\.win-x64)$') { continue }
    if (-not $library.path) { throw "Missing assets package path for $key" }
    $realPackages[$key] = $library.path
}
if (@($realPackages.Keys | Where-Object { $_ -match '^Microsoft\.Web\.WebView2/' }).Count -eq 0) {
    throw 'The restored WebView2 package was not present as a real package.'
}

# Framework runtime packs appear as resolved runtimepack references rather than
# regular package libraries. Use the exact version in the published manifest,
# then locate its actual package in one of the assets packageFolders.
$deps = Get-Content -LiteralPath (Join-Path $publish 'NetFusion.Desktop.deps.json') -Raw | ConvertFrom-Json -AsHashtable
foreach ($key in $deps.libraries.Keys) {
    if ($key -notmatch '^runtimepack\.(Microsoft\.(?:NETCore|WindowsDesktop)\.App\.Runtime\.win-x64)/(\d[^/]+)$') { continue }
    $id = $Matches[1]
    $version = $Matches[2]
    $realKey = "$id/$version"
    if (-not $realPackages.ContainsKey($realKey)) {
        $realPackages[$realKey] = "$($id.ToLowerInvariant())/$version"
    }
}
foreach ($required in @('Microsoft.NETCore.App.Runtime.win-x64', 'Microsoft.WindowsDesktop.App.Runtime.win-x64', 'Microsoft.Web.WebView2')) {
    if (@($realPackages.Keys | Where-Object { $_ -match ('^' + [Regex]::Escape($required) + '/') }).Count -ne 1) {
        throw "Expected one exact redistributed package reference: $required"
    }
}
foreach ($key in $realPackages.Keys) {
    $id, $version = $key -split '/', 2
    $relative = $realPackages[$key]
    # NuGet-generated relative package paths are exactly id/version.
    if ($relative -notmatch '^[A-Za-z0-9_.-]+/[A-Za-z0-9_.+-]+$' -or $relative -match '(?:^|/)\.\.?(/|$)') {
        throw "Invalid restored package relative path for $key"
    }
    $directories = @($packageFolders | ForEach-Object {
        Join-Path $_ $relative
    } | Where-Object { Test-Path -LiteralPath $_ -PathType Container })
    if ($directories.Count -eq 0) { throw "Exact restored package directory missing: $key" }
    $packageDir = $directories[0]
    $target = Join-Path $notices "$($id.ToLowerInvariant())-$version"
    New-Item -ItemType Directory -Path $target | Out-Null
    $metadata = @(Get-ChildItem -LiteralPath $packageDir -File | Where-Object {
        $_.Name -match '(?i)license|licence|notice|\.nuspec$'
    })
    if ($metadata.Count -eq 0) { throw "No distribution notice or metadata for $key." }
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
