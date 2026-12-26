<#
.SYNOPSIS
  Installs the official Wireshark x64 package for offline-PCAP acceptance on a
  disposable GitHub-hosted Windows runner. No capture driver or remote capture.
.DESCRIPTION
  Release checksum: https://lists.wireshark.org/archives/wireshark-announce/202612/msg00002.html
  Installer options: https://www.wireshark.org/docs/wsug_html_chunked/ChBuildInstallWinInstall.html
  Official /S does not install Npcap. CRC and Windows Authenticode checks remain
  enabled. Wireshark is an independently installed prerequisite, not redistributed
  with NetFusion. Deliberately fail the CI job rather than skip PCAP tests.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $IsWindows -or $env:GITHUB_ACTIONS -ne 'true' -or
    $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    throw 'Installer is confined to disposable GitHub-hosted Windows runners.'
}
$installer = Join-Path $env:RUNNER_TEMP ('Wireshark-4.6.11-x64-' + [Guid]::NewGuid().ToString('N') + '.exe')
$expectedSha256 = 'd86fc02ed255ef0b6bd337711da04d8c9195cdefa4e288704cc7c8e39b69a6fb'
try {
    Invoke-WebRequest -Uri 'https://www.wireshark.org/download/win64/all-versions/Wireshark-4.6.11-x64.exe' -OutFile $installer -TimeoutSec 180
    if ((Get-FileHash -LiteralPath $installer -Algorithm SHA256).Hash -ne $expectedSha256) {
        throw 'Official Wireshark release SHA256 mismatch.'
    }
    $sig = Get-AuthenticodeSignature -LiteralPath $installer
    if ($sig.Status -ne 'Valid' -or $null -eq $sig.SignerCertificate -or
        $sig.SignerCertificate.GetNameInfo([Security.Cryptography.X509Certificates.X509NameType]::SimpleName, $false) -ne 'Wireshark Foundation') {
        throw 'Wireshark installer publisher validation failed.'
    }
    Write-Host 'PASS official Wireshark x64 package SHA256 and valid Wireshark Foundation publisher signature.'
    $process = Start-Process -FilePath $installer -ArgumentList '/S','/desktopicon=no' -PassThru -Wait
    try {
        if ($process.ExitCode -ne 0) { throw "Wireshark installer returned exit $($process.ExitCode)." }
    } finally { $process.Dispose() }

    $tsharkDirectory = Join-Path $env:ProgramFiles 'Wireshark'
    $tshark = Join-Path $tsharkDirectory 'tshark.exe'
    if (-not (Test-Path -LiteralPath $tshark -PathType Leaf)) { throw 'TShark executable missing after Wireshark installation.' }
    $version = & $tshark '--version'
    if ($LASTEXITCODE -ne 0 -or ($version -join "`n") -notmatch '(?im)^TShark[\s\S]*?\b4\.6\.11\b') {
        throw 'Pinned TShark runtime version failed validation.'
    }
    $version | Write-Host
    $env:PATH = "$tsharkDirectory;$env:PATH"
    if ($env:GITHUB_PATH) { Add-Content -LiteralPath $env:GITHUB_PATH -Value $tsharkDirectory -Encoding utf8 }
    Write-Host 'PASS official TShark 4.6.11 is executable. No Npcap installation requested.'
} finally {
    if (Test-Path -LiteralPath $installer -PathType Leaf) { Remove-Item -LiteralPath $installer }
}
