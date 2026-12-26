[CmdletBinding()]
param([Parameter(Mandatory=$true)][string]$SmokeExe)
$ErrorActionPreference = 'Stop'
$root = Join-Path ([IO.Path]::GetTempPath()) ("netfusion-postgres-vendor-" + [Guid]::NewGuid().ToString('N'))
# The test-only executable downloads the official pinned EDB archive,
# verifies its whole SHA-256, applies exact production extraction and
# verifies the retained tree. Nothing touches a user's real workspace.
$process = Start-Process -FilePath $SmokeExe -ArgumentList @('--postgres-profile-smoke', ('"' + $root + '"')) -PassThru
if (-not $process.WaitForExit(900000)) { $process.Kill(); throw 'Vendor runtime extraction timed out.' }
if ($process.ExitCode -ne 0) { throw "Vendor runtime extraction failed: $($process.ExitCode)" }
$archive = Join-Path $root 'postgres-17.12.zip'
$profile = Join-Path $root 'postgres-17.12-a8cc32b7b87f-postgres-server-cli-v1'
$pg = Join-Path $profile 'pgsql'
$bin = Join-Path $pg 'bin'
if ((Get-FileHash -LiteralPath $archive -Algorithm SHA256).Hash.ToLowerInvariant() -ne 'a8cc32b7b87f849fe02f53a07a08f5f3fea1941bd607d347f1454e0502806a08') {
    throw 'Complete vendor archive hash mismatch.'
}
$optional = @('pgAdmin 4','StackBuilder','doc','include')
if (@($optional | Where-Object { Test-Path -LiteralPath (Join-Path $pg $_) }).Count -gt 0) {
    throw 'An omitted optional component was extracted.'
}
if (-not (Test-Path -LiteralPath (Join-Path $pg 'lib') -PathType Container) -or
    -not (Test-Path -LiteralPath (Join-Path $pg 'share') -PathType Container)) { throw 'Server libraries or support files missing.' }
$files = @(Get-ChildItem -LiteralPath $profile -Recurse -File)
$bytes = ($files | Measure-Object Length -Sum).Sum
Write-Host "Verified real EDB server/CLI profile: $($files.Count) files, $([math]::Round($bytes / 1MB,1)) MiB; complete official archive retained."
function Run-Db([string]$tool, [string[]]$arguments) {
    & (Join-Path $bin $tool) @arguments
    if ($LASTEXITCODE -ne 0) { throw "Disposable test $tool failed ($LASTEXITCODE)." }
}
function Query-Value([string]$database,[string]$sql) {
    $result = @(Run-Db 'psql.exe' @('-X','--no-password','-h','127.0.0.1','-p',"$port",'-U','postgres','-d',$database,'-A','-t','-v','ON_ERROR_STOP=1','-c',$sql))
    return ($result -join [Environment]::NewLine).Trim()
}
$listener = [System.Net.Sockets.TcpListener]::new([System.Net.IPAddress]::Loopback,0)
$listener.Start()
$port = $listener.LocalEndpoint.Port
$listener.Stop()
$data = Join-Path $root 'db-fixture'
$log = Join-Path $root 'postgres-fixture.log'
$pwFile = Join-Path $root 'fixture-pw.txt'
$dump = Join-Path $root 'fixture.dump'
$password = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
$priorPassword = $env:PGPASSWORD
$running = $false
try {
    [IO.File]::WriteAllText($pwFile, $password)
    Run-Db 'initdb.exe' @('-D',$data,'-U','postgres','--auth=scram-sha-256',"--pwfile=$pwFile",'--encoding=UTF8','--locale=C')
    Remove-Item -LiteralPath $pwFile
    $env:PGPASSWORD = $password
    # Only the new temporary data directory and isolated loopback port.
    Run-Db 'pg_ctl.exe' @('-D',$data,'-w','-t','60','-l',$log,'-o',"-h 127.0.0.1 -p $port",'start')
    $running = $true
    if ((Query-Value 'postgres' "SELECT current_setting('listen_addresses')") -ne '127.0.0.1') { throw 'Fixture listener is not loopback-only.' }
    Run-Db 'psql.exe' @('-X','--no-password','-h','127.0.0.1','-p',"$port",'-U','postgres','-d','postgres','-v','ON_ERROR_STOP=1','-c',"CREATE TABLE nf_profile_fixture(v text); INSERT INTO nf_profile_fixture VALUES ('verified synthetic row');")
    if ((Query-Value 'postgres' 'SELECT v FROM nf_profile_fixture') -ne 'verified synthetic row') { throw 'Fixture SQL verification failed.' }
    Run-Db 'pg_dump.exe' @('--no-password','-h','127.0.0.1','-p',"$port",'-U','postgres','-d','postgres','--format=custom',"--file=$dump")
    Run-Db 'createdb.exe' @('--no-password','-h','127.0.0.1','-p',"$port",'-U','postgres','nf_profile_restore')
    Run-Db 'pg_restore.exe' @('--no-password','-h','127.0.0.1','-p',"$port",'-U','postgres','-d','nf_profile_restore','--exit-on-error',$dump)
    if ((Query-Value 'nf_profile_restore' 'SELECT v FROM nf_profile_fixture') -ne 'verified synthetic row') { throw 'Fixture backup/restore verification failed.' }
    Run-Db 'pg_ctl.exe' @('-D',$data,'-w','-t','30','-m','fast','stop')
    $running = $false
    Run-Db 'pg_ctl.exe' @('-D',$data,'-w','-t','60','-l',$log,'-o',"-h 127.0.0.1 -p $port",'start')
    $running = $true
    if ((Query-Value 'postgres' 'SELECT v FROM nf_profile_fixture') -ne 'verified synthetic row') { throw 'Same database did not persist on restart.' }
    Write-Host 'PASS: actual EDB server/CLI profile, authenticated loopback SQL, backup/restore, graceful stop/restart and persistence.'
} finally {
    try {
        if ($running -or (Test-Path -LiteralPath (Join-Path $data 'postmaster.pid'))) {
            Run-Db 'pg_ctl.exe' @('-D',$data,'-w','-t','30','-m','fast','stop')
        }
    } finally {
        $env:PGPASSWORD = $priorPassword
        if (Test-Path -LiteralPath $pwFile) { Remove-Item -LiteralPath $pwFile }
    }
}
