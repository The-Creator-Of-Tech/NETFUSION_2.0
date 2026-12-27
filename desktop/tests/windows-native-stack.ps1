<#
.SYNOPSIS
  Exercise the actual isolated Windows Python/Node stack on a GitHub-hosted runner.
.DESCRIPTION
  This script creates NEW temporary MySQL and PostgreSQL clusters, using the
  runner's installed binaries. It never starts, stops, or modifies the runner's
  installed database services, never uses Docker, and never attaches to a
  process already listening on one of the selected ports. It runs the real
  local account/authorization smoke test and the independent raw telemetry
  pivot oracle and real offline PCAP decoder. All evidence and credentials are synthetic/disposable.
  See https://github.com/actions/runner-images/blob/main/images/windows/Windows2025-Readme.md
  and the MySQL 8.4 "Initializing the Data Directory" documentation.
#>
[CmdletBinding()]
param(
    # Tests ONLY the previously supported CLI service entrypoint, never
    # desktop startup or native-capture readiness. This is a separate CI job.
    [switch]$ServiceOnlyOffline,
    [switch]$DesktopOffline,
    [string]$PrebuiltResources,
    [string]$PrebuiltSmokeExe
)

$ErrorActionPreference = 'Stop'
Set-StrictMode -Version Latest
if (-not $IsWindows -or $env:GITHUB_ACTIONS -ne 'true' -or
    $env:RUNNER_ENVIRONMENT -ne 'github-hosted' -or [string]::IsNullOrWhiteSpace($env:RUNNER_TEMP)) {
    throw 'This acceptance script is confined to disposable GitHub-hosted Windows runners.'
}

if ($ServiceOnlyOffline -and $DesktopOffline) { throw "Choose exactly one test profile." }
if ([bool]$PrebuiltResources -ne [bool]$PrebuiltSmokeExe -or ($PrebuiltResources -and -not $ServiceOnlyOffline)) {
    throw 'Prebuilt resources and smoke executable must both be supplied in service-only mode.'
}

$repo = (Resolve-Path (Join-Path $PSScriptRoot '../..')).Path
$null = Set-Location -LiteralPath $repo
foreach ($state in @('.env', '.env.native', 'runtime')) {
    if (Test-Path -LiteralPath (Join-Path $repo $state)) {
        throw "Refusing to use a non-fresh workspace ($state already exists)."
    }
}
# Match the real launcher, keeping the database ports independent from the
# runner's installed DB services (which we never touch).
$mysqlPort = 33306
$pgPort = 35432
foreach ($port in @($mysqlPort, $pgPort, 3000, 4000, 8000)) {
    if (Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue) {
        throw "Refusing to start test: required port $port already has a listener."
    }
}

function Get-BinaryCandidates([string]$name, [string[]]$candidates) {
    # Get-Command may return multiple ApplicationInfo objects even without
    # -All, including Windows Store aliases. Never cast their Source array to
    # one string or launch an alias. Prefer explicit setup-action/image paths.
    $discovered = @(
        Get-Command $name -CommandType Application -All -ErrorAction SilentlyContinue |
            ForEach-Object { $_.Source }
    )
    foreach ($path in @($candidates) + $discovered | Select-Object -Unique) {
        if ($path -and [IO.Path]::IsPathFullyQualified($path) -and
            $path -notmatch '[\\/]WindowsApps[\\/]' -and
            (Test-Path -LiteralPath $path -PathType Leaf)) {
            (Resolve-Path -LiteralPath $path).Path
        }
    }
}
function Find-Binary([string]$name, [string[]]$candidates) {
    $path = Get-BinaryCandidates $name $candidates | Select-Object -First 1
    if ($path) { return $path }
    throw "Required runner binary missing: $name (consult the Windows2025 runner image manifest)."
}
function Find-Python312 {
    $explicit = @()
    if ($env:pythonLocation) { $explicit += (Join-Path $env:pythonLocation 'python.exe') }
    foreach ($path in @(Get-BinaryCandidates 'python.exe' $explicit)) {
        try {
            & $path '-I' '-c' 'import sys; raise SystemExit(0 if sys.version_info[:2] == (3, 12) else 1)' *> $null
            if ($LASTEXITCODE -eq 0) { return $path }
        } catch { }
    }
    throw 'The setup-python Python 3.12 runtime could not be validated.'
}
function Invoke-Checked([string]$command, [string[]]$arguments) {
    & $command @arguments
    if ($LASTEXITCODE -ne 0) { throw "Required command failed: $([IO.Path]::GetFileName($command)), exit $LASTEXITCODE" }
}
function New-Password {
    $value = [Convert]::ToHexString([Security.Cryptography.RandomNumberGenerator]::GetBytes(24)).ToLowerInvariant()
    Write-Host "::add-mask::$value"
    return $value
}
function Spawn-Process([string]$exe, [string[]]$arguments, [string]$cwd) {
    # ProcessStartInfo.ArgumentList preserves individual arguments without shell
    # interpolation, including paths containing spaces. Read both streams
    # asynchronously to avoid deadlocking a child during a long first build.
    $start = [Diagnostics.ProcessStartInfo]::new()
    $start.FileName = $exe
    $start.WorkingDirectory = $cwd
    $start.UseShellExecute = $false
    $start.CreateNoWindow = $true
    $start.RedirectStandardOutput = $true
    $start.RedirectStandardError = $true
    foreach ($arg in $arguments) { $start.ArgumentList.Add($arg) }
    $child = [Diagnostics.Process]::Start($start)
    if ($null -eq $child) { throw 'Could not create owned subprocess.' }
    return @{ Process = $child; Out = $child.StandardOutput.ReadToEndAsync(); Err = $child.StandardError.ReadToEndAsync() }
}
function Spawn-ServiceOnly([string]$python, [string]$cwd, [string]$fixture) {
    # Existing public CLI entrypoint. No desktop executable, no wrapper, no
    # wrapper bypass, no fake prerequisite. Keep build diagnostics on ephemeral
    # disk; redact on failure rather than printing possible DSNs/secrets.
    $stdout = Join-Path $fixture 'service-only.stdout.log'
    $stderr = Join-Path $fixture 'service-only.stderr.log'
    $process = Start-Process -FilePath $python -WorkingDirectory $cwd -ArgumentList @('-u','scripts/start_native.py') -RedirectStandardOutput $stdout -RedirectStandardError $stderr -NoNewWindow -PassThru
    return @{ Process = $process; OutFile = $stdout; ErrFile = $stderr }
}
function Stop-Owned($child) {
    if ($null -eq $child) { return }
    try {
        if (-not $child.Process.HasExited) {
            # Only the process tree created by this script, never another
            # instance of node/python/mysql nor a pre-existing service.
            $child.Process.Kill($true)
            if (-not $child.Process.WaitForExit(20000)) { throw 'Owned process did not exit.' }
        }
    } finally {
        $child.Process.Dispose()
    }
}
function Show-Redacted([string]$value) {
    foreach ($secret in $script:allSecrets) { $value = $value.Replace($secret, '[REDACTED]') }
    $value = $value -replace '(?i)(postgres(?:ql)?|mysql)://[^\s]+', '[DATABASE_URL REDACTED]'
    $value = $value -replace '(?i)Bearer\s+[^\s,;"]+', 'Bearer [REDACTED]'
    ($value -split '\r?\n' | Select-Object -Last 50) | Write-Host
}
function Show-FailureLogs {
    foreach ($path in @('runtime/gateway.log', 'runtime/backend.log', 'runtime/frontend.log')) {
        $full = Join-Path $repo $path
        if (Test-Path -LiteralPath $full -PathType Leaf) {
            Write-Host "Redacted diagnostics: $path"
            Show-Redacted ((Get-Content -LiteralPath $full -Tail 80) -join "`n")
        }
    }
}
function Wait-Loopback([int]$port, [string]$label, $child = $null) {
    $until = [DateTime]::UtcNow.AddSeconds(60)
    while ([DateTime]::UtcNow -lt $until) {
        if ($null -ne $child -and $child.Process.HasExited) { throw "$label exited before readiness." }
        $tcp = [Net.Sockets.TcpClient]::new()
        try {
            $pending = $tcp.ConnectAsync([Net.IPAddress]::Loopback, $port)
            if ($pending.Wait(500) -and $tcp.Connected) { return }
        } catch { } finally { $tcp.Dispose() }
        Start-Sleep -Milliseconds 500
    }
    throw "$label did not accept loopback connections."
}
function Assert-LocalListeners([int]$port) {
    $rows = @(Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction Stop)
    if ($rows.Count -eq 0 -or @($rows | Where-Object LocalAddress -NotIn @('127.0.0.1','::1')).Count -gt 0) {
        throw "Port $port is not confined to loopback."
    }
}

function Wait-DesktopReady($appChild, [string]$readyMarker) {
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $false
    $handler.AllowAutoRedirect = $false
    $client = [Net.Http.HttpClient]::new($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(3)
    try {
        $ready = $false
        $deadline = [DateTime]::UtcNow.AddMinutes(22)
        while ([DateTime]::UtcNow -lt $deadline) {
            if ($appChild.Process.HasExited) { throw "Desktop lifecycle exited before readiness: $($appChild.Process.ExitCode)" }
            if (-not (Test-Path -LiteralPath $readyMarker -PathType Leaf)) { Start-Sleep -Seconds 3; continue }
            try {
                $response = $client.GetAsync('http://localhost:3000/login').GetAwaiter().GetResult()
                try {
                    if ([int]$response.StatusCode -eq 200) { $ready = $true; break }
                } finally { $response.Dispose() }
            } catch { }
            Start-Sleep -Seconds 3
        }
        if (-not $ready) { throw 'Native stack failed readiness deadline.' }
    } finally { $client.Dispose() }
    if ((Get-Content -LiteralPath $readyMarker -Raw).Trim() -ne 'ready') {
        throw 'Desktop lifecycle did not attest readiness.'
    }
    foreach ($port in @(3000,4000,8000)) { Assert-LocalListeners $port }

}

function Wait-ServiceOnlyReady($child) {
    $handler = [Net.Http.HttpClientHandler]::new()
    $handler.UseProxy = $false
    $handler.AllowAutoRedirect = $false
    $client = [Net.Http.HttpClient]::new($handler)
    $client.Timeout = [TimeSpan]::FromSeconds(3)
    try {
        $deadline = [DateTime]::UtcNow.AddMinutes(35)
        $ready = $false
        while ([DateTime]::UtcNow -lt $deadline) {
            if ($child.Process.HasExited) { throw "Standalone service CLI exited before readiness: $($child.Process.ExitCode)" }
            try {
                $response = $client.GetAsync('http://localhost:3000/login').GetAwaiter().GetResult()
                try {
                    if ([int]$response.StatusCode -eq 200) { $ready = $true; break }
                } finally { $response.Dispose() }
            } catch { }
            Start-Sleep -Seconds 3
        }
        if (-not $ready) { throw 'Standalone service CLI failed readiness deadline.' }
    } finally { $client.Dispose() }
    foreach ($port in @(3000,4000,8000)) { Assert-LocalListeners $port }
}
function Stop-ServiceOnlyAndAssert($child) {
    # Only CI-owned process tree. This does not test the desktop Job lifecycle.
    if (-not $child.Process.HasExited) {
        $child.Process.Kill($true)
        if (-not $child.Process.WaitForExit(20000)) { throw 'Standalone CLI process did not exit.' }
    }
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    do {
        $remaining = @(Get-NetTCPConnection -State Listen -LocalPort @(3000,4000,8000) -ErrorAction SilentlyContinue)
        if ($remaining.Count -eq 0) { return }
        Start-Sleep -Milliseconds 500
    } while ([DateTime]::UtcNow -lt $deadline)
    throw 'Standalone CLI shutdown left unexpected app listeners; never kill a process solely by port.'
}

function Stop-DesktopAndAssert($appChild, [string]$readyMarker) {
    # Stop through the actual lifecycle API, not an external port-based kill.
    [IO.File]::WriteAllText("$readyMarker.stop", 'stop', [Text.Encoding]::ASCII)
    if (-not $appChild.Process.WaitForExit(60000) -or $appChild.Process.ExitCode -ne 0) {
        throw 'Desktop lifecycle did not stop cleanly.'
    }
    foreach ($port in @(3000,4000,8000)) {
        if (Get-NetTCPConnection -State Listen -LocalPort $port -ErrorAction SilentlyContinue) {
            throw "Desktop shutdown left a listener on $port."
        }
    }
}

$mysqlD = Find-Binary 'mysqld.exe' @(
    "$env:ProgramFiles\MySQL\MySQL Server 8.4\bin\mysqld.exe",
    "C:\tools\mysql\bin\mysqld.exe"
)
$mysqlBin = Split-Path -Parent $mysqlD
$mysql = Join-Path $mysqlBin 'mysql.exe'
$mysqlAdmin = Join-Path $mysqlBin 'mysqladmin.exe'
$pgBin = "$env:ProgramFiles\PostgreSQL\17\bin"
if ($env:PGBIN) { $pgBin = $env:PGBIN }
$initDb = Find-Binary 'initdb.exe' @((Join-Path $pgBin 'initdb.exe'))
$pgCtl = Join-Path (Split-Path -Parent $initDb) 'pg_ctl.exe'
$psql = Join-Path (Split-Path -Parent $initDb) 'psql.exe'
$python = Find-Python312
$node = Find-Binary 'node.exe' @()
$tshark = Find-Binary 'tshark.exe' @((Join-Path $env:ProgramFiles 'Wireshark/tshark.exe'))
Invoke-Checked $tshark @('--version')
foreach ($tool in @($mysql, $mysqlAdmin, $psql, $pgCtl)) {
    if (-not (Test-Path -LiteralPath $tool -PathType Leaf)) { throw "DB utility missing: $([IO.Path]::GetFileName($tool))" }
}
Invoke-Checked $mysqlD @('--version')
Invoke-Checked $psql @('--version')
Invoke-Checked $python @('--version')
Invoke-Checked $node @('--version')
if ((& $node '--version') -notmatch '^v24\.') { throw 'Node.js 24 is required.' }

$tag = [Guid]::NewGuid().ToString('N').Substring(0,12)
$fixture = Join-Path $env:RUNNER_TEMP "netfusion-native-$tag"
if (Test-Path -LiteralPath $fixture) { throw 'Unexpected fixture collision.' }
New-Item -ItemType Directory -Path $fixture | Out-Null
# The PostgreSQL Windows utilities start a restricted token. Explicitly grant
# this runner's own user SID access to ONLY this new disposable fixture.
$identity = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
Invoke-Checked 'icacls.exe' @($fixture, '/grant', "*${identity}:(OI)(CI)F")
$mysqlData = Join-Path $fixture 'mysql'
$pgData = Join-Path $fixture 'postgres'
$mysqlLog = Join-Path $fixture 'mysql.log'
$pgLog = Join-Path $fixture 'postgres.log'
$pgPwFile = Join-Path $fixture 'pg-initial-password.txt'
$mysqlClient = Join-Path $fixture 'mysql-client.cnf'
$mysqlPassword = New-Password
$pgPassword = New-Password
$mysqlRoot = New-Password
$pgRoot = New-Password
$script:allSecrets = @($mysqlPassword, $pgPassword, $mysqlRoot, $pgRoot)
$mysqlChild = $null
$appChild = $null
$serviceChild = $null
$readyMarker = Join-Path $fixture 'desktop-native.ready'
$loopbackProof = Join-Path $fixture 'actual-loopback-proof.json'
$restoredProof = Join-Path $fixture 'restored-capabilities-proof.json'
$pgStarted = $false
$mysqlRootSet = $false

try {
    # New MySQL data directory only. No option files or installed instance
    # defaults are read. Disable the separate X-protocol listener.
    Invoke-Checked $mysqlD @('--no-defaults', '--initialize-insecure', "--basedir=$(Split-Path -Parent $mysqlBin)", "--datadir=$mysqlData", "--log-error=$mysqlLog")
    $mysqlChild = Spawn-Process $mysqlD @('--no-defaults', "--basedir=$(Split-Path -Parent $mysqlBin)", "--datadir=$mysqlData", "--port=$mysqlPort", '--bind-address=127.0.0.1', '--mysqlx=OFF', "--log-error=$mysqlLog") $fixture
    Wait-Loopback $mysqlPort 'Fresh MySQL fixture' $mysqlChild
    Assert-LocalListeners $mysqlPort
    # SQL and generated credentials pass over stdin, not process arguments.
    $mysqlSql = @"
ALTER USER 'root'@'localhost' IDENTIFIED BY '$mysqlRoot';
CREATE DATABASE netfusion2_frontend CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;
CREATE USER 'netfusion_ci_$tag'@'127.0.0.1' IDENTIFIED BY '$mysqlPassword';
GRANT ALL PRIVILEGES ON netfusion2_frontend.* TO 'netfusion_ci_$tag'@'127.0.0.1';
"@
    $mysqlSql | & $mysql '--no-defaults' '--protocol=tcp' '--host=127.0.0.1' "--port=$mysqlPort" '--user=root' '--batch'
    if ($LASTEXITCODE -ne 0) { throw 'Could not provision the dedicated MySQL fixture.' }
    $mysqlRootSet = $true
    [IO.File]::WriteAllText($mysqlClient, "[client]`nuser=root`npassword=$mysqlRoot`nprotocol=tcp`nhost=127.0.0.1`nport=$mysqlPort`n", [Text.Encoding]::ASCII)

    # New PostgreSQL directory, authenticated from first connection.
    [IO.File]::WriteAllText($pgPwFile, "$pgRoot`n", [Text.Encoding]::ASCII)
    Invoke-Checked $initDb @('-D', $pgData, '-U', 'postgres', '--auth=scram-sha-256', '--encoding=UTF8', '--locale=C', "--pwfile=$pgPwFile")
    Remove-Item -LiteralPath $pgPwFile
    # pg_ctl safely applies PostgreSQL's Windows restricted token.
    Invoke-Checked $pgCtl @('-D', $pgData, '-l', $pgLog, '-o', "-h 127.0.0.1 -p $pgPort", '-w', '-t', '60', 'start')
    $pgStarted = $true
    Assert-LocalListeners $pgPort
    $oldPgPassword = $env:PGPASSWORD
    try {
        $env:PGPASSWORD = $pgRoot
        $pgSql = @"
CREATE ROLE netfusion_ci_$tag LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE PASSWORD '$pgPassword';
CREATE DATABASE netfusion2_backend OWNER netfusion_ci_$tag;
"@
        $pgSql | & $psql '-h' '127.0.0.1' '-p' "$pgPort" '-U' 'postgres' '-d' 'postgres' '-X' '-w' '-v' 'ON_ERROR_STOP=1' '-q'
        if ($LASTEXITCODE -ne 0) { throw 'Could not provision the dedicated PostgreSQL fixture.' }
    } finally { $env:PGPASSWORD = $oldPgPassword }

    # setup.py normally prints first-run login credentials; suppress its output
    # and mask every generated secret before the app or diagnostics run.
    & $python 'scripts/setup.py' *> $null
    if ($LASTEXITCODE -ne 0) { throw 'Local owner configuration generation failed.' }
    foreach ($line in Get-Content -LiteralPath (Join-Path $repo '.env')) {
        if ($line -match '^[A-Z_]*(?:PASSWORD|SECRET|TOKEN|KEY)=([^\r\n]+)$') {
            $secret = $Matches[1]
            Write-Host "::add-mask::$secret"
            $script:allSecrets += $secret
        }
    }
    $native = @(
        "NF_NATIVE_MYSQL_URL=mysql://netfusion_ci_${tag}:${mysqlPassword}@127.0.0.1:${mysqlPort}/netfusion2_frontend",
        "NF_NATIVE_POSTGRES_URL=postgresql://netfusion_ci_${tag}:${pgPassword}@127.0.0.1:${pgPort}/netfusion2_backend?schema=public",
        "TSHARK_PATH=$tshark"
    )
    [IO.File]::WriteAllLines((Join-Path $repo '.env.native'), $native, [Text.Encoding]::ASCII)

    if ($ServiceOnlyOffline) {
        Write-Host 'SERVICE-ONLY OFFLINE acceptance: actual native CLI services and real managed dependency receipt; not desktop or Npcap.'
        # This checked-out workspace is a fresh disposable runner fixture.
        # Exercise the same production receipt writer/reader with real Node,
        # Next, Python and database services, without claiming the separate
        # desktop-owned driver gate or managed private DB initialization.
        $headRevision = (& git -C $repo rev-parse HEAD).Trim()
        $workspaceIdentity = $headRevision
        if ($PrebuiltResources) {
            if ((Get-Content -LiteralPath (Join-Path $PrebuiltResources 'Source-Revision.txt') -Raw).Trim() -ne $headRevision) {
                throw 'Portable release source revision does not match the tested checkout.'
            }
            $workspaceIdentity = ((Get-Content -LiteralPath (Join-Path $PrebuiltResources 'Workspace-SHA256.txt') -Raw).Trim() -split '\s+')[0]
            if ($workspaceIdentity -notmatch '^[a-f0-9]{64}$') { throw 'Invalid workspace SHA256' }
        }
        [IO.File]::WriteAllText((Join-Path $repo '.managed-workspace'), $workspaceIdentity, [Text.Encoding]::ASCII)
        if ($PrebuiltResources) {
            $stage = Start-Process -FilePath $PrebuiltSmokeExe -ArgumentList @('--frontend-payload-smoke', ('"'+$PrebuiltResources+'"'), ('"'+$repo+'"')) -PassThru
            if (-not $stage.WaitForExit(900000)) { $stage.Kill(); throw 'Actual release frontend staging timed out.' }
            if ($stage.ExitCode -ne 0) { throw "Actual release frontend staging failed: $($stage.ExitCode)." }
            $env:NF_PREBUILT_FRONTEND_READY = $repo
        }
        $env:NF_MANAGED_WORKSPACE = $repo
        $receipt = Join-Path $repo 'runtime/prepared-dependencies.json'
        $serviceChild = Spawn-ServiceOnly $python $repo $fixture
        Wait-ServiceOnlyReady $serviceChild
        if ($PrebuiltResources) {
            if (-not (Select-String -LiteralPath $serviceChild.OutFile -SimpleMatch 'Verified bundled standalone frontend; no frontend npm install or build needed.' -Quiet) -or
                (Test-Path -LiteralPath (Join-Path $repo 'frontend/node_modules')) -or
                (Test-Path -LiteralPath (Join-Path $repo 'frontend/.next'))) {
                throw 'Actual bundled frontend was not used without local compilation.'
            }
            Write-Host 'PASS exact portable artifact frontend staged and used without local frontend npm install or build.'
        } else {
            if (-not (Select-String -LiteralPath $serviceChild.OutFile -SimpleMatch 'NF_DESKTOP:PHASE_FRONTEND' -Quiet) -or
                -not (Select-String -LiteralPath $serviceChild.OutFile -SimpleMatch 'Verified source-bound NetFusion HSL archive:' -Quiet) -or
                (Select-String -LiteralPath $serviceChild.OutFile -SimpleMatch 'Verified bundled standalone frontend; no frontend npm install or build needed.' -Quiet)) {
                throw 'Source-bootstrap launch did not verify and build pinned local frontend.'
            }
            foreach ($required in @('runtime/frontend-prepared/app/server.js','runtime/frontend-prepared/migrations/node_modules/prisma/build/index.js','runtime/frontend-prepared/third-party-notices.zip')) {
                if (-not (Test-Path -LiteralPath (Join-Path $repo $required) -PathType Leaf)) { throw 'Source-bootstrap prepared deployment incomplete.' }
            }
            Write-Host 'PASS actual source-bootstrap launch created verified compact local frontend and notices.'
        }
        Invoke-Checked $python @('scripts/smoke.py')
        Invoke-Checked $python @('scripts/analyst_smoke.py', '--disposable-pilot')
        Invoke-Checked $python @('scripts/analyst_pivot_smoke.py', '--disposable-pilot')
        Invoke-Checked $python @('scripts/restored_capabilities_smoke.py','--disposable-pilot','--proof',$restoredProof)
        Invoke-Checked $python @('scripts/restored_capabilities_smoke.py','--disposable-pilot','--proof',$restoredProof,'--pdf-only')
        Stop-ServiceOnlyAndAssert $serviceChild
        Stop-Owned $serviceChild
        $serviceChild = $null
        # The initial actual HTTP/health/evidence requests must not change any
        # immutable Next build artifact. In particular the previous bug
        # materialized .next/server/route-cache on first request. Verify the
        # complete real receipt, then require a cache-hit startup and verify
        # the same receipt again after further authenticated requests.
        Invoke-Checked $python @('-B','desktop/tests/verify-real-prepared-receipt.py')
        $receiptHash = (Get-FileHash -LiteralPath $receipt -Algorithm SHA256).Hash
        $env:NF_PREBUILT_FRONTEND_READY = $null
        $serviceChild = Spawn-ServiceOnly $python $repo $fixture
        Wait-ServiceOnlyReady $serviceChild
        if (-not (Select-String -LiteralPath $serviceChild.OutFile -SimpleMatch 'Verified prepared application dependencies; offline restart without rebuilding.' -Quiet)) {
            throw 'Real Windows restart did not use the verified prepared dependency receipt.'
        }
        Invoke-Checked $python @('scripts/smoke.py')
        Invoke-Checked $python @('scripts/analyst_smoke.py','--disposable-pilot','--verify-cli-persisted')
        Invoke-Checked $python @('scripts/restored_capabilities_smoke.py','--disposable-pilot','--proof',$restoredProof,'--verify-persisted')
        Stop-ServiceOnlyAndAssert $serviceChild
        Stop-Owned $serviceChild
        $serviceChild = $null
        Invoke-Checked $python @('-B','desktop/tests/verify-real-prepared-receipt.py')
        if ((Get-FileHash -LiteralPath $receipt -Algorithm SHA256).Hash -ne $receiptHash -or
            @(Get-ChildItem -LiteralPath (Join-Path $repo 'runtime') -Directory -Filter 'venv-rejected-*').Count -ne 0) {
            throw 'A real service restart unexpectedly rebuilt or replaced prepared dependencies.'
        }
        Write-Host 'PASS real prepared receipt survives actual Next HTTP/API requests, stop/restart, and evidence persistence.'
        Wait-Loopback $mysqlPort 'Independent MySQL fixture' $mysqlChild
        Wait-Loopback $pgPort 'Independent PostgreSQL fixture'
        Write-Host 'PASS SERVICE-ONLY OFFLINE acceptance: authenticated CLI services, golden PCAP analysis, evidence pivots and isolated databases. Desktop/Npcap gate remains separate and mandatory.'
        return
    }

    # Build the actual app with the CI-only native integration entry point.
    # The release installer is built separately WITHOUT DesktopSmoke. The
    # hook exercises the same Windows job ownership, wrapper startup and
    # health validation as the normal desktop UI, against this real workspace.
    $desktopPublish = Join-Path $fixture 'desktop-smoke'
    Push-Location (Join-Path $repo 'desktop')
    try {
        Invoke-Checked 'dotnet' @('--version')
        Invoke-Checked 'dotnet' @('publish', 'NetFusion.Desktop/NetFusion.Desktop.csproj',
            '-c', 'Release', '-r', 'win-x64', '--self-contained', 'true',
            '-p:DesktopSmoke=true', '-o', $desktopPublish)
    } finally { Pop-Location }
    $desktopExe = Join-Path $desktopPublish 'NetFusion.Desktop.exe'
    if (-not (Test-Path -LiteralPath $desktopExe -PathType Leaf)) {
        throw 'Windows native integration desktop executable missing.'
    }
    # First launch installs pinned dependencies, provisions the database and
    # builds Next. Redirect streams so generated secrets are not printed.
    $smokeMode = if ($DesktopOffline) { '--native-offline-start-smoke' } else { '--native-start-smoke' }
    $appChild = Spawn-Process $desktopExe @($smokeMode, $repo, $readyMarker) $repo
    Wait-DesktopReady $appChild $readyMarker

    # Real HTTP acceptance, authenticated to the fresh local owner, using
    # fictional telemetry, golden offline captures and real, authorized isolated
    # loopback traffic only. No external targets, scan, external API or Docker.
    Invoke-Checked $python @('scripts/smoke.py')
    if ($DesktopOffline) {
        $handoffProof = Join-Path $fixture 'offline-handoff.json'
        Invoke-Checked $python @('scripts/analyst_smoke.py','--disposable-pilot')
        Invoke-Checked $python @('scripts/analyst_pivot_smoke.py','--disposable-pilot')
        Invoke-Checked $python @('scripts/restored_capabilities_smoke.py','--disposable-pilot','--proof',$restoredProof,'--offline-profile')
        Invoke-Checked $python @('scripts/restored_capabilities_smoke.py','--disposable-pilot','--proof',$restoredProof,'--pdf-only','--offline-profile')
        Invoke-Checked $python @('scripts/offline_profile_smoke.py','--disposable-pilot','--proof',$handoffProof)
    } else {
    Invoke-Checked $python @('scripts/analyst_smoke.py', '--disposable-pilot', '--actual-loopback', '--loopback-proof', $loopbackProof)
    Invoke-Checked $python @('scripts/analyst_pivot_smoke.py', '--disposable-pilot')
    Invoke-Checked $python @('scripts/restored_capabilities_smoke.py','--disposable-pilot','--proof',$restoredProof,'--actual-bounded-loopback')
    Invoke-Checked $python @('scripts/restored_capabilities_smoke.py','--disposable-pilot','--proof',$restoredProof,'--pdf-only')
    }
    Stop-DesktopAndAssert $appChild $readyMarker
    Stop-Owned $appChild
    $appChild = $null
    # Restart the entire desktop-owned stack against the same dedicated DBs
    # and local evidence store. Verify persisted actual Npcap artifacts via a
    # fresh authenticated session; never re-upload captures after shutdown.
    $readyMarker = Join-Path $fixture 'desktop-native-restarted.ready'
    $appChild = Spawn-Process $desktopExe @($smokeMode, $repo, $readyMarker) $repo
    Wait-DesktopReady $appChild $readyMarker
    if ($DesktopOffline) {
        Invoke-Checked $python @('scripts/analyst_smoke.py','--disposable-pilot','--verify-cli-persisted')
        Invoke-Checked $python @('scripts/restored_capabilities_smoke.py','--disposable-pilot','--proof',$restoredProof,'--verify-persisted','--offline-profile')
        Invoke-Checked $python @('scripts/offline_profile_smoke.py','--disposable-pilot','--proof',$handoffProof,'--verify-persisted')
    } else {
    Invoke-Checked $python @('scripts/analyst_smoke.py', '--disposable-pilot', '--verify-loopback-proof', $loopbackProof)
    Invoke-Checked $python @('scripts/restored_capabilities_smoke.py','--disposable-pilot','--proof',$restoredProof,'--verify-persisted')
    }
    Stop-DesktopAndAssert $appChild $readyMarker
    Stop-Owned $appChild
    $appChild = $null
    if (-not $DesktopOffline) { Remove-Item -LiteralPath $loopbackProof }
    # DB fixtures are independent of the desktop job and must stay reachable.
    Wait-Loopback $mysqlPort 'Independent MySQL fixture' $mysqlChild
    Wait-Loopback $pgPort 'Independent PostgreSQL fixture'
    if ($DesktopOffline) {
        Write-Host 'PASS actual Windows desktop-owned offline lifecycle: decoder, authenticated retained evidence and handoff, active collection denied, restart and data persistence. No physical capture validation.'
    } else {
    Write-Host 'PASS actual Windows desktop lifecycle and native services: auth, golden PCAP comparison, actual Npcap evidence/review/report retained across clean restart, independent evidence pivot, external DBs retained.'
    }
} catch {
    if ($serviceChild) {
        foreach ($log in @($serviceChild.OutFile, $serviceChild.ErrFile)) {
            if (Test-Path -LiteralPath $log -PathType Leaf) {
                Write-Host "Redacted standalone CLI diagnostic: $([IO.Path]::GetFileName($log))"
                Show-Redacted ((Get-Content -LiteralPath $log -Tail 80) -join "`n")
            }
        }
    }
    if (Test-Path -LiteralPath "$readyMarker.error" -PathType Leaf) {
        Write-Host 'Desktop readiness error marker (redacted):'
        Show-Redacted (Get-Content -LiteralPath "$readyMarker.error" -Raw)
    }
    if ($appChild -and $appChild.Process.HasExited) {
        Show-Redacted ($appChild.Out.GetAwaiter().GetResult())
        Show-Redacted ($appChild.Err.GetAwaiter().GetResult())
    }
    Show-FailureLogs
    foreach ($log in @($mysqlLog,$pgLog)) {
        if (Test-Path -LiteralPath $log -PathType Leaf) {
            Show-Redacted ((Get-Content -LiteralPath $log -Tail 30) -join "`n")
        }
    }
    throw
} finally {
    if ($appChild -and -not $appChild.Process.HasExited) {
        [IO.File]::WriteAllText("$readyMarker.stop", 'stop', [Text.Encoding]::ASCII)
        $null = $appChild.Process.WaitForExit(15000)
    }
    Stop-Owned $appChild
    Stop-Owned $serviceChild
    if ($pgStarted) {
        & $pgCtl '-D' $pgData '-m' 'fast' '-w' '-t' '30' 'stop' *> $null
        if ($LASTEXITCODE -ne 0) { Write-Warning 'Disposable PostgreSQL fixture stop failed; runner teardown will remove it.' }
    }
    if ($mysqlChild -and -not $mysqlChild.Process.HasExited) {
        if ($mysqlRootSet -and (Test-Path -LiteralPath $mysqlClient)) {
            & $mysqlAdmin "--defaults-file=$mysqlClient" 'shutdown' *> $null
            if ($LASTEXITCODE -eq 0) { $null = $mysqlChild.Process.WaitForExit(20000) }
        }
    }
    Stop-Owned $mysqlChild
    # Every path was fresh and generated by this script on the disposable
    # runner. Avoid recursive deletion if a DB lock survives; CI itself is
    # ephemeral. Do not upload private configs/logs/fixture databases.
    if ($ServiceOnlyOffline) { $env:NF_MANAGED_WORKSPACE = $null; $env:NF_PREBUILT_FRONTEND_READY = $null }
    foreach ($path in @($pgPwFile,$mysqlClient,$loopbackProof,$restoredProof,(Join-Path $repo '.env'),(Join-Path $repo '.env.native'),(Join-Path $repo '.managed-workspace'))) {
        if (Test-Path -LiteralPath $path -PathType Leaf) { Remove-Item -LiteralPath $path }
    }
}
