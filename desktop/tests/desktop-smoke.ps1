# Independent smoke test for the actual compiled WebView2 host on Windows.
# The --desktop-smoke bypass exists only in a distinct compile-time test build.
# The installed/published production binary must reject that flag.
param(
    [Parameter(Mandatory=$true)][string]$ExePath,
    [Parameter(Mandatory=$true)][string]$ProductionExePath
)
$ErrorActionPreference = 'Stop'
$ExePath = (Resolve-Path -LiteralPath $ExePath).Path
$ProductionExePath = (Resolve-Path -LiteralPath $ProductionExePath).Path
if ($ExePath -eq $ProductionExePath) {
    throw 'Desktop smoke requires separate test and production executables.'
}

function Invoke-BoundedProcess {
    param([string]$Path, [string[]]$Arguments, [int]$TimeoutSeconds)
    $argLine = ($Arguments | ForEach-Object { '"' + $_.Replace('"', '\"') + '"' }) -join ' '
    $p = Start-Process -FilePath $Path -ArgumentList $argLine -PassThru
    try {
        if (-not $p.WaitForExit($TimeoutSeconds * 1000)) {
            throw "Timed out while running $([IO.Path]::GetFileName($Path))"
        }
        return $p.ExitCode
    } finally {
        if (-not $p.HasExited) { Stop-Process -Id $p.Id -Force -ErrorAction SilentlyContinue }
        $p.Dispose()
    }
}

$work = Join-Path ([System.IO.Path]::GetTempPath()) ("nf-desktop-smoke-" + [guid]::NewGuid().ToString('N'))
New-Item -ItemType Directory -Path $work | Out-Null
$fixture = $null
try {
    $result = Join-Path $work 'result.json'
    $hookDeniedResult = Join-Path $work 'production-hook-must-not-run.json'
    $self = Invoke-BoundedProcess -Path $ProductionExePath -Arguments @('--self-test') -TimeoutSeconds 30
    if ($self -ne 0) { throw "Production origin policy self-test failed: $self" }
    $denied = Invoke-BoundedProcess -Path $ProductionExePath -Arguments @('--desktop-smoke', $hookDeniedResult) -TimeoutSeconds 15
    if ($denied -eq 0 -or (Test-Path -LiteralPath $hookDeniedResult)) {
        throw "Test-only desktop harness is available in the production executable."
    }
    $fixturePath = Join-Path $PSScriptRoot 'webview-fixture.py'
    $python = (Get-Command python.exe -ErrorAction Stop).Source
    $fixture = Start-Process -FilePath $python -ArgumentList ('"' + $fixturePath + '" --output "' + $work + '"') -PassThru -WindowStyle Hidden -RedirectStandardOutput (Join-Path $work 'fixture-stdout.log') -RedirectStandardError (Join-Path $work 'fixture-stderr.log')
    $deadline = [DateTime]::UtcNow.AddSeconds(20)
    while (-not (Test-Path -LiteralPath (Join-Path $work 'ready'))) {
        if ($fixture.HasExited) { throw 'Fictional fixture failed to bind its two loopback ports.' }
        if ([DateTime]::UtcNow -ge $deadline) { throw 'Fictional fixture readiness timed out.' }
        Start-Sleep -Milliseconds 100
    }

    $exit = Invoke-BoundedProcess -Path $ExePath -Arguments @('--desktop-smoke', $result) -TimeoutSeconds 90
    if (-not (Test-Path -LiteralPath $result)) { throw "WebView2 produced no actual observation report (exit $exit)." }
    $r = Get-Content -Raw -LiteralPath $result | ConvertFrom-Json
    Write-Host ('Independent WebView2 measurements: ' + ($r | ConvertTo-Json -Compress))
    if ($exit -ne 0 -or $r.passed -ne $true -or $r.navigationSuccess -ne $true -or $r.pageMarker -ne $true) {
        throw "Real WebView2 fixture failed to navigate and execute same-origin DOM script (exit $exit)."
    }
    if ($r.blockedNavigations -lt 1 -or $r.blockedResources -lt 1 -or $r.blockedPopups -lt 1) {
        throw "Real foreign-origin navigation, resource and popup blocks were not all observed."
    }
    foreach ($key in @('hostObjectsAllowed', 'webMessagesEnabled', 'devToolsEnabled', 'externalDropAllowed')) {
        if ($null -eq $r.PSObject.Properties[$key] -or $r.$key -ne $false) {
            throw "Unsafe or unmeasured WebView2 setting: $key"
        }
    }
    if (@($r.errors).Count -ne 0) { throw 'Unexpected desktop smoke errors.' }
    $allowed = @(Get-Content -LiteralPath (Join-Path $work 'allowed.jsonl') | ForEach-Object { $_ | ConvertFrom-Json })
    if (-not ($allowed | Where-Object path -eq '/same-origin-probe') -or -not ($allowed | Where-Object path -eq '/smoke-ready')) {
        throw 'Independent server did not observe both same-origin JS read and completion.'
    }
    if ($allowed | Where-Object path -eq '/alias-canary') { throw 'Alternate loopback host reached the allowed listener despite exact-origin policy.' }
    $foreign = @(Get-Content -LiteralPath (Join-Path $work 'denied.jsonl'))
    if ($foreign.Count -ne 0) {
        throw "Foreign loopback HTTP server saw $($foreign.Count) request(s); browser-side CORS failure is insufficient."
    }
    # The wrapper does not own test fixture services. Closing the test host
    # must not stop them; both listeners are cleaned only by the QA harness.
    if ($fixture.HasExited) { throw 'Desktop host killed the preexisting fixture service.' }
    Write-Host 'PASS: actual WebView2 same-origin DOM, denied-origin canary zero requests, blocked popup/navigation/resource, least privilege settings, production test mode absent.'
} finally {
    if ($fixture -and -not $fixture.HasExited) {
        Stop-Process -Id $fixture.Id -Force -ErrorAction SilentlyContinue
        $fixture.WaitForExit(5000) | Out-Null
    }
    if ($fixture) { $fixture.Dispose() }
    # A WebView2 child may still be releasing a temporary cache on Windows.
    # Retry boundedly; never delete arbitrary paths or application workspace.
    for ($i = 0; $i -lt 20 -and (Test-Path -LiteralPath $work); $i++) {
        try { Remove-Item -LiteralPath $work -Recurse -Force -ErrorAction Stop } catch { Start-Sleep -Milliseconds 200 }
    }
    if (Test-Path -LiteralPath $work) { Write-Warning 'Disposable browser fixture cache cleanup deferred by Windows.' }
}
