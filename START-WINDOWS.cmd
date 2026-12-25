@echo off
setlocal
cd /d "%~dp0"
where docker >nul 2>nul || (echo Install and open Docker Desktop first. & exit /b 1)
docker info >nul 2>nul || (echo Open Docker Desktop and wait for it to start. & exit /b 1)
if not exist ".env" (
  powershell -NoProfile -Command "$ErrorActionPreference='Stop'; function NewHex([int]$n) { $b=New-Object byte[] $n; $rng=[Security.Cryptography.RandomNumberGenerator]::Create(); $rng.GetBytes($b); $rng.Dispose(); return [BitConverter]::ToString($b).Replace('-','').ToLowerInvariant() }; $owner=NewHex 16; $lines=@('NETFUSION_PORT=3000',('NETFUSION_PROJECT_ID='+[guid]::NewGuid()),('NETFUSION_OWNER_ID='+[guid]::NewGuid()),'NETFUSION_OWNER_EMAIL=owner@netfusion.local',('NETFUSION_OWNER_PASSWORD='+$owner),('NF_MYSQL_PASSWORD='+(NewHex 24)),('NF_MYSQL_ROOT_PASSWORD='+(NewHex 24)),('NF_POSTGRES_PASSWORD='+(NewHex 24)),('NF_AUTH_SECRET='+(NewHex 32)),('NETFUSION_SERVICE_TOKEN='+(NewHex 32))); if(Test-Path '.env'){throw '.env exists'}; [IO.File]::WriteAllLines((Join-Path (Get-Location) '.env'),$lines,(New-Object Text.UTF8Encoding($false))); Write-Host 'Login: owner@netfusion.local'; Write-Host ('Password: '+$owner); Write-Host 'Keep .env private.'"
  if errorlevel 1 exit /b 1
)
docker compose up -d --build
if errorlevel 1 (echo Startup failed. Inspect docker compose logs. & exit /b 1)
echo Local console: http://localhost:3000
echo Wait for services; run docker compose ps and docker compose logs frontend to inspect readiness.
endlocal
