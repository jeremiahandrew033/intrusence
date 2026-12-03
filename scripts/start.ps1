$ErrorActionPreference = 'Stop'
$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $root
$python = (Resolve-Path '.venv\Scripts\python.exe').Path
$node = (Get-Command node -ErrorAction Stop).Source
if (!(Test-Path '.env') -or !(Test-Path 'frontend\node_modules\vite\bin\vite.js')) { throw 'Run scripts\setup.ps1 first' }
foreach ($port in @(8000,5173)) {
    if (Get-NetTCPConnection -LocalPort $port -State Listen -ErrorAction SilentlyContinue) { throw "Port $port already in use; refusing to terminate another process." }
}
$runtime = Join-Path $root '.runtime'
New-Item -ItemType Directory -Force $runtime | Out-Null
$processes = @()
try {
    $api = Start-Process -FilePath $python -ArgumentList @('-m','uvicorn','backend.main:app','--host','127.0.0.1','--port','8000') -WorkingDirectory $root -RedirectStandardOutput (Join-Path $runtime 'backend.log') -RedirectStandardError (Join-Path $runtime 'backend-error.log') -PassThru
    $processes += $api
    $ui = Start-Process -FilePath $node -ArgumentList @('node_modules/vite/bin/vite.js','--host','127.0.0.1','--port','5173','--strictPort') -WorkingDirectory (Join-Path $root 'frontend') -RedirectStandardOutput (Join-Path $runtime 'frontend.log') -RedirectStandardError (Join-Path $runtime 'frontend-error.log') -PassThru
    $processes += $ui
    @($processes | ForEach-Object { @{ id = $_.Id; start = $_.StartTime.ToUniversalTime().Ticks; path = $_.Path } }) | ConvertTo-Json | Set-Content (Join-Path $runtime 'processes.json')
    foreach ($url in @('http://localhost:8000/api/health','http://localhost:5173')) {
        $ok = $false
        for ($i=0; $i -lt 40; $i++) {
            try { $null = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 2; $ok = $true; break } catch { Start-Sleep -Seconds 1 }
        }
        if (!$ok) { throw "Startup check failed: $url. Inspect .runtime logs." }
    }
    Write-Host 'Frontend: http://localhost:5173 | API: http://localhost:8000/docs'
    Start-Process 'http://localhost:5173'
} catch {
    foreach ($proc in $processes) { if (!$proc.HasExited) { Stop-Process -Id $proc.Id -ErrorAction SilentlyContinue } }
    throw
}
