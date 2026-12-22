# Starts Intrusence as two independently managed background processes.
# Run from any working directory: .\scripts\start.ps1
[CmdletBinding()]
param([switch]$NonInteractive)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '_common.ps1')

$root = Get-IntrusenceRoot
$python = Join-Path $root '.venv\Scripts\python.exe'
$frontend = Join-Path $root 'frontend'
$viteEntry = Join-Path $frontend 'node_modules\vite\bin\vite.js'
$logs = Join-Path $root 'logs'
$backendPidFile = Join-Path $logs 'backend.pid'
$frontendPidFile = Join-Path $logs 'frontend.pid'
$backendLog = Join-Path $logs 'backend.log'
$frontendLog = Join-Path $logs 'frontend.log'
$started = @()

function Confirm-SetupStep {
    param([string]$Message)
    if ($NonInteractive) { return $false }
    $answer = Read-Host "$Message [y/N]"
    return ($answer -match '^(y|yes)$')
}

Push-Location $root
try {
    if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
        throw 'Missing .venv\Scripts\python.exe. Install Python 3.12 and create .venv; then pip install -r requirements.txt.'
    }
    if (-not (Test-Path -LiteralPath (Join-Path $root '.env') -PathType Leaf)) {
        throw 'Missing .env. Copy .env.example to .env and set a strong SECRET_KEY (at least 32 characters).'
    }
    $nodeCommand = Get-Command 'node.exe' -ErrorAction SilentlyContinue
    if (-not $nodeCommand) {
        throw 'Node.js not found in PATH. Install Node.js 22.12+ and run npm ci inside frontend.'
    }
    if (-not (Test-Path -LiteralPath $viteEntry -PathType Leaf)) {
        throw 'Vite dependency not installed. Run: cd frontend; npm ci'
    }

    # Fail with an actionable message instead of an opaque traceback at startup.
    & $python -c "from passlib.context import CryptContext; import fastapi, sqlalchemy, sklearn, pandas, numpy, joblib"
    if ($LASTEXITCODE -ne 0) {
        throw 'Missing backend Python dependencies. Run: .\scripts\repair-env.ps1'
    }

    # Require a real key in .env as well as valid backend settings.
    # Deliberately avoid printing secrets or Pydantic validation values.
    $validateEnv = @'
from dotenv import dotenv_values
from backend.config.settings import get_settings
key = dotenv_values(".env").get("SECRET_KEY")
if not key or len(key) < 32 or key == "CHANGE_ME_TO_A_STRONG_RANDOM_STRING":
    raise SystemExit("Invalid SECRET_KEY in .env (minimum 32 characters, not placeholder).")
try:
    get_settings()
except Exception:
    raise SystemExit("Invalid backend environment settings. Review .env.")
'@
    & $python -c $validateEnv
    if ($LASTEXITCODE -ne 0) { throw 'Environment verification failed; backend not launched.' }

    $database = Get-DatabaseState -Python $python
    if ($database.error) { throw "Cannot inspect the existing database: $($database.error)" }
    if ($database.kind -eq 'sqlite' -and -not $database.exists) {
        throw "Database file not found: $($database.file). Restore your existing database; start.ps1 will not recreate it."
    }
    Write-Host "Database: $($database.user_count) user(s), $($database.admin_count) administrator(s)."

    $modelState = Get-ModelArtifactState -Python $python
    if (-not $modelState.valid) {
        $problems = (@($modelState.missing) + @($modelState.mismatched) | Where-Object { $_ }) -join ', '
        Write-Warning "Model artifacts missing or unverified: $problems $($modelState.error)"
        Write-Warning 'Training may overwrite existing model files. Keep your model backup and use the original CSV/options if applicable.'
        if (-not (Confirm-SetupStep 'Run model training now?')) {
            throw 'Models are not ready. Restore a trusted bundle or run: python -m backend.scripts.train_models'
        }
        & $python -m backend.scripts.train_models
        if ($LASTEXITCODE -ne 0) { throw 'Model training failed. See console output.' }
        $modelState = Get-ModelArtifactState -Python $python
        if (-not $modelState.valid) { throw 'Model files failed SHA-256 verification after training.' }
    }
    Write-Host 'Model files verified (manifest hashes match).'

    # Check that the trusted model bundle is actually loadable, not just present.
    & $python -c 'import sys; from backend.services.inference_engine import load_models; sys.exit(0 if load_models() else 1)'
    if ($LASTEXITCODE -ne 0) {
        throw 'Model artifacts passed file checks but could not be loaded. Restore a trusted bundle or retrain.'
    }

    if ([int]$database.admin_count -lt 1) {
        Write-Warning 'No administrator account exists in the existing database.'
        if (-not (Confirm-SetupStep 'Run the interactive create_admin script?')) {
            throw 'An administrator is required. Run: python -m backend.scripts.create_admin'
        }
        & $python -m backend.scripts.create_admin
        if ($LASTEXITCODE -ne 0) { throw 'Administrator creation failed.' }
        $database = Get-DatabaseState -Python $python
        if ([int]$database.admin_count -lt 1) { throw 'No administrator account was found after setup.' }
    }

    # Fail rather than attaching to or replacing unrelated processes.
    foreach ($port in @(8000, 5173)) {
        if (Test-LocalPort -Port $port) {
            throw "Port $port is already in use on 127.0.0.1. Stop its owner manually; this script will not terminate it."
        }
    }

    New-Item -ItemType Directory -Path $logs -Force | Out-Null
    foreach ($record in @(@{ path=$backendPidFile; name='backend' }, @{ path=$frontendPidFile; name='frontend' })) {
        if (Test-Path -LiteralPath $record.path) {
            $existing = Get-ManagedProcess -Path $record.path -Service $record.name
            if ($existing) {
                throw "A tracked $($record.name) process is already running (PID $($existing.Id))."
            }
            Write-Warning "Ignoring an old $($record.name) PID file; no matching running process."
        }
    }

    $backend = Start-Process -FilePath $python -ArgumentList @(
        '-u', '-m', 'uvicorn', 'backend.main:app', '--host', '127.0.0.1', '--port', '8000'
    ) -WorkingDirectory $root -WindowStyle Hidden -RedirectStandardError $backendLog -RedirectStandardOutput (Join-Path $logs 'backend.stdout.log') -PassThru
    Save-ManagedPid -Path $backendPidFile -Process $backend -Service 'backend'
    $started += @{ process=$backend; path=$backendPidFile; service='backend' }

    $frontendProcess = Start-Process -FilePath $nodeCommand.Source -ArgumentList @(
        ('"' + $viteEntry + '"'), '--host', '127.0.0.1', '--port', '5173', '--strictPort'
    ) -WorkingDirectory $frontend -WindowStyle Hidden -RedirectStandardOutput $frontendLog -RedirectStandardError (Join-Path $logs 'frontend.stderr.log') -PassThru
    Save-ManagedPid -Path $frontendPidFile -Process $frontendProcess -Service 'frontend'
    $started += @{ process=$frontendProcess; path=$frontendPidFile; service='frontend' }

    Write-Host 'Waiting for backend health and frontend (up to 30 seconds)...'
    $deadline = (Get-Date).AddSeconds(30)
    $ready = $false
    do {
        foreach ($item in $started) {
            $item.process.Refresh()
            if ($item.process.HasExited) {
                throw "$($item.service) exited during startup (exit code $($item.process.ExitCode)). See logs\$($item.service).log."
            }
        }
        $backendOK = Test-Http200 -Url 'http://127.0.0.1:8000/api/health'
        $frontendOK = Test-Http200 -Url 'http://127.0.0.1:5173/'
        if ($backendOK -and $frontendOK) { $ready = $true; break }
        Start-Sleep -Milliseconds 800
    } while ((Get-Date) -lt $deadline)

    if (-not $ready) { throw 'Startup timed out after 30 seconds. Inspect logs\backend.log and logs\frontend.log.' }
    Write-Host ''
    Write-Host 'Intrusence is running.' -ForegroundColor Green
    Write-Host 'Dashboard: http://127.0.0.1:5173'
    Write-Host 'API health: http://127.0.0.1:8000/api/health'
    Write-Host 'API docs:   http://127.0.0.1:8000/docs'
    Write-Host "Backend PID: $($backend.Id) | Frontend PID: $($frontendProcess.Id)"
    Write-Host 'Stop using: .\scripts\stop.ps1'
} catch {
    $failure = $_.Exception.Message
    # Roll back only processes spawned by this run; never touch pre-existing port owners.
    foreach ($item in $started) {
        $owned = Get-ManagedProcess -Path $item.path -Service $item.service
        if ($owned) {
            Stop-Process -Id $owned.Id -Force -ErrorAction SilentlyContinue
            Remove-Item -LiteralPath $item.path -Force -ErrorAction SilentlyContinue
        }
    }
    Write-Host "Start failed: $failure" -ForegroundColor Red
    exit 1
} finally {
    Pop-Location
}
