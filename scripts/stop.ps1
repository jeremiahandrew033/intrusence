# Stop only the exact backend/frontend processes recorded in logs/*.pid.
[CmdletBinding()]
param()

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '_common.ps1')
$root = Get-IntrusenceRoot
$logs = Join-Path $root 'logs'

foreach ($service in @('frontend', 'backend')) {
    $path = Join-Path $logs "$service.pid"
    if (-not (Test-Path -LiteralPath $path -PathType Leaf)) {
        Write-Host "$service : no PID file (nothing to stop)."
        continue
    }

    $owned = Get-ManagedProcess -Path $path -Service $service
    if (-not $owned) {
        Write-Warning "$service : PID file does not match a running process (stale or reused PID). No process was stopped."
        continue
    }

    try {
        Stop-Process -Id $owned.Id -Force -ErrorAction Stop
        $owned.WaitForExit(5000) | Out-Null
        if (-not $owned.HasExited) {
            throw "Process $($owned.Id) is still running."
        }
        Remove-Item -LiteralPath $path -Force
        Write-Host "$service : stopped PID $($owned.Id)." -ForegroundColor Green
    } catch {
        Write-Warning "$service : could not stop tracked PID $($owned.Id): $($_.Exception.Message)"
    }
}
