# Read-only status report. Never initializes or modifies the database.
[CmdletBinding()]
param([switch]$NoLogin)

$ErrorActionPreference = 'Stop'
. (Join-Path $PSScriptRoot '_common.ps1')
$root = Get-IntrusenceRoot
$python = Join-Path $root '.venv\Scripts\python.exe'
$logs = Join-Path $root 'logs'

Push-Location $root
try {
    Write-Host '=== Intrusence Windows status ==='
    foreach ($service in @(@{name='backend'; port=8000}, @{name='frontend'; port=5173})) {
        $listening = Test-LocalPort -Port $service.port
        $tracked = Get-ManagedProcess -Path (Join-Path $logs "$($service.name).pid") -Service $service.name
        $ownerText = if ($tracked) { "tracked PID $($tracked.Id)" } else { 'not tracked by start.ps1' }
        Write-Host "$($service.name) port $($service.port): $(if ($listening) {'OPEN'} else {'CLOSED'}) ($ownerText)"
    }
    $healthy = Test-Http200 -Url 'http://127.0.0.1:8000/api/health'
    Write-Host "GET /api/health: $(if ($healthy) {'HTTP 200'} else {'not healthy / unreachable'})"

    if (Test-Path -LiteralPath $python -PathType Leaf) {
        try {
            $database = Get-DatabaseState -Python $python
            if ($database.kind -eq 'sqlite') {
                Write-Host "SQLite file: $($database.file)"
                Write-Host "Database exists: $($database.exists)"
            } else {
                Write-Host "Database type: $($database.kind) (external database URL)"
            }
            if ($database.error) {
                Write-Warning $database.error
            } else {
                Write-Host "Users: $($database.user_count) | Admins: $($database.admin_count)"
            }
        } catch {
            Write-Warning "Could not inspect database: $($_.Exception.Message)"
        }
    } else {
        Write-Warning 'Python virtual environment not found; cannot check database.'
    }

    if (-not $NoLogin -and $healthy) {
        $answer = Read-Host 'Check loaded ML models with login credentials? [y/N]'
        if ($answer -match '^(y|yes)$') {
            $username = Read-Host 'Username'
            $secret = Read-Host 'Password' -AsSecureString
            $ptr = [IntPtr]::Zero
            $password = $null
            try {
                $ptr = [Runtime.InteropServices.Marshal]::SecureStringToBSTR($secret)
                $password = [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr)
                $body = @{username=$username; password=$password} | ConvertTo-Json -Compress
                $login = Invoke-RestMethod -Uri 'http://127.0.0.1:8000/api/auth/login' -Method Post -Body $body -ContentType 'application/json' -TimeoutSec 8
                $status = Invoke-RestMethod -Uri 'http://127.0.0.1:8000/api/ml/status' -Method Get -Headers @{ Authorization = "Bearer $($login.access_token)" } -TimeoutSec 8
                Write-Host "ML models loaded: $($status.models_loaded)" -ForegroundColor $(if ($status.models_loaded) {'Green'} else {'Yellow'})
                foreach ($name in $status.files.PSObject.Properties.Name) {
                    Write-Host "  $name : $($status.files.$name)"
                }
            } catch {
                Write-Warning 'ML status check failed (incorrect login, backend error, or network issue).'
            } finally {
                $password = $null
                $body = $null
                $login = $null
                if ($ptr -ne [IntPtr]::Zero) { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
                $secret = $null
            }
        } else {
            Write-Host 'ML model status: skipped (authentication required).'
        }
    } elseif (-not $healthy) {
        Write-Host 'ML model status: unavailable (backend health endpoint is down).'
    } else {
        Write-Host 'ML model status: skipped (-NoLogin).'
    }

    foreach ($name in @('backend.log','frontend.log','backend.stdout.log','frontend.stderr.log')) {
        $path = Join-Path $logs $name
        Write-Host ''
        Write-Host "--- logs\$name (last 20 lines) ---"
        if (Test-Path -LiteralPath $path -PathType Leaf) {
            Get-Content -LiteralPath $path -Tail 20 -ErrorAction SilentlyContinue
        } else {
            Write-Host '(log does not exist)'
        }
    }
} finally {
    Pop-Location
}
