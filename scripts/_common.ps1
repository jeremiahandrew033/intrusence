# Shared read-only diagnostics and PID ownership helpers for Windows PowerShell 5.1+.
# Import using: . (Join-Path $PSScriptRoot '_common.ps1')

function Get-IntrusenceRoot {
    return [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
}

function Test-LocalPort {
    param([Parameter(Mandatory = $true)][int]$Port)
    $socket = New-Object System.Net.Sockets.TcpClient
    $pending = $null
    try {
        $pending = $socket.BeginConnect('127.0.0.1', $Port, $null, $null)
        if (-not $pending.AsyncWaitHandle.WaitOne(350)) { return $false }
        $socket.EndConnect($pending)
        return $true
    } catch {
        return $false
    } finally {
        if ($null -ne $pending) { $pending.AsyncWaitHandle.Close() }
        $socket.Close()
    }
}

function Test-Http200 {
    param([Parameter(Mandatory = $true)][string]$Url)
    try {
        $response = Invoke-WebRequest -Uri $Url -UseBasicParsing -TimeoutSec 2
        return ($response.StatusCode -eq 200)
    } catch {
        return $false
    }
}

# PID files contain both the ID and creation time; never act on a reused PID.
function Save-ManagedPid {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][System.Diagnostics.Process]$Process,
        [Parameter(Mandatory = $true)][string]$Service
    )
    $record = @{
        pid = [int]$Process.Id
        startTicks = [long]$Process.StartTime.ToUniversalTime().Ticks
        service = $Service
    }
    $record | ConvertTo-Json -Compress | Set-Content -LiteralPath $Path -Encoding Ascii
}

function Get-ManagedProcess {
    param(
        [Parameter(Mandatory = $true)][string]$Path,
        [Parameter(Mandatory = $true)][string]$Service
    )
    if (-not (Test-Path -LiteralPath $Path -PathType Leaf)) { return $null }
    try {
        $record = Get-Content -LiteralPath $Path -Raw | ConvertFrom-Json
        if ($record.service -ne $Service -or [int]$record.pid -le 0) { return $null }
        $candidate = Get-Process -Id ([int]$record.pid) -ErrorAction SilentlyContinue
        if ($null -eq $candidate) { return $null }
        if ($candidate.StartTime.ToUniversalTime().Ticks -ne [long]$record.startTicks) { return $null }
        return $candidate
    } catch {
        return $null
    }
}

# Query existing data only; this must NOT call init_db() or create a SQLite file.
function Get-DatabaseState {
    param([Parameter(Mandatory = $true)][string]$Python)
    $code = @'
import json
import sqlite3
from pathlib import Path
from sqlalchemy import create_engine, text
from sqlalchemy.engine.url import make_url
from backend.config.settings import get_settings

info = {"kind": "unknown", "file": None, "exists": None,
        "user_count": None, "admin_count": None, "error": None}
try:
    url = make_url(get_settings().DATABASE_URL)
    if url.get_backend_name() == "sqlite":
        info["kind"] = "sqlite"
        if not url.database or url.database == ":memory:":
            info["error"] = "In-memory SQLite is not supported by the launch scripts."
        else:
            path = Path(url.database)
            if not path.is_absolute():
                path = Path.cwd() / path
            path = path.resolve()
            info["file"] = str(path)
            info["exists"] = path.is_file()
            if info["exists"]:
                try:
                    connection = sqlite3.connect(path.as_uri() + "?mode=ro", uri=True)
                    try:
                        info["user_count"] = int(connection.execute("SELECT COUNT(*) FROM users").fetchone()[0])
                        info["admin_count"] = int(connection.execute(
                            "SELECT COUNT(*) FROM users WHERE role = ?", ("admin",)).fetchone()[0])
                    finally:
                        connection.close()
                except sqlite3.Error:
                    info["error"] = "Could not read the users table from the existing database."
    else:
        info["kind"] = "external"
        engine = create_engine(url, pool_pre_ping=True)
        try:
            with engine.connect() as connection:
                info["user_count"] = int(connection.execute(text("SELECT COUNT(*) FROM users")).scalar_one())
                info["admin_count"] = int(connection.execute(text(
                    "SELECT COUNT(*) FROM users WHERE role = :role"), {"role": "admin"}).scalar_one())
        finally:
            engine.dispose()
except Exception as exc:
    info["error"] = "Database inspection failed: " + type(exc).__name__
print(json.dumps(info))
'@
    $result = & $Python -c $code
    if ($LASTEXITCODE -ne 0) { throw 'Database inspection script failed.' }
    return ($result | ConvertFrom-Json)
}

# Compare all four expected joblib files with their SHA-256 manifest without deserializing.
function Get-ModelArtifactState {
    param([Parameter(Mandatory = $true)][string]$Python)
    $code = @'
import hashlib
import json
from pathlib import Path

directory = Path("models")
names = ["stage1_isolation_forest.joblib", "stage2_random_forest.joblib",
         "label_encoder.joblib", "scaler.joblib", "MANIFEST.json"]
missing = [name for name in names if not (directory / name).is_file()]
mismatched = []
error = None
if not missing:
    try:
        hashes = json.loads((directory / "MANIFEST.json").read_text(encoding="utf-8"))
        if not isinstance(hashes, dict):
            raise ValueError("Manifest must be an object")
        for name in names:
            if name == "MANIFEST.json":
                continue
            if hashes.get(name) != hashlib.sha256((directory / name).read_bytes()).hexdigest():
                mismatched.append(name)
    except (OSError, ValueError, TypeError):
        error = "Could not verify the model SHA-256 manifest."
print(json.dumps({"valid": not missing and not mismatched and error is None,
                  "missing": missing, "mismatched": mismatched, "error": error}))
'@
    $result = & $Python -c $code
    if ($LASTEXITCODE -ne 0) { throw 'Model integrity check failed.' }
    return ($result | ConvertFrom-Json)
}
