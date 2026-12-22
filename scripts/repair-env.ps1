# Repair the project's Python virtual environment without touching user data.
# Usage: .\scripts\repair-env.ps1 [-RunTests]
[CmdletBinding()]
param([switch]$RunTests)

$ErrorActionPreference = 'Stop'
$root = [System.IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
$python = Join-Path $root '.venv\Scripts\python.exe'
$requirements = Join-Path $root 'requirements.txt'

if (-not (Test-Path -LiteralPath $python -PathType Leaf)) {
    throw 'The .venv Python interpreter was not found. Create .venv with Python 3.12 before running this script.'
}
if (-not (Test-Path -LiteralPath $requirements -PathType Leaf)) {
    throw 'requirements.txt was not found.'
}

Push-Location $root
try {
    Write-Host "Using Python: $python"
    & $python -m pip --version
    if ($LASTEXITCODE -ne 0) { throw 'pip is unavailable in .venv. Try: .\.venv\Scripts\python.exe -m ensurepip --upgrade' }

    Write-Host 'Installing the declared project dependencies into .venv...' -ForegroundColor Cyan
    & $python -m pip install -r $requirements
    if ($LASTEXITCODE -ne 0) {
        throw 'pip install failed. Review its output; no tests were run.'
    }

    # Check the exact import that previously blocked pytest collection.
    & $python -c "from passlib.context import CryptContext; import fastapi, sqlalchemy, sklearn, pandas, numpy, joblib, pytest; print('Python dependencies: OK')"
    if ($LASTEXITCODE -ne 0) {
        throw 'A required Python module is still unavailable in .venv. Inspect pip output above.'
    }

    & $python -m pip check
    if ($LASTEXITCODE -ne 0) {
        throw 'Installed packages have unresolved dependency conflicts.'
    }

    Write-Host 'Virtual environment repaired; package imports and dependency checks passed.' -ForegroundColor Green
    if ($RunTests) {
        Write-Host 'Running the full test suite using the same .venv interpreter...' -ForegroundColor Cyan
        & $python -m pytest -q
        if ($LASTEXITCODE -ne 0) {
            throw 'Dependencies are installed, but pytest reported test failures. See output above.'
        }
    } else {
        Write-Host 'To run tests: .\.venv\Scripts\python.exe -m pytest -q'
    }
} finally {
    Pop-Location
}
