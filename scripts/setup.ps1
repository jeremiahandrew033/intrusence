$ErrorActionPreference = 'Stop'
Set-Location (Join-Path $PSScriptRoot '..')
function Run-Checked { param([string]$Exe, [string[]]$Arguments) & $Exe @Arguments; if ($LASTEXITCODE -ne 0) { throw "$Exe failed ($LASTEXITCODE)" } }
Get-Command python, node, npm.cmd -ErrorAction Stop | Out-Null
if (!(Test-Path '.venv\Scripts\python.exe')) { Run-Checked 'python' @('-m','venv','.venv') }
$python = (Resolve-Path '.venv\Scripts\python.exe').Path
Run-Checked $python @('-m','pip','install','-r','requirements.txt')
if (!(Test-Path '.env')) {
    $secret = & $python -c "import secrets; print(secrets.token_urlsafe(64))"
    if ($LASTEXITCODE -ne 0 -or !$secret) { throw 'Secret generation failed' }
    (Get-Content '.env.example' -Raw).Replace('CHANGE_ME_TO_A_STRONG_RANDOM_STRING', $secret) | Set-Content '.env' -Encoding ascii
    Remove-Variable secret
}
Push-Location frontend
try { Run-Checked 'npm.cmd' @('ci') } finally { Pop-Location }
$required = @('stage1_isolation_forest.joblib','stage2_random_forest.joblib','label_encoder.joblib','scaler.joblib')
if ($required | Where-Object { !(Test-Path (Join-Path 'models' $_)) }) {
    Run-Checked $python @('-m','backend.scripts.train_models')
}
Write-Host 'Setup complete. For a new installation, create an administrator:'
Write-Host '.\.venv\Scripts\python.exe -m backend.scripts.create_admin'
Write-Host 'Then run .\scripts\start.ps1'
