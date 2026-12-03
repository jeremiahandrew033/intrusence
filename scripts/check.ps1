$root = (Resolve-Path (Join-Path $PSScriptRoot '..')).Path
Set-Location $root
foreach ($name in @('python','node','npm.cmd')) { Write-Host ($name + ': ' + $(if (Get-Command $name -ErrorAction SilentlyContinue) {'available'} else {'missing'})) }
foreach ($path in @('.venv\Scripts\python.exe','.env','frontend\node_modules\vite\bin\vite.js','models\stage1_isolation_forest.joblib','models\stage2_random_forest.joblib','models\label_encoder.joblib','models\scaler.joblib')) {
    Write-Host ($path + ': ' + $(if (Test-Path $path) {'present'} else {'missing'}))
}
foreach ($url in @('http://localhost:8000/api/health','http://localhost:8000/api/ready','http://localhost:5173')) {
    try { $res = Invoke-WebRequest -Uri $url -UseBasicParsing -TimeoutSec 3; Write-Host "$url : $($res.StatusCode)" } catch { Write-Warning "$url : unavailable or not ready" }
}
