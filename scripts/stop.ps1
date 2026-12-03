$ErrorActionPreference = 'Stop'
$file = Join-Path $PSScriptRoot '..\.runtime\processes.json'
if (!(Test-Path $file)) { Write-Host 'No recorded Intrusence processes.'; exit 0 }
$records = Get-Content $file -Raw | ConvertFrom-Json
foreach ($record in $records) {
    $proc = Get-Process -Id $record.id -ErrorAction SilentlyContinue
    if ($proc -and $record.path -and $proc.Path -eq $record.path -and $proc.StartTime.ToUniversalTime().Ticks -eq [long]$record.start) {
        Stop-Process -Id $proc.Id
    } elseif ($proc) { Write-Warning "Skipping PID $($record.id): identity mismatch." }
}
Remove-Item $file
