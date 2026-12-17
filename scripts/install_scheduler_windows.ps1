param(
    [string]$Python = ""
)

$ErrorActionPreference = "Stop"

$ProjectDir = (Resolve-Path (Join-Path $PSScriptRoot "..")).Path
$TaskName = "WiFi Security System Scheduler"

if ([string]::IsNullOrWhiteSpace($Python)) {
    $Python = Join-Path $ProjectDir ".venv\Scripts\python.exe"
}

if (-not (Test-Path $Python -PathType Leaf)) {
    throw "Python executable not found: $Python. Create the project .venv or pass -Python with the correct executable path."
}

$Python = (Resolve-Path $Python).Path

Write-Host "Checking scheduler dependency..."
& $Python -c "import schedule; print('schedule', schedule.__version__ if hasattr(schedule, '__version__') else 'available')"
if ($LASTEXITCODE -ne 0) {
    throw "The selected Python environment cannot import schedule."
}

Write-Host "Checking scheduler module..."
Push-Location $ProjectDir
try {
    & $Python -c "import monitor.scheduler_service; print('Scheduler module import successful')"
    if ($LASTEXITCODE -ne 0) {
        throw "Scheduler module import failed."
    }
}
finally {
    Pop-Location
}

$Action = New-ScheduledTaskAction `
    -Execute $Python `
    -Argument "-m monitor.scheduler_service" `
    -WorkingDirectory $ProjectDir

$Trigger = New-ScheduledTaskTrigger -AtLogOn

$Principal = New-ScheduledTaskPrincipal `
    -UserId "$env:USERDOMAIN\$env:USERNAME" `
    -LogonType Interactive `
    -RunLevel Limited

$Settings = New-ScheduledTaskSettingsSet `
    -ExecutionTimeLimit ([TimeSpan]::Zero) `
    -RestartCount 3 `
    -RestartInterval (New-TimeSpan -Minutes 1) `
    -MultipleInstances IgnoreNew

Register-ScheduledTask `
    -TaskName $TaskName `
    -Action $Action `
    -Trigger $Trigger `
    -Principal $Principal `
    -Settings $Settings `
    -Description "Runs the Wi-Fi Security System recurring scan scheduler." `
    -Force | Out-Null

Start-ScheduledTask -TaskName $TaskName

Write-Host "Windows scheduler task installed and started."
Write-Host "Project directory: $ProjectDir"
Write-Host "Python executable: $Python"
Write-Host "Task runs in the current user's interactive session."
Write-Host "The scheduler reads its enabled state and interval from SQLite."
