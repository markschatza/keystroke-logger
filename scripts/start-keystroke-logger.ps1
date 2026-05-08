$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path -Parent (Split-Path -Parent $PSCommandPath)
$PythonExe = Join-Path $ProjectRoot ".venv\Scripts\python.exe"
$LoggerPy = Join-Path $ProjectRoot "logger.py"
$LogsDir = Join-Path $ProjectRoot "logs"
$StdoutLog = Join-Path $LogsDir "startup-stdout.log"
$StderrLog = Join-Path $LogsDir "startup-stderr.log"

if (-not (Test-Path $LogsDir)) {
    New-Item -ItemType Directory -Path $LogsDir | Out-Null
}

if (-not (Test-Path $PythonExe)) {
    throw "Missing Python executable: $PythonExe"
}

if (-not (Test-Path $LoggerPy)) {
    throw "Missing logger entry point: $LoggerPy"
}

$escapedLoggerPath = [Regex]::Escape($LoggerPy)
$existing = Get-CimInstance Win32_Process |
    Where-Object {
        $_.CommandLine -and
        $_.CommandLine -match $escapedLoggerPath
    }

if ($existing) {
    exit 0
}

Start-Process `
    -FilePath $PythonExe `
    -ArgumentList "`"$LoggerPy`"" `
    -WorkingDirectory $ProjectRoot `
    -WindowStyle Hidden `
    -RedirectStandardOutput $StdoutLog `
    -RedirectStandardError $StderrLog
