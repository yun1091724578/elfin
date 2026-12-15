[CmdletBinding()]
param(
    [Parameter(Mandatory)][string]$PiCli,
    [ValidateSet('dev', 'heldout', 'all')][string]$Split = 'dev',
    [string]$Tasks,
    [string]$Model = 'deepseek-v4.1-flash',
    [string]$BaseUrl = $(if ($env:ELFIN_BASE_URL) { $env:ELFIN_BASE_URL } elseif ($env:OPENAI_BASE_URL) { $env:OPENAI_BASE_URL } else { 'https://api.deepseek.com/v1' }),
    [string]$BenchRoot,
    [ValidateRange(1, 10000)][int]$MaxTurns = 200,
    [ValidateRange(1, 10000)][int]$MaxToolCalls = 320,
    [ValidateRange(1000, 86400000)][long]$MaxWallTimeMs = 900000,
    [ValidateRange(1, 16)][int]$Concurrency = 2
)

$ErrorActionPreference = 'Stop'
$PiCli = (Resolve-Path -LiteralPath $PiCli).Path
if ($BenchRoot) {
    $BenchRoot = (Resolve-Path -LiteralPath $BenchRoot).Path
}
$root = Split-Path -Parent $PSScriptRoot
$stamp = [DateTime]::UtcNow.ToString('yyyyMMdd-HHmmss-fff')
$outputDir = Join-Path $root "eval-out/pi-compare-$stamp-$PID"
New-Item -ItemType Directory -Path $outputDir | Out-Null
$common = @('--swe-eval', '--swe-split', $Split, '--model', $Model, '--base-url', $BaseUrl,
    '--swe-max-turns', "$MaxTurns", '--swe-max-tool-calls', "$MaxToolCalls",
    '--swe-max-wall-time-ms', "$MaxWallTimeMs", '--concurrency', "$Concurrency", '--json')
if ($Tasks) { $common += @('--swe-tasks', $Tasks) }
if ($BenchRoot) { $common += @('--swe-bench-root', $BenchRoot) }

Push-Location $root
try {
    $reports = @{}
    foreach ($agent in @('elfin', 'pi')) {
        Write-Host "Running $agent ($Model / $Split) ..."
        $reportPath = Join-Path $outputDir "$agent.json"
        $agentArgs = @('--swe-artifacts', (Join-Path $outputDir $agent))
        if ($agent -eq 'pi') { $agentArgs += @('--swe-pi-cli', $PiCli) }
        & .\cargo.cmd run --quiet --locked -p elfin-eval -- @common @agentArgs |
            Set-Content -LiteralPath $reportPath -Encoding utf8
        if ($LASTEXITCODE -ne 0) { throw "$agent evaluator exited with code $LASTEXITCODE. Reports: $outputDir" }
        $reports[$agent] = Get-Content -LiteralPath $reportPath -Raw | ConvertFrom-Json
    }
    $piTasks = @{}
    foreach ($task in $reports.pi.tasks) { $piTasks[$task.task_id] = $task }
    foreach ($task in $reports.elfin.tasks) {
        $other = $piTasks[$task.task_id]
        if ($null -eq $other) { throw "Pi report is missing task $($task.task_id)" }
        [pscustomobject]@{
            Task = $task.task_id
            ElfinResolved = $task.resolved
            PiResolved = $other.resolved
            ElfinStatus = $task.run_status
            PiStatus = $other.run_status
            ElfinTokens = $task.input_tokens + $task.cache_read_tokens + $task.output_tokens
            PiTokens = $other.input_tokens + $other.cache_read_tokens + $other.output_tokens
            ElfinTotalMs = $task.elapsed_ms
            PiTotalMs = $other.elapsed_ms
        }
    }
    Write-Host "Reports and task artifacts: $outputDir"
    if (@($reports.elfin.tasks + $reports.pi.tasks | Where-Object error).Count -gt 0) {
        throw "One or more runs reported errors. Inspect the JSON reports before comparing results."
    }
} finally {
    Pop-Location
}
