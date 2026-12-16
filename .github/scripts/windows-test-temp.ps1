# Hosted runners are elevated. Give just the runner user a normal workspace
# ACL independent of Administrators membership. Elfin still grants and revokes
# the per-workspace AppContainer SID and applies its own protected paths.
$ErrorActionPreference = 'Stop'
$base = Join-Path $env:RUNNER_TEMP ("elfin-" + [guid]::NewGuid().ToString("N"))
$dir = New-Item -ItemType Directory -Path $base
$sid = [Security.Principal.WindowsIdentity]::GetCurrent().User.Value
icacls.exe $dir.FullName /grant "*${sid}:(OI)(CI)M"
if ($LASTEXITCODE -ne 0) { throw "Cannot prepare runner user ACL" }
$principal = [Security.Principal.WindowsPrincipal]::new([Security.Principal.WindowsIdentity]::GetCurrent())
if ($principal.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)) {
    icacls.exe $dir.FullName /setintegritylevel "(OI)(CI)M"
    if ($LASTEXITCODE -ne 0) { throw "Cannot prepare test directory integrity level" }
}
$temp = New-Item -ItemType Directory -Path (Join-Path $base 'Temp')
icacls.exe $temp.FullName
@("TEMP=$($temp.FullName)", "TMP=$($temp.FullName)", "LOCALAPPDATA=$base") |
    Out-File -LiteralPath $env:GITHUB_ENV -Encoding utf8 -Append
