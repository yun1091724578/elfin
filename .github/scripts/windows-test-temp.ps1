# Use a short, private directory under the runner profile. An inherited explicit
# medium integrity label prevents low-integrity AppContainer writes.
$ErrorActionPreference = 'Stop'
$base = Join-Path $env:LOCALAPPDATA ("e-" + [guid]::NewGuid().ToString("N").Substring(0,12))
$temp = New-Item -ItemType Directory -Path (Join-Path $base 'Temp') -Force
icacls.exe $temp.FullName
@("TEMP=$($temp.FullName)", "TMP=$($temp.FullName)", "LOCALAPPDATA=$base") |
    Out-File -LiteralPath $env:GITHUB_ENV -Encoding utf8 -Append

# Prevent Git's Unix hard-link utility from shadowing the MSVC linker.
$vswhere = Join-Path ${env:ProgramFiles(x86)} 'Microsoft Visual Studio\Installer\vswhere.exe'
$vs = & $vswhere -latest -products '*' -requires Microsoft.VisualStudio.Component.VC.Tools.x86.x64 -property installationPath
$version = (Get-Content "$vs\VC\Auxiliary\Build\Microsoft.VCToolsVersion.default.txt" -Raw).Trim()
$bin = "$vs\VC\Tools\MSVC\$version\bin\Hostx64\x64"
if (!(Test-Path "$bin\link.exe")) { throw "Missing MSVC linker" }
$bin | Out-File -LiteralPath $env:GITHUB_PATH -Encoding utf8 -Append
