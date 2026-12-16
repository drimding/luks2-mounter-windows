# Builds installer\output\LUKS2-Mounter-Setup.exe
# Needs Rust with the MSVC toolchain and Inno Setup 6:
#   winget install JRSoftware.InnoSetup --scope user
param([switch]$FilesOnly, [string]$TargetDir)
$ErrorActionPreference = 'Stop'
$WinFspVersion = '2.2.26323'
$WinFspUrl = "https://github.com/winfsp/winfsp/releases/download/v2.2/winfsp-$WinFspVersion.msi"
$WinFspHash = '36CE01F9EEDBBE6842B7FB4BEDC79D7D4F71983E8ACEB6877B46A07B331C7E19'

$root = Split-Path $PSScriptRoot
if (-not $TargetDir) { $TargetDir = Join-Path $root 'target\installer' }
$iscc = "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe", "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe" |
    Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $iscc) { throw 'Inno Setup 6 is not installed: winget install JRSoftware.InnoSetup --scope user' }

# Its own target directory: the usual one may hold a program that is running.
Push-Location $root
try {
    cargo build --release --locked --target-dir $TargetDir
    if ($LASTEXITCODE) { throw 'cargo build failed' }
} finally { Pop-Location }

$licenses = Join-Path $TargetDir 'licenses'
New-Item -ItemType Directory -Force $licenses | Out-Null
& "$PSScriptRoot\licenses.ps1" "$licenses\THIRD-PARTY-LICENSES.txt"
Copy-Item "$(rustc --print sysroot)\share\doc\rust\COPYRIGHT-library.html" "$licenses\RUST-LICENSES.html"

$cache = New-Item -ItemType Directory -Force (Join-Path $PSScriptRoot 'cache')
$msi = Join-Path $cache "winfsp-$WinFspVersion.msi"
if (-not (Test-Path $msi)) {
    [Net.ServicePointManager]::SecurityProtocol = 'Tls12'
    $ProgressPreference = 'SilentlyContinue'
    Invoke-WebRequest $WinFspUrl -OutFile $msi -UseBasicParsing
}
if ((Get-FileHash $msi -Algorithm SHA256).Hash -ne $WinFspHash) { throw "Wrong checksum: $msi" }
if ((Get-AuthenticodeSignature $msi).Status -ne 'Valid') { throw "Bad signature: $msi" }

$version = (Select-String -Path (Join-Path $root 'Cargo.toml') -Pattern '^version = "(.+)"' | Select-Object -First 1).Matches[0].Groups[1].Value
$options = "/DAppVersion=$version", "/DBinDir=$TargetDir\release", "/DLicensesDir=$licenses", "/DWinFspMsi=$msi", "/DWinFspVersion=$WinFspVersion"
if ($FilesOnly) { $options += '/DFilesOnly', '/Fsetup-files-only' }
& $iscc /Qp @options (Join-Path $PSScriptRoot 'setup.iss')
if ($LASTEXITCODE) { throw 'Inno Setup failed' }
if (-not $FilesOnly) {
    $setup = Join-Path $PSScriptRoot 'output\LUKS2-Mounter-Setup.exe'
    $hash = (Get-FileHash $setup -Algorithm SHA256).Hash.ToLower()
    [IO.File]::WriteAllText("$setup.sha256", "$hash  LUKS2-Mounter-Setup.exe`n")
}
Get-ChildItem (Join-Path $PSScriptRoot 'output')
