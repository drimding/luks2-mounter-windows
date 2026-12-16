# Tries the built installer on a throwaway machine (GitHub Actions). It installs
# and uninstalls for real, so do not run it on a computer you use.
param([Parameter(Mandatory)][ValidateSet('install', 'mount', 'uninstall')]$Step)
$ErrorActionPreference = 'Stop'
if (-not $env:CI) { throw 'For CI only' }
$app = "$env:ProgramFiles\LUKS2 Mounter for Windows"
$key = 'HKLM:\SOFTWARE\WOW6432Node\WinFsp\Services\Luks2Winfsp'
$settings = 'HKLM:\SOFTWARE\WOW6432Node\LUKS2 Mounter for Windows'
$launchctl = "${env:ProgramFiles(x86)}\WinFsp\bin\launchctl-x64.exe"
$log = 'C:\ProgramData\luks2-winfsp-service.log'

function Invoke-Setup($file, $arguments) {
    $p = Start-Process $file $arguments -PassThru
    if (-not $p.WaitForExit(300000)) { throw "$file hangs" }
    if ($p.ExitCode) { throw "$file failed with $($p.ExitCode)" }
}
function Assert($condition, $message) { if (-not $condition) { throw $message }; "ok: $message" }

switch ($Step) {
    'install' {
        Assert (-not (Test-Path $launchctl)) 'WinFsp is not there beforehand'
        Invoke-Setup "$PSScriptRoot\output\LUKS2-Mounter-Setup.exe" "/VERYSILENT /SUPPRESSMSGBOXES /NORESTART /LOG=`"$env:RUNNER_TEMP\setup.log`""
        Assert (Test-Path $launchctl) 'WinFsp is installed'
        Assert ((Get-Service WinFsp.Launcher).Status -eq 'Running') 'the WinFsp launcher is running'
        Assert ((Get-ItemProperty $key).Executable -eq "$app\luks2-winfsp.exe") 'the mounting service is registered'
        Assert (Test-Path "$app\gui.exe") 'the window program is installed'
        foreach ($f in 'LICENSE.txt', 'NOTICE.txt', 'THIRD-PARTY-LICENSES.txt', 'RUST-LICENSES.html') { Assert (Test-Path "$app\$f") "$f is installed" }
        Assert ((Get-ItemProperty $settings).Language -eq 'en') 'the language is passed to the program'
    }
    'mount' {
        $env:LUKS_IMAGE = "$env:RUNNER_TEMP\luks.img"
        cargo test --release --locked --target-dir target\installer --bin luks2-winfsp -- --ignored luks_image
        if ($LASTEXITCODE) { throw 'could not create the image' }
        foreach ($round in 1, 2) {
            # The same call that the window program makes.
            cargo test --release --locked --target-dir target\installer --bin gui -- --ignored --nocapture launcher_starts
            if ($LASTEXITCODE) { Get-Content $log; throw 'the launcher did not report success' }
            foreach ($i in 1..60) { if (Test-Path V:\) { break }; Start-Sleep -Milliseconds 500 }
            if (-not (Test-Path V:\)) { Get-Content $log; throw 'the image did not mount' }
            if ($round -eq 1) { Copy-Item "$app\gui.exe" V:\copy.exe }
            Assert ((Get-FileHash V:\copy.exe).Hash -eq (Get-FileHash "$app\gui.exe").Hash) "round ${round}: the copied file is intact"
            & $launchctl stop Luks2Winfsp ci
            foreach ($i in 1..60) { if ((Get-Content $log -Tail 1) -eq 'Unmounted cleanly.') { break }; Start-Sleep -Milliseconds 500 }
            Assert ((Get-Content $log -Tail 1) -eq 'Unmounted cleanly.') "round ${round}: unmounted cleanly"
            Start-Sleep 1
        }
        cargo test --release --locked --target-dir target\installer --bin luks2-winfsp -- --ignored luks_image
        if ($LASTEXITCODE) { throw 'e2fsck found errors' }
    }
    'uninstall' {
        Invoke-Setup "$app\unins000.exe" '/VERYSILENT /SUPPRESSMSGBOXES /NORESTART'
        foreach ($i in 1..20) { if (-not (Test-Path "$app\gui.exe")) { break }; Start-Sleep 1 }
        Assert (-not (Test-Path "$app\gui.exe")) 'the program is removed'
        Assert (-not (Test-Path $key)) 'the service registration is removed'
        Assert (-not (Test-Path $settings)) 'the language setting is removed'
        Assert (Test-Path $launchctl) 'WinFsp stays'
    }
}
