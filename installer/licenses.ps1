# Writes the licence texts of everything compiled into the programs to $OutFile.
param([Parameter(Mandatory)][string]$OutFile)
$ErrorActionPreference = 'Stop'
$root = Split-Path $PSScriptRoot
$target = 'x86_64-pc-windows-msvc'
# Crates published without a licence file; the texts come from their repositories.
$own = @{
    'accesskit' = 'accesskit'; 'clipboard-win' = 'clipboard-win'; 'profiling' = 'profiling'
    'ecolor' = 'egui'; 'eframe' = 'egui'; 'egui' = 'egui'; 'egui_glow' = 'egui'; 'egui-winit' = 'egui'; 'emath' = 'egui'; 'epaint' = 'egui'
}
function Read-Text($path) { ([IO.File]::ReadAllText($path) -replace "`r`n?", "`n").Trim() }

Push-Location $root
try {
    $used = cargo tree --locked --target $target -e normal --prefix none -f '{p}' | ForEach-Object { ($_ -split ' ')[0..1] -join ' ' } | Sort-Object -Unique
    if ($LASTEXITCODE) { throw 'cargo tree failed' }
    $json = cargo metadata --locked --format-version 1 --filter-platform $target
    if ($LASTEXITCODE) { throw 'cargo metadata failed' }
} finally { Pop-Location }
$packages = ($json -join '' | ConvertFrom-Json).packages | Where-Object { $used -contains "$($_.name) v$($_.version)" } | Sort-Object name, version
if (@($packages).Count -ne @($used).Count) { throw 'cargo tree and cargo metadata disagree' }

$list = @()
$texts = [ordered]@{}
function Add-Text($text, $name) {
    if (-not $texts.Contains($text)) { $texts[$text] = @() }
    if ($texts[$text] -notcontains $name) { $texts[$text] += $name }
}
foreach ($p in $packages) {
    if ($p.name -eq 'luks2-winfsp') { continue }
    $name = "$($p.name) $($p.version)"
    $list += "$name ($($p.license))$(if ($p.authors) { ', ' + ($p.authors -join ', ') })", "    $($p.repository)"
    # The same licence as this program: see LICENSE.txt.
    if ($p.license -eq 'GPL-3.0') { continue }
    $files = @(Get-ChildItem (Split-Path $p.manifest_path) -File | Where-Object Name -Match '^(un)?licen[sc]e|^copying|^copyright|^notice' | Sort-Object Name)
    if ($files) { foreach ($f in $files) { Add-Text (Read-Text $f.FullName) $name } }
    elseif ($own[$p.name]) { Add-Text (Read-Text "$PSScriptRoot\licenses\$($own[$p.name]).txt") $name }
    else { throw "No licence text for $name. Add it to installer\licenses." }
}
# lwext4 keeps its notices at the top of each file.
foreach ($f in Get-ChildItem "$root\vendor\lwext4\src", "$root\vendor\lwext4\include" -Recurse -File | Sort-Object FullName) {
    foreach ($m in [regex]::Matches((Read-Text $f.FullName), '(?s)/\*.*?\*/')) {
        if ($m.Value -match 'Copyright|SPDX') { Add-Text (($m.Value -replace '(?m)^ ?/?\*+/? ?', '').Trim()) "lwext4: $($f.Name)" }
    }
}

$line = '=' * 78
$out = @('Third-party software in LUKS2 Mounter for Windows', '', 'The programs contain the Rust standard library (see RUST-LICENSES.html), lwext4', '(https://github.com/gkostka/lwext4) and these Rust crates. The GPL is in LICENSE.txt.', '') + $list
foreach ($t in $texts.Keys) { $out += '', $line, (($texts[$t] -join ', ') + ':'), '', $t }
[IO.File]::WriteAllText($OutFile, (($out -join "`n") -replace "`n", "`r`n") + "`r`n", (New-Object Text.UTF8Encoding $true))
"$(@($packages).Count - 1) crates, $($texts.Count) licence texts"
