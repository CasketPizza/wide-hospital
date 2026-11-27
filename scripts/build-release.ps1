param(
    [string]$Configuration = 'Release',
    [string]$ResearchRoot = (Join-Path $PSScriptRoot '..\ultrawide')
)
$ErrorActionPreference = 'Stop'
$root = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..'))
& (Join-Path $PSScriptRoot 'build-branding.ps1')
& (Join-Path $PSScriptRoot 'build-runtime.ps1') -ResearchRoot $ResearchRoot
dotnet publish (Join-Path $root 'src\WideHospital.Launcher\WideHospital.Launcher.csproj') -c $Configuration -r win-x64 --self-contained true -o (Join-Path $root 'build\launcher')
if ($LASTEXITCODE -ne 0) { throw 'Launcher build failed.' }

$iscc = @(
    "$env:LOCALAPPDATA\Programs\Inno Setup 6\ISCC.exe",
    "${env:ProgramFiles(x86)}\Inno Setup 6\ISCC.exe",
    "$env:ProgramFiles\Inno Setup 6\ISCC.exe"
) | Where-Object { Test-Path $_ } | Select-Object -First 1
if (!$iscc) { throw 'Inno Setup 6 compiler not found. Install JRSoftware.InnoSetup and run again.' }
& $iscc (Join-Path $root 'installer\WideHospital.iss')
if ($LASTEXITCODE -ne 0) { throw 'Installer build failed.' }
$setup = Join-Path $root 'dist\WideHospitalSetup-0.1.0.exe'
$hash = Get-FileHash $setup -Algorithm SHA256
"$($hash.Hash)  $([IO.Path]::GetFileName($setup))" | Set-Content (Join-Path $root 'dist\SHA256SUMS.txt') -Encoding ascii
$hash | Format-List
