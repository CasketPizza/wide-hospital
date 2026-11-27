param(
    [string]$ResearchRoot = (Join-Path $PSScriptRoot '..\ultrawide'),
    [string]$OutputRoot = (Join-Path $PSScriptRoot '..\build\payload')
)
$ErrorActionPreference = 'Stop'
$ResearchRoot = [IO.Path]::GetFullPath($ResearchRoot)
$OutputRoot = [IO.Path]::GetFullPath($OutputRoot)
$source = Join-Path $ResearchRoot 'runs\manual-16x9-v18'
if (!(Test-Path (Join-Path $source 'Hospital.exe'))) { throw "Missing v18 source profile: $source" }

Remove-Item $OutputRoot -Recurse -Force -ErrorAction SilentlyContinue
$runtime = Join-Path $OutputRoot 'Runtime'
$profiles = Join-Path $OutputRoot 'Profiles'
New-Item $runtime,$profiles -ItemType Directory -Force | Out-Null

foreach ($directory in 'Shaders') {
    Copy-Item (Join-Path $source $directory) (Join-Path $runtime $directory) -Recurse
}
foreach ($file in 'aweman32.dll','ddraw.dll','ddraw.ini','dplayx.dll','dpwsockx.dll','hospital.cfg','hospitalpatch.ini','ipxwrapper.dll','ipxwrapper.ini','Launcher.ini','lua5.3.dll','MODEM.INI','mss32.dll','mswsock.dll','R2PVersion.ini','smackw32.dll','smackw32x.dll','wsnd7r.dll','wsock32.dll') {
    Copy-Item (Join-Path $source $file) (Join-Path $runtime $file)
}
Copy-Item (Join-Path $PSScriptRoot '..\runtime\*.cmd') $runtime

$map = [ordered]@{
    'manual-4x3-v18'='4x3.exe'; 'manual-16x10-v18'='16x10.exe'; 'manual-16x9-v18'='16x9.exe';
    'manual-21x9-v18'='21x9.exe'; 'manual-32x9-v18'='32x9.exe'
}
foreach ($entry in $map.GetEnumerator()) {
    Copy-Item (Join-Path $ResearchRoot "runs\$($entry.Key)\Hospital.exe") (Join-Path $profiles $entry.Value)
}
Write-Host "Runtime payload built at $OutputRoot"
