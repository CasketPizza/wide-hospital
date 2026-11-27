$ErrorActionPreference = 'Stop'
$assets = [IO.Path]::GetFullPath((Join-Path $PSScriptRoot '..\assets\branding'))
$ffmpeg = (Get-Command ffmpeg.exe -ErrorAction Stop).Source
& $ffmpeg -y -loglevel error -i (Join-Path $assets 'wide-hospital-wizard.png') -pix_fmt bgr24 (Join-Path $assets 'wide-hospital-wizard.bmp')
& $ffmpeg -y -loglevel error -i (Join-Path $assets 'wide-hospital-icon.png') -pix_fmt bgr24 (Join-Path $assets 'wide-hospital-header.bmp')
& $ffmpeg -y -loglevel error -i (Join-Path $assets 'wide-hospital-icon.png') -vf "pad=64:64:(ow-iw)/2:(oh-ih)/2:color=white" (Join-Path $assets 'wide-hospital.ico')
Write-Host 'Branding assets generated.'
