@echo off
powershell.exe -NoProfile -WindowStyle Hidden -ExecutionPolicy Bypass -Command "while(Get-Process Hospital -ErrorAction SilentlyContinue){Start-Sleep -Milliseconds 200}"
start "" "..\..\DOSBOX\Theme Hospital.exe" %* --resume-save
