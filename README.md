<p align="center"><img src="assets/branding/wide-hospital-logo.png" alt="Wide Hospital" width="900"></p>

# Wide Hospital

Wide Hospital is a native widescreen and display-management patch for the Steam release of Theme Hospital.

## Current features

- Original 4:3, 16:10, 16:9, 21:9 and 32:9 native gameplay profiles.
- Centred, unstretched menus and interface.
- Windowed and fullscreen presentation.
- Nearest-neighbour or filtered bilinear window scaling.
- In-game display switching with automatic save, restart and resume.
- Extended world zoom, overview-map clamps, popup dragging and middle-click camera controls.
- Shared saves across all display profiles.

## Screenshots

![32:9 native gameplay](assets/screenshots/32x9-native-gameplay.png)

![32:9 overview zoom](assets/screenshots/32x9-overview.png)

## Installation

1. Install Theme Hospital from Steam (App ID 2229820).
2. Run `WideHospitalSetup-<version>.exe`.
3. Confirm the detected Theme Hospital directory and complete the wizard.
4. Launch Theme Hospital normally from Steam.

The installer backs up Steam's original `DOSBOX\Theme Hospital.exe` launcher and restores it when Wide Hospital is uninstalled. Steam's **Verify integrity of game files** may restore the original launcher; rerun the Wide Hospital installer to repair the integration.

The setup package does not contain the unmodified Theme Hospital data files. During installation it copies the required data from the detected, user-owned Steam installation into Wide Hospital's isolated runtime.

## Windows SmartScreen

Release builds are currently unsigned, so Windows may show an “unknown publisher” warning. Verify the release SHA-256 checksum, choose **More info**, then **Run anyway**.

## Building

Requirements:

- Windows 10 or 11 x64
- .NET 10 SDK
- Inno Setup 6
- FFmpeg (for deterministic branding conversion)
- The supported Windows game runtime placed at the repository root
- Python 3 with `keystone-engine`, `capstone` and `pefile` for profile generation

Generate the five v18 profiles, then build a release with:

```powershell
python ultrawide/tools/revision7.py manual-4x3-v18 --wide-range --width=672
python ultrawide/tools/revision7.py manual-16x10-v18 --wide-range --width=806
python ultrawide/tools/revision7.py manual-16x9-v18 --wide-range --width=896
python ultrawide/tools/revision7.py manual-21x9-v18 --wide-range --width=1176
python ultrawide/tools/revision7.py manual-32x9-v18 --wide-range --width=1792
powershell -ExecutionPolicy Bypass -File scripts\build-release.ps1
```

The patcher rejects unsupported executables by SHA-256 and validates expected
bytes at every edit location. No game executable or data is stored in this
repository. The setup executable and `SHA256SUMS.txt` are written to `dist`.

See [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md) for dependency credits and
third-party license details.

## Saves and uninstalling

Wide Hospital stores saves under `Wide Hospital\Runtime\SAVE` in the detected game directory. The uninstaller preserves saves and display settings while restoring Steam's original launcher.

The standalone display-settings window remains available as a troubleshooting utility by running `DOSBOX\Theme Hospital.exe --settings`. Normal Steam launches use the remembered configuration directly.

## Project status

This is an experimental compatibility patch. Keep backups of important saves and report reproducible issues with the selected aspect ratio, display mode and scaling mode.
