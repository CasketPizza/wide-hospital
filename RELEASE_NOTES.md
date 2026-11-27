# Wide Hospital 0.1.3

Wide Hospital adds native widescreen gameplay and modern display management to
the Steam release of Theme Hospital.

## Highlights

- Native 4:3, 16:10, 16:9, 21:9 and 32:9 profiles.
- Centred, unstretched menus and interface.
- Fullscreen and windowed modes with nearest or bilinear scaling.
- Direct in-game profile switching with automatic save, restart and resume.
- Extended zoom, map clamps, draggable popups and middle-click camera controls.
- Steam App ID 2229820 auto-detection, launcher backup and uninstall restore.
- Shared saves and persistent display settings.

## Final fixes

- Fixed display changes sometimes loading another player's slot-99 save. Resume
  now supplies the exact player name alongside the save slot and level.
- Removed the misleading confirmation shown for an existing, valid game folder.
- The installer proceeds automatically for a valid Theme Hospital folder and
  refuses invalid selections.
- Fixed upgrades reusing a stale installation path after Theme Hospital was moved.
- The installer now always shows a browsable, validated game-folder page.
- Relocated upgrades carry existing saves, display settings, game settings, and
  window state into the newly detected game folder.
- Removed the redundant in-game external Display Settings command.
- Fixed Load Game freezing and looping a sound when no valid save exists.

## Installation

Install Theme Hospital through Steam, run `WideHospitalSetup-0.1.3.exe`, then
launch Theme Hospital normally from Steam.

The installer is currently unsigned. Windows SmartScreen may show an unknown
publisher warning. Verify the SHA-256 value in `SHA256SUMS.txt`, choose **More
info**, then **Run anyway**.
