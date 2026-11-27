# Changelog

## 0.1.3 - 2026-11-28

- Resume slot 99 under the exact player that owns the transition save.
- Prevent aspect changes from loading another player's same-numbered save.
- Log the selected player, save file, level, and timestamp for transition resumes.

## 0.1.2 - 2026-11-28

- Remove the generic confirmation shown when the selected game folder already exists.
- Continue only when the selected folder passes Wide Hospital's Theme Hospital file checks.

## 0.1.1 - 2026-11-28

- Always re-detect the Steam installation instead of reusing a stale previous path.
- Always show the game-folder page so users can browse to a moved or custom installation.
- Validate the selected folder again before backing up the Steam launcher.
- Include the failing path in installer backup errors.
- Carry saves, display settings, game settings, and window state from the previous
  Wide Hospital folder when Steam has moved the game.

## 0.1.0 - 2026-11-28

- Added native 4:3, 16:10, 16:9, 21:9 and 32:9 profiles.
- Added centred, unstretched interface rendering.
- Added nearest-neighbour and filtered bilinear presentation.
- Added persistent windowed/fullscreen and scaling settings.
- Added automatic save, restart and resume for in-game display changes.
- Added extended zoom, middle-click centring, zoom reset and popup dragging.
- Added a self-contained Steam launcher and branded Inno Setup installer.
- Added automatic Steam library detection for Theme Hospital App ID 2229820.
- Added original-launcher backup and uninstall restoration.
- Removed the redundant in-game external Display Settings entry; all display choices remain directly available.
- Fixed Load Game locking the main menu when the current player has no valid saves.
