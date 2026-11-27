# Architecture

## Steam integration

Steam App ID `2229820` launches `DOSBOX\Theme Hospital.exe`. Setup preserves that file as `Wide Hospital\Backup\Theme Hospital.SteamOriginal.exe` and installs the self-contained Wide Hospital launcher under the original Steam filename.

## Installed layout

```text
Theme Hospital\
  DOSBOX\Theme Hospital.exe       Wide Hospital launcher
  Wide Hospital\
    Profiles\                     Five patched executables
    Runtime\                      Shared game runtime and saves
    Backup\                       Original Steam launcher
    display-settings.json         Persistent user selection
    display-launch.log            Startup diagnostics
```

The installer copies unmodified data from the user's Steam installation into the isolated runtime. These data files are not embedded in the setup package.

## Profile switching

Before launch, the launcher copies the selected profile to `Runtime\Hospital.exe`, updates cnc-ddraw settings, and starts it with `Runtime` as the working directory. All profiles consequently use the same `Runtime\SAVE` directory.

In-game changes create slot 99, exit the game and invoke one of the runtime command files. The launcher identifies the player owning the newest valid transition save and restarts with the selected setting, passing `-N<player> -L<level> -G99 -Q` to resume that exact player and slot immediately.

## Build pipeline

`scripts\build-release.ps1` performs four stages:

1. Convert PNG branding into Inno Setup BMP and ICO resources.
2. Stage the common runtime and five v18 profile executables.
3. Publish the C# launcher as a self-contained single-file Windows executable.
4. Compile the branded Inno Setup package and print its SHA-256 checksum.
