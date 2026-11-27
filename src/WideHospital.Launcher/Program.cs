using System.Diagnostics;
using System.Runtime.InteropServices;
using System.Text.Json;
using System.Text.RegularExpressions;

namespace WideHospital;

internal sealed class DisplaySettings
{
    public string Aspect { get; set; } = "16:9";
    public string Display { get; set; } = "Fullscreen";
    public string Scaling { get; set; } = "Nearest";
}

internal static class Program
{
    internal static readonly string[] Aspects = ["4:3", "16:10", "16:9", "21:9", "32:9"];
    internal static readonly string[] Displays = ["Windowed", "Fullscreen"];
    internal static readonly string[] Scalings = ["Nearest", "Bilinear"];
    private static readonly Dictionary<string, string> ProfileFiles = new()
    {
        ["4:3"] = "4x3.exe", ["16:10"] = "16x10.exe", ["16:9"] = "16x9.exe",
        ["21:9"] = "21x9.exe", ["32:9"] = "32x9.exe"
    };

    private static readonly string GameRoot = Path.GetFullPath(Path.Combine(AppContext.BaseDirectory, ".."));
    private static readonly string PatchRoot = Path.Combine(GameRoot, "Wide Hospital");
    private static readonly string RuntimeRoot = Path.Combine(PatchRoot, "Runtime");
    private static readonly string ProfilesRoot = Path.Combine(PatchRoot, "Profiles");
    private static readonly string SettingsPath = Path.Combine(PatchRoot, "display-settings.json");
    private static readonly string LockPath = Path.Combine(PatchRoot, "display-session.lock");
    private static readonly string ResumePath = Path.Combine(PatchRoot, "resume-display.flag");
    private static readonly string LogPath = Path.Combine(PatchRoot, "display-launch.log");
    private static FileStream? sessionLock;

    [STAThread]
    private static int Main(string[] args)
    {
        ApplicationConfiguration.Initialize();
        try
        {
            Directory.CreateDirectory(PatchRoot);
            var options = ParseArguments(args);
            var settings = LoadSettings();
            ApplyOptions(settings, options);

            if (options.ContainsKey("settings"))
            {
                using var form = new SettingsForm(settings);
                if (form.ShowDialog() != DialogResult.OK) return 0;
                settings = form.Settings;
            }

            SaveSettings(settings);
            if (options.ContainsKey("verify-install"))
            {
                VerifyInstall(settings);
                return 0;
            }
            Launch(settings, options.ContainsKey("resume-save") || File.Exists(ResumePath));
            return 0;
        }
        catch (Exception ex)
        {
            Log($"launch failed: {ex}");
            MessageBox.Show(ex.Message, "Wide Hospital", MessageBoxButtons.OK, MessageBoxIcon.Error);
            return 1;
        }
        finally
        {
            if (sessionLock is not null)
            {
                sessionLock.Dispose();
                try { File.Delete(LockPath); } catch { }
            }
        }
    }

    private static Dictionary<string, string?> ParseArguments(string[] args)
    {
        var result = new Dictionary<string, string?>(StringComparer.OrdinalIgnoreCase);
        for (var i = 0; i < args.Length; i++)
        {
            if (!args[i].StartsWith("--")) continue;
            var key = args[i][2..];
            if (i + 1 < args.Length && !args[i + 1].StartsWith("--")) result[key] = args[++i];
            else result[key] = null;
        }
        return result;
    }

    private static void ApplyOptions(DisplaySettings settings, Dictionary<string, string?> options)
    {
        if (options.TryGetValue("aspect", out var aspect) && aspect is not null) settings.Aspect = aspect;
        if (options.TryGetValue("display", out var display) && display is not null) settings.Display = display;
        if (options.TryGetValue("filter", out var scaling) && scaling is not null)
            settings.Scaling = char.ToUpperInvariant(scaling[0]) + scaling[1..].ToLowerInvariant();
        ValidateSettings(settings);
    }

    private static DisplaySettings LoadSettings()
    {
        try
        {
            var value = JsonSerializer.Deserialize<DisplaySettings>(File.ReadAllText(SettingsPath)) ?? new();
            ValidateSettings(value);
            return value;
        }
        catch { return new DisplaySettings(); }
    }

    private static void SaveSettings(DisplaySettings settings)
    {
        Directory.CreateDirectory(PatchRoot);
        File.WriteAllText(SettingsPath, JsonSerializer.Serialize(settings, new JsonSerializerOptions { WriteIndented = true }));
    }

    private static void ValidateSettings(DisplaySettings settings)
    {
        if (!Aspects.Contains(settings.Aspect)) throw new InvalidOperationException($"Unknown aspect ratio: {settings.Aspect}");
        if (!Displays.Contains(settings.Display)) throw new InvalidOperationException($"Unknown display mode: {settings.Display}");
        if (!Scalings.Contains(settings.Scaling)) throw new InvalidOperationException($"Unknown scaling mode: {settings.Scaling}");
    }

    private static void AcquireLock(DisplaySettings settings)
    {
        try
        {
            sessionLock = new FileStream(LockPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read);
        }
        catch (IOException)
        {
            if (Process.GetProcessesByName("Hospital").Any())
                throw new InvalidOperationException("Theme Hospital is already running.");
            File.Delete(LockPath);
            sessionLock = new FileStream(LockPath, FileMode.CreateNew, FileAccess.ReadWrite, FileShare.Read);
        }
        WriteLock(new { ownerPid = Environment.ProcessId, profile = settings.Aspect, state = "preparing" });
    }

    private static void WriteLock(object state)
    {
        if (sessionLock is null) return;
        sessionLock.SetLength(0);
        JsonSerializer.Serialize(sessionLock, state);
        sessionLock.Flush(true);
    }

    private static void Launch(DisplaySettings settings, bool resume)
    {
        AcquireLock(settings);
        WaitForOldGame();
        PrepareRuntime(settings);
        var arguments = resume ? ResumeArguments() : [];

        Log($"prepared aspect={settings.Aspect} display={settings.Display} scaling={settings.Scaling}; settling display");
        Thread.Sleep(1500);
        var startInfo = new ProcessStartInfo
        {
            FileName = Path.Combine(RuntimeRoot, "Hospital.exe"),
            WorkingDirectory = RuntimeRoot,
            UseShellExecute = false
        };
        foreach (var argument in arguments) startInfo.ArgumentList.Add(argument);
        var process = Process.Start(startInfo) ?? throw new InvalidOperationException("Theme Hospital did not start.");

        if (resume) try { File.Delete(ResumePath); } catch { }
        WriteLock(new { ownerPid = Environment.ProcessId, gamePid = process.Id, profile = settings.Aspect, state = "running" });
        var focused = FocusWindow(process, TimeSpan.FromSeconds(6));
        Log($"started pid={process.Id} foreground={focused}");
        process.WaitForExit();
        Log($"exited pid={process.Id} code={process.ExitCode}");
    }

    private static void VerifyInstall(DisplaySettings settings)
    {
        AcquireLock(settings);
        WaitForOldGame();
        PrepareRuntime(settings);
        if (!File.Exists(Path.Combine(RuntimeRoot, "Hospital.exe")) ||
            !File.Exists(Path.Combine(RuntimeRoot, "ddraw.dll")))
            throw new InvalidOperationException("The Wide Hospital runtime is incomplete.");
        Log($"installation verified aspect={settings.Aspect} display={settings.Display} scaling={settings.Scaling}");
    }

    private static void WaitForOldGame()
    {
        var deadline = DateTime.UtcNow.AddSeconds(12);
        while (Process.GetProcessesByName("Hospital").Any())
        {
            if (DateTime.UtcNow >= deadline)
                throw new InvalidOperationException("A previous Hospital.exe is still running. Close it before launching again.");
            Thread.Sleep(200);
        }
    }

    private static void PrepareRuntime(DisplaySettings settings)
    {
        Directory.CreateDirectory(RuntimeRoot);
        var profile = Path.Combine(ProfilesRoot, ProfileFiles[settings.Aspect]);
        if (!File.Exists(profile)) throw new FileNotFoundException("The selected Wide Hospital profile is missing.", profile);
        File.Copy(profile, Path.Combine(RuntimeRoot, "Hospital.exe"), true);

        var save = Path.Combine(RuntimeRoot, "SAVE");
        Directory.CreateDirectory(save);
        if (!Directory.EnumerateFiles(save).Any()) CopyDirectory(Path.Combine(GameRoot, "SAVE"), save, false);

        SetIni(Path.Combine(RuntimeRoot, "ddraw.ini"), new Dictionary<string, string>
        {
            ["fullscreen"] = (settings.Display == "Fullscreen").ToString().ToLowerInvariant(),
            ["windowed"] = (settings.Display != "Fullscreen").ToString().ToLowerInvariant(),
            ["maintas"] = "true", ["savesettings"] = "1", ["resizable"] = "true",
            ["shader"] = settings.Scaling == "Nearest" ? "Nearest Neighbor" : @"Shaders\IntegerSharp.glsl"
        });
    }

    private static string[] ResumeArguments() => ResumeArguments(Path.Combine(RuntimeRoot, "SAVE"));

    internal static string[] ResumeArguments(string saveDirectory)
    {
        var save = new DirectoryInfo(saveDirectory)
            .EnumerateFiles("*.h99").OrderByDescending(f => f.LastWriteTimeUtc)
            .FirstOrDefault(f =>
            {
                if (f.Length < 3) return false;
                var player = Path.GetFileNameWithoutExtension(f.Name);
                if (!File.Exists(Path.Combine(f.DirectoryName!, $"{player}.hdt"))) return false;
                using var stream = f.OpenRead();
                return stream.ReadByte() == 3 && stream.ReadByte() == 0;
            });
        if (save is null) throw new InvalidOperationException("Cannot resume: slot-99 transition save is missing or invalid.");
        var player = Path.GetFileNameWithoutExtension(save.Name);
        using var input = save.OpenRead(); input.Position = 2;
        var level = input.ReadByte();
        Log($"resuming player={player} save={save.Name} level={level} modified={save.LastWriteTimeUtc:O}");
        return [$"-N{player}", $"-L{level}", "-G99", "-Q"];
    }

    private static void SetIni(string path, Dictionary<string, string> values)
    {
        var text = File.ReadAllText(path);
        foreach (var pair in values)
            text = Regex.Replace(text, $@"(?im)^{Regex.Escape(pair.Key)}=.*$", $"{pair.Key}={pair.Value}");
        File.WriteAllText(path, text);
    }

    private static void CopyDirectory(string source, string destination, bool overwrite)
    {
        if (!Directory.Exists(source)) return;
        Directory.CreateDirectory(destination);
        foreach (var file in Directory.EnumerateFiles(source)) File.Copy(file, Path.Combine(destination, Path.GetFileName(file)), overwrite);
        foreach (var directory in Directory.EnumerateDirectories(source))
            CopyDirectory(directory, Path.Combine(destination, Path.GetFileName(directory)), overwrite);
    }

    private static void Log(string message)
    {
        try
        {
            Directory.CreateDirectory(PatchRoot);
            File.AppendAllText(LogPath, $"{DateTime.Now:yyyy-MM-ddTHH:mm:ss} {message}{Environment.NewLine}");
        }
        catch { }
    }

    private static bool FocusWindow(Process process, TimeSpan timeout)
    {
        var deadline = DateTime.UtcNow + timeout;
        while (!process.HasExited && DateTime.UtcNow < deadline)
        {
            process.Refresh();
            if (process.MainWindowHandle != IntPtr.Zero) return SetForegroundWindow(process.MainWindowHandle);
            Thread.Sleep(100);
        }
        return false;
    }

    [DllImport("user32.dll")] private static extern bool SetForegroundWindow(IntPtr hWnd);
}
