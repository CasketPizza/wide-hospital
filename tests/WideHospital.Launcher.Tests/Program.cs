using WideHospital;

var root = Path.Combine(Path.GetTempPath(), "WideHospital.Launcher.Tests", Guid.NewGuid().ToString("N"));
Directory.CreateDirectory(root);
try
{
    WriteSave("OLDER", 3, DateTime.UtcNow.AddMinutes(-2), includePlayer: true);
    WriteSave("CURRENT", 7, DateTime.UtcNow.AddMinutes(-1), includePlayer: true);
    WriteSave("INVALID", 9, DateTime.UtcNow, includePlayer: false);

    var arguments = WideHospital.Program.ResumeArguments(root);
    var expected = new[] { "-NCURRENT", "-L7", "-G99", "-Q" };
    if (!arguments.SequenceEqual(expected))
        throw new InvalidOperationException($"Expected [{string.Join(", ", expected)}], got [{string.Join(", ", arguments)}].");

    Console.WriteLine("Resume player selection passed.");
}
finally
{
    Directory.Delete(root, true);
}

void WriteSave(string player, byte level, DateTime modifiedUtc, bool includePlayer)
{
    var save = Path.Combine(root, $"{player}.h99");
    File.WriteAllBytes(save, [3, 0, level]);
    File.SetLastWriteTimeUtc(save, modifiedUtc);
    if (includePlayer) File.WriteAllBytes(Path.Combine(root, $"{player}.hdt"), [0]);
}
