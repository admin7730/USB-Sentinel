using System.Diagnostics;
using System.Text.Json;
namespace Sentinel;

public record ScanEvidence(int Id, DateTimeOffset Utc);
public record Readiness(string[] Blockers, ScanEvidence[] Evidence, string Result)
{
    public static async Task<Readiness> Check()
    {
        var info = new ProcessStartInfo(Path.Combine(Environment.SystemDirectory, @"WindowsPowerShell\v1.0\powershell.exe"))
        {
            UseShellExecute = false,
            CreateNoWindow = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true
        };
        info.ArgumentList.Add("-NoProfile"); info.ArgumentList.Add("-NonInteractive"); info.ArgumentList.Add("-File");
        info.ArgumentList.Add(Path.Combine(AppContext.BaseDirectory, "Scan-Readiness.ps1"));
        using var child = Process.Start(info)!;
        using var timeout = new CancellationTokenSource(TimeSpan.FromSeconds(40));
        var text = child.StandardOutput.ReadToEndAsync(timeout.Token);
        var errors = child.StandardError.ReadToEndAsync(timeout.Token);
        await child.WaitForExitAsync(timeout.Token);
        await errors;
        if (child.ExitCode != 0) throw new InvalidOperationException("Readiness unavailable");
        return JsonSerializer.Deserialize<Readiness>(await text) ?? throw new InvalidDataException();
    }
}
