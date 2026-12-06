using System.Collections.ObjectModel;
using System.ComponentModel;
using System.Diagnostics;
using System.IO;
using System.Security.Principal;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetShield.ScanOrchestration;

namespace NetShield.Desktop.ViewModels;

public sealed record SystemCheckRow(string Status, string Component, string Detail, string Fix);

/// <summary>
/// Checks, in one place, everything NetShield needs from this computer: Python (for the scan engine), Nmap, TShark and Npcap (for traffic capture),
/// the engine itself, and Administrator rights. Each line says what was found and, when something is missing, exactly what to do.
/// Read-only: it only looks, and runs each tool once with its version switch.
/// </summary>
public partial class SystemCheckViewModel : ObservableObject
{
    private readonly IPythonEngineService _engine;
    private readonly EngineSupervisor _supervisor;

    public SystemCheckViewModel(IPythonEngineService engine, EngineSupervisor supervisor)
    {
        _engine = engine;
        _supervisor = supervisor;
        _ = RunAsync();
    }

    public ObservableCollection<SystemCheckRow> Rows { get; } = new();
    [ObservableProperty] private bool isRunning;
    [ObservableProperty] private string summaryText = "Checking...";

    [RelayCommand]
    private async Task RunAsync()
    {
        if (IsRunning) return;
        IsRunning = true;
        SummaryText = "Checking...";
        try
        {
            var healthy = await _engine.IsHealthyAsync(default);
            var rows = await Task.Run(() => Collect(healthy, _supervisor.Status));
            Rows.Clear();
            foreach (var r in rows) Rows.Add(r);
            var missing = rows.Count(r => r.Status == "MISSING");
            var warn = rows.Count(r => r.Status == "WARNING");
            SummaryText = missing == 0 && warn == 0
                ? "Everything NetShield needs is in place."
                : $"{missing} required item(s) missing, {warn} warning(s). Follow the Fix text on each line, then press Run System Check again.";
        }
        finally
        {
            IsRunning = false;
        }
    }

    internal static List<SystemCheckRow> Collect(bool engineHealthy, string engineStatus)
    {
        var rows = new List<SystemCheckRow>();

        var admin = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
        rows.Add(admin
            ? new("OK", "Administrator rights", "NetShield is running as Administrator.", string.Empty)
            : new("WARNING", "Administrator rights", "NetShield is running as a standard user.",
                "Live traffic capture and some settings checks need Administrator: right-click NetShield and choose Run as administrator."));

        var python = FirstLine(FindOnPath("python.exe"), "--version") ?? FirstLine(FindOnPath("py.exe"), "-3 --version");
        if (EngineSupervisor.PackagedEngine() is not null)
            rows.Add(new("OK", "Python 3", "Not needed: the scan engine is bundled with NetShield.", string.Empty));
        else
        rows.Add(python is not null
            ? new("OK", "Python 3", python, string.Empty)
            : new(engineHealthy ? "WARNING" : "MISSING", "Python 3",
                engineHealthy ? "Not found on PATH, but the scan engine is answering." : "Python was not found.",
                "Install Python 3 from python.org (tick \"Add python.exe to PATH\"), then in the python-engine folder run: pip install -r requirements.txt"));

        var nmapPath = FindOnPath("nmap.exe") ?? FindInProgramFiles(@"Nmap\nmap.exe");
        var nmap = FirstLine(nmapPath, "-V");
        rows.Add(nmap is not null
            ? new("OK", "Nmap", $"{nmap} ({nmapPath})", string.Empty)
            : new("MISSING", "Nmap", "Nmap was not found.", "Install Nmap from nmap.org/download.html. Network Discovery and the Port and Service Scanner need it."));

        var tsharkPath = FindOnPath("tshark.exe") ?? FindInProgramFiles(@"Wireshark\tshark.exe");
        var tshark = FirstLine(tsharkPath, "-v");
        rows.Add(tshark is not null
            ? new("OK", "TShark (Wireshark)", $"{tshark} ({tsharkPath})", string.Empty)
            : new("MISSING", "TShark (Wireshark)", "TShark was not found.", "Install Wireshark from wireshark.org (it includes TShark). Traffic Analysis needs it."));

        var npcap = File.Exists(Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.System), "Npcap", "wpcap.dll"));
        rows.Add(npcap
            ? new("OK", "Npcap (packet capture driver)", "Npcap is installed.", string.Empty)
            : new("MISSING", "Npcap (packet capture driver)", "Npcap was not found.",
                "Install Npcap (it is offered by the Nmap and Wireshark installers, or from npcap.com). Traffic capture and some Nmap scans need it."));

        rows.Add(engineHealthy
            ? new("OK", "NetShield scan engine", "Answering on 127.0.0.1:8765.", string.Empty)
            : new("MISSING", "NetShield scan engine", engineStatus,
                "Fix Python above, then restart NetShield (it starts the engine itself), or start it by hand: uvicorn main:app --host 127.0.0.1 --port 8765 from the python-engine folder."));

        return rows;
    }

    private static string? FindOnPath(string exe)
    {
        foreach (var dir in (Environment.GetEnvironmentVariable("PATH") ?? string.Empty).Split(Path.PathSeparator, StringSplitOptions.RemoveEmptyEntries))
        {
            try
            {
                var candidate = Path.Combine(dir.Trim().Trim('"'), exe);
                if (File.Exists(candidate)) return candidate;
            }
            catch (ArgumentException)
            {
                // a malformed PATH entry: ignore it
            }
        }
        return null;
    }

    private static string? FindInProgramFiles(string relative)
    {
        foreach (var env in new[] { "ProgramFiles", "ProgramFiles(x86)" })
        {
            var baseDir = Environment.GetEnvironmentVariable(env);
            if (string.IsNullOrEmpty(baseDir)) continue;
            var candidate = Path.Combine(baseDir, relative);
            if (File.Exists(candidate)) return candidate;
        }
        return null;
    }

    /// <summary>Runs the tool once with its version switch and returns the first line it prints; null when it is missing or does not answer in 6 seconds.</summary>
    private static string? FirstLine(string? exe, string args)
    {
        if (exe is null) return null;
        try
        {
            using var p = Process.Start(new ProcessStartInfo(exe, args)
            {
                RedirectStandardOutput = true,
                RedirectStandardError = true,
                UseShellExecute = false,
                CreateNoWindow = true,
            });
            if (p is null) return null;
            if (!p.WaitForExit(6000))
            {
                try { p.Kill(entireProcessTree: true); } catch (InvalidOperationException) { }
                return null;
            }
            var text = p.StandardOutput.ReadToEnd();
            if (string.IsNullOrWhiteSpace(text)) text = p.StandardError.ReadToEnd();
            return text.Split('\n', StringSplitOptions.RemoveEmptyEntries | StringSplitOptions.TrimEntries).FirstOrDefault();
        }
        catch (Exception ex) when (ex is Win32Exception or InvalidOperationException or IOException)
        {
            return null;
        }
    }
}
