using System.Collections.ObjectModel;
using System.Diagnostics;
using System.IO;
using System.Runtime.InteropServices;
using System.Security.Principal;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using NetShield.Agent;
using NetShield.Agent.Collectors;
using NetShield.Domain.Entities;
using NetShield.RiskAssessment;
using Serilog;

namespace NetShield.Desktop.ViewModels;

public sealed record HostFindingRow(string Severity, string Title, string Evidence, string Fix);
public sealed record HostCheckRow(string Status, string Title, string Evidence);

/// <summary>
/// "This PC Security": runs the SAME assessment code as the standalone NetShield Agent, in-process, so the app and the Agent
/// can never disagree. It reads this computer's own settings (firewall, SMBv1, Remote Desktop, UAC, Defender, updates...),
/// installed software and listening ports. Read-only. Network Discovery looks at what OTHER machines expose.
/// </summary>
public partial class HostSecurityViewModel : ObservableObject
{
    private readonly NetShield.Application.IActivityTracker _activity;
    private readonly AuditLogService _auditLog;
    private AssessmentResult? _last;

    public HostSecurityViewModel(NetShield.Application.IActivityTracker activity, AuditLogService auditLog)
    {
        _activity = activity;
        _auditLog = auditLog;
    }

    [ObservableProperty] private bool isRunning;
    [ObservableProperty] private bool hasResult;
    [ObservableProperty] private string statusText =
        "Checks this computer's own settings, installed software and listening ports. Read-only: nothing is changed.";
    [ObservableProperty] private string scoreText = "-";
    [ObservableProperty] private string gradeText = string.Empty;
    [ObservableProperty] private int criticalCount;
    [ObservableProperty] private int highCount;
    [ObservableProperty] private int mediumCount;
    [ObservableProperty] private int lowCount;
    [ObservableProperty] private string coverageText = string.Empty;
    [ObservableProperty] private string notCheckedText = string.Empty;
    [ObservableProperty] private string hostLine = string.Empty;

    public ObservableCollection<HostFindingRow> Findings { get; } = new();
    public ObservableCollection<HostCheckRow> Checks { get; } = new();

    [RelayCommand]
    private async Task RunAsync()
    {
        if (IsRunning) return;
        IsRunning = true;
        StatusText = "Running the check...";
        using var activity = _activity.Begin("This PC Security Check", Environment.MachineName,
            "Reading Windows settings, installed software and listening ports (read-only).", "host-check");
        try
        {
            // The registry and port reads are blocking: do them off the UI thread.
            var result = await Task.Run(() =>
            {
                var elevated = new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator);
                var host = new HostInfo(Environment.MachineName, RuntimeInformation.OSDescription,
                    RuntimeInformation.OSArchitecture.ToString(), elevated, Environment.UserName);
                return AgentAssessment.Assess(host, new WindowsRegistryReader(), ListeningPorts.Collect,
                    NetShield.Agent.ToolVersion.Current, DateTime.UtcNow, null, step => activity.Report(step));
            });

            Show(result);
            StatusText = $"Check completed {DateTime.Now:t}. Nothing was changed on this computer.";
            await _auditLog.RecordAsync("HostSecurityCheckRun",
                $"{result.Host.MachineName}: score {result.Risk.Score}/100, {result.Findings.Count} finding(s).");
            activity.Complete($"{result.Risk.Score}/100 (grade {result.Risk.Grade}), {result.Findings.Count} finding(s)");
        }
        catch (Exception ex)
        {
            Log.Warning(ex, "This PC Security check failed.");
            StatusText = $"The check failed: {ex.Message}";
            activity.Complete(ex.Message, false);
        }
        finally
        {
            IsRunning = false;
        }
    }

    private void Show(AssessmentResult r)
    {
        _last = r;
        HasResult = true;
        ScoreText = r.Risk.Score.ToString();
        GradeText = $"({r.Risk.Grade})";
        CriticalCount = r.Findings.Count(f => f.Severity == Severity.Critical);
        HighCount = r.Findings.Count(f => f.Severity == Severity.High);
        MediumCount = r.Findings.Count(f => f.Severity == Severity.Medium);
        LowCount = r.Findings.Count(f => f.Severity == Severity.Low);
        HostLine = $"{r.Host.MachineName}  |  {r.Host.OsDescription}  |  {(r.Host.Elevated ? "run as Administrator" : "standard user: some settings may read as Unknown")}";
        CoverageText = $"{r.Software.Count} programs, {r.ListeningPorts.Count} listening ports, " +
                       $"{r.PostureChecks.Count(c => c.Status == CheckStatus.Pass)} of {r.PostureChecks.Count} configuration checks passed";
        NotCheckedText = r.NotChecked.Count == 0 ? string.Empty
            : $"Not covered by this check ({r.NotChecked.Count}): " + string.Join(" ", r.NotChecked);

        Findings.Clear();
        foreach (var f in r.Findings)
            Findings.Add(new HostFindingRow(f.Severity.ToString(), f.Title, f.Evidence, f.Remediation));
        Checks.Clear();
        foreach (var c in r.PostureChecks)
            Checks.Add(new HostCheckRow(c.Status == CheckStatus.Pass ? "PASS" : c.Status == CheckStatus.Fail ? "FAIL" : "UNKNOWN", c.Title, c.Evidence));
    }

    [RelayCommand]
    private void SaveReport()
    {
        if (_last is null) return;
        var dialog = new SaveFileDialog
        {
            Title = "Save the This PC Security report",
            Filter = "HTML report (*.html)|*.html|JSON data (*.json)|*.json",
            FileName = $"netshield-{_last.Host.MachineName}-{DateTime.Now:yyyyMMdd-HHmmss}.html",
        };
        if (dialog.ShowDialog() != true) return;
        try
        {
            var asJson = dialog.FileName.EndsWith(".json", StringComparison.OrdinalIgnoreCase);
            File.WriteAllText(dialog.FileName, asJson ? AgentReport.ToJson(_last) : AgentReport.ToHtml(_last));
            StatusText = $"Saved to {dialog.FileName}";
            if (!asJson) Process.Start(new ProcessStartInfo(dialog.FileName) { UseShellExecute = true });
        }
        catch (Exception ex) when (ex is IOException or UnauthorizedAccessException)
        {
            StatusText = $"Could not save the report: {ex.Message}";
        }
    }
}
