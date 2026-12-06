using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetShield.RiskAssessment;
using NetShield.Vulnerability;

namespace NetShield.Desktop.ViewModels;

public record ComparisonLine(string Text, bool IsHeader);

/// <summary>
/// Compares two completed Network Discovery scans: new/gone devices, opened/closed ports,
/// changed services, new/resolved heuristic findings and the score before vs after.
/// This is how to verify a fix actually worked.
/// </summary>
public partial class ScanComparisonViewModel : ObservableObject
{
    private readonly ScanComparisonService _service;
    private readonly VulnerabilityAnalyzer _analyzer;
    private readonly AuditLogService _auditLog;

    public ScanComparisonViewModel(ScanComparisonService service, VulnerabilityAnalyzer analyzer, AuditLogService auditLog)
    {
        _service = service;
        _analyzer = analyzer;
        _auditLog = auditLog;
        _ = LoadScansAsync();
    }

    public ObservableCollection<ScanChoice> Scans { get; } = new();
    public ObservableCollection<ComparisonLine> ResultLines { get; } = new();

    [ObservableProperty] private ScanChoice? selectedBefore;
    [ObservableProperty] private ScanChoice? selectedAfter;
    [ObservableProperty] private string statusText = "Loading scans...";
    [ObservableProperty] private string summaryText = string.Empty;
    [ObservableProperty] private bool isComparing;

    private async Task LoadScansAsync()
    {
        try
        {
            var scans = await _service.ListCompletedDiscoveryScansAsync();
            Scans.Clear();
            foreach (var s in scans) Scans.Add(s);

            if (scans.Count < 2)
            {
                StatusText = scans.Count == 0
                    ? "No completed scans yet — run Network Discovery first."
                    : "Only one completed scan so far. Run Network Discovery again (after making a change, or later) to compare two scans.";
                SelectedAfter = scans.FirstOrDefault();
                return;
            }

            // Default: the newest scan, against the previous scan of the same network.
            SelectedAfter = scans[0];
            SelectedBefore = scans.Skip(1).FirstOrDefault(s => s.NetworkId == scans[0].NetworkId) ?? scans[1];
            StatusText = "Choose a 'before' and an 'after' scan, then press Compare.";
        }
        catch (Exception ex)
        {
            StatusText = $"Could not load scans: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task CompareAsync()
    {
        if (SelectedBefore is null || SelectedAfter is null)
        {
            StatusText = "Select both a 'before' and an 'after' scan.";
            return;
        }
        if (SelectedBefore.ScanId == SelectedAfter.ScanId)
        {
            StatusText = "Pick two different scans.";
            return;
        }

        IsComparing = true;
        try
        {
            var before = SelectedBefore;
            var after = SelectedAfter;
            var note = string.Empty;
            if (before.CompletedUtc > after.CompletedUtc)
            {
                (before, after) = (after, before);
                note = " (the two scans were swapped so 'before' is the older one)";
            }

            var beforeSnapshot = await _service.LoadSnapshotAsync(before.ScanId);
            var afterSnapshot = await _service.LoadSnapshotAsync(after.ScanId);
            var result = ScanComparer.Compare(beforeSnapshot, afterSnapshot, _analyzer);

            ResultLines.Clear();
            Add(ResultLines, $"New devices ({result.NewDevices.Count})", result.NewDevices.Select(ip => $"+ {ip}"));
            Add(ResultLines, $"Devices no longer present ({result.GoneDevices.Count})", result.GoneDevices.Select(ip => $"- {ip}"));
            Add(ResultLines, $"Ports newly open ({result.OpenedPorts.Count})",
                result.OpenedPorts.Select(p => $"+ {p.Ip}:{p.Port} {p.Service}".TrimEnd()));
            Add(ResultLines, $"Ports now closed ({result.ClosedPorts.Count})",
                result.ClosedPorts.Select(p => $"- {p.Ip}:{p.Port} {p.Service}".TrimEnd()));
            Add(ResultLines, $"Services that changed ({result.ChangedServices.Count})",
                result.ChangedServices.Select(c => $"~ {c.Ip}:{c.Port}  '{c.Before}' → '{c.After}'"));
            Add(ResultLines, $"New findings ({result.NewFindings.Count})",
                result.NewFindings.Select(f => $"+ [{f.Severity}] {f.Ip}{(f.Port.HasValue ? ":" + f.Port : "")} — {f.Description}"));
            Add(ResultLines, $"Resolved findings, or device gone ({result.ResolvedFindings.Count})",
                result.ResolvedFindings.Select(f => $"- [{f.Severity}] {f.Ip}{(f.Port.HasValue ? ":" + f.Port : "")} — {f.Description}"));

            var direction = result.ScoreAfter > result.ScoreBefore ? "improved" : result.ScoreAfter < result.ScoreBefore ? "worsened" : "is unchanged";
            SummaryText = $"Heuristic risk score {direction}: {result.ScoreBefore} → {result.ScoreAfter} " +
                          "(port-based findings only; CVE matches are not compared because they depend on when NVD was queried).";
            StatusText = (result.HasChanges ? "Differences found" : "No differences between these two scans") + note + ".";

            await _auditLog.RecordAsync("ScanComparisonRun",
                $"{NetShield.Application.UtcTime.ToLocal(before.CompletedUtc):yyyy-MM-dd HH:mm} vs {NetShield.Application.UtcTime.ToLocal(after.CompletedUtc):yyyy-MM-dd HH:mm}: score {result.ScoreBefore}→{result.ScoreAfter}.");
        }
        catch (Exception ex)
        {
            StatusText = $"Comparison failed: {ex.Message}";
        }
        finally
        {
            IsComparing = false;
        }
    }

    private static void Add(ObservableCollection<ComparisonLine> target, string header, IEnumerable<string> lines)
    {
        target.Add(new ComparisonLine(header, true));
        foreach (var line in lines) target.Add(new ComparisonLine(line, false));
    }
}
