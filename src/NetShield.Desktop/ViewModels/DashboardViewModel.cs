using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.EntityFrameworkCore;
using NetShield.Domain.Entities;
using NetShield.Infrastructure.Persistence;
using NetShield.RiskAssessment;

namespace NetShield.Desktop.ViewModels;

public sealed record TopFindingRow(string Severity, string Where, string Text);

/// <summary>
/// Summarizes data already collected by the other modules — this is an
/// aggregation view, not a new data source. If Network Discovery or the
/// Vulnerability Scanner haven't been run yet, the counts here are
/// honestly zero rather than placeholder numbers.
/// </summary>
public partial class DashboardViewModel : ObservableObject
{
    private readonly IDbContextFactory<NetShieldDbContext> _dbFactory;

    public DashboardViewModel(IDbContextFactory<NetShieldDbContext> dbFactory)
    {
        _dbFactory = dbFactory;
        RefreshCommand.Execute(null);
    }

    [ObservableProperty] private int totalDevices;
    [ObservableProperty] private int criticalFindings;
    [ObservableProperty] private int highFindings;
    [ObservableProperty] private int mediumFindings;
    [ObservableProperty] private int lowFindings;
    [ObservableProperty] private int wifiNetworksAudited;
    [ObservableProperty] private DateTime? lastScanCompletedUtc;
    [ObservableProperty] private string securityPostureSummary = "Run a Network Discovery scan to populate the dashboard.";
    [ObservableProperty] private RiskBreakdown? risk;
    [ObservableProperty] private int recentEventCount;
    [ObservableProperty] private bool hasTopFindings;

    /// <summary>The most serious open findings of the latest scan (up to 6): what to fix first.</summary>
    public ObservableCollection<TopFindingRow> TopFindings { get; } = new();

    [RelayCommand]
    private async Task RefreshAsync()
    {
        await using var db = await _dbFactory.CreateDbContextAsync();

        var current = await FindingStore.LoadCurrentAsync(db);
        TotalDevices = current.Devices.Count(d => d.IsOnline); // devices that answered in the latest scan (it used to count every device ever seen, on every network)
        WifiNetworksAudited = await db.WifiAudits.Select(a => a.Ssid).Distinct().CountAsync();

        // The same findings and the same scoring as every other screen (latest scan's network, de-duplicated,
        // closed findings excluded). This used to total EVERY finding ever stored, old duplicates included.
        var breakdown = RiskScoringService.Calculate(current.Findings);
        CriticalFindings = breakdown.CriticalCount;
        HighFindings = breakdown.HighCount;
        MediumFindings = breakdown.MediumCount;
        LowFindings = breakdown.LowCount;
        Risk = current.Findings.Count > 0 || TotalDevices > 0 ? breakdown : null;

        var ips = current.IpByDeviceId;
        var online = current.Devices.Where(d => d.IsOnline).Select(d => d.Id).ToHashSet();
        TopFindings.Clear();
        foreach (var f in current.Findings.Where(f => FindingStore.IsActive(f.Status))
                     .OrderByDescending(f => f.Severity).ThenBy(f => f.Description, StringComparer.Ordinal).Take(6))
        {
            var text = f.Description.Length > 150 ? f.Description[..147] + "..." : f.Description;
            var where = ips.TryGetValue(f.DeviceId, out var ip) ? ip : "-";
            if (!online.Contains(f.DeviceId)) where += " (not seen in the latest scan)";
            TopFindings.Add(new TopFindingRow(f.Severity.ToString(), where, text));
        }
        HasTopFindings = TopFindings.Count > 0;

        var lastScan = await db.Scans
            .Where(s => s.Status == ScanStatus.Completed)
            .OrderByDescending(s => s.CompletedUtc)
            .FirstOrDefaultAsync();
        LastScanCompletedUtc = lastScan?.CompletedUtc;

        RecentEventCount = await db.SecurityEvents.CountAsync();

        SecurityPostureSummary = TotalDevices == 0
            ? "No scan data yet — run Network Discovery, then Vulnerability Scanner, to populate this dashboard."
            : CriticalFindings > 0
                ? $"{CriticalFindings} critical finding(s) need attention — see Vulnerability Scanner for details."
                : HighFindings > 0
                    ? $"{HighFindings} high-severity finding(s) found — review when convenient."
                    : "No critical or high-severity findings from the latest analysis.";
    }
}
