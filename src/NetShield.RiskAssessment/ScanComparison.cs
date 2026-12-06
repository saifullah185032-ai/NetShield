using Microsoft.EntityFrameworkCore;
using NetShield.Application;
using NetShield.Application.DTOs;
using NetShield.Domain.Entities;
using NetShield.Infrastructure.Persistence;
using NetShield.Vulnerability;

namespace NetShield.RiskAssessment;

public record ScanDeviceSnapshot(string Ip, string? Mac, string? Hostname, Dictionary<int, string> Ports);

public record ScanSnapshot(Guid ScanId, DateTime? CompletedUtc, List<ScanDeviceSnapshot> Devices);

public record PortChange(string Ip, int Port, string Service);

public record ServiceChange(string Ip, int Port, string Before, string After);

public record FindingChange(string Ip, int? Port, Severity Severity, string Description);

public record ScanComparisonResult(
    List<string> NewDevices,
    List<string> GoneDevices,
    List<PortChange> OpenedPorts,
    List<PortChange> ClosedPorts,
    List<ServiceChange> ChangedServices,
    List<FindingChange> NewFindings,
    List<FindingChange> ResolvedFindings,
    int ScoreBefore,
    int ScoreAfter)
{
    public bool HasChanges =>
        NewDevices.Count + GoneDevices.Count + OpenedPorts.Count + ClosedPorts.Count + ChangedServices.Count +
        NewFindings.Count + ResolvedFindings.Count > 0;
}

/// <summary>
/// Before/after comparison of two discovery scans — the way to prove a fix worked ("port 23 is
/// closed now", "the risk score went from 76 to 88") or to spot something that appeared. Pure and
/// database-free so it is unit-tested directly. Findings are re-derived from each scan's own
/// ports with the same heuristic rules the Vulnerability Scanner uses, so the comparison reflects
/// what each scan actually saw, not whatever is stored today. CVE (NVD) findings are not part of
/// the comparison: they depend on when NVD was queried, not on what the scan saw.
/// </summary>
public static class ScanComparer
{
    public static ScanComparisonResult Compare(ScanSnapshot before, ScanSnapshot after, VulnerabilityAnalyzer analyzer)
    {
        var beforeByIp = before.Devices.GroupBy(d => d.Ip).ToDictionary(g => g.Key, g => g.First());
        var afterByIp = after.Devices.GroupBy(d => d.Ip).ToDictionary(g => g.Key, g => g.First());

        var newDevices = afterByIp.Keys.Except(beforeByIp.Keys).OrderBy(Ordering).ToList();
        var goneDevices = beforeByIp.Keys.Except(afterByIp.Keys).OrderBy(Ordering).ToList();

        var opened = new List<PortChange>();
        var closed = new List<PortChange>();
        var changed = new List<ServiceChange>();

        foreach (var ip in afterByIp.Keys.Intersect(beforeByIp.Keys).OrderBy(Ordering))
        {
            var was = beforeByIp[ip].Ports;
            var now = afterByIp[ip].Ports;

            foreach (var (port, service) in now.Where(p => !was.ContainsKey(p.Key)).OrderBy(p => p.Key))
                opened.Add(new PortChange(ip, port, service));
            foreach (var (port, service) in was.Where(p => !now.ContainsKey(p.Key)).OrderBy(p => p.Key))
                closed.Add(new PortChange(ip, port, service));
            foreach (var (port, service) in now.Where(p => was.ContainsKey(p.Key)).OrderBy(p => p.Key))
            {
                var previous = was[port];
                if (!string.Equals(previous.Trim(), service.Trim(), StringComparison.OrdinalIgnoreCase))
                    changed.Add(new ServiceChange(ip, port, previous, service));
            }
        }

        var findingsBefore = Findings(before, analyzer);
        var findingsAfter = Findings(after, analyzer);

        static string Key(FindingChange f) => $"{f.Ip}|{f.Port}|{f.Description}";
        var beforeKeys = findingsBefore.Select(Key).ToHashSet();
        var afterKeys = findingsAfter.Select(Key).ToHashSet();

        var newFindings = findingsAfter.Where(f => !beforeKeys.Contains(Key(f)))
            .OrderByDescending(f => f.Severity).ThenBy(f => Ordering(f.Ip)).ToList();
        var resolved = findingsBefore.Where(f => !afterKeys.Contains(Key(f)))
            .OrderByDescending(f => f.Severity).ThenBy(f => Ordering(f.Ip)).ToList();

        return new ScanComparisonResult(newDevices, goneDevices, opened, closed, changed, newFindings, resolved,
            Score(findingsBefore, analyzer, before), Score(findingsAfter, analyzer, after));
    }

    private static List<FindingChange> Findings(ScanSnapshot snapshot, VulnerabilityAnalyzer analyzer)
    {
        var dtos = snapshot.Devices.Select(d => new DiscoveredDeviceDto(
            d.Ip, d.Mac, d.Hostname, null, d.Ports.Keys.OrderBy(p => p).ToList(), d.Ports)).ToList();
        return analyzer.Analyze(dtos).Select(f => new FindingChange(f.DeviceIp, f.Port, f.Severity, f.Description)).ToList();
    }

    private static int Score(List<FindingChange> findings, VulnerabilityAnalyzer analyzer, ScanSnapshot snapshot)
    {
        var entities = findings.Select(f => new VulnerabilityEntity { Severity = f.Severity }).ToList();
        return RiskScoringService.Calculate(entities).Score;
    }

    /// <summary>Numeric IP ordering so .9 sorts before .10 (plain string order would not).</summary>
    private static string Ordering(string ip) =>
        string.Join('.', ip.Split('.').Select(part => part.PadLeft(3, '0')));
}

/// <summary>One selectable scan in the comparison screen.</summary>
public record ScanChoice(Guid ScanId, Guid NetworkId, string Subnet, DateTime CompletedUtc, int DeviceCount)
{
    public string Label => $"{UtcTime.ToLocal(CompletedUtc):yyyy-MM-dd HH:mm} — {Subnet} — {DeviceCount} device(s)";

    // A ComboBox with the app's custom template shows ToString(), which for a record is "ScanChoice { ScanId = ... }".
    public override string ToString() => Label;
}

public class ScanComparisonService
{
    private readonly IDbContextFactory<NetShieldDbContext> _dbFactory;

    public ScanComparisonService(IDbContextFactory<NetShieldDbContext> dbFactory)
    {
        _dbFactory = dbFactory;
    }

    public async Task<List<ScanChoice>> ListCompletedDiscoveryScansAsync(int max = 30)
    {
        await using var db = await _dbFactory.CreateDbContextAsync();

        var scans = await db.Scans
            .Where(s => s.Type == ScanType.Discovery && s.Status == ScanStatus.Completed && s.CompletedUtc != null)
            .OrderByDescending(s => s.CompletedUtc)
            .Take(max)
            .ToListAsync();
        if (scans.Count == 0) return new List<ScanChoice>();

        var scanIds = scans.Select(s => s.Id).ToList();
        var networkIds = scans.Select(s => s.NetworkId).Distinct().ToList();

        // Distinct (scan, device) pairs, grouped in memory — simpler and safer across providers than a grouped COUNT DISTINCT.
        var pairs = await db.ScanResults.Where(r => scanIds.Contains(r.ScanId))
            .Select(r => new { r.ScanId, r.DeviceId }).Distinct().ToListAsync();
        var deviceCounts = pairs.GroupBy(p => p.ScanId).ToDictionary(g => g.Key, g => g.Count());

        var subnets = await db.Networks.Where(n => networkIds.Contains(n.Id)).ToDictionaryAsync(n => n.Id, n => n.Subnet);

        return scans.Select(s => new ScanChoice(
            s.Id, s.NetworkId, subnets.GetValueOrDefault(s.NetworkId) ?? "(unknown subnet)",
            s.CompletedUtc!.Value, deviceCounts.GetValueOrDefault(s.Id))).ToList();
    }

    public async Task<ScanSnapshot> LoadSnapshotAsync(Guid scanId)
    {
        await using var db = await _dbFactory.CreateDbContextAsync();

        var scan = await db.Scans.FirstOrDefaultAsync(s => s.Id == scanId)
                   ?? throw new InvalidOperationException("That scan no longer exists.");
        var results = await db.ScanResults.Where(r => r.ScanId == scanId).ToListAsync();
        var deviceIds = results.Select(r => r.DeviceId).Distinct().ToList();
        var devices = await db.Devices.Where(d => deviceIds.Contains(d.Id)).ToListAsync();

        var snapshots = devices.Select(d => new ScanDeviceSnapshot(
            d.IpAddress, d.MacAddress, d.Hostname,
            results.Where(r => r.DeviceId == d.Id && r.Port.HasValue)
                   .GroupBy(r => r.Port!.Value)
                   .ToDictionary(g => g.Key, g => g.First().Service ?? string.Empty))).ToList();

        return new ScanSnapshot(scan.Id, scan.CompletedUtc, snapshots);
    }
}
