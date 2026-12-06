using Microsoft.EntityFrameworkCore;
using NetShield.Domain.Entities;
using NetShield.Infrastructure.Persistence;

namespace NetShield.RiskAssessment;

public record CurrentFindings(Guid? NetworkId, List<DeviceEntity> Devices, List<VulnerabilityEntity> Findings)
{
    public Dictionary<Guid, string> IpByDeviceId => Devices.ToDictionary(d => d.Id, d => d.IpAddress);
}

public record UpsertResult(int Added, int Updated, int Reopened, int Resolved);

/// <summary>
/// The one place findings are read, written and scored from. Four screens used to compute "the score"
/// from four different queries (the Vulnerability Scanner from fresh results, the Lab and Reports from the
/// latest network, the Dashboard from every finding ever stored, old duplicates included), so the same
/// data showed 88, 78, 78 and 62. Now every screen calls <see cref="LoadCurrentAsync"/> and
/// <see cref="RiskScoringService.Calculate"/>.
/// </summary>
public static class FindingStore
{
    /// <summary>ConfidenceLevel prefix of port-based heuristic findings.</summary>
    public const string HeuristicPrefix = "Heuristic —";

    /// <summary>ConfidenceLevel prefix of every NVD-sourced finding (CPE and keyword matches).</summary>
    public const string CvePrefix = "NVD ";

    public static bool IsActive(FindingStatus status) => FindingStatusRules.IsActive(status);

    /// <summary>
    /// What makes two rows "the same finding". For CVE rows: device + CVE + the service in the leading
    /// "[...]" of the description (the rest of the text, such as the EPSS tag, changes between runs and must not
    /// create a new finding). For heuristic rows: device + description.
    /// </summary>
    public static string Key(VulnerabilityEntity v)
    {
        if (string.IsNullOrWhiteSpace(v.CveId))
            return $"{v.DeviceId}||{v.Description}";

        var description = v.Description ?? string.Empty;
        var bracket = string.Empty;
        if (description.StartsWith('['))
        {
            var end = description.IndexOf(']');
            if (end > 0) bracket = description[..(end + 1)];
        }
        return $"{v.DeviceId}|{v.CveId}|{bracket}";
    }

    /// <summary>Keeps the most recently detected row of each finding.</summary>
    public static List<VulnerabilityEntity> Dedupe(IEnumerable<VulnerabilityEntity> rows) =>
        rows.GroupBy(Key)
            .Select(g => g.OrderByDescending(r => r.LastDetectedUtc).ThenByDescending(r => r.StatusChangedUtc ?? DateTime.MinValue).First())
            .ToList();

    /// <summary>The findings that belong to the latest completed scan's network, de-duplicated. With no
    /// completed scan yet, every device is considered.</summary>
    public static async Task<CurrentFindings> LoadCurrentAsync(NetShieldDbContext db)
    {
        var scan = await db.Scans
            .Where(s => s.Status == ScanStatus.Completed)
            .OrderByDescending(s => s.CompletedUtc)
            .FirstOrDefaultAsync();

        var devices = scan is null
            ? await db.Devices.ToListAsync()
            : await db.Devices.Where(d => d.NetworkId == scan.NetworkId).ToListAsync();
        var ids = devices.Select(d => d.Id).ToList();
        var rows = await db.Vulnerabilities.Where(v => ids.Contains(v.DeviceId)).ToListAsync();

        return new CurrentFindings(scan?.NetworkId, devices, Dedupe(rows));
    }

    /// <summary>
    /// Records what a pass detected. A finding that already exists keeps its first-detected date and its
    /// status; one that is new is added as Open. With <paramref name="autoResolveMissing"/>, active findings of this
    /// kind that were NOT detected this time are marked Fixed (for example a port that is now closed), and a finding
    /// marked Fixed that is detected again is reopened. Only call with autoResolveMissing when the pass was complete
    /// (a failed or rate-limited CVE lookup says nothing about what is gone).
    /// </summary>
    public static async Task<UpsertResult> UpsertAsync(NetShieldDbContext db, List<Guid> deviceIds, string confidencePrefix,
        List<VulnerabilityEntity> detected, bool autoResolveMissing, DateTime? nowUtc = null,
        ICollection<Guid>? autoResolveDeviceIds = null)
    {
        var now = nowUtc ?? DateTime.UtcNow;

        var existing = await db.Vulnerabilities
            .Where(v => deviceIds.Contains(v.DeviceId) && v.ConfidenceLevel.StartsWith(confidencePrefix))
            .ToListAsync();

        var byKey = existing.GroupBy(Key)
            .ToDictionary(g => g.Key, g => g.OrderByDescending(r => r.LastDetectedUtc).First());
        var duplicates = existing.Where(r => !byKey.Values.Contains(r)).ToList();
        if (duplicates.Count > 0) db.Vulnerabilities.RemoveRange(duplicates);

        var seen = new HashSet<string>();
        int added = 0, updated = 0, reopened = 0, resolved = 0;

        foreach (var d in detected)
        {
            var key = Key(d);
            if (!seen.Add(key)) continue; // same finding twice within one pass

            if (byKey.TryGetValue(key, out var row))
            {
                row.Severity = d.Severity;
                row.CvssScore = d.CvssScore;
                row.Description = d.Description;
                row.ConfidenceLevel = d.ConfidenceLevel;
                row.Remediation = d.Remediation;
                row.Evidence = d.Evidence;
                row.LastDetectedUtc = now;
                if (row.Status == FindingStatus.Fixed)
                {
                    row.Status = FindingStatus.Open;
                    row.StatusChangedUtc = now;
                    row.StatusNote = $"Detected again on {now:yyyy-MM-dd HH:mm} UTC after being marked fixed.";
                    reopened++;
                }
                updated++;
            }
            else
            {
                d.FirstDetectedUtc = now;
                d.LastDetectedUtc = now;
                d.Status = FindingStatus.Open;
                db.Vulnerabilities.Add(d);
                added++;
            }
        }

        if (autoResolveMissing)
        {
            foreach (var row in byKey.Values.Where(r => !seen.Contains(Key(r)) && IsActive(r.Status)
                         && (autoResolveDeviceIds is null || autoResolveDeviceIds.Contains(r.DeviceId))))
            {
                row.Status = FindingStatus.Fixed;
                row.StatusChangedUtc = now;
                row.StatusNote = $"Not detected in the scan on {now:yyyy-MM-dd HH:mm} UTC (resolved automatically).";
                resolved++;
            }
        }

        await db.SaveChangesAsync();
        return new UpsertResult(added, updated, reopened, resolved);
    }

    public static async Task<bool> SetStatusAsync(NetShieldDbContext db, Guid findingId, FindingStatus status, string? note,
        DateTime? nowUtc = null)
    {
        var row = await db.Vulnerabilities.FirstOrDefaultAsync(v => v.Id == findingId);
        if (row is null) return false;

        row.Status = status;
        row.StatusNote = string.IsNullOrWhiteSpace(note) ? null : note.Trim();
        row.StatusChangedUtc = nowUtc ?? DateTime.UtcNow;
        await db.SaveChangesAsync();
        return true;
    }

    /// <summary>
    /// Findings stored by older versions as keyword CVE matches on a bare protocol name (for example "microsoft-ds" matched to a 2002
    /// "Windows 2000" CVE) are no longer produced, but the stored rows stayed active and kept showing in reports. They are marked
    /// FalsePositive with an explanatory note (reversible from the Findings screen). Returns how many were retired.
    /// </summary>
    public static async Task<int> RetireObsoleteKeywordFindingsAsync(NetShieldDbContext db, DateTime? nowUtc = null)
    {
        var now = nowUtc ?? DateTime.UtcNow;
        var candidates = await db.Vulnerabilities
            .Where(v => v.CveId != null && v.ConfidenceLevel.StartsWith(RiskScoringService.KeywordMatchPrefix))
            .ToListAsync();

        var retired = 0;
        foreach (var finding in candidates.Where(v => IsActive(v.Status)))
        {
            var service = LeadingBracketText(finding.Description);
            if (service is null || NetShield.Vulnerability.CveLookupService.ShouldQuery(service)) continue;

            finding.Status = FindingStatus.FalsePositive;
            finding.StatusChangedUtc = now;
            finding.StatusNote = "Retired automatically: a protocol name is not a product, so a keyword match on it is not meaningful.";
            retired++;
        }

        if (retired > 0) await db.SaveChangesAsync();
        return retired;
    }

    private static string? LeadingBracketText(string? description)
    {
        if (description is null || !description.StartsWith('[')) return null;
        var end = description.IndexOf(']');
        return end > 1 ? description[1..end] : null;
    }

    /// <summary>One-off clean-up of duplicate rows left by older versions (which appended instead of replacing).</summary>
    public static async Task<int> PurgeDuplicatesAsync(NetShieldDbContext db)
    {
        var all = await db.Vulnerabilities.ToListAsync();
        var keep = Dedupe(all).ToHashSet();
        var remove = all.Where(r => !keep.Contains(r)).ToList();
        if (remove.Count == 0) return 0;

        db.Vulnerabilities.RemoveRange(remove);
        await db.SaveChangesAsync();
        return remove.Count;
    }
}
