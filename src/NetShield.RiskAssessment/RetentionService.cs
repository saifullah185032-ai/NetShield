using Microsoft.EntityFrameworkCore;
using NetShield.Domain.Entities;
using NetShield.Infrastructure.Persistence;

namespace NetShield.RiskAssessment;

/// <summary>
/// Keeps the database from growing without limit: removes scans (and their per-port rows) older than the
/// configured number of days, but ALWAYS keeps the two newest completed scans of every network, so Scan
/// Comparison and the dashboard still have something to work with after a long break. Audit logs are never
/// purged here (they are the record of what was done). 0 days means keep everything.
/// </summary>
public static class RetentionService
{
    public const int DefaultDays = 180;

    public static async Task<int> PurgeOldScansAsync(NetShieldDbContext db, int days, DateTime? nowUtc = null)
    {
        if (days <= 0) return 0;
        var cutoff = (nowUtc ?? DateTime.UtcNow).AddDays(-days);

        var completed = await db.Scans
            .Where(s => s.Status == ScanStatus.Completed && s.CompletedUtc != null)
            .Select(s => new { s.Id, s.NetworkId, s.CompletedUtc })
            .ToListAsync();

        var protectedIds = completed
            .GroupBy(s => s.NetworkId)
            .SelectMany(g => g.OrderByDescending(s => s.CompletedUtc).Take(2))
            .Select(s => s.Id)
            .ToHashSet();

        var oldIds = completed
            .Where(s => s.CompletedUtc < cutoff && !protectedIds.Contains(s.Id))
            .Select(s => s.Id)
            .ToList();
        if (oldIds.Count == 0) return 0;

        await db.ScanResults.Where(r => oldIds.Contains(r.ScanId)).ExecuteDeleteAsync();
        return await db.Scans.Where(s => oldIds.Contains(s.Id)).ExecuteDeleteAsync();
    }
}
