using Microsoft.EntityFrameworkCore;
using NetShield.Domain.Entities;
using NetShield.Infrastructure.Persistence;

namespace NetShield.RiskAssessment;

/// <summary>
/// A simple event log: other modules call RecordAsync when something
/// notable happens (a new device appears, a scan finishes, a critical
/// finding is detected), and this screen just reads that log back,
/// newest first. It does not generate events on its own — nothing is
/// invented or backfilled retroactively; only events logged at the time
/// they happened appear here.
/// </summary>
public class SecurityEventService
{
    private readonly IDbContextFactory<NetShieldDbContext> _dbFactory;

    public SecurityEventService(IDbContextFactory<NetShieldDbContext> dbFactory)
    {
        _dbFactory = dbFactory;
    }

    public async Task RecordAsync(string eventType, Severity severity, string description, Guid? relatedDeviceId = null)
    {
        await using var db = await _dbFactory.CreateDbContextAsync();
        db.SecurityEvents.Add(new SecurityEventEntity
        {
            EventType = eventType,
            Severity = severity,
            Description = description,
            RelatedDeviceId = relatedDeviceId,
        });
        await db.SaveChangesAsync();
    }

    public async Task<int> ClearAsync()
    {
        await using var db = await _dbFactory.CreateDbContextAsync();
        return await db.SecurityEvents.ExecuteDeleteAsync();
    }

    public async Task<List<SecurityEventEntity>> GetRecentAsync(int limit = 100)
    {
        await using var db = await _dbFactory.CreateDbContextAsync();
        return await db.SecurityEvents
            .OrderByDescending(e => e.OccurredUtc)
            .Take(limit)
            .ToListAsync();
    }
}
