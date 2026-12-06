using Microsoft.EntityFrameworkCore;
using NetShield.Domain.Entities;
using NetShield.Infrastructure.Persistence;

namespace NetShield.RiskAssessment;

/// <summary>
/// Records user-initiated actions (ran a scan, exported a file, generated
/// a report) — distinct from SecurityEventService, which logs things the
/// system itself detected (a new device, a vulnerability). Both exist
/// because they answer different questions: "what did the software find?"
/// vs. "what did the user do?"
/// </summary>
public class AuditLogService
{
    private readonly IDbContextFactory<NetShieldDbContext> _dbFactory;

    public AuditLogService(IDbContextFactory<NetShieldDbContext> dbFactory)
    {
        _dbFactory = dbFactory;
    }

    public async Task RecordAsync(string action, string? details = null)
    {
        await using var db = await _dbFactory.CreateDbContextAsync();
        db.AuditLogs.Add(new AuditLogEntity
        {
            // No user-account system exists yet (see ROADMAP — role-based
            // access control is still open), so this records the OS user
            // running the app rather than a NetShield login identity.
            UserId = Environment.UserName,
            Action = action,
            Details = details,
        });
        await db.SaveChangesAsync();
    }

    /// <summary>Deletes every audit entry and returns how many were removed. The caller is expected to confirm with
    /// the user first and to record the clearing itself (see AuditLogsViewModel), so the log is never silently empty.</summary>
    public async Task<int> ClearAsync()
    {
        await using var db = await _dbFactory.CreateDbContextAsync();
        return await db.AuditLogs.ExecuteDeleteAsync();
    }

    public async Task<List<AuditLogEntity>> GetRecentAsync(int limit = 200)
    {
        await using var db = await _dbFactory.CreateDbContextAsync();
        return await db.AuditLogs
            .OrderByDescending(a => a.TimestampUtc)
            .Take(limit)
            .ToListAsync();
    }
}
