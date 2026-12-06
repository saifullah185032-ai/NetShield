using System.Globalization;
using System.Text;
using NetShield.Application;
using NetShield.Domain.Entities;

namespace NetShield.RiskAssessment;

/// <summary>CSV export of the audit log and the security events. Every field goes through the formula-injection
/// guard (details can contain text that came from the network).</summary>
public static class LogCsv
{
    public static string AuditLogs(IEnumerable<AuditLogEntity> logs)
    {
        var sb = new StringBuilder("Time,User,Action,Details\r\n");
        foreach (var l in logs)
            sb.Append(Time(l.TimestampUtc)).Append(',').Append(Field(l.UserId)).Append(',')
              .Append(Field(l.Action)).Append(',').Append(Field(l.Details)).Append("\r\n");
        return sb.ToString();
    }

    public static string SecurityEvents(IEnumerable<SecurityEventEntity> events)
    {
        var sb = new StringBuilder("Time,Type,Severity,Description\r\n");
        foreach (var e in events)
            sb.Append(Time(e.OccurredUtc)).Append(',').Append(Field(e.EventType)).Append(',')
              .Append(e.Severity).Append(',').Append(Field(e.Description)).Append("\r\n");
        return sb.ToString();
    }

    private static string Time(DateTime utc) =>
        UtcTime.ToLocal(utc).ToString("yyyy-MM-dd HH:mm:ss", CultureInfo.InvariantCulture);

    public static string Field(string? value)
    {
        var safe = SpreadsheetSafe.Neutralize(value);
        return safe.IndexOfAny(new[] { ',', '"', '\r', '\n' }) >= 0 ? "\"" + safe.Replace("\"", "\"\"") + "\"" : safe;
    }
}
