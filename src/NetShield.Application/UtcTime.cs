namespace NetShield.Application;

/// <summary>
/// EF Core's SQLite provider does not reliably preserve DateTimeKind across a save/read round-trip,
/// so a plain ToLocalTime() on a value read from the database can silently do nothing (the value is
/// "Unspecified" and is treated as already local). Everything stored is UTC, so say so first.
/// </summary>
public static class UtcTime
{
    public static DateTime ToLocal(DateTime utc) => DateTime.SpecifyKind(utc, DateTimeKind.Utc).ToLocalTime();
}
