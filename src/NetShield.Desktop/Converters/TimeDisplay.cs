namespace NetShield.Desktop.Converters;

/// <summary>
/// Same reasoning as UtcToLocalTimeConverter: every *Utc-suffixed
/// timestamp is semantically UTC by convention, but EF Core's SQLite
/// provider doesn't reliably preserve DateTimeKind across a round-trip,
/// so DateTime.ToLocalTime() alone isn't safe to call directly on a value
/// read back from the database. Use this for any UTC timestamp formatted
/// into a string directly in C# (status text, HTML report generation)
/// rather than through a XAML binding.
/// </summary>
public static class TimeDisplay
{
    public static DateTime ToLocal(this DateTime utcValue) =>
        DateTime.SpecifyKind(utcValue, DateTimeKind.Utc).ToLocalTime();

    public static DateTime? ToLocal(this DateTime? utcValue) =>
        utcValue.HasValue ? DateTime.SpecifyKind(utcValue.Value, DateTimeKind.Utc).ToLocalTime() : null;
}
