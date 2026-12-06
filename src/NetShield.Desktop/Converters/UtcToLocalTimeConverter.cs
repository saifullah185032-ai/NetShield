using System.Globalization;
using System.Windows.Data;

namespace NetShield.Desktop.Converters;

/// <summary>
/// Every *Utc-suffixed timestamp in the domain entities is explicitly a
/// UTC value by convention (always set via DateTime.UtcNow), but EF
/// Core's SQLite provider does not reliably preserve DateTimeKind across
/// a save/read round-trip — a value read back from the database can come
/// back as DateTimeKind.Unspecified, which DateTime.ToLocalTime() treats
/// as "already local" and leaves unconverted. This converter sidesteps
/// that entirely by explicitly asserting Utc before converting, since we
/// know semantically that every value passed through here always is.
/// </summary>
public class UtcToLocalTimeConverter : IValueConverter
{
    public object? Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
    {
        // Boxing a DateTime? always collapses to either null (no value) or
        // a boxed DateTime (has a value) — there's no distinct "boxed
        // nullable" representation in .NET — so one DateTime case here
        // correctly handles both a DateTime and a DateTime? source property.
        return value switch
        {
            DateTime dt => DateTime.SpecifyKind(dt, DateTimeKind.Utc).ToLocalTime(),
            _ => value
        };
    }

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}
