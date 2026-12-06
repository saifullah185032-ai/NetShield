using System.Globalization;
using System.Windows;
using System.Windows.Data;

namespace NetShield.Desktop.Converters;

/// <summary>
/// Collapses an element when its bound value is null — for any reference
/// type, not just strings. StringToVisibilityConverter casts its input to
/// `string`, so binding it to a non-string object (e.g. RiskBreakdown)
/// always fails the cast and returns Collapsed regardless of the actual
/// value — this converter exists specifically to avoid that trap.
/// </summary>
public class ObjectToVisibilityConverter : IValueConverter
{
    public object Convert(object? value, Type targetType, object? parameter, CultureInfo culture)
        => value is null ? Visibility.Collapsed : Visibility.Visible;

    public object ConvertBack(object? value, Type targetType, object? parameter, CultureInfo culture)
        => throw new NotSupportedException();
}
