using System.Windows;
using System.Windows.Controls;

namespace NetShield.Desktop;

/// <summary>
/// Makes a ListView's GridView columns always fit the width available: the widths written in the XAML are treated as proportions and scaled
/// to the ListView's current width. Before this, tables wider than their panel showed a horizontal scrollbar and hid the right-hand columns
/// (MAC, Open Ports, Remediation...). Applied to every ListView through the theme, so no screen needs its own fix.
/// </summary>
public static class GridViewFit
{
    private const double MinColumnWidth = 44;

    public static readonly DependencyProperty IsEnabledProperty = DependencyProperty.RegisterAttached(
        "IsEnabled", typeof(bool), typeof(GridViewFit), new PropertyMetadata(false, OnIsEnabledChanged));

    private static readonly DependencyProperty OriginalWidthsProperty = DependencyProperty.RegisterAttached(
        "OriginalWidths", typeof(double[]), typeof(GridViewFit));

    public static bool GetIsEnabled(DependencyObject d) => (bool)d.GetValue(IsEnabledProperty);
    public static void SetIsEnabled(DependencyObject d, bool value) => d.SetValue(IsEnabledProperty, value);

    private static void OnIsEnabledChanged(DependencyObject d, DependencyPropertyChangedEventArgs e)
    {
        if (d is not ListView list) return;
        list.SizeChanged -= OnSizeChanged;
        list.Loaded -= OnLoaded;
        if ((bool)e.NewValue)
        {
            list.SizeChanged += OnSizeChanged;
            list.Loaded += OnLoaded;
        }
    }

    private static void OnLoaded(object sender, RoutedEventArgs e) => Fit((ListView)sender);
    private static void OnSizeChanged(object sender, SizeChangedEventArgs e) => Fit((ListView)sender);

    private static void Fit(ListView list)
    {
        if (list.View is not GridView grid || grid.Columns.Count == 0) return;

        var original = (double[]?)list.GetValue(OriginalWidthsProperty);
        if (original is null || original.Length != grid.Columns.Count)
        {
            original = grid.Columns.Select(c => double.IsNaN(c.Width) || c.Width <= 0 ? 100 : c.Width).ToArray();
            list.SetValue(OriginalWidthsProperty, original);
        }

        // Room for the vertical scrollbar and the list's own border.
        var available = list.ActualWidth - SystemParameters.VerticalScrollBarWidth - 8;
        if (available < MinColumnWidth * grid.Columns.Count) return; // too narrow to be meaningful: keep the current widths

        var factor = available / original.Sum();
        for (var i = 0; i < grid.Columns.Count; i++)
            grid.Columns[i].Width = Math.Max(MinColumnWidth, Math.Floor(original[i] * factor));
    }
}
