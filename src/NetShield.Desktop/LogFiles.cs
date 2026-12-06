using Microsoft.Win32;

namespace NetShield.Desktop;

internal static class LogFiles
{
    /// <summary>Asks where to save a CSV; null when the person cancels.</summary>
    public static string? PickCsvPath(string baseName)
    {
        var dialog = new SaveFileDialog
        {
            Filter = "CSV file (*.csv)|*.csv",
            FileName = $"{baseName}-{DateTime.Now:yyyyMMdd-HHmmss}.csv",
        };
        return dialog.ShowDialog() == true ? dialog.FileName : null;
    }
}
