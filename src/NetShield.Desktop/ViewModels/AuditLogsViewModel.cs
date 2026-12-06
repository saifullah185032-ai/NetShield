using System.Collections.ObjectModel;
using System.IO;
using System.Text;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetShield.Domain.Entities;
using NetShield.RiskAssessment;

namespace NetShield.Desktop.ViewModels;

public partial class AuditLogsViewModel : ObservableObject
{
    private readonly AuditLogService _auditLog;

    public AuditLogsViewModel(AuditLogService auditLog)
    {
        _auditLog = auditLog;
        RefreshCommand.Execute(null);
    }

    public ObservableCollection<AuditLogEntity> Logs { get; } = new();

    [ObservableProperty] private string statusText = string.Empty;

    [RelayCommand]
    private async Task RefreshAsync()
    {
        var logs = await _auditLog.GetRecentAsync();
        Logs.Clear();
        foreach (var l in logs) Logs.Add(l);

        StatusText = logs.Count == 0
            ? "No actions logged yet — this fills in as you run scans, export files, or generate reports."
            : $"{logs.Count} action(s), most recent first.";
    }

    /// <summary>Saves every entry to a CSV file. Returns the path, or null if there was nothing to save or the person cancelled.</summary>
    private async Task<string?> ExportAllAsync()
    {
        var logs = await _auditLog.GetRecentAsync(int.MaxValue);
        if (logs.Count == 0)
        {
            StatusText = "There are no audit log entries to export.";
            return null;
        }

        var path = LogFiles.PickCsvPath("netshield-audit-log");
        if (path is null)
        {
            StatusText = "Export cancelled.";
            return null;
        }

        // UTF-8 with a byte-order mark so Excel shows non-English text correctly.
        await File.WriteAllTextAsync(path, LogCsv.AuditLogs(logs), new UTF8Encoding(true));
        await _auditLog.RecordAsync("AuditLogExported", $"{logs.Count} entries saved to {path}.");
        StatusText = $"{logs.Count} entries saved to {path}.";
        return path;
    }

    [RelayCommand]
    private async Task ExportCsvAsync()
    {
        try
        {
            if (await ExportAllAsync() is not null) await RefreshAsync();
        }
        catch (Exception ex)
        {
            StatusText = $"Export failed: {ex.Message}";
        }
    }

    [RelayCommand]
    private async Task ClearAsync()
    {
        try
        {
            var existing = (await _auditLog.GetRecentAsync(int.MaxValue)).Count;
            if (existing == 0)
            {
                StatusText = "The audit log is already empty.";
                return;
            }

            // Cancel is the default button: clearing the record of what was done is not something to do by accident.
            var answer = MessageBox.Show(
                $"Delete all {existing} audit log entries?\n\n" +
                "Yes: save a CSV copy first, then delete\nNo: delete without saving a copy\nCancel: keep everything\n\n" +
                "A single entry recording that the log was cleared (and by whom) is added afterwards.",
                "Clear audit log", MessageBoxButton.YesNoCancel, MessageBoxImage.Warning, MessageBoxResult.Cancel);
            if (answer == MessageBoxResult.Cancel) return;

            string? exportedTo = null;
            if (answer == MessageBoxResult.Yes)
            {
                exportedTo = await ExportAllAsync();
                if (exportedTo is null) return; // no copy was saved, so do not delete
            }

            var removed = await _auditLog.ClearAsync();
            await _auditLog.RecordAsync("AuditLogCleared",
                $"{removed} entries removed by {Environment.UserName}" + (exportedTo is null ? " (no copy saved)." : $" (copy saved to {exportedTo})."));
            await RefreshAsync();
            StatusText = $"{removed} entries cleared.";
        }
        catch (Exception ex)
        {
            StatusText = $"Could not clear the audit log: {ex.Message}";
        }
    }
}
