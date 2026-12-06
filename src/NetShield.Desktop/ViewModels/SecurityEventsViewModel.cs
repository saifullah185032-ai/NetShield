using System.Collections.ObjectModel;
using System.IO;
using System.Text;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetShield.Domain.Entities;
using NetShield.RiskAssessment;

namespace NetShield.Desktop.ViewModels;

public partial class SecurityEventsViewModel : ObservableObject
{
    private readonly SecurityEventService _securityEvents;
    private readonly AuditLogService _auditLog;

    public SecurityEventsViewModel(SecurityEventService securityEvents, AuditLogService auditLog)
    {
        _securityEvents = securityEvents;
        _auditLog = auditLog;
        RefreshCommand.Execute(null);
    }

    public ObservableCollection<SecurityEventEntity> Events { get; } = new();

    [ObservableProperty] private string statusText = string.Empty;

    [RelayCommand]
    private async Task RefreshAsync()
    {
        var events = await _securityEvents.GetRecentAsync();
        Events.Clear();
        foreach (var e in events) Events.Add(e);

        StatusText = events.Count == 0
            ? "No events yet — events are logged automatically when scans complete, new devices are found, " +
              "or vulnerabilities are detected. Run a Network Discovery or Vulnerability scan to generate some."
            : $"{events.Count} event(s), most recent first.";
    }

    private async Task<string?> ExportAllAsync()
    {
        var events = await _securityEvents.GetRecentAsync(int.MaxValue);
        if (events.Count == 0)
        {
            StatusText = "There are no events to export.";
            return null;
        }

        var path = LogFiles.PickCsvPath("netshield-security-events");
        if (path is null)
        {
            StatusText = "Export cancelled.";
            return null;
        }

        await File.WriteAllTextAsync(path, LogCsv.SecurityEvents(events), new UTF8Encoding(true));
        await _auditLog.RecordAsync("SecurityEventsExported", $"{events.Count} events saved to {path}.");
        StatusText = $"{events.Count} events saved to {path}.";
        return path;
    }

    [RelayCommand]
    private async Task ExportCsvAsync()
    {
        try
        {
            await ExportAllAsync();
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
            var existing = (await _securityEvents.GetRecentAsync(int.MaxValue)).Count;
            if (existing == 0)
            {
                StatusText = "There are no events to clear.";
                return;
            }

            var answer = MessageBox.Show(
                $"Delete all {existing} security events?\n\nYes: save a CSV copy first, then delete\nNo: delete without saving a copy\nCancel: keep everything",
                "Clear security events", MessageBoxButton.YesNoCancel, MessageBoxImage.Warning, MessageBoxResult.Cancel);
            if (answer == MessageBoxResult.Cancel) return;

            string? exportedTo = null;
            if (answer == MessageBoxResult.Yes)
            {
                exportedTo = await ExportAllAsync();
                if (exportedTo is null) return;
            }

            var removed = await _securityEvents.ClearAsync();
            await _auditLog.RecordAsync("SecurityEventsCleared",
                $"{removed} events removed by {Environment.UserName}" + (exportedTo is null ? " (no copy saved)." : $" (copy saved to {exportedTo})."));
            await RefreshAsync();
            StatusText = $"{removed} events cleared.";
        }
        catch (Exception ex)
        {
            StatusText = $"Could not clear the events: {ex.Message}";
        }
    }
}
