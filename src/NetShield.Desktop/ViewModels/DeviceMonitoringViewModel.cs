using System.Collections.ObjectModel;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetShield.Desktop.Converters;
using NetShield.Domain.Entities;
using NetShield.RiskAssessment;
using NetShield.Scanner.Services;

namespace NetShield.Desktop.ViewModels;

/// <summary>
/// Thin, disposable observer of the singleton MonitoringService — the
/// actual timer/scan loop lives there and survives navigation away from
/// this screen; this ViewModel just reflects its state and unsubscribes
/// in Dispose() so repeated visits to this screen don't leak event
/// subscriptions onto a singleton that outlives every individual visit.
/// </summary>
public partial class DeviceMonitoringViewModel : ObservableObject, IDisposable
{
    private readonly MonitoringService _monitoringService;
    private readonly SecurityEventService _securityEvents;

    public DeviceMonitoringViewModel(
        MonitoringService monitoringService, NetworkInfoService networkInfoService, SecurityEventService securityEvents)
    {
        _monitoringService = monitoringService;
        _securityEvents = securityEvents;
        _monitoringService.StatusChanged += OnStatusChanged;

        var status = _monitoringService.GetStatus();
        TargetSubnet = status.TargetSubnet ?? networkInfoService.GetCurrentConnectionInfo().Subnet ?? string.Empty;
        IntervalMinutes = status.IntervalMinutes;
        RefreshFromStatus(status);
        _ = RefreshResultsAsync();
    }

    [ObservableProperty] private string targetSubnet;
    [ObservableProperty] private int intervalMinutes = 15;
    [ObservableProperty] private bool isRunning;
    [ObservableProperty] private bool isPaused;
    [ObservableProperty] private string statusText = "Not running.";
    [ObservableProperty] private int checksRun;

    // What was previously missing from this screen entirely — a user
    // pointed out that "Running" with nothing else shown wasn't useful.
    // Both of these now populate from the same data the status line was
    // already summarizing.
    public ObservableCollection<MonitoringDeviceSummary> LastCheckDevices { get; } = new();
    public ObservableCollection<SecurityEventEntity> RecentMonitoringEvents { get; } = new();

    private void OnStatusChanged()
    {
        // The timer callback runs on a background thread; WPF bindings
        // must be updated from the UI thread.
        System.Windows.Application.Current?.Dispatcher.Invoke(() =>
        {
            RefreshFromStatus(_monitoringService.GetStatus());
            _ = RefreshResultsAsync();
        });
    }

    private void RefreshFromStatus(MonitoringStatus status)
    {
        IsRunning = status.IsRunning;
        IsPaused = status.IsPaused;
        ChecksRun = status.ChecksRun;

        StatusText = !status.IsRunning
            ? "Not running."
            : status.IsPaused
                ? $"Paused — {status.ChecksRun} check(s) run so far on {status.TargetSubnet}."
                : status.LastCheckUtc is null
                    ? $"Running — first check on {status.TargetSubnet} in progress..."
                    : $"Running on {status.TargetSubnet} — {status.ChecksRun} check(s) run, " +
                      $"last check {status.LastCheckUtc.Value.ToLocal():t}, every {status.IntervalMinutes}m.";
    }

    private async Task RefreshResultsAsync()
    {
        LastCheckDevices.Clear();
        foreach (var d in _monitoringService.GetLastDevices()) LastCheckDevices.Add(d);

        var allEvents = await _securityEvents.GetRecentAsync();
        RecentMonitoringEvents.Clear();
        foreach (var e in allEvents.Where(e => e.EventType.StartsWith("Monitoring")).Take(50))
            RecentMonitoringEvents.Add(e);
    }

    [RelayCommand]
    private async Task StartAsync()
    {
        if (string.IsNullOrWhiteSpace(TargetSubnet)) { StatusText = "Enter a target subnet first."; return; }
        var refusal = await _monitoringService.StartAsync(TargetSubnet, IntervalMinutes);
        if (refusal != null) StatusText = refusal;
    }

    [RelayCommand]
    private void Pause() => _monitoringService.Pause();

    [RelayCommand]
    private void Resume() => _monitoringService.Resume();

    [RelayCommand]
    private async Task StopAsync() => await _monitoringService.StopAsync();

    public void Dispose()
    {
        _monitoringService.StatusChanged -= OnStatusChanged;
    }
}
