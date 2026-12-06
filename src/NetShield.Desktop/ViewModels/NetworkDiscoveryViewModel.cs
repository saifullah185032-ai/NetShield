using System.Collections.ObjectModel;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.EntityFrameworkCore;
using NetShield.Desktop.Converters;
using NetShield.Domain.Entities;
using NetShield.Infrastructure.Persistence;
using NetShield.RiskAssessment;
using NetShield.ScanOrchestration;
using NetShield.Scanner.Services;

namespace NetShield.Desktop.ViewModels;

public partial class NetworkDiscoveryViewModel : ObservableObject, INavigationAware
{
    private readonly NetShield.Application.IActivityTracker _activity;
    private readonly NetworkInfoService _networkInfoService;
    private readonly WifiDetectionService _wifiDetectionService;
    private readonly IScanOrchestrationService _scanOrchestrator;
    private readonly IDbContextFactory<NetShieldDbContext> _dbFactory;
    private readonly SecurityEventService _securityEvents;
    private readonly AuditLogService _auditLog;
    private readonly ScopeGuard _scopeGuard;

    public NetworkDiscoveryViewModel(
        NetworkInfoService networkInfoService,
        WifiDetectionService wifiDetectionService,
        IScanOrchestrationService scanOrchestrator,
        IDbContextFactory<NetShieldDbContext> dbFactory,
        SecurityEventService securityEvents,
        AuditLogService auditLog,
        ScopeGuard scopeGuard,
        NetShield.Application.IActivityTracker activity)
    {
        _activity = activity;
        _networkInfoService = networkInfoService;
        _wifiDetectionService = wifiDetectionService;
        _scanOrchestrator = scanOrchestrator;
        _dbFactory = dbFactory;
        _securityEvents = securityEvents;
        _auditLog = auditLog;
        _scopeGuard = scopeGuard;
        RefreshCommand.Execute(null);
        _ = LoadLastScanResultsAsync();
    }

    /// <summary>
    /// Populates DiscoveredDevices from the most recent completed scan in
    /// the database. Without this, every fresh instance of this ViewModel
    /// (a new one is created on every navigation to this screen, same as
    /// every other screen in the app) started with an empty list — a
    /// scan's results only ever appeared immediately after running it,
    /// then vanished the moment you navigated away and back, even though
    /// the data was still sitting in the database the whole time.
    /// </summary>
    private async Task LoadLastScanResultsAsync()
    {
        await using var db = await _dbFactory.CreateDbContextAsync();
        var latestScan = await db.Scans
            .Where(s => s.Type == ScanType.Discovery && s.Status == NetShield.Domain.Entities.ScanStatus.Completed)
            .OrderByDescending(s => s.CompletedUtc)
            .FirstOrDefaultAsync();
        if (latestScan is null) return;

        var results = await db.ScanResults.Where(r => r.ScanId == latestScan.Id).ToListAsync();
        var deviceIds = results.Select(r => r.DeviceId).Distinct().ToList();
        var devices = await db.Devices.Where(d => deviceIds.Contains(d.Id)).ToListAsync();

        DiscoveredDevices.Clear();
        foreach (var d in devices)
        {
            var portCount = results.Count(r => r.DeviceId == d.Id && r.Port.HasValue);
            DiscoveredDevices.Add(new DiscoveredDeviceRow(d.IpAddress, d.Hostname, d.MacAddress, portCount));
        }

        if (devices.Count > 0 && string.IsNullOrEmpty(ScanStatusText))
            ScanStatusText = $"Showing results from the last scan ({latestScan.CompletedUtc.ToLocal():g}) — " +
                              $"{devices.Count} device(s) found.";
    }

    /// <summary>Coming back to this screen: show the newest stored results, unless a scan is running (then leave it all exactly as it is).</summary>
    public void OnNavigatedTo()
    {
        if (IsScanning) return;
        _ = LoadLastScanResultsAsync();
    }

    [ObservableProperty] private string? primaryAdapterName;
    [ObservableProperty] private string? localIpAddress;
    [ObservableProperty] private string? subnet;
    [ObservableProperty] private string? defaultGateway;
    [ObservableProperty] private string? connectedSsid;
    [ObservableProperty] private string? connectedEncryption;
    [ObservableProperty] private bool isRefreshing;
    [ObservableProperty] private string? errorMessage;

    [ObservableProperty] private bool isScanning;
    [ObservableProperty] private string scanStatusText = string.Empty;

    public ObservableCollection<AdapterInfo> Adapters { get; } = new();
    public ObservableCollection<string> DnsServers { get; } = new();
    public ObservableCollection<WifiNetworkInfo> VisibleWifiNetworks { get; } = new();
    public ObservableCollection<DiscoveredDeviceRow> DiscoveredDevices { get; } = new();

    public record DiscoveredDeviceRow(string IpAddress, string? Hostname, string? MacAddress, int OpenPortCount);

    [RelayCommand]
    private async Task RefreshAsync()
    {
        IsRefreshing = true;
        ErrorMessage = null;
        try
        {
            await Task.Run(() =>
            {
                var connInfo = _networkInfoService.GetCurrentConnectionInfo();
                var wifiNetworks = _wifiDetectionService.GetVisibleNetworks();

                App.Current.Dispatcher.Invoke(() =>
                {
                    Adapters.Clear();
                    foreach (var a in NetShield.Scanner.Services.AdapterFilter.Meaningful(connInfo.Adapters)) Adapters.Add(a);

                    DnsServers.Clear();
                    foreach (var d in connInfo.DnsServers) DnsServers.Add(d);

                    PrimaryAdapterName = connInfo.PrimaryAdapter?.Name;
                    LocalIpAddress = connInfo.PrimaryAdapter?.IpAddress;
                    Subnet = connInfo.Subnet;
                    DefaultGateway = connInfo.DefaultGateway;

                    VisibleWifiNetworks.Clear();
                    foreach (var w in wifiNetworks) VisibleWifiNetworks.Add(w);

                    var connected = wifiNetworks.FirstOrDefault(w => w.IsConnected);
                    ConnectedSsid = connected?.Ssid;
                    ConnectedEncryption = connected is null
                        ? null
                        : WifiDetectionService.DescribeEncryption(connected.AuthAlgorithm, connected.CipherAlgorithm);
                });
            });
        }
        catch (Exception ex)
        {
            ErrorMessage = $"Could not refresh network info: {ex.Message}";
        }
        finally
        {
            IsRefreshing = false;
        }
    }

    private readonly RunCancellation _cancel = new();

    /// <summary>Stops the running scan: the engine is told to stop Nmap and the scan is recorded as cancelled.</summary>
    [RelayCommand]
    private void CancelScan() => _cancel.Cancel();

    [RelayCommand]
    private async Task RunDiscoveryScanAsync()
    {
        if (string.IsNullOrEmpty(Subnet))
        {
            ScanStatusText = "No active network detected yet — click Refresh first.";
            return;
        }

        // Configuration screen's authorized-ranges list is a real, enforced
        // gate here, not a cosmetic setting — if the user has restricted
        // scanning to specific ranges, anything outside them is refused.
        var scope = await _scopeGuard.CheckAsync(Subnet);
        if (!scope.Allowed)
        {
            ScanStatusText = scope.Reason ?? "This target is not allowed to be scanned.";
            await _auditLog.RecordAsync("ScanBlocked", $"Subnet {Subnet}: {scope.Reason}");
            return;
        }

        IsScanning = true;
        using var activity = _activity.Begin("Network Discovery", Subnet,
            "Nmap is probing every address in the range and identifying the services that answer.", $"discovery:{Subnet}");
        var ct = _cancel.Begin();
        ScanStatusText = "Starting scan... (NetShield's scan engine on 127.0.0.1:8765 does the work; it starts with the app.)";
        try
        {
            var networkId = await _scanOrchestrator.GetOrCreateNetworkAsync(Subnet!, ConnectedSsid, default);

            // Capture who we already knew about, before the scan, so we can
            // tell which devices found this time are genuinely new — rather
            // than guessing from timestamps after the fact.
            HashSet<string> previouslyKnownIps;
            HashSet<string> previouslyKnownMacs;
            await using (var preDb = await _dbFactory.CreateDbContextAsync())
            {
                var known = await preDb.Devices.Where(d => d.NetworkId == networkId)
                    .Select(d => new { d.IpAddress, d.MacAddress }).ToListAsync();
                previouslyKnownIps = known.Select(d => d.IpAddress).ToHashSet();
                previouslyKnownMacs = known.Where(d => !string.IsNullOrWhiteSpace(d.MacAddress))
                    .Select(d => d.MacAddress!.ToUpperInvariant()).ToHashSet();
            }

            var scanId = await _scanOrchestrator.RunDiscoveryScanAsync(networkId, Subnet!, ct,
                // Nmap's own progress (percent and its latest event) goes to the console: the bar is real, not a guess.
                status => activity.Report(status.Detail ?? string.Empty,
                    status.ProgressPercent is > 5 and < 100 ? status.ProgressPercent / 100.0 : null));

            await using var db = await _dbFactory.CreateDbContextAsync();
            var scan = await db.Scans.FirstAsync(s => s.Id == scanId);

            if (scan.Status == NetShield.Domain.Entities.ScanStatus.Cancelled)
            {
                ScanStatusText = "Scan cancelled. Nmap was stopped; the devices shown below are from the last completed scan.";
                await _auditLog.RecordAsync("DiscoveryScanCancelled", $"Subnet {Subnet}");
                activity.Cancelled("cancelled by you");
                return;
            }

            if (scan.Status != NetShield.Domain.Entities.ScanStatus.Completed)
            {
                ScanStatusText = $"Scan did not complete: {scan.ErrorMessage}";
                await _securityEvents.RecordAsync("ScanFailed", Severity.Medium,
                    $"Discovery scan on {Subnet} did not complete: {scan.ErrorMessage}");
                activity.Complete($"scan did not complete ({scan.ErrorMessage})", false);
                return;
            }

            var results = await db.ScanResults.Where(r => r.ScanId == scanId).ToListAsync();
            var deviceIds = results.Select(r => r.DeviceId).Distinct().ToList();
            var devices = await db.Devices.Where(d => deviceIds.Contains(d.Id)).ToListAsync();

            DiscoveredDevices.Clear();
            foreach (var d in devices)
            {
                var portCount = results.Count(r => r.DeviceId == d.Id && r.Port.HasValue);
                DiscoveredDevices.Add(new DiscoveredDeviceRow(d.IpAddress, d.Hostname, d.MacAddress, portCount));
            }

            // New = unknown by MAC (when it has one) AND by IP: a known device that merely got a new address is not new.
            var newDevices = devices.Where(d =>
                !previouslyKnownIps.Contains(d.IpAddress) &&
                (string.IsNullOrWhiteSpace(d.MacAddress) || !previouslyKnownMacs.Contains(d.MacAddress.ToUpperInvariant()))).ToList();
            foreach (var nd in newDevices)
            {
                await _securityEvents.RecordAsync("NewDeviceDiscovered", Severity.Informational,
                    $"New device found on {Subnet}: {nd.IpAddress}" +
                    (nd.Hostname != null ? $" ({nd.Hostname})" : "") +
                    (nd.MacAddress != null ? $", MAC {nd.MacAddress}" : ""),
                    nd.Id);
            }

            await _securityEvents.RecordAsync("ScanCompleted", Severity.Informational,
                $"Discovery scan on {Subnet} completed — {devices.Count} device(s) found" +
                (newDevices.Count > 0 ? $" ({newDevices.Count} new)" : "") + ".");

            ScanStatusText = devices.Count == 0
                ? "Scan completed — no devices found."
                : $"Scan completed — {devices.Count} device(s) found" +
                  (newDevices.Count > 0 ? $" ({newDevices.Count} new)" : "") +
                  ". See them below, or check the Dashboard for a full summary.";

            await _auditLog.RecordAsync("DiscoveryScanRun",
                $"Subnet {Subnet} — {devices.Count} device(s) found ({newDevices.Count} new).");
            activity.Complete($"{devices.Count} device(s) found" + (newDevices.Count > 0 ? $", {newDevices.Count} new" : string.Empty) +
                              $", {results.Count(r => r.Port.HasValue)} open port(s)");
        }
        catch (Exception ex)
        {
            ScanStatusText = $"Scan failed: {ex.Message}";
            activity.Complete(ex.Message, false);
            await _auditLog.RecordAsync("DiscoveryScanFailed", $"Subnet {Subnet}: {ex.Message}");
        }
        finally
        {
            IsScanning = false;
        }
    }
}
