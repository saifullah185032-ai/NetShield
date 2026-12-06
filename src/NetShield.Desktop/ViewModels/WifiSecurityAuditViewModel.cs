using System.Collections.ObjectModel;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetShield.Scanner.Services;
using NetShield.WifiAudit;

namespace NetShield.Desktop.ViewModels;

public partial class WifiSecurityAuditViewModel : ObservableObject
{
    private readonly WifiDetectionService _wifiDetectionService;
    private readonly WifiAuditAnalyzer _analyzer = new();

    public WifiSecurityAuditViewModel(WifiDetectionService wifiDetectionService)
    {
        _wifiDetectionService = wifiDetectionService;
        RunAuditCommand.Execute(null);
    }

    [ObservableProperty] private bool isAuditing;
    [ObservableProperty] private string statusText = "Not yet run.";

    public ObservableCollection<WifiAuditFinding> Findings { get; } = new();

    [RelayCommand]
    private async Task RunAuditAsync()
    {
        IsAuditing = true;
        StatusText = "Scanning visible networks...";
        try
        {
            await Task.Run(() =>
            {
                var networks = _wifiDetectionService.GetVisibleNetworks();
                // Using Guid.Empty as a placeholder network id — Phase 2's
                // NetworkEntity persistence will supply the real id once
                // discovery results are saved to the database.
                var summary = _analyzer.Analyze(networks, Guid.Empty);

                System.Windows.Application.Current.Dispatcher.Invoke(() =>
                {
                    Findings.Clear();
                    foreach (var f in summary.Findings.OrderByDescending(f => f.Severity))
                        Findings.Add(f);

                    StatusText = Findings.Count == 0
                        ? "No visible Wi-Fi networks found (WLAN adapter may be off or no networks in range)."
                        : $"{Findings.Count} finding(s) across {networks.Count} visible network(s).";
                });
            });
        }
        finally
        {
            IsAuditing = false;
        }
    }
}
