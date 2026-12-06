using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;

namespace NetShield.Desktop.ViewModels;

public partial class MainViewModel : ObservableObject
{
    private readonly Func<DashboardViewModel> _dashboardFactory;
    private readonly Func<NetworkDiscoveryViewModel> _networkDiscoveryFactory;
    private readonly Func<WifiSecurityAuditViewModel> _wifiAuditFactory;
    private readonly Func<PasswordLabHubViewModel> _passwordLabFactory;
    private readonly Func<VulnerabilityScannerViewModel> _vulnerabilityScannerFactory;
    private readonly Func<SecurityEventsViewModel> _securityEventsFactory;
    private readonly Func<ReportsViewModel> _reportsFactory;
    private readonly Func<ConfigurationViewModel> _configurationFactory;
    private readonly Func<AuditLogsViewModel> _auditLogsFactory;
    private readonly Func<TrafficAnalysisViewModel> _trafficAnalysisFactory;
    private readonly Func<EthicalHackingLabViewModel> _ethicalHackingLabFactory;
    private readonly Func<DeviceMonitoringViewModel> _deviceMonitoringFactory;
    private readonly Func<PortServiceScannerViewModel> _portServiceScannerFactory;
    private readonly Func<CveIntelligenceViewModel> _cveIntelligenceFactory;
    private readonly Func<ScanComparisonViewModel> _scanComparisonFactory;
    private readonly Func<FindingsViewModel> _findingsFactory;
    private readonly Func<HostSecurityViewModel> _hostSecurityFactory;
    private readonly Func<SystemCheckViewModel> _systemCheckFactory;
    private readonly NetShield.ScanOrchestration.IPythonEngineService _engine;
    private readonly System.Windows.Threading.DispatcherTimer _statusTimer;
    private bool _checkingEngine;

    /// <summary>What is running right now (shown in the bar at the bottom of the window).</summary>
    public ActivityTracker Activity { get; }

    public MainViewModel(
        Func<DashboardViewModel> dashboardFactory,
        Func<NetworkDiscoveryViewModel> networkDiscoveryFactory,
        Func<WifiSecurityAuditViewModel> wifiAuditFactory,
        Func<PasswordLabHubViewModel> passwordLabFactory,
        Func<VulnerabilityScannerViewModel> vulnerabilityScannerFactory,
        Func<SecurityEventsViewModel> securityEventsFactory,
        Func<ReportsViewModel> reportsFactory,
        Func<ConfigurationViewModel> configurationFactory,
        Func<AuditLogsViewModel> auditLogsFactory,
        Func<TrafficAnalysisViewModel> trafficAnalysisFactory,
        Func<EthicalHackingLabViewModel> ethicalHackingLabFactory,
        Func<DeviceMonitoringViewModel> deviceMonitoringFactory,
        Func<PortServiceScannerViewModel> portServiceScannerFactory,
        Func<CveIntelligenceViewModel> cveIntelligenceFactory,
        Func<ScanComparisonViewModel> scanComparisonFactory,
        Func<FindingsViewModel> findingsFactory,
        Func<HostSecurityViewModel> hostSecurityFactory,
        Func<SystemCheckViewModel> systemCheckFactory,
        ActivityTracker activity,
        NetShield.ScanOrchestration.IPythonEngineService engine)
    {
        _engine = engine;
        _dashboardFactory = dashboardFactory;
        _networkDiscoveryFactory = networkDiscoveryFactory;
        _wifiAuditFactory = wifiAuditFactory;
        _passwordLabFactory = passwordLabFactory;
        _vulnerabilityScannerFactory = vulnerabilityScannerFactory;
        _securityEventsFactory = securityEventsFactory;
        _reportsFactory = reportsFactory;
        _configurationFactory = configurationFactory;
        _auditLogsFactory = auditLogsFactory;
        _trafficAnalysisFactory = trafficAnalysisFactory;
        _ethicalHackingLabFactory = ethicalHackingLabFactory;
        _deviceMonitoringFactory = deviceMonitoringFactory;
        _portServiceScannerFactory = portServiceScannerFactory;
        _cveIntelligenceFactory = cveIntelligenceFactory;
        _scanComparisonFactory = scanComparisonFactory;
        _findingsFactory = findingsFactory;
        _hostSecurityFactory = hostSecurityFactory;
        _systemCheckFactory = systemCheckFactory;
        Activity = activity;
        CurrentViewModel = _dashboardFactory();

        var version = typeof(MainViewModel).Assembly.GetName().Version;
        VersionText = version is null ? "NetShield" : $"NetShield v{version.Major}.{version.Minor}.{version.Build}";
        _statusTimer = new System.Windows.Threading.DispatcherTimer { Interval = TimeSpan.FromSeconds(5) };
        _statusTimer.Tick += async (_, _) => await RefreshStatusAsync();
        _statusTimer.Start();
        _ = RefreshStatusAsync();
    }

    /// <summary>The scan engine's real state (a health request every 5 seconds).</summary>
    private async Task RefreshStatusAsync()
    {
        if (_checkingEngine) return; // reentrancy guard: a slow check must not stack up
        _checkingEngine = true;
        try
        {
            var healthy = await _engine.IsHealthyAsync(default);
            EngineOnline = healthy;
            EngineText = healthy ? "ENGINE ONLINE" : "ENGINE OFFLINE";
        }
        finally
        {
            _checkingEngine = false;
        }
    }

    [ObservableProperty] private bool engineOnline;
    [ObservableProperty] private string engineText = "ENGINE CHECKING";
    [ObservableProperty] private string versionText = "NetShield";
    [ObservableProperty] private string pageTitle = "NETSHIELD";
    [ObservableProperty] private string? selectedNav = "Dashboard";

    /// <summary>Choosing an item in the navigation list opens that screen.</summary>
    partial void OnSelectedNavChanged(string? value)
    {
        if (!string.IsNullOrEmpty(value)) Navigate(value);
    }

    [ObservableProperty]
    private object currentViewModel;

    [ObservableProperty]
    private string statusMessage = "Select a module from the left.";

    public ObservableCollection<string> NavItems { get; } = new(new[]
    {
        "Dashboard",
        "Network Discovery",
        "This PC Security",
        "Wi-Fi Security Audit",
        "Password Security Lab",
        "Ethical Hacking Lab",
        "Vulnerability Scanner",
        "Findings",
        "Port and Service Scanner",
        "Traffic Analysis",
        "Device Security Monitoring",
        "Scan Comparison",
        "CVE Intelligence",
        "Security Events",
        "Reports",
        "System Check",
        "Configuration",
        "Audit Logs"
    });

    // Screens that keep running work or user input must survive navigation. The Password Lab is deliberately NOT here:
    // anything typed into it must not stay in memory after the person leaves the screen.
    private static readonly HashSet<string> KeepAlive = new()
    {
        "Network Discovery", "This PC Security", "Ethical Hacking Lab", "Vulnerability Scanner", "Port and Service Scanner",
        "Traffic Analysis", "CVE Intelligence", "Reports"
    };

    private readonly Dictionary<string, object> _cache = new();

    private object Create(string key) => key switch
    {
        "Dashboard" => _dashboardFactory(),
        "Network Discovery" => _networkDiscoveryFactory(),
        "This PC Security" => _hostSecurityFactory(),
        "Wi-Fi Security Audit" => _wifiAuditFactory(),
        "Password Security Lab" => _passwordLabFactory(),
        "Ethical Hacking Lab" => _ethicalHackingLabFactory(),
        "Vulnerability Scanner" => _vulnerabilityScannerFactory(),
        "Port and Service Scanner" => _portServiceScannerFactory(),
        "Traffic Analysis" => _trafficAnalysisFactory(),
        "Device Security Monitoring" => _deviceMonitoringFactory(),
        "Findings" => _findingsFactory(),
        "Scan Comparison" => _scanComparisonFactory(),
        "CVE Intelligence" => _cveIntelligenceFactory(),
        "Security Events" => _securityEventsFactory(),
        "Reports" => _reportsFactory(),
        "Configuration" => _configurationFactory(),
        "System Check" => _systemCheckFactory(),
        "Audit Logs" => _auditLogsFactory(),
        _ => new DashboardPlaceholderViewModel()
    };

    [RelayCommand]
    private void Navigate(string moduleName)
    {
        StatusMessage = moduleName switch
        {
            "Dashboard" => "Dashboard — summary of data already collected by the other modules.",
            "Network Discovery" => "Network Discovery — live adapter and Wi-Fi scan.",
            "System Check" => "System Check — Python, Nmap, TShark, Npcap, the scan engine and Administrator rights, with the fix for anything missing.",
            "This PC Security" => "This PC Security — this computer's own settings, software and open ports (the same engine as the NetShield Agent).",
            "Wi-Fi Security Audit" => "Wi-Fi Security Audit — encryption/weakness analysis of visible networks.",
            "Password Security Lab" => "Password Security Lab — strength analysis, offline hash audit, and Wi-Fi credential recovery. No plaintext password is ever saved, logged, or exported by any of the three.",
            "Ethical Hacking Lab" => "Ethical Hacking Lab — guided 9-step authorized assessment workflow.",
            "Vulnerability Scanner" => "Vulnerability Scanner — heuristic + NVD CVE checks against your latest Network Discovery scan.",
            "Port and Service Scanner" => "Port and Service Scanner — focused, deeper scan of one specific host, distinct from Network Discovery's whole-subnet sweep.",
            "Traffic Analysis" => "Traffic Analysis — protocol breakdown, DNS queries, and unencrypted-protocol detection via TShark (metadata only, never payload content).",
            "Device Security Monitoring" => "Device Security Monitoring — background scanning at an interval you choose; runs even when you're not on this screen.",
            "Findings" => "Findings — track each finding's status (open, acknowledged, accepted risk, fixed, false positive) with a written reason; only active findings count towards the score.",
            "Scan Comparison" => "Scan Comparison — compare two Network Discovery scans (new/closed ports, new/resolved findings, score before vs after) to verify a fix worked.",
            "CVE Intelligence" => "CVE Intelligence — search NVD directly by product/software name, independent of any scan.",
            "Security Events" => "Security Events — a log of notable events (new devices, findings, scans).",
            "Risk Assessment" => "Risk Assessment — the score and formula are shown on the Vulnerability Scanner screen, " +
                                  "right above its findings, since the score is calculated directly from those findings.",
            "Reports" => "Reports — generate an HTML report from your latest scan data.",
            "Configuration" => "Configuration — restrict Network Discovery to specific authorized IP ranges.",
            "Audit Logs" => "Audit Logs — a record of actions you've taken in the app (scans run, files exported, reports generated).",
            _ => $"{moduleName} — not yet implemented."
        };

        // The text is "Name — description": the name becomes the page title, the rest the description line.
        var split = StatusMessage.IndexOf(" — ", StringComparison.Ordinal);
        if (split > 0)
        {
            PageTitle = StatusMessage[..split].ToUpperInvariant();
            StatusMessage = StatusMessage[(split + 3)..];
        }

        // "Risk Assessment" is the same screen as the Vulnerability Scanner.
        var key = moduleName == "Risk Assessment" ? "Vulnerability Scanner" : moduleName;

        object next;
        if (KeepAlive.Contains(key))
        {
            // Screens that run long work are created once and kept: leaving the page must not cancel, hide or forget a running scan,
            // and its result must still be there on return. (Before, every visit built a new, empty screen.)
            if (_cache.TryGetValue(key, out var existing))
            {
                next = existing;
                (next as INavigationAware)?.OnNavigatedTo();
            }
            else
            {
                next = Create(key);
                _cache[key] = next;
            }
        }
        else
        {
            next = Create(key);
        }

        // Screens that are rebuilt on every visit may hold subscriptions to singleton services (DeviceMonitoringViewModel);
        // dispose them on the way out. Kept-alive screens are never disposed here.
        if (CurrentViewModel is IDisposable disposable && !ReferenceEquals(CurrentViewModel, next) && !_cache.ContainsValue(CurrentViewModel))
            disposable.Dispose();

        CurrentViewModel = next;
    }
}

/// Placeholder shown for modules not yet built.
public class DashboardPlaceholderViewModel { }
