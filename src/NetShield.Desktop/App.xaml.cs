using System.Windows;
using Microsoft.EntityFrameworkCore;
using Microsoft.Extensions.DependencyInjection;
using Microsoft.Extensions.Hosting;
using NetShield.Desktop.ViewModels;
using NetShield.Desktop.Views;
using NetShield.Infrastructure;
using NetShield.Infrastructure.Persistence;
using NetShield.Scanner.Services;
using NetShield.WifiAudit;
using NetShield.Vulnerability;
using NetShield.ScanOrchestration;
using NetShield.RiskAssessment;
using Serilog;

namespace NetShield.Desktop;

public partial class App : System.Windows.Application
{
    private IHost? _host;

    protected override void OnStartup(StartupEventArgs e)
    {
        base.OnStartup(e);

        Log.Logger = new LoggerConfiguration()
            .MinimumLevel.Information()
            .WriteTo.File(System.IO.Path.Combine(AppPaths.LogsDirectory, "netshield-.log"), rollingInterval: RollingInterval.Day)
            .CreateLogger();

        _host = Host.CreateDefaultBuilder()
            .UseSerilog()
            .ConfigureServices((context, services) =>
            {
                // AddDbContextFactory (not AddDbContext) — WPF/desktop apps have
                // no per-request scope to hang a Scoped DbContext off of, so each
                // ViewModel that needs the database creates its own short-lived
                // context via the factory instead of sharing one long-lived
                // instance. This is Microsoft's documented pattern for desktop/
                // Blazor apps; AddDbContext here was the bug.
                services.AddDbContextFactory<NetShieldDbContext>(options =>
                    options.UseSqlite(AppPaths.SqliteConnectionString));

                services.AddTransient<DashboardViewModel>();
                services.AddSingleton<Func<DashboardViewModel>>(sp =>
                    () => sp.GetRequiredService<DashboardViewModel>());

                // Talks to the Python security engine (python-engine/main.py).
                // That process must be started separately — see README — this
                // client just connects to it; it never starts/stops it itself.
                services.AddHttpClient<IPythonEngineService, PythonEngineService>(client =>
                {
                    client.BaseAddress = new Uri("http://127.0.0.1:8765");
                    // Random per-user secret shared with the engine through
                    // %LocalAppData%\NetShield\engine.token (created on first
                    // use by whichever side starts first). Nothing is hardcoded.
                    client.DefaultRequestHeaders.Add("X-NetShield-Token", EngineToken.GetOrCreate());
                    client.Timeout = TimeSpan.FromSeconds(30);
                });
                services.AddSingleton<IScanOrchestrationService, ScanOrchestrationService>();
                services.AddSingleton<EngineSupervisor>();

                services.AddSingleton<NetworkInfoService>();
                services.AddSingleton<WifiDetectionService>();
                services.AddTransient<NetworkDiscoveryViewModel>();
                services.AddSingleton<Func<NetworkDiscoveryViewModel>>(sp =>
                    () => sp.GetRequiredService<NetworkDiscoveryViewModel>());

                services.AddSingleton<WifiAuditAnalyzer>();
                services.AddTransient<WifiSecurityAuditViewModel>();
                services.AddSingleton<Func<WifiSecurityAuditViewModel>>(sp =>
                    () => sp.GetRequiredService<WifiSecurityAuditViewModel>());

                services.AddTransient<PasswordSecurityLabViewModel>();
                services.AddTransient<HashAuditViewModel>();
                services.AddTransient<WifiCredentialRecoveryViewModel>();
                services.AddTransient<PasswordLabHubViewModel>();
                services.AddSingleton<Func<PasswordLabHubViewModel>>(sp =>
                    () => sp.GetRequiredService<PasswordLabHubViewModel>());

                services.AddSingleton<VulnerabilityAnalyzer>();

                // NVD's public CVE database — no API key needed, but rate
                // limited, hence the long client timeout (lookups are
                // throttled server-side inside CveLookupService itself).
                services.AddHttpClient<CveLookupService>(client =>
                {
                    client.Timeout = TimeSpan.FromSeconds(60);
                });

                services.AddSingleton<SecurityEventService>();
                services.AddSingleton<AuditLogService>();
                services.AddSingleton<SettingsService>();
                services.AddSingleton<ScopeGuard>();
                services.AddSingleton<ActivityTracker>();
                services.AddSingleton<NetShield.Application.IActivityTracker>(sp => sp.GetRequiredService<ActivityTracker>());
                services.AddSingleton<NetShield.ScanOrchestration.IScanOptionsProvider, SettingsScanOptionsProvider>();
                services.AddSingleton<NvdCache>(_ => NvdCache.CreateDefault());

                services.AddTransient<VulnerabilityScannerViewModel>();
                services.AddSingleton<Func<VulnerabilityScannerViewModel>>(sp =>
                    () => sp.GetRequiredService<VulnerabilityScannerViewModel>());

                services.AddTransient<SecurityEventsViewModel>();
                services.AddSingleton<Func<SecurityEventsViewModel>>(sp =>
                    () => sp.GetRequiredService<SecurityEventsViewModel>());

                services.AddTransient<ReportsViewModel>();
                services.AddSingleton<Func<ReportsViewModel>>(sp =>
                    () => sp.GetRequiredService<ReportsViewModel>());

                services.AddTransient<ConfigurationViewModel>();
                services.AddSingleton<Func<ConfigurationViewModel>>(sp =>
                    () => sp.GetRequiredService<ConfigurationViewModel>());

                services.AddTransient<AuditLogsViewModel>();
                services.AddSingleton<Func<AuditLogsViewModel>>(sp =>
                    () => sp.GetRequiredService<AuditLogsViewModel>());

                services.AddTransient<PortServiceScannerViewModel>();
                services.AddSingleton<Func<PortServiceScannerViewModel>>(sp =>
                    () => sp.GetRequiredService<PortServiceScannerViewModel>());

                services.AddTransient<CveIntelligenceViewModel>();
                services.AddSingleton<Func<CveIntelligenceViewModel>>(sp =>
                    () => sp.GetRequiredService<CveIntelligenceViewModel>());

                services.AddTransient<TrafficAnalysisViewModel>();
                services.AddSingleton<Func<TrafficAnalysisViewModel>>(sp =>
                    () => sp.GetRequiredService<TrafficAnalysisViewModel>());

                services.AddSingleton<ScanComparisonService>();
                services.AddTransient<SystemCheckViewModel>();
                services.AddSingleton<Func<SystemCheckViewModel>>(sp => () => sp.GetRequiredService<SystemCheckViewModel>());
                services.AddTransient<HostSecurityViewModel>();
                services.AddSingleton<Func<HostSecurityViewModel>>(sp => () => sp.GetRequiredService<HostSecurityViewModel>());
                services.AddTransient<FindingsViewModel>();
                services.AddSingleton<Func<FindingsViewModel>>(sp => () => sp.GetRequiredService<FindingsViewModel>());
                services.AddTransient<ScanComparisonViewModel>();
                services.AddSingleton<Func<ScanComparisonViewModel>>(sp =>
                    () => sp.GetRequiredService<ScanComparisonViewModel>());

                services.AddTransient<EthicalHackingLabViewModel>();
                services.AddSingleton<Func<EthicalHackingLabViewModel>>(sp =>
                    () => sp.GetRequiredService<EthicalHackingLabViewModel>());

                // Singleton — this one's timer loop must survive navigation
                // away from the Device Monitoring screen; see MonitoringService's
                // own remarks for why.
                services.AddSingleton<MonitoringService>();
                services.AddTransient<DeviceMonitoringViewModel>();
                services.AddSingleton<Func<DeviceMonitoringViewModel>>(sp =>
                    () => sp.GetRequiredService<DeviceMonitoringViewModel>());

                services.AddSingleton<MainViewModel>();
                services.AddSingleton<MainWindow>();
            })
            .Build();

        // Carry an older build's database over to the new per-user location
        // (copy only — the original is left untouched).
        var legacyMessage = AppPaths.CopyLegacyDatabaseIfNeeded();
        if (legacyMessage != null) Log.Information(legacyMessage);

        // Phase 1: ensure the local SQLite database exists so the shell can run
        // before real migrations are authored.
        var dbFactory = _host.Services.GetRequiredService<IDbContextFactory<NetShieldDbContext>>();
        var settingsService = _host.Services.GetRequiredService<SettingsService>();
        try
        {
            // Off the UI thread: blocking a WPF thread on async database work can deadlock.
            Task.Run(async () =>
            {
                await using var db = await dbFactory.CreateDbContextAsync();
                // Creates or upgrades the database (EnsureCreated + SchemaUpgrader today; real EF Migrations as soon as
                // one exists: see DatabaseBootstrapper).
                await DatabaseBootstrapper.ApplyAsync(db);

                var duplicates = await FindingStore.PurgeDuplicatesAsync(db);
                if (duplicates > 0) Log.Information("Removed {Count} duplicate finding row(s) left by older versions.", duplicates);

                var retiredKeyword = await FindingStore.RetireObsoleteKeywordFindingsAsync(db);
                if (retiredKeyword > 0) Log.Information("Retired {Count} obsolete keyword-only CVE finding(s).", retiredKeyword);

                var settings = await settingsService.LoadAsync();
                NvdApiKey.ApplyToProcess(settings); // hands the saved (encrypted) NVD key to the CVE lookup
                var purged = await RetentionService.PurgeOldScansAsync(db, settings.ScanRetentionDays);
                if (purged > 0) Log.Information("Retention: removed {Count} scan(s) older than {Days} days.", purged, settings.ScanRetentionDays);
            }).GetAwaiter().GetResult();
        }
        catch (Exception ex)
        {
            Log.Error(ex, "Database preparation failed.");
            System.Windows.MessageBox.Show(
                "NetShield could not prepare its database:\n\n" + ex.Message +
                "\n\nThe application will continue, but some screens may not work. Details are in the log at " + AppPaths.LogsDirectory,
                "NetShield", System.Windows.MessageBoxButton.OK, System.Windows.MessageBoxImage.Warning);
        }

        var mainWindow = _host.Services.GetRequiredService<MainWindow>();
        mainWindow.Show();

        // Start the local scan engine in the background if it is not already running (the window does not wait for it).
        var supervisor = _host.Services.GetRequiredService<EngineSupervisor>();
        _ = Task.Run(supervisor.EnsureRunningAsync);
    }

    protected override void OnExit(ExitEventArgs e)
    {
        _host?.Services.GetService<EngineSupervisor>()?.Stop();
        Log.CloseAndFlush();
        _host?.Dispose();
        base.OnExit(e);
    }
}
