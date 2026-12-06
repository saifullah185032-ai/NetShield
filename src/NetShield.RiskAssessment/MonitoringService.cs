using Microsoft.EntityFrameworkCore;
using NetShield.Application.DTOs;
using NetShield.Domain.Entities;
using NetShield.Infrastructure.Persistence;
using NetShield.ScanOrchestration;
using NetShield.Vulnerability;

namespace NetShield.RiskAssessment;

public record MonitoringStatus(
    bool IsRunning,
    bool IsPaused,
    string? TargetSubnet,
    int IntervalMinutes,
    DateTime? LastCheckUtc,
    DateTime? NextCheckUtc,
    int ChecksRun);

public record MonitoringDeviceSummary(string IpAddress, string? Hostname, string? MacAddress, int OpenPortCount);

public record DeviceDiff(List<string> NewIps, List<string> MissingIps);

/// <summary>
/// Owns the actual background monitoring loop as a singleton — unlike
/// every other screen's ViewModel (recreated fresh on each navigation),
/// this has to keep running whether or not the Device Monitoring screen
/// is currently visible. The ViewModel is just a thin, disposable
/// observer of this service's state via the StatusChanged event.
///
/// Each check: runs a discovery scan on the configured subnet, diffs the
/// device list against what was seen last check (new/missing devices),
/// and re-runs the heuristic vulnerability pass — logging anything
/// notable to SecurityEventService, the same as every other module.
/// Uses MonitoringConfigurationEntity, already part of the schema since
/// Phase 1, so no new table is needed here.
/// </summary>
public class MonitoringService : IDisposable
{
    private readonly IScanOrchestrationService _scanOrchestrator;
    private readonly IDbContextFactory<NetShieldDbContext> _dbFactory;
    private readonly SecurityEventService _securityEvents;
    private readonly AuditLogService _auditLog;
    private readonly ScopeGuard _scopeGuard;
    private readonly VulnerabilityAnalyzer _vulnerabilityAnalyzer = new();

    private Timer? _timer;
    private Guid _networkId;
    /// <summary>A device must miss this many consecutive checks before it is reported as gone.</summary>
    public const int MissesBeforeDeviceGone = 2;

    private DeviceTracker _tracker = new(MissesBeforeDeviceGone);
    private int _missesBeforeGone = MissesBeforeDeviceGone;
    private readonly NetShield.Application.IActivityTracker? _activityTracker;
    private readonly SettingsService _settingsService;
    private readonly Dictionary<string, string> _labels = new(StringComparer.Ordinal);

    /// <summary>The identity used to follow a device between checks: its MAC, or its IP when no MAC is known.</summary>
    public static string Identity(DeviceEntity d) =>
        string.IsNullOrWhiteSpace(d.MacAddress) ? "ip:" + d.IpAddress : "mac:" + d.MacAddress.Trim().ToUpperInvariant();

    private string Label(string identity) => _labels.GetValueOrDefault(identity) ?? identity;
    private List<MonitoringDeviceSummary> _lastDevices = new();
    private readonly object _lock = new();

    // System.Threading.Timer does NOT wait for a callback to finish before
    // scheduling the next tick — if a check (a real discovery scan + DB
    // writes) ever takes longer than the configured interval, the next
    // tick fires while the previous check is still running. Two Nmap
    // scans running concurrently against the same subnet contend with
    // each other and can both come back degraded/empty — confirmed by a
    // user's audit log showing exactly this: two successful checks, then
    // every subsequent check finding 0 devices indefinitely once overlap
    // began. 0 = not running, 1 = running; a tick that fires while this is
    // already 1 is skipped outright rather than queued, since queuing
    // would just delay the pile-up rather than prevent it.
    private int _checkInProgress;

    /// Pure, side-effect-free diff — extracted specifically so this logic
    /// is unit-testable independent of the timer/DB/orchestrator plumbing
    /// around it (see MonitoringServiceTests).
    public static DeviceDiff DiffDevices(HashSet<string> previousIps, HashSet<string> currentIps)
    {
        return new DeviceDiff(
            currentIps.Except(previousIps).ToList(),
            previousIps.Except(currentIps).ToList());
    }

    public List<MonitoringDeviceSummary> GetLastDevices()
    {
        lock (_lock) { return new List<MonitoringDeviceSummary>(_lastDevices); }
    }

    public event Action? StatusChanged;

    public MonitoringService(
        IScanOrchestrationService scanOrchestrator, IDbContextFactory<NetShieldDbContext> dbFactory,
        SecurityEventService securityEvents, AuditLogService auditLog, ScopeGuard scopeGuard, SettingsService settingsService,
        NetShield.Application.IActivityTracker? activityTracker = null)
    {
        _activityTracker = activityTracker;
        _scanOrchestrator = scanOrchestrator;
        _dbFactory = dbFactory;
        _securityEvents = securityEvents;
        _auditLog = auditLog;
        _scopeGuard = scopeGuard;
        _settingsService = settingsService;
    }

    public MonitoringStatus GetStatus()
    {
        lock (_lock)
        {
            DateTime? next = IsRunning && !IsPaused && LastCheckUtc.HasValue
                ? LastCheckUtc.Value.AddMinutes(IntervalMinutes) : null;
            return new MonitoringStatus(IsRunning, IsPaused, TargetSubnet, IntervalMinutes, LastCheckUtc, next, ChecksRun);
        }
    }

    public bool IsRunning { get; private set; }
    public bool IsPaused { get; private set; }
    public string? TargetSubnet { get; private set; }
    public int IntervalMinutes { get; private set; } = 15;
    public DateTime? LastCheckUtc { get; private set; }
    public int ChecksRun { get; private set; }

    /// <summary>Returns null on success, or the reason monitoring was refused
    /// (the target must pass the same ScopeGuard rules as every other scan).</summary>
    public async Task<string?> StartAsync(string targetSubnet, int intervalMinutes)
    {
        var scope = await _scopeGuard.CheckAsync(targetSubnet);
        if (!scope.Allowed)
        {
            await _auditLog.RecordAsync("MonitoringBlocked", $"{targetSubnet}: {scope.Reason}");
            return scope.Reason;
        }

        // The grace period (consecutive misses before "device gone") comes from Configuration.
        var configured = await _settingsService.LoadAsync();
        _missesBeforeGone = configured.MonitoringMissesBeforeGone;

        lock (_lock)
        {
            TargetSubnet = targetSubnet;
            IntervalMinutes = Math.Max(1, intervalMinutes);
            IsRunning = true;
            IsPaused = false;
            ChecksRun = 0;
            _tracker = new DeviceTracker(_missesBeforeGone);
            _labels.Clear();
        }

        await using (var db = await _dbFactory.CreateDbContextAsync())
        {
            _networkId = await EnsureNetworkAsync(db, targetSubnet);

            var config = await db.MonitoringConfigurations.FirstOrDefaultAsync(c => c.NetworkId == _networkId);
            if (config is null)
            {
                config = new MonitoringConfigurationEntity { NetworkId = _networkId };
                db.MonitoringConfigurations.Add(config);
            }
            config.IntervalMinutes = IntervalMinutes;
            config.IsActive = true;
            await db.SaveChangesAsync();
        }

        await _auditLog.RecordAsync("MonitoringStarted", $"Target {targetSubnet}, every {IntervalMinutes}m.");
        StatusChanged?.Invoke();

        _timer?.Dispose();
        _timer = new Timer(_ => _ = RunCheckAsync(), null, TimeSpan.Zero, TimeSpan.FromMinutes(IntervalMinutes));
        return null;
    }

    public void Pause()
    {
        lock (_lock) { if (!IsRunning) return; IsPaused = true; }
        _timer?.Change(Timeout.Infinite, Timeout.Infinite);
        StatusChanged?.Invoke();
    }

    public void Resume()
    {
        lock (_lock) { if (!IsRunning) return; IsPaused = false; }
        _timer?.Change(TimeSpan.Zero, TimeSpan.FromMinutes(IntervalMinutes));
        StatusChanged?.Invoke();
    }

    public async Task StopAsync()
    {
        _timer?.Dispose();
        _timer = null;
        lock (_lock) { IsRunning = false; IsPaused = false; }

        if (_networkId != Guid.Empty)
        {
            await using var db = await _dbFactory.CreateDbContextAsync();
            var config = await db.MonitoringConfigurations.FirstOrDefaultAsync(c => c.NetworkId == _networkId);
            if (config != null) { config.IsActive = false; await db.SaveChangesAsync(); }
        }

        await _auditLog.RecordAsync("MonitoringStopped", TargetSubnet ?? "");
        StatusChanged?.Invoke();
    }

    private async Task<Guid> EnsureNetworkAsync(NetShieldDbContext db, string subnet)
    {
        var existing = await db.Networks.FirstOrDefaultAsync(n => n.Subnet == subnet);
        if (existing != null) return existing.Id;
        var network = new NetworkEntity { Subnet = subnet };
        db.Networks.Add(network);
        await db.SaveChangesAsync();
        return network.Id;
    }

    private async Task RunCheckAsync()
    {
        if (IsPaused || !IsRunning || TargetSubnet is null) return;

        // Reentrancy guard: if the previous check is still running, skip
        // this tick entirely rather than let it start a second, concurrent
        // discovery scan. The next tick (one interval later) will try again.
        if (Interlocked.CompareExchange(ref _checkInProgress, 1, 0) != 0)
        {
            await _auditLog.RecordAsync("MonitoringCheckSkipped",
                "Previous check was still running when this tick fired — skipped to avoid an overlapping scan.");
            return;
        }

        try
        {
            // Re-checked on every tick: the authorized ranges can change while monitoring runs.
            var scope = await _scopeGuard.CheckAsync(TargetSubnet);
            if (!scope.Allowed)
            {
                await _auditLog.RecordAsync("MonitoringBlocked", $"{TargetSubnet}: {scope.Reason}");
                return;
            }

            using var activity = _activityTracker?.Begin("Monitoring check", TargetSubnet,
                "Scanning the network again to see which devices are present, new or gone.", $"monitor:{TargetSubnet}");
            var scanId = await _scanOrchestrator.RunDiscoveryScanAsync(_networkId, TargetSubnet, default);

            await using var db = await _dbFactory.CreateDbContextAsync();
            var scan = await db.Scans.FirstOrDefaultAsync(s => s.Id == scanId);
            if (scan?.Status != ScanStatus.Completed) return;

            var results = await db.ScanResults.Where(r => r.ScanId == scanId).ToListAsync();
            var deviceIds = results.Select(r => r.DeviceId).Distinct().ToList();
            var devices = await db.Devices.Where(d => deviceIds.Contains(d.Id)).ToListAsync();
            // Track devices by identity (MAC when known, else IP), so a device whose address changed is not
            // reported as "gone" plus "new". Messages still show the IP.
            var currentIps = devices.Select(Identity).ToHashSet();
            foreach (var d in devices) _labels[Identity(d)] = d.IpAddress;

            TrackerResult? diff = null;
            lock (_lock)
            {
                // The very first check only establishes the baseline — nothing to compare against yet.
                if (ChecksRun > 0) diff = _tracker.Update(currentIps);
                else _tracker.Seed(currentIps);
                _lastDevices = devices.Select(d => new MonitoringDeviceSummary(
                    d.IpAddress, d.Hostname, d.MacAddress,
                    results.Count(r => r.DeviceId == d.Id && r.Port.HasValue))).ToList();
            }

            if (diff != null)
            {
                foreach (var key in diff.NewIps)
                    await _securityEvents.RecordAsync("MonitoringNewDevice", Severity.Medium,
                        $"New device appeared on {TargetSubnet} since last check: {Label(key)}");

                foreach (var key in diff.MissingIps)
                    await _securityEvents.RecordAsync("MonitoringDeviceMissing", Severity.Low,
                        $"Previously-seen device has not responded for {_missesBeforeGone} consecutive checks on {TargetSubnet}: {Label(key)}");

                foreach (var key in diff.ReturnedIps)
                    await _securityEvents.RecordAsync("MonitoringDeviceReturned", Severity.Informational,
                        $"Device that had gone quiet is responding again on {TargetSubnet}: {Label(key)}");
            }

            var grouped = results.Where(r => deviceIds.Contains(r.DeviceId)).GroupBy(r => r.DeviceId).Select(g =>
            {
                var device = devices.First(d => d.Id == g.Key);
                var ports = g.Where(r => r.Port.HasValue).Select(r => r.Port!.Value).Distinct().ToList();
                var services = g.Where(r => r.Port.HasValue).ToDictionary(r => r.Port!.Value, r => r.Service ?? "");
                return new DiscoveredDeviceDto(device.IpAddress, device.MacAddress, device.Hostname,
                    device.Manufacturer, ports, services);
            }).ToList();

            var findings = _vulnerabilityAnalyzer.Analyze(grouped);
            foreach (var f in findings.Where(f => f.Severity is Severity.Critical or Severity.High))
            {
                await _securityEvents.RecordAsync("MonitoringVulnerabilityFound", f.Severity,
                    $"[{f.Severity}] {f.DeviceIp}" + (f.Port.HasValue ? $":{f.Port}" : "") + $" — {f.Description}");
            }

            var config = await db.MonitoringConfigurations.FirstOrDefaultAsync(c => c.NetworkId == _networkId);
            if (config != null) { config.LastRunUtc = DateTime.UtcNow; await db.SaveChangesAsync(); }

            lock (_lock) { LastCheckUtc = DateTime.UtcNow; ChecksRun++; }
            await _auditLog.RecordAsync("MonitoringCheckCompleted",
                $"{TargetSubnet}: {devices.Count} device(s), {findings.Count} heuristic finding(s).");
        }
        catch (Exception ex)
        {
            await _auditLog.RecordAsync("MonitoringCheckFailed", ex.Message);
        }
        finally
        {
            Interlocked.Exchange(ref _checkInProgress, 0);
            StatusChanged?.Invoke();
        }
    }

    public void Dispose() => _timer?.Dispose();
}
