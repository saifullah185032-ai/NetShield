using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.EntityFrameworkCore;
using NetShield.Application.DTOs;
using NetShield.Domain.Entities;
using NetShield.Infrastructure.Persistence;
using NetShield.RiskAssessment;
using NetShield.ScanOrchestration;
using NetShield.Scanner.Services;
using NetShield.Vulnerability;

namespace NetShield.Desktop.ViewModels;

/// <summary>
/// Guided assessment workflow matching the spec's 9-step process:
///   1. Define authorized target
///   2. Confirm assessment scope
///   3. Perform reconnaissance
///   4. Discover exposed services
///   5. Assess identified weaknesses
///   6. Validate findings safely
///   7. Generate risk assessment
///   8. Recommend remediation
///   9. Perform a follow-up assessment
///
/// This orchestrates NetShield's existing, already-reviewed capabilities
/// (the same discovery scan, vulnerability heuristics, CVE lookup, and
/// risk scoring used elsewhere) rather than adding new scanning or
/// exploitation tooling. Steps 3–4 and 5–6 are combined in the UI below
/// (recon+service discovery is one scan; heuristic assessment and CVE
/// validation are two buttons within one section) since that's how the
/// underlying capabilities are actually shaped — the step numbering in
/// comments reflects the spec's own structure for traceability.
///
/// Deliberately NOT included here: web application security testing
/// against local practice targets, and active exploit validation. Both
/// are materially different, larger pieces of work with their own safety
/// considerations and are not implemented — see ROADMAP.md.
/// </summary>
public partial class EthicalHackingLabViewModel : ObservableObject
{
    private readonly NetShield.Application.IActivityTracker _activity;
    private readonly NetworkInfoService _networkInfoService;
    private readonly IScanOrchestrationService _scanOrchestrator;
    private readonly ScopeGuard _scopeGuard;
    private readonly IDbContextFactory<NetShieldDbContext> _dbFactory;
    private readonly VulnerabilityAnalyzer _vulnerabilityAnalyzer = new();
    private readonly CveLookupService _cveLookup;
    private readonly SecurityEventService _securityEvents;
    private readonly AuditLogService _auditLog;

    private Guid _networkId;
    private List<DiscoveredDeviceDto> _lastDiscoveredDevices = new();

    public EthicalHackingLabViewModel(
        NetworkInfoService networkInfoService,
        IScanOrchestrationService scanOrchestrator,
        ScopeGuard scopeGuard,
        IDbContextFactory<NetShieldDbContext> dbFactory,
        CveLookupService cveLookup,
        SecurityEventService securityEvents,
        AuditLogService auditLog,
        NetShield.Application.IActivityTracker activity)
    {
        _activity = activity;
        _networkInfoService = networkInfoService;
        _scanOrchestrator = scanOrchestrator;
        _scopeGuard = scopeGuard;
        _dbFactory = dbFactory;
        _cveLookup = cveLookup;
        _securityEvents = securityEvents;
        _auditLog = auditLog;

        TargetSubnet = _networkInfoService.GetCurrentConnectionInfo().Subnet ?? string.Empty;
    }

    // --- Step 1: Define authorized target ---
    [ObservableProperty] private string targetSubnet;
    [ObservableProperty] private bool targetConfirmed;
    [ObservableProperty] private string step1StatusText = string.Empty;

    [RelayCommand]
    private void ConfirmTarget()
    {
        if (string.IsNullOrWhiteSpace(TargetSubnet))
        {
            Step1StatusText = "Enter a target subnet (e.g. 192.168.1.0/24) first.";
            return;
        }
        TargetConfirmed = true;
        Step1StatusText = $"Target set: {TargetSubnet}. Proceed to confirm scope below.";
    }

    // --- Step 2: Confirm assessment scope ---
    [ObservableProperty] private bool authorizationAcknowledged;
    [ObservableProperty] private bool scopeConfirmed;
    [ObservableProperty] private string step2StatusText = string.Empty;

    [RelayCommand]
    private async Task ConfirmScopeAsync()
    {
        if (!TargetConfirmed)
        {
            Step2StatusText = "Complete step 1 first.";
            return;
        }
        if (!AuthorizationAcknowledged)
        {
            Step2StatusText = "You must acknowledge you are authorized to assess this target before continuing.";
            return;
        }

        var scope = await _scopeGuard.CheckAsync(TargetSubnet);
        if (!scope.Allowed)
        {
            Step2StatusText = (scope.Reason ?? "This target is not allowed to be assessed.") +
                              " This is the same shared scope check every NetShield scan uses.";
            await _auditLog.RecordAsync("EthicalHackingLabScopeBlocked", $"Target {TargetSubnet}: {scope.Reason}");
            return;
        }

        ScopeConfirmed = true;
        Step2StatusText = "Scope confirmed. Proceed to reconnaissance below.";
        await _auditLog.RecordAsync("EthicalHackingLabScopeConfirmed", $"Target {TargetSubnet}");
    }

    // --- Steps 3-4: Reconnaissance + service discovery (one scan) ---
    [ObservableProperty] private bool isRunningRecon;
    [ObservableProperty] private bool reconComplete;
    [ObservableProperty] private string step3StatusText = string.Empty;
    public ObservableCollection<string> DiscoveredDeviceSummaries { get; } = new();

    [RelayCommand]
    private async Task RunReconnaissanceAsync()
    {
        if (!ScopeConfirmed)
        {
            Step3StatusText = "Complete step 2 first.";
            return;
        }

        IsRunningRecon = true;
        using var activity = _activity.Begin("Reconnaissance", TargetSubnet,
            "Nmap is finding the devices on the target network and the services each one exposes.", $"recon:{TargetSubnet}");
        DiscoveredDeviceSummaries.Clear();
        Step3StatusText = "Running reconnaissance scan (Nmap via the Python engine)...";
        try
        {
            _networkId = await _scanOrchestrator.GetOrCreateNetworkAsync(TargetSubnet, null, default);
            var scanId = await _scanOrchestrator.RunDiscoveryScanAsync(_networkId, TargetSubnet, default);

            await using var db = await _dbFactory.CreateDbContextAsync();
            var scan = await db.Scans.FirstAsync(s => s.Id == scanId);
            if (scan.Status != ScanStatus.Completed)
            {
                Step3StatusText = $"Reconnaissance did not complete: {scan.ErrorMessage}";
                activity.Complete($"reconnaissance did not complete ({scan.ErrorMessage})", false);
                return;
            }

            var results = await db.ScanResults.Where(r => r.ScanId == scanId).ToListAsync();
            var deviceIds = results.Select(r => r.DeviceId).Distinct().ToList();
            var devices = await db.Devices.Where(d => deviceIds.Contains(d.Id)).ToListAsync();

            _lastDiscoveredDevices = results
                .Where(r => deviceIds.Contains(r.DeviceId))
                .GroupBy(r => r.DeviceId)
                .Select(g =>
                {
                    var device = devices.First(d => d.Id == g.Key);
                    var ports = g.Where(r => r.Port.HasValue).Select(r => r.Port!.Value).Distinct().ToList();
                    var services = g.Where(r => r.Port.HasValue).ToDictionary(r => r.Port!.Value, r => r.Service ?? "");
                    var raw = g.Select(r => DeviceRawJson.Read(r.RawJson)).FirstOrDefault(x => x != null);
                    var cpes = raw?.Cpes;
                    var confirmed = raw?.ServiceConfirmed;
                    return new DiscoveredDeviceDto(device.IpAddress, device.MacAddress, device.Hostname,
                        device.Manufacturer, ports, services, cpes, confirmed);
                }).ToList();

            foreach (var d in _lastDiscoveredDevices)
                DiscoveredDeviceSummaries.Add($"{d.IpAddress} — {d.OpenPorts.Count} open port(s)" +
                    (d.Hostname != null ? $" ({d.Hostname})" : ""));

            ReconComplete = devices.Count > 0;
            Step3StatusText = devices.Count == 0
                ? "Reconnaissance completed — no devices found in this range."
                : $"Reconnaissance complete — {devices.Count} device(s), {results.Count(r => r.Port.HasValue)} open port(s) total found.";

            await _auditLog.RecordAsync("EthicalHackingLabReconComplete",
                $"Target {TargetSubnet} — {devices.Count} device(s) found.");
            activity.Complete($"{devices.Count} device(s) found");
        }
        catch (Exception ex)
        {
            Step3StatusText = $"Reconnaissance failed: {ex.Message}";
            activity.Complete(ex.Message, false);
        }
        finally
        {
            IsRunningRecon = false;
        }
    }

    // --- Steps 5-6: Assess weaknesses + validate via CVE ---
    [ObservableProperty] private bool isAssessing;
    [ObservableProperty] private bool isValidating;
    [ObservableProperty] private bool assessmentComplete;
    [ObservableProperty] private string step5StatusText = string.Empty;
    public ObservableCollection<VulnerabilityFinding> HeuristicFindings { get; } = new();
    public ObservableCollection<CveMatch> ValidatedCveMatches { get; } = new();

    [RelayCommand]
    private async Task AssessWeaknessesAsync()
    {
        if (!ReconComplete)
        {
            Step5StatusText = "Complete reconnaissance first.";
            return;
        }

        IsAssessing = true;
        HeuristicFindings.Clear();
        try
        {
            var findings = _vulnerabilityAnalyzer.Analyze(_lastDiscoveredDevices);
            foreach (var f in findings.OrderByDescending(f => f.Severity)) HeuristicFindings.Add(f);

            await using var db = await _dbFactory.CreateDbContextAsync();
            var devices = await db.Devices.Where(d => d.NetworkId == _networkId).ToListAsync();
            var deviceIdByIp = devices.ToDictionary(d => d.IpAddress, d => d.Id);
            var entities = _vulnerabilityAnalyzer.ToEntities(findings, deviceIdByIp);
            // Replace this pass's previous rows instead of appending: appending double-counted every
            // finding the Vulnerability Scanner (or an earlier Lab run) had already stored.
            // Only devices that were actually analysed: a device that was offline for this scan has no findings
            // to compare against, so its stored findings must not be marked fixed.
            var analysedIds = _lastDiscoveredDevices.Where(d => deviceIdByIp.ContainsKey(d.IpAddress))
                .Select(d => deviceIdByIp[d.IpAddress]).ToList();
            await FindingStore.UpsertAsync(db, analysedIds, FindingStore.HeuristicPrefix, entities, autoResolveMissing: true);

            AssessmentComplete = true;
            RefreshRemediation();
            await CalculateRiskAsync();
            Step5StatusText = $"{findings.Count} heuristic finding(s). Optionally validate against real CVE " +
                               "records below (step 6) — this updates the risk score and remediation list too.";
            await _auditLog.RecordAsync("EthicalHackingLabAssessmentComplete",
                $"{findings.Count} heuristic finding(s) for target {TargetSubnet}.");
        }
        finally
        {
            IsAssessing = false;
        }
    }

    [RelayCommand]
    private async Task ValidateFindingsAsync()
    {
        if (!AssessmentComplete)
        {
            Step5StatusText = "Run the weakness assessment first.";
            return;
        }

        IsValidating = true;
        ValidatedCveMatches.Clear();
        Step5StatusText = "Validating against NVD (this is throttled and may take a minute)...";
        try
        {
            using var activity = _activity.Begin("CVE lookup (NVD)", null,
                "Asking the National Vulnerability Database which known vulnerabilities match each identified service.", "cvelookup");
            var labTargets = CveLookupTarget.FromDevices(_lastDiscoveredDevices);
            var report = await _cveLookup.LookupTargetsAsync(
                labTargets, default,
                (current, total) =>
                {
                    Step5StatusText = $"Validating against NVD... ({current}/{total} services queried)";
                    activity.Report($"service {current} of {total}", current / (double)total);
                });
            var matches = report.Matches;
            foreach (var m in matches.OrderByDescending(m => m.Severity)) ValidatedCveMatches.Add(m);
            var leadCount = matches.Count(m => m.IsLeadOnly); // product-name-only hits: shown, never stored or scored

            await using var db = await _dbFactory.CreateDbContextAsync();
            var devices = await db.Devices.Where(d => d.NetworkId == _networkId).ToListAsync();
            var deviceIdByIp = devices.ToDictionary(d => d.IpAddress, d => d.Id);
            var entities = matches.Where(m => !m.IsLeadOnly && deviceIdByIp.ContainsKey(m.DeviceIp)).Select(m => new VulnerabilityEntity
            {
                DeviceId = deviceIdByIp[m.DeviceIp],
                CveId = m.CveId,
                CvssScore = m.CvssScore,
                Severity = m.Severity,
                Description = $"[{m.ServiceText}]{m.Tags} {m.Description}",
                ConfidenceLevel = m.ConfidenceText,
                Remediation = m.KnownExploited
                    ? "Known to be exploited in the wild (CISA KEV): patch or mitigate this first."
                    : "Review the CVE record and update/patch the affected service if applicable.",
            }).ToList();
            // Close an old CVE row only for devices whose every searchable service NVD really answered (not searched or failed means "not checked").
            var labResolveIds = CveLookupService.DevicesWithCompleteAnswers(labTargets, report)
                .Where(deviceIdByIp.ContainsKey).Select(ip => deviceIdByIp[ip]).ToList();
            await FindingStore.UpsertAsync(db, deviceIdByIp.Values.ToList(), FindingStore.CvePrefix, entities,
                autoResolveMissing: labResolveIds.Count > 0, autoResolveDeviceIds: labResolveIds);

            RefreshRemediation();
            await CalculateRiskAsync();
            Step5StatusText = (report.CheckedCount == 0
                                  ? "Validation finished, but NOTHING WAS CHECKED against NVD, so this is NOT a clean result. "
                                  : $"Validation complete — {matches.Count - leadCount} CVE match(es)" +
                                    (leadCount > 0 ? $" and {leadCount} lead(s) from product-name-only searches (shown, not stored or scored). " : ". ")) + report.Summary + " Risk score and remediation list updated below." +
                              (report.KnownExploitedCount > 0 ? $" {report.KnownExploitedCount} CVE(s) are on CISA's known-exploited list." : string.Empty) +
                              (report.Warning is null ? string.Empty : " WARNING: " + report.Warning) +
                              (report.EnrichmentNote is null ? string.Empty : " " + report.EnrichmentNote);
            await _auditLog.RecordAsync("EthicalHackingLabValidationComplete", $"{matches.Count} CVE match(es).");
            activity.Complete($"{matches.Count} CVE match(es)" + (report.Warning is null ? string.Empty : ", NOT a clean result: " + report.Warning), report.Warning is null);
        }
        catch (Exception ex)
        {
            Step5StatusText = $"Validation failed: {ex.Message}";
        }
        finally
        {
            IsValidating = false;
        }
    }

    // --- Step 7: Risk assessment ---
    [ObservableProperty] private RiskBreakdown? risk;

    [RelayCommand]
    private async Task CalculateRiskAsync()
    {
        if (!AssessmentComplete) return;
        await using var db = await _dbFactory.CreateDbContextAsync();
        Risk = RiskScoringService.Calculate((await FindingStore.LoadCurrentAsync(db)).Findings);
    }

    // --- Step 8: Remediation (derived from findings, not a separate action) ---
    // An observable collection rather than a computed property: a plain
    // getter over HeuristicFindings/ValidatedCveMatches wouldn't raise
    // PropertyChanged when those collections update, so the UI would
    // never refresh it. RefreshRemediation() is called explicitly instead.
    public ObservableCollection<string> RemediationRecommendations { get; } = new();

    private void RefreshRemediation()
    {
        RemediationRecommendations.Clear();
        foreach (var r in HeuristicFindings.Select(f => f.Remediation)
                     .Concat(ValidatedCveMatches.Select(_ => "Review the CVE record and update/patch the affected service if applicable."))
                     .Distinct())
        {
            RemediationRecommendations.Add(r);
        }
    }

    // --- Step 9: Follow-up assessment ---
    [RelayCommand]
    private async Task RunFollowUpAsync()
    {
        // Re-runs reconnaissance and assessment against the same
        // confirmed target — the natural way to verify a fix actually
        // took effect, without re-doing the authorization steps.
        await RunReconnaissanceAsync();
        if (ReconComplete) await AssessWeaknessesAsync();
        if (AssessmentComplete) await CalculateRiskAsync();
        await _auditLog.RecordAsync("EthicalHackingLabFollowUp", $"Follow-up assessment on {TargetSubnet}.");
    }
}
