using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetShield.Application.DTOs;
using NetShield.Domain.Entities;
using NetShield.RiskAssessment;
using NetShield.ScanOrchestration;
using NetShield.Vulnerability;

namespace NetShield.Desktop.ViewModels;

public partial class PortServiceScannerViewModel : ObservableObject
{
    private readonly NetShield.Application.IActivityTracker _activity;
    private readonly IPythonEngineService _pythonEngine;
    private readonly AuditLogService _auditLog;
    private readonly SecurityEventService _securityEvents;
    private readonly ScopeGuard _scopeGuard;
    private readonly VulnerabilityAnalyzer _vulnerabilityAnalyzer = new();

    public PortServiceScannerViewModel(
        IPythonEngineService pythonEngine, AuditLogService auditLog, SecurityEventService securityEvents,
        ScopeGuard scopeGuard,
        NetShield.Application.IActivityTracker activity)
    {
        _activity = activity;
        _pythonEngine = pythonEngine;
        _auditLog = auditLog;
        _securityEvents = securityEvents;
        _scopeGuard = scopeGuard;
    }

    [ObservableProperty] private string targetIp = string.Empty;
    [ObservableProperty] private string portRange = "1-1000";
    [ObservableProperty] private bool isScanning;
    [ObservableProperty] private string statusText =
        "Scans one specific host in depth — unlike Network Discovery's subnet sweep, this spends more time " +
        "per port for more accurate service/version identification.";

    public ObservableCollection<PortDetailDto> Ports { get; } = new();
    public ObservableCollection<VulnerabilityFinding> Findings { get; } = new();

    private readonly RunCancellation _cancel = new();

    /// <summary>Stops the running scan and tells the engine to stop Nmap.</summary>
    [RelayCommand]
    private void CancelScan() => _cancel.Cancel();

    [RelayCommand]
    private async Task RunScanAsync()
    {
        if (string.IsNullOrWhiteSpace(TargetIp))
        {
            StatusText = "Enter a target IP address first.";
            return;
        }

        // A single host is checked as a /32 — it must be a valid private address
        // inside the Configuration screen's authorized ranges (this screen used
        // to skip that gate entirely).
        var scope = await _scopeGuard.CheckAsync(TargetIp.Trim() + "/32");
        if (!scope.Allowed || TargetIp.Contains('/'))
        {
            StatusText = TargetIp.Contains('/')
                ? "Enter a single IP address (no /prefix) — use Network Discovery to scan a range."
                : scope.Reason ?? "This target is not allowed to be scanned.";
            await _auditLog.RecordAsync("PortScanBlocked", $"{TargetIp}: {StatusText}");
            return;
        }

        IsScanning = true;
        using var activity = _activity.Begin("Port & Service Scan", $"{TargetIp} · ports {PortRange}",
            "Nmap is probing the chosen ports on one host and identifying each service by talking to it.", $"portscan:{PortRange}");
        Ports.Clear();
        Findings.Clear();
        var ct = _cancel.Begin();
        StatusText = $"Scanning {TargetIp}, ports {PortRange}...";
        try
        {
            if (!await _pythonEngine.IsHealthyAsync(default))
            {
                StatusText = "Python engine is not reachable. Start it with: uvicorn main:app --port 8765 " +
                              "(from the python-engine folder).";
                activity.Complete("the scan engine is not reachable", false);
                return;
            }

            var job = await _pythonEngine.SubmitJobAsync(
                new PythonJobRequest(PythonJobType.PortScan, new Dictionary<string, object>
                {
                    ["targetIp"] = TargetIp,
                    ["portRange"] = PortRange
                }), default);

            PythonJobStatus status;
            try
            {
                do
                {
                    await Task.Delay(1000, ct);
                    status = await _pythonEngine.GetJobStatusAsync(job.JobId, ct);
                    activity.Report(status.Detail ?? string.Empty, status.ProgressPercent is > 5 and < 100 ? status.ProgressPercent / 100.0 : null);
                } while (status.Status is "pending" or "running");
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                try { await _pythonEngine.CancelJobAsync(job.JobId, default); } catch (Exception) { /* engine already gone */ }
                StatusText = "Scan cancelled. The engine was told to stop Nmap.";
                await _auditLog.RecordAsync("PortScanCancelled", TargetIp);
                activity.Cancelled("cancelled by you");
                return;
            }

            if (status.Status == "cancelled")
            {
                StatusText = "Scan cancelled.";
                activity.Cancelled("cancelled");
                return;
            }

            if (status.Status != "completed")
            {
                StatusText = $"Scan did not complete: {status.Error ?? status.Status}";
                await _auditLog.RecordAsync("PortScanFailed", $"{TargetIp}: {status.Error ?? status.Status}");
                activity.Complete($"scan did not complete ({status.Error ?? status.Status})", false);
                return;
            }

            var result = await _pythonEngine.GetJobResultAsync<PortScanResultDto>(job.JobId, default);
            if (result is null)
            {
                StatusText = "Scan completed but returned no parseable result.";
                activity.Complete("no parseable result came back", false);
                return;
            }

            if (!result.IsUp)
            {
                StatusText = $"{TargetIp} did not respond — it may be offline or blocking this scan.";
                activity.Complete($"{TargetIp} did not respond (offline or blocking the scan)", false);
                return;
            }

            foreach (var p in result.Ports.OrderBy(p => p.Port)) Ports.Add(p);

            // Same heuristic ruleset the Vulnerability Scanner uses, applied
            // to just this one target — consistent findings regardless of
            // which screen a port was discovered from.
            // Only ports whose state is "open" feed the heuristic rules. Nmap also reports "filtered"
            // (a firewall dropped the probe) and "closed" ports; treating those as open raised a false
            // Critical "Telnet is open" on a router whose Telnet port was merely filtered.
            var openPorts = result.Ports
                .Where(p => string.Equals(p.State, "open", StringComparison.OrdinalIgnoreCase))
                .GroupBy(p => p.Port).Select(g => g.First()).ToList();
            var deviceDto = new DiscoveredDeviceDto(TargetIp, null, null, null,
                openPorts.Select(p => p.Port).ToList(),
                openPorts.ToDictionary(p => p.Port, p => $"{p.Service} {p.Product} {p.Version}".Trim()),
                openPorts.Where(p => p.Cpes is { Count: > 0 }).ToDictionary(p => p.Port, p => p.Cpes!),
                openPorts.Where(p => !string.IsNullOrEmpty(p.Method)).ToDictionary(p => p.Port, p => p.Method == "probed"));
            var findings = _vulnerabilityAnalyzer.Analyze(new List<DiscoveredDeviceDto> { deviceDto });
            foreach (var f in findings.OrderByDescending(f => f.Severity)) Findings.Add(f);

            foreach (var f in findings.Where(f => f.Severity is Severity.Critical or Severity.High))
                await _securityEvents.RecordAsync("PortScanFindingDetected", f.Severity, f.Description);

            var filteredCount = result.Ports.Count(p => string.Equals(p.State, "filtered", StringComparison.OrdinalIgnoreCase));
            StatusText = $"Scan complete — {openPorts.Count} port(s) open on {TargetIp}" +
                         (filteredCount > 0 ? $" ({filteredCount} filtered by a firewall — not counted as open)" : string.Empty) +
                         $", {findings.Count} heuristic finding(s).";
            await _auditLog.RecordAsync("PortScanRun", $"{TargetIp}, ports {PortRange} — {openPorts.Count} open, {filteredCount} filtered.");
            activity.Complete($"{openPorts.Count} open port(s) on {TargetIp}, {findings.Count} finding(s)");
        }
        catch (Exception ex)
        {
            StatusText = $"Scan failed: {ex.Message}";
            activity.Complete(ex.Message, false);
        }
        finally
        {
            IsScanning = false;
        }
    }
}
