using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetShield.Application.DTOs;
using NetShield.Domain.Entities;
using NetShield.RiskAssessment;
using NetShield.ScanOrchestration;

namespace NetShield.Desktop.ViewModels;

public record ProtocolCountRow(string Protocol, int Count);

public partial class TrafficAnalysisViewModel : ObservableObject
{
    private readonly NetShield.Application.IActivityTracker _activity;
    private readonly IPythonEngineService _pythonEngine;
    private readonly SecurityEventService _securityEvents;
    private readonly AuditLogService _auditLog;

    public TrafficAnalysisViewModel(
        IPythonEngineService pythonEngine, SecurityEventService securityEvents, AuditLogService auditLog,
        NetShield.Application.IActivityTracker activity)
    {
        _activity = activity;
        _pythonEngine = pythonEngine;
        _securityEvents = securityEvents;
        _auditLog = auditLog;
        _ = LoadInterfacesAsync();
    }

    public ObservableCollection<TrafficInterfaceDto> Interfaces { get; } = new();
    public ObservableCollection<ProtocolCountRow> ProtocolCounts { get; } = new();
    public ObservableCollection<TrafficTalkerDto> TopTalkers { get; } = new();
    public ObservableCollection<string> DnsQueries { get; } = new();
    public ObservableCollection<string> UnencryptedFindings { get; } = new();
    public ObservableCollection<TrafficPacketDto> Packets { get; } = new();

    [ObservableProperty] private TrafficInterfaceDto? selectedInterface;
    [ObservableProperty] private int durationSeconds = 20;
    [ObservableProperty] private bool isCapturing;
    [ObservableProperty] private bool isLoadingInterfaces;
    [ObservableProperty] private string statusText = "Loading available capture interfaces...";
    [ObservableProperty] private int totalPackets;
    [ObservableProperty] private long totalBytes;

    private async Task LoadInterfacesAsync()
    {
        IsLoadingInterfaces = true;
        try
        {
            if (!await _pythonEngine.IsHealthyAsync(default))
            {
                StatusText = "Python engine is not reachable. Start it with: uvicorn main:app --port 8765 " +
                              "(from the python-engine folder), then come back here.";
                return;
            }

            var interfaces = await _pythonEngine.GetTrafficInterfacesAsync(default);
            Interfaces.Clear();
            foreach (var i in interfaces) Interfaces.Add(i);

            SelectedInterface = Interfaces.FirstOrDefault();
            StatusText = Interfaces.Count == 0
                ? "No capture interfaces found. TShark (part of Wireshark) must be installed and on PATH — " +
                  "see wireshark.org."
                : $"{Interfaces.Count} interface(s) available. Select one and click Run Capture.";
        }
        catch (Exception ex)
        {
            StatusText = $"Could not load capture interfaces: {ex.Message} " +
                          "(TShark/Wireshark may not be installed — see wireshark.org).";
        }
        finally
        {
            IsLoadingInterfaces = false;
        }
    }

    private readonly RunCancellation _cancel = new();

    /// <summary>Stops the running capture and tells the engine to stop TShark.</summary>
    [RelayCommand]
    private void CancelCapture() => _cancel.Cancel();

    [RelayCommand]
    private async Task RunCaptureAsync()
    {
        if (SelectedInterface is null)
        {
            StatusText = "Select a capture interface first.";
            return;
        }

        IsCapturing = true;
        using var activity = _activity.Begin("Traffic capture", SelectedInterface.Description,
            "TShark is recording packet metadata (addresses, protocols, sizes). The content of packets is never read.",
            $"traffic:{DurationSeconds}", TimeSpan.FromSeconds(Convert.ToDouble(DurationSeconds) + 3));
        ProtocolCounts.Clear();
        TopTalkers.Clear();
        DnsQueries.Clear();
        UnencryptedFindings.Clear();
        Packets.Clear();
        var ct = _cancel.Begin();
        StatusText = $"Capturing on {SelectedInterface.Description} for {DurationSeconds}s... " +
                     "(live capture typically needs the app running as Administrator)";

        try
        {
            var job = await _pythonEngine.SubmitJobAsync(
                new PythonJobRequest(PythonJobType.TrafficSummary, new Dictionary<string, object>
                {
                    ["interfaceIndex"] = SelectedInterface.Index,
                    ["durationSeconds"] = DurationSeconds
                }), default);

            PythonJobStatus status;
            try
            {
                do
                {
                    await Task.Delay(1000, ct);
                    status = await _pythonEngine.GetJobStatusAsync(job.JobId, ct);
                } while (status.Status is "pending" or "running");
            }
            catch (OperationCanceledException) when (ct.IsCancellationRequested)
            {
                try { await _pythonEngine.CancelJobAsync(job.JobId, default); } catch (Exception) { /* engine already gone */ }
                StatusText = "Capture cancelled. The engine was told to stop TShark.";
                await _auditLog.RecordAsync("TrafficCaptureCancelled", SelectedInterface.Description);
                activity.Cancelled("cancelled by you");
                return;
            }

            if (status.Status == "cancelled")
            {
                StatusText = "Capture cancelled.";
                activity.Cancelled("cancelled");
                return;
            }

            if (status.Status != "completed")
            {
                StatusText = $"Capture did not complete: {status.Error ?? status.Status}";
                await _auditLog.RecordAsync("TrafficCaptureFailed", status.Error ?? status.Status);
                activity.Complete($"capture did not complete ({status.Error ?? status.Status})", false);
                return;
            }

            var result = await _pythonEngine.GetJobResultAsync<TrafficSummaryDto>(job.JobId, default);
            if (result is null)
            {
                StatusText = "Capture completed but returned no parseable result.";
                activity.Complete("no parseable result came back", false);
                return;
            }

            TotalPackets = result.TotalPackets;
            TotalBytes = result.TotalBytes;

            foreach (var kv in result.ProtocolCounts.OrderByDescending(kv => kv.Value))
                ProtocolCounts.Add(new ProtocolCountRow(kv.Key, kv.Value));

            foreach (var t in result.TopTalkers) TopTalkers.Add(t);
            foreach (var d in result.DnsQueries) DnsQueries.Add(d);
            foreach (var f in result.UnencryptedFindings) UnencryptedFindings.Add(f);
            foreach (var p in result.Packets) Packets.Add(p);

            // Detailed logging, as requested: the capture itself goes to
            // Audit Logs (a user-initiated action), while each individual
            // unencrypted-protocol finding goes to Security Events (a
            // system-detected condition) — same split used everywhere else
            // in the app.
            await _auditLog.RecordAsync("TrafficCaptureRun",
                $"Interface {SelectedInterface.Description}, {DurationSeconds}s — " +
                $"{result.TotalPackets} packets, {result.TotalBytes} bytes, " +
                $"{result.ProtocolCounts.Count} protocol(s), {result.UnencryptedFindings.Count} unencrypted finding(s).");

            foreach (var finding in result.UnencryptedFindings)
                await _securityEvents.RecordAsync("UnencryptedTrafficDetected", Severity.Medium, finding);

            StatusText = $"Capture complete — {result.TotalPackets} packets ({result.TotalBytes:N0} bytes) " +
                         $"over {result.DurationSeconds}s. {result.UnencryptedFindings.Count} unencrypted-protocol finding(s)." +
                         (result.PacketsListTruncated ? $" Packet list shows the first {Packets.Count} (capture itself includes all)." : "");
            activity.Complete($"{result.TotalPackets} packets, {result.UnencryptedFindings.Count} unencrypted-protocol finding(s)");
        }
        catch (Exception ex)
        {
            StatusText = $"Capture failed: {ex.Message}";
            activity.Complete(ex.Message, false);
            await _auditLog.RecordAsync("TrafficCaptureFailed", ex.Message);
        }
        finally
        {
            IsCapturing = false;
        }
    }
}
