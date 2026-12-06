using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.EntityFrameworkCore;
using NetShield.Application;
using NetShield.Domain.Entities;
using NetShield.Infrastructure.Persistence;
using NetShield.RiskAssessment;

namespace NetShield.Desktop.ViewModels;

public record FindingRow(
    Guid Id, string Status, string Severity, string DeviceIp, string CveId, string Description,
    string Confidence, string Scored, string FirstDetected, string LastDetected, string Note);

/// <summary>
/// The findings of the latest scan with their lifecycle: acknowledge a finding you are handling, accept a risk
/// or mark a false positive (both need a written reason, which is kept), or reopen one. Fixed is also set
/// automatically when a later scan no longer detects it. Only open and acknowledged findings count towards the
/// risk score, and every change is written to the audit log.
/// </summary>
public partial class FindingsViewModel : ObservableObject
{
    private readonly IDbContextFactory<NetShieldDbContext> _dbFactory;
    private readonly AuditLogService _auditLog;

    public FindingsViewModel(IDbContextFactory<NetShieldDbContext> dbFactory, AuditLogService auditLog)
    {
        _dbFactory = dbFactory;
        _auditLog = auditLog;
        _ = RefreshAsync();
    }

    public ObservableCollection<FindingRow> Rows { get; } = new();

    [ObservableProperty] private FindingRow? selected;
    [ObservableProperty] private string reasonText = string.Empty;
    [ObservableProperty] private bool showClosed;
    [ObservableProperty] private string statusText = "Loading findings...";
    [ObservableProperty] private string summaryText = string.Empty;

    partial void OnShowClosedChanged(bool value) => _ = RefreshAsync();

    [RelayCommand]
    private async Task RefreshAsync()
    {
        try
        {
            await using var db = await _dbFactory.CreateDbContextAsync();
            var current = await FindingStore.LoadCurrentAsync(db);
            var ipById = current.IpByDeviceId;
            var risk = RiskScoringService.Calculate(current.Findings);

            var rows = current.Findings
                .Where(f => ShowClosed || FindingStore.IsActive(f.Status))
                .OrderByDescending(f => FindingStore.IsActive(f.Status))
                .ThenByDescending(f => f.Severity)
                .ThenBy(f => ipById.GetValueOrDefault(f.DeviceId), StringComparer.Ordinal)
                .Select(f => new FindingRow(
                    f.Id, f.Status.ToString(), f.Severity.ToString(), ipById.GetValueOrDefault(f.DeviceId) ?? "?",
                    f.CveId ?? string.Empty, f.Description, ShortConfidence(f.ConfidenceLevel),
                    IsScored(f) ? "Yes" : "No",
                    UtcTime.ToLocal(f.FirstDetectedUtc).ToString("yyyy-MM-dd HH:mm"),
                    UtcTime.ToLocal(f.LastDetectedUtc).ToString("yyyy-MM-dd HH:mm"),
                    f.StatusNote ?? string.Empty))
                .ToList();

            Rows.Clear();
            foreach (var r in rows) Rows.Add(r);

            var active = current.Findings.Count(f => FindingStore.IsActive(f.Status));
            SummaryText = $"Score {risk.Score} ({risk.Grade}) — {active} active finding(s), " +
                          $"{current.Findings.Count - active} closed. " +
                          (risk.UnscoredKeywordMatches > 0 ? $"{risk.UnscoredKeywordMatches} keyword-only CVE match(es) are not scored. " : string.Empty);
            StatusText = rows.Count == 0
                ? "No findings to show. Run Network Discovery, then the Vulnerability Scanner."
                : "Select a finding, optionally type a reason below, then use a button. Accepting a risk or marking a false positive needs a reason.";
        }
        catch (Exception ex)
        {
            StatusText = $"Could not load findings: {ex.Message}";
        }
    }

    private static bool IsScored(VulnerabilityEntity f) =>
        FindingStore.IsActive(f.Status) && f.Severity > Severity.Informational &&
        !f.ConfidenceLevel.StartsWith(RiskScoringService.KeywordMatchPrefix, StringComparison.OrdinalIgnoreCase);

    private static string ShortConfidence(string confidence)
    {
        var cut = confidence.IndexOf(" (", StringComparison.Ordinal);
        return cut > 0 ? confidence[..cut] : confidence;
    }

    [RelayCommand] private Task AcknowledgeAsync() => ChangeAsync(FindingStatus.Acknowledged, reasonRequired: false);
    [RelayCommand] private Task AcceptRiskAsync() => ChangeAsync(FindingStatus.AcceptedRisk, reasonRequired: true);
    [RelayCommand] private Task MarkFalsePositiveAsync() => ChangeAsync(FindingStatus.FalsePositive, reasonRequired: true);
    [RelayCommand] private Task MarkFixedAsync() => ChangeAsync(FindingStatus.Fixed, reasonRequired: false);
    [RelayCommand] private Task ReopenAsync() => ChangeAsync(FindingStatus.Open, reasonRequired: false);

    private async Task ChangeAsync(FindingStatus status, bool reasonRequired)
    {
        if (Selected is null)
        {
            StatusText = "Select a finding first.";
            return;
        }
        if (reasonRequired && string.IsNullOrWhiteSpace(ReasonText))
        {
            StatusText = $"Type a short reason first: it is kept with the finding ({status}).";
            return;
        }

        try
        {
            var target = Selected;
            await using var db = await _dbFactory.CreateDbContextAsync();
            var changed = await FindingStore.SetStatusAsync(db, target.Id, status, ReasonText);
            if (!changed)
            {
                StatusText = "That finding no longer exists.";
                return;
            }

            await _auditLog.RecordAsync("FindingStatusChanged",
                $"{target.DeviceIp} {target.CveId} -> {status}" + (string.IsNullOrWhiteSpace(ReasonText) ? "" : $": {ReasonText.Trim()}"));
            ReasonText = string.Empty;
            await RefreshAsync();
            StatusText = $"Finding marked {status}.";
        }
        catch (Exception ex)
        {
            StatusText = $"Could not change the finding: {ex.Message}";
        }
    }
}
