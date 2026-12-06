using System.Collections.ObjectModel;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetShield.RiskAssessment;
using NetShield.Vulnerability;

namespace NetShield.Desktop.ViewModels;

public partial class CveIntelligenceViewModel : ObservableObject
{
    private readonly CveLookupService _cveLookup;
    private readonly AuditLogService _auditLog;

    public CveIntelligenceViewModel(CveLookupService cveLookup, AuditLogService auditLog)
    {
        _cveLookup = cveLookup;
        _auditLog = auditLog;
    }

    [ObservableProperty] private string searchTerm = string.Empty;
    [ObservableProperty] private bool isSearching;
    [ObservableProperty] private string statusText =
        "Search NVD directly by product/software name — independent of any scan. " +
        "This is a keyword search, not a precise match; review each result's applicability.";

    public ObservableCollection<CveRecord> Results { get; } = new();

    [RelayCommand]
    private async Task SearchAsync()
    {
        if (string.IsNullOrWhiteSpace(SearchTerm))
        {
            StatusText = "Enter a product or software name to search (e.g. \"Apache Log4j\").";
            return;
        }

        IsSearching = true;
        Results.Clear();
        StatusText = "Searching NVD...";
        try
        {
            var results = await _cveLookup.SearchAsync(SearchTerm, 20, default);
            foreach (var r in results.OrderByDescending(r => r.CvssScore)) Results.Add(r);

            StatusText = results.Count == 0
                ? $"No CVE records found for \"{SearchTerm}\"."
                : $"{results.Count} result(s) for \"{SearchTerm}\" — keyword match, verify applicability.";

            await _auditLog.RecordAsync("CveIntelligenceSearch", $"\"{SearchTerm}\" — {results.Count} result(s).");
        }
        catch (Exception ex)
        {
            StatusText = $"Search failed: {ex.Message} (NVD may be unreachable, or you may be rate-limited).";
        }
        finally
        {
            IsSearching = false;
        }
    }
}
