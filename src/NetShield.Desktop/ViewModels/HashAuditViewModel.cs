using System.Collections.ObjectModel;
using System.IO;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using Microsoft.Win32;
using NetShield.PasswordLab;
using NetShield.RiskAssessment;

namespace NetShield.Desktop.ViewModels;

public partial class HashAuditViewModel : ObservableObject
{
    private readonly HashAuditService _hashAuditService = new();
    private readonly AuditLogService _auditLog;

    public HashAuditViewModel(AuditLogService auditLog)
    {
        _auditLog = auditLog;
    }

    public ObservableCollection<HashAuditResult> Results { get; } = new();

    [ObservableProperty] private string datasetPath = string.Empty;
    [ObservableProperty] private string wordlistPath = string.Empty;
    [ObservableProperty] private bool useBuiltInWordlist = true;
    [ObservableProperty] private string statusText =
        "Import a dataset (CSV: identifier,hash,algorithm — MD5/SHA1/SHA256, unsalted only) to begin.";
    [ObservableProperty] private bool isRunning;

    [RelayCommand]
    private void BrowseDataset()
    {
        var dialog = new OpenFileDialog { Filter = "CSV file (*.csv)|*.csv|All files (*.*)|*.*" };
        if (dialog.ShowDialog() == true) DatasetPath = dialog.FileName;
    }

    [RelayCommand]
    private void BrowseWordlist()
    {
        var dialog = new OpenFileDialog { Filter = "Text file (*.txt)|*.txt|All files (*.*)|*.*" };
        if (dialog.ShowDialog() == true) { WordlistPath = dialog.FileName; UseBuiltInWordlist = false; }
    }

    [RelayCommand]
    private async Task RunAuditAsync()
    {
        if (string.IsNullOrWhiteSpace(DatasetPath))
        {
            StatusText = "Choose a dataset file first.";
            return;
        }

        IsRunning = true;
        Results.Clear();
        try
        {
            var dataset = ParseDataset(DatasetPath, out var parseWarnings);
            if (dataset.Count == 0)
            {
                StatusText = "No valid entries found in the dataset. Expected CSV columns: identifier,hash,algorithm " +
                              "(algorithm is one of MD5, SHA1, SHA256).";
                return;
            }

            var wordlist = UseBuiltInWordlist || string.IsNullOrWhiteSpace(WordlistPath)
                ? HashAuditService.BuiltInWordlist.ToList()
                : (await File.ReadAllLinesAsync(WordlistPath)).Where(l => !string.IsNullOrWhiteSpace(l)).ToList();

            var summary = _hashAuditService.RunAudit(dataset, wordlist);
            foreach (var r in summary.Results.OrderByDescending(r => r.IsWeak)) Results.Add(r);

            StatusText = $"{summary.WeakCount} of {summary.TotalTested} tested hash(es) matched the wordlist " +
                         "(weak/crackable)." +
                         (summary.DatasetTruncated ? $" Dataset exceeded {HashAuditService.MaxDatasetSize} entries, truncated." : "") +
                         (summary.WordlistTruncated ? $" Wordlist exceeded {HashAuditService.MaxWordlistSize} entries, truncated." : "") +
                         (parseWarnings > 0 ? $" {parseWarnings} row(s) in the dataset could not be parsed and were skipped." : "");

            // Deliberately excludes the recovered plaintext — only counts
            // and identifiers are logged, consistent with the "never
            // persist a plaintext password" boundary this whole module is
            // built around (see Password Strength Analysis' Copy Summary
            // for the same rule applied there).
            await _auditLog.RecordAsync("HashAuditRun",
                $"{summary.WeakCount}/{summary.TotalTested} weak hash(es) found in dataset {Path.GetFileName(DatasetPath)}.");
        }
        catch (Exception ex)
        {
            StatusText = $"Audit failed: {ex.Message}";
        }
        finally
        {
            IsRunning = false;
        }
    }

    [RelayCommand]
    private void ExportCsv()
    {
        if (Results.Count == 0) { StatusText = "Run an audit first."; return; }

        var dialog = new SaveFileDialog
        {
            Filter = "CSV file (*.csv)|*.csv",
            FileName = $"netshield-hash-audit-{DateTime.Now:yyyyMMdd-HHmmss}.csv"
        };
        if (dialog.ShowDialog() != true) return;

        // Explicitly excludes MatchedPlaintext — only the identifier,
        // algorithm, and weak/not-weak flag are exported. Same boundary
        // as everywhere else in this module.
        var lines = new List<string> { "Identifier,Algorithm,IsWeak" };
        lines.AddRange(Results.Select(r => $"{CsvField(r.Identifier)},{r.Algorithm},{r.IsWeak}"));
        File.WriteAllLines(dialog.FileName, lines);
        StatusText = $"Exported {Results.Count} result(s) to {dialog.FileName} (recovered passwords are not included in the export).";
    }

    [RelayCommand]
    private void ClearResults()
    {
        Results.Clear();
        StatusText = "Results cleared from memory.";
    }

    private static string CsvField(string rawValue)
    {
        var value = NetShield.Application.SpreadsheetSafe.Neutralize(rawValue); // formula-injection guard
        return value.Contains(',') || value.Contains('"') ? $"\"{value.Replace("\"", "\"\"")}\"" : value;
    }

    private static List<PasswordHashEntry> ParseDataset(string path, out int warnings)
    {
        warnings = 0;
        var entries = new List<PasswordHashEntry>();
        var lines = File.ReadAllLines(path);
        foreach (var line in lines)
        {
            if (string.IsNullOrWhiteSpace(line)) continue;
            var parts = line.Split(',');
            if (parts.Length < 3 || !HashAuditService.TryParseAlgorithm(parts[2], out var algorithm))
            {
                warnings++;
                continue;
            }
            entries.Add(new PasswordHashEntry(parts[0].Trim(), parts[1].Trim(), algorithm));
        }
        return entries;
    }
}
