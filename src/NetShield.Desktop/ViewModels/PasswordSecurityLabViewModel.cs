using System.Collections.ObjectModel;
using System.Text;
using System.Windows;
using CommunityToolkit.Mvvm.ComponentModel;
using CommunityToolkit.Mvvm.Input;
using NetShield.PasswordLab;

namespace NetShield.Desktop.ViewModels;

public partial class PasswordSecurityLabViewModel : ObservableObject
{
    [ObservableProperty]
    private string passwordInput = string.Empty;

    [ObservableProperty] private int score;
    [ObservableProperty] private string ratingText = "—";
    [ObservableProperty] private double entropyBits;
    [ObservableProperty] private string copyStatusText = string.Empty;

    public ObservableCollection<string> Weaknesses { get; } = new();
    public ObservableCollection<string> Recommendations { get; } = new();

    public PasswordSecurityLabViewModel()
    {
        // OnPasswordInputChanged only fires when the property's SETTER runs
        // (i.e. the user types something) — the field initializer above
        // doesn't trigger it, so without this explicit call, Weaknesses/
        // Recommendations stayed empty on first load instead of showing
        // "No password entered" / "Enter a password to analyze".
        RunAnalysis(PasswordInput);
    }

    partial void OnPasswordInputChanged(string value) => RunAnalysis(value);

    private void RunAnalysis(string value)
    {
        // Analysis happens entirely in memory; PasswordInput is never
        // written to disk, logged, or sent anywhere.
        var result = PasswordStrengthAnalyzer.Analyze(value);

        Score = result.Score;
        RatingText = result.Rating.ToString();
        EntropyBits = result.EstimatedEntropyBits;

        Weaknesses.Clear();
        foreach (var w in result.Weaknesses) Weaknesses.Add(w);

        Recommendations.Clear();
        foreach (var r in result.Recommendations) Recommendations.Add(r);

        CopyStatusText = string.Empty;
    }

    [RelayCommand]
    private void CopySummary()
    {
        if (string.IsNullOrEmpty(PasswordInput))
        {
            CopyStatusText = "Enter a password above first.";
            return;
        }

        // Deliberately excludes the password itself — only the analysis
        // result is copied. This isn't a missing feature; it's the same
        // "never persist a plaintext password" rule this whole module is
        // built around, applied to clipboard/export too.
        var sb = new StringBuilder();
        sb.AppendLine("NetShield Password Strength Analysis");
        sb.AppendLine($"Score: {Score}/100 ({RatingText})");
        sb.AppendLine($"Estimated entropy: {EntropyBits} bits");
        sb.AppendLine();
        sb.AppendLine("Weaknesses:");
        foreach (var w in Weaknesses) sb.AppendLine($"  - {w}");
        sb.AppendLine();
        sb.AppendLine("Recommendations:");
        foreach (var r in Recommendations) sb.AppendLine($"  - {r}");

        Clipboard.SetText(sb.ToString());
        CopyStatusText = "Copied to clipboard (the password itself is not included — only the analysis result).";
    }
}
