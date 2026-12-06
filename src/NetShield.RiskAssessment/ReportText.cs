namespace NetShield.RiskAssessment;

public static class ReportText
{
    /// <summary>The first words of a ConfidenceLevel ("Heuristic", "NVD CPE match"...), for the compact Basis column of the report.</summary>
    public static string ShortBasis(string? confidence)
    {
        if (string.IsNullOrWhiteSpace(confidence)) return "—";
        var cut = confidence.Length;
        foreach (var marker in new[] { " —", " (" })
        {
            var i = confidence.IndexOf(marker, StringComparison.Ordinal);
            if (i > 0 && i < cut) cut = i;
        }
        return confidence[..cut].Trim();
    }
}
