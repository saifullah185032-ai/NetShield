using NetShield.Agent.Collectors;
using NetShield.Vulnerability;

namespace NetShield.Agent;

public record CveRun(List<AgentFinding> Findings, int Recognised, int Total, List<string> Notes);

/// <summary>CVE matching of installed software through NVD (needs internet). Only programs on the built-in recognised list are
/// queried, by exact CPE; a keyword lead (not scored) is used only when NVD does not recognise the CPE.</summary>
public static class AgentCve
{
    public static List<(SoftwareItem Item, string Cpe)> Recognise(IEnumerable<SoftwareItem> software) =>
        software.Select(s => (Item: s, Cpe: SoftwareCpe.TryBuild(s)))
                .Where(x => x.Cpe is not null)
                .Select(x => (x.Item, x.Cpe!))
                .ToList();

    public static List<AgentFinding> ToFindings(IEnumerable<CveMatch> matches) =>
        matches.Select(m => new AgentFinding(
            "Installed software",
            m.Severity,
            $"{m.ServiceText}: {m.CveId}{m.Tags}",
            $"{(m.CvssScore is double s ? $"CVSS {s:0.#}; " : string.Empty)}{Shorten(m.Description, 300)}",
            "Update the program to the latest version, or remove it if it is not needed.",
            m.ConfidenceText)).ToList();

    public static async Task<CveRun> RunAsync(IEnumerable<SoftwareItem> software, CveLookupService lookup, CancellationToken ct)
    {
        var all = software.ToList();
        var recognised = Recognise(all);
        var notes = new List<string>();
        if (recognised.Count == 0)
            return new CveRun(new List<AgentFinding>(), 0, all.Count, new List<string> { "No installed program is on the built-in list of recognised products, so no CVE lookups were made." });

        var targets = recognised.Select(r => new CveLookupTarget("this machine", null, $"{r.Item.Name} {r.Item.Version}".Trim(), r.Cpe)).ToList();
        var report = await lookup.LookupTargetsAsync(targets, ct);

        if (report.Warning is not null) notes.Add(report.Warning);
        if (report.EnrichmentNote is not null) notes.Add(report.EnrichmentNote);
        return new CveRun(ToFindings(report.Matches), recognised.Count, all.Count, notes);
    }

    private static string Shorten(string text, int max) => text.Length <= max ? text : text[..max].TrimEnd() + "...";
}
