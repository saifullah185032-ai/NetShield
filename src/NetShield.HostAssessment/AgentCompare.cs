using System.Text;
using System.Text.Json;
using System.Text.Json.Serialization;

namespace NetShield.Agent;

public record AgentComparison(
    List<AgentFinding> NewFindings, List<AgentFinding> ResolvedFindings,
    List<string> SoftwareAdded, List<string> SoftwareRemoved,
    List<string> PortsOpened, List<string> PortsClosed,
    int ScoreBefore, int ScoreAfter);

/// <summary>Compares two result.json files from the same machine (for example before and after a fix): what is new, what is gone, and
/// how the score moved. Works on the files alone, so it can run on any computer, including one that cannot scan.</summary>
public static class AgentCompare
{
    private static readonly JsonSerializerOptions Options = new()
    {
        PropertyNameCaseInsensitive = true,
        Converters = { new JsonStringEnumConverter() },
    };

    public static AssessmentResult Load(string path)
    {
        var result = JsonSerializer.Deserialize<AssessmentResult>(File.ReadAllText(path), Options)
                     ?? throw new InvalidDataException($"'{path}' is empty.");
        if (result.SchemaVersion != AgentAssessment.SchemaVersion)
            throw new InvalidDataException($"'{path}' uses result format {result.SchemaVersion}; this tool reads format {AgentAssessment.SchemaVersion}.");
        return result;
    }

    private static string Key(AgentFinding f) => $"{f.Source}|{f.Title}";
    private static string Software(SoftwareItem s) => $"{s.Name} {s.Version}".Trim();
    private static string Port(ListeningPort p) => $"{p.Protocol} {p.Port} ({p.Scope})";

    public static AgentComparison Compare(AssessmentResult before, AssessmentResult after)
    {
        var beforeKeys = before.Findings.Select(Key).ToHashSet();
        var afterKeys = after.Findings.Select(Key).ToHashSet();

        static List<string> Except(IEnumerable<string> a, IEnumerable<string> b) =>
            a.Except(b, StringComparer.OrdinalIgnoreCase).OrderBy(x => x, StringComparer.OrdinalIgnoreCase).ToList();

        return new AgentComparison(
            after.Findings.Where(f => !beforeKeys.Contains(Key(f))).OrderByDescending(f => f.Severity).ToList(),
            before.Findings.Where(f => !afterKeys.Contains(Key(f))).OrderByDescending(f => f.Severity).ToList(),
            Except(after.Software.Select(Software), before.Software.Select(Software)),
            Except(before.Software.Select(Software), after.Software.Select(Software)),
            Except(after.ListeningPorts.Select(Port), before.ListeningPorts.Select(Port)),
            Except(before.ListeningPorts.Select(Port), after.ListeningPorts.Select(Port)),
            before.Risk.Score, after.Risk.Score);
    }

    public static string ToText(AgentComparison c, AssessmentResult before, AssessmentResult after)
    {
        var sb = new StringBuilder();
        var direction = c.ScoreAfter > c.ScoreBefore ? "improved" : c.ScoreAfter < c.ScoreBefore ? "worsened" : "is unchanged";
        sb.AppendLine($"{before.Host.MachineName}: score {direction}: {c.ScoreBefore} -> {c.ScoreAfter}");

        void Section(string title, IEnumerable<string> lines)
        {
            var list = lines.ToList();
            sb.AppendLine().AppendLine($"{title} ({list.Count})");
            foreach (var line in list) sb.AppendLine("  " + line);
        }

        Section("New findings", c.NewFindings.Select(f => $"+ [{f.Severity}] {f.Title}"));
        Section("Resolved findings", c.ResolvedFindings.Select(f => $"- [{f.Severity}] {f.Title}"));
        Section("Listening ports opened", c.PortsOpened.Select(p => "+ " + p));
        Section("Listening ports closed", c.PortsClosed.Select(p => "- " + p));
        Section("Software added", c.SoftwareAdded.Select(s => "+ " + s));
        Section("Software removed", c.SoftwareRemoved.Select(s => "- " + s));
        return sb.ToString();
    }
}
