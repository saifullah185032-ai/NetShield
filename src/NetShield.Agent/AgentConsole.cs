using System.Diagnostics;
using NetShield.Domain.Entities;

namespace NetShield.Agent;

/// <summary>
/// The Agent's console output: a header, one timestamped line per real step, and a result summary that lists every finding
/// with its evidence. Plain ASCII (safe in every Windows console); colour only when writing to a real console.
/// It never invents progress: a step line is printed when that step really starts.
/// </summary>
public sealed class AgentConsole
{
    private readonly TextWriter _out;
    private readonly bool _enabled;
    private readonly bool _color;
    private readonly Stopwatch _clock = Stopwatch.StartNew();

    public AgentConsole(TextWriter output, bool quiet)
    {
        _out = output;
        _enabled = !quiet;
        _color = ReferenceEquals(output, Console.Out) && !Console.IsOutputRedirected;
    }

    private void Put(string text, ConsoleColor? color = null)
    {
        if (_color && color is { } c)
        {
            var previous = Console.ForegroundColor;
            Console.ForegroundColor = c;
            _out.Write(text);
            Console.ForegroundColor = previous;
        }
        else
        {
            _out.Write(text);
        }
    }

    private static ConsoleColor SeverityColor(Severity s) => s switch
    {
        Severity.Critical => ConsoleColor.Red,
        Severity.High => ConsoleColor.Red,
        Severity.Medium => ConsoleColor.Yellow,
        Severity.Low => ConsoleColor.Cyan,
        _ => ConsoleColor.Gray,
    };

    public static string Clip(string text, int max) =>
        text.Length <= max ? text : text[..Math.Max(0, max - 3)] + "...";

    public void Banner(string version, HostInfo host)
    {
        if (!_enabled) return;
        _out.WriteLine();
        Put($" NetShield Agent {version}", ConsoleColor.Green);
        _out.WriteLine("  |  host security assessment (read-only)");
        _out.WriteLine(" " + new string('-', 74));
        _out.WriteLine($" Host     {host.MachineName}  ({host.OsDescription}, {host.Architecture})");
        _out.WriteLine($" Account  {host.UserName} ({(host.Elevated ? "Administrator" : "standard user: some settings may read as Unknown")})");
        _out.WriteLine(" " + new string('-', 74));
    }

    /// <summary>One timestamped line for a step that is starting now.</summary>
    public void Step(string text)
    {
        if (!_enabled) return;
        var t = _clock.Elapsed;
        Put($" [{(int)t.TotalMinutes:00}:{t.Seconds:00}] ", ConsoleColor.DarkGray);
        Put("> ", ConsoleColor.Green);
        _out.WriteLine(text);
    }

    public void Summary(AssessmentResult result, IEnumerable<string> writtenFiles, bool elevated)
    {
        if (!_enabled) return;
        var counts = result.Findings.GroupBy(f => f.Severity).OrderByDescending(g => g.Key)
            .Select(g => $"{g.Count()} {g.Key.ToString().ToLowerInvariant()}").ToList();

        _out.WriteLine();
        _out.WriteLine(" " + new string('=', 74));
        Put(" RESULT  ", ConsoleColor.Green);
        var scoreColor = result.Risk.Score >= 80 ? ConsoleColor.Green : result.Risk.Score >= 60 ? ConsoleColor.Yellow : ConsoleColor.Red;
        Put($"{result.Risk.Score}/100 (grade {result.Risk.Grade})", scoreColor);
        _out.WriteLine($"   {result.Findings.Count} finding(s)" + (counts.Count > 0 ? ": " + string.Join(", ", counts) : string.Empty));
        _out.WriteLine($"         {result.Software.Count} programs, {result.ListeningPorts.Count} listening ports, " +
                       $"{result.PostureChecks.Count(c => c.Status == CheckStatus.Pass)} of {result.PostureChecks.Count} configuration checks passed");
        _out.WriteLine(" " + new string('=', 74));

        foreach (var f in result.Findings)
        {
            Put($" {f.Severity.ToString().ToUpperInvariant(),-9} ", SeverityColor(f.Severity));
            _out.WriteLine(Clip(f.Title, 100));
            if (!string.IsNullOrWhiteSpace(f.Evidence))
                Put($"           {Clip(f.Evidence, 100)}{Environment.NewLine}", ConsoleColor.DarkGray);
        }

        if (result.Findings.Count > 0)
        {
            var first = result.Findings[0];
            _out.WriteLine();
            Put(" Fix first  ", ConsoleColor.Green);
            _out.WriteLine(Clip(first.Remediation, 110));
        }

        if (result.NotChecked.Count > 0)
            _out.WriteLine($" Not covered by this run: {result.NotChecked.Count} item(s), listed in the report so a clean result is never read as full coverage.");

        foreach (var path in writtenFiles)
            _out.WriteLine(" Wrote  " + path);
        if (!elevated)
            _out.WriteLine(" Note: run as Administrator for the most complete results.");
        _out.WriteLine(" After fixing, scan again and run: netshield-agent compare <before result.json> <after result.json>");
        _out.WriteLine();
    }
}
